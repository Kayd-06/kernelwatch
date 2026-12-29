#!/usr/bin/env python3
"""Measures kernelwatch overhead. Run as root; see docs/src/benchmarks.md."""
import argparse, csv, os, re, signal, subprocess, sys, tempfile, time, urllib.request

TICK = os.sysconf("SC_CLK_TCK")
PORT = 19190


def metrics():
    out = {}
    with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/metrics", timeout=10) as r:
        for line in r.read().decode().splitlines():
            if line and not line.startswith("#"):
                k, v = line.rsplit(" ", 1)
                out[k.removeprefix("kernelwatch_")] = float(v)
    return out


def quantile(before, after, q):
    """Interpolates a quantile in microseconds from histogram deltas."""
    pts = []
    for k, v in after.items():
        m = re.match(r'event_latency_seconds_bucket\{le="([^"]+)"\}', k)
        if m:
            pts.append((float(m[1]) * 1e6, v - before[k]))
    pts.sort()
    total = pts[-1][1]
    if total <= 0:
        return ""
    want, lo, prev = q * total, 0.0, 0.0
    for hi, c in pts:
        if c >= want:
            if hi == float("inf"):
                return "inf"
            return round(lo + (hi - lo) * (want - prev) / max(c - prev, 1), 1)
        lo, prev = hi, c


class Agent:
    def __init__(self, binary, watch, extra=()):
        self.log = tempfile.TemporaryFile("w+")
        self.p = subprocess.Popen(
            [binary, "--kube", "off", "--metrics-addr", f"127.0.0.1:{PORT}", "--ui-addr", "127.0.0.1:0",
             "--watch-path", watch, *extra],
            stdout=subprocess.DEVNULL, stderr=self.log)
        for _ in range(200):
            if self.p.poll() is not None:
                break
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/healthz", timeout=1)
                return
            except OSError:
                time.sleep(0.1)
        self.log.seek(0)
        sys.exit("agent failed to start: " + self.log.read())

    def cpu(self):
        f = open(f"/proc/{self.p.pid}/stat").read().rsplit(")", 1)[1].split()
        return (int(f[11]) + int(f[12])) / TICK

    def mem(self, key):
        for line in open(f"/proc/{self.p.pid}/status"):
            if line.startswith(key):
                return round(int(line.split()[1]) / 1024, 1)

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        self.p.wait(30)


def load(gen, *args):
    return subprocess.run([gen, *map(str, args)], check=True, capture_output=True, text=True).stdout.strip().split(",")


def agent_case(a, gen, d, run, op, rate):
    agent = Agent(a.agent, d + "/match/")
    try:
        time.sleep(1)
        b0 = metrics()
        time.sleep(2)
        m0, c0, t0 = metrics(), agent.cpu(), time.monotonic()
        background = round((m0["event_latency_seconds_count"] - b0["event_latency_seconds_count"]) / 2)
        if op == "idle":
            time.sleep(a.seconds)
            res = ["0", f"{a.seconds:.3f}", "0", "0", "0"]
        else:
            res = load(gen, "rate", op, rate, a.seconds, a.threads, d + "/match/file")
        c1, t1 = agent.cpu(), time.monotonic()
        rss, hwm = agent.mem("VmRSS"), agent.mem("VmHWM")
        time.sleep(2.5)  # the agent refreshes the drop counter every 2 s
        m1 = metrics()
    finally:
        agent.stop()
    delta = lambda k: m1[k] - m0[k]
    seen = "" if op == "idle" else int(delta(f'events_total{{type="{op}"}}'))
    n = delta("event_latency_seconds_count")
    mean = round(delta("event_latency_seconds_sum") / n * 1e6, 1) if n else ""
    return [run, op, rate, *res, round((c1 - c0) / (t1 - t0) * 100, 1), rss, hwm, seen,
            int(delta("events_dropped_total")), mean, quantile(m0, m1, 0.5), quantile(m0, m1, 0.99), background]


def compare(a, gen, d):
    """Alternates two agents so that drift on the machine affects both."""
    with open(a.out + "/compare.csv", "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow("run,agent,op,target_rate,achieved_rate,agent_cpu_pct,rss_mib,dropped,lat_p50_us,lat_p99_us,background_rate".split(","))
        agents = [("before", a.compare), ("after", a.agent)]
        for run in range(1, a.runs + 1):
            for op, rate in [("idle", 0), ("open", 10000), ("exec", 2000)]:
                for name, binary in agents[::1 if run % 2 else -1]:
                    a.agent = binary
                    r = agent_case(a, gen, d, run, op, rate)
                    row = [run, name, op, rate, r[5], r[8], r[9], r[12], r[14], r[15], r[16]]
                    w.writerow(row); f.flush()
                    print(*row, file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--agent", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--seconds", type=float, default=10)
    ap.add_argument("--threads", type=int, default=6)
    ap.add_argument("--smoke", action="store_true")
    ap.add_argument("--compare", metavar="OLD_AGENT",
                    help="alternate OLD_AGENT and --agent on a few key cases")
    a = ap.parse_args()
    a.agent = os.path.abspath(a.agent)
    here = os.path.dirname(os.path.abspath(__file__))
    os.makedirs(a.out, exist_ok=True)
    cases = [("idle", 0)] + [("exec", r) for r in (500, 1000, 2000)] + \
        [(o, r) for o in ("open", "connect") for r in (1000, 10000, 50000)]
    scale = 1
    if a.smoke:
        a.runs, a.seconds, a.threads, scale = 1, 2, 2, 20
        cases = [("open", 1000), ("connect", 500), ("exec", 100)]
    lat = [("open", 20000, 10), ("connect", 5000, 1), ("exec", 1000, 1)]

    if a.compare:
        a.compare = os.path.abspath(a.compare)
    with tempfile.TemporaryDirectory(prefix="kwbench-") as d:
        gen = d + "/kwload"
        subprocess.run(["cc", "-O2", "-pthread", "-o", gen, here + "/kwload.c"], check=True)
        for sub in ("match", "other"):
            os.mkdir(f"{d}/{sub}")
            open(f"{d}/{sub}/file", "w").close()

        if a.compare:
            return compare(a, gen, d)

        with open(a.out + "/agent.csv", "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow("run,op,target_rate,ops,seconds,achieved_rate,gen_cpu_pct,gen_errors,agent_cpu_pct,rss_mib,peak_rss_mib,events_seen,dropped,lat_mean_us,lat_p50_us,lat_p99_us,background_rate".split(","))
            for run in range(1, a.runs + 1):
                for op, rate in cases:
                    row = agent_case(a, gen, d, run, op, rate)
                    w.writerow(row); f.flush()
                    print(*row, file=sys.stderr)
                    if a.smoke and row[11] < int(row[3]) * 0.5:
                        sys.exit("agent saw too few events")

        with open(a.out + "/syscall.csv", "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow("run,op,mode,samples,batch,mean_ns,p50_ns,p99_ns".split(","))
            modes = ["off", "on", "on-nomatch"]
            for run in range(1, a.runs + 1):
                k = (run - 1) % 3  # rotate the order between runs
                for mode in modes[k:] + modes[:k]:
                    agent = None if mode == "off" else Agent(a.agent, d + "/match/")
                    try:
                        for op, n, batch in lat:
                            if mode == "on-nomatch" and op != "open":
                                continue
                            path = f"{d}/{'other' if mode == 'on-nomatch' else 'match'}/file"
                            row = [run, op, mode, *load(gen, "lat", op, max(n // scale, 20), batch, path)]
                            w.writerow(row); f.flush()
                            print(*row, file=sys.stderr)
                    finally:
                        if agent:
                            agent.stop()


main()
