# Benchmarks

These numbers come from one virtual machine. Use them as an order of magnitude and rerun the benchmarks on your own hardware.

## Environment

| | |
| --- | --- |
| Kernel | Linux 6.12.115+ x86_64 |
| OS | Debian 13 |
| CPU | Intel Xeon (family 6, model 207), 8 vCPUs |
| Memory | 16 GiB |
| Virtualization | KVM guest |
| PID namespace | Nested, so the probes take the slower path that translates PIDs |
| Toolchain | rustc 1.101.0, gcc 14.2.0 |

## Reproducing

```sh
cargo xtask build --release
sudo python3 bench/run.py --agent target/release/kernelwatch --out bench/results --runs 5
bench/rules.sh bench/results/rules.csv 3
bench/summarize.py bench/results
```

`bench/run.py` needs root, Python 3 and a C compiler. A full pass with five runs takes about 15 minutes. `cargo bench` replaces `target/release/kernelwatch` with a build that lacks the eBPF object, so run `cargo xtask build --release` again afterwards. `--smoke` runs a short version that only checks that events arrive; CI runs it without judging the numbers.

Raw results are in [`bench/results/`](https://github.com/Kayd-06/kernelwatch/tree/main/bench/results/). The CSVs hold one summary row per run and case, not individual samples. Every cell below is the median across runs, followed by the minimum and maximum. No runs were discarded.

## Agent overhead

The agent and syscall tables in the next two sections were measured before argument capture and the `cred`, `ptrace`, `module` and `memfd` probes were added. [Cost of the newer probes](#cost-of-the-newer-probes) compares the two versions.

[`bench/kwload.c`](https://github.com/Kayd-06/kernelwatch/blob/main/bench/kwload.c) generates load from 6 threads for 10 seconds per case, and each case starts a fresh release build of the agent. The agent runs with the default rules, `--kube off`, `--output all` to `/dev/null`, metrics on, and the dashboard server on with no clients.

- `open` opens a file under the one watched prefix, so every open becomes an event.
- `connect` makes a loopback TCP connection.
- `exec` spawns `/bin/true`. Spawning processes is much more expensive, so exec stops at 2,000 per second.

CPU is the agent's user and system time as a percentage of one core. RSS is `VmRSS` at the end of the load. Latency is the time from the kernel event until the agent has processed it. Generator CPU includes the `/bin/true` children.

| Load | Target/s | Achieved/s | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs | Generator CPU % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| idle | 0 | 0 (0–0) | 0.4 (0.4–0.5) | 19.0 (18.9–19.1) | 0 | 84 (73–89) | 341 (301–399) | 0.0 (0.0–0.0) |
| exec | 500 | 501 (500–501) | 1.2 (1.0–1.4) | 19.0 (18.9–19.2) | 0 | 84 (71–159) | 978 (790–1,854) | 32.6 (31.8–35.8) |
| exec | 1,000 | 1,000 (1,000–1,000) | 1.9 (1.8–2.1) | 19.0 (18.9–19.4) | 0 | 69 (50–193) | 943 (492–1,757) | 62.0 (59.2–70.5) |
| exec | 2,000 | 2,000 (2,000–2,000) | 3.4 (3.2–3.7) | 20.4 (19.9–20.5) | 0 | 62 (47–172) | 777 (497–1,390) | 120.1 (116.7–130.1) |
| open | 1,000 | 1,001 (1,001–1,001) | 1.3 (1.1–1.3) | 19.0 (18.8–19.1) | 0 | 67 (51–73) | 237 (216–246) | 2.7 (2.3–3.0) |
| open | 10,000 | 10,000 (10,000–10,000) | 5.6 (5.1–6.2) | 18.9 (18.8–19.0) | 0 | 37 (36–40) | 110 (99–158) | 13.8 (13.3–15.0) |
| open | 50,000 | 50,000 (49,999–50,000) | 20.8 (19.2–23.1) | 18.9 (18.9–19.0) | 0 | 19 (19–20) | 80 (79–110) | 58.2 (53.8–61.6) |
| connect | 1,000 | 1,001 (1,001–1,001) | 1.3 (1.2–1.5) | 19.1 (19.0–19.1) | 0 | 62 (56–67) | 241 (223–248) | 8.1 (7.6–8.9) |
| connect | 10,000 | 10,000 (10,000–10,000) | 6.3 (5.9–7.6) | 19.1 (18.9–19.1) | 0 | 37 (36–40) | 159 (128–233) | 45.9 (43.5–54.0) |
| connect | 50,000 | 49,999 (49,998–50,000) | 31.2 (25.8–32.9) | 19.0 (18.9–19.1) | 0 | 19 (19–20) | 152 (141–493) | 164.7 (148.9–176.4) |

Peak RSS (`VmHWM`) was 28.0 to 28.7 MiB in every case, including idle.

## Cost added to syscalls

One thread repeats each operation in a tight loop. `open` uses 20,000 samples of 10 calls each, so its percentiles describe 10-call averages. `connect` uses 5,000 samples and `exec` 1,000, timed from spawn to exit. The order of the modes rotates between runs. "Added mean" is the difference from the `off` measurement in the same run.

- `off`: no agent.
- `on-nomatch`: probes attached, path outside the filter. Only opens have an in-kernel filter, so exec and connect have no such row.
- `on`: probes attached and every operation produces an event.

| Operation | Probes | Mean µs | p50 µs | p99 µs | Added mean µs |
| --- | --- | ---: | ---: | ---: | ---: |
| open | off | 0.67 (0.63–1.03) | 0.62 (0.62–0.98) | 1.16 (0.85–1.38) | - |
| open | on-nomatch | 0.94 (0.89–1.01) | 0.88 (0.87–0.89) | 1.62 (0.92–1.82) | 0.27 (-0.02–0.32) |
| open | on | 1.64 (1.43–1.85) | 1.53 (1.26–1.69) | 2.89 (2.79–4.47) | 1.00 (0.40–1.18) |
| connect | off | 11.9 (10.5–13.0) | 11.1 (10.0–11.4) | 18.9 (15.0–20.7) | - |
| connect | on | 15.6 (14.1–20.2) | 13.9 (13.2–19.2) | 22.2 (19.6–25.8) | 3.6 (2.5–8.2) |
| exec | off | 392.4 (352.7–422.4) | 339.8 (312.7–375.8) | 1,058.8 (622.5–1,200.9) | - |
| exec | on | 420.5 (383.0–431.7) | 386.9 (355.7–412.5) | 810.7 (714.3–1,038.0) | 33.0 (-39.4–70.2) |

The exec difference is within the noise of this machine, so these runs do not establish its cost. In one run the `off` baseline for open was unusually slow, which produced the negative and low ends of the added ranges.

## Rule engine

[`kernelwatch/benches/rules.rs`](https://github.com/Kayd-06/kernelwatch/blob/main/kernelwatch/benches/rules.rs) measures `Engine::evaluate` with criterion. Events do not match any rule except in the `hit` case, which raises an alert on every call. `default` is the 20 built-in rules. `shell-args` is a harmless `bash -c` command that goes through the regex rules; the other exec events carry no arguments. Before those rules were added, the 12-rule default took 203 ns for exec. Synthetic rules are split evenly across the three event types, and the engine only checks rules of the event's type. Three runs.

| Rule set | Event | Time per event (ns) |
| --- | --- | ---: |
| default | connect | 163 (163–169) |
| default | exec | 374 (374–375) |
| default | open | 109 (104–126) |
| default | hit | 589 (587–591) |
| default | shell-args | 793 (785–812) |
| synthetic-100 | connect | 886 (864–905) |
| synthetic-100 | exec | 1,380 (1,363–1,398) |
| synthetic-100 | open | 1,008 (952–1,662) |
| synthetic-1000 | connect | 10,312 (10,169–10,342) |
| synthetic-1000 | exec | 16,082 (15,680–16,346) |
| synthetic-1000 | open | 11,564 (11,342–17,669) |

Cost grows roughly linearly with the number of rules, because the engine scans every rule for the event type.

## Cost of the newer probes

```sh
sudo python3 bench/run.py --agent target/release/kernelwatch --compare OLD_AGENT --out bench/results --runs 5
```

"Before" is commit `8d69682` and "after" adds argument capture, the new probes and eight rules. Both ran on the same machine in one session, alternating order between runs. Background traffic was 63 to 105 events per second.

| Load | Target/s | Agent | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| idle | 0 | before | 0.4 (0.2–0.4) | 18.8 (18.7–19.0) | 0 | 44 (43–46) | 246 (244–248) |
| idle | 0 | after | 0.4 (0.3–0.5) | 22.4 (21.9–22.4) | 0 | 45 (44–46) | 247 (245–616) |
| open | 10,000 | before | 5.2 (5.0–5.9) | 18.9 (18.8–18.9) | 0 | 34 (31–34) | 99 (96–214) |
| open | 10,000 | after | 5.2 (5.1–5.8) | 22.2 (22.1–22.4) | 0 | 34 (34–36) | 99 (97–125) |
| exec | 2,000 | before | 3.2 (3.1–3.4) | 20.2 (19.7–20.4) | 0 | 48 (45–62) | 563 (490–973) |
| exec | 2,000 | after | 3.5 (3.4–3.8) | 22.9 (22.3–23.1) | 0 | 56 (51–122) | 500 (490–974) |

At 2,000 execs per second, median CPU rose from 3.2% to 3.5% and median latency from 48 to 56 µs. Idle and open CPU did not measurably change. Memory grew by about 3 MiB. The workload runs `/bin/true` with no extra arguments, so long command lines and shell commands that reach the regex rules will cost more. The kernel-side cost of exec was not remeasured. Each exec record in the ring buffer grew from 312 to 1,416 bytes, so the buffer holds fewer execs during a burst.

## Caveats

- The VM was not dedicated. Other processes produced 44 to 83 events per second, which are included in CPU and latency. The "idle" row is this background, not true idleness.
- The workload is uniform and comes from one cgroup on the host. There was no Kubernetes API, no pod metadata and no webhook, and the generated events raise no alerts.
- Writing to `/dev/null` is cheaper than writing to a pipe or log collector.
- CPU time has 10 ms resolution, which is 0.1% over a 10 second window.
- p50 and p99 are interpolated inside histogram buckets that are up to five times wide, so treat them as approximate.
- Latency falls as the rate rises. Batching and fewer wakeups are a likely cause, but that was not measured separately.
- The `on` loop for open and connect runs faster than any rate tested above, so it includes contention with a busy agent. Drops during that loop were not recorded.
- Enabling any syscall tracepoint moves all syscalls on the machine to the traced entry path. That cost for unrelated syscalls was not measured.
- The no-drop result covers steady load up to 50,000 events per second for 10 seconds. The saturation point was not found.
