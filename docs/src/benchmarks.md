# Benchmarks

These numbers come from one virtual machine. Use them as an order of magnitude and rerun the benchmarks on your own hardware.

## Environment

| | |
| --- | --- |
| Kernel | Linux 6.12.115+ x86_64 |
| OS | Debian 13 |
| CPU | Intel Xeon, 8 vCPUs |
| Memory | 16 GiB |
| Virtualization | Container on a host with the hypervisor CPU flag. Earlier notes called it a KVM guest |
| PID namespace | Nested, so the probes take the slower path that translates PIDs |
| Toolchain | rustc 1.101.0, gcc 14.2.0 |

## Reproducing

```sh
cargo xtask build --release
sudo python3 bench/run.py --agent target/release/kernelwatch --out bench/results/v030 --runs 5
bench/rules.sh bench/results/v030/rules.csv 3
bench/summarize.py bench/results/v030
```

`bench/run.py` needs root, Python 3 and a C compiler. A full pass with five runs takes about 15 minutes. `cargo bench` replaces `target/release/kernelwatch` with a build that lacks the eBPF object, so run `cargo xtask build --release` again afterwards. `--smoke` runs a short version that only checks that events arrive; CI runs it without judging the numbers.

The tables below are from commit `952d0a5`, after PRs #17 to #22. Raw results are in [`bench/results/v030/`](https://github.com/Kayd-06/kernelwatch/tree/main/bench/results/v030/). The earlier results stay in [`bench/results/`](https://github.com/Kayd-06/kernelwatch/tree/main/bench/results/). The CSVs hold one summary row per run and case, not individual samples. Every cell below is the median across runs, followed by the minimum and maximum. No runs were discarded.

## Agent overhead

[`bench/kwload.c`](https://github.com/Kayd-06/kernelwatch/blob/main/bench/kwload.c) generates load from 6 threads for 10 seconds per case, and each case starts a fresh release build of the agent. The agent runs with the default rules, `--kube off`, `--output all` to `/dev/null`, metrics on, and the dashboard server on with no clients.

- `open` opens a file under the one watched prefix, so every open becomes an event.
- `connect` makes a loopback TCP connection.
- `exec` spawns `/bin/true`. Spawning processes is much more expensive, so exec stops at 2,000 per second.

CPU is the agent's user and system time as a percentage of one core. RSS is `VmRSS` at the end of the load. Latency is the time from the kernel event until the agent has processed it. Generator CPU includes the `/bin/true` children.

| Load | Target/s | Achieved/s | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs | Generator CPU % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| idle | 0 | 0 (0–0) | 0.3 (0.3–0.5) | 24.7 (24.7–25.0) | 0 | 70 (57–81) | 248 (246–249) | 0.0 (0.0–0.0) |
| exec | 500 | 501 (501–501) | 1.1 (1.1–1.2) | 24.8 (24.6–24.8) | 0 | 61 (56–112) | 669 (489–976) | 33.1 (31.0–34.5) |
| exec | 1,000 | 1,000 (1,000–1,000) | 2.0 (1.8–2.1) | 24.8 (24.8–25.0) | 0 | 63 (53–86) | 732 (492–951) | 62.2 (55.3–65.2) |
| exec | 2,000 | 2,000 (2,000–2,000) | 3.5 (3.4–3.6) | 25.7 (24.7–25.8) | 0 | 58 (51–76) | 550 (491–915) | 115.2 (111.1–121.2) |
| open | 1,000 | 1,001 (1,001–1,001) | 1.1 (1.0–1.2) | 24.8 (24.6–24.9) | 0 | 49 (44–58) | 202 (171–220) | 2.3 (2.0–2.5) |
| open | 10,000 | 10,000 (10,000–10,000) | 5.9 (4.8–6.2) | 24.8 (24.6–24.9) | 0 | 36 (34–38) | 100 (96–191) | 13.1 (12.6–14.6) |
| open | 50,000 | 50,000 (49,999–50,000) | 20.9 (19.1–21.1) | 24.9 (24.7–25.0) | 0 | 19 (19–20) | 78 (52–89) | 57.3 (55.8–59.8) |
| connect | 1,000 | 1,001 (1,001–1,001) | 1.3 (1.1–1.4) | 24.7 (24.7–24.8) | 0 | 59 (49–64) | 233 (197–248) | 7.2 (6.4–8.4) |
| connect | 10,000 | 10,000 (10,000–10,000) | 6.8 (5.4–7.5) | 24.7 (24.7–25.0) | 0 | 36 (35–41) | 127 (97–247) | 43.3 (40.5–50.8) |
| connect | 50,000 | 50,000 (50,000–50,000) | 28.0 (24.7–34.1) | 24.7 (24.6–24.9) | 0 | 18 (18–19) | 94 (76–182) | 159.4 (148.0–164.8) |

## Cost added to syscalls

One thread repeats each operation in a tight loop. `open` uses 20,000 samples of 10 calls each, so its percentiles describe 10-call averages. `connect` uses 5,000 samples and `exec` 1,000, timed from spawn to exit. The order of the modes rotates between runs. "Added mean" is the difference from the `off` measurement in the same run.

- `off`: no agent.
- `on-nomatch`: probes attached, path outside the filter. Only opens have an in-kernel filter, so exec and connect have no such row.
- `on`: probes attached and every operation produces an event.

| Operation | Probes | Mean µs | p50 µs | p99 µs | Added mean µs |
| --- | --- | ---: | ---: | ---: | ---: |
| open | off | 0.65 (0.63–0.91) | 0.62 (0.61–0.99) | 1.09 (1.02–1.25) | - |
| open | on-nomatch | 0.98 (0.89–1.13) | 0.88 (0.87–0.92) | 1.64 (1.40–1.84) | 0.24 (0.06–0.50) |
| open | on | 1.70 (1.19–1.74) | 1.61 (1.19–1.63) | 2.79 (2.07–3.26) | 0.89 (0.56–1.07) |
| connect | off | 10.6 (10.4–11.0) | 9.8 (9.7–10.3) | 15.2 (13.6–17.1) | - |
| connect | on | 14.6 (13.9–15.1) | 13.5 (13.0–13.8) | 22.3 (20.7–23.7) | 4.0 (3.0–4.2) |
| exec | off | 397.2 (375.5–434.5) | 373.6 (340.1–408.3) | 780.5 (729.1–934.0) | - |
| exec | on | 424.9 (417.5–454.9) | 388.5 (377.8–429.4) | 753.0 (733.0–834.2) | 38.4 (-5.1–52.3) |

The exec difference is within the noise of this machine, so these runs do not establish its cost.

## Rule engine

[`kernelwatch/benches/rules.rs`](https://github.com/Kayd-06/kernelwatch/blob/main/kernelwatch/benches/rules.rs) measures `Engine::evaluate` with criterion. Events do not match any rule except in the `hit` case, which raises an alert on every call. `default` is the 22 built-in rules. `shell-args` is a harmless `bash -c` command that goes through the regex rules; the other exec events carry no arguments. Synthetic rules are split evenly across the three event types, and the engine only checks rules of the event's type. Three runs.

| Rule set | Event | Time per event (ns) |
| --- | --- | ---: |
| default | connect | 168 (164–201) |
| default | exec | 404 (396–412) |
| default | open | 111 (110–194) |
| default | hit | 630 (606–661) |
| default | shell-args | 850 (844–860) |
| synthetic-100 | connect | 943 (939–944) |
| synthetic-100 | exec | 1,511 (1,498–1,526) |
| synthetic-100 | open | 1,055 (1,047–1,431) |
| synthetic-1000 | connect | 11,136 (11,117–11,743) |
| synthetic-1000 | exec | 16,887 (16,879–24,816) |
| synthetic-1000 | open | 12,064 (12,026–12,218) |

Cost grows roughly linearly with the number of rules, because the engine scans every rule for the event type. The default rule set grew from 20 to 22 rules since the earlier measurement, and the default cases are 3 to 8 percent slower. One of the three runs was slower across several cases, which widens some ranges.

## Comparison with v0.2.0

```sh
sudo python3 bench/run.py --agent target/release/kernelwatch --compare V0_2_0_AGENT --out bench/results/v030 --runs 5
```

"v0.2.0" is the release build of commit `14653d3`, and "main" is `952d0a5`. Both ran on the same machine in one session, alternating order between runs. Background traffic was 42 to 67 events per second.

| Load | Target/s | Agent | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| idle | 0 | v0.2.0 | 0.3 (0.2–0.3) | 23.1 (22.9–23.2) | 0 | 58 (53–69) | 245 (245–249) |
| idle | 0 | main | 0.3 (0.2–0.4) | 24.8 (24.7–24.9) | 0 | 63 (55–70) | 246 (246–249) |
| open | 10,000 | v0.2.0 | 5.2 (4.6–5.8) | 22.9 (22.8–23.1) | 0 | 36 (34–37) | 99 (96–124) |
| open | 10,000 | main | 4.9 (4.7–5.2) | 24.8 (24.8–24.9) | 0 | 35 (34–36) | 97 (96–104) |
| exec | 2,000 | v0.2.0 | 3.4 (3.3–3.5) | 23.6 (23.0–23.9) | 0 | 56 (51–56) | 494 (494–498) |
| exec | 2,000 | main | 3.5 (3.3–3.8) | 24.9 (24.6–25.6) | 0 | 64 (54–97) | 589 (494–981) |

CPU did not measurably change. Memory grew by about 1.3 to 1.9 MiB. At 2,000 execs per second, median latency rose from 56 to 64 µs and median p99 from 494 to 589 µs, with overlapping ranges. Neither agent dropped an event.

## Not measured

- The harness generates only exec, open and connect load. It cannot produce `chmod` or `setns` events, so the cost of those probes was not measured.
- `--redact-args` is off by default, and the harness does not pass it. The cost of redaction was not measured.
- Enforcement is off in these runs.

## Earlier measurements

The tables in this section come from before argument capture and the `cred`, `ptrace`, `module` and `memfd` probes, except the side-by-side comparison at the end, which measured those additions.

### Agent overhead

The agent and syscall tables in the next two sections were measured before argument capture and the `cred`, `ptrace`, `module` and `memfd` probes were added. The comparison at the end of this section covers those additions.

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

### Cost added to syscalls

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

### Rule engine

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

### Cost of the newer probes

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

### Caveats

- The VM was not dedicated. Other processes produced 44 to 83 events per second, which are included in CPU and latency. The "idle" row is this background, not true idleness.
- The workload is uniform and comes from one cgroup on the host. There was no Kubernetes API, no pod metadata and no webhook, and the generated events raise no alerts.
- Writing to `/dev/null` is cheaper than writing to a pipe or log collector.
- CPU time has 10 ms resolution, which is 0.1% over a 10 second window.
- p50 and p99 are interpolated inside histogram buckets that are up to five times wide, so treat them as approximate.
- Latency falls as the rate rises. Batching and fewer wakeups are a likely cause, but that was not measured separately.
- The `on` loop for open and connect runs faster than any rate tested above, so it includes contention with a busy agent. Drops during that loop were not recorded.
- Enabling any syscall tracepoint moves all syscalls on the machine to the traced entry path. That cost for unrelated syscalls was not measured.
- The no-drop result covers steady load up to 50,000 events per second for 10 seconds. The saturation point was not found.
