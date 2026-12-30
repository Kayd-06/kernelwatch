# kernelwatch

kernelwatch is an eBPF runtime security agent for Kubernetes, written in Rust with [Aya](https://github.com/aya-rs/aya) and [kube-rs](https://github.com/kube-rs/kube). It works in the same space as Falco and Tetragon: probes in the kernel observe what processes do, and a userspace agent ties each event to the pod and container it came from.

It traces process execution with arguments, outbound TCP connections, opens of sensitive files, credential changes, `ptrace`, kernel module loads and fileless execution, checks them against YAML detection rules or `KernelwatchPolicy` / `ClusterKernelwatchPolicy` Kubernetes CRDs, and writes events and alerts as newline-delimited JSON. Alerts can also go to a webhook. A built-in web dashboard and a terminal UI show activity as it happens. An optional enforcement mode can deny opens, executions and connections in the kernel.

**[Read the documentation](https://kayd-06.github.io/kernelwatch/)**

## Two-minute demo

```sh
examples/kind-demo/run.sh
```

This creates a kind cluster, installs kernelwatch and runs a harmless ten-step intrusion in a test pod, showing each alert as it fires. Where BPF LSM is active, it then shows two of those moves being blocked in a second pod. It ends by opening the dashboard. You need Docker, kind, kubectl and Helm on Linux. The first run also builds the image, which takes longer. See [the demo guide](examples/kind-demo/README.md).

Without a cluster, try `cargo run -p kernelwatch -- tui --replay examples/replay/incident.ndjson`.

## Architecture

```mermaid
flowchart LR
    subgraph Kernel["Kernel (kernelwatch-ebpf)"]
        EXEC["sched:sched_process_exec"]
        CONN["sock:inet_sock_set_state<br/>TCP CLOSE to SYN_SENT"]
        OPEN["syscalls:sys_enter_openat"]
        LPM[("PREFIXES<br/>LPM trie")]
        RB[("EVENTS<br/>ring buffer")]
        OPEN -->|lookup| LPM
        LPM -->|match only| RB
        EXEC --> RB
        CONN --> RB
        MORE["cred, ptrace, module, memfd, chmod, setns<br/>tracepoints"] --> RB
    end
    subgraph Agent["Userspace (kernelwatch)"]
        DEC["Decode"]
        ENR["Enrich"]
        CG["cgroup index<br/>id to path"]
        PODS["pod index"]
        DEC --> ENR
        CG --> ENR
        PODS --> ENR
    RB --> DEC
    REPLAY["--replay file"] --> DEC
    API["Kubernetes API"] -->|watch pods on node| PODS
        RULES["Rule engine"]
        ENR --> RULES
    end
    RULES -->|alerts| HOOK["Webhook"]
    RULES --> OUT["NDJSON on stdout"]
```

| Crate | Role |
| --- | --- |
| `kernelwatch-ebpf` | `no_std` tracepoint programs and BPF maps |
| `kernelwatch-common` | `#[repr(C)]` event and config layouts shared by both sides |
| `kernelwatch` | tokio agent: loading, decoding, enrichment, replay, CLI |
| `xtask` | Builds the eBPF object and runs the privileged tests |

### Probes

| Event | Tracepoint | Notes |
| --- | --- | --- |
| `exec` | `sched:sched_process_exec` | Fires after a successful exec. Reads arguments from `mm->arg_start` to `arg_end` and checks whether `mm->exe_file` is unlinked |
| `connect` | `sock:inet_sock_set_state` | TCP transition from `CLOSE` to `SYN_SENT`, IPv4 and IPv6 |
| `open` | `syscalls:sys_enter_openat`, plus `sys_enter_open` on x86_64 | Only paths matching a watched prefix leave the kernel |
| `cred` | Entry and exit of `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `capset`; entry of `execve` and `execveat` | Compares credentials before and after, and reports only real changes. The exec case covers setuid binaries |
| `ptrace` | Entry and exit of `ptrace` | `PTRACE_ATTACH` and `PTRACE_SEIZE`, allowed or denied |
| `module` | `module:module_load`, exit of `init_module` and `finit_module` | Loaded modules by name, and failed attempts. Skipped on kernels without module support |
| `memfd` | Entry and exit of `memfd_create` | Creation of an anonymous memory file |
| `chmod` | Entry and exit of `chmod` (x86_64), `fchmod`, `fchmodat` and `fchmodat2` (Linux 6.6+) | Successful calls that set the setuid or setgid bit |
| `setns` | Entry and exit of `setns` | Joining a namespace, with the requested type and result |

The path filter is an LPM trie in the kernel, so an unmatched open costs one map lookup and never reaches userspace. If the path is not in memory yet when the syscall starts, the probe retries on `sys_exit_openat` (or `sys_exit_open`). At startup the agent checks each tracepoint layout against tracefs and reads kernel struct offsets from BTF. Every probe is a tracepoint; there are no kprobes. The agent also holds one perf counter per CPU for each syscall probe, because some 7.0 and 7.1 kernels (Ubuntu bug 2170225) otherwise run those probes on CPU 0 only.

### Attribution

1. The cgroup id in each event is the inode of a directory in the cgroup v2 tree. The agent keeps an index of those and refreshes it on a miss.
2. The container id and pod uid are parsed from the path. cgroupfs and systemd layouts for containerd, CRI-O and Docker are recognised.
3. A kube-rs watcher follows pods with `spec.nodeName` equal to this node. Events match on container id first and fall back to the pod uid, which covers a container that starts before its status reaches the API server.

Outside Kubernetes the agent logs a warning and keeps running. Events are then marked `host`, or `container` when a container id is present.

## Install on Kubernetes

The Helm chart runs kernelwatch as a DaemonSet. It needs cgroup v2 nodes with kernel BTF.

```sh
helm install kernelwatch oci://ghcr.io/kayd-06/charts/kernelwatch \
  --version 0.2.0 --namespace kernelwatch --create-namespace
kubectl -n kernelwatch logs -f daemonset/kernelwatch
```

Releases are published from `v*` tags. Before the first release, or from a checkout, build the image yourself:

```sh
docker build -t kernelwatch:dev .
hack/e2e-kind.sh kernelwatch:dev   # creates a kind cluster, installs, checks alerts, cleans up
```

Common values (see [`values.yaml`](deploy/helm/kernelwatch/values.yaml) for all of them):

```yaml
agent:
  output: alerts            # all | alerts | events
rules:
  disabledRules: [shell-in-container]
  customRules:              # added to the defaults; a matching id replaces one
    - id: watch-app-secrets
      description: Application secrets opened
      severity: high
      type: open
      match: {field: filename, prefix: /app/secrets/}
webhook:
  enabled: true
  format: slack
  existingSecret: kernelwatch-webhook   # holds the URL under key "url"
  hmacKey: hmac                         # optional key in the same Secret
metrics:
  serviceMonitor: {enabled: true}
  prometheusRule: {enabled: true}
```

Rules are stored in a ConfigMap. After `helm upgrade` changes them, running agents pick up the change without a restart once the kubelet syncs the volume.

### Security and permissions

| Setting | Why |
| --- | --- |
| Runs as root | `tracefs` is readable only by root, and capabilities granted to a non-root container user are not effective |
| `CAP_BPF`, `CAP_PERFMON` | Load tracing programs and attach them to tracepoints |
| `CAP_SYS_RESOURCE` | Lets kernels before 5.11 charge BPF memory. Can be removed on newer kernels |
| `CAP_KILL` and read-only `/sys/kernel/security` | Only with enforcement: signal processes of other users and check that BPF LSM is active |
| `hostPID: true` | The agent only reports processes in its own PID namespace, and reads `/proc` for parent names and cgroups |
| Read-only `/sys/kernel/btf`, `/sys/kernel/tracing`, `/sys/fs/cgroup` | Struct offsets, tracepoint ids and the node's cgroup tree |
| ClusterRole: `get`, `list`, `watch` on pods | Pod metadata. The watch is filtered by the `NODE_NAME` downward API value |

All other capabilities are dropped, privilege escalation is off and the root filesystem is read-only. `privileged` and `CAP_SYS_ADMIN` are not used. If a runtime's seccomp profile blocks `bpf` or `perf_event_open`, set `security.seccompProfile=Unconfined`; `security.privileged=true` exists only as a last resort. Because of host PID and host paths, the namespace must allow the `privileged` Pod Security Standard level. `CAP_BPF` and `CAP_PERFMON` are still powerful, since they can observe the whole node.

## Build

You need rustup, a C linker and `bpf-linker`.

```sh
rustup toolchain install nightly-2026-12-29 --profile minimal --component rust-src
cargo install bpf-linker --version 0.13.0 --locked   # or a prebuilt release binary
cargo xtask build --release
```

`cargo xtask build` compiles the probes and embeds the object in the agent binary. A plain `cargo build` needs only stable Rust (1.98 or newer) and produces a binary that can replay recordings or load an object with `--ebpf-object`.

## Run

Live mode needs root, Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux`), cgroup v2 and tracefs. CI tests it on x86_64 and arm64.

```sh
sudo ./target/release/kernelwatch

# Only container activity, with a custom watch list
sudo ./target/release/kernelwatch --containers-only --watch-path /etc/shadow --watch-path /srv/secrets/

# Enrich with pods from a cluster, for example kind
sudo KUBECONFIG=$HOME/.kube/config ./target/release/kernelwatch \
  --kube on --node-name kind-control-plane
```

| Flag | Meaning |
| --- | --- |
| `--watch-path PREFIX` | Path prefix to watch. Repeatable, replaces the defaults. Up to 64 prefixes of 64 bytes each |
| `--kube auto\|on\|off` | Pod enrichment. `auto` falls back when no cluster is reachable |
| `--node-name NAME` | Node whose pods to watch. Also read from `NODE_NAME`, defaults to the hostname |
| `--containers-only` | Hide events from host processes |
| `--cgroup-root DIR` | cgroup v2 mount point |
| `--ebpf-object FILE` | Load probes from a file instead of the embedded object |
| `--record FILE` | Save raw events in the replay format |
| `--redact-args` | Replace secret values in command-line arguments with `[REDACTED]` in output |
| `--rules FILE` | YAML detection rules instead of the built-in set |
| `--validate-rules` | Check `--rules` and exit |
| `--enforce` | Apply `block` and `kill` actions through BPF LSM. Off by default |
| `--enforce-dry-run` | Report what enforcement would do without acting |
| `--lsm-list FILE` | File listing active security modules |
| `--output all\|alerts\|events` | What to print. `events` turns detection off |
| `--alert-webhook URL` | POST alerts to a webhook |
| `--webhook-format json\|slack` | Webhook payload format |
| `--metrics-addr ADDR` | Metrics and health endpoint. Default `:9090`, empty disables |
| `--ui-addr ADDR` | Dashboard and API. Default `127.0.0.1:9091` in live mode, off in replay, empty disables |
| `--replay-speed FACTOR` | Pace a dashboard replay relative to recorded time. Default `0`, instant |
| `--replay FILE` | Run a recording through the pipeline without touching the kernel |

Logs go to stderr and respect `RUST_LOG`. The watcher needs `list` and `watch` on pods.

### Replay

```sh
cargo run -p kernelwatch -- --replay examples/replay/sample.ndjson
```

A replay file holds one JSON record per line: `clock`, `cgroup`, `pod`, `pod_deleted` or `event`. Each event is encoded back into the kernel wire format and then goes through the same decoding and enrichment as live traffic. Passing `--watch-path` applies the prefix filter to replayed `open` events.

## Event schema

Captured from a pod in a kind cluster, pretty-printed:

```json
{
  "time": "2026-12-29T13:12:57.957059Z",
  "type": "connect",
  "dst_ip": "10.96.0.1",
  "dst_port": 443,
  "process": {
    "pid": 1884033,
    "tid": 1884033,
    "ppid": 1884022,
    "uid": 100,
    "gid": 101,
    "comm": "curl"
  },
  "workload": {
    "scope": "pod",
    "cgroup_id": 56121,
    "cgroup_path": "/docker/9d3413bc99bf95e077154066c738e3ceb9d6ee2d0177eb68099061b52f108219/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-poda14862cd_2bf5_4a22_ba87_f3e8b1aafd92.slice/cri-containerd-b3edf28cc34b59a3444b86c2d0997ced82ba5d9d649950ba2cd8e2d4bf174cab.scope",
    "container_id": "b3edf28cc34b59a3444b86c2d0997ced82ba5d9d649950ba2cd8e2d4bf174cab",
    "pod_uid": "a14862cd-2bf5-4a22-ba87-f3e8b1aafd92",
    "namespace": "shop",
    "pod": "checkout",
    "container": "checkout"
  }
}
```

| Field | Description |
| --- | --- |
| `time` | RFC 3339 UTC timestamp |
| `type` | `exec`, `connect`, `open`, `cred`, `ptrace`, `module`, `memfd`, `chmod` or `setns` |
| `filename` | `exec` and `open`: path, truncated at 255 bytes |
| `args` | `exec`: up to 16 arguments within 1024 bytes, including `argv[0]`. Omitted when empty, as in older recordings |
| `args_truncated` | `exec`: `true` when arguments were cut off. Omitted otherwise |
| `unlinked_exe` | `exec`: name of the executed file when it has no link on disk, such as `memfd:payload` |
| `dst_ip`, `dst_port` | `connect`: destination address and port |
| `dfd`, `flags` | `open`: directory fd and open flags |
| `syscall`, `old_*`, `new_*`, `to_root` | `cred`: the call, before and after values of `uid`, `euid`, `gid`, `egid` and `caps` (effective set, hex), and whether a non-root uid became 0 |
| `request`, `target_pid`, `target_comm`, `success` | `ptrace`: `attach` or `seize` and the target. `target_comm` is omitted if the target is gone |
| `module`, `taints`, `success` | `module`: module name (empty on failure) and taint flags |
| `name`, `flags`, `fd` | `memfd`: requested name and flags, and the new fd or a negative errno |
| `syscall`, `filename`, `fd`, `mode`, `setuid`, `setgid` | `chmod`: the call (`chmod`, `fchmod`, `fchmodat` or `fchmodat2`), the path (empty for `fchmod`), the fd (`fchmod`) or directory fd, the requested mode in octal, and which of the setuid and setgid bits it sets |
| `fd`, `flags`, `namespaces`, `success`, `errno` | `setns`: the namespace fd, the requested namespace type flags, their names (`any` when flags is 0), whether the call succeeded, and the negative errno of a failed call |
| `process.pid`, `tid`, `ppid` | Process, thread and parent ids in the agent's PID namespace |
| `process.uid`, `gid` | Real user and group ids |
| `process.comm` | Task name, up to 15 bytes |
| `workload.scope` | `host`, `container` or `pod` |
| `workload.cgroup_id` | cgroup v2 id |
| `workload.cgroup_path`, `container_id`, `pod_uid` | Present when known |
| `workload.namespace`, `pod`, `container` | Present for `pod` scope. `container` is omitted until the API reports its id |

## Detection rules

Every enriched event is checked against a set of YAML rules. The built-in set lives in [`kernelwatch/rules/default.yaml`](kernelwatch/rules/default.yaml). `--rules FILE` replaces it.

```sh
cargo run -p kernelwatch -- --replay examples/replay/detections.ndjson --output alerts
kernelwatch --rules my-rules.yaml --validate-rules
sudo kernelwatch --rules my-rules.yaml --output alerts
```

```yaml
dedup_window: 60s          # default for all rules; 0 disables
rules:
  - id: curl-outside-cluster
    description: curl in a pod connected outside the cluster network
    severity: medium       # low | medium | high | critical
    type: connect          # exec | open | connect | cred | ptrace | module | memfd | chmod | setns
    mitre: [T1105]
    dedup_window: 5m
    match:
      all:
        - {field: scope, equals: pod}
        - {field: comm, in: [curl, wget]}
        - {not: {field: dst_ip, cidr: [10.0.0.0/8, 172.16.0.0/12]}}
    except:
      any:
        - {field: namespace, equals: monitoring}
        - {field: pod, glob: "healthcheck-*"}
```

- **Fields:** `comm`, `parent_comm`, `uid`, `namespace`, `pod`, `container`, `scope` (`host`, `container`, `pod`), `cgroup_path` on every type; `filename` on `exec` and `open`; `access` (`read` or `write`, from the open flags) on `open`; `dst_ip` and `dst_port` on `connect`. The other fields are listed below.
- **Operators:** `equals`, `in`, `prefix`, `suffix`, `contains`, `glob`, `regex` and `cidr`. All but `equals` and `in` accept one value or a list. Boolean fields take `equals: true` or `false`. Conditions combine with `all`, `any` and `not`.
- **Missing fields** never match, so `not` around one is true. `parent_comm` comes from processes the agent has already seen; in live mode it also checks `/proc`.
- **Exceptions:** a rule does not fire when its `except` condition matches. `enabled: false` turns a rule off.
- **Validation** happens at load time. Unknown fields, bad CIDRs, bad globs, bad or oversized regexes and operators that do not fit a field are rejected with the rule id.
- **Deduplication:** repeats of the same rule, cgroup, process name and target inside the window are suppressed. The next alert reports how many in `suppressed`.
- **Reload:** the agent rereads `--rules` on `SIGHUP` and checks the file every 2 seconds. An invalid file is logged and the previous rules stay active.
- **Kernel filter:** unless `--watch-path` is given, prefixes from `open` rules are added to the kernel filter. An `open` rule without an `equals`, `in` or `prefix` bound on `filename` only sees paths that are already watched.

| Type | Extra fields |
| --- | --- |
| `exec` | `args` (matches if any argument does), `cmdline` (arguments joined by spaces), `args_truncated`, `unlinked_exe` |
| `cred` | `syscall`, `old_` and `new_` for `uid`, `euid`, `gid`, `egid`, `to_root`, `caps_gained` |
| `ptrace` | `request`, `target_pid`, `target_comm`, `success` |
| `module` | `module`, `success` |
| `memfd` | `name` |
| `chmod` | `syscall`, `filename`, `mode`, `setuid`, `setgid` |
| `setns` | `namespaces` (list), `success` |

`args_contains`, `args_glob` and `args_regex` are shorthand for the same operators on `args`. Regexes use Rust syntax, run in linear time, are compiled at load, and are limited to 1024 bytes of pattern and 1 MiB compiled.

```yaml
  - id: tar-secrets
    description: tar used on the secrets directory
    severity: medium
    type: exec
    match:
      all:
        - {field: comm, equals: tar}
        - {args_glob: '/run/secrets*'}
        - {not: {field: cmdline, regex: '--exclude'}}
```

### Built-in rules

| Rule | Severity | Type | Fires when |
| --- | --- | --- | --- |
| `shell-in-container` | medium | exec | A shell starts in a container (not from another shell, not in `kube-system`) |
| `read-shadow` | high | open | `/etc/shadow` or `/etc/gshadow` is opened in a container, or by a generic file tool on the host |
| `service-account-token-read` | high | open | A shell, interpreter or common file tool opens the service account token |
| `write-below-etc` | medium | open | A file below `/etc` is opened for writing in a container |
| `package-manager-in-container` | medium | exec | `apt`, `apk`, `dnf` and similar run in a container |
| `crypto-mining-port` | high | connect | A container connects to a common mining pool port |
| `api-server-access-from-pod` | high | connect | `kubectl` in a pod connects to an API port, or `curl`/`wget` to 6443 |
| `shell-outbound-connection` | medium | connect | A shell process itself opens a TCP connection |
| `netcat-in-container` | high | exec | `nc`, `ncat` or `socat` starts in a container |
| `namespace-escape-tool` | critical | exec | `nsenter`, `chroot` or `unshare` runs in a container |
| `container-setns` | high | setns | Container process joined a namespace with setns |
| `cloud-metadata-access` | medium | connect | A container connects to the instance metadata address |
| `exec-from-tmp` | medium | exec | A binary runs from `/tmp`, `/var/tmp` or `/dev/shm` in a container |
| `reverse-shell` | critical | exec | Arguments match a reverse shell pattern for bash, `nc`, `socat` or an interpreter |
| `download-pipe-to-shell` | high | exec | A shell command in a container pipes `curl` or `wget` into a shell |
| `base64-payload-exec` | high | exec | A shell command decodes base64 and runs it |
| `container-setuid-root` | high | cred | A non-root container process becomes root |
| `ptrace-in-container` | high | ptrace | A container process tries to attach to another with `ptrace` |
| `kernel-module-load` | high | module | A module load from a container, or from a host process other than `modprobe`, `systemd` and similar |
| `fileless-exec` | critical | exec | A program runs from a memfd or a deleted file |
| `chmod-setuid` | high | exec | `chmod` sets the setuid or setgid bit in a container |
| `setuid-bit-set` | high | chmod | setuid or setgid bit set through a chmod-family syscall inside a container |

[`examples/replay/probes.ndjson`](examples/replay/probes.ndjson) exercises the newer rules.

These rules are starting points. Most rely on the process name, which an attacker can change, and `shell-in-container` also fires for legitimate `kubectl exec` sessions and entrypoint scripts.

Detections that need probes kernelwatch does not have yet: direct `setns` calls, `process_vm_writev`, direct `chmod` syscalls, and log clearing through `unlink` or `truncate`.

### Alert schema

Captured from a pod in a kind cluster, pretty-printed:

```json
{
  "kind": "alert",
  "time": "2026-12-29T13:24:11.737331Z",
  "rule_id": "service-account-token-read",
  "description": "Kubernetes service account token opened by a shell or common tool",
  "severity": "high",
  "mitre": [
    "T1528",
    "T1552.007"
  ],
  "suppressed": 0,
  "action": "alert",
  "blocked": false,
  "event": {
    "time": "2026-12-29T13:24:11.737331Z",
    "type": "open",
    "filename": "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "dfd": -100,
    "flags": 32768,
    "process": {
      "pid": 1907879,
      "tid": 1907879,
      "ppid": 1907873,
      "uid": 100,
      "gid": 101,
      "comm": "cat"
    },
    "workload": {
      "scope": "pod",
      "cgroup_id": 60363,
      "cgroup_path": "/docker/b80a4792a1db289479c02ff3dc1e43d0ff41bbd642a2637255d87849aa7544c1/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod2e601c07_5f22_4d4f_bfa2_c15e26508425.slice/cri-containerd-9fb96c1576a7b9dd289f144810ded64852fbff9e673362da905f167f90760612.scope",
      "container_id": "9fb96c1576a7b9dd289f144810ded64852fbff9e673362da905f167f90760612",
      "pod_uid": "2e601c07-5f22-4d4f-bfa2-c15e26508425",
      "namespace": "shop",
      "pod": "checkout",
      "container": "checkout"
    }
  }
}
```

Alerts share stdout with events and are identified by `"kind": "alert"`. `event` holds the full triggering event. `action` and `blocked` say whether enforcement stopped it.

### Webhook alerts

```sh
export KERNELWATCH_WEBHOOK_URL=https://alerts.example.com/hook   # or --alert-webhook
export KERNELWATCH_WEBHOOK_SECRET=...                            # optional
sudo --preserve-env=KERNELWATCH_WEBHOOK_URL,KERNELWATCH_WEBHOOK_SECRET kernelwatch --webhook-format slack
```

Each alert is sent as one HTTP POST, either as the alert JSON (`json`) or as a Slack incoming-webhook message (`slack`). With a secret set, `X-Kernelwatch-Signature: sha256=<hex>` carries the HMAC-SHA256 of the body. Network errors, timeouts, 408, 429 and 5xx responses are retried up to four attempts in total with exponential backoff. Delivery runs in the background behind a queue of 1024 alerts; when it is full, new alerts are dropped from the webhook and counted, but still reach stdout. Logs show only the scheme and host of the URL.

## Enforcement

Enforcement is off by default. Turn it on with `--enforce` or the chart value `enforcement.enabled=true`, and try `--enforce-dry-run` or `enforcement.dryRun=true` first. Rules then honor `action: block`, which fails the call with `EPERM`, and `action: kill`, which also sends `SIGKILL`.

```yaml
  - id: block-tmp-exec
    description: Execution from /tmp in a pod
    severity: high
    type: exec
    action: block
    match:
      all:
        - {field: scope, equals: pod}
        - {field: filename, prefix: /tmp/}
```

- BPF LSM hooks cover `open` (`file_open`), `exec` (`bprm_check_security`) and `connect` (`socket_connect`). Paths are resolved by the kernel, so symlinks and `..` do not get around a rule.
- The kernel matches exact paths, path prefixes, destination addresses, CIDRs and ports. Workload conditions choose the cgroups. Rules with other conditions stay alert-only and log a warning.
- If `/sys/kernel/security/lsm` lacks `bpf`, the agent logs a warning, sets `kernelwatch_enforcement_state{state="unavailable"}` and keeps alerting.
- Try it without root: `kernelwatch --replay examples/replay/sample.ndjson --rules examples/enforce/rules.yaml --enforce`.

See the [enforcement guide](https://kayd-06.github.io/kernelwatch/enforcement.html) for limits and details.

## Metrics

In live mode the agent serves `/metrics` and `/healthz` on `--metrics-addr` (default `:9090`).

| Metric | Type | Labels |
| --- | --- | --- |
| `kernelwatch_events_total` | counter | `type` |
| `kernelwatch_events_dropped_total` | counter | |
| `kernelwatch_alerts_total` | counter | `rule_id`, `severity` |
| `kernelwatch_webhook_deliveries_total` | counter | `result` (`success`, `failure`) |
| `kernelwatch_webhook_queue_dropped_total` | counter | |
| `kernelwatch_rule_reload_errors_total` | counter | |
| `kernelwatch_rules_loaded` | gauge | |
| `kernelwatch_pods_tracked` | gauge | |
| `kernelwatch_enforcement_state` | gauge | `state` (`off`, `enforce`, `dry_run`, `unavailable`) |
| `kernelwatch_enforcement_entries` | gauge | |
| `kernelwatch_enforcement_decisions_total` | counter | `action` (`block`, `kill`, `would_block`, `would_kill`) |
| `kernelwatch_event_latency_seconds` | histogram | Time from kernel event to processed |
| `kernelwatch_build_info` | gauge | `version`, `arch` |

There are no pod or process labels, so the number of series depends only on the rule set. With `--containers-only`, `events_total` counts only container events. The optional PrometheusRule alerts on dropped events, webhook failures, a full webhook queue and rejected rule reloads.

## Dashboard and terminal UI

### Web dashboard

The agent embeds a read-only dashboard on its own listener, separate from `/metrics`. In live mode open `http://127.0.0.1:9091`. To try it without root:

```sh
cargo run -p kernelwatch -- --replay examples/replay/incident.ndjson --ui-addr 127.0.0.1:9091 --replay-speed 4
```

A replay with `--ui-addr` keeps serving until you stop it. `examples/replay/incident.ndjson` is a synthetic minute of activity on one node.

- **Channels** show event and alert totals with 60-second traces, plus pods, rules and dropped events.
- **Topology** is a 3D view of workloads above the kernel, with processes rising from them and outbound connections arcing to their destinations. Drag to orbit and click a workload to isolate it.
- **Alerts** is a timeline with severity and MITRE ATT&CK chips. Select an alert to read and copy its JSON.
- **Event stream** filters by type, namespace, pod, rule and text.
- **Rules** lists hit counts. Select one to filter the stream.

Press `?` for keyboard shortcuts. `space` holds the feed, `/` searches, `j` and `k` move through alerts.

| Endpoint | Returns |
| --- | --- |
| `GET /api/events` | The last 500 events, each with the rules it triggered |
| `GET /api/alerts` | The last 200 alerts |
| `GET /api/stats` | Counts per type and rule, drops, rules loaded, pods tracked, 60 s of history |
| `GET /api/stream` | Server-sent events named `kernel`, `alert` and `stats` |

The dashboard receives at most 100 events per second. Events that raise an alert are always included, and the totals count everything. Up to 16 clients can stream at once. The dashboard sees all events even with `--output alerts`.

### Terminal UI

```sh
kernelwatch tui                                   # connect to 127.0.0.1:9091
kernelwatch tui --connect 127.0.0.1:19091
kernelwatch tui --replay examples/replay/incident.ndjson
kernelwatch tui --replay examples/replay/incident.ndjson --snapshot 120x32
```

It shows alerts, per-type event rates, the busiest workloads and rule hits. `j`/`k` move, `enter` opens details, `/` filters, `p` pauses and `q` quits. `--snapshot` prints one frame as text.

### Access and safety

The dashboard has no authentication and exposes process names, arguments, paths and destinations. It binds to loopback by default, including inside each pod in the Helm chart, where you reach one node's agent with port-forwarding:

```sh
kubectl -n kernelwatch port-forward daemonset/kernelwatch 9091
```

Set `dashboard.enabled=false` to turn it off. Anyone allowed to port-forward to the pod can read it. Binding to another address logs a warning.

Process names and paths are chosen by the processes being watched. The page inserts them only as text, the API escapes HTML characters in JSON, and the terminal UI strips control characters. Responses carry a strict Content Security Policy with Trusted Types, accept only `GET`, and on loopback reject foreign `Host` headers to block DNS rebinding. Nothing is loaded from outside the binary.

## Performance

Measured on an 8 vCPU KVM guest running Linux 6.12, before argument capture was added. Values are medians of five runs, with the range in parentheses.

| Measurement | Result |
| --- | --- |
| Agent CPU, 1,000 opens/s | 1.3% of one core (1.1–1.3) |
| Agent CPU, 10,000 opens/s | 5.6% (5.1–6.2) |
| Agent CPU, 50,000 opens/s | 20.8% (19.2–23.1) |
| Agent memory (RSS) | about 19 MiB |
| Events dropped, up to 50,000/s | 0 |
| Added latency, unwatched `openat` | 0.27 µs (-0.02–0.32) |
| Added latency, watched `openat` | 1.00 µs (0.40–1.18) |

In a later side-by-side run, argument capture and the newer probes moved CPU at 2,000 execs/s from 3.2% to 3.5% and memory from about 19 to 22 MiB.

[docs/src/benchmarks.md](docs/src/benchmarks.md) has the method, all results and the caveats.

## Limitations

- `open` events record the attempt, with the path exactly as the caller passed it. Relative paths, symlinks and `..` segments are not resolved, and `openat2` is not traced. Treat the prefix filter as a volume control, not a security boundary. Enforced rules use the resolved path instead.
- `connect` events record the attempt, whether or not the handshake completes.
- Arguments are recorded verbatim, so secrets passed on a command line end up in events, alerts and webhooks. `--redact-args` replaces the values of common secret flags and `KEY=value` pairs with `[REDACTED]` in output, but not in `--record` files; see [argument redaction](events.md#argument-redaction). Anything past 16 arguments or 1024 bytes is not seen, and commands typed into an interactive shell are only visible when they start a new process.
- `cred` events cover the listed syscalls and exec. Changes made by `setfsuid`, `prctl` or a kernel exploit are not seen. libc applies `setuid` to every thread, which produces one event per thread.
- If a `ptrace` target inside a nested PID namespace cannot be found, `target_pid` stays in the caller's numbering and `target_comm` is absent.
- `fileless-exec` looks at the binary the kernel loaded. A script stored in a memfd is not flagged, because that binary is the interpreter. `execveat` with `AT_EMPTY_PATH` on an ordinary file is allowed.
- `chmod-setuid` only recognises the `chmod` command. `setuid-bit-set` watches the chmod-family syscalls themselves, but only reports calls that succeed.
- If the agent runs in a nested PID namespace, processes outside that namespace are ignored.

## Testing

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test                 # unit and replay tests, no root needed
cargo xtask test-ebpf      # loads the real probes with sudo
cargo xtask test-ebpf --pidns
hack/check-chart.sh        # helm lint and render checks
node hack/ui-test.mjs target/debug/kernelwatch   # browser test, needs Node 22+ and Chrome
```

The kernel tests are `#[ignore]` by default. CI runs them on every pull request. The enforcement tests are skipped on kernels without BPF LSM unless `KERNELWATCH_REQUIRE_LSM=1` is set, as it is in CI.

## Verifying releases

Images, the Helm chart and release checksums are signed with keyless Cosign by the release workflow.

```sh
ID='^https://github.com/Kayd-06/kernelwatch/\.github/workflows/release\.yml@refs/tags/v.*$'
ISSUER=https://token.actions.githubusercontent.com

cosign verify ghcr.io/kayd-06/kernelwatch:0.2.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify ghcr.io/kayd-06/charts/kernelwatch:0.2.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"

# Release binaries (cosign v2)
cosign verify-blob checksums.txt --signature checksums.txt.sig --certificate checksums.txt.pem \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
sha256sum -c --ignore-missing checksums.txt

# Build provenance and SBOM
gh attestation verify oci://ghcr.io/kayd-06/kernelwatch:0.2.0 --repo Kayd-06/kernelwatch
docker buildx imagetools inspect ghcr.io/kayd-06/kernelwatch:0.2.0 --format '{{ json .SBOM }}'
```

## Roadmap

Done:

- eBPF probes with pod attribution
- YAML detection rules and webhook alerts
- Helm chart, Prometheus metrics and signed releases
- Web dashboard and terminal UI
- Overhead benchmarks and a one-command `kind` demo
- Command-line arguments and probes for privilege changes, `ptrace`, kernel modules and fileless execution
- Opt-in blocking with BPF LSM

Next:

- More probes: `openat2`, `setns` and `chmod`
- Redaction of secrets in captured arguments
- Resolved file paths for ordinary `open` events, as enforcement already uses
- More conditions that can be enforced in the kernel
- A cluster-wide view that combines agents from every node
- Faster rule matching for large rule sets

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md), the [Code of Conduct](CODE_OF_CONDUCT.md) and [MAINTAINERS.md](MAINTAINERS.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0, see [LICENSE](LICENSE). The `kernelwatch-ebpf` and `kernelwatch-common` crates are dual licensed under Apache-2.0 or GPL-2.0-only ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), because the kernel only exposes its tracing helpers to GPL-compatible eBPF programs.
