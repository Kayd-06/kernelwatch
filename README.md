# kernelwatch

kernelwatch is an eBPF runtime security agent for Kubernetes, written in Rust with [Aya](https://github.com/aya-rs/aya) and [kube-rs](https://github.com/kube-rs/kube). It works in the same space as Falco and Tetragon: probes in the kernel observe what processes do, and a userspace agent ties each event to the pod and container it came from.

This first milestone covers the data path. It traces process execution, outbound TCP connections and opens of sensitive files, and writes enriched events as newline-delimited JSON. Detection rules and alerting come next (see the [roadmap](#roadmap)).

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
    end
    subgraph Agent["Userspace (kernelwatch)"]
        DEC["Decode"]
        ENR["Enrich"]
        CG["cgroup index<br/>id to path"]
        PODS["pod index"]
        DEC --> ENR
        CG --> ENR
        PODS --> ENR
    end
    RB --> DEC
    REPLAY["--replay file"] --> DEC
    API["Kubernetes API"] -->|watch pods on node| PODS
    ENR --> OUT["NDJSON on stdout"]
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
| `exec` | `sched:sched_process_exec` | Fires after a successful exec |
| `connect` | `sock:inet_sock_set_state` | TCP transition from `CLOSE` to `SYN_SENT`, IPv4 and IPv6 |
| `open` | `syscalls:sys_enter_openat`, plus `sys_enter_open` on x86_64 | Only paths matching a watched prefix leave the kernel |

The path filter is an LPM trie in the kernel, so an unmatched open costs one map lookup and never reaches userspace. At startup the agent checks each tracepoint layout against tracefs and reads `task_struct` offsets from kernel BTF to find the parent PID.

### Attribution

1. The cgroup id in each event is the inode of a directory in the cgroup v2 tree. The agent keeps an index of those and refreshes it on a miss.
2. The container id and pod uid are parsed from the path. cgroupfs and systemd layouts for containerd, CRI-O and Docker are recognised.
3. A kube-rs watcher follows pods with `spec.nodeName` equal to this node. Events match on container id first and fall back to the pod uid, which covers a container that starts before its status reaches the API server.

Outside Kubernetes the agent logs a warning and keeps running. Events are then marked `host`, or `container` when a container id is present.

## Build

You need rustup, a C linker and `bpf-linker`.

```sh
rustup toolchain install nightly-2026-12-29 --profile minimal --component rust-src
cargo install bpf-linker --version 0.13.0 --locked   # or a prebuilt release binary
cargo xtask build --release
```

`cargo xtask build` compiles the probes and embeds the object in the agent binary. A plain `cargo build` needs only stable Rust (1.98 or newer) and produces a binary that can replay recordings or load an object with `--ebpf-object`.

## Run

Live mode needs root, Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux`), cgroup v2 and tracefs. It has been tested on x86_64.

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
| `type` | `exec`, `connect` or `open` |
| `filename` | `exec` and `open`: path, truncated at 255 bytes |
| `dst_ip`, `dst_port` | `connect`: destination address and port |
| `dfd`, `flags` | `open`: directory fd and open flags |
| `process.pid`, `tid`, `ppid` | Process, thread and parent ids in the agent's PID namespace |
| `process.uid`, `gid` | Real user and group ids |
| `process.comm` | Task name, up to 15 bytes |
| `workload.scope` | `host`, `container` or `pod` |
| `workload.cgroup_id` | cgroup v2 id |
| `workload.cgroup_path`, `container_id`, `pod_uid` | Present when known |
| `workload.namespace`, `pod`, `container` | Present for `pod` scope. `container` is omitted until the API reports its id |

## Limitations

- `open` events record the attempt, with the path exactly as the caller passed it. Relative paths, symlinks and `..` segments are not resolved, and `openat2` is not traced. Treat the prefix filter as a volume control, not a security boundary.
- `connect` events record the attempt, whether or not the handshake completes.
- If the agent runs in a nested PID namespace, processes outside that namespace are ignored.

## Testing

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test                 # unit and replay tests, no root needed
cargo xtask test-ebpf      # loads the real probes with sudo
cargo xtask test-ebpf --pidns
```

The kernel tests are `#[ignore]` by default. CI runs them on every pull request.

## Roadmap

- YAML detection rule engine with webhook alerts
- DaemonSet, Helm chart, Prometheus metrics and a signed release pipeline
- An interactive web dashboard and a terminal UI
- Overhead benchmarks and a one-command `kind` attack demo

## License

Apache-2.0, see [LICENSE](LICENSE). The `kernelwatch-ebpf` and `kernelwatch-common` crates are dual licensed under Apache-2.0 or GPL-2.0-only ([LICENSE-GPL-2.0](LICENSE-GPL-2.0)), because the kernel only exposes its tracing helpers to GPL-compatible eBPF programs.
