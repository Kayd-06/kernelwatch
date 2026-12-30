# Architecture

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

## Probes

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

## Attribution

1. The cgroup id in each event is the inode of a directory in the cgroup v2 tree. The agent keeps an index of those and refreshes it on a miss.
2. The container id and pod uid are parsed from the path. cgroupfs and systemd layouts for containerd, CRI-O and Docker are recognised.
3. A kube-rs watcher follows pods with `spec.nodeName` equal to this node. Events match on container id first and fall back to the pod uid, which covers a container that starts before its status reaches the API server.

Outside Kubernetes the agent logs a warning and keeps running. Events are then marked `host`, or `container` when a container id is present.

## Data flow

```mermaid
sequenceDiagram
    participant P as Process
    participant K as eBPF probe
    participant A as Agent
    participant O as Outputs
    P->>K: syscall or tracepoint
    K->>K: filter and fill event
    K->>A: ring buffer record
    A->>A: decode, resolve cgroup and pod
    A->>A: evaluate rules, deduplicate
    A->>O: stdout, webhook, metrics, dashboard
```

The ring buffer holds 4 MiB. When it is full the probes drop events and count them in `kernelwatch_events_dropped_total`.

## Enforcement

With `--enforce`, three BPF LSM programs share the ring buffer with the tracepoints. They decide from tables the agent writes into kernel maps. See [Enforcement](enforcement.md).
