# Security model and permissions

## Threat model

- **What is watched.** Processes on a Linux node, mainly inside containers. kernelwatch assumes an attacker may control a process in a container and may choose process names, paths and arguments.
- **What is trusted.** The host kernel, root on the node, the Kubernetes control plane, and anyone who can change the agent's configuration or rules.
- **What it does.** By default it observes and reports. Events are processed after the fact, so an alert does not stop the action. With enforcement enabled, `block` and `kill` rules act inside the kernel, so anyone who can edit rules can deny operations or kill processes.
- **Known gaps.** `open` paths are not resolved outside enforcement, arguments are capped, and several syscalls are not traced. The [limitations](#limitations) list them. These are documented detection limits, not vulnerabilities.
- **Agent exposure.** The agent runs as root with `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE` and sees the whole node. The dashboard has no authentication and listens on loopback by default. `/metrics` listens on all interfaces by default.

## Permissions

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

The dashboard's protections are described under [Access and safety](dashboard.md#access-and-safety).

## Limitations

- `open` events record the attempt, with the path exactly as the caller passed it. Relative paths, symlinks and `..` segments are not resolved, and `openat2` is not traced. Treat the prefix filter as a volume control, not a security boundary. Enforced rules use the resolved path instead; see [enforcement limitations](enforcement.md#limitations).
- `connect` events record the attempt, whether or not the handshake completes.
- Arguments are recorded verbatim, so secrets passed on a command line end up in events, alerts and webhooks. `--redact-args` replaces the values of common secret flags and `KEY=value` pairs with `[REDACTED]` in output, but not in `--record` files; see [argument redaction](events.md#argument-redaction). Anything past 16 arguments or 1024 bytes is not seen, and commands typed into an interactive shell are only visible when they start a new process.
- `cred` events cover the listed syscalls and exec. Changes made by `setfsuid`, `prctl` or a kernel exploit are not seen. libc applies `setuid` to every thread, which produces one event per thread.
- If a `ptrace` target inside a nested PID namespace cannot be found, `target_pid` stays in the caller's numbering and `target_comm` is absent.
- `fileless-exec` looks at the binary the kernel loaded. A script stored in a memfd is not flagged, because that binary is the interpreter. `execveat` with `AT_EMPTY_PATH` on an ordinary file is allowed.
- `chmod-setuid` only recognises the `chmod` command. `setuid-bit-set` watches the chmod-family syscalls themselves, but only reports calls that succeed.
- If the agent runs in a nested PID namespace, processes outside that namespace are ignored.

## Supply chain

Releases are signed with keyless Cosign and carry SBOMs and build provenance. See [Verify the release](quickstart.md#verify-the-release).

Report vulnerabilities as described in [SECURITY.md](https://github.com/Kayd-06/kernelwatch/blob/main/SECURITY.md).
