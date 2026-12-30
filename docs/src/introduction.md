# kernelwatch

kernelwatch is an eBPF runtime security agent for Kubernetes, written in Rust with [Aya](https://github.com/aya-rs/aya) and [kube-rs](https://github.com/kube-rs/kube). It works in the same space as Falco and Tetragon: probes in the kernel observe what processes do, and a userspace agent ties each event to the pod and container it came from.

It traces process execution with arguments, outbound TCP connections, opens of sensitive files, credential changes, `ptrace`, kernel module loads and fileless execution, checks them against YAML detection rules, and writes events and alerts as newline-delimited JSON. Alerts can also go to a webhook. A built-in web dashboard and a terminal UI show activity as it happens. An optional enforcement mode can deny opens, executions and connections in the kernel.

Full documentation for installing, operating and extending kernelwatch.

- [Quick start](quickstart.md) gets the agent running on a cluster or a single host.
- [Architecture](architecture.md) explains how events travel from the kernel to an alert.
- [Rule language](rules.md) and [Default rules](default-rules.md) cover detection.
- [Enforcement](enforcement.md) explains how to block instead of only alerting.
- [Security model](security.md) lists the permissions the agent needs and what it cannot see.

## Requirements

| | |
| --- | --- |
| Kernel | Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux`) and tracefs |
| Architecture | x86_64 or arm64 |
| cgroups | v2 |
| Kubernetes | 1.25 or newer for the Helm chart. Optional when running on a host |

The source is on [GitHub](https://github.com/Kayd-06/kernelwatch).
