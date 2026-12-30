# Roadmap

## Done

- eBPF probes with pod attribution
- YAML detection rules and webhook alerts
- Helm chart, Prometheus metrics and signed releases
- Web dashboard and terminal UI
- Overhead benchmarks and a one-command `kind` demo
- Command-line arguments and probes for privilege changes, `ptrace`, kernel modules and fileless execution
- Opt-in blocking with BPF LSM

## Next

- More probes: `openat2`, `setns` and `chmod`
- Redaction of secrets in captured arguments
- Resolved file paths for ordinary `open` events, as enforcement already uses
- More conditions that can be enforced in the kernel
- A cluster-wide view that combines agents from every node
- Faster rule matching for large rule sets

Ideas are welcome as [feature requests](https://github.com/Kayd-06/kernelwatch/issues/new/choose).
