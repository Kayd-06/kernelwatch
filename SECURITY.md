# Security policy

## Supported versions

Security fixes go into the latest release. Before 1.0, older releases are not patched.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Do not open a public issue. Use [GitHub private vulnerability reporting](https://github.com/Kayd-06/kernelwatch/security/advisories/new) to file a report that only the maintainers can see.

Include the affected version, the kernel version, steps to reproduce and the impact. We will acknowledge the report, work on a fix with you, and publish an advisory once a fix is available.

## Threat model

- **What is watched.** Processes on a Linux node, mainly inside containers. kernelwatch assumes an attacker may control a process in a container and may choose process names, paths and arguments.
- **What is trusted.** The host kernel, root on the node, the Kubernetes control plane, and anyone who can change the agent's configuration or rules.
- **What it does.** By default it observes and reports. Events are processed after the fact, so an alert does not stop the action. With enforcement enabled, `block` and `kill` rules act inside the kernel, so anyone who can edit rules can deny operations or kill processes.
- **Known gaps.** `open` paths are not resolved outside enforcement, arguments are capped, and several syscalls are not traced. The [limitations](https://kayd-06.github.io/kernelwatch/security.html#limitations) list them. These are documented detection limits, not vulnerabilities.
- **Agent exposure.** The agent runs as root with `CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE` and sees the whole node. The dashboard has no authentication and listens on loopback by default. `/metrics` listens on all interfaces by default.

## In scope

- Event data that executes code, injects markup or terminal escapes, or crashes the agent.
- A way for an unprivileged process to crash or hang the agent or the kernel through the probes.
- Leaks of the webhook URL or signing secret.
- Bypasses of the dashboard's read-only or `Host` header checks.
- Tampering with the release pipeline or its signatures.
