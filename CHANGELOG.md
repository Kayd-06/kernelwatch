# Changelog

All notable changes to kernelwatch are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.3.0] - 2026-12-31

### Added

- `KernelwatchPolicy` (namespaced, short name `kwp`) and `ClusterKernelwatchPolicy` (cluster-scoped, short name `ckwp`) CRDs in `kernelwatch.kayd.dev/v1alpha1` with OpenAPI and CEL validation, namespace and pod label selector scoping, live watch/merge into the agent, Lease-elected status reporting (`Ready`/`Invalid`, `observedGeneration`, `ruleCount`, `enforcedRuleCount`), and Helm chart integration (`policies.enabled`).

- Probes for `chmod`, `fchmod`, `fchmodat` and `fchmodat2` that report successful calls setting the setuid or setgid bit as `chmod` events, and the `setuid-bit-set` rule (#10).

- A `setns` probe that reports the requested namespace types and whether the call succeeded, and the `container-setns` rule (#12).

- The dashboard shows a channel for cred, ptrace, module and memfd events, with per-type counts and history (#9).

- `kernelwatch tui --connect https://host[:port]` connects to a dashboard over HTTPS (#11).

- `--redact-args` replaces secret values in captured command-line arguments with `[REDACTED]` (#8).

## [0.2.0] - 2026-12-30

### Added

- Opt-in enforcement with BPF LSM hooks on `file_open`, `bprm_check_security` and `socket_connect`.
- `action: alert | block | kill` on rules, `--enforce`, `--enforce-dry-run` and the `enforcement` chart values.
- `action` and `blocked` on alerts, shown in the dashboard and terminal UI.
- `cgroup_path` rule field and enforcement metrics.
- An enforcement part in the kind demo.

### Fixed

- Releases publish only the intended assets. The Docker build record is no longer included.

## [0.1.0] - 2026-12-30

### Added

- eBPF probes for process execution, outbound TCP connections and file opens, with an in-kernel path prefix filter (#1).
- Attribution of events to containers and Kubernetes pods, and NDJSON output (#1).
- Recording and replay of events (#1).
- YAML detection rules with 12 built-in rules, MITRE ATT&CK mappings, deduplication and live reload (#2).
- Webhook alerts in JSON or Slack format, with optional HMAC signing (#2).
- Multi-architecture container image for `linux/amd64` and `linux/arm64` (#3).
- Helm chart that runs the agent as a DaemonSet with `BPF`, `PERFMON` and `SYS_RESOURCE` capabilities (#3).
- Prometheus metrics, a health endpoint, and optional ServiceMonitor and PrometheusRule resources (#3).
- Release workflow with Cosign signatures, SBOMs and build provenance (#3).
- Embedded web dashboard with a 3D topology, alert timeline, event stream and rule table (#4).
- Read-only HTTP API and server-sent event stream (#4).
- `kernelwatch tui` terminal dashboard (#4).
- Overhead benchmarks for the agent, the probes and the rule engine, documented in `docs/src/benchmarks.md` (#5).
- One-command kind demo in `examples/kind-demo` (#5).
- Command-line arguments on exec events, with `args` and `cmdline` rule fields and `contains`, `regex`, `args_contains`, `args_glob` and `args_regex` operators (#6).
- Probes for credential changes, `ptrace` attach, kernel module loads, `memfd_create` and execution of unlinked files (#6).
- Eight built-in rules, including `reverse-shell`, `fileless-exec` and `container-setuid-root`, for 20 in total (#6).
- Three more steps in the kind demo (#6).
- Documentation site, contributing guide, security policy and issue templates (#7).

### Changed

- `shell-outbound-connection` is now medium severity. `reverse-shell` covers known command-line patterns (#6).

[Unreleased]: https://github.com/Kayd-06/kernelwatch/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Kayd-06/kernelwatch/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Kayd-06/kernelwatch/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Kayd-06/kernelwatch/releases/tag/v0.1.0
