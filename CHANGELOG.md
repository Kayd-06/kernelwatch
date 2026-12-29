# Changelog

All notable changes to kernelwatch are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
- Overhead benchmarks for the agent, the probes and the rule engine, documented in `docs/benchmarks.md` (#5).
- One-command kind demo in `examples/kind-demo` (#5).
