# Metrics

In live mode the agent serves `/metrics` and `/healthz` on `--metrics-addr` (default `:9090`).

| Metric | Type | Labels |
| --- | --- | --- |
| `kernelwatch_events_total` | counter | `type` (`exec`, `open`, `connect`, `cred`, `ptrace`, `module`, `memfd`, `chmod`, `setns`) |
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
| `kernelwatch_event_latency_seconds` | histogram | |
| `kernelwatch_build_info` | gauge | `version`, `arch` |

There are no pod or process labels, so the number of series depends only on the rule set. With `--containers-only`, `events_total` counts only container events. The optional PrometheusRule alerts on dropped events, webhook failures, a full webhook queue and rejected rule reloads.

- `/healthz` returns 200 once the agent is running and 503 before that.
- `kernelwatch_event_latency_seconds` measures the time from the kernel event until the agent has processed it. Buckets run from 10 µs to 250 ms.
- `kernelwatch_enforcement_state` is 1 for the current state. `kernelwatch_enforcement_decisions_total` counts kernel decisions before deduplication and is refreshed every 2 seconds.
- `kernelwatch_alerts_total` has a series for every active rule, starting at 0.

## Prometheus Operator

```yaml
metrics:
  serviceMonitor: {enabled: true, interval: 30s}
  prometheusRule: {enabled: true}
```

The PrometheusRule defines `KernelwatchEventsDropped`, `KernelwatchWebhookFailing`, `KernelwatchWebhookQueueFull` and `KernelwatchRuleReloadFailed`.

## Example queries

```promql
sum by (type) (rate(kernelwatch_events_total[5m]))
sum by (severity) (increase(kernelwatch_alerts_total[1h]))
histogram_quantile(0.99, sum by (le) (rate(kernelwatch_event_latency_seconds_bucket[5m])))
```
