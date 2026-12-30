# Dashboard and TUI

## Web dashboard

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

## Terminal UI

```sh
kernelwatch tui                                   # connect to 127.0.0.1:9091
kernelwatch tui --connect 127.0.0.1:19091
kernelwatch tui --connect https://kernelwatch.example.com   # through a TLS reverse proxy
kernelwatch tui --replay examples/replay/incident.ndjson
kernelwatch tui --replay examples/replay/incident.ndjson --snapshot 120x32
```

It shows alerts, per-type event rates, the busiest workloads and rule hits. `j`/`k` move, `enter` opens details, `/` filters, `p` pauses and `q` quits. `--snapshot` prints one frame as text.

## Enforcement markers

Alerts from [enforcement](enforcement.md) are tagged `blocked`, `killed`, `would block` or `would kill` in both interfaces, and the detail view shows the action and whether the call was blocked. The dashboard's rule list marks rules that ask for `block` or `kill`. `kernelwatch tui --replay FILE --rules FILE --enforce` previews enforcement from a recording.

## Access and safety

The dashboard has no authentication and exposes process names, arguments, paths and destinations. It binds to loopback by default, including inside each pod in the Helm chart, where you reach one node's agent with port-forwarding:

```sh
kubectl -n kernelwatch port-forward daemonset/kernelwatch 9091
```

Set `dashboard.enabled=false` to turn it off. Anyone allowed to port-forward to the pod can read it. Binding to another address logs a warning.

Process names and paths are chosen by the processes being watched. The page inserts them only as text, the API escapes HTML characters in JSON, and the terminal UI strips control characters. Responses carry a strict Content Security Policy with Trusted Types, accept only `GET`, and on loopback reject foreign `Host` headers to block DNS rebinding. Nothing is loaded from outside the binary.

## Notes

- The rate charts cover `exec`, `open`, `connect`, alerts and **other**. The other channel totals `cred`, `ptrace`, `module` and `memfd` events and shows each type's count below its 60-second trace. Hovering or focusing one of those counts overlays that type's own trace; clicking it filters the event stream to that type, and clicking it again clears the filter. Clicking a channel filters the stream to that channel's type.
- Each `history` entry in `/api/stats` is `[exec, open, connect, alerts, other, cred, ptrace, module, memfd]`. The first four values keep their earlier meaning. `/api/stats` also reports `events.cred`, `events.ptrace`, `events.module` and `events.memfd` next to `events.other`.
- The TUI connects over plain HTTP to a `host:port` or `http://host[:port]` address. `--connect https://host[:port]` uses HTTPS, for example through a TLS reverse proxy, and checks the certificate against the system roots (or the roots in `SSL_CERT_FILE`/`SSL_CERT_DIR`). There is no option to skip certificate verification.
- If the default port is taken, the agent logs a warning and runs without the dashboard.
