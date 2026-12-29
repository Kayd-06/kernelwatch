# Alert outputs

## Standard output

`--output` selects `all` (events and alerts, the default), `alerts` or `events`. `events` disables detection. The Helm chart defaults to `alerts`.

Captured from a pod in a kind cluster, pretty-printed:

```json
{
  "kind": "alert",
  "time": "2026-12-29T13:24:11.737331Z",
  "rule_id": "service-account-token-read",
  "description": "Kubernetes service account token opened by a shell or common tool",
  "severity": "high",
  "mitre": [
    "T1528",
    "T1552.007"
  ],
  "suppressed": 0,
  "action": "alert",
  "blocked": false,
  "event": {
    "time": "2026-12-29T13:24:11.737331Z",
    "type": "open",
    "filename": "/var/run/secrets/kubernetes.io/serviceaccount/token",
    "dfd": -100,
    "flags": 32768,
    "process": {
      "pid": 1907879,
      "tid": 1907879,
      "ppid": 1907873,
      "uid": 100,
      "gid": 101,
      "comm": "cat"
    },
    "workload": {
      "scope": "pod",
      "cgroup_id": 60363,
      "cgroup_path": "/docker/b80a4792a1db289479c02ff3dc1e43d0ff41bbd642a2637255d87849aa7544c1/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod2e601c07_5f22_4d4f_bfa2_c15e26508425.slice/cri-containerd-9fb96c1576a7b9dd289f144810ded64852fbff9e673362da905f167f90760612.scope",
      "container_id": "9fb96c1576a7b9dd289f144810ded64852fbff9e673362da905f167f90760612",
      "pod_uid": "2e601c07-5f22-4d4f-bfa2-c15e26508425",
      "namespace": "shop",
      "pod": "checkout",
      "container": "checkout"
    }
  }
}
```

Alerts share stdout with events and are identified by `"kind": "alert"`. `event` holds the full triggering event.

| Field | Meaning |
| --- | --- |
| `kind` | Always `alert` |
| `time` | Time of the triggering event |
| `rule_id`, `description`, `severity`, `mitre` | Copied from the rule |
| `suppressed` | Repeats suppressed during the previous window |
| `action` | `alert`, `block`, `kill`, `would_block` or `would_kill`. See [Enforcement](enforcement.md#alerts) |
| `blocked` | `true` when the kernel denied the operation |
| `event` | The full [event](events.md) |

## Webhook

```sh
export KERNELWATCH_WEBHOOK_URL=https://alerts.example.com/hook   # or --alert-webhook
export KERNELWATCH_WEBHOOK_SECRET=...                            # optional
sudo --preserve-env=KERNELWATCH_WEBHOOK_URL,KERNELWATCH_WEBHOOK_SECRET kernelwatch --webhook-format slack
```

Each alert is sent as one HTTP POST, either as the alert JSON (`json`) or as a Slack incoming-webhook message (`slack`). With a secret set, `X-Kernelwatch-Signature: sha256=<hex>` carries the HMAC-SHA256 of the body. Network errors, timeouts, 408, 429 and 5xx responses are retried up to four attempts in total with exponential backoff. Delivery runs in the background behind a queue of 1024 alerts; when it is full, new alerts are dropped from the webhook and counted, but still reach stdout. Logs show only the scheme and host of the URL.

Each attempt times out after 5 seconds. Backoff starts at 500 ms.

## Slack

With `--webhook-format slack` the body is a JSON object with one `text` field:

```text
*[HIGH] read-shadow* (2026-12-29T00:00:01.100000Z)
Password hash file opened in a container, or by a generic file tool on the host
`open /etc/shadow` by `cat` (pid 5010) in `shop/frontend-6c8d9-abcde`
MITRE ATT&amp;CK: T1003.008
```

## Verifying the signature

Compute the HMAC-SHA256 over the raw request body and compare in constant time.

```python
import hashlib
import hmac

def verify(secret: bytes, body: bytes, header: str) -> bool:
    """header is the value of X-Kernelwatch-Signature."""
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected.encode(), header.encode())
```

The signature covers only the body. Use the alert's `time` if you need to reject replays.
