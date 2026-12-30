# Quick start

## Verify the release

Images, the Helm chart and release checksums are signed with keyless Cosign by the release workflow.

```sh
ID='^https://github.com/Kayd-06/kernelwatch/\.github/workflows/release\.yml@refs/tags/v.*$'
ISSUER=https://token.actions.githubusercontent.com

cosign verify ghcr.io/kayd-06/kernelwatch:0.2.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
cosign verify ghcr.io/kayd-06/charts/kernelwatch:0.2.0 \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"

# Release binaries (cosign v2)
cosign verify-blob checksums.txt --signature checksums.txt.sig --certificate checksums.txt.pem \
  --certificate-identity-regexp "$ID" --certificate-oidc-issuer "$ISSUER"
sha256sum -c --ignore-missing checksums.txt

# Build provenance and SBOM
gh attestation verify oci://ghcr.io/kayd-06/kernelwatch:0.2.0 --repo Kayd-06/kernelwatch
docker buildx imagetools inspect ghcr.io/kayd-06/kernelwatch:0.2.0 --format '{{ json .SBOM }}'
```

## Install with Helm

```sh
kubectl create namespace kernelwatch
kubectl label namespace kernelwatch pod-security.kubernetes.io/enforce=privileged
helm install kernelwatch oci://ghcr.io/kayd-06/charts/kernelwatch \
  --version 0.2.0 --namespace kernelwatch
kubectl -n kernelwatch rollout status daemonset/kernelwatch
kubectl -n kernelwatch logs -f daemonset/kernelwatch
```

The label is needed only where Pod Security Admission is enforced. By default the chart prints alerts from containers and nothing else.

To raise a test alert, start a shell in a throwaway pod:

```sh
kubectl run kw-test --image=busybox --restart=Never --rm -it --command -- sh -c 'sleep 5'
```

## Common chart values

hack/e2e-kind.sh kernelwatch:dev   # creates a kind cluster, installs, checks alerts, cleans up
```

Common values (see [`values.yaml`](deploy/helm/kernelwatch/values.yaml) for all of them):

```yaml
agent:
  output: alerts            # all | alerts | events
rules:
  disabledRules: [shell-in-container]
  customRules:              # added to the defaults; a matching id replaces one
    - id: watch-app-secrets
      description: Application secrets opened
      severity: high
      type: open
      match: {field: filename, prefix: /app/secrets/}
webhook:
  enabled: true
  format: slack
  existingSecret: kernelwatch-webhook   # holds the URL under key "url"
  hmacKey: hmac                         # optional key in the same Secret
metrics:
  serviceMonitor: {enabled: true}
  prometheusRule: {enabled: true}
```

Rules are stored in a ConfigMap. After `helm upgrade` changes them, running agents pick up the change without a restart once the kubelet syncs the volume.

See [values.yaml](https://github.com/Kayd-06/kernelwatch/blob/main/deploy/helm/kernelwatch/values.yaml) for every option.

## Apply a KernelwatchPolicy

The Helm chart installs the `KernelwatchPolicy` and `ClusterKernelwatchPolicy` CRDs automatically. Apply a namespace-scoped policy with `kubectl`:

```sh
kubectl apply -f examples/policies/namespace-policy.yaml
kubectl -n payments get kwp
```

See [Policies (CRD)](policies.md) for scoping, status reporting and enforcement details.

## Try the demo

From a checkout, with Docker, kind, kubectl, Helm and curl installed:

```sh
examples/kind-demo/run.sh
```

Where BPF LSM is active, the demo ends by showing two attempts blocked in a second pod.

## Run on a single host

Download a release archive from [GitHub Releases](https://github.com/Kayd-06/kernelwatch/releases), or build from source.

You need rustup, a C linker and `bpf-linker`.

```sh
rustup toolchain install nightly-2026-12-29 --profile minimal --component rust-src
cargo install bpf-linker --version 0.13.0 --locked   # or a prebuilt release binary
cargo xtask build --release
```

`cargo xtask build` compiles the probes and embeds the object in the agent binary. A plain `cargo build` needs only stable Rust (1.98 or newer) and produces a binary that can replay recordings or load an object with `--ebpf-object`.

Live mode needs root, Linux 5.8 or newer with BTF (`/sys/kernel/btf/vmlinux`), cgroup v2 and tracefs. CI tests it on x86_64 and arm64.

```sh
sudo ./target/release/kernelwatch

# Only container activity, with a custom watch list
sudo ./target/release/kernelwatch --containers-only --watch-path /etc/shadow --watch-path /srv/secrets/

# Enrich with pods from a cluster, for example kind
sudo KUBECONFIG=$HOME/.kube/config ./target/release/kernelwatch \
  --kube on --node-name kind-control-plane
```

| Flag | Meaning |
| --- | --- |
| `--watch-path PREFIX` | Path prefix to watch. Repeatable, replaces the defaults. Up to 64 prefixes of 64 bytes each |
| `--kube auto\|on\|off` | Pod enrichment. `auto` falls back when no cluster is reachable |
| `--node-name NAME` | Node whose pods to watch. Also read from `NODE_NAME`, defaults to the hostname |
| `--containers-only` | Hide events from host processes |
| `--cgroup-root DIR` | cgroup v2 mount point |
| `--ebpf-object FILE` | Load probes from a file instead of the embedded object |
| `--record FILE` | Save raw events in the replay format |
| `--redact-args` | Replace secret values in command-line arguments with `[REDACTED]` in output |
| `--rules FILE` | YAML detection rules instead of the built-in set |
| `--validate-rules` | Check `--rules` and exit |
| `--enforce` | Apply `block` and `kill` actions through BPF LSM. Off by default |
| `--enforce-dry-run` | Report what enforcement would do without acting |
| `--lsm-list FILE` | File listing active security modules |
| `--output all\|alerts\|events` | What to print. `events` turns detection off |
| `--alert-webhook URL` | POST alerts to a webhook |
| `--webhook-format json\|slack` | Webhook payload format |
| `--metrics-addr ADDR` | Metrics and health endpoint. Default `:9090`, empty disables |
| `--ui-addr ADDR` | Dashboard and API. Default `127.0.0.1:9091` in live mode, off in replay, empty disables |
| `--replay-speed FACTOR` | Pace a dashboard replay relative to recorded time. Default `0`, instant |
| `--replay FILE` | Run a recording through the pipeline without touching the kernel |

Logs go to stderr and respect `RUST_LOG`. The watcher needs `list` and `watch` on pods.

## Replay without root

```sh
cargo run -p kernelwatch -- --replay examples/replay/sample.ndjson
```

A replay file holds one JSON record per line: `clock`, `cgroup`, `pod`, `pod_deleted` or `event`. Each event is encoded back into the kernel wire format and then goes through the same decoding and enrichment as live traffic. Passing `--watch-path` applies the prefix filter to replayed `open` events.
