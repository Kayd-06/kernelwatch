# Kubernetes Policies (CRD)

In Kubernetes, rules can be managed as native custom resources in the `kernelwatch.kayd.dev/v1alpha1` API group instead of editing the Helm ConfigMap. Agents watch policies live and merge them with the base rule set without restarting.

## Custom resources

kernelwatch ships two CRDs in `deploy/helm/kernelwatch/crds/`:

| Kind | Scope | Short name | Applies to |
| --- | --- | --- | --- |
| `KernelwatchPolicy` | Namespaced | `kwp` | Pods in the policy's own namespace (optionally narrowed by `spec.selector`) |
| `ClusterKernelwatchPolicy` | Cluster | `ckwp` | Cluster-wide (or pods matching `spec.selector` in any namespace) |

Rules inside a policy use the same schema as `rules.yaml` (`id`, `description`, `severity`, `type`, `mitre`, `enabled`, `dedup_window`, `match`, `except`, `action`).

To avoid collisions across namespaces or with built-in rules, loaded rule IDs are qualified as:

- `<namespace>/<policy-name>/<rule-id>` for `KernelwatchPolicy`
- `cluster/<policy-name>/<rule-id>` for `ClusterKernelwatchPolicy`

## Namespaced policy example

```yaml
apiVersion: kernelwatch.kayd.dev/v1alpha1
kind: KernelwatchPolicy
metadata:
  name: checkout-guard
  namespace: payments
spec:
  selector:
    matchLabels:
      app: checkout
  dedupWindow: 30s
  rules:
    - id: no-shell-in-checkout
      description: Shell spawned inside checkout pod
      severity: high
      type: exec
      mitre: [T1059.004]
      action: alert
      match:
        field: filename
        in: [/bin/sh, /bin/bash, /bin/dash]
```

When `spec.selector` is omitted, a `KernelwatchPolicy` matches every pod in its namespace. When `spec.selector` is set, both `matchLabels` and `matchExpressions` (`In`, `NotIn`, `Exists`, `DoesNotExist`) are evaluated against the pod's labels.

## Cluster-scoped policy example

```yaml
apiVersion: kernelwatch.kayd.dev/v1alpha1
kind: ClusterKernelwatchPolicy
metadata:
  name: strict-workload-guard
spec:
  selector:
    matchLabels:
      security.kayd.dev/profile: strict
  rules:
    - id: no-curl-download
      description: curl executed in a strict-profile pod
      severity: medium
      type: exec
      mitre: [T1105]
      match:
        field: filename
        suffix: /curl
```

## Validation and status reporting

The CRDs include OpenAPI v3 validation and CEL `x-kubernetes-validations` rules:

- `spec.rules` must be non-empty and rule IDs within a policy must be unique.
- `action: block` and `action: kill` are only accepted for `exec`, `open` and `connect` events.
- `id`, `mitre` and `dedup_window` formats are validated at admission time.

Because `match` and `except` allow recursive condition trees, semantic validation (field names, operator types, regexes) runs in the agent. If a policy fails compilation:

- Its rules are skipped; valid policies and base rules keep running unaffected.
- Its status reports `Ready=False` (`reason: InvalidPolicy`) and `Invalid=True` (`reason: ValidationFailed`) with the exact error message.

Inspect policy status with `kubectl get kwp`:

```sh
kubectl get kwp -A
```

The printer columns display `RULES`, `ENFORCED`, `READY` and `AGE`.

### Single status writer via Lease election

Every DaemonSet pod watches policies and applies rules to its own node's eBPF programs. To prevent N pods from fighting over `.status` patches, agents elect a single status writer using a `coordination.k8s.io/v1` `Lease` (`kernelwatch-policy-status` by default) in the release namespace. Only the current Lease holder patches `/status`; if that pod restarts, another agent takes over after the 15-second lease expires.

## Enforcement gate

A `KernelwatchPolicy` or `ClusterKernelwatchPolicy` cannot enable BPF LSM enforcement on its own. Rules with `action: block` or `action: kill` still honor the global `enforcement.enabled` Helm value (`--enforce` / `--enforce-dry-run`):

- When global enforcement is off, `block`/`kill` rules run as alert-only, `status.enforcedRuleCount` is `0`, and the `Ready` condition reports `reason: EnforcementDisabled`.
- When global enforcement is on, namespaced and label-selected policies are compiled into per-cgroup BPF LSM masks so only matching pods are blocked.

## Helm configuration and CRD generation

Policies are enabled by default in the Helm chart (`policies.enabled: true`). Setting `policies.enabled: false` disables policy watching and omits the CRD and Lease RBAC rules.

The CRD manifests in `deploy/helm/kernelwatch/crds/` are generated directly from the Rust types:

```sh
cargo run -p kernelwatch -- crds --write
```

Unit tests verify that the checked-in manifests match the generated schemas with no drift.
