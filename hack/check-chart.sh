#!/usr/bin/env bash
# Lints the Helm chart and checks what it renders.
set -euo pipefail
cd "$(dirname "$0")/.."
chart=deploy/helm/kernelwatch

cmp kernelwatch/rules/default.yaml "$chart/files/default-rules.yaml" || {
  echo "copy kernelwatch/rules/default.yaml to $chart/files/default-rules.yaml" >&2
  exit 1
}

all=(--set webhook.enabled=true --set webhook.existingSecret=hook --set webhook.hmacKey=hmac
  --set metrics.serviceMonitor.enabled=true --set metrics.prometheusRule.enabled=true
  -f hack/e2e-values.yaml)

helm lint "$chart" --strict
helm lint "$chart" --strict "${all[@]}"

has() { grep -qF -- "$2" <<<"$1" || { echo "missing: $2" >&2; exit 1; }; }
lacks() { if grep -qF -- "$2" <<<"$1"; then echo "unexpected: $2" >&2; exit 1; fi; }

out=$(helm template kernelwatch "$chart")
has "$out" "kind: DaemonSet"
has "$out" 'verbs: ["get", "list", "watch"]'
has "$out" "fieldPath: spec.nodeName"
has "$out" "- PERFMON"
has "$out" "id: shell-in-container"
lacks "$out" "privileged: true"
lacks "$out" "SYS_ADMIN"
lacks "$out" "kind: ServiceMonitor"
has "$out" "--ui-addr=127.0.0.1:9091"
has "$out" "--watch-policies=true"
has "$out" "kernelwatchpolicies"
has "$out" "leases"
lacks "$out" "--enforce"
lacks "$out" "securityfs"

out=$(helm template kernelwatch "$chart" --set enforcement.enabled=true)
has "$out" "- --enforce"
lacks "$out" "--enforce-dry-run"
has "$out" "--lsm-list=/host/sys/kernel/security/lsm"
has "$out" "- KILL"
lacks "$out" "SYS_ADMIN"
out=$(helm template kernelwatch "$chart" --set policies.enabled=false)
has "$out" "--watch-policies=false"
lacks "$out" "kernelwatchpolicies"
lacks "$out" "kind: Role"

out=$(helm template kernelwatch "$chart" --include-crds)
has "$out" "name: kernelwatchpolicies.kernelwatch.kayd.dev"
has "$out" "name: clusterkernelwatchpolicies.kernelwatch.kayd.dev"

out=$(helm template kernelwatch "$chart" --set enforcement.dryRun=true)
has "$out" "- --enforce-dry-run"

out=$(helm template kernelwatch "$chart" "${all[@]}" --set 'rules.disabledRules={read-shadow}')
has "$out" "kind: ServiceMonitor"
has "$out" "kind: PrometheusRule"
has "$out" "KERNELWATCH_WEBHOOK_SECRET"
has "$out" "id: e2e-custom-rule"
lacks "$out" "id: read-shadow"

out=$(helm template kernelwatch "$chart" --set agent.output=events --set security.privileged=true --set dashboard.enabled=false)
has "$out" "- --ui-addr="
has "$out" "privileged: true"
lacks "$out" "kind: ConfigMap"

if helm template kernelwatch "$chart" --set webhook.enabled=true >/dev/null 2>&1; then
  echo "webhook without a secret should fail" >&2
  exit 1
fi

# Optionally validate the rendered rules with a built agent.
if [ -n "${KERNELWATCH_BIN:-}" ]; then
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  helm template kernelwatch "$chart" "${all[@]}" -s templates/configmap.yaml |
    sed -n '/rules.yaml: |/,$p' | tail -n +2 | sed 's/^    //' >"$tmp"
  "$KERNELWATCH_BIN" --rules "$tmp" --validate-rules
  helm template kernelwatch "$chart" -f examples/kind-demo/enforce-values.yaml -s templates/configmap.yaml |
    sed -n '/rules.yaml: |/,$p' | tail -n +2 | sed 's/^    //' >"$tmp"
  out=$("$KERNELWATCH_BIN" --rules "$tmp" --validate-rules 2>&1)
  lacks "$out" "cannot be enforced"
fi
echo "chart checks passed"
