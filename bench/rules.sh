#!/usr/bin/env bash
# Runs the criterion rule benchmarks and appends medians to a CSV.
# Usage: bench/rules.sh OUT.csv [RUNS]
set -euo pipefail
cd "$(dirname "$0")/.."
out=$1
runs=${2:-3}
crit="${CARGO_TARGET_DIR:-target}/criterion"
echo "run,benchmark,median_ns,low_ns,high_ns" >"$out"
for run in $(seq 1 "$runs"); do
  rm -rf "$crit/evaluate"
  cargo bench --locked -q -p kernelwatch --bench rules >/dev/null
  python3 - "$crit" "$run" >>"$out" <<'EOF'
import glob, json, sys
for d in sorted(glob.glob(sys.argv[1] + "/evaluate/**/new", recursive=True)):
    name = json.load(open(d + "/benchmark.json"))["full_id"]
    m = json.load(open(d + "/estimates.json"))["median"]
    ci = m["confidence_interval"]
    print(f"{sys.argv[2]},{name},{m['point_estimate']:.1f},{ci['lower_bound']:.1f},{ci['upper_bound']:.1f}")
EOF
done
