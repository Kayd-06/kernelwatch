#!/usr/bin/env bash
# Builds a static release binary for one architecture and packages it.
# Usage: hack/package.sh <amd64|arm64> <version> [outdir]
set -euo pipefail
cd "$(dirname "$0")/.."
arch=$1
version=$2
out=$(realpath -m "${3:-dist}")
case "$arch" in
  amd64) cpu=x86_64 ;;
  arm64) cpu=aarch64 ;;
  *) echo "unsupported arch $arch" >&2; exit 1 ;;
esac
target="$cpu-unknown-linux-musl"
rustup target add "$target"
upper=$(tr 'a-z-' 'A-Z_' <<<"$target")
export "CARGO_TARGET_${upper}_LINKER=$cpu-linux-gnu-gcc"
export "CC_${target//-/_}=$cpu-linux-gnu-gcc"
export "AR_${target//-/_}=$cpu-linux-gnu-ar"
KERNELWATCH_ARCH=$cpu KERNELWATCH_TARGET=$target cargo xtask build --release

name="kernelwatch_${version}_linux_${arch}"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/$name" "$out"
install -m 0755 "${CARGO_TARGET_DIR:-target}/$target/release/kernelwatch" "$stage/$name/kernelwatch"
cp LICENSE LICENSE-GPL-2.0 README.md "$stage/$name/"
cp kernelwatch/rules/default.yaml "$stage/$name/default-rules.yaml"
tar -C "$stage" -czf "$out/$name.tar.gz" "$name"
echo "$out/$name.tar.gz"
