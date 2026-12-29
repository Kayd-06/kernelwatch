#!/usr/bin/env bash
# Installs the pinned mdBook tools into DIR (x86_64 Linux).
set -euo pipefail
dir=$1
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
get() {
  curl -fsSL --retry 3 "$1" -o "$tmp/t.tgz"
  echo "$2  $tmp/t.tgz" | sha256sum -c --quiet
  tar xzf "$tmp/t.tgz" -C "$dir"
}
get https://github.com/rust-lang/mdBook/releases/download/v0.5.4/mdbook-v0.5.4-x86_64-unknown-linux-gnu.tar.gz 3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7
get https://github.com/badboy/mdbook-mermaid/releases/download/v0.17.1/mdbook-mermaid-v0.17.1-x86_64-unknown-linux-gnu.tar.gz 9afcfa5b8463afe606d48595a7ae338564302903e626ea5b6edb8007d29393a5
