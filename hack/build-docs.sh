#!/usr/bin/env bash
# Builds the documentation site into docs/book.
# Needs mdbook 0.5 and mdbook-mermaid 0.17; see hack/install-docs-tools.sh.
set -euo pipefail
cd "$(dirname "$0")/../docs"
# Generates the mermaid scripts, which are not checked in.
mdbook-mermaid install . >/dev/null
mdbook build
