# Contributing to kernelwatch

Thanks for helping. Please read the [Code of Conduct](CODE_OF_CONDUCT.md) first. Report security problems privately as described in [SECURITY.md](SECURITY.md).

## Finding something to work on

Issues labelled [good first issue](https://github.com/Kayd-06/kernelwatch/labels/good%20first%20issue) are a good start. Comment on an issue before you begin so two people don't do the same work. For larger changes, open an issue first to agree on the approach.

## Development setup

You need Linux, rustup, a C compiler and linker, and `bpf-linker`.

```sh
rustup toolchain install stable --component clippy,rustfmt
rustup toolchain install nightly-2026-12-29 --profile minimal --component rust-src
cargo install bpf-linker --version 0.13.0 --locked
cargo xtask build
```

Prebuilt `bpf-linker` binaries are on its [releases page](https://github.com/aya-rs/bpf-linker/releases). The nightly is pinned in `xtask/src/main.rs`. Stable Rust must be 1.98 or newer.

A plain `cargo build` needs only stable Rust. The resulting binary can replay recordings but has no embedded eBPF object. `cargo bench` also replaces the release binary with such a build, so run `cargo xtask build --release` again afterwards.

| Path | Contents |
| --- | --- |
| `kernelwatch-ebpf/` | Probes that run in the kernel |
| `kernelwatch-common/` | Wire layout shared by the probes and the agent |
| `kernelwatch/` | Agent, rule engine, dashboard and TUI |
| `xtask/` | Build helper |
| `deploy/helm/kernelwatch/` | Helm chart |
| `examples/` | Replay recordings and the kind demo |
| `docs/` | mdBook documentation |

## Tests

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked              # unit and replay tests, no root needed
cargo xtask test-ebpf            # real kernel tests, uses sudo
cargo xtask test-ebpf --pidns    # the same inside a nested PID namespace
```

Other checks, depending on what you changed:

```sh
hack/check-chart.sh                              # needs Helm
node hack/ui-test.mjs target/debug/kernelwatch   # needs Node 22+ and Chrome
docker build -t kernelwatch:dev .
hack/e2e-kind.sh kernelwatch:dev                 # needs Docker, kind, kubectl, Helm
hack/build-docs.sh                               # needs mdbook and mdbook-mermaid
```

If a TUI change alters the snapshot on purpose, regenerate it with `UPDATE_SNAPSHOTS=1 cargo test -p kernelwatch tui`.

## Changing probes and rules

- Prefer tracepoints. Every probe must work on x86_64 and arm64. Put architecture-specific syscalls behind a cfg, as `kw_legacy_open` does.
- Resolve kernel struct offsets from BTF and declare hard-coded tracepoint offsets in `kernelwatch/src/probe.rs`.
- Keep the replay format backward compatible.
- After editing `kernelwatch/rules/default.yaml`, copy it to `deploy/helm/kernelwatch/files/default-rules.yaml` and add a replay event that triggers the new rule.
- Give each built-in rule at least one MITRE ATT&CK technique.

## Commits and pull requests

- Branch from `main` and open a pull request. Pull requests are squash-merged.
- Title the pull request in the Conventional Commits style, for example `feat: redact secrets in arguments`, `fix: ...`, `docs: ...`, `test: ...` or `ci: ...`.
- Keep each pull request to one topic, and include tests for behavior changes.
- Update the README, the docs under `docs/src/` and the `[Unreleased]` section of `CHANGELOG.md` when users will notice the change.
- Say what you tested and on which kernel.

## Licensing of contributions

There is no CLA and no sign-off requirement. By contributing you agree that your work is licensed under the terms of the files you change: Apache-2.0, or Apache-2.0 OR GPL-2.0-only for `kernelwatch-ebpf` and `kernelwatch-common`.
