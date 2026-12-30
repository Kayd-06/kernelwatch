//! Build helper for kernelwatch. Run `cargo xtask help`.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

const USAGE: &str = "usage: cargo xtask <command>

commands:
  build-ebpf            build the eBPF object into target/ebpf/kernelwatch.o
  build [--release]     build the eBPF object and embed it in the agent binary
  test-ebpf             build the eBPF object and run the privileged kernel tests with sudo
  test-ebpf --pidns     same, inside a fresh PID namespace";

/// Pinned so a new nightly cannot break the eBPF build unannounced.
const NIGHTLY: &str = "nightly-2026-12-29";

type Result<T> = std::result::Result<T, String>;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["build-ebpf"] => build_ebpf().map(|_| ()),
        ["build"] => build(false),
        ["build", "--release"] => build(true),
        ["test-ebpf"] => test_ebpf(""),
        ["test-ebpf", "--pidns"] => test_ebpf(" unshare --pid --fork --mount-proc"),
        ["help"] | ["--help"] | ["-h"] => {
            println!("{USAGE}");
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives in the workspace root")
        .to_path_buf()
}

fn run(cmd: &mut Command) -> Result<()> {
    let status = cmd
        .current_dir(root())
        .status()
        .map_err(|e| format!("failed to run {cmd:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} exited with {status}"))
    }
}

fn build_ebpf() -> Result<PathBuf> {
    let arch = env::var("KERNELWATCH_ARCH").unwrap_or_else(|_| env::consts::ARCH.into());
    let mut flags = String::from("-C debuginfo=2 -C link-arg=--btf -D warnings");
    match arch.as_str() {
        "x86_64" => flags.push_str(" --cfg kw_legacy_open"),
        "aarch64" => {}
        other => return Err(format!("unsupported KERNELWATCH_ARCH {other:?}")),
    }
    let toolchain = env::var("KERNELWATCH_NIGHTLY").unwrap_or_else(|_| NIGHTLY.into());
    let target = if cfg!(target_endian = "big") {
        "bpfeb-unknown-none"
    } else {
        "bpfel-unknown-none"
    };
    let out_dir = root().join("target/ebpf");
    let mut cmd = Command::new("cargo");
    cmd.arg(format!("+{toolchain}"))
        .args(["build", "--release", "-Z", "build-std=core"])
        .args(["--package", "kernelwatch-ebpf", "--target", target])
        .arg("--target-dir")
        .arg(&out_dir)
        // Do not leak the outer stable toolchain or host flags into the BPF build.
        .env_remove("CARGO")
        .env_remove("RUSTC")
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTFLAGS", flags);
    run(&mut cmd)?;

    let built = out_dir.join(target).join("release/kernelwatch-ebpf");
    let object = out_dir.join("kernelwatch.o");
    fs::copy(&built, &object).map_err(|e| format!("copy {}: {e}", built.display()))?;
    eprintln!("eBPF object: {}", object.display());
    Ok(object)
}

fn build(release: bool) -> Result<()> {
    let object = build_ebpf()?;
    let mut cmd = Command::new("cargo");
    cmd.args(["build", "--package", "kernelwatch"])
        .arg("--locked")
        .env("KERNELWATCH_EBPF_OBJECT", object);
    if let Ok(target) = env::var("KERNELWATCH_TARGET") {
        cmd.args(["--target", &target]);
    }
    if release {
        cmd.arg("--release");
    }
    run(&mut cmd)
}

fn test_ebpf(wrap: &str) -> Result<()> {
    // sudo drops the environment, so pass this through the runner.
    let require = if env::var_os("KERNELWATCH_REQUIRE_LSM").is_some() {
        " env KERNELWATCH_REQUIRE_LSM=1"
    } else {
        ""
    };
    let runner = format!("sudo{require}{wrap}");
    let runner = runner.as_str();
    let object = build_ebpf()?;
    let mut cmd = Command::new("cargo");
    cmd.args([
        "test",
        "--package",
        "kernelwatch",
        "--test",
        "kernel",
        "--",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("KERNELWATCH_EBPF_OBJECT", object)
    .env("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", runner)
    .env("CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_RUNNER", runner);
    run(&mut cmd)
}
