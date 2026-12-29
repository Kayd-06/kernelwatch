use std::{env, fs, path::PathBuf};

/// Embeds the eBPF object named by `KERNELWATCH_EBPF_OBJECT` (set by
/// `cargo xtask build`). Without it the agent still builds and can run in
/// replay mode or load an object given with `--ebpf-object`.
fn main() {
    println!("cargo:rerun-if-env-changed=KERNELWATCH_EBPF_OBJECT");
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("kernelwatch.o");
    match env::var_os("KERNELWATCH_EBPF_OBJECT") {
        Some(src) if !src.is_empty() => {
            println!("cargo:rerun-if-changed={}", PathBuf::from(&src).display());
            fs::copy(&src, &out).expect("copy KERNELWATCH_EBPF_OBJECT");
        }
        _ => fs::write(&out, []).expect("write placeholder object"),
    }
}
