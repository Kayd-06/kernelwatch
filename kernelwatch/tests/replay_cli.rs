use std::process::Command;

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/replay/sample.ndjson"
);

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .args(["--output", "events"])
        .args(args)
        .output()
        .unwrap()
}

fn events(out: &std::process::Output) -> Vec<serde_json::Value> {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

#[test]
fn replays_sample_file() {
    let evs = events(&run(&["--replay", SAMPLE]));
    assert_eq!(evs.len(), 5);
    assert_eq!(evs[0]["workload"]["scope"], "host");
    assert_eq!(evs[1]["workload"]["scope"], "pod");
    assert_eq!(evs[1]["workload"]["namespace"], "shop");
    assert_eq!(evs[1]["workload"]["container"], "checkout");
    assert_eq!(evs[2]["type"], "open");
    assert_eq!(evs[3]["dst_port"], 3333);
    assert_eq!(evs[4]["dst_ip"], "2001:db8::10");
}

#[test]
fn watch_path_filters_replayed_opens() {
    let evs = events(&run(&["--replay", SAMPLE, "--watch-path", "/etc/shadow"]));
    assert_eq!(evs.len(), 4);
}

#[test]
fn missing_file_fails() {
    assert!(!run(&["--replay", "/nonexistent.ndjson"]).status.success());
}
