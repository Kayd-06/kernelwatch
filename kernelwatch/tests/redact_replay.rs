//! `--redact-args` hides secrets in output while rules still see them.

use std::process::Command;

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/replay/secrets.ndjson"
);

fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn without_the_flag_arguments_are_verbatim() {
    let out = run(&["--replay", FILE]);
    assert!(out.contains("hunter2"));
    assert!(out.contains("abc123"));
}

#[test]
fn redacts_events_and_alerts_but_rules_still_match() {
    let out = run(&["--replay", FILE, "--redact-args"]);
    for secret in ["hunter2", "abc123", "s3cr3t", "AKIA123", "DB_PASSWORD=pw"] {
        assert!(!out.contains(secret), "{secret} leaked:\n{out}");
    }
    assert!(out.contains("--password=[REDACTED]"));
    assert!(out.contains("\"--token\",\"[REDACTED]\""));
    assert!(out.contains("\"--secret\",\"[REDACTED]\""));
    assert!(out.contains("--api-key=[REDACTED]"));
    assert!(out.contains("DB_PASSWORD=[REDACTED]"));
    // The reverse-shell rule matches on arguments, and still fires.
    assert!(out.contains("\"rule_id\":\"reverse-shell\""), "{out}");
    let alert = out
        .lines()
        .find(|l| l.contains("\"rule_id\":\"reverse-shell\""))
        .unwrap();
    assert!(alert.contains("[REDACTED]") && !alert.contains("hunter2"));
}

#[test]
fn tui_replay_redacts_too() {
    let plain = run(&["tui", "--replay", FILE, "--snapshot", "200x40"]);
    assert!(plain.contains("hunter2"), "{plain}");
    let hidden = run(&[
        "tui",
        "--replay",
        FILE,
        "--snapshot",
        "200x40",
        "--redact-args",
    ]);
    assert!(!hidden.contains("hunter2"), "{hidden}");
    assert!(hidden.contains("[REDACTED]"), "{hidden}");
}
