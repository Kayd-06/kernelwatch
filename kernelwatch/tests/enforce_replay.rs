use kernelwatch::{
    enforce::{Mode, Outcome},
    engine::{Alert, Engine},
    replay::replay_with,
    rules::RuleSet,
};
use std::{fs, path::Path, process::Command};

const SAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/replay/sample.ndjson"
);
const RULES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/enforce/rules.yaml"
);

fn run(mode: Mode, input: &str) -> Vec<Alert> {
    let mut e = Engine::new(RuleSet::load(Path::new(RULES)).unwrap()).simulate(mode);
    let mut out = Vec::new();
    replay_with(input.as_bytes(), None, |ev, now| {
        out.extend(e.evaluate(&ev, now));
        Ok(())
    })
    .unwrap();
    out
}

fn summary(a: &[Alert]) -> Vec<(&str, Outcome, bool)> {
    a.iter()
        .map(|a| (a.rule_id.as_str(), a.action, a.blocked))
        .collect()
}

#[test]
fn modes_change_the_outcome() {
    let s = fs::read_to_string(SAMPLE).unwrap();
    use Outcome::*;
    assert_eq!(
        summary(&run(Mode::Off, &s)),
        [
            ("shell-stays-alert", Alert, false),
            ("block-token-read", Alert, false),
            ("kill-miner-connect", Alert, false)
        ]
    );
    assert_eq!(
        summary(&run(Mode::Enforce, &s)),
        [
            ("shell-stays-alert", Alert, false),
            ("block-token-read", Block, true),
            ("kill-miner-connect", Kill, true)
        ]
    );
    assert_eq!(
        summary(&run(Mode::DryRun, &s)),
        [
            ("shell-stays-alert", Alert, false),
            ("block-token-read", WouldBlock, false),
            ("kill-miner-connect", WouldKill, false)
        ]
    );
}

#[test]
fn scope_is_respected() {
    let s = fs::read_to_string(SAMPLE).unwrap();
    let other = s.replace("\"namespace\":\"shop\"", "\"namespace\":\"other\"");
    let got = run(Mode::Enforce, &other);
    assert!(got.iter().all(|a| a.rule_id != "block-token-read"));
    let host = s.replace("/usr/bin/runc", "/tmp/runc");
    assert!(
        run(Mode::Enforce, &host)
            .iter()
            .all(|a| a.rule_id != "block-tmp-exec")
    );
    let pod = s.replace("/bin/sh", "/tmp/x");
    assert_eq!(
        summary(&run(Mode::Enforce, &pod))[0],
        ("block-tmp-exec", Outcome::Block, true)
    );
}

fn cli(args: &[&str]) -> (String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .args(args)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "{err}");
    (String::from_utf8_lossy(&o.stdout).into_owned(), err)
}

#[test]
fn cli_flags() {
    let (out, err) = cli(&[
        "--replay",
        SAMPLE,
        "--rules",
        RULES,
        "--output",
        "alerts",
        "--enforce",
    ]);
    assert!(
        out.contains("\"action\":\"block\",\"blocked\":true"),
        "{out}"
    );
    assert!(err.contains("keeping alert-only"), "{err}");
    let (out, err) = cli(&[
        "--replay",
        SAMPLE,
        "--rules",
        RULES,
        "--output",
        "alerts",
        "--enforce-dry-run",
    ]);
    assert!(
        out.contains("\"action\":\"would_block\",\"blocked\":false"),
        "{out}"
    );
    assert!(err.contains("would block"), "{err}");
    let (out, _) = cli(&["--replay", SAMPLE, "--rules", RULES, "--output", "alerts"]);
    assert!(!out.contains("\"blocked\":true"));
    let (_, err) = cli(&["--rules", RULES, "--validate-rules"]);
    assert!(err.contains("shell-stays-alert"), "{err}");
    let (out, _) = cli(&[
        "tui",
        "--replay",
        SAMPLE,
        "--rules",
        RULES,
        "--enforce",
        "--snapshot",
        "120x30",
    ]);
    assert!(
        out.contains("[BLOCKED]") && out.contains("[KILLED]"),
        "{out}"
    );
}
