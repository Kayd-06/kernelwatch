use kernelwatch::{
    engine::{Alert, Engine},
    replay::replay_with,
    rules::RuleSet,
};
use std::{fs, process::Command};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../examples/replay/");

fn alerts(file: &str) -> Vec<Alert> {
    let data = fs::read(format!("{DIR}{file}")).unwrap();
    let mut engine = Engine::new(RuleSet::builtin());
    let mut out = Vec::new();
    replay_with(&data[..], None, |e, now| {
        out.extend(engine.evaluate(&e, now));
        Ok(())
    })
    .unwrap();
    out
}

fn ids(a: &[Alert]) -> Vec<&str> {
    a.iter().map(|a| a.rule_id.as_str()).collect()
}

#[test]
fn every_builtin_rule_fires_once() {
    let got = alerts("detections.ndjson");
    let want: Vec<String> = RuleSet::builtin().rules.into_iter().map(|r| r.id).collect();
    assert_eq!(ids(&got), want);
    assert!(
        got.iter()
            .all(|a| a.event.workload.namespace.as_deref() == Some("shop"))
    );
}

#[test]
fn sample_recording() {
    assert_eq!(
        ids(&alerts("sample.ndjson")),
        [
            "shell-in-container",
            "service-account-token-read",
            "crypto-mining-port"
        ]
    );
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .env_remove("KERNELWATCH_WEBHOOK_URL")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn cli_custom_rules_and_validation() {
    let path = std::env::temp_dir().join(format!("kw-rules-{}.yaml", std::process::id()));
    let p = path.to_str().unwrap();
    fs::write(&path, "rules:\n- {id: runc-seen, description: d, severity: low, type: exec, match: {field: comm, equals: runc}}\n").unwrap();
    let sample = format!("{DIR}sample.ndjson");
    let out = cli(&["--replay", &sample, "--rules", p, "--output", "alerts"]);
    assert!(out.status.success());
    let got: Vec<Alert> = serde_json::Deserializer::from_slice(&out.stdout)
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(ids(&got), ["runc-seen"]);
    assert!(cli(&["--rules", p, "--validate-rules"]).status.success());

    fs::write(&path, "rules:\n- {id: bad, description: d, severity: low, type: connect, match: {field: dst_ip, cidr: nope}}\n").unwrap();
    let out = cli(&["--rules", p, "--validate-rules"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid CIDR"));
    fs::remove_file(path).unwrap();
}
