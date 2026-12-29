//! Evaluates compiled rules against events and suppresses repeats.

use crate::{
    event::{Event, EventBody},
    rules::{Ctx, EventType, Rule, RuleSet, Severity},
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

const MAX_DEDUP_KEYS: usize = 16_384;
const MAX_PROCS: usize = 32_768;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alert {
    /// Always `"alert"`.
    pub kind: String,
    pub time: String,
    pub rule_id: String,
    pub description: String,
    pub severity: Severity,
    pub mitre: Vec<String>,
    /// Repeats of this alert suppressed during the previous window.
    pub suppressed: u64,
    pub event: Event,
}

#[derive(Hash, PartialEq, Eq)]
struct Key {
    rule: String,
    cgroup: u64,
    comm: String,
    target: String,
}

struct Seen {
    first_ns: u64,
    window_ns: u64,
    suppressed: u64,
}

pub struct Engine {
    exec: Vec<Rule>,
    open: Vec<Rule>,
    connect: Vec<Rule>,
    seen: HashMap<Key, Seen>,
    procs: HashMap<u32, String>,
    proc_fallback: bool,
    pub suppressed_total: u64,
}

fn target(b: &EventBody) -> String {
    match b {
        EventBody::Exec { filename } | EventBody::Open { filename, .. } => filename.clone(),
        EventBody::Connect { dst_ip, dst_port } => format!("{dst_ip} {dst_port}"),
    }
}

impl Engine {
    pub fn new(rules: RuleSet) -> Self {
        let mut e = Self {
            exec: Vec::new(),
            open: Vec::new(),
            connect: Vec::new(),
            seen: HashMap::new(),
            procs: HashMap::new(),
            proc_fallback: false,
            suppressed_total: 0,
        };
        e.replace(rules);
        e
    }

    /// Look up unknown parents in `/proc`. Only for live mode.
    pub fn with_proc_fallback(mut self) -> Self {
        self.proc_fallback = true;
        self
    }

    pub fn rule_labels(&self) -> Vec<(String, &'static str)> {
        [&self.exec, &self.open, &self.connect]
            .into_iter()
            .flatten()
            .map(|r| (r.id.clone(), r.severity.as_str()))
            .collect()
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        [&self.exec, &self.open, &self.connect]
            .into_iter()
            .flatten()
    }

    /// Swaps in new rules. Dedup state for surviving rule ids is kept.
    pub fn replace(&mut self, rules: RuleSet) {
        self.exec.clear();
        self.open.clear();
        self.connect.clear();
        for r in rules.rules {
            match r.event_type {
                EventType::Exec => self.exec.push(r),
                EventType::Open => self.open.push(r),
                EventType::Connect => self.connect.push(r),
            }
        }
    }

    fn remember(&mut self, pid: u32, comm: &str) {
        if self.procs.len() >= MAX_PROCS {
            self.procs.clear();
        }
        match self.procs.get_mut(&pid) {
            Some(c) if c == comm => {}
            Some(c) => comm.clone_into(c),
            None => {
                self.procs.insert(pid, comm.to_owned());
            }
        }
    }

    /// Returns the alerts `event` triggers. `now_ns` drives deduplication.
    pub fn evaluate(&mut self, event: &Event, now_ns: u64) -> Vec<Alert> {
        let p = &event.process;
        // Resolve the parent before recording, in case a pid was reused.
        let mut parent = self.procs.get(&p.ppid).cloned();
        if parent.is_none() && self.proc_fallback && p.ppid != 0 {
            parent = std::fs::read_to_string(format!("/proc/{}/comm", p.ppid))
                .ok()
                .map(|s| s.trim_end().to_owned());
            if let Some(c) = &parent {
                self.remember(p.ppid, c);
            }
        }
        self.remember(p.pid, &p.comm);

        let rules = match EventType::of(&event.body) {
            EventType::Exec => &self.exec,
            EventType::Open => &self.open,
            EventType::Connect => &self.connect,
        };
        let ctx = Ctx {
            event,
            parent_comm: parent.as_deref(),
        };
        let mut alerts = Vec::new();
        for r in rules {
            if !r.matches(&ctx) {
                continue;
            }
            let window_ns = u64::try_from(r.dedup_window.as_nanos()).unwrap_or(u64::MAX);
            let mut suppressed = 0;
            if window_ns > 0 {
                let key = Key {
                    rule: r.id.clone(),
                    cgroup: event.workload.cgroup_id,
                    comm: p.comm.clone(),
                    target: target(&event.body),
                };
                if let Some(s) = self.seen.get_mut(&key)
                    && now_ns.saturating_sub(s.first_ns) < window_ns
                {
                    s.suppressed += 1;
                    self.suppressed_total += 1;
                    continue;
                }
                if self.seen.len() >= MAX_DEDUP_KEYS {
                    self.seen
                        .retain(|_, s| now_ns.saturating_sub(s.first_ns) < s.window_ns);
                    if self.seen.len() >= MAX_DEDUP_KEYS {
                        self.seen.clear();
                    }
                }
                if let Some(old) = self.seen.insert(
                    key,
                    Seen {
                        first_ns: now_ns,
                        window_ns,
                        suppressed: 0,
                    },
                ) {
                    suppressed = old.suppressed;
                }
            }
            alerts.push(Alert {
                kind: "alert".into(),
                time: event.time.clone(),
                rule_id: r.id.clone(),
                description: r.description.clone(),
                severity: r.severity,
                mitre: r.mitre.clone(),
                suppressed,
                event: event.clone(),
            });
        }
        alerts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::tests::exec;

    const S: u64 = 1_000_000_000;

    fn engine(window: &str) -> Engine {
        Engine::new(RuleSet::parse(&format!(
            "dedup_window: 10s\nrules:\n- {{id: a, description: d, severity: low, type: exec, mitre: [T1059], {window} match: {{field: comm, equals: bash}}}}"
        )).unwrap())
    }

    #[test]
    fn deduplicates_within_window() {
        let mut e = engine("");
        let ev = exec("/bin/bash");
        assert_eq!(e.evaluate(&ev, 0).len(), 1);
        assert!(e.evaluate(&ev, 3 * S).is_empty());
        assert!(e.evaluate(&ev, 9 * S).is_empty());
        // A different target is a different alert.
        assert_eq!(e.evaluate(&exec("/usr/bin/bash"), 9 * S).len(), 1);
        let again = e.evaluate(&ev, 10 * S);
        assert_eq!(again[0].suppressed, 2);
        assert_eq!(e.suppressed_total, 2);
    }

    #[test]
    fn per_rule_window_overrides() {
        let mut e = engine("dedup_window: '0',");
        let ev = exec("/bin/bash");
        assert_eq!(e.evaluate(&ev, 0).len(), 1);
        assert_eq!(e.evaluate(&ev, 0).len(), 1);
    }

    #[test]
    fn alert_shape() {
        let a = engine("").evaluate(&exec("/bin/bash"), 0).remove(0);
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["kind"], "alert");
        assert_eq!(v["rule_id"], "a");
        assert_eq!(v["severity"], "low");
        assert_eq!(v["mitre"][0], "T1059");
        assert_eq!(v["event"]["type"], "exec");
    }

    #[test]
    fn tracks_parent_comm() {
        let mut e = Engine::new(RuleSet::parse(
            "rules:\n- {id: a, description: d, severity: low, type: exec, match: {field: parent_comm, equals: nginx}}",
        ).unwrap());
        let mut parent = exec("/usr/sbin/nginx");
        parent.process.pid = 10;
        parent.process.ppid = 1;
        parent.process.comm = "nginx".into();
        assert!(e.evaluate(&exec("/bin/bash"), 0).is_empty());
        e.evaluate(&parent, 1);
        assert_eq!(e.evaluate(&exec("/bin/bash"), 2).len(), 1);
    }
}
