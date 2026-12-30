//! Evaluates compiled rules against events and suppresses repeats.

use crate::{
    enforce::{Mode, Outcome, Policy},
    event::{Event, EventBody},
    kube::PodIndex,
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
    /// What was done about the operation.
    #[serde(default)]
    pub action: Outcome,
    /// Whether the kernel refused the operation.
    #[serde(default)]
    pub blocked: bool,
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
    rules: [Vec<Rule>; EventType::ALL.len()],
    seen: HashMap<Key, Seen>,
    procs: HashMap<u32, String>,
    proc_fallback: bool,
    pub suppressed_total: u64,
    /// Rules the kernel decides. Userspace leaves them alone.
    policy: Option<Policy>,
    /// Decide kernel rules here, for replay.
    simulate: bool,
    /// Pod index used to look up labels for policy selectors.
    pods: PodIndex,
}

fn target(b: &EventBody) -> String {
    match b {
        EventBody::Exec { filename, .. } | EventBody::Open { filename, .. } => filename.clone(),
        EventBody::Connect { dst_ip, dst_port } => format!("{dst_ip} {dst_port}"),
        EventBody::Memfd { name, .. } => name.clone(),
        other => other.summary(),
    }
}

impl Engine {
    pub fn new(rules: RuleSet) -> Self {
        let mut e = Self {
            rules: Default::default(),
            seen: HashMap::new(),
            procs: HashMap::new(),
            proc_fallback: false,
            suppressed_total: 0,
            policy: None,
            simulate: false,
            pods: PodIndex::default(),
        };
        e.replace(rules);
        e
    }

    /// Look up unknown parents in `/proc`. Only for live mode.
    pub fn with_proc_fallback(mut self) -> Self {
        self.proc_fallback = true;
        self
    }

    /// Attach a PodIndex so rules from label-scoped policies can match pod labels.
    pub fn set_pods(&mut self, pods: PodIndex) {
        self.pods = pods;
    }

    pub fn rule_labels(&self) -> Vec<(String, &'static str)> {
        self.rules
            .iter()
            .flatten()
            .map(|r| (r.id.clone(), r.severity.as_str()))
            .collect()
    }

    pub fn rules(&self) -> impl Iterator<Item = &Rule> {
        self.rules.iter().flatten()
    }

    /// Swaps in new rules. Dedup state for surviving rule ids is kept.
    pub fn replace(&mut self, rules: RuleSet) {
        self.rules.iter_mut().for_each(Vec::clear);
        for r in rules.rules {
            self.rules[r.event_type as usize].push(r);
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

        let t = EventType::of(&event.body) as usize;
        let need_labels = self.rules[t]
            .iter()
            .any(|r| r.policy_scope.selector.is_some());
        let pod_labels = if need_labels {
            event
                .workload
                .pod_uid
                .as_deref()
                .and_then(|u| self.pods.labels(u))
        } else {
            None
        };
        let mut alerts = Vec::new();
        if self.simulate
            && let Some(policy) = &self.policy
        {
            let rules: Vec<&Rule> = self.rules().collect();
            if let Some((id, outcome)) =
                policy.decide_with_labels(&rules, event, pod_labels.as_ref())
            {
                let id = id.to_owned();
                alerts.extend(self.enforced(&id, outcome, event, now_ns));
            }
        }
        let ctx = Ctx {
            event,
            parent_comm: parent.as_deref(),
            pod_labels: pod_labels.as_ref(),
        };
        for i in 0..self.rules[t].len() {
            let r = &self.rules[t][i];
            if self.policy.as_ref().is_some_and(|p| p.enforces(&r.id)) || !r.matches(&ctx) {
                continue;
            }
            alerts.extend(self.admit(i, t, event, now_ns, Outcome::Alert));
        }
        alerts
    }

    /// Hands the rules in `policy` to the kernel. With `simulate`, this
    /// engine models the kernel's decisions instead.
    pub fn set_policy(&mut self, policy: Option<Policy>, simulate: bool) {
        self.policy = policy;
        self.simulate = simulate;
    }

    /// Models enforcement for a replayed stream.
    pub fn simulate(mut self, mode: Mode) -> Self {
        if mode != Mode::Off {
            let p = Policy::compile(self.rules(), mode, false);
            self.set_policy(Some(p), true);
        }
        self
    }

    /// Builds the alert for a decision the kernel took.
    pub fn enforced(
        &mut self,
        id: &str,
        outcome: Outcome,
        event: &Event,
        now_ns: u64,
    ) -> Option<Alert> {
        let t = EventType::of(&event.body) as usize;
        let i = self.rules[t].iter().position(|r| r.id == id)?;
        self.admit(i, t, event, now_ns, outcome)
    }

    fn admit(
        &mut self,
        i: usize,
        t: usize,
        event: &Event,
        now_ns: u64,
        outcome: Outcome,
    ) -> Option<Alert> {
        let r = &self.rules[t][i];
        let p = &event.process;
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
                return None;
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
        Some(Alert {
            kind: "alert".into(),
            time: event.time.clone(),
            rule_id: r.id.clone(),
            description: r.description.clone(),
            severity: r.severity,
            mitre: r.mitre.clone(),
            suppressed,
            action: outcome,
            blocked: outcome.blocked(),
            event: event.clone(),
        })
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
