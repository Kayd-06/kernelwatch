//! Compiles `block` and `kill` rules into the tables the LSM hooks read.

use crate::{
    event::{Event, EventBody, Scope},
    rules::{Action, EventType, Rule, Target},
};
use kernelwatch_common::*;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr};

/// What the operator asked for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    #[default]
    Off,
    Enforce,
    DryRun,
}

/// What actually happened to the operation behind an alert.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    #[default]
    Alert,
    Block,
    Kill,
    WouldBlock,
    WouldKill,
}

impl Outcome {
    pub const DECISIONS: [Self; 4] = [Self::Block, Self::Kill, Self::WouldBlock, Self::WouldKill];

    pub fn of(mode: Mode, action: Action) -> Self {
        match (mode, action) {
            (Mode::Off, _) | (_, Action::Alert) => Self::Alert,
            (Mode::Enforce, Action::Block) => Self::Block,
            (Mode::Enforce, Action::Kill) => Self::Kill,
            (Mode::DryRun, Action::Block) => Self::WouldBlock,
            (Mode::DryRun, Action::Kill) => Self::WouldKill,
        }
    }

    pub fn from_wire(n: u32) -> Option<Self> {
        Some(match n {
            OUTCOME_BLOCK => Self::Block,
            OUTCOME_KILL => Self::Kill,
            OUTCOME_WOULD_BLOCK => Self::WouldBlock,
            OUTCOME_WOULD_KILL => Self::WouldKill,
            _ => return None,
        })
    }

    pub fn blocked(self) -> bool {
        matches!(self, Self::Block | Self::Kill)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Block => "block",
            Self::Kill => "kill",
            Self::WouldBlock => "would_block",
            Self::WouldKill => "would_kill",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Block => "blocked",
            Self::Kill => "killed",
            Self::WouldBlock => "would block",
            Self::WouldKill => "would kill",
        }
    }
}

/// Whether `bpf` is in the active LSM list. `None` when the list is unreadable.
pub fn lsm_available(list: Option<&str>) -> Option<bool> {
    list.map(|l| l.trim().split(',').any(|m| m == "bpf"))
}

pub const LSM_LIST: &str = "/sys/kernel/security/lsm";

#[derive(Clone, Debug)]
pub struct Entry {
    pub rule_id: String,
    pub action: Action,
    pub target: Target,
}

/// Kernel enforcement tables for one rule set.
#[derive(Clone, Debug, Default)]
pub struct Policy {
    pub config: EnforceConfig,
    pub entries: [Vec<Entry>; 3],
    pub paths: [BTreeMap<String, PathHit>; 2],
    pub nets: BTreeMap<(u32, NetKey), u32>,
    pub ports: BTreeMap<u32, u32>,
    /// Rules that asked for enforcement but stay alert-only, with the reason.
    pub rejected: Vec<(String, String)>,
    /// Entries per hook that depend on the cgroup.
    scoped: [u32; 3],
    containers_only: bool,
}

fn hook_of(t: EventType) -> usize {
    match t {
        EventType::Open => HOOK_OPEN as usize,
        EventType::Exec => HOOK_EXEC as usize,
        _ => HOOK_CONNECT as usize,
    }
}

pub fn net_key(net: &ipnet::IpNet) -> (u32, NetKey) {
    let mut k = NetKey::default();
    match net.network() {
        IpAddr::V4(a) => {
            k.family[0] = 4;
            k.addr[..4].copy_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            k.family[0] = 6;
            k.addr = a.octets();
        }
    }
    (32 + u32::from(net.prefix_len()), k)
}

fn covers(outer: &(u32, NetKey), inner: &(u32, NetKey)) -> bool {
    if outer.0 > inner.0 || outer.1.family != inner.1.family {
        return false;
    }
    let bits = (outer.0 - 32) as usize;
    (0..bits).all(|b| {
        let m = 0x80 >> (b % 8);
        outer.1.addr[b / 8] & m == inner.1.addr[b / 8] & m
    })
}

impl Policy {
    /// With `containers_only`, unscoped rules are limited to containers too.
    pub fn compile<'a>(
        rules: impl IntoIterator<Item = &'a Rule>,
        mode: Mode,
        containers_only: bool,
    ) -> Self {
        let mut p = Self {
            containers_only,
            ..Self::default()
        };
        p.config.mode = match mode {
            Mode::Off => 0,
            Mode::Enforce => 1,
            Mode::DryRun => 2,
        };
        let mut rules: Vec<&Rule> = rules
            .into_iter()
            .filter(|r| r.action != Action::Alert)
            .collect();
        rules.sort_by(|a, b| a.id.cmp(&b.id));
        for r in rules {
            let h = hook_of(r.event_type);
            let targets = match r.kernel_targets() {
                Ok(t) if p.entries[h].len() + t.len() <= MAX_ENFORCE as usize => t,
                Ok(_) => {
                    p.rejected.push((
                        r.id.clone(),
                        format!(
                            "more than {MAX_ENFORCE} entries for {} events",
                            r.event_type.as_str()
                        ),
                    ));
                    continue;
                }
                Err(why) => {
                    p.rejected.push((r.id.clone(), why));
                    continue;
                }
            };
            let scoped = containers_only || r.is_scoped();
            for target in targets {
                let slot = p.entries[h].len();
                let bit = 1u32 << slot;
                if scoped {
                    p.scoped[h] |= bit;
                } else {
                    p.config.everywhere[h] |= bit;
                }
                if r.action == Action::Kill {
                    p.config.kill[h] |= bit;
                }
                match &target {
                    Target::Path { path, exact } => {
                        let hit = p.paths[h].entry(path.clone()).or_default();
                        hit.len = path.len() as u32;
                        if *exact {
                            hit.exact |= bit;
                        } else {
                            hit.prefix |= bit;
                        }
                    }
                    Target::Net { net, port } => {
                        match port {
                            Some(port) => *p.ports.entry(u32::from(*port)).or_default() |= bit,
                            None => p.config.any_port |= bit,
                        }
                        match net {
                            Some(n) => *p.nets.entry(net_key(n)).or_default() |= bit,
                            None => p.config.any_net |= bit,
                        }
                    }
                }
                p.entries[h].push(Entry {
                    rule_id: r.id.clone(),
                    action: r.action,
                    target,
                });
            }
        }
        // The trie returns only the longest match, so each node inherits its ancestors.
        for table in &mut p.paths {
            let own: Vec<(String, u32)> =
                table.iter().map(|(k, v)| (k.clone(), v.prefix)).collect();
            for (k, v) in table.iter_mut() {
                for (a, bits) in &own {
                    if k.starts_with(a.as_str()) {
                        v.prefix |= bits;
                    }
                }
            }
        }
        let own: Vec<_> = p.nets.iter().map(|(k, v)| (*k, *v)).collect();
        for (k, v) in p.nets.iter_mut() {
            for (a, bits) in &own {
                if covers(a, k) {
                    *v |= bits;
                }
            }
        }
        p
    }

    pub fn len(&self) -> usize {
        self.entries.iter().map(Vec::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn has_scoped(&self) -> bool {
        self.scoped != [0; 3]
    }

    pub fn enforces(&self, id: &str) -> bool {
        self.entries.iter().flatten().any(|e| e.rule_id == id)
    }

    pub fn rule_for(&self, hook: u32, slot: u32) -> Option<&str> {
        self.entries
            .get(hook as usize)?
            .get(slot as usize)
            .map(|e| e.rule_id.as_str())
    }

    /// Scoped entries that apply to the workload of `event`.
    pub fn cgroup_mask(&self, rules: &[&Rule], event: &Event) -> [u32; 4] {
        self.cgroup_mask_with_labels(rules, event, None)
    }

    /// Scoped entries that apply to the workload of `event`, using pod labels for policy selectors.
    pub fn cgroup_mask_with_labels(
        &self,
        rules: &[&Rule],
        event: &Event,
        pod_labels: Option<&BTreeMap<String, String>>,
    ) -> [u32; 4] {
        let mut out = [0u32; 4];
        if self.containers_only && event.workload.scope == Scope::Host {
            return out;
        }
        for r in rules {
            if r.action == Action::Alert {
                continue;
            }
            let h = hook_of(r.event_type);
            let mut bits = 0;
            for (i, e) in self.entries[h].iter().enumerate() {
                if e.rule_id == r.id {
                    bits |= 1 << i;
                }
            }
            bits &= self.scoped[h];
            if bits != 0 && r.applies_to_with_labels(event, pod_labels) {
                out[h] |= bits;
            }
        }
        out
    }

    /// Userspace model of the kernel decision, used by replay and tests.
    pub fn decide(&self, rules: &[&Rule], event: &Event) -> Option<(&str, Outcome)> {
        self.decide_with_labels(rules, event, None)
    }

    pub fn decide_with_labels(
        &self,
        rules: &[&Rule],
        event: &Event,
        pod_labels: Option<&BTreeMap<String, String>>,
    ) -> Option<(&str, Outcome)> {
        if self.config.mode == 0 {
            return None;
        }
        let h = match &event.body {
            EventBody::Open { .. } => HOOK_OPEN as usize,
            EventBody::Exec { .. } => HOOK_EXEC as usize,
            EventBody::Connect { .. } => HOOK_CONNECT as usize,
            _ => return None,
        };
        let mut mask = self.config.everywhere[h];
        if self.has_scoped() {
            mask |= self.cgroup_mask_with_labels(rules, event, pod_labels)[h];
        }
        if mask == 0 {
            return None;
        }
        let hit = match &event.body {
            EventBody::Open { filename, .. } | EventBody::Exec { filename, .. } => self.paths[h]
                .iter()
                .filter(|(k, _)| filename.starts_with(k.as_str()))
                .max_by_key(|(k, _)| k.len())
                .map_or(0, |(_, v)| {
                    v.prefix
                        | if v.len as usize == filename.len() {
                            v.exact
                        } else {
                            0
                        }
                }),
            EventBody::Connect { dst_ip, dst_port } => {
                let lookup = |ip: std::net::IpAddr| {
                    let key = net_key(&ipnet::IpNet::from(ip));
                    self.nets
                        .iter()
                        .filter(|(k, _)| covers(k, &key))
                        .max_by_key(|(k, _)| k.0)
                        .map_or(0, |(_, v)| *v)
                };
                let ip = dst_ip.to_canonical();
                let mut m = self.config.any_net | lookup(ip);
                // The kernel sends connections to the unspecified address to loopback.
                if ip.is_unspecified() {
                    m |= lookup(if ip.is_ipv4() {
                        std::net::Ipv4Addr::LOCALHOST.into()
                    } else {
                        std::net::Ipv6Addr::LOCALHOST.into()
                    });
                }
                m & (self.config.any_port
                    | self.ports.get(&u32::from(*dst_port)).copied().unwrap_or(0))
            }
            _ => 0,
        };
        mask &= hit;
        if mask == 0 {
            return None;
        }
        let kill = mask & self.config.kill[h];
        let pick = if kill != 0 { kill } else { mask };
        let e = &self.entries[h][pick.trailing_zeros() as usize];
        let mode = if self.config.mode == 1 {
            Mode::Enforce
        } else {
            Mode::DryRun
        };
        Some((e.rule_id.as_str(), Outcome::of(mode, e.action)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{
        RuleSet,
        tests::{conn, event, exec},
    };

    fn set(body: &str) -> RuleSet {
        RuleSet::parse(&format!("rules:\n{body}")).unwrap()
    }

    fn rule(id: &str, t: &str, action: &str, m: &str) -> String {
        format!(
            "- {{id: {id}, description: d, severity: high, type: {t}, action: {action}, match: {m}}}\n"
        )
    }

    fn decide(rs: &RuleSet, p: &Policy, e: &Event) -> Option<(String, Outcome)> {
        let rules: Vec<&Rule> = rs.rules.iter().collect();
        p.decide(&rules, e).map(|(id, o)| (id.to_owned(), o))
    }

    fn open(f: &str) -> Event {
        event(
            "cat",
            EventBody::Open {
                filename: f.into(),
                dfd: -100,
                flags: 0,
            },
        )
    }

    #[test]
    fn paths_inherit_and_kill_wins() {
        let rs = set(&[
            rule("a", "open", "block", "{field: filename, prefix: /srv/}"),
            rule("b", "open", "kill", "{field: filename, equals: /srv/key}"),
            rule(
                "c",
                "exec",
                "block",
                "{field: filename, in: [/usr/bin/nc, /usr/bin/ncat]}",
            ),
        ]
        .concat());
        let p = Policy::compile(&rs.rules, Mode::Enforce, false);
        assert_eq!(p.len(), 4);
        assert_eq!(
            decide(&rs, &p, &open("/srv/key")),
            Some(("b".into(), Outcome::Kill))
        );
        assert_eq!(
            decide(&rs, &p, &open("/srv/key2")),
            Some(("a".into(), Outcome::Block))
        );
        assert_eq!(decide(&rs, &p, &open("/etc/x")), None);
        assert_eq!(
            decide(&rs, &p, &exec("/usr/bin/ncat")),
            Some(("c".into(), Outcome::Block))
        );
        assert_eq!(decide(&rs, &p, &exec("/usr/bin/nc.openbsd")), None);
        let dry = Policy::compile(&rs.rules, Mode::DryRun, false);
        assert_eq!(
            decide(&rs, &dry, &exec("/usr/bin/nc")),
            Some(("c".into(), Outcome::WouldBlock))
        );
    }

    #[test]
    fn networks_and_ports() {
        let rs = set(&[
            rule(
                "a",
                "connect",
                "block",
                "{all: [{field: dst_ip, cidr: 10.0.0.0/8}, {field: dst_port, equals: 22}]}",
            ),
            rule(
                "b",
                "connect",
                "block",
                "{field: dst_ip, cidr: [10.1.0.0/16, '2001:db8::/32']}",
            ),
            rule("c", "connect", "block", "{field: dst_port, equals: 3333}"),
        ]
        .concat());
        let p = Policy::compile(&rs.rules, Mode::Enforce, false);
        let id = |ip, port| decide(&rs, &p, &conn(ip, port)).map(|d| d.0);
        assert_eq!(id("10.2.0.1", 22).as_deref(), Some("a"));
        assert_eq!(id("::ffff:10.2.0.1", 22).as_deref(), Some("a"));
        assert_eq!(id("10.2.0.1", 80), None);
        assert_eq!(id("10.1.0.1", 22).as_deref(), Some("a"));
        assert_eq!(id("10.1.0.1", 80).as_deref(), Some("b"));
        assert_eq!(id("2001:db8::1", 80).as_deref(), Some("b"));
        assert_eq!(id("192.0.2.1", 3333).as_deref(), Some("c"));

        let rs = set(&rule(
            "lo",
            "connect",
            "block",
            "{field: dst_ip, cidr: [127.0.0.0/8, '::1/128']}",
        ));
        let p = Policy::compile(&rs.rules, Mode::Enforce, false);
        for ip in ["0.0.0.0", "::", "::ffff:0.0.0.0"] {
            assert!(decide(&rs, &p, &conn(ip, 80)).is_some(), "{ip}");
        }
    }

    #[test]
    fn scope_and_rejections() {
        let rs = set(&[
            rule(
                "a",
                "exec",
                "block",
                "{all: [{field: namespace, equals: shop}, {field: filename, prefix: /tmp/}]}",
            ),
            rule(
                "b",
                "exec",
                "block",
                "{all: [{field: namespace, equals: other}, {field: filename, prefix: /opt/}]}",
            ),
            rule("c", "exec", "block", "{args_contains: '-i'}"),
            rule("d", "memfd", "kill", "{field: name, equals: x}"),
            rule("e", "exec", "block", "{field: namespace, equals: shop}"),
            rule("f", "exec", "block", "{field: filename, equals: nc}"),
            rule("g", "exec", "alert", "{field: filename, equals: /bin/ls}"),
        ]
        .concat());
        let p = Policy::compile(&rs.rules, Mode::Enforce, false);
        let rejected: Vec<_> = p.rejected.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(rejected, ["c", "d", "e", "f"]);
        assert!(p.enforces("a") && p.enforces("b") && !p.enforces("g"));
        assert!(decide(&rs, &p, &exec("/tmp/x")).is_some());
        assert!(decide(&rs, &p, &exec("/opt/x")).is_none());

        let rs = set(&rule(
            "a",
            "exec",
            "block",
            "{field: filename, prefix: /tmp/}",
        ));
        let p = Policy::compile(&rs.rules, Mode::Enforce, true);
        let mut host = exec("/tmp/x");
        host.workload.scope = Scope::Host;
        assert!(decide(&rs, &p, &host).is_none());
        assert!(decide(&rs, &p, &exec("/tmp/x")).is_some());
    }

    #[test]
    fn detects_lsm() {
        assert_eq!(lsm_available(Some("capability,bpf\n")), Some(true));
        assert_eq!(lsm_available(Some("capability,apparmor")), Some(false));
        assert_eq!(lsm_available(None), None);
    }
}
