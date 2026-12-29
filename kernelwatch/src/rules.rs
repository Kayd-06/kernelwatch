//! YAML detection rules: parsing, validation and compilation.

use crate::event::{Event, EventBody, Scope};
use globset::{GlobBuilder, GlobMatcher};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::HashSet, net::IpAddr, path::Path, time::Duration};

pub const DEFAULT_RULES: &str = include_str!("../rules/default.yaml");
pub const DEFAULT_DEDUP: Duration = Duration::from_secs(60);

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("cannot read rules: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid rule file: {0}")]
    Parse(String),
    #[error("rule {id:?}: {msg}")]
    Rule { id: String, msg: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Exec,
    Open,
    Connect,
}

impl EventType {
    pub fn of(body: &EventBody) -> Self {
        match body {
            EventBody::Exec { .. } => Self::Exec,
            EventBody::Open { .. } => Self::Open,
            EventBody::Connect { .. } => Self::Connect,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    dedup_window: Option<String>,
    rules: Vec<RawRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRule {
    id: String,
    description: String,
    severity: Severity,
    #[serde(rename = "type")]
    event_type: EventType,
    #[serde(default)]
    mitre: Vec<String>,
    #[serde(default = "yes")]
    enabled: bool,
    dedup_window: Option<String>,
    #[serde(rename = "match")]
    matcher: Value,
    except: Option<Value>,
}

fn yes() -> bool {
    true
}

/// An event plus context the engine derives for it.
pub struct Ctx<'a> {
    pub event: &'a Event,
    pub parent_comm: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Comm,
    ParentComm,
    Filename,
    Uid,
    DstIp,
    DstPort,
    Access,
    Namespace,
    Pod,
    Container,
    Scope,
}

#[derive(PartialEq, Eq)]
enum Ty {
    Str,
    Int(u32),
    Ip,
}

enum Val<'a> {
    Str(&'a str),
    Int(u32),
    Ip(IpAddr),
}

const FIELDS: &[(&str, Field)] = &[
    ("comm", Field::Comm),
    ("parent_comm", Field::ParentComm),
    ("filename", Field::Filename),
    ("uid", Field::Uid),
    ("dst_ip", Field::DstIp),
    ("dst_port", Field::DstPort),
    ("access", Field::Access),
    ("namespace", Field::Namespace),
    ("pod", Field::Pod),
    ("container", Field::Container),
    ("scope", Field::Scope),
];

impl Field {
    fn parse(name: &str) -> Result<Self, String> {
        FIELDS
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, f)| *f)
            .ok_or_else(|| {
                let known: Vec<_> = FIELDS.iter().map(|(n, _)| *n).collect();
                format!(
                    "unknown field {name:?} (known fields: {})",
                    known.join(", ")
                )
            })
    }

    fn ty(self) -> Ty {
        match self {
            Self::Uid => Ty::Int(u32::MAX),
            Self::DstPort => Ty::Int(u16::MAX.into()),
            Self::DstIp => Ty::Ip,
            _ => Ty::Str,
        }
    }

    fn applies(self, t: EventType) -> bool {
        match self {
            Self::Filename => t != EventType::Connect,
            Self::Access => t == EventType::Open,
            Self::DstIp | Self::DstPort => t == EventType::Connect,
            _ => true,
        }
    }

    fn allowed(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Scope => Some(&["host", "container", "pod"]),
            Self::Access => Some(&["read", "write"]),
            _ => None,
        }
    }

    fn get<'a>(self, c: &Ctx<'a>) -> Option<Val<'a>> {
        let (p, w, b) = (&c.event.process, &c.event.workload, &c.event.body);
        Some(match self {
            Self::Comm => Val::Str(&p.comm),
            Self::ParentComm => Val::Str(c.parent_comm?),
            Self::Uid => Val::Int(p.uid),
            Self::Namespace => Val::Str(w.namespace.as_deref()?),
            Self::Pod => Val::Str(w.pod.as_deref()?),
            Self::Container => Val::Str(w.container.as_deref()?),
            Self::Scope => Val::Str(match w.scope {
                Scope::Host => "host",
                Scope::Container => "container",
                Scope::Pod => "pod",
            }),
            Self::Filename => match b {
                EventBody::Exec { filename } | EventBody::Open { filename, .. } => {
                    Val::Str(filename)
                }
                _ => return None,
            },
            Self::Access => match b {
                // O_WRONLY, O_RDWR, O_CREAT or O_TRUNC.
                EventBody::Open { flags, .. } => Val::Str(if flags & (0o3 | 0o100 | 0o1000) != 0 {
                    "write"
                } else {
                    "read"
                }),
                _ => return None,
            },
            Self::DstIp => match b {
                EventBody::Connect { dst_ip, .. } => Val::Ip(dst_ip.to_canonical()),
                _ => return None,
            },
            Self::DstPort => match b {
                EventBody::Connect { dst_port, .. } => Val::Int((*dst_port).into()),
                _ => return None,
            },
        })
    }
}

#[derive(Debug)]
enum Op {
    EqStr(String),
    InStr(HashSet<String>),
    Prefix(Vec<String>),
    Suffix(Vec<String>),
    Glob(Vec<GlobMatcher>),
    EqInt(u32),
    InInt(HashSet<u32>),
    EqIp(IpAddr),
    InIp(HashSet<IpAddr>),
    Cidr(Vec<IpNet>),
}

#[derive(Debug)]
enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Leaf(Field, Op),
}

impl Cond {
    fn eval(&self, c: &Ctx) -> bool {
        match self {
            Self::All(v) => v.iter().all(|x| x.eval(c)),
            Self::Any(v) => v.iter().any(|x| x.eval(c)),
            Self::Not(x) => !x.eval(c),
            Self::Leaf(f, op) => match (f.get(c), op) {
                (Some(Val::Str(s)), Op::EqStr(v)) => s == v,
                (Some(Val::Str(s)), Op::InStr(v)) => v.contains(s),
                (Some(Val::Str(s)), Op::Prefix(v)) => v.iter().any(|p| s.starts_with(p.as_str())),
                (Some(Val::Str(s)), Op::Suffix(v)) => v.iter().any(|p| s.ends_with(p.as_str())),
                (Some(Val::Str(s)), Op::Glob(v)) => v.iter().any(|g| g.is_match(s)),
                (Some(Val::Int(n)), Op::EqInt(v)) => n == *v,
                (Some(Val::Int(n)), Op::InInt(v)) => v.contains(&n),
                (Some(Val::Ip(a)), Op::EqIp(v)) => a == *v,
                (Some(Val::Ip(a)), Op::InIp(v)) => v.contains(&a),
                (Some(Val::Ip(a)), Op::Cidr(v)) => v.iter().any(|n| n.contains(&a)),
                // A missing field never matches.
                _ => false,
            },
        }
    }

    /// Path prefixes that cover every path this condition can match,
    /// or `None` when it is not bounded by a prefix.
    fn prefixes(&self) -> Option<Vec<String>> {
        match self {
            Self::All(v) => v.iter().find_map(Self::prefixes),
            Self::Any(v) => {
                let mut out = Vec::new();
                for x in v {
                    out.extend(x.prefixes()?);
                }
                Some(out)
            }
            Self::Not(_) => None,
            Self::Leaf(Field::Filename, Op::EqStr(s)) => Some(vec![s.clone()]),
            Self::Leaf(Field::Filename, Op::InStr(s)) => Some(s.iter().cloned().collect()),
            Self::Leaf(Field::Filename, Op::Prefix(s)) => Some(s.clone()),
            Self::Leaf(..) => None,
        }
    }
}

fn list(v: &Value) -> Result<Vec<&Value>, String> {
    let items: Vec<&Value> = match v {
        Value::Array(a) => a.iter().collect(),
        other => vec![other],
    };
    if items.is_empty() {
        return Err("empty list".into());
    }
    Ok(items)
}

fn string(name: &str, f: Field, v: &Value) -> Result<String, String> {
    let s = v
        .as_str()
        .ok_or_else(|| format!("{name} expects a string, got {v}"))?;
    if s.is_empty() {
        return Err(format!("{name}: empty value"));
    }
    if let Some(allowed) = f.allowed()
        && !allowed.contains(&s)
    {
        return Err(format!(
            "{name}: {s:?} is not one of {}",
            allowed.join(", ")
        ));
    }
    Ok(s.to_owned())
}

fn int(name: &str, max: u32, v: &Value) -> Result<u32, String> {
    v.as_u64()
        .filter(|n| *n <= u64::from(max))
        .map(|n| n as u32)
        .ok_or_else(|| format!("{name} expects an integer from 0 to {max}, got {v}"))
}

fn ip(v: &Value) -> Result<IpAddr, String> {
    v.as_str()
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|a| a.to_canonical())
        .ok_or_else(|| format!("invalid IP address {v}"))
}

fn compile_op(name: &str, f: Field, op: &str, v: &Value) -> Result<Op, String> {
    let many = |conv: &dyn Fn(&Value) -> Result<String, String>| -> Result<Vec<String>, String> {
        list(v)?.into_iter().map(conv).collect()
    };
    if op == "in" && !v.is_array() {
        return Err(format!("{name}: `in` expects a list"));
    }
    match (op, f.ty()) {
        ("equals", Ty::Str) => Ok(Op::EqStr(string(name, f, v)?)),
        ("equals", Ty::Int(m)) => Ok(Op::EqInt(int(name, m, v)?)),
        ("equals", Ty::Ip) => Ok(Op::EqIp(ip(v)?)),
        ("in", Ty::Str) => Ok(Op::InStr(
            many(&|x| string(name, f, x))?.into_iter().collect(),
        )),
        ("in", Ty::Int(m)) => Ok(Op::InInt(
            list(v)?
                .into_iter()
                .map(|x| int(name, m, x))
                .collect::<Result<_, _>>()?,
        )),
        ("in", Ty::Ip) => Ok(Op::InIp(
            list(v)?.into_iter().map(ip).collect::<Result<_, _>>()?,
        )),
        ("prefix", Ty::Str) => Ok(Op::Prefix(many(&|x| string(name, f, x))?)),
        ("suffix", Ty::Str) => Ok(Op::Suffix(many(&|x| string(name, f, x))?)),
        ("glob", Ty::Str) => many(&|x| string(name, f, x))?
            .iter()
            .map(|g| {
                GlobBuilder::new(g)
                    .build()
                    .map(|g| g.compile_matcher())
                    .map_err(|e| format!("invalid glob {g:?}: {}", e.kind()))
            })
            .collect::<Result<_, _>>()
            .map(Op::Glob),
        ("cidr", Ty::Ip) => list(v)?
            .into_iter()
            .map(|x| {
                x.as_str()
                    .and_then(|s| s.parse::<IpNet>().ok())
                    .map(|n| n.trunc())
                    .ok_or_else(|| format!("invalid CIDR {x}"))
            })
            .collect::<Result<_, _>>()
            .map(Op::Cidr),
        ("prefix" | "suffix" | "glob" | "cidr", _) => {
            Err(format!("operator `{op}` cannot be used on {name}"))
        }
        _ => Err(format!(
            "unknown operator {op:?} (expected equals, in, prefix, suffix, glob, cidr)"
        )),
    }
}

fn compile_cond(v: &Value, t: EventType, depth: usize) -> Result<Cond, String> {
    if depth > 16 {
        return Err("conditions nested too deeply".into());
    }
    let obj = v
        .as_object()
        .ok_or_else(|| format!("condition must be a mapping, got {v}"))?;
    if let Some(field) = obj.get("field") {
        let name = field.as_str().ok_or("`field` must be a string")?;
        let f = Field::parse(name)?;
        if !f.applies(t) {
            return Err(format!("field {name:?} is not available on {t:?} events"));
        }
        let mut ops = obj.iter().filter(|(k, _)| *k != "field");
        return match (ops.next(), ops.next()) {
            (Some((op, val)), None) => Ok(Cond::Leaf(f, compile_op(name, f, op, val)?)),
            _ => Err(format!("condition on {name:?} needs exactly one operator")),
        };
    }
    let mut it = obj.iter();
    let (Some((key, val)), None) = (it.next(), it.next()) else {
        return Err("condition needs `field` or exactly one of all, any, not".into());
    };
    let group = || -> Result<Vec<Cond>, String> {
        let items = val
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| format!("`{key}` expects a non-empty list"))?;
        items
            .iter()
            .map(|x| compile_cond(x, t, depth + 1))
            .collect()
    };
    match key.as_str() {
        "all" => Ok(Cond::All(group()?)),
        "any" => Ok(Cond::Any(group()?)),
        "not" => Ok(Cond::Not(Box::new(compile_cond(val, t, depth + 1)?))),
        other => Err(format!(
            "unknown condition {other:?} (expected field, all, any or not)"
        )),
    }
}

/// Parses durations such as `500ms`, `30s`, `5m`, `1h`. `0` disables.
pub fn parse_duration(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    if s == "0" {
        return Ok(Duration::ZERO);
    }
    let err = || format!("invalid duration {s:?} (use e.g. 500ms, 30s, 5m, 1h or 0)");
    let split = s.find(|c: char| !c.is_ascii_digit()).ok_or_else(err)?;
    let n: u64 = s[..split].parse().map_err(|_| err())?;
    let ms = match &s[split..] {
        "ms" => Some(n),
        "s" => n.checked_mul(1000),
        "m" => n.checked_mul(60_000),
        "h" => n.checked_mul(3_600_000),
        _ => None,
    };
    ms.map(Duration::from_millis).ok_or_else(err)
}

/// `T1234` or `T1234.001`.
fn valid_mitre(tag: &str) -> bool {
    let digits = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let Some(rest) = tag.strip_prefix('T') else {
        return false;
    };
    match rest.split_once('.') {
        Some((a, b)) => digits(a, 4) && digits(b, 3),
        None => digits(rest, 4),
    }
}

#[derive(Debug)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub event_type: EventType,
    pub mitre: Vec<String>,
    pub dedup_window: Duration,
    matcher: Cond,
    except: Option<Cond>,
}

impl Rule {
    pub fn matches(&self, c: &Ctx) -> bool {
        self.event_type == EventType::of(&c.event.body)
            && self.matcher.eval(c)
            && !self.except.as_ref().is_some_and(|e| e.eval(c))
    }
}

#[derive(Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

impl RuleSet {
    pub fn builtin() -> Self {
        Self::parse(DEFAULT_RULES).expect("built-in rules are valid")
    }

    pub fn load(path: &Path) -> Result<Self, RuleError> {
        Self::parse(&std::fs::read_to_string(path)?)
    }

    pub fn parse(yaml: &str) -> Result<Self, RuleError> {
        let file: RawFile =
            serde_norway::from_str(yaml).map_err(|e| RuleError::Parse(e.to_string()))?;
        let default = match &file.dedup_window {
            Some(d) => parse_duration(d).map_err(RuleError::Parse)?,
            None => DEFAULT_DEDUP,
        };
        let mut seen = HashSet::new();
        let mut rules = Vec::new();
        for r in file.rules {
            let id = r.id.clone();
            let fail = |msg: String| RuleError::Rule {
                id: id.clone(),
                msg,
            };
            if id.is_empty()
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err(fail(
                    "id must be non-empty and use only letters, digits, '-', '_' or '.'".into(),
                ));
            }
            if !seen.insert(id.clone()) {
                return Err(fail("duplicate id".into()));
            }
            if let Some(bad) = r.mitre.iter().find(|t| !valid_mitre(t)) {
                return Err(fail(format!(
                    "invalid MITRE ATT&CK tag {bad:?} (expected e.g. T1059 or T1059.004)"
                )));
            }
            let t = r.event_type;
            let rule = Rule {
                matcher: compile_cond(&r.matcher, t, 0).map_err(|e| fail(format!("match: {e}")))?,
                except: r
                    .except
                    .as_ref()
                    .map(|e| compile_cond(e, t, 0))
                    .transpose()
                    .map_err(|e| fail(format!("except: {e}")))?,
                dedup_window: r
                    .dedup_window
                    .as_deref()
                    .map(parse_duration)
                    .transpose()
                    .map_err(fail)?
                    .unwrap_or(default),
                id: r.id,
                description: r.description,
                severity: r.severity,
                event_type: t,
                mitre: r.mitre,
            };
            if r.enabled {
                rules.push(rule);
            }
        }
        Ok(Self { rules })
    }

    /// Prefixes the kernel filter needs for the `open` rules, and the ids of
    /// rules that are not bounded by a prefix.
    pub fn watch_prefixes(&self) -> (Vec<String>, Vec<&str>) {
        let (mut prefixes, mut unbounded) = (Vec::new(), Vec::new());
        for r in self
            .rules
            .iter()
            .filter(|r| r.event_type == EventType::Open)
        {
            match r.matcher.prefixes() {
                Some(p) => prefixes.extend(p),
                None => unbounded.push(r.id.as_str()),
            }
        }
        prefixes.sort();
        prefixes.dedup();
        (prefixes, unbounded)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::event::{Process, Workload};

    pub fn event(comm: &str, body: EventBody) -> Event {
        Event {
            time: "2026-12-29T00:00:00.000000Z".into(),
            body,
            process: Process {
                pid: 20,
                tid: 20,
                ppid: 10,
                uid: 0,
                gid: 0,
                comm: comm.into(),
            },
            workload: Workload {
                scope: Scope::Pod,
                cgroup_id: 7,
                cgroup_path: None,
                container_id: None,
                pod_uid: None,
                namespace: Some("shop".into()),
                pod: Some("web-7d9f".into()),
                container: Some("nginx".into()),
            },
        }
    }

    pub fn exec(f: &str) -> Event {
        event("bash", EventBody::Exec { filename: f.into() })
    }

    pub fn conn(ip: &str, port: u16) -> Event {
        event(
            "curl",
            EventBody::Connect {
                dst_ip: ip.parse().unwrap(),
                dst_port: port,
            },
        )
    }

    fn one(t: &str, m: &str, extra: &str) -> Result<RuleSet, RuleError> {
        RuleSet::parse(&format!(
            "rules:\n- id: r1\n  description: d\n  severity: high\n  type: {t}\n  match: {m}\n{extra}"
        ))
    }

    fn hit(t: &str, m: &str, e: &Event) -> bool {
        one(t, m, "").unwrap().rules[0].matches(&Ctx {
            event: e,
            parent_comm: None,
        })
    }

    #[test]
    fn operators() {
        let e = exec("/usr/bin/bash");
        let c = conn("10.1.2.3", 443);
        let c6 = conn("2001:db8::5", 443);
        for (m, want) in [
            ("{field: comm, equals: bash}", true),
            ("{field: comm, equals: zsh}", false),
            ("{field: uid, equals: 0}", true),
            ("{field: comm, in: [sh, bash]}", true),
            ("{field: uid, in: [1, 2]}", false),
            ("{field: filename, prefix: /usr/}", true),
            ("{field: filename, prefix: [/opt/, /srv/]}", false),
            ("{field: filename, suffix: /bash}", true),
            ("{field: filename, glob: '**/{sh,bash}'}", true),
            ("{field: pod, glob: 'api-*'}", false),
            ("{not: {field: comm, equals: zsh}}", true),
            (
                "{all: [{field: comm, equals: bash}, {field: uid, equals: 1}]}",
                false,
            ),
            (
                "{any: [{field: comm, equals: bash}, {field: uid, equals: 1}]}",
                true,
            ),
            ("{field: scope, in: [pod, container]}", true),
            ("{field: container, equals: nginx}", true),
        ] {
            assert_eq!(hit("exec", m, &e), want, "{m}");
        }
        for (m, ev, want) in [
            ("{field: dst_ip, cidr: 10.0.0.0/8}", &c, true),
            (
                "{field: dst_ip, cidr: [192.168.0.0/16, 172.16.0.0/12]}",
                &c,
                false,
            ),
            ("{field: dst_ip, cidr: '2001:db8::/32'}", &c6, true),
            ("{field: dst_ip, equals: 10.1.2.3}", &c, true),
            ("{field: dst_ip, in: [10.1.2.4]}", &c, false),
            ("{field: dst_port, in: [80, 443]}", &c, true),
        ] {
            assert_eq!(hit("connect", m, ev), want, "{m}");
        }
        let mapped = conn("::ffff:10.1.2.3", 1);
        assert!(hit("connect", "{field: dst_ip, cidr: 10.0.0.0/8}", &mapped));
    }

    #[test]
    fn access_and_parent_comm() {
        let open = |flags| {
            event(
                "vi",
                EventBody::Open {
                    filename: "/etc/hosts".into(),
                    dfd: -100,
                    flags,
                },
            )
        };
        assert!(hit("open", "{field: access, equals: write}", &open(0o1101)));
        assert!(hit(
            "open",
            "{field: access, equals: read}",
            &open(0o200000)
        ));

        let rs = one("exec", "{field: parent_comm, equals: nginx}", "").unwrap();
        let e = exec("/bin/bash");
        assert!(rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: Some("nginx")
        }));
        assert!(!rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: None
        }));
    }

    #[test]
    fn exceptions_suppress() {
        let rs = one(
            "exec",
            "{field: comm, equals: bash}",
            "  except: {any: [{field: namespace, equals: shop}]}\n",
        )
        .unwrap();
        let mut e = exec("/bin/bash");
        assert!(!rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: None
        }));
        e.workload.namespace = Some("other".into());
        assert!(rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: None
        }));
    }

    #[test]
    fn compile_errors_are_specific() {
        for (t, m, extra, want) in [
            (
                "exec",
                "{field: nope, equals: x}",
                "",
                "unknown field \"nope\"",
            ),
            (
                "connect",
                "{field: dst_ip, cidr: 10.0.0.0/40}",
                "",
                "invalid CIDR",
            ),
            ("exec", "{field: comm, glob: '[a'}", "", "invalid glob"),
            ("exec", "{field: comm, regex: x}", "", "unknown operator"),
            (
                "exec",
                "{field: comm, cidr: 10.0.0.0/8}",
                "",
                "cannot be used",
            ),
            ("exec", "{field: dst_port, equals: 1}", "", "not available"),
            (
                "connect",
                "{field: dst_port, equals: 70000}",
                "",
                "0 to 65535",
            ),
            ("exec", "{field: scope, equals: vm}", "", "not one of"),
            ("exec", "{field: comm, in: []}", "", "empty list"),
            ("exec", "{all: []}", "", "non-empty list"),
            ("exec", "{field: comm}", "", "exactly one operator"),
            (
                "exec",
                "{field: comm, equals: a}",
                "  mitre: [X1]\n",
                "MITRE",
            ),
            (
                "exec",
                "{field: comm, equals: a}",
                "  dedup_window: soon\n",
                "invalid duration",
            ),
            (
                "exec",
                "{field: comm, equals: a}",
                "  except: {field: zz, equals: a}\n",
                "except:",
            ),
        ] {
            let err = one(t, m, extra).unwrap_err().to_string();
            assert!(err.contains("r1") && err.contains(want), "{m}: {err}");
        }
        assert!(one("exec", "{field: comm, equals: a}", "  colour: red\n").is_err());
        assert!(RuleSet::parse("rules: [").is_err());
        let dup = "- {id: a, description: d, severity: low, type: exec, match: {field: comm, equals: a}}\n";
        assert!(
            RuleSet::parse(&format!("rules:\n{dup}{dup}"))
                .unwrap_err()
                .to_string()
                .contains("duplicate")
        );
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("0"), Ok(Duration::ZERO));
        assert_eq!(parse_duration("250ms"), Ok(Duration::from_millis(250)));
        assert_eq!(parse_duration("2m"), Ok(Duration::from_secs(120)));
        assert!(parse_duration("10").is_err());
    }

    #[test]
    fn builtin_rules_compile_and_are_bounded() {
        let rs = RuleSet::builtin();
        assert!((8..=12).contains(&rs.rules.len()));
        let (prefixes, unbounded) = rs.watch_prefixes();
        assert!(unbounded.is_empty(), "{unbounded:?}");
        assert!(prefixes.iter().any(|p| p == "/etc/"));
    }
}
