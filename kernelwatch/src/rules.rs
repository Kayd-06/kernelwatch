//! YAML detection rules: parsing, validation and compilation.

use crate::event::{Event, EventBody, Scope, Workload};
use globset::{GlobBuilder, GlobMatcher};
use ipnet::IpNet;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use regex::{Regex, RegexBuilder};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    path::Path,
    time::Duration,
};

pub const DEFAULT_RULES: &str = include_str!("../rules/default.yaml");
pub const DEFAULT_DEDUP: Duration = Duration::from_secs(60);
const MAX_REGEX_LEN: usize = 1024;
const MAX_REGEX_SIZE: usize = 1 << 20;

#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    #[error("cannot read rules: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid rule file: {0}")]
    Parse(String),
    #[error("rule {id:?}: {msg}")]
    Rule { id: String, msg: String },
}

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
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

/// What a rule asks for when it matches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    #[default]
    Alert,
    Block,
    Kill,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::Block => "block",
            Self::Kill => "kill",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum EventType {
    Exec,
    Open,
    Connect,
    Cred,
    Ptrace,
    Module,
    Memfd,
    Chmod,
    Setns,
}

impl EventType {
    pub const ALL: [Self; 9] = [
        Self::Exec,
        Self::Open,
        Self::Connect,
        Self::Cred,
        Self::Ptrace,
        Self::Module,
        Self::Memfd,
        Self::Chmod,
        Self::Setns,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Exec => "exec",
            Self::Open => "open",
            Self::Connect => "connect",
            Self::Cred => "cred",
            Self::Ptrace => "ptrace",
            Self::Module => "module",
            Self::Memfd => "memfd",
            Self::Chmod => "chmod",
            Self::Setns => "setns",
        }
    }

    pub fn of(body: &EventBody) -> Self {
        match body {
            EventBody::Exec { .. } => Self::Exec,
            EventBody::Open { .. } => Self::Open,
            EventBody::Connect { .. } => Self::Connect,
            EventBody::Cred { .. } => Self::Cred,
            EventBody::Ptrace { .. } => Self::Ptrace,
            EventBody::Module { .. } => Self::Module,
            EventBody::Memfd { .. } => Self::Memfd,
            EventBody::Chmod { .. } => Self::Chmod,
            EventBody::Setns { .. } => Self::Setns,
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
pub struct RawRule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    #[serde(rename = "type")]
    pub event_type: EventType,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub dedup_window: Option<String>,
    #[serde(rename = "match")]
    pub matcher: Value,
    pub except: Option<Value>,
    #[serde(default)]
    pub action: Action,
}

fn yes() -> bool {
    true
}

/// An event plus context the engine derives for it.
pub struct Ctx<'a> {
    pub event: &'a Event,
    pub parent_comm: Option<&'a str>,
    pub pod_labels: Option<&'a BTreeMap<String, String>>,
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
    CgroupPath,
    Args,
    Cmdline,
    ArgsTruncated,
    UnlinkedExe,
    Syscall,
    OldUid,
    NewUid,
    OldEuid,
    NewEuid,
    OldGid,
    NewGid,
    OldEgid,
    NewEgid,
    ToRoot,
    CapsGained,
    Request,
    TargetPid,
    TargetComm,
    Success,
    Module,
    Name,
    Mode,
    Setuid,
    Setgid,
    Namespaces,
}

#[derive(PartialEq, Eq)]
enum Ty {
    Str,
    Int(u32),
    Ip,
    Bool,
    List,
}

enum Val<'a> {
    Str(Cow<'a, str>),
    Bool(bool),
    List(&'a [String]),
    Int(u32),
    Ip(IpAddr),
}

const SYSCALLS: [&str; 12] = [
    "execve",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "capset",
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
];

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
    ("cgroup_path", Field::CgroupPath),
    ("args", Field::Args),
    ("cmdline", Field::Cmdline),
    ("args_truncated", Field::ArgsTruncated),
    ("unlinked_exe", Field::UnlinkedExe),
    ("syscall", Field::Syscall),
    ("old_uid", Field::OldUid),
    ("new_uid", Field::NewUid),
    ("old_euid", Field::OldEuid),
    ("new_euid", Field::NewEuid),
    ("old_gid", Field::OldGid),
    ("new_gid", Field::NewGid),
    ("old_egid", Field::OldEgid),
    ("new_egid", Field::NewEgid),
    ("to_root", Field::ToRoot),
    ("caps_gained", Field::CapsGained),
    ("request", Field::Request),
    ("target_pid", Field::TargetPid),
    ("target_comm", Field::TargetComm),
    ("success", Field::Success),
    ("module", Field::Module),
    ("name", Field::Name),
    ("mode", Field::Mode),
    ("setuid", Field::Setuid),
    ("setgid", Field::Setgid),
    ("namespaces", Field::Namespaces),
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
            Self::Args | Self::Namespaces => Ty::List,
            Self::ArgsTruncated => Ty::Bool,
            Self::OldUid => Ty::Int(u32::MAX),
            Self::NewUid => Ty::Int(u32::MAX),
            Self::OldEuid => Ty::Int(u32::MAX),
            Self::NewEuid => Ty::Int(u32::MAX),
            Self::OldGid => Ty::Int(u32::MAX),
            Self::NewGid => Ty::Int(u32::MAX),
            Self::OldEgid => Ty::Int(u32::MAX),
            Self::NewEgid => Ty::Int(u32::MAX),
            Self::ToRoot => Ty::Bool,
            Self::CapsGained => Ty::Bool,
            Self::TargetPid => Ty::Int(u32::MAX),
            Self::Setuid | Self::Setgid => Ty::Bool,
            Self::Success => Ty::Bool,
            _ => Ty::Str,
        }
    }

    fn applies(self, t: EventType) -> bool {
        match self {
            Self::Filename => matches!(t, EventType::Exec | EventType::Open | EventType::Chmod),
            Self::Args => t == EventType::Exec,
            Self::Cmdline => t == EventType::Exec,
            Self::ArgsTruncated => t == EventType::Exec,
            Self::UnlinkedExe => t == EventType::Exec,
            Self::Syscall => matches!(t, EventType::Cred | EventType::Chmod),
            Self::OldUid => t == EventType::Cred,
            Self::NewUid => t == EventType::Cred,
            Self::OldEuid => t == EventType::Cred,
            Self::NewEuid => t == EventType::Cred,
            Self::OldGid => t == EventType::Cred,
            Self::NewGid => t == EventType::Cred,
            Self::OldEgid => t == EventType::Cred,
            Self::NewEgid => t == EventType::Cred,
            Self::ToRoot => t == EventType::Cred,
            Self::CapsGained => t == EventType::Cred,
            Self::Request => t == EventType::Ptrace,
            Self::TargetPid => t == EventType::Ptrace,
            Self::TargetComm => t == EventType::Ptrace,
            Self::Success => matches!(t, EventType::Ptrace | EventType::Module | EventType::Setns),
            Self::Module => t == EventType::Module,
            Self::Name => t == EventType::Memfd,
            Self::Mode | Self::Setuid | Self::Setgid => t == EventType::Chmod,
            Self::Namespaces => t == EventType::Setns,
            Self::Access => t == EventType::Open,
            Self::DstIp | Self::DstPort => t == EventType::Connect,
            _ => true,
        }
    }

    fn allowed(self) -> Option<&'static [&'static str]> {
        match self {
            Self::Scope => Some(&["host", "container", "pod"]),
            Self::Access => Some(&["read", "write"]),
            Self::Request => Some(&["attach", "seize"]),
            // Both credential syscalls and chmod-family calls use this field.
            Self::Syscall => Some(&SYSCALLS),
            _ => None,
        }
    }

    fn get<'a>(self, c: &Ctx<'a>) -> Option<Val<'a>> {
        let (p, w, b) = (&c.event.process, &c.event.workload, &c.event.body);
        Some(match self {
            Self::Comm => Val::Str((&p.comm).into()),
            Self::ParentComm => Val::Str((c.parent_comm?).into()),
            Self::Uid => Val::Int(p.uid),
            Self::CgroupPath => Val::Str((w.cgroup_path.as_deref()?).into()),
            Self::Namespace => Val::Str((w.namespace.as_deref()?).into()),
            Self::Pod => Val::Str((w.pod.as_deref()?).into()),
            Self::Container => Val::Str((w.container.as_deref()?).into()),
            Self::Scope => Val::Str(Cow::Borrowed(match w.scope {
                Scope::Host => "host",
                Scope::Container => "container",
                Scope::Pod => "pod",
            })),
            Self::Filename => match b {
                EventBody::Exec { filename, .. }
                | EventBody::Open { filename, .. }
                | EventBody::Chmod { filename, .. } => Val::Str((filename).into()),
                _ => return None,
            },
            Self::Access => match b {
                // O_WRONLY, O_RDWR, O_CREAT or O_TRUNC.
                EventBody::Open { flags, .. } => {
                    Val::Str(Cow::Borrowed(if flags & (0o3 | 0o100 | 0o1000) != 0 {
                        "write"
                    } else {
                        "read"
                    }))
                }
                _ => return None,
            },
            Self::DstIp => match b {
                EventBody::Connect { dst_ip, .. } => Val::Ip(dst_ip.to_canonical()),
                _ => return None,
            },
            Self::Args => match b {
                EventBody::Exec { args, .. } => Val::List(args),
                _ => return None,
            },
            Self::Cmdline => match b {
                EventBody::Exec { args, .. } if !args.is_empty() => {
                    Val::Str(Cow::Owned(args.join(" ")))
                }
                _ => return None,
            },
            Self::ArgsTruncated => match b {
                EventBody::Exec { args_truncated, .. } => Val::Bool(*args_truncated),
                _ => return None,
            },
            Self::UnlinkedExe => match b {
                EventBody::Exec { unlinked_exe, .. } => Val::Str(unlinked_exe.as_deref()?.into()),
                _ => return None,
            },
            Self::Syscall => match b {
                EventBody::Cred { syscall, .. } | EventBody::Chmod { syscall, .. } => {
                    Val::Str(syscall.into())
                }
                _ => return None,
            },
            Self::OldUid => match b {
                EventBody::Cred { old_uid, .. } => Val::Int(*old_uid),
                _ => return None,
            },
            Self::NewUid => match b {
                EventBody::Cred { new_uid, .. } => Val::Int(*new_uid),
                _ => return None,
            },
            Self::OldEuid => match b {
                EventBody::Cred { old_euid, .. } => Val::Int(*old_euid),
                _ => return None,
            },
            Self::NewEuid => match b {
                EventBody::Cred { new_euid, .. } => Val::Int(*new_euid),
                _ => return None,
            },
            Self::OldGid => match b {
                EventBody::Cred { old_gid, .. } => Val::Int(*old_gid),
                _ => return None,
            },
            Self::NewGid => match b {
                EventBody::Cred { new_gid, .. } => Val::Int(*new_gid),
                _ => return None,
            },
            Self::OldEgid => match b {
                EventBody::Cred { old_egid, .. } => Val::Int(*old_egid),
                _ => return None,
            },
            Self::NewEgid => match b {
                EventBody::Cred { new_egid, .. } => Val::Int(*new_egid),
                _ => return None,
            },
            Self::ToRoot => match b {
                EventBody::Cred { to_root, .. } => Val::Bool(*to_root),
                _ => return None,
            },
            Self::CapsGained => match b {
                EventBody::Cred {
                    old_caps, new_caps, ..
                } => Val::Bool(new_caps & !old_caps != 0),
                _ => return None,
            },
            Self::Request => match b {
                EventBody::Ptrace { request, .. } => Val::Str(request.into()),
                _ => return None,
            },
            Self::TargetPid => match b {
                EventBody::Ptrace { target_pid, .. } => Val::Int(*target_pid),
                _ => return None,
            },
            Self::TargetComm => match b {
                EventBody::Ptrace { target_comm, .. } => Val::Str(target_comm.as_deref()?.into()),
                _ => return None,
            },
            Self::Success => match b {
                EventBody::Ptrace { success, .. }
                | EventBody::Module { success, .. }
                | EventBody::Setns { success, .. } => Val::Bool(*success),
                _ => return None,
            },
            Self::Module => match b {
                EventBody::Module { module, .. } => Val::Str(module.into()),
                _ => return None,
            },
            Self::Name => match b {
                EventBody::Memfd { name, .. } => Val::Str(name.into()),
                _ => return None,
            },
            Self::Mode => match b {
                EventBody::Chmod { mode, .. } => Val::Str(mode.into()),
                _ => return None,
            },
            Self::Setuid => match b {
                EventBody::Chmod { setuid, .. } => Val::Bool(*setuid),
                _ => return None,
            },
            Self::Setgid => match b {
                EventBody::Chmod { setgid, .. } => Val::Bool(*setgid),
                _ => return None,
            },
            Self::Namespaces => match b {
                EventBody::Setns { namespaces, .. } => Val::List(namespaces),
                _ => return None,
            },
            Self::DstPort => match b {
                EventBody::Connect { dst_port, .. } => Val::Int((*dst_port).into()),
                _ => return None,
            },
        })
    }
}

#[derive(Clone, Debug)]
enum Op {
    EqStr(String),
    InStr(HashSet<String>),
    Prefix(Vec<String>),
    Suffix(Vec<String>),
    Glob(Vec<GlobMatcher>),
    Contains(Vec<String>),
    Regex(Vec<Regex>),
    Bool(bool),
    EqInt(u32),
    InInt(HashSet<u32>),
    EqIp(IpAddr),
    InIp(HashSet<IpAddr>),
    Cidr(Vec<IpNet>),
}

#[derive(Clone, Debug)]
enum Cond {
    All(Vec<Cond>),
    Any(Vec<Cond>),
    Not(Box<Cond>),
    Leaf(Field, Op),
}

impl Op {
    fn test_str(&self, s: &str) -> bool {
        match self {
            Self::EqStr(v) => s == v,
            Self::InStr(v) => v.contains(s),
            Self::Prefix(v) => v.iter().any(|p| s.starts_with(p.as_str())),
            Self::Suffix(v) => v.iter().any(|p| s.ends_with(p.as_str())),
            Self::Glob(v) => v.iter().any(|g| g.is_match(s)),
            Self::Contains(v) => v.iter().any(|p| s.contains(p.as_str())),
            Self::Regex(v) => v.iter().any(|re| re.is_match(s)),
            _ => false,
        }
    }

    fn test(&self, val: &Val) -> bool {
        match (val, self) {
            (Val::Str(s), _) => self.test_str(s),
            // A list matches when any element does.
            (Val::List(l), _) => l.iter().any(|s| self.test_str(s)),
            (Val::Bool(b), Self::Bool(v)) => b == v,
            (Val::Int(n), Self::EqInt(v)) => n == v,
            (Val::Int(n), Self::InInt(v)) => v.contains(n),
            (Val::Ip(a), Self::EqIp(v)) => a == v,
            (Val::Ip(a), Self::InIp(v)) => v.contains(a),
            (Val::Ip(a), Self::Cidr(v)) => v.iter().any(|n| n.contains(a)),
            _ => false,
        }
    }
}

impl Cond {
    fn eval(&self, c: &Ctx) -> bool {
        match self {
            Self::All(v) => v.iter().all(|x| x.eval(c)),
            Self::Any(v) => v.iter().any(|x| x.eval(c)),
            Self::Not(x) => !x.eval(c),
            // A missing field never matches.
            Self::Leaf(f, op) => f.get(c).is_some_and(|v| op.test(&v)),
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
    let ty = match f.ty() {
        Ty::List => Ty::Str,
        other => other,
    };
    match (op, ty) {
        ("equals", Ty::Bool) => v
            .as_bool()
            .map(Op::Bool)
            .ok_or_else(|| format!("{name} expects true or false, got {v}")),
        ("contains", Ty::Str) => Ok(Op::Contains(many(&|x| string(name, f, x))?)),
        ("regex", Ty::Str) => many(&|x| string(name, f, x))?
            .iter()
            .map(|p| {
                if p.len() > MAX_REGEX_LEN {
                    return Err(format!("regex longer than {MAX_REGEX_LEN} bytes"));
                }
                RegexBuilder::new(p)
                    .size_limit(MAX_REGEX_SIZE)
                    .dfa_size_limit(MAX_REGEX_SIZE)
                    .build()
                    .map_err(|e| format!("invalid regex {p:?}: {e}"))
            })
            .collect::<Result<_, _>>()
            .map(Op::Regex),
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
        ("prefix" | "suffix" | "glob" | "cidr" | "contains" | "regex", _) | ("in", Ty::Bool) => {
            Err(format!("operator `{op}` cannot be used on {name}"))
        }
        _ => Err(format!(
            "unknown operator {op:?} (expected equals, in, prefix, suffix, contains, glob, regex, cidr)"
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
        "args_contains" | "args_glob" | "args_regex" => {
            if t != EventType::Exec {
                return Err(format!("`{key}` is not available on {t:?} events"));
            }
            let op = compile_op("args", Field::Args, &key[5..], val)?;
            Ok(Cond::Leaf(Field::Args, op))
        }
        other => Err(format!(
            "unknown condition {other:?} (expected field, all, any, not, args_contains, args_glob or args_regex)"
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

/// Additional Kubernetes workload scope attached by a KernelwatchPolicy or
/// ClusterKernelwatchPolicy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PolicyScope {
    /// When set, the rule only matches pods in this namespace.
    pub namespace: Option<String>,
    /// When set, the rule only matches pods whose labels satisfy this selector.
    pub selector: Option<LabelSelector>,
}

impl PolicyScope {
    pub fn is_scoped(&self) -> bool {
        self.namespace.is_some() || self.selector.is_some()
    }

    pub fn matches(
        &self,
        workload: &Workload,
        pod_labels: Option<&BTreeMap<String, String>>,
    ) -> bool {
        if let Some(ns) = &self.namespace
            && (workload.scope != Scope::Pod || workload.namespace.as_deref() != Some(ns.as_str()))
        {
            return false;
        }
        if let Some(sel) = &self.selector {
            if workload.scope != Scope::Pod {
                return false;
            }
            let empty = BTreeMap::new();
            let labels = pod_labels.unwrap_or(&empty);
            if !label_selector_matches(sel, labels) {
                return false;
            }
        }
        true
    }
}

/// Evaluates a Kubernetes LabelSelector against a pod's labels.
pub fn label_selector_matches(sel: &LabelSelector, labels: &BTreeMap<String, String>) -> bool {
    if let Some(ml) = &sel.match_labels {
        for (k, v) in ml {
            if labels.get(k) != Some(v) {
                return false;
            }
        }
    }
    if let Some(exprs) = &sel.match_expressions {
        for expr in exprs {
            let val = labels.get(&expr.key);
            let vals = expr.values.as_deref().unwrap_or(&[]);
            let ok = match expr.operator.as_str() {
                "In" => val.is_some_and(|v| vals.contains(v)),
                "NotIn" => val.is_none_or(|v| !vals.contains(v)),
                "Exists" => val.is_some(),
                "DoesNotExist" => val.is_none(),
                _ => false,
            };
            if !ok {
                return false;
            }
        }
    }
    true
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    pub event_type: EventType,
    pub mitre: Vec<String>,
    pub dedup_window: Duration,
    pub action: Action,
    pub policy_scope: PolicyScope,
    matcher: Cond,
    except: Option<Cond>,
}

impl Rule {
    pub fn matches(&self, c: &Ctx) -> bool {
        self.event_type == EventType::of(&c.event.body)
            && self.policy_scope.matches(&c.event.workload, c.pod_labels)
            && self.matcher.eval(c)
            && !self.except.as_ref().is_some_and(|e| e.eval(c))
    }
}

/// One target an LSM hook can match on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Path {
        path: String,
        exact: bool,
    },
    Net {
        net: Option<IpNet>,
        port: Option<u16>,
    },
}

impl Field {
    fn is_workload(self) -> bool {
        matches!(
            self,
            Self::Namespace | Self::Pod | Self::Container | Self::Scope | Self::CgroupPath
        )
    }
}

impl Cond {
    fn only_workload(&self) -> bool {
        match self {
            Self::All(v) | Self::Any(v) => v.iter().all(Self::only_workload),
            Self::Not(x) => x.only_workload(),
            Self::Leaf(f, _) => f.is_workload(),
        }
    }
}

fn unsupported(c: &Cond) -> String {
    match c {
        Cond::Leaf(f, _) => {
            let name = FIELDS.iter().find(|(_, x)| x == f).map_or("?", |(n, _)| n);
            format!("the condition on `{name}` cannot be evaluated in the kernel")
        }
        _ => "`any` and `not` on target fields cannot be evaluated in the kernel".into(),
    }
}

fn conjuncts<'a>(c: &'a Cond, out: &mut Vec<&'a Cond>) {
    match c {
        Cond::All(v) if !c.only_workload() => v.iter().for_each(|x| conjuncts(x, out)),
        _ => out.push(c),
    }
}

fn full_net(a: IpAddr) -> IpNet {
    IpNet::from(a)
}

impl Rule {
    /// Splits the rule into kernel targets. Workload conditions stay in
    /// userspace and are resolved per cgroup by [`Rule::applies_to`].
    /// Returns why the rule cannot be enforced otherwise.
    pub fn kernel_targets(&self) -> Result<Vec<Target>, String> {
        if !matches!(
            self.event_type,
            EventType::Open | EventType::Exec | EventType::Connect
        ) {
            return Err(format!(
                "{} events cannot be enforced",
                self.event_type.as_str()
            ));
        }
        if let Some(e) = &self.except
            && !e.only_workload()
        {
            return Err("`except` may only use workload fields".into());
        }
        let mut parts = Vec::new();
        conjuncts(&self.matcher, &mut parts);
        let mut paths: Option<Vec<Target>> = None;
        let mut nets: Option<Vec<IpNet>> = None;
        let mut ports: Option<Vec<u16>> = None;
        let twice = || "more than one condition on the same target field".to_string();
        for c in parts {
            if c.only_workload() {
                continue;
            }
            let Cond::Leaf(f, op) = c else {
                return Err(unsupported(c));
            };
            let path = |p: &String, exact| Target::Path {
                path: p.clone(),
                exact,
            };
            let mut sorted_ints = |mut v: Vec<u32>| {
                v.sort_unstable();
                if ports
                    .replace(v.into_iter().map(|p| p as u16).collect())
                    .is_some()
                {
                    return Err(twice());
                }
                Ok(())
            };
            let mut set_nets = |mut v: Vec<IpNet>| {
                v.sort_unstable();
                if nets.replace(v).is_some() {
                    return Err(twice());
                }
                Ok(())
            };
            let found = match (f, op) {
                (Field::Filename, Op::EqStr(s)) => vec![path(s, true)],
                (Field::Filename, Op::InStr(s)) => {
                    let mut v: Vec<_> = s.iter().collect();
                    v.sort();
                    v.into_iter().map(|s| path(s, true)).collect()
                }
                (Field::Filename, Op::Prefix(s)) => s.iter().map(|s| path(s, false)).collect(),
                (Field::DstPort, Op::EqInt(p)) => {
                    sorted_ints(vec![*p])?;
                    continue;
                }
                (Field::DstPort, Op::InInt(p)) => {
                    sorted_ints(p.iter().copied().collect())?;
                    continue;
                }
                (Field::DstIp, Op::EqIp(a)) => {
                    set_nets(vec![full_net(*a)])?;
                    continue;
                }
                (Field::DstIp, Op::InIp(a)) => {
                    set_nets(a.iter().copied().map(full_net).collect())?;
                    continue;
                }
                (Field::DstIp, Op::Cidr(n)) => {
                    set_nets(n.clone())?;
                    continue;
                }
                _ => return Err(unsupported(c)),
            };
            if paths.replace(found).is_some() {
                return Err(twice());
            }
        }
        if self.event_type != EventType::Connect {
            let paths = paths.ok_or("needs a `filename` condition")?;
            for t in &paths {
                if let Target::Path { path, .. } = t {
                    if !path.starts_with('/') {
                        return Err(format!("path {path:?} is not absolute"));
                    }
                    if path.len() > kernelwatch_common::ENFORCE_PATH_LEN || path.contains('\0') {
                        return Err(format!(
                            "path {path:?} is invalid or longer than {} bytes",
                            kernelwatch_common::ENFORCE_PATH_LEN
                        ));
                    }
                }
            }
            return Ok(paths);
        }
        if nets.is_none() && ports.is_none() {
            return Err("needs a `dst_ip` or `dst_port` condition".into());
        }
        let nets: Vec<_> = nets.map_or(vec![None], |v| v.into_iter().map(Some).collect());
        let ports: Vec<_> = ports.map_or(vec![None], |v| v.into_iter().map(Some).collect());
        if nets.len() * ports.len() > kernelwatch_common::MAX_ENFORCE as usize {
            return Err("too many address and port combinations".into());
        }
        Ok(nets
            .iter()
            .flat_map(|n| ports.iter().map(move |p| Target::Net { net: *n, port: *p }))
            .collect())
    }

    /// True when the rule has workload conditions or a Kubernetes policy scope.
    pub fn is_scoped(&self) -> bool {
        if self.policy_scope.is_scoped() {
            return true;
        }
        let mut parts = Vec::new();
        conjuncts(&self.matcher, &mut parts);
        self.except.is_some() || parts.iter().any(|c| c.only_workload())
    }

    /// Whether the workload conditions hold for `event`'s workload.
    pub fn applies_to(&self, event: &Event) -> bool {
        self.applies_to_with_labels(event, None)
    }

    /// Whether the workload and policy scope conditions hold for `event`'s workload.
    pub fn applies_to_with_labels(
        &self,
        event: &Event,
        pod_labels: Option<&BTreeMap<String, String>>,
    ) -> bool {
        if !self.policy_scope.matches(&event.workload, pod_labels) {
            return false;
        }
        let ctx = Ctx {
            event,
            parent_comm: None,
            pod_labels,
        };
        let mut parts = Vec::new();
        conjuncts(&self.matcher, &mut parts);
        parts
            .iter()
            .filter(|c| c.only_workload())
            .all(|c| c.eval(&ctx))
            && !self.except.as_ref().is_some_and(|e| e.eval(&ctx))
    }
}

#[derive(Clone, Debug)]
pub struct RuleSet {
    pub rules: Vec<Rule>,
}

/// Validates and compiles a single raw rule. Returns `Ok(None)` when `enabled: false`.
pub fn compile_raw_rule(
    r: RawRule,
    default_dedup: Duration,
    id_prefix: Option<&str>,
    policy_scope: PolicyScope,
) -> Result<Option<Rule>, RuleError> {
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
    if let Some(bad) = r.mitre.iter().find(|t| !valid_mitre(t)) {
        return Err(fail(format!(
            "invalid MITRE ATT&CK tag {bad:?} (expected e.g. T1059 or T1059.004)"
        )));
    }
    let t = r.event_type;
    let matcher = compile_cond(&r.matcher, t, 0).map_err(|e| fail(format!("match: {e}")))?;
    let except = r
        .except
        .as_ref()
        .map(|e| compile_cond(e, t, 0))
        .transpose()
        .map_err(|e| fail(format!("except: {e}")))?;
    let dedup_window = r
        .dedup_window
        .as_deref()
        .map(parse_duration)
        .transpose()
        .map_err(fail)?
        .unwrap_or(default_dedup);
    if !r.enabled {
        return Ok(None);
    }
    let full_id = match id_prefix {
        Some(prefix) => format!("{prefix}/{id}"),
        None => id,
    };
    Ok(Some(Rule {
        id: full_id,
        action: r.action,
        description: r.description,
        severity: r.severity,
        event_type: t,
        mitre: r.mitre,
        dedup_window,
        policy_scope,
        matcher,
        except,
    }))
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
            if let Some(rule) = compile_raw_rule(r, default, None, PolicyScope::default())? {
                rules.push(rule);
            }
        }
        Ok(Self { rules })
    }

    /// Combines a base rule set with additional compiled rules (e.g. from CRDs).
    pub fn merge(base: &Self, extra: Vec<Rule>) -> Self {
        let mut rules = base.rules.clone();
        rules.extend(extra);
        Self { rules }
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
        event("bash", EventBody::exec(f))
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
            pod_labels: None,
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
    fn args_operators() {
        let e = event(
            "bash",
            EventBody::Exec {
                filename: "/bin/bash".into(),
                args: vec!["bash".into(), "-c".into(), "curl x | sh".into()],
                args_truncated: true,
                unlinked_exe: Some("memfd:x".into()),
            },
        );
        for (m, want) in [
            ("{args_contains: curl}", true),
            ("{args_contains: [wget, curl]}", true),
            ("{args_contains: 'bash -c'}", false),
            ("{args_glob: '-?'}", true),
            ("{args_glob: 'zsh*'}", false),
            ("{args_regex: 'curl .*\\| sh'}", true),
            ("{field: args, equals: '-c'}", true),
            ("{field: args, in: ['-i', '-x']}", false),
            ("{field: args, contains: sh}", true),
            ("{field: cmdline, equals: 'bash -c curl x | sh'}", true),
            ("{field: cmdline, regex: '^bash -c'}", true),
            ("{field: cmdline, contains: '-c curl'}", true),
            ("{field: args_truncated, equals: true}", true),
            ("{field: unlinked_exe, prefix: 'memfd:'}", true),
        ] {
            assert_eq!(hit("exec", m, &e), want, "{m}");
        }
        let bare = exec("/bin/bash");
        assert!(!hit("exec", "{args_glob: '*'}", &bare));
        assert!(!hit("exec", "{field: cmdline, regex: '.*'}", &bare));
        assert!(!hit("exec", "{field: unlinked_exe, glob: '*'}", &bare));
        let long = format!("{{args_regex: '{}'}}", "a".repeat(MAX_REGEX_LEN + 1));
        assert!(one("exec", &long, "").is_err());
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
            parent_comm: Some("nginx"),
            pod_labels: None
        }));
        assert!(!rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: None,
            pod_labels: None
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
            parent_comm: None,
            pod_labels: None
        }));
        e.workload.namespace = Some("other".into());
        assert!(rs.rules[0].matches(&Ctx {
            event: &e,
            parent_comm: None,
            pod_labels: None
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
            ("exec", "{field: comm, like: x}", "", "unknown operator"),
            ("exec", "{args_regex: '('}", "", "invalid regex"),
            (
                "exec",
                "{args_regex: '\\w{1000}{1000}'}",
                "",
                "invalid regex",
            ),
            ("connect", "{args_contains: x}", "", "not available"),
            (
                "cred",
                "{field: to_root, equals: yes1}",
                "",
                "true or false",
            ),
            ("cred", "{field: filename, equals: x}", "", "not available"),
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
        assert_eq!(rs.rules.len(), 22);
        let (prefixes, unbounded) = rs.watch_prefixes();
        assert!(unbounded.is_empty(), "{unbounded:?}");
        assert!(prefixes.iter().any(|p| p == "/etc/"));
    }
}
