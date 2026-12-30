//! Decoding of raw ring buffer records and the enriched output schema.

use kernelwatch_common::*;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("record of {0} bytes is shorter than the event header")]
    Short(usize),
    #[error("unknown event kind {0}")]
    UnknownKind(u32),
    #[error("event kind {kind} needs {expected} bytes, got {got}")]
    BadLength {
        kind: u32,
        expected: usize,
        got: usize,
    },
    #[error("unsupported address family {0}")]
    BadFamily(u16),
}

/// An event as the kernel reported it, before enrichment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawEvent {
    pub ktime_ns: u64,
    pub cgroup_id: u64,
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
    #[serde(flatten)]
    pub body: EventBody,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventBody {
    Exec {
        filename: String,
        /// Command-line arguments, including argv[0]. Absent in old recordings.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "is_false")]
        args_truncated: bool,
        /// Set when the executed file has no link on disk, e.g. `memfd:x`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unlinked_exe: Option<String>,
    },
    Connect {
        dst_ip: IpAddr,
        dst_port: u16,
    },
    Open {
        filename: String,
        dfd: i32,
        flags: u32,
    },
    /// Credentials changed.
    Cred {
        /// The syscall responsible, or `execve`.
        syscall: String,
        old_uid: u32,
        new_uid: u32,
        old_euid: u32,
        new_euid: u32,
        old_gid: u32,
        new_gid: u32,
        old_egid: u32,
        new_egid: u32,
        /// Effective capabilities as a hex mask.
        #[serde(with = "hex")]
        old_caps: u64,
        #[serde(with = "hex")]
        new_caps: u64,
        /// The real or effective uid went from non-zero to zero.
        #[serde(default)]
        to_root: bool,
    },
    Ptrace {
        /// `attach` or `seize`.
        request: String,
        target_pid: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_comm: Option<String>,
        success: bool,
    },
    Module {
        /// Empty when the load failed.
        module: String,
        #[serde(default)]
        taints: u32,
        success: bool,
    },
    Memfd {
        name: String,
        flags: u32,
        /// The new descriptor, or a negative errno.
        fd: i32,
    },
    /// A successful chmod-family call that set the setuid or setgid bit.
    Chmod {
        /// `chmod`, `fchmod`, `fchmodat` or `fchmodat2`.
        syscall: String,
        /// The path argument. Empty for `fchmod`.
        filename: String,
        /// The fd for `fchmod`, otherwise the directory fd.
        fd: i32,
        /// The requested mode in octal, e.g. `04755`.
        mode: String,
        setuid: bool,
        setgid: bool,
    },
    /// A `setns` call.
    Setns {
        /// The namespace fd.
        fd: i32,
        /// The requested namespace type flags.
        flags: u32,
        /// The requested types, e.g. `["mnt", "pid"]`; `["any"]` when flags is 0.
        namespaces: Vec<String>,
        success: bool,
        /// The negative errno of a failed call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        errno: Option<i32>,
    },
}

fn is_false(b: &bool) -> bool {
    !*b
}

mod hex {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("{v:#x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
        let s = String::deserialize(d)?;
        u64::from_str_radix(s.strip_prefix("0x").unwrap_or(&s), 16).map_err(D::Error::custom)
    }
}

const PTRACE_ATTACH: u32 = 16;
const PTRACE_SEIZE: u32 = 0x4206;

impl EventBody {
    /// An exec event without arguments.
    pub fn exec(filename: &str) -> Self {
        Self::Exec {
            filename: filename.to_owned(),
            args: Vec::new(),
            args_truncated: false,
            unlinked_exe: None,
        }
    }

    /// Short human-readable description of what the event acted on.
    pub fn summary(&self) -> String {
        match self {
            Self::Exec {
                filename,
                args,
                args_truncated,
                unlinked_exe,
            } => {
                let mut s = if args.is_empty() {
                    filename.clone()
                } else {
                    args.join(" ")
                };
                if *args_truncated {
                    s.push_str(" …");
                }
                if let Some(x) = unlinked_exe {
                    s.push_str(&format!(" (unlinked: {x})"));
                }
                s
            }
            Self::Open { filename, .. } => filename.clone(),
            Self::Connect { dst_ip, dst_port } => {
                std::net::SocketAddr::new(*dst_ip, *dst_port).to_string()
            }
            Self::Cred {
                syscall,
                old_uid,
                new_uid,
                old_euid,
                new_euid,
                old_gid,
                new_gid,
                old_egid,
                new_egid,
                old_caps,
                new_caps,
                ..
            } => {
                let mut s = syscall.clone();
                for (n, o, v) in [
                    ("uid", old_uid, new_uid),
                    ("euid", old_euid, new_euid),
                    ("gid", old_gid, new_gid),
                    ("egid", old_egid, new_egid),
                ] {
                    if o != v {
                        s.push_str(&format!(" {n} {o}->{v}"));
                    }
                }
                if old_caps != new_caps {
                    s.push_str(&format!(" caps {old_caps:#x}->{new_caps:#x}"));
                }
                s
            }
            Self::Ptrace {
                request,
                target_pid,
                target_comm,
                success,
            } => {
                let comm = target_comm
                    .as_ref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                let res = if *success { "" } else { " denied" };
                format!("{request} pid {target_pid}{comm}{res}")
            }
            Self::Module {
                module, success, ..
            } => match (success, module.is_empty()) {
                (true, _) => format!("loaded {module}"),
                (false, true) => "load failed".into(),
                (false, false) => format!("load of {module} failed"),
            },
            Self::Memfd { name, fd, .. } => format!("{name} fd {fd}"),
            Self::Chmod {
                syscall,
                filename,
                fd,
                mode,
                ..
            } => {
                if filename.is_empty() {
                    format!("{syscall} fd {fd} mode {mode}")
                } else {
                    format!("{syscall} {filename} mode {mode}")
                }
            }
            Self::Setns {
                fd,
                namespaces,
                success,
                errno,
                ..
            } => {
                let res = match (success, errno) {
                    (true, _) => String::new(),
                    (false, Some(e)) => format!(" failed ({e})"),
                    (false, None) => " failed".into(),
                };
                format!("fd {fd} {}{res}", namespaces.join("|"))
            }
        }
    }
}

/// Names of the namespace types in `setns` flags. Unknown bits are kept as hex.
pub fn ns_names(flags: u32) -> Vec<String> {
    if flags == 0 {
        return vec!["any".into()];
    }
    let mut names: Vec<String> = NS_TYPES
        .iter()
        .filter(|(bit, _)| flags & bit != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let known = NS_TYPES.iter().fold(0, |acc, (bit, _)| acc | bit);
    if flags & !known != 0 {
        names.push(format!("{:#x}", flags & !known));
    }
    names
}

/// Splits a NUL-separated argument block. Returns the arguments and whether
/// any were cut off.
pub fn decode_args(block: &[u8], mut truncated: bool) -> (Vec<String>, bool) {
    let mut args = Vec::new();
    let mut rest = block;
    while !rest.is_empty() {
        if args.len() == MAX_ARGS {
            truncated = true;
            break;
        }
        let end = rest.iter().position(|b| *b == 0).unwrap_or(rest.len());
        args.push(String::from_utf8_lossy(&rest[..end]).into_owned());
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    (args, truncated)
}

fn encode_args(args: &[String], mut truncated: bool) -> ([u8; ARGS_LEN], u32, bool) {
    let mut out = [0u8; ARGS_LEN];
    let mut n = 0;
    for a in args {
        for &b in a.as_bytes().iter().chain(&[0]) {
            if n == ARGS_LEN {
                truncated = true;
                return (out, n as u32, truncated);
            }
            out[n] = b;
            n += 1;
        }
    }
    (out, n as u32, truncated)
}

/// # Safety
///
/// Implementors must be padding-free `#[repr(C)]` structs valid for any bit pattern.
unsafe trait Wire: Copy {}
unsafe impl Wire for ExecEvent {}
unsafe impl Wire for ConnectEvent {}
unsafe impl Wire for OpenEvent {}
unsafe impl Wire for CredEvent {}
unsafe impl Wire for PtraceEvent {}
unsafe impl Wire for ModuleEvent {}
unsafe impl Wire for MemfdEvent {}
unsafe impl Wire for EnforceEvent {}
unsafe impl Wire for ChmodEvent {}
unsafe impl Wire for SetnsEvent {}

fn read<T: Wire>(bytes: &[u8]) -> T {
    assert_eq!(bytes.len(), size_of::<T>());
    // SAFETY: length checked above and every bit pattern is valid for `T`.
    unsafe { bytes.as_ptr().cast::<T>().read_unaligned() }
}

fn write<T: Wire>(value: &T) -> Vec<u8> {
    // SAFETY: `T` has no padding, so all of its bytes are initialised.
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }.to_vec()
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn fixed<const N: usize>(s: &str) -> [u8; N] {
    let mut out = [0u8; N];
    // Keep the terminating NUL, as the kernel helpers do.
    let n = s.len().min(N - 1);
    out[..n].copy_from_slice(&s.as_bytes()[..n]);
    out
}

/// PID namespace levels between a ptrace caller and the agent. Zero for
/// every other record.
pub fn ptrace_depth(bytes: &[u8]) -> u32 {
    let at = |o: usize| {
        bytes
            .get(o..o + 4)
            .map_or(0, |b| u32::from_ne_bytes(b.try_into().unwrap()))
    };
    if at(16) == KIND_PTRACE {
        at(std::mem::offset_of!(PtraceEvent, ns_depth))
    } else {
        0
    }
}

/// A decision taken by an LSM hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub hook: u32,
    pub slot: u32,
    pub generation: u32,
    pub outcome: crate::enforce::Outcome,
}

/// The kernel decision carried by a record, if it is one.
pub fn decision(bytes: &[u8]) -> Option<Decision> {
    if bytes.len() != size_of::<EnforceEvent>()
        || u32::from_ne_bytes(bytes[16..20].try_into().unwrap()) != KIND_ENFORCE
    {
        return None;
    }
    let e: EnforceEvent = read(bytes);
    Some(Decision {
        hook: e.hook,
        slot: e.slot,
        generation: e.generation,
        outcome: crate::enforce::Outcome::from_wire(e.outcome)?,
    })
}

impl RawEvent {
    fn from_header(h: &EventHeader, body: EventBody) -> Self {
        Self {
            ktime_ns: h.ktime_ns,
            cgroup_id: h.cgroup_id,
            pid: h.pid,
            tid: h.tid,
            ppid: h.ppid,
            uid: h.uid,
            gid: h.gid,
            comm: cstr(&h.comm),
            body,
        }
    }

    /// Decodes one ring buffer record.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() < size_of::<EventHeader>() {
            return Err(DecodeError::Short(bytes.len()));
        }
        let kind = u32::from_ne_bytes(bytes[16..20].try_into().unwrap());
        let expected = event_size(kind).ok_or(DecodeError::UnknownKind(kind))?;
        if bytes.len() != expected {
            return Err(DecodeError::BadLength {
                kind,
                expected,
                got: bytes.len(),
            });
        }
        Ok(match kind {
            KIND_ENFORCE => {
                let e: EnforceEvent = read(bytes);
                let body = match e.hook {
                    HOOK_OPEN => EventBody::Open {
                        filename: cstr(&e.filename),
                        dfd: -100,
                        flags: e.flags,
                    },
                    HOOK_EXEC => EventBody::exec(&cstr(&e.filename)),
                    _ => EventBody::Connect {
                        dst_ip: match e.family {
                            AF_INET => IpAddr::V4(Ipv4Addr::new(
                                e.daddr[0], e.daddr[1], e.daddr[2], e.daddr[3],
                            )),
                            AF_INET6 => IpAddr::V6(Ipv6Addr::from(e.daddr)),
                            other => return Err(DecodeError::BadFamily(other)),
                        },
                        dst_port: e.dport,
                    },
                };
                Self::from_header(&e.header, body)
            }
            KIND_EXEC => {
                let e: ExecEvent = read(bytes);
                let len = (e.args_len as usize).min(ARGS_LEN);
                let (args, args_truncated) = decode_args(&e.args[..len], e.args_truncated != 0);
                Self::from_header(
                    &e.header,
                    EventBody::Exec {
                        filename: cstr(&e.filename),
                        args,
                        args_truncated,
                        unlinked_exe: (e.exe_flags & EXE_UNLINKED != 0).then(|| cstr(&e.exe_name)),
                    },
                )
            }
            KIND_CONNECT => {
                let e: ConnectEvent = read(bytes);
                let dst_ip = match e.family {
                    AF_INET => IpAddr::V4(Ipv4Addr::new(
                        e.daddr[0], e.daddr[1], e.daddr[2], e.daddr[3],
                    )),
                    AF_INET6 => IpAddr::V6(Ipv6Addr::from(e.daddr)),
                    other => return Err(DecodeError::BadFamily(other)),
                };
                Self::from_header(
                    &e.header,
                    EventBody::Connect {
                        dst_ip,
                        dst_port: e.dport,
                    },
                )
            }
            KIND_CRED => {
                let e: CredEvent = read(bytes);
                let (o, n) = (e.old, e.new);
                Self::from_header(
                    &e.header,
                    EventBody::Cred {
                        syscall: CRED_CALLS
                            .get(e.call as usize)
                            .copied()
                            .unwrap_or("unknown")
                            .into(),
                        old_uid: o.uid,
                        new_uid: n.uid,
                        old_euid: o.euid,
                        new_euid: n.euid,
                        old_gid: o.gid,
                        new_gid: n.gid,
                        old_egid: o.egid,
                        new_egid: n.egid,
                        old_caps: o.caps,
                        new_caps: n.caps,
                        to_root: (o.euid != 0 && n.euid == 0) || (o.uid != 0 && n.uid == 0),
                    },
                )
            }
            KIND_PTRACE => {
                let e: PtraceEvent = read(bytes);
                let comm = cstr(&e.target_comm);
                Self::from_header(
                    &e.header,
                    EventBody::Ptrace {
                        request: if e.request == PTRACE_SEIZE {
                            "seize"
                        } else {
                            "attach"
                        }
                        .into(),
                        target_pid: e.target_pid,
                        target_comm: (!comm.is_empty()).then_some(comm),
                        success: e.ret == 0,
                    },
                )
            }
            KIND_MODULE => {
                let e: ModuleEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Module {
                        module: cstr(&e.name),
                        taints: e.taints,
                        success: e.ret == 0,
                    },
                )
            }
            KIND_CHMOD => {
                let e: ChmodEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Chmod {
                        syscall: CHMOD_CALLS
                            .get(e.call as usize)
                            .copied()
                            .unwrap_or("unknown")
                            .into(),
                        filename: cstr(&e.filename),
                        fd: e.fd,
                        mode: format!("{:05o}", e.mode),
                        setuid: e.mode & S_ISUID != 0,
                        setgid: e.mode & S_ISGID != 0,
                    },
                )
            }
            KIND_SETNS => {
                let e: SetnsEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Setns {
                        fd: e.fd,
                        flags: e.nstype,
                        namespaces: ns_names(e.nstype),
                        success: e.ret == 0,
                        errno: (e.ret != 0).then_some(e.ret),
                    },
                )
            }
            KIND_MEMFD => {
                let e: MemfdEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Memfd {
                        name: cstr(&e.name),
                        flags: e.flags,
                        fd: e.fd,
                    },
                )
            }
            _ => {
                let e: OpenEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Open {
                        filename: cstr(&e.filename),
                        dfd: e.dfd,
                        flags: e.flags,
                    },
                )
            }
        })
    }

    /// Encodes the event in the kernel wire layout. Used by replay.
    pub fn encode(&self) -> Vec<u8> {
        let header = |kind| EventHeader {
            ktime_ns: self.ktime_ns,
            cgroup_id: self.cgroup_id,
            kind,
            pid: self.pid,
            tid: self.tid,
            ppid: self.ppid,
            uid: self.uid,
            gid: self.gid,
            comm: fixed(&self.comm),
        };
        match &self.body {
            EventBody::Exec {
                filename,
                args,
                args_truncated,
                unlinked_exe,
            } => {
                let (args, args_len, truncated) = encode_args(args, *args_truncated);
                write(&ExecEvent {
                    header: header(KIND_EXEC),
                    filename: fixed(filename),
                    args_len,
                    args_truncated: truncated.into(),
                    exe_flags: if unlinked_exe.is_some() {
                        EXE_UNLINKED
                    } else {
                        0
                    },
                    _pad: 0,
                    exe_name: fixed(unlinked_exe.as_deref().unwrap_or("")),
                    args,
                })
            }
            EventBody::Connect { dst_ip, dst_port } => {
                let (family, daddr) = match dst_ip {
                    IpAddr::V4(ip) => {
                        let mut a = [0u8; 16];
                        a[..4].copy_from_slice(&ip.octets());
                        (AF_INET, a)
                    }
                    IpAddr::V6(ip) => (AF_INET6, ip.octets()),
                };
                write(&ConnectEvent {
                    header: header(KIND_CONNECT),
                    daddr,
                    family,
                    dport: *dst_port,
                    _pad: 0,
                })
            }
            EventBody::Open {
                filename,
                dfd,
                flags,
            } => write(&OpenEvent {
                header: header(KIND_OPEN),
                dfd: *dfd,
                flags: *flags,
                filename: fixed(filename),
            }),
            EventBody::Cred {
                syscall,
                old_uid,
                new_uid,
                old_euid,
                new_euid,
                old_gid,
                new_gid,
                old_egid,
                new_egid,
                old_caps,
                new_caps,
                ..
            } => write(&CredEvent {
                header: header(KIND_CRED),
                old: Creds {
                    uid: *old_uid,
                    euid: *old_euid,
                    gid: *old_gid,
                    egid: *old_egid,
                    caps: *old_caps,
                },
                new: Creds {
                    uid: *new_uid,
                    euid: *new_euid,
                    gid: *new_gid,
                    egid: *new_egid,
                    caps: *new_caps,
                },
                call: CRED_CALLS.iter().position(|c| c == syscall).unwrap_or(0) as u32,
                _pad: 0,
            }),
            EventBody::Ptrace {
                request,
                target_pid,
                target_comm,
                success,
            } => write(&PtraceEvent {
                header: header(KIND_PTRACE),
                request: if request == "seize" {
                    PTRACE_SEIZE
                } else {
                    PTRACE_ATTACH
                },
                target_pid: *target_pid,
                ns_depth: 0,
                ret: if *success { 0 } else { -1 },
                target_comm: fixed(target_comm.as_deref().unwrap_or("")),
            }),
            EventBody::Module {
                module,
                taints,
                success,
            } => write(&ModuleEvent {
                header: header(KIND_MODULE),
                ret: if *success { 0 } else { -1 },
                taints: *taints,
                name: fixed(module),
            }),
            EventBody::Memfd { name, flags, fd } => write(&MemfdEvent {
                header: header(KIND_MEMFD),
                flags: *flags,
                fd: *fd,
                name: fixed(name),
            }),
            EventBody::Chmod {
                syscall,
                filename,
                fd,
                mode,
                ..
            } => write(&ChmodEvent {
                header: header(KIND_CHMOD),
                mode: u32::from_str_radix(mode, 8).unwrap_or(0),
                call: CHMOD_CALLS.iter().position(|c| c == syscall).unwrap_or(0) as u32,
                fd: *fd,
                _pad: 0,
                filename: fixed(filename),
            }),
            EventBody::Setns {
                fd,
                flags,
                success,
                errno,
                ..
            } => write(&SetnsEvent {
                header: header(KIND_SETNS),
                fd: *fd,
                nstype: *flags,
                ret: if *success { 0 } else { errno.unwrap_or(-1) },
                _pad: 0,
            }),
        }
    }
}

/// Where an event happened.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Not inside a container.
    Host,
    /// Inside a container that no known pod owns.
    Container,
    /// Inside a Kubernetes pod.
    Pod,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    pub scope: Scope,
    pub cgroup_id: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cgroup_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pod: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Process {
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: String,
}

/// One line of agent output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    /// RFC 3339 UTC timestamp.
    pub time: String,
    #[serde(flatten)]
    pub body: EventBody,
    pub process: Process,
    pub workload: Workload,
}

/// Formats nanoseconds since the Unix epoch as RFC 3339 with microseconds.
pub fn rfc3339(unix_ns: u64) -> String {
    let secs = unix_ns / 1_000_000_000;
    let micros = (unix_ns % 1_000_000_000) / 1_000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil-from-days conversion (Howard Hinnant), valid for dates after 1970.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + u64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{micros:06}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

#[cfg(test)]
pub(crate) fn sample(body: EventBody) -> RawEvent {
    RawEvent {
        ktime_ns: 1_000,
        cgroup_id: 42,
        pid: 100,
        tid: 101,
        ppid: 1,
        uid: 1000,
        gid: 1000,
        comm: "curl".into(),
        body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_every_kind() {
        for body in [
            EventBody::exec("/usr/bin/curl"),
            EventBody::Exec {
                filename: "/dev/fd/3".into(),
                args: vec!["x".into(), String::new(), "-v".into()],
                args_truncated: true,
                unlinked_exe: Some("memfd:x".into()),
            },
            EventBody::Cred {
                syscall: "setresuid".into(),
                old_uid: 1000,
                new_uid: 0,
                old_euid: 1000,
                new_euid: 0,
                old_gid: 1,
                new_gid: 2,
                old_egid: 3,
                new_egid: 4,
                old_caps: 0,
                new_caps: 0x1ff_ffff_ffff,
                to_root: true,
            },
            EventBody::Ptrace {
                request: "seize".into(),
                target_pid: 7,
                target_comm: Some("sshd".into()),
                success: false,
            },
            EventBody::Ptrace {
                request: "attach".into(),
                target_pid: 7,
                target_comm: None,
                success: true,
            },
            EventBody::Module {
                module: "dummy".into(),
                taints: 4096,
                success: true,
            },
            EventBody::Memfd {
                name: "payload".into(),
                flags: 1,
                fd: 3,
            },
            EventBody::Connect {
                dst_ip: "10.0.0.7".parse().unwrap(),
                dst_port: 443,
            },
            EventBody::Connect {
                dst_ip: "2001:db8::1".parse().unwrap(),
                dst_port: 80,
            },
            EventBody::Open {
                filename: "/etc/shadow".into(),
                dfd: -100,
                flags: 0x80000,
            },
        ] {
            let ev = sample(body);
            assert_eq!(RawEvent::decode(&ev.encode()).unwrap(), ev);
            let json = serde_json::to_string(&ev).unwrap();
            assert_eq!(serde_json::from_str::<RawEvent>(&json).unwrap(), ev);
        }
    }

    #[test]
    fn decodes_hand_built_connect_record() {
        let mut b = vec![0u8; 80];
        b[8..16].copy_from_slice(&77u64.to_ne_bytes());
        b[16..20].copy_from_slice(&KIND_CONNECT.to_ne_bytes());
        b[20..24].copy_from_slice(&9u32.to_ne_bytes());
        b[40..42].copy_from_slice(b"nc");
        b[56..60].copy_from_slice(&[192, 0, 2, 1]);
        b[72..74].copy_from_slice(&AF_INET.to_ne_bytes());
        b[74..76].copy_from_slice(&3333u16.to_ne_bytes());
        let ev = RawEvent::decode(&b).unwrap();
        assert_eq!((ev.cgroup_id, ev.pid, ev.comm.as_str()), (77, 9, "nc"));
        assert_eq!(
            ev.body,
            EventBody::Connect {
                dst_ip: "192.0.2.1".parse().unwrap(),
                dst_port: 3333,
            }
        );
        b[72] = 99;
        assert_eq!(RawEvent::decode(&b), Err(DecodeError::BadFamily(99)));
    }

    #[test]
    fn rejects_malformed_records() {
        assert_eq!(RawEvent::decode(&[0; 10]), Err(DecodeError::Short(10)));
        assert_eq!(RawEvent::decode(&[0; 56]), Err(DecodeError::UnknownKind(0)));
        let mut b = sample(EventBody::exec("/bin/sh")).encode();
        b.pop();
        assert_eq!(
            RawEvent::decode(&b),
            Err(DecodeError::BadLength {
                kind: KIND_EXEC,
                expected: 1416,
                got: 1415
            })
        );
    }

    #[test]
    fn handles_unterminated_and_invalid_utf8() {
        let mut b = sample(EventBody::exec("x")).encode();
        b[40..56].fill(b'a');
        b[56] = 0xff;
        let ev = RawEvent::decode(&b).unwrap();
        assert_eq!(ev.comm, "a".repeat(16));
        assert_eq!(ev.body, EventBody::exec("\u{fffd}"));
    }

    #[test]
    fn decodes_args() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(decode_args(b"", false), (vec![], false));
        assert_eq!(
            decode_args(b"sh\0-c\0id -u\0", false),
            (s(&["sh", "-c", "id -u"]), false)
        );
        assert_eq!(decode_args(b"a\0\0b\0", false), (s(&["a", "", "b"]), false));
        assert_eq!(decode_args(b"\0", false), (s(&[""]), false));
        assert_eq!(
            decode_args(b"a\0\xff\xfe\0", false),
            (s(&["a", "\u{fffd}\u{fffd}"]), false)
        );
        assert_eq!(decode_args(b"a\0bc", true), (s(&["a", "bc"]), true));
        let many = b"x\0".repeat(MAX_ARGS + 1);
        assert_eq!(decode_args(&many, false), (s(&["x"; MAX_ARGS]), true));
        assert!(!decode_args(&many[2..], false).1);
    }

    #[test]
    fn long_args_are_cut_on_encode() {
        let ev = sample(EventBody::Exec {
            filename: "/bin/x".into(),
            args: vec!["y".repeat(ARGS_LEN * 2)],
            args_truncated: false,
            unlinked_exe: None,
        });
        let EventBody::Exec {
            args,
            args_truncated,
            ..
        } = RawEvent::decode(&ev.encode()).unwrap().body
        else {
            unreachable!()
        };
        assert!(args_truncated);
        assert_eq!(args[0].len(), ARGS_LEN);
    }

    #[test]
    fn old_exec_records_still_parse() {
        let old = r#"{"type":"exec","filename":"/bin/sh"}"#;
        let b: EventBody = serde_json::from_str(old).unwrap();
        assert_eq!(b, EventBody::exec("/bin/sh"));
        assert_eq!(serde_json::to_string(&b).unwrap(), old);
    }

    #[test]
    fn formats_timestamps() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(
            rfc3339(1_709_210_096_123_456_000),
            "2024-02-29T12:34:56.123456Z"
        );
    }
}
