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
}

/// # Safety
///
/// Implementors must be padding-free `#[repr(C)]` structs valid for any bit pattern.
unsafe trait Wire: Copy {}
unsafe impl Wire for ExecEvent {}
unsafe impl Wire for ConnectEvent {}
unsafe impl Wire for OpenEvent {}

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
            KIND_EXEC => {
                let e: ExecEvent = read(bytes);
                Self::from_header(
                    &e.header,
                    EventBody::Exec {
                        filename: cstr(&e.filename),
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
            EventBody::Exec { filename } => write(&ExecEvent {
                header: header(KIND_EXEC),
                filename: fixed(filename),
            }),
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
            EventBody::Exec {
                filename: "/usr/bin/curl".into(),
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
        let mut b = sample(EventBody::Exec {
            filename: "/bin/sh".into(),
        })
        .encode();
        b.pop();
        assert_eq!(
            RawEvent::decode(&b),
            Err(DecodeError::BadLength {
                kind: KIND_EXEC,
                expected: 312,
                got: 311
            })
        );
    }

    #[test]
    fn handles_unterminated_and_invalid_utf8() {
        let mut b = sample(EventBody::Exec {
            filename: "x".into(),
        })
        .encode();
        b[40..56].fill(b'a');
        b[56] = 0xff;
        let ev = RawEvent::decode(&b).unwrap();
        assert_eq!(ev.comm, "a".repeat(16));
        assert_eq!(
            ev.body,
            EventBody::Exec {
                filename: "\u{fffd}".into()
            }
        );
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
