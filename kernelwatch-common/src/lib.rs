//! Wire layout shared between the eBPF probes and the userspace agent.
//!
//! Every struct is `#[repr(C)]` and has no implicit padding, so the bytes
//! written to the ring buffer are fully initialised.

#![no_std]

pub const COMM_LEN: usize = 16;
pub const PATH_LEN: usize = 256;
/// Longest path prefix the in-kernel filter accepts, in bytes.
pub const PREFIX_LEN: usize = 64;
pub const MAX_PREFIXES: u32 = 64;
pub const RING_BUF_BYTES: u32 = 4 * 1024 * 1024;

pub const KIND_EXEC: u32 = 1;
pub const KIND_CONNECT: u32 = 2;
pub const KIND_OPEN: u32 = 3;

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

pub const MAP_EVENTS: &str = "EVENTS";
pub const MAP_PREFIXES: &str = "PREFIXES";
pub const MAP_DROPPED: &str = "DROPPED";
pub const MAP_CONFIG: &str = "CONFIG";

/// Kernel layout and namespace settings, filled in by the loader.
/// All `*_off` fields are byte offsets resolved from BTF.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Inode of the agent's PID namespace, or 0 in the initial namespace.
    pub pidns_inum: u32,
    pub task_real_parent_off: u32,
    pub task_tgid_off: u32,
    pub task_group_leader_off: u32,
    pub task_thread_pid_off: u32,
    pub pid_level_off: u32,
    pub pid_numbers_off: u32,
    pub upid_size: u32,
    pub upid_nr_off: u32,
    pub upid_ns_off: u32,
    pub pidns_inum_off: u32,
    pub _pad: u32,
}

/// Common prefix of every event. Size: 56 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventHeader {
    /// `bpf_ktime_get_ns`, i.e. `CLOCK_MONOTONIC`.
    pub ktime_ns: u64,
    pub cgroup_id: u64,
    pub kind: u32,
    /// Thread group id (what userspace calls the pid), in the agent's PID
    /// namespace. The same holds for `tid` and `ppid`.
    pub pid: u32,
    pub tid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub comm: [u8; COMM_LEN],
}

/// A successful `execve`. Size: 312 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecEvent {
    pub header: EventHeader,
    pub filename: [u8; PATH_LEN],
}

/// An outbound TCP connection attempt. Size: 80 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectEvent {
    pub header: EventHeader,
    /// Network byte order. IPv4 uses the first four bytes.
    pub daddr: [u8; 16],
    pub family: u16,
    /// Host byte order.
    pub dport: u16,
    pub _pad: u32,
}

/// An `openat` call whose path matched a watched prefix. Size: 320 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenEvent {
    pub header: EventHeader,
    pub dfd: i32,
    pub flags: u32,
    pub filename: [u8; PATH_LEN],
}

const _: () = assert!(size_of::<Config>() == 48);
const _: () = assert!(size_of::<EventHeader>() == 56);
const _: () = assert!(size_of::<ExecEvent>() == 312);
const _: () = assert!(size_of::<ConnectEvent>() == 80);
const _: () = assert!(size_of::<OpenEvent>() == 320);

/// Byte length of the event of the given kind.
pub const fn event_size(kind: u32) -> Option<usize> {
    match kind {
        KIND_EXEC => Some(size_of::<ExecEvent>()),
        KIND_CONNECT => Some(size_of::<ConnectEvent>()),
        KIND_OPEN => Some(size_of::<OpenEvent>()),
        _ => None,
    }
}

/// Why a path prefix cannot be installed in the filter map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrefixError {
    Empty,
    TooLong,
    ContainsNul,
}

/// Encodes a path prefix as the `(prefix_len_bits, data)` pair of an LPM trie key.
pub const fn encode_prefix(prefix: &[u8]) -> Result<(u32, [u8; PREFIX_LEN]), PrefixError> {
    if prefix.is_empty() {
        return Err(PrefixError::Empty);
    }
    if prefix.len() > PREFIX_LEN {
        return Err(PrefixError::TooLong);
    }
    let mut data = [0u8; PREFIX_LEN];
    let mut i = 0;
    while i < prefix.len() {
        if prefix[i] == 0 {
            return Err(PrefixError::ContainsNul);
        }
        data[i] = prefix[i];
        i += 1;
    }
    Ok(((prefix.len() * 8) as u32, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn header_offsets_are_stable() {
        assert_eq!(offset_of!(EventHeader, cgroup_id), 8);
        assert_eq!(offset_of!(EventHeader, kind), 16);
        assert_eq!(offset_of!(EventHeader, comm), 40);
        assert_eq!(offset_of!(ConnectEvent, daddr), 56);
        assert_eq!(offset_of!(OpenEvent, filename), 64);
    }

    #[test]
    fn sizes_by_kind() {
        assert_eq!(event_size(KIND_EXEC), Some(312));
        assert_eq!(event_size(KIND_CONNECT), Some(80));
        assert_eq!(event_size(KIND_OPEN), Some(320));
        assert_eq!(event_size(0), None);
    }

    #[test]
    fn encodes_prefix_in_bits() {
        let (bits, data) = encode_prefix(b"/etc/shadow").unwrap();
        assert_eq!(bits, 88);
        assert_eq!(&data[..11], b"/etc/shadow");
        assert!(data[11..].iter().all(|b| *b == 0));
    }

    #[test]
    fn rejects_invalid_prefixes() {
        assert_eq!(encode_prefix(b""), Err(PrefixError::Empty));
        assert_eq!(
            encode_prefix(&[b'a'; PREFIX_LEN + 1]),
            Err(PrefixError::TooLong)
        );
        assert_eq!(encode_prefix(b"/a\0b"), Err(PrefixError::ContainsNul));
        assert!(encode_prefix(&[b'a'; PREFIX_LEN]).is_ok());
    }
}
