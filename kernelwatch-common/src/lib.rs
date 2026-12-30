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
pub const KIND_CRED: u32 = 4;
pub const KIND_PTRACE: u32 = 5;
pub const KIND_MODULE: u32 = 6;
pub const KIND_MEMFD: u32 = 7;
/// A successful chmod-family call that set `S_ISUID` or `S_ISGID`.
/// Numbered after `KIND_ENFORCE` (8).
pub const KIND_CHMOD: u32 = 9;
/// A `setns` call.
/// Numbered after `KIND_ENFORCE` (8) and `KIND_CHMOD` (9, see the chmod PR).
pub const KIND_SETNS: u32 = 10;

/// Most command-line bytes captured per exec, including separators.
pub const ARGS_LEN: usize = 1024;
/// Most command-line arguments kept per exec.
pub const MAX_ARGS: usize = 16;
pub const NAME_LEN: usize = 64;

/// `ExecEvent::exe_flags`: the executed file has no directory link.
pub const EXE_UNLINKED: u32 = 1;

/// Which call changed credentials, in `CredEvent::call`.
pub const CRED_CALLS: [&str; 8] = [
    "execve",
    "setuid",
    "setgid",
    "setreuid",
    "setregid",
    "setresuid",
    "setresgid",
    "capset",
];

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
    pub task_mm_off: u32,
    pub task_cred_off: u32,
    pub mm_arg_start_off: u32,
    pub mm_arg_end_off: u32,
    pub mm_exe_file_off: u32,
    pub file_dentry_off: u32,
    pub file_inode_off: u32,
    pub dentry_name_off: u32,
    pub inode_nlink_off: u32,
    pub cred_uid_off: u32,
    pub cred_gid_off: u32,
    pub cred_euid_off: u32,
    pub cred_egid_off: u32,
    pub cred_cap_eff_off: u32,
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

/// A successful `execve`. Size: 1416 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecEvent {
    pub header: EventHeader,
    pub filename: [u8; PATH_LEN],
    /// Valid bytes in `args`.
    pub args_len: u32,
    /// Nonzero when the argument block was longer than `ARGS_LEN`.
    pub args_truncated: u32,
    pub exe_flags: u32,
    pub _pad: u32,
    /// Name of the executed file when it is unlinked, e.g. `memfd:payload`.
    pub exe_name: [u8; NAME_LEN],
    /// NUL-separated arguments as laid out on the new stack.
    pub args: [u8; ARGS_LEN],
}

/// Snapshot of a task's credentials. Size: 24 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Creds {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
    /// Effective capability set.
    pub caps: u64,
}

/// Credentials changed by a syscall or by exec. Size: 112 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredEvent {
    pub header: EventHeader,
    pub old: Creds,
    pub new: Creds,
    /// Index into `CRED_CALLS`.
    pub call: u32,
    pub _pad: u32,
}

/// A `ptrace` attach attempt. Size: 88 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PtraceEvent {
    pub header: EventHeader,
    pub request: u32,
    /// Target pid. The kernel reports it in the caller's namespace.
    pub target_pid: u32,
    /// How many PID namespace levels the caller is below the agent.
    pub ns_depth: u32,
    /// Syscall result: 0 or a negative errno.
    pub ret: i32,
    /// Filled in by userspace.
    pub target_comm: [u8; COMM_LEN],
}

/// A kernel module load or failed attempt. Size: 128 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleEvent {
    pub header: EventHeader,
    /// 0 when loaded, otherwise a negative errno.
    pub ret: i32,
    pub taints: u32,
    pub name: [u8; NAME_LEN],
}

/// A `memfd_create` call. Size: 128 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemfdEvent {
    pub header: EventHeader,
    pub flags: u32,
    /// The new fd or a negative errno.
    pub fd: i32,
    pub name: [u8; NAME_LEN],
}

/// Which call changed the mode, in `ChmodEvent::call`.
pub const CHMOD_CALLS: [&str; 4] = ["chmod", "fchmod", "fchmodat", "fchmodat2"];

pub const S_ISUID: u32 = 0o4000;
pub const S_ISGID: u32 = 0o2000;

/// A chmod-family call that set the setuid or setgid bit. Size: 328 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChmodEvent {
    pub header: EventHeader,
    /// The requested mode.
    pub mode: u32,
    /// Index into `CHMOD_CALLS`.
    pub call: u32,
    /// The fd for `fchmod`, the directory fd for `fchmodat*`, or `AT_FDCWD`.
    pub fd: i32,
    pub _pad: u32,
    /// The path argument; empty for `fchmod`.
    pub filename: [u8; PATH_LEN],
}

/// Namespace type flags accepted by `setns`, in `CLONE_NEW*` bit order.
pub const NS_TYPES: [(u32, &str); 8] = [
    (0x0002_0000, "mnt"),
    (0x0200_0000, "cgroup"),
    (0x0400_0000, "uts"),
    (0x0800_0000, "ipc"),
    (0x1000_0000, "user"),
    (0x2000_0000, "pid"),
    (0x4000_0000, "net"),
    (0x0000_0080, "time"),
];

/// A `setns` call. Size: 72 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetnsEvent {
    pub header: EventHeader,
    /// The namespace fd.
    pub fd: i32,
    /// The requested namespace type, or 0 for any type.
    pub nstype: u32,
    /// 0 on success, otherwise a negative errno.
    pub ret: i32,
    pub _pad: u32,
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

const _: () = assert!(size_of::<Config>() == 104);
const _: () = assert!(size_of::<CredEvent>() == 112);
const _: () = assert!(size_of::<PtraceEvent>() == 88);
const _: () = assert!(size_of::<ModuleEvent>() == 128);
const _: () = assert!(size_of::<MemfdEvent>() == 128);
const _: () = assert!(size_of::<EventHeader>() == 56);
const _: () = assert!(size_of::<ExecEvent>() == 1416);
const _: () = assert!(size_of::<ConnectEvent>() == 80);
const _: () = assert!(size_of::<OpenEvent>() == 320);
const _: () = assert!(size_of::<ChmodEvent>() == 328);
const _: () = assert!(size_of::<SetnsEvent>() == 72);

/// Byte length of the event of the given kind.
pub const fn event_size(kind: u32) -> Option<usize> {
    match kind {
        KIND_EXEC => Some(size_of::<ExecEvent>()),
        KIND_CONNECT => Some(size_of::<ConnectEvent>()),
        KIND_OPEN => Some(size_of::<OpenEvent>()),
        KIND_CRED => Some(size_of::<CredEvent>()),
        KIND_PTRACE => Some(size_of::<PtraceEvent>()),
        KIND_MODULE => Some(size_of::<ModuleEvent>()),
        KIND_MEMFD => Some(size_of::<MemfdEvent>()),
        KIND_CHMOD => Some(size_of::<ChmodEvent>()),
        KIND_SETNS => Some(size_of::<SetnsEvent>()),
        KIND_ENFORCE => Some(size_of::<EnforceEvent>()),
        _ => None,
    }
}

pub const KIND_ENFORCE: u32 = 8;

/// Enforcement entries per hook. Each entry owns one bit of a mask.
pub const MAX_ENFORCE: u32 = 32;
/// Longest path an enforcement entry can name.
pub const ENFORCE_PATH_LEN: usize = 128;
pub const MAX_ENFORCE_CGROUPS: u32 = 16384;

pub const HOOK_OPEN: u32 = 0;
pub const HOOK_EXEC: u32 = 1;
pub const HOOK_CONNECT: u32 = 2;

/// `EnforceConfig::mode` used to check that the hooks run.
pub const ENFORCE_PROBE: u32 = 3;

pub const OUTCOME_BLOCK: u32 = 1;
pub const OUTCOME_KILL: u32 = 2;
pub const OUTCOME_WOULD_BLOCK: u32 = 3;
pub const OUTCOME_WOULD_KILL: u32 = 4;

/// Global enforcement settings. `mode`: 0 off, 1 enforce, 2 dry run.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnforceConfig {
    pub mode: u32,
    pub generation: u32,
    /// Entries per hook that apply to every cgroup.
    pub everywhere: [u32; 3],
    /// Connect entries that match any destination address.
    pub any_net: u32,
    /// Kill entries per hook. They win over block entries.
    pub kill: [u32; 3],
    /// The agent's own process, which is never subject to enforcement.
    pub agent_pid: u32,
    pub file_flags_off: u32,
    pub socket_sk_off: u32,
    pub sock_family_off: u32,
    /// Connect entries that match any port.
    pub any_port: u32,
    pub socket_type_off: u32,
}

/// Value of a path trie node.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PathHit {
    /// Entries whose prefix covers this node.
    pub prefix: u32,
    /// Entries that name exactly this node's path.
    pub exact: u32,
    pub len: u32,
}

/// Key of the connect trie. `family` is 4 or 6.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NetKey {
    pub family: [u8; 4],
    pub addr: [u8; 16],
}

/// A decision taken by an LSM hook. Size: 352 bytes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnforceEvent {
    pub header: EventHeader,
    pub hook: u32,
    pub slot: u32,
    pub generation: u32,
    pub outcome: u32,
    pub daddr: [u8; 16],
    pub family: u16,
    pub dport: u16,
    pub flags: u32,
    pub filename: [u8; PATH_LEN],
}

const _: () = assert!(size_of::<EnforceConfig>() == 60);
const _: () = assert!(size_of::<EnforceEvent>() == 352);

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
        assert_eq!(event_size(KIND_EXEC), Some(1416));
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
