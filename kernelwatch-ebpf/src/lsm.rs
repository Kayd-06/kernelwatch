//! BPF LSM enforcement. Policy arrives from userspace as bit masks: each
//! entry of a hook owns one bit, and a decision is the intersection of the
//! entries that apply to the caller's cgroup with those that match the target.

use super::*;
use aya_ebpf::{
    Global,
    helpers::generated::{bpf_d_path, bpf_probe_read_kernel as read_kernel, bpf_send_signal},
    macros::lsm,
    maps::HashMap,
    programs::LsmContext,
};

const EPERM: i32 = 1;
const SIGKILL: u32 = 9;
const SOCK_STREAM: u16 = 1;
const ENAMETOOLONG: i64 = 36;
const BUF: usize = 4096;

/// Offsets baked in at load time, because `bpf_d_path` needs a typed pointer.
#[unsafe(no_mangle)]
static FILE_PATH_OFF: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static BPRM_FILE_OFF: Global<u32> = Global::new(0);

#[map]
static ENF_CONFIG: Array<EnforceConfig> = Array::with_max_entries(1, 0);
#[map]
static ENF_OPEN: LpmTrie<[u8; ENFORCE_PATH_LEN], PathHit> =
    LpmTrie::with_max_entries(MAX_ENFORCE, BPF_F_NO_PREALLOC);
#[map]
static ENF_EXEC: LpmTrie<[u8; ENFORCE_PATH_LEN], PathHit> =
    LpmTrie::with_max_entries(MAX_ENFORCE, BPF_F_NO_PREALLOC);
#[map]
static ENF_NET: LpmTrie<NetKey, u32> = LpmTrie::with_max_entries(MAX_ENFORCE, BPF_F_NO_PREALLOC);
/// Connect entries for each destination port.
#[map]
static ENF_PORTS: HashMap<u32, u32> = HashMap::with_max_entries(MAX_ENFORCE, 0);
#[map]
static ENF_CGROUPS: HashMap<u64, [u32; 4]> = HashMap::with_max_entries(MAX_ENFORCE_CGROUPS, 0);
/// Decisions by outcome.
#[map]
static ENF_COUNTS: PerCpuArray<u64> = PerCpuArray::with_max_entries(5, 0);

#[repr(C)]
struct PathBuf {
    prefix_len: u32,
    data: [u8; BUF],
}

#[map]
static ENF_BUF: PerCpuArray<PathBuf> = PerCpuArray::with_max_entries(1, 0);

/// Entries of `hook` that apply to the current task.
#[inline(always)]
fn applicable(cfg: &EnforceConfig, hook: usize) -> u32 {
    if cfg.mode == 0 {
        return 0;
    }
    // SAFETY: always callable from an LSM hook.
    let cg = unsafe { bpf_get_current_cgroup_id() };
    // SAFETY: the value is copied out at once.
    let scoped = unsafe { ENF_CGROUPS.get(&cg) }.map_or(0, |m| m[hook]);
    let mask = cfg.everywhere[hook] | scoped;
    if mask == 0 {
        return 0;
    }
    let Some(base) = CONFIG.get(0) else {
        return 0;
    };
    // The host init process and the agent itself are exempt.
    if (bpf_get_current_pid_tgid() >> 32) == 1 {
        return 0;
    }
    if base.pidns_inum == 0 {
        if (bpf_get_current_pid_tgid() >> 32) as u32 == cfg.agent_pid {
            return 0;
        }
    } else {
        // SAFETY: always callable from an LSM hook.
        let task = unsafe { bpf_get_current_task() };
        let leader: u64 = rd(task, base.task_group_leader_off);
        let pid = ns_pid(base, leader);
        if pid <= 1 || pid == cfg.agent_pid {
            return 0;
        }
    }
    mask
}

/// Applies the winning entry and returns the hook result and outcome.
#[inline(always)]
fn decide(cfg: &EnforceConfig, hook: usize, mask: u32) -> (u32, u32, i32) {
    let kill = mask & cfg.kill[hook];
    let pick = if kill != 0 { kill } else { mask };
    let slot = pick.trailing_zeros() & 31;
    let (outcome, ret) = match (cfg.mode, kill != 0) {
        (1, true) => {
            // SAFETY: SIGKILL is a valid signal number.
            unsafe { bpf_send_signal(SIGKILL) };
            (OUTCOME_KILL, -EPERM)
        }
        (1, false) => (OUTCOME_BLOCK, -EPERM),
        (_, true) => (OUTCOME_WOULD_KILL, 0),
        (_, false) => (OUTCOME_WOULD_BLOCK, 0),
    };
    if let Some(n) = ENF_COUNTS.get_ptr_mut(outcome) {
        // SAFETY: per-CPU slot.
        unsafe { *n += 1 };
    }
    (slot, outcome, ret)
}

/// SAFETY: `ev` must be a live reservation.
#[inline(always)]
unsafe fn head(ev: *mut EnforceEvent, cfg: &EnforceConfig, hook: u32, slot: u32, outcome: u32) {
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_ENFORCE);
        addr_of_mut!((*ev).hook).write(hook);
        addr_of_mut!((*ev).slot).write(slot);
        addr_of_mut!((*ev).generation).write(cfg.generation);
        addr_of_mut!((*ev).outcome).write(outcome);
        addr_of_mut!((*ev).daddr).write([0; 16]);
        addr_of_mut!((*ev).family).write(0);
        addr_of_mut!((*ev).dport).write(0);
        addr_of_mut!((*ev).flags).write(0);
        (*addr_of_mut!((*ev).filename))[0] = 0;
    }
}

#[inline(always)]
fn check_file<const HOOK: u32>(file: *const u8) -> i32 {
    let Some(cfg) = ENF_CONFIG.get(0) else {
        return 0;
    };
    let mask = applicable(cfg, HOOK as usize);
    if mask == 0 {
        return 0;
    }
    let Some(buf) = ENF_BUF.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: `buf` is this CPU's slot; `file` is a trusted pointer from the hook.
    unsafe {
        let data = addr_of_mut!((*buf).data).cast::<u8>();
        let path = file.wrapping_add(FILE_PATH_OFF.load() as usize);
        let n = bpf_d_path(path.cast(), data.cast(), BUF as u32);
        if n == -ENAMETOOLONG {
            // Longer than PATH_MAX cannot be resolved; fail closed.
            return if cfg.mode == 1 { -EPERM } else { 0 };
        }
        if n <= 1 {
            return 0;
        }
        addr_of_mut!((*buf).prefix_len).write((ENFORCE_PATH_LEN * 8) as u32);
        let key = &*buf.cast::<Key<[u8; ENFORCE_PATH_LEN]>>();
        let hit = if HOOK == HOOK_OPEN {
            ENF_OPEN.get(key)
        } else {
            ENF_EXEC.get(key)
        };
        let Some(hit) = hit else {
            return 0;
        };
        let mut m = hit.prefix;
        if hit.len as i64 == n - 1 {
            m |= hit.exact;
        }
        m &= mask;
        if m == 0 {
            return 0;
        }
        let (slot, outcome, ret) = decide(cfg, HOOK as usize, m);
        match EVENTS.reserve::<EnforceEvent>(0) {
            Some(mut entry) => {
                let ev = entry.as_mut_ptr();
                head(ev, cfg, HOOK, slot, outcome);
                if HOOK == HOOK_OPEN {
                    addr_of_mut!((*ev).flags).write(rd(file as u64, cfg.file_flags_off));
                }
                bpf_probe_read_kernel_str(
                    addr_of_mut!((*ev).filename).cast(),
                    PATH_LEN as u32,
                    data.cast(),
                );
                entry.submit(0);
            }
            None => count_drop(),
        }
        ret
    }
}

/// Set once the agent's own open reaches the hook, proving BPF LSM is live.
#[map]
static ENF_SEEN: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn self_test() {
    if ENF_CONFIG.get(0).is_some_and(|c| c.mode == ENFORCE_PROBE)
        && let Some(base) = CONFIG.get(0)
        && let Some(cfg) = ENF_CONFIG.get(0)
        && ids(base).0 == cfg.agent_pid
        && let Some(seen) = ENF_SEEN.get_ptr_mut(0)
    {
        // SAFETY: valid map slot.
        unsafe { *seen = 1 };
    }
}

#[lsm(hook = "file_open")]
pub fn lsm_file_open(ctx: LsmContext) -> i32 {
    self_test();
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return prev;
    }
    check_file::<HOOK_OPEN>(ctx.arg(0))
}

#[lsm(hook = "bprm_check_security")]
pub fn lsm_bprm_check(ctx: LsmContext) -> i32 {
    let prev: i32 = ctx.arg(1);
    if prev != 0 {
        return prev;
    }
    let bprm: *const u8 = ctx.arg(0);
    // SAFETY: a direct load keeps `file` a trusted pointer for `bpf_d_path`.
    let file = unsafe {
        bprm.wrapping_add(BPRM_FILE_OFF.load() as usize)
            .cast::<*const u8>()
            .read_volatile()
    };
    if file.is_null() {
        return 0;
    }
    check_file::<HOOK_EXEC>(file)
}

#[lsm(hook = "socket_connect")]
pub fn lsm_socket_connect(ctx: LsmContext) -> i32 {
    let prev: i32 = ctx.arg(3);
    if prev != 0 {
        return prev;
    }
    let Some(cfg) = ENF_CONFIG.get(0) else {
        return 0;
    };
    let mask = applicable(cfg, HOOK_CONNECT as usize);
    if mask == 0 {
        return 0;
    }
    let sock: u64 = ctx.arg(0);
    let sa: u64 = ctx.arg(1);
    let len: i32 = ctx.arg(2);
    let sk: u64 = rd(sock, cfg.socket_sk_off);
    if sk == 0 {
        return 0;
    }
    let sk_family: u16 = rd(sk, cfg.sock_family_off);
    if sk_family != AF_INET && sk_family != AF_INET6 {
        return 0;
    }
    let mut raw = [0u8; 24];
    // SAFETY: `raw` holds 24 bytes and the helper validates `sa`.
    let ok = unsafe {
        if len >= 24 {
            read_kernel(raw.as_mut_ptr().cast(), 24, sa as *const _)
        } else if len >= 8 {
            read_kernel(raw.as_mut_ptr().cast(), 8, sa as *const _)
        } else {
            return 0;
        }
    };
    if ok < 0 {
        return 0;
    }
    let family = u16::from_ne_bytes([raw[0], raw[1]]);
    let port = u16::from_be_bytes([raw[2], raw[3]]);
    let mut addr = [0u8; 16];
    let mut reported = [0u8; 16];
    let mut v4 = true;
    let mut out_family = AF_INET;
    if sk_family == AF_INET {
        // AF_UNSPEC disconnects a datagram socket, but TCP accepts it as AF_INET.
        if family == 0 {
            let kind: u16 = rd(sock, cfg.socket_type_off);
            if kind != SOCK_STREAM {
                return 0;
            }
        }
        addr[..4].copy_from_slice(&raw[4..8]);
        reported = addr;
    } else {
        if family != AF_INET6 || len < 24 {
            return 0;
        }
        out_family = AF_INET6;
        reported.copy_from_slice(&raw[8..24]);
        let mut mapped = reported[10] == 0xff && reported[11] == 0xff;
        let mut i = 0;
        while i < 10 {
            if reported[i] != 0 {
                mapped = false;
            }
            i += 1;
        }
        if mapped {
            addr[..4].copy_from_slice(&reported[12..16]);
        } else {
            v4 = false;
            addr = reported;
        }
    }
    let family = [if v4 { 4 } else { 6 }, 0, 0, 0];
    let key = Key::new(160, NetKey { family, addr });
    let mut m = ENF_NET.get(&key).copied().unwrap_or(0) | cfg.any_net;
    // The kernel sends connections to the unspecified address to loopback.
    if addr == [0; 16] {
        let mut lo = [0u8; 16];
        if v4 {
            lo[0] = 127;
            lo[3] = 1;
        } else {
            lo[15] = 1;
        }
        let key = Key::new(160, NetKey { family, addr: lo });
        m |= ENF_NET.get(&key).copied().unwrap_or(0);
    }
    m &= mask;
    if m == 0 {
        return 0;
    }
    // SAFETY: the value is copied out at once.
    m &= cfg.any_port
        | unsafe { ENF_PORTS.get(&(port as u32)) }
            .copied()
            .unwrap_or(0);
    if m == 0 {
        return 0;
    }
    let (slot, outcome, ret) = decide(cfg, HOOK_CONNECT as usize, m);
    match EVENTS.reserve::<EnforceEvent>(0) {
        Some(mut entry) => {
            let ev = entry.as_mut_ptr();
            // SAFETY: `ev` is a live reservation.
            unsafe {
                head(ev, cfg, HOOK_CONNECT, slot, outcome);
                addr_of_mut!((*ev).daddr).write(reported);
                addr_of_mut!((*ev).family).write(out_family);
                addr_of_mut!((*ev).dport).write(port);
            }
            entry.submit(0);
        }
        None => count_drop(),
    }
    ret
}
