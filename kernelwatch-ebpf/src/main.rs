//! Kernel-side probes. Each probe writes one fixed-size event to `EVENTS`.

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        generated::{bpf_probe_read_kernel_str, bpf_probe_read_user_str},
    },
    macros::{map, tracepoint},
    maps::{Array, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::TracePointContext,
};
use core::ptr::addr_of_mut;
use kernelwatch_common::*;

const BPF_F_NO_PREALLOC: u32 = 1;
const TCP_CLOSE: i32 = 7;
const TCP_SYN_SENT: i32 = 2;
const IPPROTO_TCP: u16 = 6;
#[cfg(kw_legacy_open)]
const AT_FDCWD: i32 = -100;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(RING_BUF_BYTES, 0);

#[map]
static PREFIXES: LpmTrie<[u8; PREFIX_LEN], u32> =
    LpmTrie::with_max_entries(MAX_PREFIXES, BPF_F_NO_PREALLOC);

/// Events lost because the ring buffer was full.
#[map]
static DROPPED: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Per-CPU lookup key for the prefix filter. Tracepoint probes are not
/// re-entered on the same CPU, so a single slot is enough.
#[repr(C)]
struct Scratch {
    prefix_len: u32,
    /// One spare byte for the NUL the read helper always appends.
    data: [u8; PREFIX_LEN + 4],
}

#[map]
static SCRATCH: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

#[map]
static CONFIG: Array<Config> = Array::with_max_entries(1, 0);

/// Nesting level of the agent's PID namespace, learned from the first task
/// seen directly inside it.
#[map]
static NS_LEVEL: Array<u32> = Array::with_max_entries(1, 0);

#[inline(always)]
fn count_drop() {
    if let Some(n) = DROPPED.get_ptr_mut(0) {
        // SAFETY: per-CPU slot, only touched by this CPU.
        unsafe { *n += 1 };
    }
}

#[inline(always)]
fn rd<T: Default>(addr: u64, off: u32) -> T {
    // SAFETY: the probe-read helper validates the address.
    unsafe { bpf_probe_read_kernel((addr + off as u64) as *const T) }.unwrap_or_default()
}

#[inline(always)]
fn upid(cfg: &Config, pid: u64, level: u32) -> u64 {
    pid + (cfg.pid_numbers_off + level * cfg.upid_size) as u64
}

#[inline(always)]
fn in_agent_ns(cfg: &Config, upid: u64) -> bool {
    let ns: u64 = rd(upid, cfg.upid_ns_off);
    ns != 0 && rd::<u32>(ns, cfg.pidns_inum_off) == cfg.pidns_inum
}

/// Returns the PID of `task` as seen from the agent's namespace, or 0 if the
/// task lives outside it.
#[inline(always)]
fn ns_pid(cfg: &Config, task: u64) -> u32 {
    let pid: u64 = rd(task, cfg.task_thread_pid_off);
    if pid == 0 {
        return 0;
    }
    let level: u32 = rd(pid, cfg.pid_level_off);
    let Some(slot) = NS_LEVEL.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: valid map slot.
    let mut target = unsafe { *slot };
    if target == 0 {
        if level == 0 || !in_agent_ns(cfg, upid(cfg, pid, level)) {
            return 0;
        }
        target = level;
        unsafe { *slot = level };
    }
    if level < target {
        return 0;
    }
    let u = upid(cfg, pid, target);
    if in_agent_ns(cfg, u) {
        rd(u, cfg.upid_nr_off)
    } else {
        0
    }
}

/// (pid, tid, ppid) of the current task.
#[inline(always)]
fn ids(cfg: &Config) -> (u32, u32, u32) {
    // SAFETY: always callable from a tracepoint.
    let task = unsafe { bpf_get_current_task() };
    let parent: u64 = rd(task, cfg.task_real_parent_off);
    if cfg.pidns_inum == 0 {
        let id = bpf_get_current_pid_tgid();
        return ((id >> 32) as u32, id as u32, rd(parent, cfg.task_tgid_off));
    }
    let leader: u64 = rd(task, cfg.task_group_leader_off);
    let parent_leader: u64 = rd(parent, cfg.task_group_leader_off);
    (
        ns_pid(cfg, leader),
        ns_pid(cfg, task),
        ns_pid(cfg, parent_leader),
    )
}

/// True when the current task is outside the agent's PID namespace.
#[inline(always)]
fn foreign() -> bool {
    match CONFIG.get(0) {
        // SAFETY: always callable from a tracepoint.
        Some(cfg) if cfg.pidns_inum != 0 => ns_pid(cfg, unsafe { bpf_get_current_task() }) == 0,
        Some(_) => false,
        None => true,
    }
}

/// SAFETY: `h` must point to writable memory sized for an `EventHeader`.
#[inline(always)]
unsafe fn fill_header(h: *mut EventHeader, kind: u32) {
    let (pid, tid, ppid) = match CONFIG.get(0) {
        Some(cfg) => ids(cfg),
        None => (0, 0, 0),
    };
    let uid_gid = bpf_get_current_uid_gid();
    unsafe {
        h.write(EventHeader {
            ktime_ns: bpf_ktime_get_ns(),
            cgroup_id: bpf_get_current_cgroup_id(),
            kind,
            pid,
            tid,
            ppid,
            uid: uid_gid as u32,
            gid: (uid_gid >> 32) as u32,
            comm: bpf_get_current_comm().unwrap_or([0; COMM_LEN]),
        });
    }
}

#[tracepoint]
pub fn on_exec(ctx: TracePointContext) -> u32 {
    if foreign() {
        return 0;
    }
    // Field `__data_loc char[] filename`: low 16 bits hold the offset.
    let Ok(loc) = (unsafe { ctx.read_at::<u32>(8) }) else {
        return 0;
    };
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation; every field is initialised before submit.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_EXEC);
        let src = ctx.as_ptr().cast::<u8>().add((loc & 0xffff) as usize);
        if bpf_probe_read_kernel_str(
            addr_of_mut!((*ev).filename).cast(),
            PATH_LEN as u32,
            src.cast(),
        ) < 0
        {
            (*addr_of_mut!((*ev).filename))[0] = 0;
        }
    }
    entry.submit(0);
    0
}

#[tracepoint]
pub fn on_connect(ctx: TracePointContext) -> u32 {
    let _ = try_connect(&ctx);
    0
}

#[inline(always)]
fn try_connect(ctx: &TracePointContext) -> Result<(), i32> {
    // Layout of `sock:inet_sock_set_state`; the loader checks it against tracefs.
    // SAFETY: fixed offsets inside the tracepoint record.
    unsafe {
        if ctx.read_at::<i32>(20)? != TCP_SYN_SENT
            || ctx.read_at::<i32>(16)? != TCP_CLOSE
            || ctx.read_at::<u16>(30)? != IPPROTO_TCP
        {
            return Ok(());
        }
        if foreign() {
            return Ok(());
        }
        let family = ctx.read_at::<u16>(28)?;
        let daddr = match family {
            AF_INET => {
                let a = ctx.read_at::<[u8; 4]>(36)?;
                [a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            }
            AF_INET6 => ctx.read_at::<[u8; 16]>(56)?,
            _ => return Ok(()),
        };
        let dport = ctx.read_at::<u16>(26)?;

        let Some(mut entry) = EVENTS.reserve::<ConnectEvent>(0) else {
            count_drop();
            return Ok(());
        };
        let ev = entry.as_mut_ptr();
        fill_header(addr_of_mut!((*ev).header), KIND_CONNECT);
        addr_of_mut!((*ev).daddr).write(daddr);
        addr_of_mut!((*ev).family).write(family);
        addr_of_mut!((*ev).dport).write(dport);
        addr_of_mut!((*ev)._pad).write(0);
        entry.submit(0);
    }
    Ok(())
}

#[tracepoint]
pub fn on_openat(ctx: TracePointContext) -> u32 {
    // Layout of `syscalls:sys_enter_openat`.
    let _ = try_open(&ctx, 16, 24, 32);
    0
}

/// Legacy `open`, which musl still uses on x86_64. arm64 has no such syscall.
#[cfg(kw_legacy_open)]
#[tracepoint]
pub fn on_open(ctx: TracePointContext) -> u32 {
    let _ = try_open(&ctx, 0, 16, 24);
    0
}

/// Arguments of an open whose path could not be read on entry.
#[repr(C)]
#[derive(Clone, Copy)]
struct Pending {
    filename: u64,
    dfd: i32,
    flags: u32,
}

/// Probes cannot take page faults, so a path on a page that is not resident
/// yet is unreadable at entry. Those calls are retried when the syscall
/// returns, after the kernel has faulted the page in.
#[map]
static PENDING: LruHashMap<u64, Pending> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
pub fn on_open_exit(_ctx: TracePointContext) -> u32 {
    let id = bpf_get_current_pid_tgid();
    // SAFETY: the value is copied out before removal.
    if let Some(p) = unsafe { PENDING.get(&id) }.copied() {
        let _ = PENDING.remove(&id);
        emit_open(p);
    }
    0
}

#[inline(always)]
fn try_open(
    ctx: &TracePointContext,
    dfd_off: usize,
    name_off: usize,
    flags_off: usize,
) -> Result<(), i32> {
    // SAFETY: fixed offsets inside the tracepoint record.
    unsafe {
        if foreign() {
            return Ok(());
        }
        let filename = ctx.read_at::<u64>(name_off)?;
        // Offset 0 is the tracepoint header and stands for "no dfd argument".
        #[cfg(kw_legacy_open)]
        let dfd = if dfd_off == 0 {
            AT_FDCWD
        } else {
            ctx.read_at::<i32>(dfd_off)?
        };
        #[cfg(not(kw_legacy_open))]
        let dfd = ctx.read_at::<i32>(dfd_off)?;
        let flags = ctx.read_at::<u32>(flags_off)?;
        let call = Pending {
            filename,
            dfd,
            flags,
        };
        if !emit_open(call) && filename != 0 {
            let _ = PENDING.insert(&bpf_get_current_pid_tgid(), &call, 0);
        }
    }
    Ok(())
}

/// Emits an event if the path matches. Returns false if the path was unreadable.
#[inline(always)]
fn emit_open(call: Pending) -> bool {
    // SAFETY: `key` is this CPU's slot and `ev` is a live reservation.
    unsafe {
        let Some(key) = SCRATCH.get_ptr_mut(0) else {
            return true;
        };
        addr_of_mut!((*key).prefix_len).write((PREFIX_LEN * 8) as u32);
        let data = addr_of_mut!((*key).data);
        let n = bpf_probe_read_user_str(
            data.cast(),
            (PREFIX_LEN + 1) as u32,
            call.filename as *const _,
        );
        if n < 0 {
            return false;
        }
        // `Scratch` starts with the same layout as `Key<[u8; PREFIX_LEN]>`.
        if n <= 1
            || PREFIXES
                .get(&*key.cast::<Key<[u8; PREFIX_LEN]>>())
                .is_none()
        {
            return true;
        }
        let Some(mut entry) = EVENTS.reserve::<OpenEvent>(0) else {
            count_drop();
            return true;
        };
        let ev = entry.as_mut_ptr();
        fill_header(addr_of_mut!((*ev).header), KIND_OPEN);
        addr_of_mut!((*ev).dfd).write(call.dfd);
        addr_of_mut!((*ev).flags).write(call.flags);
        if bpf_probe_read_user_str(
            addr_of_mut!((*ev).filename).cast(),
            PATH_LEN as u32,
            call.filename as *const _,
        ) < 0
        {
            entry.discard(0);
            return false;
        }
        entry.submit(0);
    }
    true
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
