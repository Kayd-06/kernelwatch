//! Kernel-side probes. Each probe writes one fixed-size event to `EVENTS`.

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    helpers::{
        bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_get_current_task, bpf_get_current_uid_gid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        generated::{bpf_probe_read_kernel_str, bpf_probe_read_user, bpf_probe_read_user_str},
    },
    macros::{map, tracepoint},
    maps::{Array, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::TracePointContext,
};
use core::ptr::addr_of_mut;
use kernelwatch_common::*;

mod lsm;

const BPF_F_NO_PREALLOC: u32 = 1;
const TCP_CLOSE: i32 = 7;
const TCP_SYN_SENT: i32 = 2;
const IPPROTO_TCP: u16 = 6;
#[cfg_attr(not(kw_legacy_open), allow(dead_code))]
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

#[inline(always)]
fn creds(cfg: &Config) -> Creds {
    // SAFETY: always callable from a tracepoint.
    let c: u64 = rd(unsafe { bpf_get_current_task() }, cfg.task_cred_off);
    Creds {
        uid: rd(c, cfg.cred_uid_off),
        euid: rd(c, cfg.cred_euid_off),
        gid: rd(c, cfg.cred_gid_off),
        egid: rd(c, cfg.cred_egid_off),
        caps: rd(c, cfg.cred_cap_eff_off),
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CredCall {
    old: Creds,
    call: u64,
}

/// Credentials seen on entry to a syscall that may change them.
#[map]
static CREDS: LruHashMap<u64, CredCall> = LruHashMap::with_max_entries(4096, 0);

/// Exec can move to another thread id, so its snapshot is keyed by process.
#[inline(always)]
fn exec_key() -> u64 {
    bpf_get_current_pid_tgid() & 0xffff_ffff_0000_0000
}

#[inline(always)]
fn cred_enter(key: u64, call: u64) -> u32 {
    if foreign() {
        return 0;
    }
    if let Some(cfg) = CONFIG.get(0) {
        let _ = CREDS.insert(
            &key,
            &CredCall {
                old: creds(cfg),
                call,
            },
            0,
        );
    }
    0
}

#[inline(always)]
fn cred_exit(key: u64) {
    // SAFETY: the value is copied out before removal.
    let Some(c) = (unsafe { CREDS.get(&key) }).copied() else {
        return;
    };
    let _ = CREDS.remove(&key);
    let Some(cfg) = CONFIG.get(0) else {
        return;
    };
    let new = creds(cfg);
    let old = c.old;
    if old.uid == new.uid
        && old.euid == new.euid
        && old.gid == new.gid
        && old.egid == new.egid
        && old.caps == new.caps
    {
        return;
    }
    let Some(mut entry) = EVENTS.reserve::<CredEvent>(0) else {
        count_drop();
        return;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_CRED);
        addr_of_mut!((*ev).old).write(old);
        addr_of_mut!((*ev).new).write(new);
        addr_of_mut!((*ev).call).write(c.call as u32);
        addr_of_mut!((*ev)._pad).write(0);
    }
    entry.submit(0);
}

macro_rules! cred_probe {
    ($($name:ident = $call:expr),*) => {$(
        #[tracepoint]
        pub fn $name(_ctx: TracePointContext) -> u32 {
            cred_enter(bpf_get_current_pid_tgid(), $call)
        }
    )*};
}

cred_probe!(
    on_setuid = 1,
    on_setgid = 2,
    on_setreuid = 3,
    on_setregid = 4,
    on_setresuid = 5,
    on_setresgid = 6,
    on_capset = 7
);

#[tracepoint]
pub fn on_cred_exit(_ctx: TracePointContext) -> u32 {
    cred_exit(bpf_get_current_pid_tgid());
    0
}

/// Remembers credentials so that setuid binaries are noticed in `on_exec`.
#[tracepoint]
pub fn on_execve(_ctx: TracePointContext) -> u32 {
    cred_enter(exec_key(), 0)
}

#[tracepoint]
pub fn on_exec(ctx: TracePointContext) -> u32 {
    if foreign() {
        return 0;
    }
    cred_exit(exec_key());
    // Field `__data_loc char[] filename`: low 16 bits hold the offset.
    let Ok(loc) = (unsafe { ctx.read_at::<u32>(8) }) else {
        return 0;
    };
    let Some(cfg) = CONFIG.get(0) else {
        return 0;
    };
    let Some(mut entry) = EVENTS.reserve::<ExecEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation; every field read later is initialised.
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
        addr_of_mut!((*ev).args_len).write(0);
        addr_of_mut!((*ev).args_truncated).write(0);
        addr_of_mut!((*ev).exe_flags).write(0);
        addr_of_mut!((*ev)._pad).write(0);
        (*addr_of_mut!((*ev).exe_name))[0] = 0;

        let mm: u64 = rd(bpf_get_current_task(), cfg.task_mm_off);
        if mm != 0 {
            let start: u64 = rd(mm, cfg.mm_arg_start_off);
            let end: u64 = rd(mm, cfg.mm_arg_end_off);
            if start != 0 && end > start {
                let mut len = end - start;
                if len > ARGS_LEN as u64 {
                    len = ARGS_LEN as u64;
                    addr_of_mut!((*ev).args_truncated).write(1);
                }
                // The stack of a fresh image is resident, so this read holds.
                if bpf_probe_read_user(
                    addr_of_mut!((*ev).args).cast(),
                    len as u32,
                    start as *const _,
                ) == 0
                {
                    addr_of_mut!((*ev).args_len).write(len as u32);
                }
            }

            // memfd files and deleted binaries have no links, whichever
            // path or execveat form was used to run them.
            let file: u64 = rd(mm, cfg.mm_exe_file_off);
            if file != 0 {
                let inode: u64 = rd(file, cfg.file_inode_off);
                if inode != 0 && rd::<u32>(inode, cfg.inode_nlink_off) == 0 {
                    addr_of_mut!((*ev).exe_flags).write(EXE_UNLINKED);
                    let dentry: u64 = rd(file, cfg.file_dentry_off);
                    let name: u64 = rd(dentry, cfg.dentry_name_off);
                    bpf_probe_read_kernel_str(
                        addr_of_mut!((*ev).exe_name).cast(),
                        NAME_LEN as u32,
                        name as *const _,
                    );
                }
            }
        }
    }
    entry.submit(0);
    0
}

/// Arguments of a ptrace or memfd_create call, kept until it returns.
#[repr(C)]
#[derive(Clone, Copy)]
struct Call {
    a: u64,
    b: u64,
}

#[map]
static CALLS: LruHashMap<u64, Call> = LruHashMap::with_max_entries(4096, 0);

const PTRACE_ATTACH: u64 = 16;
const PTRACE_SEIZE: u64 = 0x4206;

#[inline(always)]
fn take_call(ctx: &TracePointContext) -> Option<(Call, i32)> {
    let id = bpf_get_current_pid_tgid();
    // SAFETY: the value is copied out; `ret` is at offset 16 of sys_exit records.
    unsafe {
        let call = *CALLS.get(&id)?;
        let _ = CALLS.remove(&id);
        Some((call, ctx.read_at::<i64>(16).ok()? as i32))
    }
}

#[tracepoint]
pub fn on_ptrace(ctx: TracePointContext) -> u32 {
    // SAFETY: fixed offsets of `syscalls:sys_enter_ptrace`.
    let (Ok(a), Ok(b)) = (unsafe { ctx.read_at::<u64>(16) }, unsafe {
        ctx.read_at::<u64>(24)
    }) else {
        return 0;
    };
    if (a == PTRACE_ATTACH || a == PTRACE_SEIZE) && !foreign() {
        let _ = CALLS.insert(&bpf_get_current_pid_tgid(), &Call { a, b }, 0);
    }
    0
}

#[tracepoint]
pub fn on_ptrace_exit(ctx: TracePointContext) -> u32 {
    let Some((call, ret)) = take_call(&ctx) else {
        return 0;
    };
    let Some(cfg) = CONFIG.get(0) else {
        return 0;
    };
    // SAFETY: always callable from a tracepoint.
    let pid: u64 = rd(unsafe { bpf_get_current_task() }, cfg.task_thread_pid_off);
    let level: u32 = rd(pid, cfg.pid_level_off);
    let base = if cfg.pidns_inum == 0 {
        0
    } else {
        NS_LEVEL.get(0).copied().unwrap_or(level)
    };
    let Some(mut entry) = EVENTS.reserve::<PtraceEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_PTRACE);
        addr_of_mut!((*ev).request).write(call.a as u32);
        addr_of_mut!((*ev).target_pid).write(call.b as u32);
        addr_of_mut!((*ev).ns_depth).write(level.saturating_sub(base));
        addr_of_mut!((*ev).ret).write(ret);
        addr_of_mut!((*ev).target_comm).write([0; COMM_LEN]);
    }
    entry.submit(0);
    0
}

#[tracepoint]
pub fn on_memfd(ctx: TracePointContext) -> u32 {
    if foreign() {
        return 0;
    }
    // SAFETY: fixed offsets of `syscalls:sys_enter_memfd_create`.
    if let (Ok(a), Ok(b)) = (unsafe { ctx.read_at::<u64>(16) }, unsafe {
        ctx.read_at::<u64>(24)
    }) {
        let _ = CALLS.insert(&bpf_get_current_pid_tgid(), &Call { a, b }, 0);
    }
    0
}

/// Emits after the call so the name is resident and the result is known.
#[tracepoint]
pub fn on_memfd_exit(ctx: TracePointContext) -> u32 {
    let Some((call, fd)) = take_call(&ctx) else {
        return 0;
    };
    let Some(mut entry) = EVENTS.reserve::<MemfdEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_MEMFD);
        addr_of_mut!((*ev).flags).write(call.b as u32);
        addr_of_mut!((*ev).fd).write(fd);
        bpf_probe_read_user_str(
            addr_of_mut!((*ev).name).cast(),
            NAME_LEN as u32,
            call.a as *const _,
        );
    }
    entry.submit(0);
    0
}

/// Arguments of a chmod-family call, kept until it returns.
#[repr(C)]
#[derive(Clone, Copy)]
struct ChmodCall {
    filename: u64,
    fd: i32,
    mode: u32,
    call: u32,
}

#[map]
static CHMODS: LruHashMap<u64, ChmodCall> = LruHashMap::with_max_entries(4096, 0);

#[inline(always)]
fn chmod_enter(call: ChmodCall) {
    if call.mode & (S_ISUID | S_ISGID) != 0 && !foreign() {
        let _ = CHMODS.insert(&bpf_get_current_pid_tgid(), &call, 0);
    }
}

/// Legacy `chmod`, which exists on x86_64 but not on arm64.
#[cfg(kw_legacy_open)]
#[tracepoint]
#[cfg_attr(not(kw_legacy_open), allow(dead_code))]
pub fn on_chmod(ctx: TracePointContext) -> u32 {
    // SAFETY: fixed offsets of `syscalls:sys_enter_chmod`.
    if let (Ok(filename), Ok(mode)) = (unsafe { ctx.read_at::<u64>(16) }, unsafe {
        ctx.read_at::<u64>(24)
    }) {
        chmod_enter(ChmodCall {
            filename,
            fd: AT_FDCWD,
            mode: mode as u32,
            call: 0,
        });
    }
    0
}

#[tracepoint]
pub fn on_fchmod(ctx: TracePointContext) -> u32 {
    // SAFETY: fixed offsets of `syscalls:sys_enter_fchmod`.
    if let (Ok(fd), Ok(mode)) = (unsafe { ctx.read_at::<u64>(16) }, unsafe {
        ctx.read_at::<u64>(24)
    }) {
        chmod_enter(ChmodCall {
            filename: 0,
            fd: fd as i32,
            mode: mode as u32,
            call: 1,
        });
    }
    0
}

#[inline(always)]
fn fchmodat_enter(ctx: &TracePointContext, call: u32) {
    // SAFETY: fixed offsets of `syscalls:sys_enter_fchmodat` and `..._fchmodat2`.
    if let (Ok(dfd), Ok(filename), Ok(mode)) = (
        unsafe { ctx.read_at::<i64>(16) },
        unsafe { ctx.read_at::<u64>(24) },
        unsafe { ctx.read_at::<u64>(32) },
    ) {
        chmod_enter(ChmodCall {
            filename,
            fd: dfd as i32,
            mode: mode as u32,
            call,
        });
    }
}

#[tracepoint]
pub fn on_fchmodat(ctx: TracePointContext) -> u32 {
    fchmodat_enter(&ctx, 2);
    0
}

/// `fchmodat2` exists from Linux 6.6; the loader skips it when absent.
#[tracepoint]
pub fn on_fchmodat2(ctx: TracePointContext) -> u32 {
    fchmodat_enter(&ctx, 3);
    0
}

/// Reports the call once it succeeded, when the path is resident.
#[tracepoint]
pub fn on_chmod_exit(ctx: TracePointContext) -> u32 {
    let id = bpf_get_current_pid_tgid();
    // SAFETY: the value is copied out before removal; `ret` is at offset 16.
    let Some(call) = (unsafe { CHMODS.get(&id) }).copied() else {
        return 0;
    };
    let _ = CHMODS.remove(&id);
    let Ok(ret) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };
    if ret != 0 {
        return 0;
    }
    let Some(mut entry) = EVENTS.reserve::<ChmodEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_CHMOD);
        addr_of_mut!((*ev).mode).write(call.mode);
        addr_of_mut!((*ev).call).write(call.call);
        addr_of_mut!((*ev).fd).write(call.fd);
        addr_of_mut!((*ev)._pad).write(0);
        (*addr_of_mut!((*ev).filename))[0] = 0;
        if call.filename != 0 {
            bpf_probe_read_user_str(
                addr_of_mut!((*ev).filename).cast(),
                PATH_LEN as u32,
                call.filename as *const _,
            );
        }
    }
    entry.submit(0);
    0
}

/// Arguments of a `setns` call, kept until it returns.
#[repr(C)]
#[derive(Clone, Copy)]
struct SetnsCall {
    fd: i32,
    nstype: u32,
}

#[map]
static SETNS: LruHashMap<u64, SetnsCall> = LruHashMap::with_max_entries(4096, 0);

#[tracepoint]
pub fn on_setns(ctx: TracePointContext) -> u32 {
    if foreign() {
        return 0;
    }
    // SAFETY: fixed offsets of `syscalls:sys_enter_setns`.
    if let (Ok(fd), Ok(nstype)) = (unsafe { ctx.read_at::<u64>(16) }, unsafe {
        ctx.read_at::<u64>(24)
    }) {
        let _ = SETNS.insert(
            &bpf_get_current_pid_tgid(),
            &SetnsCall {
                fd: fd as i32,
                nstype: nstype as u32,
            },
            0,
        );
    }
    0
}

/// Reports the namespace type and whether the call succeeded.
#[tracepoint]
pub fn on_setns_exit(ctx: TracePointContext) -> u32 {
    let id = bpf_get_current_pid_tgid();
    // SAFETY: the value is copied out before removal; `ret` is at offset 16.
    let Some(call) = (unsafe { SETNS.get(&id) }).copied() else {
        return 0;
    };
    let _ = SETNS.remove(&id);
    let Ok(ret) = (unsafe { ctx.read_at::<i64>(16) }) else {
        return 0;
    };
    let Some(mut entry) = EVENTS.reserve::<SetnsEvent>(0) else {
        count_drop();
        return 0;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_SETNS);
        addr_of_mut!((*ev).fd).write(call.fd);
        addr_of_mut!((*ev).nstype).write(call.nstype);
        addr_of_mut!((*ev).ret).write(ret as i32);
        addr_of_mut!((*ev)._pad).write(0);
    }
    entry.submit(0);
    0
}

#[inline(always)]
fn emit_module(ret: i32, taints: u32, name: *const u8) {
    let Some(mut entry) = EVENTS.reserve::<ModuleEvent>(0) else {
        count_drop();
        return;
    };
    let ev = entry.as_mut_ptr();
    // SAFETY: `ev` is a live reservation.
    unsafe {
        fill_header(addr_of_mut!((*ev).header), KIND_MODULE);
        addr_of_mut!((*ev).ret).write(ret);
        addr_of_mut!((*ev).taints).write(taints);
        if name.is_null()
            || bpf_probe_read_kernel_str(
                addr_of_mut!((*ev).name).cast(),
                NAME_LEN as u32,
                name.cast(),
            ) < 0
        {
            (*addr_of_mut!((*ev).name))[0] = 0;
        }
    }
    entry.submit(0);
}

#[tracepoint]
pub fn on_module_load(ctx: TracePointContext) -> u32 {
    if foreign() {
        return 0;
    }
    // SAFETY: fixed offsets of `module:module_load`.
    unsafe {
        if let (Ok(taints), Ok(loc)) = (ctx.read_at::<u32>(8), ctx.read_at::<u32>(12)) {
            let name = ctx.as_ptr().cast::<u8>().add((loc & 0xffff) as usize);
            emit_module(0, taints, name);
        }
    }
    0
}

/// Failed `init_module` and `finit_module` calls, which never reach
/// `module_load`. `EEXIST` only means the module is already there.
#[tracepoint]
pub fn on_module_exit(ctx: TracePointContext) -> u32 {
    // SAFETY: `ret` is at offset 16 of sys_exit records.
    if let Ok(ret) = unsafe { ctx.read_at::<i64>(16) }
        && ret < 0
        && ret != -17
        && !foreign()
    {
        emit_module(ret as i32, 0, core::ptr::null());
    }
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
