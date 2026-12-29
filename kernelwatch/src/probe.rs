//! Loading and attaching the eBPF probes.

use crate::{btf::Btf, filter::PathFilter};
use anyhow::{Context, Result, bail, ensure};
use aya::{
    Ebpf,
    maps::{
        Array, MapData, PerCpuArray, RingBuf,
        lpm_trie::{Key, LpmTrie},
    },
    programs::{
        TracePoint,
        perf_event::{PerfEventConfig, PerfEventGroup, PerfEventScope},
    },
};
use kernelwatch_common::*;
use std::{fs, path::Path};
use tokio::io::{Interest, unix::AsyncFd};

static EMBEDDED: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/kernelwatch.o"));

struct Probe {
    program: &'static str,
    category: &'static str,
    name: &'static str,
    /// Field offsets hard-coded in `kernelwatch-ebpf`.
    fields: &'static [(&'static str, u32)],
}

impl Probe {
    /// `open` does not exist on architectures such as arm64.
    fn enabled(&self) -> bool {
        if self.program.starts_with("on_module") {
            // Absent on kernels built without module support.
            return read_tracefs(self, "id").is_ok();
        }
        self.program != "on_open" || cfg!(target_arch = "x86_64")
    }
}

const RET: &[(&str, u32)] = &[("ret", 16)];

const fn sys(
    program: &'static str,
    name: &'static str,
    fields: &'static [(&'static str, u32)],
) -> Probe {
    Probe {
        program,
        category: "syscalls",
        name,
        fields,
    }
}

const PROBES: [Probe; 27] = [
    Probe {
        program: "on_exec",
        category: "sched",
        name: "sched_process_exec",
        fields: &[("filename", 8)],
    },
    Probe {
        program: "on_connect",
        category: "sock",
        name: "inet_sock_set_state",
        fields: &[
            ("oldstate", 16),
            ("newstate", 20),
            ("dport", 26),
            ("family", 28),
            ("protocol", 30),
            ("daddr", 36),
            ("daddr_v6", 56),
        ],
    },
    Probe {
        program: "on_openat",
        category: "syscalls",
        name: "sys_enter_openat",
        fields: &[("dfd", 16), ("filename", 24), ("flags", 32)],
    },
    Probe {
        program: "on_open",
        category: "syscalls",
        name: "sys_enter_open",
        fields: &[("filename", 16), ("flags", 24)],
    },
    sys("on_setuid", "sys_enter_setuid", &[]),
    sys("on_setgid", "sys_enter_setgid", &[]),
    sys("on_setreuid", "sys_enter_setreuid", &[]),
    sys("on_setregid", "sys_enter_setregid", &[]),
    sys("on_setresuid", "sys_enter_setresuid", &[]),
    sys("on_setresgid", "sys_enter_setresgid", &[]),
    sys("on_capset", "sys_enter_capset", &[]),
    sys("on_cred_exit", "sys_exit_setuid", &[]),
    sys("on_cred_exit", "sys_exit_setgid", &[]),
    sys("on_cred_exit", "sys_exit_setreuid", &[]),
    sys("on_cred_exit", "sys_exit_setregid", &[]),
    sys("on_cred_exit", "sys_exit_setresuid", &[]),
    sys("on_cred_exit", "sys_exit_setresgid", &[]),
    sys("on_cred_exit", "sys_exit_capset", &[]),
    sys("on_execve", "sys_enter_execve", &[]),
    sys("on_execve", "sys_enter_execveat", &[]),
    sys(
        "on_ptrace",
        "sys_enter_ptrace",
        &[("request", 16), ("pid", 24)],
    ),
    sys("on_ptrace_exit", "sys_exit_ptrace", RET),
    sys(
        "on_memfd",
        "sys_enter_memfd_create",
        &[("uname", 16), ("flags", 24)],
    ),
    sys("on_memfd_exit", "sys_exit_memfd_create", RET),
    Probe {
        program: "on_module_load",
        category: "module",
        name: "module_load",
        fields: &[("taints", 8), ("name", 12)],
    },
    sys("on_module_exit", "sys_exit_init_module", RET),
    sys("on_module_exit", "sys_exit_finit_module", RET),
];

/// Checks a tracefs `format` file against the offsets the probes assume.
fn check_format(format: &str, fields: &[(&str, u32)]) -> Result<()> {
    for (field, expected) in fields {
        let actual = format.lines().find_map(|line| {
            let mut parts = line.trim().strip_prefix("field:")?.split(';');
            let decl = parts.next()?;
            let name = decl.rsplit([' ', '*']).next()?.split('[').next()?;
            let off = parts.next()?.trim().strip_prefix("offset:")?;
            (name == *field).then(|| off.parse::<u32>().ok()).flatten()
        });
        match actual {
            Some(off) if off == *expected => {}
            Some(off) => bail!("field {field} is at offset {off}, expected {expected}"),
            None => bail!("field {field} not found"),
        }
    }
    Ok(())
}

fn read_tracefs(p: &Probe, file: &str) -> Result<String> {
    let mut last = None;
    for root in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        match fs::read_to_string(format!("{root}/events/{}/{}/{file}", p.category, p.name)) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap()).with_context(|| {
        format!(
            "cannot read tracefs for {}:{} (run as root with tracefs mounted)",
            p.category, p.name
        )
    })
}

/// Enables a plain perf counter for each syscall probe on every CPU.
///
/// Aya opens one perf event on CPU 0, which normally runs the BPF program on
/// all CPUs. Some 7.0 and 7.1 kernels (Ubuntu bug 2170225) skip the program
/// on CPUs that have no perf event of their own, silently losing most opens.
/// The probes return 0, so these counters never record anything.
fn cover_all_cpus() -> Result<Vec<PerfEventGroup>> {
    let mut configs = Vec::new();
    for p in PROBES
        .iter()
        .filter(|p| p.enabled() && p.category == "syscalls")
    {
        let event_id = read_tracefs(p, "id")?.trim().parse()?;
        configs.push(PerfEventConfig::TracePoint { event_id });
    }
    let cpus = aya::util::online_cpus().map_err(|(path, e)| anyhow::anyhow!("{path}: {e}"))?;

    // One descriptor per probe and CPU can exceed a 1024 soft limit.
    let mut lim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `lim` is a valid rlimit for both calls.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) == 0 && lim.rlim_cur < lim.rlim_max {
            lim.rlim_cur = lim.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &lim);
        }
    }

    cpus.into_iter()
        .map(|cpu| {
            let group = PerfEventGroup::open(
                configs[0],
                configs[1..].iter().copied(),
                PerfEventScope::AllProcessesOneCpu { cpu },
            )
            .with_context(|| format!("open perf events on CPU {cpu}"))?;
            group
                .enable()
                .with_context(|| format!("enable perf events on CPU {cpu}"))?;
            Ok(group)
        })
        .collect()
}

/// Inode number of the initial PID namespace (`PROC_PID_INIT_INO`).
const INIT_PIDNS: u64 = 0xEFFF_FFFC;

#[repr(transparent)]
#[derive(Clone, Copy, Debug)]
struct ConfigPod(Config);
// SAFETY: `Config` is a padding-free `#[repr(C)]` struct of `u32`.
unsafe impl aya::Pod for ConfigPod {}

/// Resolves struct offsets. Inside a nested PID namespace the probes report
/// PIDs as that namespace sees them and ignore tasks outside it.
fn kernel_config(btf: &Btf) -> Result<Config> {
    use std::os::unix::fs::MetadataExt;
    let mut cfg = Config {
        task_real_parent_off: btf.offset_of("task_struct", "real_parent")?,
        task_tgid_off: btf.offset_of("task_struct", "tgid")?,
        task_thread_pid_off: btf.offset_of("task_struct", "thread_pid")?,
        pid_level_off: btf.offset_of("pid", "level")?,
        task_mm_off: btf.offset_of("task_struct", "mm")?,
        task_cred_off: btf.offset_of("task_struct", "cred")?,
        mm_arg_start_off: btf.offset_of("mm_struct", "arg_start")?,
        mm_arg_end_off: btf.offset_of("mm_struct", "arg_end")?,
        mm_exe_file_off: btf.offset_of("mm_struct", "exe_file")?,
        // Renamed in Linux 6.13.
        file_dentry_off: btf
            .offset_of("file", "f_path")
            .or_else(|_| btf.offset_of("file", "__f_path"))?
            + btf.offset_of("path", "dentry")?,
        file_inode_off: btf.offset_of("file", "f_inode")?,
        dentry_name_off: btf.offset_of("dentry", "d_name")? + btf.offset_of("qstr", "name")?,
        inode_nlink_off: btf.offset_of("inode", "i_nlink")?,
        cred_uid_off: btf.offset_of("cred", "uid")?,
        cred_gid_off: btf.offset_of("cred", "gid")?,
        cred_euid_off: btf.offset_of("cred", "euid")?,
        cred_egid_off: btf.offset_of("cred", "egid")?,
        cred_cap_eff_off: btf.offset_of("cred", "cap_effective")?,
        ..Config::default()
    };
    let inum = fs::metadata("/proc/self/ns/pid")
        .context("stat /proc/self/ns/pid")?
        .ino();
    if inum != INIT_PIDNS {
        cfg.pidns_inum = inum as u32;
        cfg.task_group_leader_off = btf.offset_of("task_struct", "group_leader")?;
        cfg.pid_numbers_off = btf.offset_of("pid", "numbers")?;
        cfg.upid_size = btf.size_of("upid")?;
        cfg.upid_nr_off = btf.offset_of("upid", "nr")?;
        cfg.upid_ns_off = btf.offset_of("upid", "ns")?;
        cfg.pidns_inum_off =
            btf.offset_of("pid_namespace", "ns")? + btf.offset_of("ns_common", "inum")?;
    }
    Ok(cfg)
}

fn install_prefixes(ebpf: &mut Ebpf, old: &PathFilter, new: &PathFilter) -> Result<()> {
    let mut map: LpmTrie<_, [u8; PREFIX_LEN], u32> =
        LpmTrie::try_from(ebpf.map_mut(MAP_PREFIXES).context("missing PREFIXES map")?)?;
    for e in old.entries().iter().filter(|e| !new.entries().contains(e)) {
        map.remove(&Key::new(e.prefix_bits, e.data))?;
    }
    for (i, e) in new.entries().iter().enumerate() {
        map.insert(&Key::new(e.prefix_bits, e.data), &(i as u32), 0)
            .with_context(|| format!("install prefix {}", e.prefix))?;
    }
    Ok(())
}

/// Attached probes. Dropping this detaches them.
pub struct Probes {
    ring: AsyncFd<RingBuf<MapData>>,
    dropped: PerCpuArray<MapData, u64>,
    prefixes: PathFilter,
    _cpu_coverage: Vec<PerfEventGroup>,
    ebpf: Ebpf,
}

impl Probes {
    pub fn attach(object: Option<&Path>, filter: &PathFilter) -> Result<Self> {
        let loaded;
        let bytes = match object {
            Some(path) => {
                loaded = fs::read(path).with_context(|| format!("read {}", path.display()))?;
                loaded.as_slice()
            }
            None => EMBEDDED,
        };
        ensure!(
            !bytes.is_empty(),
            "this binary has no embedded eBPF object; build with `cargo xtask build` or pass --ebpf-object"
        );
        for p in PROBES.iter().filter(|p| p.enabled()) {
            check_format(&read_tracefs(p, "format")?, p.fields)
                .with_context(|| format!("unsupported layout of {}:{}", p.category, p.name))?;
        }

        let raw_btf = fs::read("/sys/kernel/btf/vmlinux").context("kernel BTF is required")?;
        let btf = Btf::parse(&raw_btf)?;
        let config = ConfigPod(kernel_config(&btf)?);
        tracing::debug!(?config, "kernel config");

        let mut ebpf = Ebpf::load(bytes).context("load eBPF object")?;
        let mut map: Array<_, ConfigPod> =
            Array::try_from(ebpf.map_mut(MAP_CONFIG).context("missing CONFIG map")?)?;
        map.set(0, &config, 0)?;

        install_prefixes(&mut ebpf, &PathFilter::default(), filter)?;

        let ring = RingBuf::try_from(ebpf.take_map(MAP_EVENTS).context("missing EVENTS map")?)?;
        let dropped =
            PerCpuArray::try_from(ebpf.take_map(MAP_DROPPED).context("missing DROPPED map")?)?;

        let mut loaded = std::collections::HashSet::new();
        for p in PROBES.iter().filter(|p| p.enabled()) {
            let prog: &mut TracePoint = ebpf
                .program_mut(p.program)
                .with_context(|| format!("missing program {}", p.program))?
                .try_into()?;
            if loaded.insert(p.program) {
                prog.load().with_context(|| format!("load {}", p.program))?;
            }
            prog.attach(p.category, p.name)
                .with_context(|| format!("attach {}:{}", p.category, p.name))?;
            tracing::info!(probe = %format!("{}:{}", p.category, p.name), "attached");
        }

        // Retries paths that were not resident in memory at syscall entry.
        let exit: &mut TracePoint = ebpf
            .program_mut("on_open_exit")
            .context("missing program on_open_exit")?
            .try_into()?;
        exit.load().context("load on_open_exit")?;
        exit.attach("syscalls", "sys_exit_openat")
            .context("attach syscalls:sys_exit_openat")?;
        if cfg!(target_arch = "x86_64") {
            exit.attach("syscalls", "sys_exit_open")
                .context("attach syscalls:sys_exit_open")?;
        }

        let cpu_coverage = cover_all_cpus()?;

        if config.0.pidns_inum != 0 {
            // Any openat from this process lets the probes learn our namespace level.
            let _ = fs::File::open("/proc/self/status");
        }

        Ok(Self {
            // SAFETY: `RingBuf` owns its map fd and keeps it open until dropped.
            ring: unsafe { AsyncFd::register_with_interest(ring, Interest::READABLE)? },
            dropped,
            prefixes: filter.clone(),
            _cpu_coverage: cpu_coverage,
            ebpf,
        })
    }

    /// Waits for records and hands each available one to `f`.
    pub async fn next_batch(&mut self, mut f: impl FnMut(&[u8])) -> Result<()> {
        loop {
            let mut guard = self.ring.readable_mut().await?;
            let mut seen = false;
            // Bound the batch so a flood cannot starve shutdown handling.
            for _ in 0..4096 {
                let Some(item) = guard.get_inner_mut().next() else {
                    guard.clear_ready();
                    break;
                };
                f(&item);
                seen = true;
            }
            if seen {
                return Ok(());
            }
        }
    }

    /// Replaces the in-kernel path filter without reattaching.
    pub fn set_filter(&mut self, filter: &PathFilter) -> Result<()> {
        install_prefixes(&mut self.ebpf, &self.prefixes, filter)?;
        self.prefixes = filter.clone();
        Ok(())
    }

    pub fn dropped(&self) -> Result<u64> {
        Ok(self.dropped.get(&0, 0)?.iter().sum())
    }
}

pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

/// Unix nanoseconds at the zero point of `CLOCK_MONOTONIC`.
pub fn epoch_offset_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid out pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    let mono = ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    now.saturating_sub(mono)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_tracefs_layout() {
        let fmt = "\tfield:__data_loc char[] filename;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:__u8 daddr_v6[16];\toffset:56;\tsize:16;\tsigned:0;\n\tfield:const char *path;\toffset:24;\tsize:8;\tsigned:0;";
        check_format(fmt, &[("filename", 8), ("daddr_v6", 56), ("path", 24)]).unwrap();
        assert!(check_format(fmt, &[("filename", 12)]).is_err());
        assert!(check_format(fmt, &[("missing", 8)]).is_err());
    }
}
