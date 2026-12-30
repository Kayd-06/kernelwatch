//! Loading and attaching the eBPF probes.

use crate::{
    btf::Btf,
    enforce::{LSM_LIST, Policy, lsm_available},
    filter::PathFilter,
};
use anyhow::{Context, Result, bail, ensure};
use aya::{
    Ebpf, EbpfLoader,
    maps::{
        Array, HashMap, MapData, PerCpuArray, RingBuf,
        lpm_trie::{Key, LpmTrie},
    },
    programs::{
        Lsm, TracePoint,
        perf_event::{PerfEventConfig, PerfEventGroup, PerfEventScope},
    },
};
use kernelwatch_common::*;
use std::{collections::BTreeMap, fs, path::Path};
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
        if self.program.starts_with("on_module") || self.program == "on_fchmodat2" {
            // Absent on kernels built without module support, and `fchmodat2`
            // exists from Linux 6.6.
            return read_tracefs(self, "id").is_ok();
        }
        !matches!(self.program, "on_open" | "on_chmod") || cfg!(target_arch = "x86_64")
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

const PROBES: [Probe; 33] = [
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
    sys(
        "on_chmod",
        "sys_enter_chmod",
        &[("filename", 16), ("mode", 24)],
    ),
    sys("on_fchmod", "sys_enter_fchmod", &[("fd", 16), ("mode", 24)]),
    sys(
        "on_fchmodat",
        "sys_enter_fchmodat",
        &[("dfd", 16), ("filename", 24), ("mode", 32)],
    ),
    sys(
        "on_fchmodat2",
        "sys_enter_fchmodat2",
        &[("dfd", 16), ("filename", 24), ("mode", 32)],
    ),
    sys("on_setns", "sys_enter_setns", &[("fd", 16), ("flags", 24)]),
    sys("on_setns_exit", "sys_exit_setns", RET),
];

/// Exit tracepoints that finish a chmod-family call.
const CHMOD_EXITS: [&str; 4] = [
    "sys_exit_chmod",
    "sys_exit_fchmod",
    "sys_exit_fchmodat",
    "sys_exit_fchmodat2",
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

macro_rules! pod {
    ($($name:ident($t:ty)),*) => {$(
        #[repr(transparent)]
        #[derive(Clone, Copy)]
        struct $name($t);
        // SAFETY: the wrapped type is a padding-free `#[repr(C)]` struct of integers.
        unsafe impl aya::Pod for $name {}
    )*};
}
pod!(
    EnfConfigPod(EnforceConfig),
    PathHitPod(PathHit),
    NetKeyPod(NetKey)
);

const LSM_HOOKS: [(&str, &str); 3] = [
    ("lsm_file_open", "file_open"),
    ("lsm_bprm_check", "bprm_check_security"),
    ("lsm_socket_connect", "socket_connect"),
];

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
    enforce: Option<EnforceState>,
}

struct EnforceState {
    base: EnforceConfig,
    policy: Policy,
    cgroups: BTreeMap<u64, [u32; 4]>,
}

fn map_of<'a, T: TryFrom<&'a mut aya::maps::Map, Error = aya::maps::MapError>>(
    ebpf: &'a mut Ebpf,
    name: &str,
) -> Result<T> {
    Ok(T::try_from(
        ebpf.map_mut(name)
            .with_context(|| format!("missing {name} map"))?,
    )?)
}

fn path_key(p: &str) -> Key<[u8; ENFORCE_PATH_LEN]> {
    let mut data = [0u8; ENFORCE_PATH_LEN];
    data[..p.len()].copy_from_slice(p.as_bytes());
    Key::new((p.len() * 8) as u32, data)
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

        let file_path = btf
            .offset_of("file", "f_path")
            .or_else(|_| btf.offset_of("file", "__f_path"))?;
        let bprm_file = btf.offset_of("linux_binprm", "file").unwrap_or(0);
        let mut ebpf = EbpfLoader::new()
            .override_global("FILE_PATH_OFF", &file_path, false)
            .override_global("BPRM_FILE_OFF", &bprm_file, false)
            .load(bytes)
            .context("load eBPF object")?;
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

        let chmod_exit: &mut TracePoint = ebpf
            .program_mut("on_chmod_exit")
            .context("missing program on_chmod_exit")?
            .try_into()?;
        chmod_exit.load().context("load on_chmod_exit")?;
        for name in CHMOD_EXITS {
            if (name == "sys_exit_chmod" && !cfg!(target_arch = "x86_64"))
                || (name == "sys_exit_fchmodat2"
                    && !Path::new("/sys/kernel/tracing/events/syscalls/sys_exit_fchmodat2")
                        .exists()
                    && !Path::new("/sys/kernel/debug/tracing/events/syscalls/sys_exit_fchmodat2")
                        .exists())
            {
                continue;
            }
            chmod_exit
                .attach("syscalls", name)
                .with_context(|| format!("attach syscalls:{name}"))?;
            tracing::info!(probe = %format!("syscalls:{name}"), "attached");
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
            enforce: None,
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

    /// Attaches the LSM hooks. `lsm_list` is the file listing active LSMs.
    pub fn enable_enforcement(&mut self, lsm_list: Option<&Path>) -> Result<()> {
        let list_path = lsm_list.unwrap_or(Path::new(LSM_LIST));
        let list = fs::read_to_string(list_path).ok();
        match lsm_available(list.as_deref()) {
            Some(true) => {}
            Some(false) => bail!(
                "BPF LSM is not enabled ({} lists {:?}; add bpf to the lsm= boot parameter)",
                list_path.display(),
                list.unwrap_or_default().trim()
            ),
            None => tracing::debug!(
                "{} is unreadable; probing the LSM hooks",
                list_path.display()
            ),
        }
        let raw = fs::read("/sys/kernel/btf/vmlinux").context("kernel BTF is required")?;
        let btf = Btf::parse(&raw)?;
        btf.offset_of("linux_binprm", "file")?;
        let base = EnforceConfig {
            agent_pid: std::process::id(),
            file_flags_off: btf.offset_of("file", "f_flags")?,
            socket_sk_off: btf.offset_of("socket", "sk")?,
            socket_type_off: btf.offset_of("socket", "type")?,
            sock_family_off: btf.offset_of("sock", "__sk_common")?
                + btf.offset_of("sock_common", "skc_family")?,
            ..EnforceConfig::default()
        };
        let abtf = aya::Btf::from_sys_fs().context("parse kernel BTF")?;
        // Load all before attaching any, so a failure leaves nothing behind.
        for (name, hook) in LSM_HOOKS {
            let prog: &mut Lsm = self
                .ebpf
                .program_mut(name)
                .with_context(|| format!("missing program {name}"))?
                .try_into()?;
            prog.load(hook, &abtf)
                .with_context(|| format!("load LSM hook {hook}"))?;
        }
        for (name, hook) in LSM_HOOKS {
            let prog: &mut Lsm = self
                .ebpf
                .program_mut(name)
                .context("missing LSM program")?
                .try_into()?;
            prog.attach()
                .with_context(|| format!("attach LSM hook {hook}"))?;
            tracing::info!(probe = %format!("lsm:{hook}"), "attached");
        }
        // Kernels accept LSM programs even when BPF LSM is inactive, so check
        // that an open by this process reaches the hook.
        let probe = EnforceConfig {
            mode: ENFORCE_PROBE,
            ..base
        };
        map_of::<Array<_, EnfConfigPod>>(&mut self.ebpf, "ENF_CONFIG")?.set(
            0,
            &EnfConfigPod(probe),
            0,
        )?;
        let _ = fs::File::open("/proc/self/status");
        let seen = map_of::<Array<_, u32>>(&mut self.ebpf, "ENF_SEEN")?.get(&0, 0)?;
        map_of::<Array<_, EnfConfigPod>>(&mut self.ebpf, "ENF_CONFIG")?.set(
            0,
            &EnfConfigPod(EnforceConfig::default()),
            0,
        )?;
        ensure!(
            seen == 1,
            "BPF LSM hooks attached but do not run (add bpf to the lsm= boot parameter)"
        );
        self.enforce = Some(EnforceState {
            base,
            policy: Policy::default(),
            cgroups: BTreeMap::new(),
        });
        Ok(())
    }

    pub fn enforcing(&self) -> bool {
        self.enforce.is_some()
    }

    /// Replaces the kernel policy. Returns the generation its decisions carry.
    pub fn set_policy(
        &mut self,
        mut policy: Policy,
        cgroups: BTreeMap<u64, [u32; 4]>,
    ) -> Result<u32> {
        let st = self
            .enforce
            .as_mut()
            .context("enforcement is not enabled")?;
        let ebpf = &mut self.ebpf;
        let generation = st.policy.config.generation.wrapping_add(1);
        // Pause decisions while the tables change.
        map_of::<Array<_, EnfConfigPod>>(ebpf, "ENF_CONFIG")?.set(
            0,
            &EnfConfigPod(EnforceConfig::default()),
            0,
        )?;
        for (h, name) in ["ENF_OPEN", "ENF_EXEC"].into_iter().enumerate() {
            let mut m: LpmTrie<_, [u8; ENFORCE_PATH_LEN], PathHitPod> = map_of(ebpf, name)?;
            for k in st.policy.paths[h].keys() {
                m.remove(&path_key(k))?;
            }
            st.policy.paths[h].clear();
            for (k, v) in &policy.paths[h] {
                m.insert(&path_key(k), &PathHitPod(*v), 0)?;
                st.policy.paths[h].insert(k.clone(), *v);
            }
        }
        let mut m: LpmTrie<_, NetKeyPod, u32> = map_of(ebpf, "ENF_NET")?;
        for (bits, k) in st.policy.nets.keys() {
            m.remove(&Key::new(*bits, NetKeyPod(*k)))?;
        }
        st.policy.nets.clear();
        for ((bits, k), v) in &policy.nets {
            m.insert(&Key::new(*bits, NetKeyPod(*k)), v, 0)?;
            st.policy.nets.insert((*bits, *k), *v);
        }
        let mut ports: HashMap<_, u32, u32> = map_of(ebpf, "ENF_PORTS")?;
        for k in st.policy.ports.keys() {
            ports.remove(k)?;
        }
        st.policy.ports.clear();
        for (k, v) in &policy.ports {
            ports.insert(k, v, 0)?;
            st.policy.ports.insert(*k, *v);
        }
        policy.config = EnforceConfig {
            generation,
            agent_pid: st.base.agent_pid,
            file_flags_off: st.base.file_flags_off,
            socket_sk_off: st.base.socket_sk_off,
            sock_family_off: st.base.sock_family_off,
            socket_type_off: st.base.socket_type_off,
            ..policy.config
        };
        self.set_cgroups(cgroups)?;
        map_of::<Array<_, EnfConfigPod>>(&mut self.ebpf, "ENF_CONFIG")?.set(
            0,
            &EnfConfigPod(policy.config),
            0,
        )?;
        self.enforce.as_mut().unwrap().policy = policy;
        Ok(generation)
    }

    /// Updates which scoped entries apply to each cgroup.
    pub fn set_cgroups(&mut self, cgroups: BTreeMap<u64, [u32; 4]>) -> Result<()> {
        ensure!(
            cgroups.len() <= MAX_ENFORCE_CGROUPS as usize,
            "more than {MAX_ENFORCE_CGROUPS} cgroups in enforcement scope"
        );
        let st = self
            .enforce
            .as_mut()
            .context("enforcement is not enabled")?;
        let mut m: HashMap<_, u64, [u32; 4]> = map_of(&mut self.ebpf, "ENF_CGROUPS")?;
        let gone: Vec<u64> = st
            .cgroups
            .keys()
            .filter(|k| !cgroups.contains_key(k))
            .copied()
            .collect();
        for k in gone {
            m.remove(&k)?;
            st.cgroups.remove(&k);
        }
        for (k, v) in cgroups {
            if st.cgroups.get(&k) != Some(&v) {
                m.insert(&k, &v, 0)?;
                st.cgroups.insert(k, v);
            }
        }
        Ok(())
    }

    /// Kernel decisions so far, in the order of `Outcome::DECISIONS`.
    pub fn decisions(&mut self) -> Result<[u64; 4]> {
        let mut out = [0; 4];
        if self.enforce.is_some() {
            let m: PerCpuArray<_, u64> = map_of(&mut self.ebpf, "ENF_COUNTS")?;
            for (i, o) in out.iter_mut().enumerate() {
                *o = m.get(&(i as u32 + 1), 0)?.iter().sum();
            }
        }
        Ok(out)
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
