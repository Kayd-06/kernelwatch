//! Tests against the real kernel. They need root and an embedded eBPF object:
//! `cargo xtask test-ebpf`.

use kernelwatch::{
    cgroup::CgroupIndex,
    event::{EventBody, RawEvent},
    filter::PathFilter,
    probe::Probes,
};
use std::{
    ffi::CString,
    fs,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    os::unix::fs::MetadataExt,
    process::Command,
    time::Duration,
};

fn own_cgroup() -> (u64, String) {
    let content = fs::read_to_string("/proc/self/cgroup").unwrap();
    let path = content
        .lines()
        .find_map(|l| l.strip_prefix("0::"))
        .expect("cgroup v2")
        .to_owned();
    let ino = fs::metadata(format!("/sys/fs/cgroup{path}")).unwrap().ino();
    (ino, path)
}

/// Calls `openat` directly; libc may otherwise pick another syscall.
fn openat(path: &str) {
    let c = CString::new(path).unwrap();
    // SAFETY: `c` is a valid C string and any returned fd is closed.
    unsafe {
        let fd = libc::syscall(libc::SYS_openat, libc::AT_FDCWD, c.as_ptr(), libc::O_RDONLY);
        if fd >= 0 {
            libc::close(fd as i32);
        }
    }
}

fn connect(bind: &str) -> SocketAddr {
    let listener = TcpListener::bind(bind).unwrap();
    let addr = listener.local_addr().unwrap();
    let _stream = TcpStream::connect(addr).unwrap();
    addr
}

async fn collect_until(probes: &mut Probes, done: impl Fn(&[RawEvent]) -> bool) -> Vec<RawEvent> {
    let mut seen = Vec::new();
    let res = tokio::time::timeout(Duration::from_secs(10), async {
        while !done(&seen) {
            probes
                .next_batch(|r| seen.push(RawEvent::decode(r).expect("valid record")))
                .await
                .unwrap();
        }
    })
    .await;
    if res.is_err() {
        let me = std::process::id();
        let mine: Vec<_> = seen
            .iter()
            .filter(|e| e.pid == me || e.ppid == me || opened(e).is_some())
            .take(20)
            .collect();
        panic!("timed out; saw {} events; relevant: {mine:?}", seen.len());
    }
    seen
}

fn is_connect(e: &RawEvent, addr: SocketAddr) -> bool {
    matches!(e.body, EventBody::Connect { dst_ip, dst_port, .. } if dst_ip == addr.ip() && dst_port == addr.port())
}

fn opened(e: &RawEvent) -> Option<&str> {
    match &e.body {
        EventBody::Open { filename, .. } => Some(filename),
        _ => None,
    }
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn probes_capture_exec_connect_and_open() {
    let me = std::process::id();
    let dir = format!("/tmp/kernelwatch-test-{me}/");
    fs::create_dir_all(&dir).unwrap();
    // A full-length prefix checks the edge of the in-kernel lookup key.
    let long = format!("{dir}{}", "p".repeat(64 - dir.len()));
    let filter = PathFilter::new([format!("{dir}secret"), long.clone()]).unwrap();
    let mut probes = Probes::attach(None, &filter).unwrap();

    let mut child = Command::new("/bin/true").spawn().unwrap();
    let child_pid = child.id();
    child.wait().unwrap();
    let v4 = connect("127.0.0.1:0");
    let v6 = connect("[::1]:0");
    assert!(matches!(v6.ip(), IpAddr::V6(_)));
    let ignored = format!("{dir}public");
    let watched = format!("{dir}secret.txt");
    let long_path = format!("{long}-tail");
    openat(&ignored);
    openat(&watched);
    openat(&long_path);
    #[cfg(target_arch = "x86_64")]
    {
        let c = CString::new(format!("{dir}secret-legacy")).unwrap();
        // SAFETY: `c` is a valid C string; the path does not exist.
        unsafe { libc::syscall(libc::SYS_open, c.as_ptr(), libc::O_RDONLY) };
    }

    let is_exec = |e: &RawEvent| e.pid == child_pid && matches!(e.body, EventBody::Exec { .. });
    let seen = collect_until(&mut probes, |s| {
        s.iter().any(is_exec)
            && s.iter().any(|e| is_connect(e, v4))
            && s.iter().any(|e| is_connect(e, v6))
            && s.iter().any(|e| opened(e) == Some(&watched))
            && s.iter().any(|e| opened(e) == Some(&long_path))
    })
    .await;
    #[cfg(target_arch = "x86_64")]
    {
        let legacy = format!("{dir}secret-legacy");
        let more = if seen.iter().any(|e| opened(e) == Some(&legacy)) {
            Vec::new()
        } else {
            collect_until(&mut probes, |s| {
                s.iter().any(|e| opened(e) == Some(&legacy))
            })
            .await
        };
        let e = seen
            .iter()
            .chain(&more)
            .find(|e| opened(e) == Some(&legacy))
            .unwrap();
        assert!(matches!(
            e.body,
            EventBody::Open {
                dfd: libc::AT_FDCWD,
                flags: 0,
                ..
            }
        ));
    }
    fs::remove_dir_all(&dir).unwrap();

    let (cg, cg_path) = own_cgroup();
    let exec = seen.iter().find(|e| is_exec(e)).unwrap();
    assert_eq!(
        exec.body,
        EventBody::Exec {
            filename: "/bin/true".into(),
            args: vec!["/bin/true".into()],
            args_truncated: false,
            unlinked_exe: None,
        }
    );
    assert_eq!(
        (exec.ppid, exec.comm.as_str(), exec.cgroup_id),
        (me, "true", cg)
    );
    // SAFETY: getuid cannot fail.
    assert_eq!(exec.uid, unsafe { libc::getuid() });

    for addr in [v4, v6] {
        let e = seen.iter().find(|e| is_connect(e, addr)).unwrap();
        assert_eq!((e.pid, e.cgroup_id), (me, cg));
        assert_eq!(e.ppid, std::os::unix::process::parent_id());
    }

    let open = seen.iter().find(|e| opened(e) == Some(&watched)).unwrap();
    assert_eq!(open.pid, me);
    assert!(matches!(
        open.body,
        EventBody::Open {
            dfd: libc::AT_FDCWD,
            flags: 0,
            ..
        }
    ));
    // The kernel filter must have dropped everything else, including `ignored`.
    for path in seen.iter().filter_map(opened) {
        assert!(filter.matches(path).is_some(), "unfiltered open: {path}");
    }

    let mut index = CgroupIndex::live("/sys/fs/cgroup").unwrap();
    assert_eq!(
        index.resolve(exec.cgroup_id, exec.pid),
        Some(cg_path.as_str())
    );
    assert_eq!(probes.dropped().unwrap(), 0);
    for e in seen.iter().filter(|e| e.pid == me || e.pid == child_pid) {
        println!("{}", serde_json::to_string(e).unwrap());
    }
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn agent_streams_enriched_ndjson() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let mut agent = Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .args([
            "--kube",
            "off",
            "--metrics-addr",
            "",
            "--watch-path",
            "/tmp/kernelwatch-cli",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Watchdog: killing the agent unblocks every read below.
    let agent_pid = agent.id() as i32;
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let dog = std::thread::spawn(move || {
        if done_rx.recv_timeout(Duration::from_secs(20))
            == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        {
            eprintln!("agent test timed out");
            // SAFETY: plain signal delivery; the guard is dropped before reaping.
            unsafe { libc::kill(agent_pid, libc::SIGKILL) };
        }
    });
    let mut logs = BufReader::new(agent.stderr.take().unwrap()).lines();
    let mut startup = Vec::new();
    for l in logs.by_ref() {
        let l = l.unwrap();
        let ready = l.contains("kernelwatch running");
        startup.push(l);
        if ready {
            break;
        }
    }
    assert!(
        startup.iter().any(|l| l.contains("kernelwatch running")),
        "agent exited before attaching: {startup:?}"
    );
    openat("/tmp/kernelwatch-cli/file");
    let mut lines = BufReader::new(agent.stdout.take().unwrap()).lines();
    let mut others = 0;
    let event: serde_json::Value = lines
        .by_ref()
        .map(|l| serde_json::from_str::<serde_json::Value>(&l.unwrap()).unwrap())
        .inspect(|_| others += 1)
        .find(|v| v["type"] == "open")
        .unwrap_or_else(|| {
            panic!(
                "no open event on stdout after {others} others; logs: {startup:?} {:?}",
                logs.by_ref().map_while(Result::ok).collect::<Vec<_>>()
            )
        });
    // SAFETY: plain signal delivery to our own child.
    unsafe { libc::kill(agent.id() as i32, libc::SIGTERM) };
    drop(lines);
    let rest: Vec<String> = logs.map_while(Result::ok).collect();
    drop(done_tx);
    dog.join().unwrap();
    let status = agent.wait().unwrap();
    println!("{event}");
    assert_eq!(event["filename"], "/tmp/kernelwatch-cli/file");
    assert_eq!(event["process"]["pid"], std::process::id());
    assert_eq!(event["workload"]["cgroup_path"], own_cgroup().1);
    assert!(status.success(), "{rest:?}");
}

#[test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
fn real_shadow_read_raises_alert() {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;

    let mut agent = Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
        .args(["--kube", "off", "--metrics-addr", "", "--output", "alerts"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut logs = BufReader::new(agent.stderr.take().unwrap()).lines();
    assert!(
        logs.by_ref()
            .any(|l| l.unwrap().contains("kernelwatch running")),
        "agent exited before attaching"
    );

    let child = Command::new("cat")
        .arg("/etc/shadow")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    assert!(child.wait_with_output().unwrap().status.success());

    let stdout = agent.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let v: serde_json::Value = serde_json::from_str(&line).unwrap();
            if v["event"]["process"]["pid"] == pid {
                let _ = tx.send(v);
                return;
            }
        }
    });
    let got = rx.recv_timeout(Duration::from_secs(10));
    let _ = agent.kill();
    let _ = agent.wait();
    let alert = got.expect("alert for cat /etc/shadow");
    println!("{alert}");
    assert_eq!(alert["kind"], "alert");
    assert_eq!(alert["rule_id"], "read-shadow");
    assert_eq!(alert["event"]["filename"], "/etc/shadow");
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn filter_can_be_replaced_live() {
    let dir = format!("/tmp/kernelwatch-swap-{}/", std::process::id());
    let mut probes =
        Probes::attach(None, &PathFilter::new([format!("{dir}old")]).unwrap()).unwrap();
    probes
        .set_filter(&PathFilter::new([format!("{dir}new")]).unwrap())
        .unwrap();
    openat(&format!("{dir}old"));
    let new = format!("{dir}new");
    openat(&new);
    let seen = collect_until(&mut probes, |s| s.iter().any(|e| opened(e) == Some(&new))).await;
    assert!(seen.iter().filter_map(opened).all(|p| p == new));
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn opens_are_captured_on_every_cpu() {
    let dir = format!("/tmp/kernelwatch-cpu-{}/", std::process::id());
    let mut probes = Probes::attach(None, &PathFilter::new([&dir]).unwrap()).unwrap();
    let cpus = aya::util::online_cpus().unwrap();
    let paths: Vec<String> = cpus.iter().map(|c| format!("{dir}{c}")).collect();
    let work: Vec<_> = cpus.into_iter().zip(paths.clone()).collect();
    std::thread::spawn(move || {
        for (cpu, path) in work {
            // SAFETY: a zeroed cpu_set_t is valid and `cpu` is an online CPU.
            unsafe {
                let mut set: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(cpu as usize, &mut set);
                let size = std::mem::size_of::<libc::cpu_set_t>();
                assert_eq!(libc::sched_setaffinity(0, size, &set), 0);
                assert_eq!(libc::sched_getcpu(), cpu as i32);
            }
            openat(&path);
        }
    })
    .join()
    .unwrap();
    collect_until(&mut probes, |s| {
        paths.iter().all(|p| s.iter().any(|e| opened(e) == Some(p)))
    })
    .await;
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn path_on_nonresident_page_is_captured() {
    use std::os::fd::AsRawFd;
    let want = format!("/tmp/kernelwatch-fault-{}", std::process::id());
    let store = format!("{want}.store");
    let mut page = vec![0u8; 65536];
    page[..want.len()].copy_from_slice(want.as_bytes());
    fs::write(&store, &page).unwrap();
    let file = fs::File::open(&store).unwrap();
    let mut probes = Probes::attach(None, &PathFilter::new([&want]).unwrap()).unwrap();
    // SAFETY: a fresh private mapping of a 64 KiB file, unmapped after use.
    unsafe {
        let m = libc::mmap(
            std::ptr::null_mut(),
            65536,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(m, libc::MAP_FAILED);
        libc::syscall(libc::SYS_openat, libc::AT_FDCWD, m, libc::O_RDONLY);
        libc::munmap(m, 65536);
    }
    fs::remove_file(store).unwrap();
    collect_until(&mut probes, |s| s.iter().any(|e| opened(e) == Some(&want))).await;
}

/// Runs `helper` in a fresh process, which is free to change its credentials.
fn helper_cmd(what: &str) -> Command {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", "helper", "--ignored", "--nocapture"])
        .env("KW_HELPER", what)
        .stdout(std::process::Stdio::null());
    c
}

fn run_helper(what: &str) -> u32 {
    let mut child = helper_cmd(what).spawn().unwrap();
    assert!(child.wait().unwrap().success(), "helper {what} failed");
    child.id()
}

#[test]
#[ignore = "entry point for child processes of other tests"]
fn helper() {
    use std::io::Write;
    use std::os::fd::FromRawFd;
    let Ok(what) = std::env::var("KW_HELPER") else {
        return;
    };
    // SAFETY: plain syscalls with valid arguments in a dedicated process.
    unsafe {
        match what.as_str() {
            "cred" => {
                // Raw syscalls, because libc repeats these on every thread.
                assert_eq!(libc::syscall(libc::SYS_setgid, 1234), 0);
                assert_eq!(libc::syscall(libc::SYS_setresuid, 1234, 1234, 0), 0);
                assert_eq!(libc::syscall(libc::SYS_setresuid, 0, 0, 0), 0);
                let mut hdr = [0x2008_0522u32, 0];
                let mut data = [0u32; 6];
                assert_eq!(
                    libc::syscall(libc::SYS_capget, hdr.as_mut_ptr(), data.as_mut_ptr()),
                    0
                );
                data[0] &= !(1 << 10); // CAP_NET_BIND_SERVICE
                assert_eq!(
                    libc::syscall(libc::SYS_capset, hdr.as_mut_ptr(), data.as_ptr()),
                    0
                );
            }
            "ptrace" => {
                let mut child = Command::new("sleep").arg("30").spawn().unwrap();
                let pid = child.id() as libc::pid_t;
                assert_eq!(libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0), 0);
                let mut st = 0;
                libc::waitpid(pid, &mut st, 0);
                assert_eq!(libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0), 0);
                // Leave the target alive long enough to be looked up.
                std::thread::sleep(Duration::from_millis(1500));
                child.kill().unwrap();
                child.wait().unwrap();
            }
            "memfd" | "memfd-at" => {
                let fd = libc::memfd_create(c"kwtest".as_ptr(), 0);
                assert!(fd >= 0);
                let mut f = fs::File::from_raw_fd(fd);
                f.write_all(&fs::read("/bin/true").unwrap()).unwrap();
                let argv = [c"kwtest".as_ptr(), std::ptr::null()];
                let envp = [std::ptr::null::<libc::c_char>()];
                if what == "memfd" {
                    libc::fexecve(fd, argv.as_ptr(), envp.as_ptr());
                } else {
                    libc::syscall(
                        libc::SYS_execveat,
                        fd,
                        c"".as_ptr(),
                        argv.as_ptr(),
                        envp.as_ptr(),
                        libc::AT_EMPTY_PATH,
                    );
                }
                panic!("exec failed: {}", std::io::Error::last_os_error());
            }
            other => panic!("unknown helper {other}"),
        }
    }
}

fn attach() -> Probes {
    Probes::attach(None, &PathFilter::new(["/nonexistent-kw/"]).unwrap()).unwrap()
}

async fn wait_for(probes: &mut Probes, want: impl Fn(&RawEvent) -> bool) -> RawEvent {
    let seen = collect_until(probes, |s| s.iter().any(&want)).await;
    let e = seen.into_iter().find(|e| want(e)).unwrap();
    println!("{}", serde_json::to_string(&e).unwrap());
    e
}

fn exec_args(e: &RawEvent, pid: u32) -> Option<(&Vec<String>, bool, Option<&str>)> {
    match &e.body {
        EventBody::Exec {
            args,
            args_truncated,
            unlinked_exe,
            ..
        } if e.pid == pid => Some((args, *args_truncated, unlinked_exe.as_deref())),
        _ => None,
    }
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn exec_args_are_captured() {
    use std::os::unix::ffi::OsStrExt;
    let mut probes = attach();
    let run = |args: &[&std::ffi::OsStr]| {
        let mut c = Command::new("/bin/true").args(args).spawn().unwrap();
        c.wait().unwrap();
        c.id()
    };
    let pid = run(&[
        "two words".as_ref(),
        "".as_ref(),
        std::ffi::OsStr::from_bytes(b"\xff"),
    ]);
    let e = wait_for(&mut probes, |e| exec_args(e, pid).is_some()).await;
    let (args, cut, unlinked) = exec_args(&e, pid).unwrap();
    assert_eq!(args, &["/bin/true", "two words", "", "\u{fffd}"]);
    assert!(!cut && unlinked.is_none());

    let long = "a".repeat(5000);
    let pid = run(&[long.as_ref()]);
    let e = wait_for(&mut probes, |e| exec_args(e, pid).is_some()).await;
    let (args, cut, _) = exec_args(&e, pid).unwrap();
    assert!(cut);
    assert_eq!(args[1].len(), 1024 - "/bin/true\0".len());

    let pid = run(&["x".as_ref(); 40]);
    let e = wait_for(&mut probes, |e| exec_args(e, pid).is_some()).await;
    let (args, cut, _) = exec_args(&e, pid).unwrap();
    assert!(cut);
    assert_eq!(args.len(), 16);
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn credential_changes_are_captured() {
    let mut probes = attach();
    let pid = run_helper("cred");
    let creds = |s: &[RawEvent]| -> Vec<EventBody> {
        s.iter()
            .filter(|e| e.pid == pid && matches!(e.body, EventBody::Cred { .. }))
            .map(|e| e.body.clone())
            .collect()
    };
    let got = creds(&collect_until(&mut probes, |s| creds(s).len() >= 4).await);
    for g in &got {
        println!("{}", serde_json::to_string(g).unwrap());
    }
    assert_eq!(got.len(), 4);
    assert!(
        matches!(&got[0], EventBody::Cred { syscall, old_gid: 0, new_gid: 1234, to_root: false, .. } if syscall == "setgid")
    );
    assert!(
        matches!(&got[1], EventBody::Cred { syscall, old_uid: 0, new_uid: 1234, new_caps: 0, to_root: false, .. } if syscall == "setresuid")
    );
    assert!(matches!(
        &got[2],
        EventBody::Cred {
            old_euid: 1234,
            new_euid: 0,
            to_root: true,
            ..
        }
    ));
    assert!(
        matches!(&got[3], EventBody::Cred { syscall, old_caps, new_caps, .. } if syscall == "capset" && old_caps & !new_caps == 1 << 10)
    );
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn setuid_binary_is_captured() {
    use std::os::unix::{fs::PermissionsExt, process::CommandExt};
    let dir = format!("/var/tmp/kw-suid-{}", std::process::id());
    fs::create_dir_all(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let bin = format!("{dir}/true");
    fs::copy("/bin/true", &bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o4755)).unwrap();
    let mut probes = attach();
    let mut c = Command::new(&bin).uid(65534).gid(65534).spawn().unwrap();
    c.wait().unwrap();
    fs::remove_dir_all(&dir).unwrap();
    let pid = c.id();
    wait_for(&mut probes, |e| {
        e.pid == pid
            && matches!(&e.body, EventBody::Cred { syscall, old_euid: 65534, new_euid: 0, to_root: true, .. } if syscall == "execve")
    })
    .await;
}

async fn check_ptrace(mut cmd: Command) {
    use kernelwatch::{event::ptrace_depth, procfs::resolve_ptrace};
    let mut probes = attach();
    let mut child = cmd.spawn().unwrap();
    let parent = child.id();
    let mut found = None;
    tokio::time::timeout(Duration::from_secs(10), async {
        while found.is_none() {
            probes
                .next_batch(|r| {
                    let mut e = RawEvent::decode(r).unwrap();
                    if (e.pid == parent || e.ppid == parent)
                        && matches!(e.body, EventBody::Ptrace { .. })
                    {
                        let depth = ptrace_depth(r);
                        resolve_ptrace(&mut e, depth);
                        found = Some((e, depth));
                    }
                })
                .await
                .unwrap();
        }
    })
    .await
    .expect("ptrace event");
    assert!(child.wait().unwrap().success());
    let (e, depth) = found.unwrap();
    println!("{} depth={depth}", serde_json::to_string(&e).unwrap());
    let EventBody::Ptrace {
        request,
        target_pid,
        target_comm,
        success,
    } = e.body
    else {
        unreachable!()
    };
    assert_eq!(request, "attach");
    assert!(success);
    assert_eq!(target_comm.as_deref(), Some("sleep"));
    assert!(target_pid > parent || depth == 0);
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn ptrace_attach_is_captured() {
    check_ptrace(helper_cmd("ptrace")).await;
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn ptrace_target_in_nested_namespace_is_translated() {
    let inner = helper_cmd("ptrace");
    let mut cmd = Command::new("unshare");
    cmd.args(["--pid", "--fork"])
        .arg(inner.get_program())
        .args(inner.get_args())
        .env("KW_HELPER", "ptrace")
        .stdout(std::process::Stdio::null());
    check_ptrace(cmd).await;
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn memfd_exec_is_captured() {
    let mut probes = attach();
    for how in ["memfd", "memfd-at"] {
        let pid = run_helper(how);
        let made = |e: &RawEvent| {
            e.pid == pid
                && matches!(&e.body, EventBody::Memfd { name, fd, .. } if name == "kwtest" && *fd >= 0)
        };
        let ran = |e: &RawEvent| exec_args(e, pid).is_some_and(|a| a.0 == &["kwtest"]);
        let seen = collect_until(&mut probes, |s| s.iter().any(made) && s.iter().any(ran)).await;
        let e = seen.iter().find(|e| ran(e)).unwrap();
        println!("{}", serde_json::to_string(e).unwrap());
        assert_eq!(exec_args(e, pid).unwrap().2, Some("memfd:kwtest"));
    }
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn module_load_is_captured() {
    if !std::path::Path::new("/sys/kernel/tracing/events/module/module_load").exists() {
        println!("SKIPPED: kernel has no module support");
        return;
    }
    let mut probes = attach();
    let me = std::process::id();
    // SAFETY: an empty image is rejected by the kernel.
    let r = unsafe { libc::syscall(libc::SYS_init_module, c"".as_ptr(), 0usize, c"".as_ptr()) };
    assert_eq!(r, -1);
    wait_for(&mut probes, |e| {
        e.pid == me && matches!(e.body, EventBody::Module { success: false, .. })
    })
    .await;

    let Some(m) = ["dummy", "test_module", "vcan"].into_iter().find(|m| {
        !std::path::Path::new(&format!("/sys/module/{m}")).exists()
            && Command::new("modinfo")
                .args(["-n", m])
                .output()
                .is_ok_and(|o| o.status.success())
    }) else {
        println!("SKIPPED: no loadable test module; successful loads not verified");
        return;
    };
    let mut c = Command::new("modprobe").arg(m).spawn().unwrap();
    let pid = c.id();
    assert!(c.wait().unwrap().success());
    let _ = Command::new("modprobe").args(["-r", m]).status();
    wait_for(&mut probes, |e| {
        e.pid == pid
            && matches!(&e.body, EventBody::Module { module, success: true, .. } if module == m)
    })
    .await;
}
