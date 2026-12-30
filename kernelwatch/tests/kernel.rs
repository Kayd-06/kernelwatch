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

// ---- BPF LSM enforcement ----

use kernelwatch::{
    enforce::{Mode, Outcome, Policy, lsm_available},
    event::{Decision, decision},
    rules::RuleSet,
};

/// Whether LSM tests can run here. `KERNELWATCH_REQUIRE_LSM` turns a skip into a failure.
fn lsm_ready(probes: &mut Probes) -> bool {
    let list = fs::read_to_string(kernelwatch::enforce::LSM_LIST).ok();
    if lsm_available(list.as_deref()) != Some(true) {
        assert!(
            std::env::var_os("KERNELWATCH_REQUIRE_LSM").is_none(),
            "BPF LSM required but unavailable: {list:?}"
        );
        println!("SKIPPED: BPF LSM unavailable ({list:?})");
        return false;
    }
    probes.enable_enforcement(None).unwrap();
    true
}

struct TmpDir(String);
impl TmpDir {
    fn new(tag: &str) -> Self {
        let d = format!("/tmp/kw-lsm-{tag}-{}", std::process::id());
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Self(fs::canonicalize(&d).unwrap().to_string_lossy().into_owned())
    }
}
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn policy(mode: Mode, rules: &[(&str, &str, &str, &str)]) -> Policy {
    let mut y = String::from("rules:\n");
    for (id, t, a, m) in rules {
        y += &format!(
            "- {{id: {id}, description: d, severity: high, type: {t}, action: {a}, match: {m}}}\n"
        );
    }
    let rs = RuleSet::parse(&y).unwrap();
    let p = Policy::compile(&rs.rules, mode, false);
    assert!(p.rejected.is_empty(), "{:?}", p.rejected);
    p
}

/// The test process hosts the probes and is exempt, so act through children.
fn sh(script: &str) -> (bool, String) {
    let o = Command::new("/bin/sh")
        .args(["-c", script])
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

async fn decisions(probes: &mut Probes, n: usize) -> Vec<(Decision, RawEvent)> {
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        while seen.len() < n {
            probes
                .next_batch(|r| {
                    if let Some(d) = decision(r) {
                        seen.push((d, RawEvent::decode(r).unwrap()));
                    }
                })
                .await
                .unwrap();
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for decisions; saw {seen:?}"));
    for (d, e) in &seen {
        println!(
            "{} {}",
            d.outcome.as_str(),
            serde_json::to_string(e).unwrap()
        );
    }
    seen
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn lsm_blocks_open_exec_and_symlinks() {
    let dir = TmpDir::new("open");
    let d = &dir.0;
    fs::write(format!("{d}/secret"), "x").unwrap();
    fs::write(format!("{d}/secret2"), "x").unwrap();
    fs::create_dir(format!("{d}/sub")).unwrap();
    std::os::unix::fs::symlink(format!("{d}/secret"), format!("{d}/link")).unwrap();
    fs::copy("/bin/true", format!("{d}/tool")).unwrap();
    std::os::unix::fs::symlink(format!("{d}/tool"), format!("{d}/toollink")).unwrap();

    let mut probes = attach();
    if !lsm_ready(&mut probes) {
        return;
    }
    let p = policy(
        Mode::Enforce,
        &[
            (
                "o",
                "open",
                "block",
                &format!("{{field: filename, equals: {d}/secret}}"),
            ),
            (
                "e",
                "exec",
                "block",
                &format!("{{field: filename, equals: {d}/tool}}"),
            ),
        ],
    );
    let generation = probes.set_policy(p.clone(), Default::default()).unwrap();

    assert!(
        fs::read(format!("{d}/secret")).is_ok(),
        "agent must be exempt"
    );
    assert!(sh(&format!("cat {d}/secret2")).0);
    for path in [
        format!("{d}/secret"),
        format!("{d}/link"),
        format!("{d}/sub/../secret"),
    ] {
        let (ok, err) = sh(&format!("cat {path}"));
        assert!(
            !ok && err.contains("Operation not permitted"),
            "{path}: {err}"
        );
    }
    for path in [format!("{d}/tool"), format!("{d}/toollink")] {
        let err = Command::new(&path).status().unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM), "{path}");
    }
    let seen = decisions(&mut probes, 5).await;
    for (dec, e) in &seen {
        assert_eq!((dec.outcome, dec.generation), (Outcome::Block, generation));
        let want = if p.rule_for(dec.hook, dec.slot) == Some("o") {
            "secret"
        } else {
            "tool"
        };
        assert_eq!(e.body.summary(), format!("{d}/{want}"));
    }
    assert!(probes.decisions().unwrap()[0] >= 5);

    probes
        .set_policy(
            policy(
                Mode::DryRun,
                &[(
                    "o",
                    "open",
                    "block",
                    &format!("{{field: filename, prefix: {d}/sec}}"),
                )],
            ),
            Default::default(),
        )
        .unwrap();
    assert!(sh(&format!("cat {d}/secret")).0);
    let seen = decisions(&mut probes, 1).await;
    assert_eq!(seen[0].0.outcome, Outcome::WouldBlock);

    probes
        .set_policy(Policy::default(), Default::default())
        .unwrap();
    assert!(sh(&format!("cat {d}/secret")).0);
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn lsm_kills_and_respects_cgroup_scope() {
    use std::os::unix::process::ExitStatusExt;
    let dir = TmpDir::new("kill");
    let d = &dir.0;
    fs::write(format!("{d}/f"), "x").unwrap();
    let mut probes = attach();
    if !lsm_ready(&mut probes) {
        return;
    }
    let (cg, cg_path) = own_cgroup();
    let p = policy(
        Mode::Enforce,
        &[(
            "k",
            "open",
            "kill",
            &format!(
                "{{all: [{{field: cgroup_path, equals: '{cg_path}'}}, {{field: filename, equals: {d}/f}}]}}"
            ),
        )],
    );
    probes.set_policy(p.clone(), Default::default()).unwrap();
    assert!(sh(&format!("cat {d}/f")).0, "cgroup outside scope");
    probes.set_cgroups([(cg, [1, 0, 0, 0])].into()).unwrap();
    let status = Command::new("cat").arg(format!("{d}/f")).status().unwrap();
    assert_eq!(status.signal(), Some(libc::SIGKILL));
    assert_eq!(decisions(&mut probes, 1).await[0].0.outcome, Outcome::Kill);
}

/// Child side of `lsm_blocks_connect`.
#[test]
#[ignore = "helper"]
fn connect_helper() {
    let Ok(addr) = std::env::var("KW_CONNECT") else {
        return;
    };
    let res = if let Some(a) = addr.strip_prefix("unspec:") {
        // A TCP connect whose sockaddr claims AF_UNSPEC.
        let a: std::net::SocketAddrV4 = a.parse().unwrap();
        // SAFETY: plain socket calls on a valid sockaddr.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
            let mut sa: libc::sockaddr_in = std::mem::zeroed();
            sa.sin_family = libc::AF_UNSPEC as u16;
            sa.sin_port = a.port().to_be();
            sa.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            let rc = libc::connect(
                fd,
                (&raw const sa).cast(),
                size_of::<libc::sockaddr_in>() as u32,
            );
            if rc == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        }
    } else {
        TcpStream::connect(addr).map(drop)
    };
    match res {
        Ok(_) => std::process::exit(0),
        Err(e) if e.raw_os_error() == Some(libc::EPERM) => std::process::exit(42),
        Err(e) => panic!("{e}"),
    }
}

fn child_connect(addr: &str) -> i32 {
    Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "connect_helper"])
        .env("KW_CONNECT", addr)
        .output()
        .unwrap()
        .status
        .code()
        .unwrap()
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn lsm_blocks_connect() {
    let mut probes = attach();
    if !lsm_ready(&mut probes) {
        return;
    }
    let (a, b, c) = (
        TcpListener::bind("127.0.0.1:0").unwrap(),
        TcpListener::bind("[::1]:0").unwrap(),
        TcpListener::bind("127.0.0.1:0").unwrap(),
    );
    let port = |l: &TcpListener| l.local_addr().unwrap().port();
    let p = policy(
        Mode::Enforce,
        &[
            (
                "v4",
                "connect",
                "block",
                &format!(
                    "{{all: [{{field: dst_ip, cidr: 127.0.0.0/8}}, {{field: dst_port, equals: {}}}]}}",
                    port(&a)
                ),
            ),
            (
                "v6",
                "connect",
                "block",
                &format!(
                    "{{all: [{{field: dst_ip, cidr: '::/64'}}, {{field: dst_port, equals: {}}}]}}",
                    port(&b)
                ),
            ),
        ],
    );
    probes.set_policy(p, Default::default()).unwrap();
    assert_eq!(child_connect(&format!("127.0.0.1:{}", port(&a))), 42);
    assert_eq!(child_connect(&format!("[::1]:{}", port(&b))), 42);
    assert_eq!(
        child_connect(&format!("[::ffff:127.0.0.1]:{}", port(&a))),
        42
    );
    assert_eq!(child_connect(&format!("127.0.0.1:{}", port(&c))), 0);
    assert_eq!(child_connect(&format!("unspec:127.0.0.1:{}", port(&c))), 0);
    for t in [
        format!("unspec:127.0.0.1:{}", port(&a)),
        format!("0.0.0.0:{}", port(&a)),
        format!("[::ffff:0.0.0.0]:{}", port(&a)),
        format!("[::]:{}", port(&b)),
    ] {
        assert_eq!(child_connect(&t), 42, "{t}");
    }
    let seen = decisions(&mut probes, 3).await;
    assert!(is_connect(&seen[0].1, a.local_addr().unwrap()));
    assert!(is_connect(&seen[1].1, b.local_addr().unwrap()));
}

struct Agent {
    child: std::process::Child,
    logs: Vec<String>,
}

impl Agent {
    fn start(args: &[&str]) -> Self {
        use std::io::{BufRead, BufReader};
        use std::process::Stdio;
        let mut child = Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
            .args(["--kube", "off", "--ui-addr", "", "--output", "alerts"])
            .args(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let mut logs = Vec::new();
        for l in lines.by_ref() {
            let l = l.unwrap();
            let ready = l.contains("kernelwatch running");
            logs.push(l);
            if ready {
                break;
            }
        }
        std::thread::spawn(move || lines.for_each(drop));
        let a = Self { child, logs };
        assert!(a.logged("kernelwatch running"), "{:?}", a.logs);
        a
    }
    fn logged(&self, s: &str) -> bool {
        self.logs.iter().any(|l| l.contains(s))
    }
    fn alert(&mut self) -> serde_json::Value {
        use std::io::{BufRead, BufReader};
        let out = self.child.stdout.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Some(Ok(l)) = BufReader::new(out).lines().next() {
                let _ = tx.send(l);
            }
        });
        let l = rx.recv_timeout(Duration::from_secs(10)).expect("alert");
        println!("{l}");
        serde_json::from_str(&l).unwrap()
    }
}
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn scrape(port: u16) -> String {
    use std::io::{Read, Write};
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn rule_file(d: &str) -> String {
    fs::write(format!("{d}/secret"), "x").unwrap();
    let (_, cg) = own_cgroup();
    let f = format!("{d}/rules.yaml");
    fs::write(&f, format!("rules:\n- {{id: guard, description: d, severity: high, type: open, action: block, match: {{all: [{{field: cgroup_path, equals: '{cg}'}}, {{field: filename, equals: {d}/secret}}]}}}}\n")).unwrap();
    f
}

#[test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
fn agent_falls_back_without_lsm() {
    let dir = TmpDir::new("fallback");
    let d = &dir.0;
    let rules = rule_file(d);
    let list = format!("{d}/lsm");
    fs::write(&list, "capability,apparmor").unwrap();
    let port = free_port();
    let mut a = Agent::start(&[
        "--rules",
        &rules,
        "--enforce",
        "--lsm-list",
        &list,
        "--metrics-addr",
        &format!("127.0.0.1:{port}"),
    ]);
    assert!(a.logged("falling back to alert-only"), "{:?}", a.logs);
    assert!(scrape(port).contains("kernelwatch_enforcement_state{state=\"unavailable\"} 1"));
    assert!(sh(&format!("cat {d}/secret")).0);
    let v = a.alert();
    assert_eq!(
        (v["action"].as_str(), v["blocked"].as_bool()),
        (Some("alert"), Some(false))
    );
}

#[test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
fn agent_enforces_and_reports() {
    let list = fs::read_to_string(kernelwatch::enforce::LSM_LIST).ok();
    if lsm_available(list.as_deref()) != Some(true) {
        assert!(
            std::env::var_os("KERNELWATCH_REQUIRE_LSM").is_none(),
            "BPF LSM required"
        );
        println!("SKIPPED: BPF LSM unavailable ({list:?})");
        return;
    }
    let dir = TmpDir::new("agent");
    let d = &dir.0;
    let rules = rule_file(d);
    let cat = format!("cat {d}/secret");
    {
        let mut a = Agent::start(&["--rules", &rules, "--metrics-addr", ""]);
        assert!(sh(&cat).0, "enforcement must default to off");
        assert_eq!(a.alert()["blocked"], false);
    }
    {
        let mut a = Agent::start(&["--rules", &rules, "--metrics-addr", "", "--enforce-dry-run"]);
        assert!(sh(&cat).0);
        let v = a.alert();
        assert_eq!(
            (v["action"].as_str(), v["blocked"].as_bool()),
            (Some("would_block"), Some(false))
        );
    }
    let port = free_port();
    let mut a = Agent::start(&[
        "--rules",
        &rules,
        "--enforce",
        "--metrics-addr",
        &format!("127.0.0.1:{port}"),
    ]);
    assert!(a.logged("BPF LSM enforcement enabled"), "{:?}", a.logs);
    assert!(!sh(&cat).0);
    let v = a.alert();
    assert_eq!(
        (v["action"].as_str(), v["blocked"].as_bool()),
        (Some("block"), Some(true))
    );
    let mut m = String::new();
    for _ in 0..20 {
        m = scrape(port);
        if m.contains("kernelwatch_enforcement_decisions_total{action=\"block\"} 1") {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(
        m.contains("kernelwatch_enforcement_state{state=\"enforce\"} 1"),
        "{m}"
    );
    assert!(
        m.contains("kernelwatch_enforcement_decisions_total{action=\"block\"} 1"),
        "{m}"
    );
    // Reloading an alert-only policy lifts the block.
    let text = fs::read_to_string(&rules)
        .unwrap()
        .replace("action: block", "action: alert");
    fs::write(&rules, text).unwrap();
    assert!(
        (0..20).any(|_| {
            std::thread::sleep(Duration::from_millis(500));
            sh(&cat).0
        }),
        "reload did not apply"
    );
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn lsm_self_test_without_list() {
    let list = fs::read_to_string(kernelwatch::enforce::LSM_LIST).ok();
    let mut probes = attach();
    let res = probes.enable_enforcement(Some(std::path::Path::new("/nonexistent/lsm")));
    match lsm_available(list.as_deref()) {
        Some(true) => res.unwrap(),
        Some(false) => assert!(res.is_err()),
        None => println!("SKIPPED: no LSM list to compare with"),
    }
}

/// `chmod` exists on x86_64 only; arm64 reaches the same path through `fchmodat`.
#[cfg(target_arch = "x86_64")]
const SYS_CHMOD: Option<libc::c_long> = Some(libc::SYS_chmod);
#[cfg(not(target_arch = "x86_64"))]
const SYS_CHMOD: Option<libc::c_long> = None;

/// Raw chmod-family syscalls, so libc cannot pick a different one.
fn raw_chmod(call: libc::c_long, path: &std::path::Path, mode: libc::mode_t) -> i64 {
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid C string.
    unsafe {
        match call {
            #[cfg(target_arch = "x86_64")]
            libc::SYS_chmod => libc::syscall(libc::SYS_chmod, c.as_ptr(), mode),
            libc::SYS_fchmodat => {
                libc::syscall(libc::SYS_fchmodat, libc::AT_FDCWD, c.as_ptr(), mode)
            }
            libc::SYS_fchmodat2 => {
                libc::syscall(libc::SYS_fchmodat2, libc::AT_FDCWD, c.as_ptr(), mode, 0)
            }
            _ => {
                let f = fs::File::open(path).unwrap();
                use std::os::fd::AsRawFd;
                libc::syscall(libc::SYS_fchmod, f.as_raw_fd(), mode)
            }
        }
    }
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn setuid_chmod_syscalls_are_captured() {
    let mut probes = attach();
    let dir = std::env::temp_dir().join(format!("kw-chmod-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let me = std::process::id();
    let mut cases: Vec<(&str, libc::c_long, libc::mode_t)> = vec![
        ("fchmod", libc::SYS_fchmod, 0o2755),
        ("fchmodat", libc::SYS_fchmodat, 0o6755),
        ("fchmodat2", libc::SYS_fchmodat2, 0o4644),
    ];
    if let Some(call) = SYS_CHMOD {
        cases.insert(0, ("chmod", call, 0o4755));
    }
    for (name, call, mode) in cases {
        let path = dir.join(name);
        fs::write(&path, b"x").unwrap();
        assert_eq!(raw_chmod(call, &path, mode), 0, "{name}");
        let want_path = path.to_str().unwrap().to_owned();
        let e = wait_for(&mut probes, |e| {
            e.pid == me
                && matches!(&e.body, EventBody::Chmod { syscall, filename, .. }
                    if syscall == name && (name == "fchmod" || *filename == want_path))
        })
        .await;
        match &e.body {
            EventBody::Chmod {
                mode: m,
                setuid,
                setgid,
                ..
            } => {
                assert_eq!(*m, format!("{mode:05o}"), "{name}");
                assert_eq!(*setuid, mode & 0o4000 != 0, "{name}");
                assert_eq!(*setgid, mode & 0o2000 != 0, "{name}");
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    // Ordinary mode changes, and a failed setuid chmod, produce no chmod event.
    let plain = dir.join("plain");
    fs::write(&plain, b"x").unwrap();
    for call in
        SYS_CHMOD
            .into_iter()
            .chain([libc::SYS_fchmod, libc::SYS_fchmodat, libc::SYS_fchmodat2])
    {
        assert_eq!(raw_chmod(call, &plain, 0o644), 0);
        assert_eq!(raw_chmod(call, &plain, 0o755), 0);
    }
    let missing = dir.join("missing");
    assert_eq!(
        raw_chmod(SYS_CHMOD.unwrap_or(libc::SYS_fchmodat), &missing, 0o4755),
        -1
    );
    // A marker event afterwards tells us the earlier calls were processed.
    let marker = dir.join("marker");
    fs::write(&marker, b"x").unwrap();
    assert_eq!(raw_chmod(libc::SYS_fchmodat, &marker, 0o4755), 0);
    let marker_path = marker.to_str().unwrap().to_owned();
    let seen = collect_until(&mut probes, |s| {
        s.iter().any(|e| {
            e.pid == me
                && matches!(&e.body, EventBody::Chmod { filename, .. } if *filename == marker_path)
        })
    })
    .await;
    let plain_path = plain.to_str().unwrap().to_owned();
    let missing_path = missing.to_str().unwrap().to_owned();
    let unexpected: Vec<_> = seen
        .iter()
        .filter(|e| {
            e.pid == me
                && matches!(&e.body, EventBody::Chmod { filename, syscall, .. }
                    if *filename == plain_path
                        || *filename == missing_path
                        // `fchmod` carries no path.
                        || (syscall == "fchmod" && filename.is_empty()))
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "unexpected chmod events: {unexpected:?}"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[ignore = "needs root; run with cargo xtask test-ebpf"]
async fn setns_calls_are_captured() {
    use std::os::fd::AsRawFd;
    let mut probes = attach();
    let me = std::process::id();
    let ns = fs::File::open("/proc/self/ns/uts").unwrap();
    // SAFETY: `ns` is an open namespace fd.
    let ret = unsafe { libc::syscall(libc::SYS_setns, ns.as_raw_fd(), libc::CLONE_NEWUTS) };
    assert_eq!(ret, 0);
    // A bad fd fails with EBADF.
    let ret = unsafe { libc::syscall(libc::SYS_setns, -1, libc::CLONE_NEWNET) };
    assert_eq!(ret, -1);

    let is_setns = |e: &RawEvent| e.pid == me && matches!(e.body, EventBody::Setns { .. });
    let seen = collect_until(&mut probes, |s| {
        s.iter().filter(|e| is_setns(e)).count() >= 2
    })
    .await;
    let events: Vec<_> = seen.iter().filter(|e| is_setns(e)).collect();
    for e in &events {
        println!("{}", serde_json::to_string(e).unwrap());
    }
    assert_eq!(events.len(), 2, "{events:?}");
    assert!(
        matches!(&events[0].body, EventBody::Setns { fd, flags, namespaces, success, errno }
        if *fd == ns.as_raw_fd() && *flags == libc::CLONE_NEWUTS as u32 && namespaces == &["uts"] && *success && errno.is_none())
    );
    assert!(
        matches!(&events[1].body, EventBody::Setns { fd, namespaces, success, errno, .. }
        if *fd == -1 && namespaces == &["net"] && !*success && *errno == Some(-libc::EBADF))
    );
}
