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
            filename: "/bin/true".into()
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
