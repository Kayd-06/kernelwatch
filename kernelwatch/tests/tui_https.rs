//! `kernelwatch tui --connect` over plain HTTP and HTTPS through a TLS proxy.

use std::{
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread::sleep,
    time::{Duration, Instant},
};

const INCIDENT: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../examples/replay/incident.ndjson"
);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn wait_port(port: u16) {
    let start = Instant::now();
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "port {port} never opened"
        );
        sleep(Duration::from_millis(100));
    }
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Self-signed CA and a localhost certificate signed by it, made with openssl.
fn certs(dir: &Path) {
    let run = |args: &[&str]| {
        assert!(
            Command::new("openssl")
                .args(args)
                .current_dir(dir)
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success(),
            "openssl {args:?}"
        );
    };
    let ec = [
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
    ];
    let mut a = vec!["req", "-x509"];
    a.extend(ec);
    a.extend([
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "2",
        "-subj",
        "/CN=kw test ca",
    ]);
    run(&a);
    let mut a = vec!["req", "-new"];
    a.extend(ec);
    a.extend([
        "-keyout",
        "srv.key",
        "-out",
        "srv.csr",
        "-subj",
        "/CN=localhost",
    ]);
    run(&a);
    fs::write(
        dir.join("san.cnf"),
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n",
    )
    .unwrap();
    run(&[
        "x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-out", "srv.crt",
        "-days", "2", "-extfile", "san.cnf",
    ]);
    let mut a = vec!["req", "-x509"];
    a.extend(ec);
    a.extend([
        "-keyout",
        "other.key",
        "-out",
        "other.crt",
        "-days",
        "2",
        "-subj",
        "/CN=other ca",
    ]);
    run(&a);
}

fn tui(connect: &str, cert_file: Option<&PathBuf>) -> (bool, String) {
    let mut c = Command::new(env!("CARGO_BIN_EXE_kernelwatch"));
    c.args(["tui", "--connect", connect, "--snapshot", "120x32"]);
    c.env_remove("SSL_CERT_FILE").env_remove("SSL_CERT_DIR");
    if let Some(f) = cert_file {
        c.env("SSL_CERT_FILE", f);
    }
    let out = c.output().unwrap();
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn tui_connects_over_http_and_https() {
    let dir = std::env::temp_dir().join(format!("kw-tui-https-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    certs(&dir);

    let ui = free_port();
    let _agent = Kill(
        Command::new(env!("CARGO_BIN_EXE_kernelwatch"))
            .args([
                "--replay",
                INCIDENT,
                "--ui-addr",
                &format!("127.0.0.1:{ui}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_port(ui);

    // Plain addresses and http:// keep working.
    for addr in [format!("127.0.0.1:{ui}"), format!("http://127.0.0.1:{ui}")] {
        let (ok, out) = tui(&addr, None);
        assert!(ok && out.contains("namespace-escape-tool"), "{addr}: {out}");
    }

    let tls = free_port();
    let proxy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../hack/tls-proxy.py");
    let _proxy = Kill(
        Command::new("python3")
            .arg(&proxy)
            .args([
                tls.to_string(),
                ui.to_string(),
                dir.join("srv.crt").display().to_string(),
                dir.join("srv.key").display().to_string(),
            ])
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_port(tls);

    let ca = dir.join("ca.crt");
    for host in ["localhost", "127.0.0.1"] {
        let addr = format!("https://{host}:{tls}");
        let (ok, out) = tui(&addr, Some(&ca));
        assert!(ok && out.contains("namespace-escape-tool"), "{addr}: {out}");
    }

    // Not trusted by the system roots: refused.
    let (ok, out) = tui(&format!("https://localhost:{tls}"), None);
    assert!(!ok, "untrusted certificate accepted: {out}");
    // Trusted roots, but a different CA: refused.
    let (ok, out) = tui(
        &format!("https://localhost:{tls}"),
        Some(&dir.join("other.crt")),
    );
    assert!(!ok, "certificate from another CA accepted: {out}");
    fs::remove_dir_all(&dir).unwrap();
}
