//! Prometheus metrics and health endpoint.
//!
//! Labels are limited to event types, configured rule ids and fixed result
//! values, so cardinality does not grow with pods or processes.

use crate::{
    enforce::Outcome, engine::Alert, engine::Engine, event::EventBody, kube::PodIndex,
    rules::EventType, webhook::Stats,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    fmt::Write as _,
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::net::TcpListener;

/// Upper bounds in microseconds.
const BUCKETS_US: [u64; 11] = [
    10, 25, 50, 100, 250, 500, 1_000, 5_000, 10_000, 50_000, 250_000,
];
const TYPES: [&str; 9] = [
    "exec", "open", "connect", "cred", "ptrace", "module", "memfd", "chmod", "setns",
];

const ENFORCEMENT_STATES: [&str; 4] = ["off", "enforce", "dry_run", "unavailable"];

type StatsFn = Box<dyn Fn() -> Stats + Send + Sync>;

#[derive(Default)]
pub struct Metrics {
    events: [AtomicU64; TYPES.len()],
    dropped: AtomicU64,
    alerts: Mutex<BTreeMap<(String, &'static str), u64>>,
    rules: AtomicU64,
    reload_errors: AtomicU64,
    latency: [AtomicU64; BUCKETS_US.len()],
    latency_count: AtomicU64,
    latency_sum_ns: AtomicU64,
    ready: AtomicBool,
    enforcement: AtomicU64,
    enforced: AtomicU64,
    decisions: [AtomicU64; 4],
    pods: PodIndex,
    webhook: Option<StatsFn>,
}

/// Accepts `host:port` and the Go-style `:port`.
pub fn parse_addr(s: &str) -> Result<SocketAddr, String> {
    let full = if s.starts_with(':') {
        format!("0.0.0.0{s}")
    } else {
        s.to_owned()
    };
    full.parse()
        .map_err(|e| format!("invalid address {s:?}: {e}"))
}

impl Metrics {
    pub fn new(pods: PodIndex, webhook: Option<StatsFn>) -> Self {
        Self {
            pods,
            webhook,
            ..Self::default()
        }
    }

    /// Records the active rules and creates their series at zero.
    pub fn set_rules(&self, engine: &Engine) {
        let labels = engine.rule_labels();
        self.rules.store(labels.len() as u64, Relaxed);
        let mut alerts = self.alerts.lock().unwrap();
        *alerts = labels
            .into_iter()
            .map(|key| {
                let n = alerts.get(&key).copied().unwrap_or(0);
                (key, n)
            })
            .collect();
    }

    /// Sets the enforcement state: one of `ENFORCEMENT_STATES`.
    pub fn set_enforcement(&self, state: &str) {
        let i = ENFORCEMENT_STATES
            .iter()
            .position(|s| *s == state)
            .unwrap_or(0);
        self.enforcement.store(i as u64, Relaxed);
    }

    pub fn set_enforced(&self, entries: usize) {
        self.enforced.store(entries as u64, Relaxed);
    }

    pub fn set_decisions(&self, n: [u64; 4]) {
        for (c, v) in self.decisions.iter().zip(n) {
            c.store(v, Relaxed);
        }
    }

    pub fn reload_failed(&self) {
        self.reload_errors.fetch_add(1, Relaxed);
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Relaxed);
    }

    pub fn set_dropped(&self, n: u64) {
        self.dropped.store(n, Relaxed);
    }

    pub fn event(&self, body: &EventBody) {
        self.events[EventType::of(body) as usize].fetch_add(1, Relaxed);
    }

    pub fn alert(&self, a: &Alert) {
        *self
            .alerts
            .lock()
            .unwrap()
            .entry((a.rule_id.clone(), a.severity.as_str()))
            .or_default() += 1;
    }

    pub fn observe_latency(&self, ns: u64) {
        if let Some(i) = BUCKETS_US.iter().position(|b| ns <= b * 1000) {
            self.latency[i].fetch_add(1, Relaxed);
        }
        self.latency_count.fetch_add(1, Relaxed);
        self.latency_sum_ns.fetch_add(ns, Relaxed);
    }

    pub fn dropped(&self) -> u64 {
        self.dropped.load(Relaxed)
    }

    pub fn pods_tracked(&self) -> u64 {
        self.pods.len() as u64
    }

    pub fn render(&self) -> String {
        let mut o = String::with_capacity(4096);
        let head = |o: &mut String, name: &str, ty: &str, help: &str| {
            let _ = writeln!(
                o,
                "# HELP kernelwatch_{name} {help}\n# TYPE kernelwatch_{name} {ty}"
            );
        };
        let one = |o: &mut String, name: &str, ty: &str, help: &str, v: u64| {
            head(o, name, ty, help);
            let _ = writeln!(o, "kernelwatch_{name} {v}");
        };

        head(&mut o, "build_info", "gauge", "Build information.");
        let _ = writeln!(
            o,
            "kernelwatch_build_info{{version=\"{}\",arch=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::ARCH
        );

        head(
            &mut o,
            "events_total",
            "counter",
            "Events processed by type.",
        );
        for (t, c) in TYPES.iter().zip(&self.events) {
            let _ = writeln!(
                o,
                "kernelwatch_events_total{{type=\"{t}\"}} {}",
                c.load(Relaxed)
            );
        }
        one(
            &mut o,
            "events_dropped_total",
            "counter",
            "Events lost because the ring buffer was full.",
            self.dropped.load(Relaxed),
        );

        head(&mut o, "alerts_total", "counter", "Alerts raised by rule.");
        for ((id, sev), n) in self.alerts.lock().unwrap().iter() {
            // Rule ids are restricted to [A-Za-z0-9._-] at load time.
            let _ = writeln!(
                o,
                "kernelwatch_alerts_total{{rule_id=\"{id}\",severity=\"{sev}\"}} {n}"
            );
        }
        one(
            &mut o,
            "rules_loaded",
            "gauge",
            "Active detection rules.",
            self.rules.load(Relaxed),
        );
        one(
            &mut o,
            "rule_reload_errors_total",
            "counter",
            "Rejected rule reloads.",
            self.reload_errors.load(Relaxed),
        );
        one(
            &mut o,
            "pods_tracked",
            "gauge",
            "Pods known on this node.",
            self.pods.len() as u64,
        );

        head(
            &mut o,
            "enforcement_state",
            "gauge",
            "Enforcement state; 1 for the current one.",
        );
        let cur = self.enforcement.load(Relaxed) as usize;
        for (i, s) in ENFORCEMENT_STATES.iter().enumerate() {
            let _ = writeln!(
                o,
                "kernelwatch_enforcement_state{{state=\"{s}\"}} {}",
                u8::from(i == cur)
            );
        }
        one(
            &mut o,
            "enforcement_entries",
            "gauge",
            "Entries installed in the kernel enforcement tables.",
            self.enforced.load(Relaxed),
        );
        head(
            &mut o,
            "enforcement_decisions_total",
            "counter",
            "Decisions taken by the LSM hooks, before deduplication.",
        );
        for (d, c) in Outcome::DECISIONS.iter().zip(&self.decisions) {
            let _ = writeln!(
                o,
                "kernelwatch_enforcement_decisions_total{{action=\"{}\"}} {}",
                d.as_str(),
                c.load(Relaxed)
            );
        }

        let w = self.webhook.as_ref().map(|f| f()).unwrap_or_default();
        head(
            &mut o,
            "webhook_deliveries_total",
            "counter",
            "Webhook deliveries by final result.",
        );
        let _ = writeln!(
            o,
            "kernelwatch_webhook_deliveries_total{{result=\"success\"}} {}",
            w.sent
        );
        let _ = writeln!(
            o,
            "kernelwatch_webhook_deliveries_total{{result=\"failure\"}} {}",
            w.failed
        );
        one(
            &mut o,
            "webhook_queue_dropped_total",
            "counter",
            "Alerts not queued because the webhook queue was full.",
            w.dropped,
        );

        let h = "event_latency_seconds";
        head(
            &mut o,
            h,
            "histogram",
            "Time from the kernel event until userspace finished processing it.",
        );
        let mut cum = 0;
        for (b, c) in BUCKETS_US.iter().zip(&self.latency) {
            cum += c.load(Relaxed);
            let _ = writeln!(
                o,
                "kernelwatch_{h}_bucket{{le=\"{}\"}} {cum}",
                *b as f64 / 1e6
            );
        }
        // Loads are racy under concurrency; keep the exposition consistent.
        let count = self.latency_count.load(Relaxed).max(cum);
        let _ = writeln!(o, "kernelwatch_{h}_bucket{{le=\"+Inf\"}} {count}");
        let _ = writeln!(
            o,
            "kernelwatch_{h}_sum {}",
            self.latency_sum_ns.load(Relaxed) as f64 / 1e9
        );
        let _ = writeln!(o, "kernelwatch_{h}_count {count}");
        o
    }

    fn respond(&self, path: &str) -> Response<Full<Bytes>> {
        let (status, ctype, body) = match path {
            "/metrics" => (
                StatusCode::OK,
                "text/plain; version=0.0.4; charset=utf-8",
                self.render(),
            ),
            "/healthz" if self.ready.load(Relaxed) => (StatusCode::OK, "text/plain", "ok\n".into()),
            "/healthz" => (
                StatusCode::SERVICE_UNAVAILABLE,
                "text/plain",
                "not ready\n".into(),
            ),
            _ => (StatusCode::NOT_FOUND, "text/plain", "not found\n".into()),
        };
        Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, ctype)
            .body(Full::new(Bytes::from(body)))
            .unwrap()
    }
}

pub async fn serve(listener: TcpListener, metrics: Arc<Metrics>) {
    let limit = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(permit) = limit.clone().try_acquire_owned() else {
            continue;
        };
        let m = metrics.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let svc = service_fn(move |req: Request<Incoming>| {
                let resp = m.respond(req.uri().path());
                async move { Ok::<_, Infallible>(resp) }
            });
            let conn = http1::Builder::new()
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), svc);
            let _ = tokio::time::timeout(Duration::from_secs(10), conn).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{RuleSet, tests::exec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parses_addresses() {
        assert_eq!(parse_addr(":9090").unwrap().to_string(), "0.0.0.0:9090");
        assert_eq!(parse_addr("127.0.0.1:1").unwrap().port(), 1);
        assert!(parse_addr("nope").is_err());
    }

    #[test]
    fn renders_exposition() {
        let m = Metrics::new(
            PodIndex::default(),
            Some(Box::new(|| Stats {
                sent: 3,
                failed: 2,
                dropped: 1,
            })),
        );
        m.set_rules(&Engine::new(RuleSet::builtin()));
        let ev = exec("/bin/bash");
        m.event(&ev.body);
        for a in Engine::new(RuleSet::builtin()).evaluate(&ev, 0) {
            m.alert(&a);
        }
        m.set_rules(&Engine::new(RuleSet::builtin()));
        m.set_dropped(5);
        m.observe_latency(5_000);
        m.observe_latency(40_000);
        m.observe_latency(2_000_000_000);
        let out = m.render();
        for want in [
            "kernelwatch_events_total{type=\"exec\"} 1",
            "kernelwatch_events_total{type=\"open\"} 0",
            "kernelwatch_events_dropped_total 5",
            "kernelwatch_alerts_total{rule_id=\"shell-in-container\",severity=\"medium\"} 1",
            "kernelwatch_alerts_total{rule_id=\"read-shadow\",severity=\"high\"} 0",
            "kernelwatch_rules_loaded 22",
            "kernelwatch_pods_tracked 0",
            "kernelwatch_enforcement_state{state=\"off\"} 1",
            "kernelwatch_enforcement_decisions_total{action=\"block\"} 0",
            "kernelwatch_webhook_deliveries_total{result=\"failure\"} 2",
            "kernelwatch_webhook_queue_dropped_total 1",
            "kernelwatch_event_latency_seconds_bucket{le=\"0.00001\"} 1",
            "kernelwatch_event_latency_seconds_bucket{le=\"0.00005\"} 2",
            "kernelwatch_event_latency_seconds_bucket{le=\"+Inf\"} 3",
            "kernelwatch_event_latency_seconds_count 3",
        ] {
            assert!(out.lines().any(|l| l == want), "missing {want}\n{out}");
        }
        assert!(out.contains("kernelwatch_build_info{version="));
        assert!(!out.contains("web-7d9f"));
    }

    #[test]
    fn counts_chmod_and_setns_events() {
        use crate::event::EventBody;
        let m = Metrics::default();
        m.event(&EventBody::Chmod {
            syscall: "fchmodat".into(),
            filename: "/tmp/x".into(),
            fd: -100,
            mode: "04755".into(),
            setuid: true,
            setgid: false,
        });
        m.event(&EventBody::Setns {
            fd: 5,
            flags: 0,
            namespaces: vec!["any".into()],
            success: true,
            errno: None,
        });
        let out = m.render();
        assert!(out.contains(r##"kernelwatch_events_total{type="chmod"} 1"##));
        assert!(out.contains(r##"kernelwatch_events_total{type="setns"} 1"##));
    }

    async fn get(addr: SocketAddr, path: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn serves_http() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let m = Arc::new(Metrics::default());
        tokio::spawn(serve(l, m.clone()));
        assert!(get(addr, "/healthz").await.starts_with("HTTP/1.1 503"));
        m.set_ready(true);
        assert!(get(addr, "/healthz").await.starts_with("HTTP/1.1 200"));
        assert!(
            get(addr, "/metrics")
                .await
                .contains("kernelwatch_events_total")
        );
        assert!(get(addr, "/x").await.starts_with("HTTP/1.1 404"));
    }
}
