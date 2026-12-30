//! Read-only dashboard API, live SSE feed and embedded web assets.

use crate::{
    engine::{Alert, Engine},
    event::Event,
    metrics::Metrics,
    rules::{EventType, Severity},
};
use bytes::Bytes;
use futures::{StreamExt, stream};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::UnsyncBoxBody};
use hyper::{
    body::{Frame, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, VecDeque},
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, broadcast},
};

pub const DEFAULT_ADDR: &str = "127.0.0.1:9091";
const MAX_EVENTS: usize = 500;
const MAX_ALERTS: usize = 200;
const MAX_CLIENTS: usize = 16;
const HISTORY: usize = 60;
/// Events per second forwarded to the dashboard. Alerting events always pass.
const SAMPLE_RATE: u32 = 100;

pub const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";

const ASSETS: [(&str, &str, &str); 5] = [
    (
        "/",
        "text/html; charset=utf-8",
        include_str!("../ui/index.html"),
    ),
    (
        "/app.css",
        "text/css; charset=utf-8",
        include_str!("../ui/app.css"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/app.js"),
    ),
    (
        "/topology.js",
        "text/javascript; charset=utf-8",
        include_str!("../ui/topology.js"),
    ),
    (
        "/favicon.svg",
        "image/svg+xml",
        include_str!("../ui/favicon.svg"),
    ),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventItem {
    pub seq: u64,
    /// Rules this event triggered.
    pub rules: Vec<String>,
    pub event: Event,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AlertItem {
    pub seq: u64,
    pub alert: Alert,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Counts {
    pub exec: u64,
    pub open: u64,
    pub connect: u64,
    /// cred, ptrace, module and memfd events together, plus any later type.
    #[serde(default)]
    pub other: u64,
    #[serde(default)]
    pub cred: u64,
    #[serde(default)]
    pub ptrace: u64,
    #[serde(default)]
    pub module: u64,
    #[serde(default)]
    pub memfd: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleStat {
    pub id: String,
    pub description: String,
    pub severity: Severity,
    #[serde(rename = "type")]
    pub event_type: String,
    pub mitre: Vec<String>,
    /// The action the rule asks for.
    #[serde(default)]
    pub action: crate::rules::Action,
    pub hits: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Stats {
    /// "live" or "replay".
    pub mode: String,
    pub node: String,
    pub version: String,
    pub events: Counts,
    pub alerts: u64,
    pub dropped: u64,
    /// Events counted but not forwarded because of sampling.
    pub sampled_out: u64,
    pub rules_loaded: u64,
    pub pods_tracked: u64,
    /// Per-second counts, oldest first. The first four values are
    /// [exec, open, connect, alerts]; the next five are
    /// [other, cred, ptrace, module, memfd].
    pub history: Vec<[u32; 9]>,
    pub rules: Vec<RuleStat>,
}

fn type_index(e: &Event) -> usize {
    EventType::of(&e.body) as usize
}

struct State {
    seq: u64,
    events: VecDeque<EventItem>,
    alerts: VecDeque<AlertItem>,
    stats: Stats,
    hits: BTreeMap<String, u64>,
    second: u64,
    in_second: u32,
}

impl State {
    fn advance(&mut self, second: u64) {
        if second <= self.second {
            return;
        }
        let gap = (second - self.second).min(HISTORY as u64) as usize;
        self.stats.history.drain(..gap);
        self.stats.history.extend(std::iter::repeat_n([0; 9], gap));
        self.second = second;
        self.in_second = 0;
    }
}

/// Recent activity shared between the pipeline and dashboard clients.
pub struct Hub {
    state: Mutex<State>,
    tx: broadcast::Sender<Bytes>,
    metrics: Arc<Metrics>,
    started: Instant,
    /// Replay buckets history by recorded time instead of wall time.
    replay: bool,
}

/// JSON with HTML-significant characters escaped, so the payload stays inert
/// even if something downstream embeds it in markup.
pub fn to_json<T: Serialize>(v: &T) -> String {
    let s = serde_json::to_string(v).expect("serializable");
    if !s.contains(['<', '>', '&']) {
        return s;
    }
    s.replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

/// One server-sent event. Each line of data gets its own field.
pub fn sse_frame(id: Option<u64>, event: &str, data: &str) -> Bytes {
    let mut f = String::with_capacity(data.len() + 32);
    if let Some(id) = id {
        f.push_str(&format!("id: {id}\n"));
    }
    f.push_str(&format!("event: {event}\n"));
    for line in data.split(['\n', '\r']) {
        f.push_str("data: ");
        f.push_str(line);
        f.push('\n');
    }
    f.push('\n');
    f.into()
}

impl Hub {
    pub fn new(metrics: Arc<Metrics>, node: String, replay: bool) -> Self {
        Self {
            state: Mutex::new(State {
                seq: 0,
                events: VecDeque::new(),
                alerts: VecDeque::new(),
                stats: Stats {
                    mode: if replay { "replay" } else { "live" }.into(),
                    node,
                    version: env!("CARGO_PKG_VERSION").into(),
                    history: vec![[0; 9]; HISTORY],
                    ..Stats::default()
                },
                hits: BTreeMap::new(),
                second: 0,
                in_second: 0,
            }),
            tx: broadcast::channel(1024).0,
            metrics,
            started: Instant::now(),
            replay,
        }
    }

    pub fn set_rules(&self, engine: &Engine) {
        let mut s = self.state.lock().unwrap();
        s.stats.rules = engine
            .rules()
            .map(|r| RuleStat {
                id: r.id.clone(),
                description: r.description.clone(),
                severity: r.severity,
                event_type: r.event_type.as_str().into(),
                mitre: r.mitre.clone(),
                action: r.action,
                hits: 0,
            })
            .collect();
        s.stats.rules_loaded = s.stats.rules.len() as u64;
    }

    fn publish(&self, seq: u64, kind: &str, v: &impl Serialize) {
        if self.tx.receiver_count() > 0 {
            let _ = self.tx.send(sse_frame(Some(seq), kind, &to_json(v)));
        }
    }

    /// Records an event and the alerts it raised.
    pub fn record(&self, event: &Event, alerts: &[Alert], ktime_ns: u64) {
        let second = if self.replay {
            ktime_ns / 1_000_000_000
        } else {
            self.started.elapsed().as_secs()
        };
        let mut s = self.state.lock().unwrap();
        if self.replay && s.seq == 0 {
            s.second = second;
        }
        s.advance(second);
        let i = type_index(event);
        match i {
            0 => s.stats.events.exec += 1,
            1 => s.stats.events.open += 1,
            2 => s.stats.events.connect += 1,
            3 => s.stats.events.cred += 1,
            4 => s.stats.events.ptrace += 1,
            5 => s.stats.events.module += 1,
            6 => s.stats.events.memfd += 1,
            _ => {}
        }
        if i >= 3 {
            s.stats.events.other += 1;
        }
        let bucket = &mut s.stats.history[HISTORY - 1];
        if i < 3 {
            bucket[i] += 1;
        } else {
            bucket[4] += 1;
            // cred, ptrace, module and memfd sit at 5..9; later types only
            // count towards `other`.
            if (3..=6).contains(&i) {
                bucket[i + 2] += 1;
            }
        }
        bucket[3] += alerts.len() as u32;

        s.in_second += 1;
        if s.in_second <= SAMPLE_RATE || !alerts.is_empty() {
            s.seq += 1;
            let item = EventItem {
                seq: s.seq,
                rules: alerts.iter().map(|a| a.rule_id.clone()).collect(),
                event: event.clone(),
            };
            self.publish(item.seq, "kernel", &item);
            if s.events.len() == MAX_EVENTS {
                s.events.pop_front();
            }
            s.events.push_back(item);
        } else {
            s.stats.sampled_out += 1;
        }
        for a in alerts {
            s.seq += 1;
            s.stats.alerts += 1;
            *s.hits.entry(a.rule_id.clone()).or_default() += 1;
            let item = AlertItem {
                seq: s.seq,
                alert: a.clone(),
            };
            self.publish(item.seq, "alert", &item);
            if s.alerts.len() == MAX_ALERTS {
                s.alerts.pop_front();
            }
            s.alerts.push_back(item);
        }
    }

    pub fn events(&self) -> Vec<EventItem> {
        self.state.lock().unwrap().events.iter().cloned().collect()
    }

    pub fn alerts(&self) -> Vec<AlertItem> {
        self.state.lock().unwrap().alerts.iter().cloned().collect()
    }

    pub fn stats(&self) -> Stats {
        let mut s = self.state.lock().unwrap();
        if !self.replay {
            s.advance(self.started.elapsed().as_secs());
        }
        let mut out = s.stats.clone();
        for r in &mut out.rules {
            r.hits = s.hits.get(&r.id).copied().unwrap_or(0);
        }
        out.dropped = self.metrics.dropped();
        out.pods_tracked = self.metrics.pods_tracked();
        out
    }
}

type Body = UnsyncBoxBody<Bytes, Infallible>;

fn respond(status: StatusCode, ctype: &str, body: Body) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ctype)
        .header(header::CONTENT_SECURITY_POLICY, CSP)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::X_FRAME_OPTIONS, "DENY")
        .header(header::REFERRER_POLICY, "no-referrer")
        .header("cross-origin-resource-policy", "same-origin")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body)
        .unwrap()
}

fn text(status: StatusCode, msg: &'static str) -> Response<Body> {
    respond(
        status,
        "text/plain",
        Full::new(Bytes::from(msg)).boxed_unsync(),
    )
}

fn json(v: &impl Serialize) -> Response<Body> {
    respond(
        StatusCode::OK,
        "application/json",
        Full::new(Bytes::from(to_json(v))).boxed_unsync(),
    )
}

/// On a loopback listener only loopback names are accepted, which stops DNS
/// rebinding from a hostile web page.
fn host_allowed(host: Option<&str>) -> bool {
    let Some(host) = host else { return false };
    let name = match host.rsplit_once(':') {
        Some((n, port)) if port.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => host,
    };
    name.eq_ignore_ascii_case("localhost")
        || name
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

struct Server {
    hub: Arc<Hub>,
    clients: Arc<Semaphore>,
    loopback: bool,
}

impl Server {
    fn stream(&self) -> Response<Body> {
        let Ok(permit) = self.clients.clone().try_acquire_owned() else {
            return text(StatusCode::SERVICE_UNAVAILABLE, "too many clients\n");
        };
        let rx = self.hub.tx.subscribe();
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let feed = stream::unfold(
            (rx, tick, self.hub.clone(), permit),
            |(mut rx, mut tick, hub, permit)| async move {
                let frame = tokio::select! {
                    _ = tick.tick() => sse_frame(None, "stats", &to_json(&hub.stats())),
                    r = rx.recv() => match r {
                        Ok(f) => f,
                        Err(broadcast::error::RecvError::Lagged(_)) => sse_frame(None, "lagged", "{}"),
                        Err(broadcast::error::RecvError::Closed) => return None,
                    },
                };
                Some((Ok(Frame::data(frame)), (rx, tick, hub, permit)))
            },
        );
        let hello = stream::once(async { Ok(Frame::data(Bytes::from("retry: 2000\n\n"))) });
        respond(
            StatusCode::OK,
            "text/event-stream",
            StreamBody::new(hello.chain(feed)).boxed_unsync(),
        )
    }

    fn handle<B>(&self, req: &Request<B>) -> Response<Body> {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok());
        if self.loopback && !host_allowed(host) {
            return text(StatusCode::FORBIDDEN, "host not allowed\n");
        }
        if req.method() != Method::GET {
            return text(StatusCode::METHOD_NOT_ALLOWED, "read-only\n");
        }
        match req.uri().path() {
            "/api/events" => json(&self.hub.events()),
            "/api/alerts" => json(&self.hub.alerts()),
            "/api/stats" => json(&self.hub.stats()),
            "/api/stream" => self.stream(),
            path => match ASSETS.iter().find(|a| a.0 == path) {
                Some((_, ctype, body)) => respond(
                    StatusCode::OK,
                    ctype,
                    Full::new(Bytes::from(*body)).boxed_unsync(),
                ),
                None => text(StatusCode::NOT_FOUND, "not found\n"),
            },
        }
    }
}

pub async fn serve(listener: TcpListener, hub: Arc<Hub>) {
    let server = Arc::new(Server {
        hub,
        clients: Arc::new(Semaphore::new(MAX_CLIENTS)),
        loopback: listener.local_addr().is_ok_and(|a| a.ip().is_loopback()),
    });
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let svc = service_fn(move |req: Request<Incoming>| {
                let resp = server.handle(&req);
                async move { Ok::<_, Infallible>(resp) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10))
                .keep_alive(false)
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        });
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::{
        event::EventBody,
        rules::{RuleSet, tests::event},
    };

    pub fn sample_hub() -> Arc<Hub> {
        let metrics = Arc::new(Metrics::default());
        metrics.set_dropped(3);
        let hub = Arc::new(Hub::new(metrics, "node-a".into(), true));
        let mut engine = Engine::new(RuleSet::builtin());
        hub.set_rules(&engine);
        let exec = |c: &str, f: &str| event(c, EventBody::exec(f));
        let evs = [
            exec("nginx", "/usr/sbin/nginx"),
            exec("bash", "/bin/bash"),
            event(
                "cat",
                EventBody::Open {
                    filename: "/etc/shadow".into(),
                    dfd: -100,
                    flags: 0,
                },
            ),
            crate::rules::tests::conn("203.0.113.9", 3333),
        ];
        for (i, e) in evs.iter().enumerate() {
            let t = i as u64 * 1_000_000_000;
            hub.record(e, &engine.evaluate(e, t), t);
        }
        hub
    }

    fn server() -> Server {
        Server {
            hub: sample_hub(),
            clients: Arc::new(Semaphore::new(1)),
            loopback: true,
        }
    }

    fn get(s: &Server, path: &str) -> Response<Body> {
        s.handle(
            &Request::get(path)
                .header("host", "localhost:9091")
                .body(())
                .unwrap(),
        )
    }

    async fn body(r: Response<Body>) -> serde_json::Value {
        serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap()
    }

    #[tokio::test]
    async fn api_returns_recent_activity_and_stats() {
        let s = server();
        let ev = body(get(&s, "/api/events")).await;
        assert_eq!(ev.as_array().unwrap().len(), 4);
        assert_eq!(ev[1]["rules"][0], "shell-in-container");
        let al = body(get(&s, "/api/alerts")).await;
        assert_eq!(al[1]["alert"]["rule_id"], "read-shadow");
        let st = body(get(&s, "/api/stats")).await;
        assert_eq!(st["events"]["exec"], 2);
        assert_eq!(st["alerts"], 3);
        assert_eq!(st["dropped"], 3);
        assert_eq!(st["rules_loaded"], 22);
        assert_eq!(
            st["history"][59],
            serde_json::json!([0, 0, 1, 1, 0, 0, 0, 0, 0])
        );
        let rule = st["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == "read-shadow")
            .unwrap();
        assert_eq!(rule["hits"], 1);
    }

    #[test]
    fn serves_assets_with_csp_and_rejects_writes() {
        let s = server();
        for (path, _, _) in ASSETS {
            let r = get(&s, path);
            assert_eq!(r.status(), 200);
            assert_eq!(r.headers()[header::CONTENT_SECURITY_POLICY], CSP);
        }
        assert_eq!(get(&s, "/../Cargo.toml").status(), 404);
        let post = Request::post("/api/events")
            .header("host", "127.0.0.1:1")
            .body(())
            .unwrap();
        assert_eq!(s.handle(&post).status(), 405);
    }

    #[test]
    fn rejects_foreign_hosts_on_loopback() {
        for h in ["localhost", "localhost:80", "127.0.0.1:9091", "[::1]:9091"] {
            assert!(host_allowed(Some(h)), "{h}");
        }
        for h in ["evil.example", "localhost.evil.example:80", "10.0.0.1"] {
            assert!(!host_allowed(Some(h)), "{h}");
        }
        assert!(!host_allowed(None));
    }

    #[test]
    fn frames_sse() {
        assert_eq!(
            sse_frame(Some(7), "alert", "{}"),
            "id: 7\nevent: alert\ndata: {}\n\n"
        );
        assert_eq!(
            sse_frame(None, "x", "a\n\nevent: y"),
            "event: x\ndata: a\ndata: \ndata: event: y\n\n"
        );
    }

    #[tokio::test]
    async fn streams_live_events_and_caps_clients() {
        let s = server();
        let mut b = get(&s, "/api/stream").into_body();
        assert_eq!(get(&s, "/api/stream").status(), 503);
        let mut next = async || {
            let f = b.frame().await.unwrap().unwrap().into_data().unwrap();
            String::from_utf8(f.to_vec()).unwrap()
        };
        assert_eq!(next().await, "retry: 2000\n\n");
        assert!(next().await.starts_with("event: stats\ndata: {"));
        s.hub
            .record(&crate::rules::tests::exec("/bin/ls"), &[], 9_000_000_000);
        let f = next().await;
        assert!(f.starts_with("id: 8\nevent: kernel\ndata: {"), "{f}");
        assert!(f.ends_with("}\n\n"));
        drop(b);
        assert_eq!(get(&s, "/api/stream").status(), 200);
    }

    #[test]
    fn samples_bursts_but_keeps_counts_and_alerts() {
        let hub = Hub::new(Arc::default(), String::new(), true);
        let e = crate::rules::tests::exec("/bin/bash");
        for _ in 0..SAMPLE_RATE + 20 {
            hub.record(&e, &[], 0);
        }
        let alerts = Engine::new(RuleSet::builtin()).evaluate(&e, 0);
        hub.record(&e, &alerts, 0);
        let st = hub.stats();
        assert_eq!(st.events.exec, u64::from(SAMPLE_RATE) + 21);
        assert_eq!(st.sampled_out, 20);
        assert_eq!(hub.events().len(), SAMPLE_RATE as usize + 1);
        assert_eq!(hub.alerts().len(), 1);
    }

    #[test]
    fn hostile_strings_stay_inert() {
        let evil = "<img src=x onerror=alert(1)>&";
        let out = to_json(&crate::rules::tests::exec(evil));
        assert!(!out.contains(['<', '>', '&']));
        let back: Event = serde_json::from_str(&out).unwrap();
        assert_eq!(back.body, EventBody::exec(evil));
        for (_, _, src) in ASSETS {
            for sink in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "document.write",
                "eval(",
            ] {
                assert!(!src.contains(sink), "asset uses {sink}");
            }
        }
    }

    #[tokio::test]
    async fn stats_split_other_events_by_type() {
        let hub = Hub::new(Arc::new(Metrics::default()), "node-a".into(), true);
        let bodies = [
            EventBody::Memfd {
                name: "stage2".into(),
                flags: 1,
                fd: 3,
            },
            EventBody::Memfd {
                name: "stage3".into(),
                flags: 1,
                fd: 4,
            },
            EventBody::Module {
                module: "diamorphine".into(),
                taints: 0,
                success: true,
            },
            EventBody::Ptrace {
                request: "attach".into(),
                target_pid: 7,
                target_comm: None,
                success: true,
            },
            EventBody::exec("/bin/sh"),
        ];
        for (n, b) in bodies.into_iter().enumerate() {
            hub.record(&event("x", b), &[], n as u64 * 1_000_000_000);
        }
        let st = hub.stats();
        let e = &st.events;
        assert_eq!(
            (e.exec, e.other, e.cred, e.ptrace, e.module, e.memfd),
            (1, 4, 0, 1, 1, 2)
        );
        let sum = |k: usize| st.history.iter().map(|b| b[k]).sum::<u32>();
        assert_eq!(
            [sum(0), sum(4), sum(5), sum(6), sum(7), sum(8)],
            [1, 4, 0, 1, 1, 2]
        );
        // Older entries keep their four original positions.
        assert!(st.history.iter().all(|b| b.len() == 9));
    }
}
