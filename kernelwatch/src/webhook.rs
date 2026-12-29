//! Non-blocking HTTP webhook sink for alerts.

use crate::{engine::Alert, event::EventBody};
use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use http::{Request, Uri, header};
use http_body_util::Full;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use ring::hmac;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{sync::mpsc, task::JoinHandle};

pub const SECRET_ENV: &str = "KERNELWATCH_WEBHOOK_SECRET";
pub const URL_ENV: &str = "KERNELWATCH_WEBHOOK_URL";
pub const SIGNATURE_HEADER: &str = "x-kernelwatch-signature";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    #[default]
    Json,
    Slack,
}

/// Deliberately not `Debug`: the URL and secret may be sensitive.
pub struct Config {
    pub url: String,
    pub format: Format,
    pub secret: Option<String>,
    pub capacity: usize,
    pub max_attempts: u32,
    pub backoff: Duration,
    pub timeout: Duration,
}

impl Config {
    pub fn new(url: String) -> Self {
        Self {
            url,
            format: Format::Json,
            secret: None,
            capacity: 1024,
            max_attempts: 4,
            backoff: Duration::from_millis(500),
            timeout: Duration::from_secs(5),
        }
    }
}

#[derive(Default)]
struct Counters {
    sent: AtomicU64,
    failed: AtomicU64,
    dropped: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub sent: u64,
    /// Gave up after retries or a non-retryable response.
    pub failed: u64,
    /// Rejected because the queue was full.
    pub dropped: u64,
}

pub struct Webhook {
    tx: mpsc::Sender<Alert>,
    counters: Arc<Counters>,
    worker: JoinHandle<()>,
    origin: String,
}

/// `sha256=<hex>` HMAC of `body`.
pub fn sign(key: &hmac::Key, body: &[u8]) -> String {
    let tag = hmac::sign(key, body);
    let mut out = String::from("sha256=");
    for b in tag.as_ref() {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn slack_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('`', "'")
}

pub fn payload(alert: &Alert, format: Format) -> Bytes {
    let bytes = match format {
        Format::Json => serde_json::to_vec(alert),
        Format::Slack => {
            let (p, w) = (&alert.event.process, &alert.event.workload);
            let place = match (&w.namespace, &w.pod) {
                (Some(ns), Some(pod)) => format!("{ns}/{pod}"),
                _ => w.container_id.as_deref().map_or("host".into(), |c| {
                    format!("container {}", &c[..c.len().min(12)])
                }),
            };
            let what = match &alert.event.body {
                EventBody::Exec { filename } => format!("exec {filename}"),
                EventBody::Open { filename, .. } => format!("open {filename}"),
                EventBody::Connect { dst_ip, dst_port } => {
                    format!("connect {}", std::net::SocketAddr::new(*dst_ip, *dst_port))
                }
            };
            let mut text = format!(
                "*[{}] {}* ({})\n{}\n`{}` by `{}` (pid {}) in `{}`",
                alert.severity.as_str().to_uppercase(),
                alert.rule_id,
                alert.time,
                slack_escape(&alert.description),
                slack_escape(&what),
                slack_escape(&p.comm),
                p.pid,
                slack_escape(&place),
            );
            if !alert.mitre.is_empty() {
                text.push_str(&format!("\nMITRE ATT&amp;CK: {}", alert.mitre.join(", ")));
            }
            serde_json::to_vec(&serde_json::json!({ "text": text }))
        }
    };
    Bytes::from(bytes.expect("alert serialises"))
}

type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

fn client(https: bool) -> Result<HttpClient> {
    // Same provider kube-rs uses here; avoids a second crypto backend.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = if https {
        HttpsConnectorBuilder::new()
            .with_provider_and_native_roots(provider)
            .map_err(|e| anyhow!("load TLS roots: {e}"))?
    } else {
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        HttpsConnectorBuilder::new().with_tls_config(tls)
    };
    let conn = builder.https_or_http().enable_http1().build();
    Ok(Client::builder(TokioExecutor::new()).build(conn))
}

impl Webhook {
    /// Must be called inside a tokio runtime.
    pub fn start(cfg: Config) -> Result<Self> {
        // Errors never echo the URL, whose path often holds a token.
        let uri: Uri = cfg
            .url
            .parse()
            .map_err(|_| anyhow!("invalid webhook URL"))?;
        let scheme = uri.scheme_str().unwrap_or("");
        if !matches!(scheme, "http" | "https") || uri.host().is_none() {
            bail!("webhook URL must be an absolute http or https URL");
        }
        let origin = format!("{scheme}://{}", uri.host().unwrap_or_default());
        let key = cfg
            .secret
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| hmac::Key::new(hmac::HMAC_SHA256, s.as_bytes()));
        let client = client(scheme == "https")?;
        let (tx, mut rx) = mpsc::channel::<Alert>(cfg.capacity.max(1));
        let counters = Arc::new(Counters::default());
        let c = counters.clone();
        let worker = tokio::spawn(async move {
            while let Some(alert) = rx.recv().await {
                let body = payload(&alert, cfg.format);
                let sig = key.as_ref().map(|k| sign(k, &body));
                let mut delay = cfg.backoff;
                let mut attempt = 1;
                loop {
                    let mut req = Request::post(uri.clone())
                        .header(header::CONTENT_TYPE, "application/json")
                        .header(
                            header::USER_AGENT,
                            concat!("kernelwatch/", env!("CARGO_PKG_VERSION")),
                        );
                    if let Some(s) = &sig {
                        req = req.header(SIGNATURE_HEADER, s);
                    }
                    let req = req.body(Full::new(body.clone())).expect("valid request");
                    let (retry, why) =
                        match tokio::time::timeout(cfg.timeout, client.request(req)).await {
                            Ok(Ok(resp)) if resp.status().is_success() => {
                                c.sent.fetch_add(1, Ordering::Relaxed);
                                break;
                            }
                            Ok(Ok(resp)) => {
                                let s = resp.status();
                                (
                                    s.is_server_error() || s.as_u16() == 429 || s.as_u16() == 408,
                                    format!("HTTP {}", s.as_u16()),
                                )
                            }
                            Ok(Err(e)) => (
                                true,
                                if e.is_connect() {
                                    "connection failed".into()
                                } else {
                                    "request failed".into()
                                },
                            ),
                            Err(_) => (true, "timed out".into()),
                        };
                    if !retry || attempt >= cfg.max_attempts {
                        c.failed.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(rule = %alert.rule_id, attempt, "webhook delivery failed: {why}");
                        break;
                    }
                    tracing::debug!(attempt, "webhook attempt failed ({why}), retrying");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                    attempt += 1;
                }
            }
        });
        Ok(Self {
            tx,
            counters,
            worker,
            origin,
        })
    }

    /// Scheme and host only, safe to log.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Queues an alert without waiting. Returns false if it was dropped.
    pub fn send(&self, alert: Alert) -> bool {
        if self.tx.try_send(alert).is_ok() {
            return true;
        }
        let n = self.counters.dropped.fetch_add(1, Ordering::Relaxed) + 1;
        if n.is_power_of_two() {
            tracing::warn!(dropped = n, "webhook queue full, dropping alerts");
        }
        false
    }

    /// A handle that keeps reporting counters, for metrics.
    pub fn stats_source(&self) -> impl Fn() -> Stats + Send + Sync + 'static {
        let c = self.counters.clone();
        move || stats(&c)
    }

    pub fn stats(&self) -> Stats {
        stats(&self.counters)
    }

    /// Stops accepting alerts and waits up to `grace` for the queue to drain.
    pub async fn shutdown(self, grace: Duration) -> Stats {
        drop(self.tx);
        let mut worker = self.worker;
        if tokio::time::timeout(grace, &mut worker).await.is_err() {
            worker.abort();
            tracing::warn!("webhook queue not drained before shutdown");
        }
        stats(&self.counters)
    }
}

fn stats(c: &Counters) -> Stats {
    Stats {
        sent: c.sent.load(Ordering::Relaxed),
        failed: c.failed.load(Ordering::Relaxed),
        dropped: c.dropped.load(Ordering::Relaxed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        engine::Engine,
        rules::{RuleSet, tests::exec},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn alert() -> Alert {
        Engine::new(RuleSet::builtin())
            .evaluate(&exec("/bin/bash"), 0)
            .remove(0)
    }

    /// Answers each request with the next status (the last one repeats) and
    /// reports `(headers, body)`.
    async fn server(statuses: Vec<u16>) -> (String, mpsc::UnboundedReceiver<(String, Vec<u8>)>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook/s3cret", l.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut n = 0;
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut buf = Vec::new();
                let (head, body) = loop {
                    let mut chunk = [0u8; 4096];
                    let k = s.read(&mut chunk).await.unwrap();
                    buf.extend_from_slice(&chunk[..k]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length: "))
                            .unwrap()
                            .parse()
                            .unwrap();
                        if buf.len() >= i + 4 + len {
                            break (head, buf[i + 4..i + 4 + len].to_vec());
                        }
                    }
                };
                let status = statuses[n.min(statuses.len() - 1)];
                n += 1;
                tx.send((head, body)).unwrap();
                let resp = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        (url, rx)
    }

    fn cfg(url: String) -> Config {
        Config {
            backoff: Duration::from_millis(5),
            ..Config::new(url)
        }
    }

    const GRACE: Duration = Duration::from_secs(5);

    #[test]
    fn signature_matches_known_vector() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"key");
        assert_eq!(
            sign(&key, b"The quick brown fox jumps over the lazy dog"),
            "sha256=f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
        );
    }

    #[tokio::test]
    async fn delivers_signed_json() {
        let (url, mut rx) = server(vec![200]).await;
        let hook = Webhook::start(Config {
            secret: Some("k".into()),
            ..cfg(url)
        })
        .unwrap();
        assert_eq!(hook.origin(), "http://127.0.0.1");
        assert!(hook.send(alert()));
        assert_eq!(
            hook.shutdown(GRACE).await,
            Stats {
                sent: 1,
                failed: 0,
                dropped: 0
            }
        );
        let (head, body) = rx.recv().await.unwrap();
        assert!(head.starts_with("post /hook/s3cret"));
        assert_eq!(serde_json::from_slice::<Alert>(&body).unwrap(), alert());
        let want = sign(&hmac::Key::new(hmac::HMAC_SHA256, b"k"), &body);
        assert!(head.contains(&format!("{SIGNATURE_HEADER}: {want}")));
    }

    #[tokio::test]
    async fn retries_server_errors() {
        let (url, mut rx) = server(vec![503, 429, 204]).await;
        let hook = Webhook::start(cfg(url)).unwrap();
        hook.send(alert());
        assert_eq!(hook.shutdown(GRACE).await.sent, 1);
        let mut n = 0;
        while let Ok((head, _)) = rx.try_recv() {
            assert!(!head.contains(SIGNATURE_HEADER));
            n += 1;
        }
        assert_eq!(n, 3);
    }

    #[tokio::test]
    async fn gives_up() {
        for (status, attempts) in [(500, 4), (400, 1)] {
            let (url, mut rx) = server(vec![status]).await;
            let hook = Webhook::start(cfg(url)).unwrap();
            hook.send(alert());
            assert_eq!(hook.shutdown(GRACE).await.failed, 1);
            let mut n = 0;
            while rx.try_recv().is_ok() {
                n += 1;
            }
            assert_eq!(n, attempts);
        }
    }

    #[tokio::test]
    async fn full_queue_drops_without_blocking() {
        // Accepts connections at the OS level but never answers.
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hook = Webhook::start(Config {
            capacity: 2,
            ..cfg(format!("http://{}/", l.local_addr().unwrap()))
        })
        .unwrap();
        let accepted = (0..10).filter(|_| hook.send(alert())).count();
        assert_eq!(accepted, 2);
        assert_eq!(hook.stats().dropped, 8);
        hook.shutdown(Duration::from_millis(10)).await;
    }

    #[test]
    fn slack_format_escapes() {
        let mut a = alert();
        a.event.body = EventBody::Exec {
            filename: "/tmp/<!channel>".into(),
        };
        let v: serde_json::Value = serde_json::from_slice(&payload(&a, Format::Slack)).unwrap();
        let text = v["text"].as_str().unwrap();
        assert!(text.contains("[MEDIUM] shell-in-container") && text.contains("shop/web-7d9f"));
        assert!(text.contains("&lt;!channel&gt;") && text.contains("T1059.004"));
    }

    #[tokio::test]
    async fn rejects_bad_urls_without_echoing() {
        let err = Webhook::start(cfg("ftp://x/token123".into()))
            .err()
            .unwrap()
            .to_string();
        assert!(!err.contains("token123"));
    }
}
