//! Terminal dashboard for a running agent or a replay file.

use crate::{
    api::{AlertItem, EventItem, Hub, Stats},
    enforce::{Mode, Outcome},
    engine::Engine,
    event::{Event, EventBody, Scope},
    kube::PodIndex,
    metrics::Metrics,
    replay::replay_into,
    rules::{RuleSet, Severity},
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::Uri;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::Client, client::legacy::connect::HttpConnector, rt::TokioExecutor,
};
use ratatui::{
    Frame, Terminal,
    backend::TestBackend,
    crossterm::event::{self, Event as TermEvent, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{
        Block, Borders, Cell, Clear, List, ListItem, ListState, Paragraph, Row, Sparkline, Table,
        Wrap,
    },
};
use serde::de::DeserializeOwned;
use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::BufReader,
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::sync::mpsc;

const ACCENT: Color = Color::Rgb(232, 176, 75);
const DIM: Color = Color::Rgb(140, 134, 122);
const TYPE_COLORS: [Color; 3] = [
    Color::Rgb(232, 176, 75),
    Color::Rgb(143, 184, 168),
    Color::Rgb(196, 160, 140),
];

fn sev_color(s: Severity) -> Color {
    match s {
        Severity::Critical => Color::Rgb(255, 92, 82),
        Severity::High => Color::Rgb(255, 140, 80),
        Severity::Medium => Color::Rgb(235, 200, 90),
        Severity::Low => Color::Rgb(150, 175, 190),
    }
}

/// Replaces control characters so event data cannot drive the terminal.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

fn workload(e: &Event) -> String {
    let w = &e.workload;
    match (&w.namespace, &w.pod, &w.scope) {
        (Some(ns), Some(pod), _) => clean(&format!("{ns}/{pod}")),
        (_, _, Scope::Host) => "host".into(),
        _ => match &w.container_id {
            Some(id) => format!("ctr/{}", clean(&id.chars().take(12).collect::<String>())),
            None => format!("cgroup/{}", w.cgroup_id),
        },
    }
}

fn target(e: &Event) -> String {
    clean(&e.body.summary())
}

pub enum Msg {
    Reset,
    Event(Box<EventItem>),
    Alert(Box<AlertItem>),
    Stats(Box<Stats>),
    Status(String),
}

#[derive(Default)]
pub struct App {
    alerts: VecDeque<AlertItem>,
    events: VecDeque<EventItem>,
    stats: Stats,
    status: String,
    last_seq: u64,
    selected: usize,
    filter: String,
    editing: bool,
    paused: bool,
    held: Vec<Msg>,
    detail: bool,
    pub quit: bool,
}

impl App {
    pub fn apply(&mut self, msg: Msg) {
        if self.paused && !matches!(msg, Msg::Status(_)) {
            if self.held.len() < 10_000 {
                self.held.push(msg);
            }
            return;
        }
        match msg {
            Msg::Reset => {
                self.alerts.clear();
                self.events.clear();
                self.last_seq = 0;
            }
            Msg::Event(e) if e.seq > self.last_seq => {
                self.last_seq = e.seq;
                if self.events.len() == 500 {
                    self.events.pop_front();
                }
                self.events.push_back(*e);
            }
            Msg::Alert(a) if a.seq > self.last_seq => {
                self.last_seq = a.seq;
                if self.alerts.len() == 200 {
                    self.alerts.pop_back();
                }
                // Keep the cursor on the same alert while the user inspects it.
                if (self.selected > 0 || self.detail) && self.matches(&a) {
                    self.selected += 1;
                }
                self.alerts.push_front(*a);
            }
            Msg::Stats(s) => self.stats = *s,
            Msg::Status(s) => self.status = s,
            _ => {}
        }
    }

    fn matches(&self, a: &AlertItem) -> bool {
        if self.filter.is_empty() {
            return true;
        }
        let a = &a.alert;
        let hay = format!(
            "{} {} {} {} {} {} {}",
            a.rule_id,
            a.severity.as_str(),
            a.mitre.join(" "),
            a.event.process.comm,
            workload(&a.event),
            target(&a.event),
            a.action.label()
        );
        hay.to_lowercase().contains(&self.filter.to_lowercase())
    }

    fn visible(&self) -> Vec<&AlertItem> {
        self.alerts.iter().filter(|a| self.matches(a)).collect()
    }

    pub fn key(&mut self, k: KeyEvent) {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if self.editing {
            match k.code {
                KeyCode::Enter => self.editing = false,
                KeyCode::Esc => {
                    self.editing = false;
                    self.filter.clear();
                }
                KeyCode::Backspace => {
                    self.filter.pop();
                }
                KeyCode::Char(c) => self.filter.push(c),
                _ => {}
            }
            self.selected = 0;
            return;
        }
        let n = self.visible().len();
        match k.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('j') | KeyCode::Down => {
                self.selected = (self.selected + 1).min(n.saturating_sub(1))
            }
            KeyCode::Char('k') | KeyCode::Up => self.selected = self.selected.saturating_sub(1),
            KeyCode::Enter => self.detail = !self.detail && n > 0,
            KeyCode::Esc if self.detail => self.detail = false,
            KeyCode::Esc => self.filter.clear(),
            KeyCode::Char('/') => {
                self.detail = false;
                self.editing = true;
            }
            KeyCode::Char('p' | ' ') => {
                self.paused = !self.paused;
                if !self.paused {
                    for m in std::mem::take(&mut self.held) {
                        self.apply(m);
                    }
                }
            }
            _ => {}
        }
    }

    pub fn draw(&self, f: &mut Frame) {
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Fill(1),
            Constraint::Length(1),
        ])
        .areas(f.area());
        let s = &self.stats;
        let mut spans = vec![
            Span::styled(
                " kernelwatch ",
                Style::new().fg(Color::Black).bg(ACCENT).bold(),
            ),
            Span::raw(format!(" {} {}  ", s.mode, clean(&s.node))),
            Span::styled(
                format!(
                    "rules {}  pods {}  dropped {}  ",
                    s.rules_loaded, s.pods_tracked, s.dropped
                ),
                Style::new().fg(DIM),
            ),
        ];
        if self.paused {
            spans.push(Span::styled(
                format!(" PAUSED +{} ", self.held.len()),
                Style::new().fg(Color::Black).bg(Color::White),
            ));
        } else {
            spans.push(Span::styled(clean(&self.status), Style::new().fg(DIM)));
        }
        f.render_widget(Line::from(spans), head);

        let [left, right] =
            Layout::horizontal([Constraint::Percentage(62), Constraint::Percentage(38)])
                .spacing(2)
                .areas(body);
        self.draw_alerts(f, left);
        let [rates, pods, rules] = Layout::vertical([
            Constraint::Length(8),
            Constraint::Fill(1),
            Constraint::Fill(1),
        ])
        .areas(right);
        self.draw_rates(f, rates);
        self.draw_pods(f, pods);
        self.draw_rules(f, rules);

        let bar = if self.editing {
            Line::from(vec![
                Span::styled(" /", Style::new().fg(ACCENT)),
                Span::raw(format!("{}█", self.filter)),
                Span::styled("  enter apply  esc clear", Style::new().fg(DIM)),
            ])
        } else {
            let mut v = Vec::new();
            for (k, d) in [
                ("j/k", "move"),
                ("enter", "detail"),
                ("/", "filter"),
                ("p", "pause"),
                ("esc", "back"),
                ("q", "quit"),
            ] {
                v.push(Span::styled(
                    format!(" {k}"),
                    Style::new().fg(ACCENT).bold(),
                ));
                v.push(Span::styled(format!(" {d} "), Style::new().fg(DIM)));
            }
            Line::from(v)
        };
        f.render_widget(bar, foot);
        if self.detail {
            self.draw_detail(f, body);
        }
    }

    fn draw_alerts(&self, f: &mut Frame, area: Rect) {
        let vis = self.visible();
        let mut title = format!(" Alerts {} ", self.stats.alerts);
        if !self.filter.is_empty() {
            title = format!(" Alerts {} matching /{} ", vis.len(), self.filter);
        }
        let block = pane(title);
        if vis.is_empty() {
            f.render_widget(Paragraph::new(" No alerts").fg(DIM).block(block), area);
            return;
        }
        let items: Vec<ListItem> = vis
            .iter()
            .map(|a| {
                let a = &a.alert;
                let time = a.time.get(11..19).unwrap_or("");
                ListItem::new(vec![
                    Line::from(vec![
                        Span::styled(
                            format!("{:<9}", a.severity.as_str().to_uppercase()),
                            Style::new().fg(sev_color(a.severity)).bold(),
                        ),
                        Span::styled(clean(&a.rule_id), Style::new().bold()),
                        if a.action == Outcome::Alert {
                            Span::raw("")
                        } else {
                            let c = if a.blocked {
                                Color::Rgb(255, 107, 94)
                            } else {
                                ACCENT
                            };
                            Span::styled(
                                format!(" [{}]", a.action.label().to_uppercase()),
                                Style::new().fg(c).bold(),
                            )
                        },
                        Span::styled(format!("  {time}"), Style::new().fg(DIM)),
                    ]),
                    Line::from(format!(
                        "         {} {} in {}",
                        clean(&a.event.process.comm),
                        target(&a.event),
                        workload(&a.event)
                    ))
                    .fg(DIM),
                ])
            })
            .collect();
        let list = List::new(items)
            .block(block)
            .highlight_symbol("▌")
            .highlight_style(Style::new().bg(Color::Rgb(48, 42, 32)));
        let mut st = ListState::default().with_selected(Some(self.selected.min(vis.len() - 1)));
        f.render_stateful_widget(list, area, &mut st);
    }

    fn draw_rates(&self, f: &mut Frame, area: Rect) {
        let block = pane(" Events/s ".into());
        let inner = block.inner(area);
        f.render_widget(block, area);
        let e = &self.stats.events;
        let rows = Layout::vertical([Constraint::Length(2); 3]).split(inner);
        for (i, (name, total)) in [("exec", e.exec), ("open", e.open), ("connect", e.connect)]
            .into_iter()
            .enumerate()
        {
            let [label, spark] =
                Layout::horizontal([Constraint::Length(9), Constraint::Fill(1)]).areas(rows[i]);
            f.render_widget(
                Paragraph::new(vec![
                    Line::from(name).fg(TYPE_COLORS[i]),
                    Line::from(total.to_string()),
                ]),
                label,
            );
            let h = &self.stats.history;
            let data: Vec<u64> = h[h.len().saturating_sub(spark.width as usize)..]
                .iter()
                .map(|b| u64::from(b[i]))
                .collect();
            f.render_widget(
                Sparkline::default()
                    .data(data)
                    .style(Style::new().fg(TYPE_COLORS[i])),
                spark,
            );
        }
    }

    fn draw_pods(&self, f: &mut Frame, area: Rect) {
        let mut counts: HashMap<String, (u32, u32)> = HashMap::new();
        for e in &self.events {
            let c = counts.entry(workload(&e.event)).or_default();
            c.0 += 1;
            c.1 += e.rules.len() as u32;
        }
        let mut top: Vec<_> = counts.into_iter().collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let rows = top
            .into_iter()
            .take(area.height as usize)
            .map(|(name, (n, hits))| {
                Row::new([
                    Cell::from(name),
                    Cell::from(n.to_string()),
                    Cell::from(hits.to_string()).fg(if hits > 0 {
                        sev_color(Severity::High)
                    } else {
                        DIM
                    }),
                ])
            });
        f.render_widget(
            Table::new(
                rows,
                [
                    Constraint::Fill(1),
                    Constraint::Length(5),
                    Constraint::Length(4),
                ],
            )
            .header(Row::new(["workload", "evts", "hits"]).fg(DIM))
            .block(pane(" Top pods ".into())),
            area,
        );
    }

    fn draw_rules(&self, f: &mut Frame, area: Rect) {
        let mut rules: Vec<_> = self.stats.rules.iter().collect();
        rules.sort_by(|a, b| b.hits.cmp(&a.hits).then(b.severity.cmp(&a.severity)));
        let rows = rules.into_iter().map(|r| {
            let style = if r.hits > 0 {
                Style::new().fg(sev_color(r.severity))
            } else {
                Style::new().fg(DIM)
            };
            Row::new([Cell::from(clean(&r.id)), Cell::from(r.hits.to_string())]).style(style)
        });
        f.render_widget(
            Table::new(rows, [Constraint::Fill(1), Constraint::Length(5)])
                .block(pane(" Rule hits ".into())),
            area,
        );
    }

    fn draw_detail(&self, f: &mut Frame, area: Rect) {
        let vis = self.visible();
        let Some(a) = vis.get(self.selected.min(vis.len().saturating_sub(1))) else {
            return;
        };
        let a = &a.alert;
        let p = &a.event.process;
        let field = |k: &str, v: String| {
            Line::from(vec![
                Span::styled(format!("{k:<10}"), Style::new().fg(DIM)),
                Span::raw(clean(&v)),
            ])
        };
        let kind = crate::rules::EventType::of(&a.event.body).as_str();
        let mut lines = vec![
            Line::from(clean(&a.description)).add_modifier(Modifier::BOLD),
            Line::default(),
            field("severity", a.severity.as_str().into()),
            field("time", a.time.clone()),
            field("mitre", a.mitre.join(", ")),
            field(kind, target(&a.event)),
            field(
                "process",
                format!("{} pid={} ppid={} uid={}", p.comm, p.pid, p.ppid, p.uid),
            ),
            field("workload", workload(&a.event)),
            field(
                "container",
                a.event
                    .workload
                    .container
                    .clone()
                    .unwrap_or_else(|| "-".into()),
            ),
            field(
                "cgroup",
                a.event
                    .workload
                    .cgroup_path
                    .clone()
                    .unwrap_or_else(|| a.event.workload.cgroup_id.to_string()),
            ),
            field("repeated", a.suppressed.to_string()),
        ];
        if let EventBody::Exec { filename, args, .. } = &a.event.body
            && !args.is_empty()
        {
            lines[5] = field(kind, filename.clone());
            lines.insert(6, field("args", target(&a.event)));
        }
        lines.insert(
            3,
            field(
                "action",
                format!(
                    "{} (blocked: {})",
                    a.action.label(),
                    if a.blocked { "yes" } else { "no" }
                ),
            ),
        );
        let w = area.width.saturating_sub(4).min(84);
        let h = area.height.min(17);
        let r = Rect::new(
            area.x + (area.width - w) / 2,
            area.y + (area.height - h) / 2,
            w,
            h,
        );
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::bordered()
                    .title(format!(" {} ", clean(&a.rule_id)))
                    .title_bottom(" esc close ")
                    .border_style(Style::new().fg(sev_color(a.severity))),
            ),
            r,
        );
    }
}

fn pane(title: String) -> Block<'static> {
    Block::new()
        .borders(Borders::TOP)
        .border_style(Style::new().fg(Color::Rgb(80, 74, 64)))
        .title(Span::styled(title, Style::new().fg(ACCENT)))
}

pub fn load_replay(app: &mut App, path: &Path, rules: RuleSet) -> Result<()> {
    load_replay_with(app, path, rules, Mode::Off, false)
}

pub fn load_replay_with(
    app: &mut App,
    path: &Path,
    rules: RuleSet,
    mode: Mode,
    redact: bool,
) -> Result<()> {
    let pods = PodIndex::default();
    let hub = Hub::new(
        Arc::new(Metrics::new(pods.clone(), None)),
        "file".into(),
        true,
    );
    let mut engine = Engine::new(rules).simulate(mode);
    hub.set_rules(&engine);
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    replay_into(BufReader::new(file), None, pods, |e, now| {
        let mut alerts = engine.evaluate(&e, now);
        let mut e = e;
        if redact {
            crate::redact::redact_body(&mut e.body);
            alerts.iter_mut().for_each(crate::redact::redact_alert);
        }
        hub.record(&e, &alerts, now);
        Ok(())
    })?;
    load(app, hub.events(), hub.alerts(), hub.stats());
    app.status = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    Ok(())
}

fn load(app: &mut App, events: Vec<EventItem>, alerts: Vec<AlertItem>, stats: Stats) {
    for m in snapshot_msgs(events, alerts, stats) {
        app.apply(m);
    }
}

fn snapshot_msgs(events: Vec<EventItem>, alerts: Vec<AlertItem>, stats: Stats) -> Vec<Msg> {
    let mut items: Vec<(u64, Msg)> = events
        .into_iter()
        .map(|e| (e.seq, Msg::Event(Box::new(e))))
        .chain(alerts.into_iter().map(|a| (a.seq, Msg::Alert(Box::new(a)))))
        .collect();
    items.sort_by_key(|i| i.0);
    std::iter::once(Msg::Reset)
        .chain(items.into_iter().map(|i| i.1))
        .chain(std::iter::once(Msg::Stats(Box::new(stats))))
        .collect()
}

/// Renders one frame as plain text.
pub fn snapshot(app: &App, w: u16, h: u16) -> String {
    let mut t = Terminal::new(TestBackend::new(w, h)).unwrap();
    t.draw(|f| app.draw(f)).unwrap();
    let buf = t.backend().buffer();
    let mut out = String::new();
    for y in 0..h {
        let line: String = (0..w).map(|x| buf[(x, y)].symbol()).collect();
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;

/// A dashboard endpoint: plain `host:port`, `http://host[:port]` or
/// `https://host[:port]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    https: bool,
    /// `host:port`, with the default port filled in.
    authority: String,
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}://{}",
            if self.https { "https" } else { "http" },
            self.authority
        )
    }
}

/// Parses `--connect`. Plain addresses and `http://` use HTTP; `https://`
/// uses TLS with certificates checked against the system roots. There is no
/// option to skip that check.
///
/// # Errors
///
/// Fails for other schemes, a missing host, or a path, query or credentials.
pub fn parse_target(s: &str) -> Result<Target> {
    let s = s.trim();
    let s = if s.ends_with("://") {
        s
    } else {
        s.trim_end_matches('/')
    };
    let (https, rest) = if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else {
        ensure!(
            !s.contains("://"),
            "unsupported scheme in {s:?}; use host:port, http://host[:port] or https://host[:port]"
        );
        (false, s)
    };
    ensure!(
        !rest.is_empty() && !rest.contains(['/', '?', '#', '@']),
        "--connect expects host:port or http(s)://host[:port], got {s:?}"
    );
    let uri: Uri = format!("http://{rest}")
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid dashboard address {s:?}"))?;
    let host = uri.host().filter(|h| !h.is_empty());
    ensure!(host.is_some(), "invalid dashboard address {s:?}");
    // `Uri::port_u16` is None both for a missing port and an invalid one.
    let has_port = match rest.rfind(']') {
        Some(i) => rest[i..].contains(':'),
        None => rest.contains(':'),
    };
    ensure!(
        !has_port || uri.port_u16().is_some(),
        "invalid port in dashboard address {s:?}"
    );
    let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
    // Keep IPv6 brackets.
    let host = host.unwrap_or_default();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    Ok(Target {
        https,
        authority: format!("{host}:{port}"),
    })
}

fn client() -> Result<HttpClient> {
    // Same provider as the webhook client; avoids a second crypto backend.
    #[allow(deprecated)]
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let conn = HttpsConnectorBuilder::new()
        .with_provider_and_native_roots(provider)
        .map_err(|e| anyhow::anyhow!("load TLS roots: {e}"))?
        .https_or_http()
        .enable_http1()
        .build();
    Ok(Client::builder(TokioExecutor::new()).build(conn))
}

async fn get(target: &Target, path: &str) -> Result<Incoming> {
    static CLIENT: std::sync::OnceLock<std::result::Result<HttpClient, String>> =
        std::sync::OnceLock::new();
    let client = CLIENT
        .get_or_init(|| client().map_err(|e| format!("{e:#}")))
        .as_ref()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let uri: Uri = format!("{target}{path}").parse()?;
    let req = http::Request::get(uri)
        .header("host", target.authority.as_str())
        .body(Full::<Bytes>::default())?;
    let resp = client
        .request(req)
        .await
        .with_context(|| format!("connect to {target}"))?;
    ensure!(resp.status().is_success(), "{path}: {}", resp.status());
    Ok(resp.into_body())
}

async fn get_json<T: DeserializeOwned>(addr: &Target, path: &str) -> Result<T> {
    let b = get(addr, path).await?.collect().await?.to_bytes();
    serde_json::from_slice(&b).with_context(|| format!("decode {path}"))
}

async fn fetch(addr: &Target) -> Result<Vec<Msg>> {
    Ok(snapshot_msgs(
        get_json(addr, "/api/events").await?,
        get_json(addr, "/api/alerts").await?,
        get_json(addr, "/api/stats").await?,
    ))
}

/// Splits complete SSE frames off the front of buf.
fn parse_frames(buf: &mut Vec<u8>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while let Some(end) = buf.windows(2).position(|w| w == b"\n\n") {
        let frame: Vec<u8> = buf.drain(..end + 2).collect();
        let frame = String::from_utf8_lossy(&frame);
        let (mut kind, mut data) = (String::new(), Vec::new());
        for line in frame.lines() {
            if let Some(v) = line.strip_prefix("event: ") {
                kind = v.into();
            } else if let Some(v) = line.strip_prefix("data: ") {
                data.push(v);
            }
        }
        if !kind.is_empty() {
            out.push((kind, data.join("\n")));
        }
    }
    out
}

async fn follow(addr: &Target, tx: &mpsc::Sender<Msg>) -> Result<()> {
    // Subscribe before fetching so nothing falls in the gap; seq drops overlap.
    let mut body = get(addr, "/api/stream").await?;
    for m in fetch(addr).await? {
        tx.send(m).await?;
    }
    tx.send(Msg::Status(format!("connected {addr}"))).await?;
    let mut buf = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        buf.extend_from_slice(&data);
        for (kind, data) in parse_frames(&mut buf) {
            let msgs = match kind.as_str() {
                "kernel" => vec![Msg::Event(serde_json::from_str(&data)?)],
                "alert" => vec![Msg::Alert(serde_json::from_str(&data)?)],
                "stats" => vec![Msg::Stats(serde_json::from_str(&data)?)],
                "lagged" => fetch(addr).await?,
                _ => continue,
            };
            for m in msgs {
                tx.send(m).await?;
            }
        }
    }
    bail!("stream closed")
}

pub async fn fetch_into(app: &mut App, addr: &Target) -> Result<()> {
    for m in fetch(addr).await? {
        app.apply(m);
    }
    app.status = format!("connected {addr}");
    Ok(())
}

pub async fn run(mut app: App, addr: Option<Target>) -> Result<()> {
    let (tx, mut rx) = mpsc::channel(1024);
    if let Some(addr) = addr {
        tokio::spawn(async move {
            loop {
                if let Err(e) = follow(&addr, &tx).await
                    && tx
                        .send(Msg::Status(format!("{e:#}; retrying")))
                        .await
                        .is_err()
                {
                    return;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    tokio::task::spawn_blocking(move || {
        let mut term = ratatui::try_init().context("open terminal")?;
        let res = (|| -> Result<()> {
            while !app.quit {
                while let Ok(m) = rx.try_recv() {
                    app.apply(m);
                }
                term.draw(|f| app.draw(f))?;
                if event::poll(Duration::from_millis(150))?
                    && let TermEvent::Key(k) = event::read()?
                    && k.kind == KeyEventKind::Press
                {
                    app.key(k);
                }
            }
            Ok(())
        })();
        ratatui::restore();
        res
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{sse_frame, tests::sample_hub};

    fn app() -> App {
        let hub = sample_hub();
        let mut a = App::default();
        load(&mut a, hub.events(), hub.alerts(), hub.stats());
        a.status = "connected".into();
        a
    }

    fn press(a: &mut App, code: KeyCode) {
        a.key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    #[test]
    fn renders_snapshot() {
        let got = snapshot(&app(), 110, 26);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/snapshots/tui.txt");
        if std::env::var_os("UPDATE_SNAPSHOTS").is_some() {
            std::fs::write(path, &got).unwrap();
        }
        assert_eq!(got, std::fs::read_to_string(path).unwrap());
    }

    #[test]
    fn keys_filter_pause_and_open_detail() {
        let mut a = app();
        press(&mut a, KeyCode::Char('/'));
        for c in "shadow".chars() {
            press(&mut a, KeyCode::Char(c));
        }
        press(&mut a, KeyCode::Enter);
        assert_eq!(a.visible().len(), 1);
        press(&mut a, KeyCode::Enter);
        assert!(snapshot(&a, 110, 30).contains("T1003.008"));
        press(&mut a, KeyCode::Esc);
        press(&mut a, KeyCode::Esc);
        assert_eq!(a.visible().len(), 3);

        let mut next = a.alerts[0].clone();
        next.seq = 100;
        press(&mut a, KeyCode::Char('p'));
        a.apply(Msg::Alert(Box::new(next)));
        assert_eq!(a.visible().len(), 3);
        assert!(snapshot(&a, 110, 26).contains("PAUSED +1"));
        press(&mut a, KeyCode::Char('p'));
        assert_eq!(a.visible().len(), 4);
        press(&mut a, KeyCode::Char('q'));
        assert!(a.quit);
    }

    #[test]
    fn survives_tiny_terminals_and_strips_escapes() {
        let mut a = app();
        a.detail = true;
        snapshot(&a, 10, 3);
        snapshot(&App::default(), 40, 10);
        assert_eq!(clean("a\x1b[2Jb"), "a?[2Jb");
    }

    #[test]
    fn shows_enforcement() {
        let mut a = app();
        for x in a.alerts.iter_mut() {
            x.alert.action = Outcome::Block;
            x.alert.blocked = true;
        }
        assert!(snapshot(&a, 120, 30).contains("[BLOCKED]"));
        a.detail = true;
        let s = snapshot(&a, 120, 30);
        assert!(s.contains("blocked (blocked: yes)"), "{s}");
    }

    #[test]
    fn shows_args_in_detail() {
        let mut a = app();
        let mut e = crate::rules::tests::exec("/bin/bash");
        e.body = EventBody::Exec {
            filename: "/bin/bash".into(),
            args: vec!["bash".into(), "-i".into(), "\x1b[2J".into()],
            args_truncated: true,
            unlinked_exe: None,
        };
        assert_eq!(target(&e), "bash -i ?[2J …");
        a.alerts.iter_mut().for_each(|x| x.alert.event = e.clone());
        a.detail = true;
        let s = snapshot(&a, 120, 30);
        assert!(s.contains("args") && s.contains("bash -i ?[2J"), "{s}");
    }

    #[test]
    fn parses_partial_frames() {
        let f = sse_frame(Some(1), "kernel", "{}");
        let mut buf = f[..10].to_vec();
        assert!(parse_frames(&mut buf).is_empty());
        buf.extend_from_slice(&f[10..]);
        assert_eq!(
            parse_frames(&mut buf),
            [("kernel".to_owned(), "{}".to_owned())]
        );
        assert!(buf.is_empty());
    }

    #[tokio::test]
    async fn follows_a_running_server() {
        let hub = sample_hub();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(crate::api::serve(l, hub.clone()));
        let (tx, mut rx) = mpsc::channel(64);
        tokio::spawn(async move { follow(&parse_target(&addr).unwrap(), &tx).await });
        let mut a = App::default();
        while !a.status.starts_with("connected") {
            a.apply(rx.recv().await.unwrap());
        }
        assert_eq!(a.visible().len(), 3);
        hub.record(&crate::rules::tests::exec("/bin/ls"), &[], 9_000_000_000);
        while a.events.len() < 5 {
            a.apply(rx.recv().await.unwrap());
        }
    }

    #[test]
    fn parses_connect_targets() {
        let t = |s: &str| parse_target(s).unwrap().to_string();
        assert_eq!(t("127.0.0.1:9091"), "http://127.0.0.1:9091");
        assert_eq!(t("http://localhost:9091/"), "http://localhost:9091");
        assert_eq!(
            t("https://dash.example.com"),
            "https://dash.example.com:443"
        );
        assert_eq!(
            t("https://dash.example.com:8443"),
            "https://dash.example.com:8443"
        );
        assert_eq!(t("http://dash.example.com"), "http://dash.example.com:80");
        assert_eq!(t("[::1]:9091"), "http://[::1]:9091");
        assert_eq!(t("https://[::1]:9443"), "https://[::1]:9443");
        for bad in [
            "ftp://host:1",
            "https://",
            "host:port",
            "https://host/path",
            "https://u@host",
        ] {
            assert!(parse_target(bad).is_err(), "{bad} accepted");
        }
    }
}
