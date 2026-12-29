use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use kernelwatch::{
    cgroup::CgroupIndex,
    engine::Engine,
    event::Scope,
    event::{Event, RawEvent},
    filter::{DEFAULT_PREFIXES, PathFilter},
    kube::{PodIndex, PodInfo, watch_node},
    metrics::{self, Metrics},
    pipeline::{Pipeline, emit},
    probe::{Probes, epoch_offset_ns, monotonic_ns},
    replay::{Record, replay_with},
    rules::RuleSet,
    webhook::{self, Webhook},
};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::signal::unix::{SignalKind, signal};

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum KubeMode {
    /// Use Kubernetes if reachable, otherwise run without pod metadata.
    Auto,
    /// Fail if Kubernetes is unreachable.
    On,
    /// Never contact Kubernetes.
    Off,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Output {
    /// Events and alerts.
    All,
    /// Alerts only.
    Alerts,
    /// Events only; detection is off.
    Events,
}

/// eBPF runtime security agent for Kubernetes. Writes NDJSON events to stdout.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Replay recorded events from FILE instead of attaching probes.
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,

    /// YAML detection rules. Replaces the built-in set. Reloaded on change or SIGHUP.
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    /// Check the rule file and exit.
    #[arg(long, requires = "rules")]
    validate_rules: bool,

    /// What to write to stdout.
    #[arg(long, value_enum, default_value = "all")]
    output: Output,

    /// POST alerts to URL. Prefer the environment variable for secret URLs.
    #[arg(long, value_name = "URL", env = webhook::URL_ENV, hide_env_values = true)]
    alert_webhook: Option<String>,

    /// Webhook payload format.
    #[arg(long, value_enum, default_value = "json", requires = "alert_webhook")]
    webhook_format: webhook::Format,

    /// Path prefix to watch for openat. Repeatable. Replaces the default list.
    #[arg(long = "watch-path", value_name = "PREFIX")]
    watch_paths: Vec<String>,

    /// Load the eBPF object from FILE instead of the embedded one.
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    ebpf_object: Option<PathBuf>,

    /// Whether to enrich events with Kubernetes pod metadata.
    #[arg(long, value_enum, default_value = "auto")]
    kube: KubeMode,

    /// Kubernetes node whose pods to watch. Defaults to the hostname.
    #[arg(long, env = "NODE_NAME")]
    node_name: Option<String>,

    /// Mount point of the cgroup v2 hierarchy.
    #[arg(long, default_value = "/sys/fs/cgroup")]
    cgroup_root: PathBuf,

    /// Drop events from processes outside containers.
    #[arg(long, conflicts_with = "replay")]
    containers_only: bool,

    /// Address for /metrics and /healthz in live mode. Empty disables it.
    #[arg(long, value_name = "ADDR", default_value = ":9090")]
    metrics_addr: String,

    /// Also write raw events to FILE in the replay format.
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    record: Option<PathBuf>,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(io::stderr)
        .with_ansi(io::IsTerminal::is_terminal(&io::stderr()))
        .init();

    let (rules, source) = load_rules(cli.rules.as_deref())?;
    if cli.validate_rules {
        println!("{} rules valid", rules.rules.len());
        return Ok(());
    }
    if cli.output == Output::Events && (cli.rules.is_some() || cli.alert_webhook.is_some()) {
        anyhow::bail!(
            "--output events disables detection and cannot be combined with rules or a webhook"
        );
    }
    let filter = build_filter(&cli, &rules)?;
    let hook = match &cli.alert_webhook {
        Some(url) => {
            let mut cfg = webhook::Config::new(url.clone());
            cfg.format = cli.webhook_format;
            cfg.secret = std::env::var(webhook::SECRET_ENV)
                .ok()
                .filter(|s| !s.is_empty());
            let signed = cfg.secret.is_some();
            let hook = Webhook::start(cfg)?;
            tracing::info!(
                target_origin = hook.origin(),
                signed,
                "alert webhook enabled"
            );
            Some(hook)
        }
        None => None,
    };
    let engine = (cli.output != Output::Events).then(|| {
        tracing::info!(rules = rules.rules.len(), "detection rules loaded");
        let e = Engine::new(rules);
        if cli.replay.is_none() {
            e.with_proc_fallback()
        } else {
            e
        }
    });
    let mut out = BufWriter::new(io::stdout());
    let mut sink = Sink {
        out: &mut out,
        output: cli.output,
        engine,
        hook,
        alerts: 0,
        metrics: Arc::default(),
    };

    let result = match &cli.replay {
        Some(path) => {
            let input = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let filter = (!cli.watch_paths.is_empty()).then_some(&filter);
            replay_with(BufReader::new(input), filter, |e, now| {
                Ok(sink.handle(&e, now)?)
            })
            .and_then(|n| {
                sink.out.flush()?;
                tracing::info!(events = n, alerts = sink.alerts, "replay finished");
                Ok(())
            })
        }
        None => live(&cli, &filter, source, &mut sink).await,
    };
    if let Some(hook) = sink.hook.take() {
        let s = hook.shutdown(Duration::from_secs(10)).await;
        tracing::info!(
            sent = s.sent,
            failed = s.failed,
            dropped = s.dropped,
            "webhook stopped"
        );
    }
    match result {
        // The reader of stdout went away, e.g. `| head`.
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe) =>
        {
            Ok(())
        }
        other => other,
    }
}

fn load_rules(path: Option<&Path>) -> Result<(RuleSet, String)> {
    let Some(path) = path else {
        return Ok((RuleSet::builtin(), String::new()));
    };
    let ctx = || format!("load rules from {}", path.display());
    let text = std::fs::read_to_string(path).with_context(ctx)?;
    Ok((RuleSet::parse(&text).with_context(ctx)?, text))
}

/// Explicit `--watch-path` wins. Otherwise the defaults plus whatever the
/// `open` rules need.
fn build_filter(cli: &Cli, rules: &RuleSet) -> Result<PathFilter> {
    if !cli.watch_paths.is_empty() {
        return Ok(PathFilter::new(&cli.watch_paths)?);
    }
    let (mut prefixes, unbounded) = rules.watch_prefixes();
    if cli.replay.is_none() {
        for id in unbounded {
            tracing::warn!(
                rule = id,
                "open rule has no path prefix and only sees watched paths"
            );
        }
    }
    prefixes.extend(DEFAULT_PREFIXES.iter().map(|s| s.to_string()));
    PathFilter::new(prefixes).context("build kernel path filter from rules")
}

struct Sink<'a, W: Write> {
    out: &'a mut W,
    output: Output,
    engine: Option<Engine>,
    hook: Option<Webhook>,
    alerts: u64,
    metrics: Arc<Metrics>,
}

impl<W: Write> Sink<'_, W> {
    fn handle(&mut self, event: &Event, now_ns: u64) -> io::Result<()> {
        self.metrics.event(&event.body);
        if self.output != Output::Alerts {
            emit(self.out, event)?;
        }
        let Some(engine) = self.engine.as_mut() else {
            return Ok(());
        };
        for alert in engine.evaluate(event, now_ns) {
            serde_json::to_writer(&mut *self.out, &alert)?;
            self.out.write_all(b"\n")?;
            self.alerts += 1;
            self.metrics.alert(&alert);
            if let Some(hook) = &self.hook {
                hook.send(alert);
            }
        }
        Ok(())
    }
}

fn reload(
    cli: &Cli,
    source: &mut String,
    probes: &mut Probes,
    engine: &mut Engine,
    metrics: &Metrics,
) {
    let Some(path) = cli.rules.as_deref() else {
        return;
    };
    let result = (|| {
        let text = std::fs::read_to_string(path)?;
        // Remember rejected content too, so it is reported once.
        source.clone_from(&text);
        let rules = RuleSet::parse(&text)?;
        probes.set_filter(&build_filter(cli, &rules)?)?;
        tracing::info!(rules = rules.rules.len(), "detection rules reloaded");
        engine.replace(rules);
        metrics.set_rules(engine);
        anyhow::Ok(())
    })();
    if let Err(e) = result {
        metrics.reload_failed();
        tracing::error!("keeping previous rules: {e:#}");
    }
}

fn node_name(cli: &Cli) -> String {
    cli.node_name.clone().unwrap_or_else(|| {
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|h| h.trim().to_owned())
            .unwrap_or_default()
    })
}

struct Recorder {
    out: BufWriter<File>,
    seen: HashSet<u64>,
    pods: HashMap<String, PodInfo>,
}

impl Recorder {
    fn write(&mut self, r: &Record) -> io::Result<()> {
        serde_json::to_writer(&mut self.out, r)?;
        self.out.write_all(b"\n")
    }
}

async fn live(
    cli: &Cli,
    filter: &PathFilter,
    mut source: String,
    sink: &mut Sink<'_, impl Write>,
) -> Result<()> {
    let mut sighup = signal(SignalKind::hangup())?;
    let mut poll = tokio::time::interval(Duration::from_secs(2));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let cgroups = CgroupIndex::live(&cli.cgroup_root)
        .with_context(|| format!("scan cgroups in {}", cli.cgroup_root.display()))?;
    let pods = PodIndex::default();
    let hook_stats = sink.hook.as_ref().map(|h| Box::new(h.stats_source()) as _);
    sink.metrics = Arc::new(Metrics::new(pods.clone(), hook_stats));
    if let Some(e) = &sink.engine {
        sink.metrics.set_rules(e);
    }
    if !cli.metrics_addr.is_empty() {
        let addr: SocketAddr =
            metrics::parse_addr(&cli.metrics_addr).map_err(anyhow::Error::msg)?;
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("bind metrics address {addr}"))?;
        tracing::info!(%addr, "serving /metrics and /healthz");
        tokio::spawn(metrics::serve(listener, sink.metrics.clone()));
    }
    if cli.kube != KubeMode::Off {
        let node = node_name(cli);
        match watch_node(&node, pods.clone(), Duration::from_secs(10)).await {
            Ok(()) => tracing::info!(%node, pods = pods.len(), "watching pods"),
            Err(e) if cli.kube == KubeMode::Auto => {
                tracing::warn!("Kubernetes unavailable, continuing without pod metadata: {e:#}");
            }
            Err(e) => return Err(e.context("connect to Kubernetes")),
        }
    }

    let mut pipeline = Pipeline::new(cgroups, pods, epoch_offset_ns());
    let mut recorder = match &cli.record {
        Some(path) => {
            let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
            let mut r = Recorder {
                out: BufWriter::new(file),
                seen: HashSet::new(),
                pods: HashMap::new(),
            };
            r.write(&Record::Clock {
                epoch_offset_ns: pipeline.epoch_offset_ns,
            })?;
            Some(r)
        }
        None => None,
    };

    let mut probes = Probes::attach(cli.ebpf_object.as_deref(), filter)?;
    sink.metrics.set_ready(true);
    tracing::info!(prefixes = filter.entries().len(), "kernelwatch running");

    let mut emitted = 0u64;
    let mut batch: Vec<Vec<u8>> = Vec::new();
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = sighup.recv() => {
                if let Some(engine) = sink.engine.as_mut() {
                    reload(cli, &mut source, &mut probes, engine, &sink.metrics);
                }
                continue;
            }
            _ = poll.tick() => {
                sink.metrics.set_dropped(probes.dropped()?);
                // Polling by content also follows Kubernetes ConfigMap symlink swaps.
                if let (Some(path), Some(engine)) = (&cli.rules, sink.engine.as_mut())
                    && std::fs::read_to_string(path).is_ok_and(|t| t != source)
                {
                    reload(cli, &mut source, &mut probes, engine, &sink.metrics);
                }
                continue;
            }
            res = probes.next_batch(|r| batch.push(r.to_vec())) => res?,
        }
        for record in batch.drain(..) {
            let raw = match RawEvent::decode(&record) {
                Ok(raw) => raw,
                Err(e) => {
                    tracing::warn!("skipping record: {e}");
                    continue;
                }
            };
            let now = raw.ktime_ns;
            let event = pipeline.enrich(raw.clone());
            if cli.containers_only && event.workload.scope == Scope::Host {
                continue;
            }
            if let Some(r) = recorder.as_mut() {
                if let Some(path) = &event.workload.cgroup_path
                    && r.seen.insert(raw.cgroup_id)
                {
                    r.write(&Record::Cgroup {
                        id: raw.cgroup_id,
                        path: path.clone(),
                    })?;
                }
                if let Some(pod) = event
                    .workload
                    .pod_uid
                    .as_deref()
                    .and_then(|u| pipeline.pods.get(u))
                    && r.pods.get(&pod.uid) != Some(&pod)
                {
                    r.pods.insert(pod.uid.clone(), pod.clone());
                    r.write(&Record::Pod(pod))?;
                }
                r.write(&Record::Event(raw))?;
            }
            sink.handle(&event, now)?;
            sink.metrics
                .observe_latency(monotonic_ns().saturating_sub(now));
            emitted += 1;
        }
        sink.out.flush()?;
        if let Some(r) = recorder.as_mut() {
            r.out.flush()?;
        }
    }
    sink.metrics.set_ready(false);
    let dropped = probes.dropped()?;
    let suppressed = sink.engine.as_ref().map_or(0, |e| e.suppressed_total);
    tracing::info!(
        emitted,
        dropped,
        alerts = sink.alerts,
        suppressed,
        "kernelwatch stopped"
    );
    Ok(())
}
