use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use kernelwatch::{
    api::{self, Hub},
    cgroup::CgroupIndex,
    crd,
    enforce::{Mode, Outcome, Policy},
    engine::{Alert, Engine},
    event::Scope,
    event::{Event, RawEvent, decision},
    filter::{DEFAULT_PREFIXES, PathFilter},
    kube::{PodIndex, PodInfo, watch_node},
    metrics::{self, Metrics},
    pipeline::{Pipeline, emit},
    policy::{self, PolicyStore, detect_pod_namespace, spawn_policy_watchers},
    probe::{Probes, epoch_offset_ns, monotonic_ns},
    redact::{redact_alert, redact_body},
    replay::{Record, replay_into},
    rules::{Action, Rule, RuleSet},
    tui,
    webhook::{self, Webhook},
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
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
    #[command(subcommand)]
    command: Option<Command>,

    /// Replay recorded events from FILE instead of attaching probes.
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,

    /// YAML detection rules. Replaces the built-in set. Reloaded on change or SIGHUP.
    #[arg(long, value_name = "FILE")]
    rules: Option<PathBuf>,

    /// Check the rule file and exit.
    #[arg(long, requires = "rules")]
    validate_rules: bool,

    /// Apply `block` and `kill` rule actions through BPF LSM. Off by default.
    /// With --replay, reports what would have been enforced.
    #[arg(long)]
    enforce: bool,

    /// Evaluate enforcement in the kernel but only log "would block".
    #[arg(long, alias = "dry-run")]
    enforce_dry_run: bool,

    /// File listing the active Linux security modules.
    #[arg(long, value_name = "FILE", default_value = kernelwatch::enforce::LSM_LIST)]
    lsm_list: PathBuf,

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

    /// Address for the read-only dashboard and API. Defaults to 127.0.0.1:9091
    /// in live mode and off in replay. With --replay, keeps serving until stopped.
    #[arg(long, value_name = "ADDR")]
    ui_addr: Option<String>,

    /// Pace a dashboard replay at this multiple of recorded speed. 0 is instant.
    #[arg(
        long,
        value_name = "FACTOR",
        default_value_t = 0.0,
        requires = "replay"
    )]
    replay_speed: f64,

    /// Also write raw events to FILE in the replay format.
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    record: Option<PathBuf>,

    /// Replace secret values in command-line arguments with [REDACTED] in
    /// events, alerts, webhooks and the dashboard. Rules still see the
    /// original arguments. Recordings written by --record are not redacted.
    #[arg(long)]
    redact_args: bool,

    /// Watch KernelwatchPolicy and ClusterKernelwatchPolicy CRDs in Kubernetes.
    #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
    watch_policies: bool,

    /// Lease name used to elect the single agent pod that updates policy status.
    #[arg(long, default_value = policy::DEFAULT_LEASE_NAME)]
    policy_lease_name: String,

    /// Namespace of the agent pod (used for the status-writer Lease).
    #[arg(long, env = "POD_NAMESPACE")]
    pod_namespace: Option<String>,

    /// Name of the agent pod (used as the Lease holder identity).
    #[arg(long, env = "POD_NAME")]
    pod_name: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Open the terminal dashboard.
    Tui(TuiArgs),
    /// Print or write the KernelwatchPolicy and ClusterKernelwatchPolicy CRDs.
    Crds(CrdsArgs),
}

#[derive(Args)]
struct CrdsArgs {
    /// Write the generated CRD YAML files into DIR instead of printing to stdout.
    #[arg(long, value_name = "DIR")]
    out_dir: Option<PathBuf>,
    /// Write the generated CRD YAML files into deploy/helm/kernelwatch/crds.
    #[arg(long, conflicts_with = "out_dir")]
    write: bool,
}

#[derive(Args)]
struct TuiArgs {
    /// Dashboard of a running agent: host:port, http://host[:port] or
    /// https://host[:port]. HTTPS certificates are checked against the system roots.
    #[arg(long, default_value = api::DEFAULT_ADDR, conflicts_with = "replay")]
    connect: String,
    /// Inspect a replay file instead of connecting to an agent.
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,
    /// YAML detection rules for --replay.
    #[arg(long, value_name = "FILE", requires = "replay")]
    rules: Option<PathBuf>,
    /// Show what enforcement would have done for --replay.
    #[arg(long, requires = "replay")]
    enforce: bool,
    /// Replace secret values in command-line arguments with [REDACTED].
    #[arg(long, requires = "replay")]
    redact_args: bool,
    /// Print a single frame of WIDTHxHEIGHT as text and exit.
    #[arg(long, value_name = "WxH", value_parser = parse_size)]
    snapshot: Option<(u16, u16)>,
}

fn parse_size(s: &str) -> Result<(u16, u16), String> {
    let (w, h) = s.split_once('x').ok_or("expected WIDTHxHEIGHT")?;
    let n = |v: &str| {
        v.parse::<u16>()
            .ok()
            .filter(|n| (1..=1000).contains(n))
            .ok_or("size must be 1..1000")
    };
    Ok((n(w)?, n(h)?))
}

async fn run_tui(args: TuiArgs) -> Result<()> {
    let mut app = tui::App::default();
    let addr = match &args.replay {
        Some(path) => {
            let mode = if args.enforce {
                Mode::Enforce
            } else {
                Mode::Off
            };
            tui::load_replay_with(
                &mut app,
                path,
                load_rules(args.rules.as_deref())?.0,
                mode,
                args.redact_args,
            )?;
            None
        }
        None => Some(tui::parse_target(&args.connect)?),
    };
    if let Some((w, h)) = args.snapshot {
        if let Some(addr) = &addr {
            tui::fetch_into(&mut app, addr).await?;
        }
        print!("{}", tui::snapshot(&app, w, h));
        return Ok(());
    }
    tui::run(app, addr).await
}

/// Starts the dashboard server if one is configured.
async fn start_ui<W: Write>(cli: &Cli, sink: &mut Sink<'_, W>) -> Result<()> {
    let replay = cli.replay.is_some();
    let (addr, explicit) = match cli.ui_addr.as_deref() {
        Some("") => return Ok(()),
        Some(a) => (a, true),
        None if replay => return Ok(()),
        None => (api::DEFAULT_ADDR, false),
    };
    let addr = metrics::parse_addr(addr).map_err(anyhow::Error::msg)?;
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) if !explicit => {
            tracing::warn!(%addr, "dashboard disabled: {e}");
            return Ok(());
        }
        Err(e) => return Err(e).with_context(|| format!("bind dashboard address {addr}")),
    };
    if !addr.ip().is_loopback() {
        tracing::warn!(%addr, "dashboard is reachable from the network and has no authentication");
    }
    let hub = Arc::new(Hub::new(sink.metrics.clone(), node_name(cli), replay));
    if let Some(e) = &sink.engine {
        hub.set_rules(e);
    }
    tracing::info!(addr = %listener.local_addr()?, "serving dashboard");
    tokio::spawn(api::serve(listener, hub.clone()));
    sink.hub = Some(hub);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut cli = Cli::parse();
    match cli.command.take() {
        Some(Command::Tui(args)) => return run_tui(args).await,
        Some(Command::Crds(args)) => return run_crds(args),
        None => {}
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(io::stderr)
        .with_ansi(io::IsTerminal::is_terminal(&io::stderr()))
        .init();

    let (rules, source) = load_rules(cli.rules.as_deref())?;
    if cli.validate_rules {
        for (id, why) in Policy::compile(&rules.rules, Mode::Enforce, false).rejected {
            eprintln!("warning: rule {id} cannot be enforced and stays alert-only: {why}");
        }
        println!("{} rules valid", rules.rules.len());
        return Ok(());
    }
    if cli.output == Output::Events && (cli.rules.is_some() || cli.alert_webhook.is_some()) {
        anyhow::bail!(
            "--output events disables detection and cannot be combined with rules or a webhook"
        );
    }
    let mode = cli.mode();
    if cli.output == Output::Events && mode != Mode::Off {
        anyhow::bail!("--output events disables detection and cannot be combined with enforcement");
    }
    let wanted = rules
        .rules
        .iter()
        .filter(|r| r.action != Action::Alert)
        .count();
    if wanted > 0 && mode == Mode::Off {
        tracing::info!(
            rules = wanted,
            "enforcement is off; block and kill rules only alert"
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
    let base_rules = rules.clone();
    let engine = (cli.output != Output::Events).then(|| {
        tracing::info!(rules = rules.rules.len(), "detection rules loaded");
        let e = Engine::new(rules);
        if cli.replay.is_none() {
            e.with_proc_fallback()
        } else {
            if mode != Mode::Off {
                warn_rejected(&Policy::compile(e.rules(), mode, false));
            }
            e.simulate(mode)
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
        hub: None,
        redact: cli.redact_args,
    };
    anyhow::ensure!(
        cli.replay_speed.is_finite() && cli.replay_speed >= 0.0,
        "--replay-speed must be 0 or more"
    );

    let result = match &cli.replay {
        Some(path) => {
            let input = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let filter = (!cli.watch_paths.is_empty()).then_some(&filter);
            let pods = PodIndex::default();
            if let Some(engine) = sink.engine.as_mut() {
                engine.set_pods(pods.clone());
            }
            sink.metrics = Arc::new(Metrics::new(pods.clone(), None));
            start_ui(&cli, &mut sink).await?;
            let speed = if sink.hub.is_some() {
                cli.replay_speed
            } else {
                0.0
            };
            let mut prev: Option<u64> = None;
            let result = tokio::task::block_in_place(|| {
                replay_into(BufReader::new(input), filter, pods, |e, now| {
                    if speed > 0.0
                        && let Some(p) = prev
                    {
                        let gap = (now.saturating_sub(p) as f64 / 1e9 / speed).min(5.0);
                        sink.out.flush()?;
                        std::thread::sleep(Duration::from_secs_f64(gap));
                    }
                    prev = Some(now);
                    Ok(sink.handle(&e, now)?)
                })
            })
            .and_then(|n| {
                sink.out.flush()?;
                tracing::info!(events = n, alerts = sink.alerts, "replay finished");
                Ok(())
            });
            if result.is_ok() && sink.hub.is_some() {
                tracing::info!("dashboard still available; press Ctrl-C to stop");
                let mut term = signal(SignalKind::terminate())?;
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            result
        }
        None => live(&cli, &filter, base_rules, source, &mut sink).await,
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
    hub: Option<Arc<Hub>>,
    redact: bool,
}

impl<W: Write> Sink<'_, W> {
    fn handle(&mut self, event: &Event, now_ns: u64) -> io::Result<()> {
        self.metrics.event(&event.body);
        // Rules run on the original arguments; only what is shown is redacted.
        let alerts = match self.engine.as_mut() {
            Some(engine) => engine.evaluate(event, now_ns),
            None => Vec::new(),
        };
        let shown = self.redacted(event);
        let event = shown.as_ref().unwrap_or(event);
        let alerts = self.redacted_alerts(alerts);
        if self.output != Output::Alerts {
            emit(self.out, event)?;
        }
        if let Some(hub) = &self.hub {
            hub.record(event, &alerts, now_ns);
        }
        self.send(alerts)
    }

    /// Emits the alert for a decision the kernel took.
    fn decided(
        &mut self,
        id: &str,
        outcome: Outcome,
        event: &Event,
        now_ns: u64,
    ) -> io::Result<()> {
        self.metrics.event(&event.body);
        let alerts: Vec<Alert> = self
            .engine
            .as_mut()
            .and_then(|e| e.enforced(id, outcome, event, now_ns))
            .into_iter()
            .collect();
        let shown = self.redacted(event);
        let event = shown.as_ref().unwrap_or(event);
        let alerts = self.redacted_alerts(alerts);
        if self.output != Output::Alerts {
            emit(self.out, event)?;
        }
        if let Some(hub) = &self.hub {
            hub.record(event, &alerts, now_ns);
        }
        self.send(alerts)
    }

    fn redacted(&self, event: &Event) -> Option<Event> {
        if !self.redact {
            return None;
        }
        let mut e = event.clone();
        redact_body(&mut e.body);
        Some(e)
    }

    fn redacted_alerts(&self, mut alerts: Vec<Alert>) -> Vec<Alert> {
        if self.redact {
            alerts.iter_mut().for_each(redact_alert);
        }
        alerts
    }

    fn send(&mut self, alerts: Vec<Alert>) -> io::Result<()> {
        for alert in alerts {
            if alert.action != Outcome::Alert {
                tracing::info!(
                    rule = alert.rule_id,
                    pid = alert.event.process.pid,
                    comm = alert.event.process.comm,
                    target = alert.event.body.summary(),
                    "{}",
                    alert.action.label()
                );
            }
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

fn run_crds(args: CrdsArgs) -> Result<()> {
    let dir = if args.write {
        Some(PathBuf::from("deploy/helm/kernelwatch/crds"))
    } else {
        args.out_dir
    };
    let yamls = crd::crd_yamls();
    if let Some(dir) = dir {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("create CRD directory {}", dir.display()))?;
        for (name, yaml) in yamls {
            let path = dir.join(name);
            std::fs::write(&path, yaml).with_context(|| format!("write CRD {}", path.display()))?;
            eprintln!("wrote {}", path.display());
        }
    } else {
        for (i, (_, yaml)) in yamls.iter().enumerate() {
            if i > 0 {
                println!("---");
            }
            print!("{yaml}");
        }
    }
    Ok(())
}

fn apply_merged_rules(
    cli: &Cli,
    base: &RuleSet,
    policies: &PolicyStore,
    probes: &mut Probes,
    engine: &mut Engine,
    metrics: &Metrics,
    hub: Option<&Hub>,
) -> Result<()> {
    let merged = policies.merge(base);
    probes.set_filter(&build_filter(cli, &merged)?)?;
    tracing::info!(
        rules = merged.rules.len(),
        policies = policies.policy_count(),
        "detection rules updated"
    );
    engine.replace(merged);
    metrics.set_rules(engine);
    if let Some(hub) = hub {
        hub.set_rules(engine);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn reload(
    cli: &Cli,
    base: &mut RuleSet,
    policies: &PolicyStore,
    source: &mut String,
    probes: &mut Probes,
    engine: &mut Engine,
    metrics: &Metrics,
    hub: Option<&Hub>,
) -> bool {
    let Some(path) = cli.rules.as_deref() else {
        return false;
    };
    let result = (|| {
        let text = std::fs::read_to_string(path)?;
        // Remember rejected content too, so it is reported once.
        source.clone_from(&text);
        let rules = RuleSet::parse(&text)?;
        *base = rules;
        apply_merged_rules(cli, base, policies, probes, engine, metrics, hub)?;
        anyhow::Ok(())
    })();
    if let Err(e) = result {
        metrics.reload_failed();
        tracing::error!("keeping previous rules: {e:#}");
        return false;
    }
    true
}

impl Cli {
    fn mode(&self) -> Mode {
        if self.enforce_dry_run {
            Mode::DryRun
        } else if self.enforce {
            Mode::Enforce
        } else {
            Mode::Off
        }
    }
}

fn warn_rejected(p: &Policy) {
    for (id, why) in &p.rejected {
        tracing::warn!(rule = id, "cannot enforce, keeping alert-only: {why}");
    }
}

/// The policy currently installed in the kernel.
#[derive(Default)]
struct Enforcer {
    generation: u32,
    policy: Policy,
    known: HashSet<u64>,
}

impl Enforcer {
    fn scope(
        &mut self,
        engine: &Engine,
        pipeline: &mut Pipeline,
    ) -> Result<BTreeMap<u64, [u32; 4]>> {
        let mut out = BTreeMap::new();
        if !self.policy.has_scoped() {
            return Ok(out);
        }
        let rules: Vec<&Rule> = engine
            .rules()
            .filter(|r| r.action != Action::Alert)
            .collect();
        self.known.clear();
        for (id, _) in pipeline.cgroups.refresh()? {
            self.known.insert(id);
            let ev = pipeline.workload_of(id);
            let labels = ev
                .workload
                .pod_uid
                .as_deref()
                .and_then(|u| pipeline.pods.labels(u));
            let mask = self
                .policy
                .cgroup_mask_with_labels(&rules, &ev, labels.as_ref());
            if mask != [0; 4] {
                out.insert(id, mask);
            }
        }
        Ok(out)
    }

    fn install(
        &mut self,
        cli: &Cli,
        probes: &mut Probes,
        engine: &mut Engine,
        pipeline: &mut Pipeline,
        metrics: &Metrics,
    ) -> Result<()> {
        let policy = Policy::compile(engine.rules(), cli.mode(), cli.containers_only);
        warn_rejected(&policy);
        self.policy = policy.clone();
        let scope = self.scope(engine, pipeline)?;
        tracing::info!(
            entries = policy.len(),
            cgroups = scope.len(),
            "enforcement policy installed"
        );
        metrics.set_enforced(policy.len());
        self.generation = probes.set_policy(policy.clone(), scope)?;
        engine.set_policy(Some(policy), false);
        Ok(())
    }

    fn sync(&mut self, probes: &mut Probes, engine: &Engine, pipeline: &mut Pipeline) {
        if self.policy.has_scoped() {
            let r = self
                .scope(engine, pipeline)
                .and_then(|s| probes.set_cgroups(s));
            if let Err(e) = r {
                tracing::warn!("cannot update enforcement scope: {e:#}");
            }
        }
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
    mut base_rules: RuleSet,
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
    start_ui(cli, sink).await?;
    let mut kube_connected = false;
    if cli.kube != KubeMode::Off {
        let node = node_name(cli);
        match watch_node(&node, pods.clone(), Duration::from_secs(10)).await {
            Ok(()) => {
                kube_connected = true;
                tracing::info!(%node, pods = pods.len(), "watching pods");
            }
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
    let mut enforcer = Enforcer::default();
    if cli.mode() != Mode::Off
        && let Some(engine) = sink.engine.as_mut()
    {
        match probes.enable_enforcement(Some(&cli.lsm_list)) {
            Ok(()) => {
                let state = if cli.mode() == Mode::DryRun {
                    "dry_run"
                } else {
                    "enforce"
                };
                sink.metrics.set_enforcement(state);
                tracing::info!(mode = state, "BPF LSM enforcement enabled");
                enforcer.install(cli, &mut probes, engine, &mut pipeline, &sink.metrics)?;
            }
            Err(e) => {
                sink.metrics.set_enforcement("unavailable");
                tracing::warn!("enforcement unavailable, falling back to alert-only: {e:#}");
            }
        }
    }
    let policy_store = PolicyStore::new(probes.enforcing());
    let mut policy_rx = if kube_connected && cli.watch_policies && cli.output != Output::Events {
        match kube::Client::try_default().await {
            Ok(client) => {
                let pod_ns = detect_pod_namespace(cli.pod_namespace.as_deref());
                let holder = cli.pod_name.clone().unwrap_or_else(|| node_name(cli));
                tracing::info!(
                    namespace = %pod_ns,
                    lease = %cli.policy_lease_name,
                    holder = %holder,
                    "watching KernelwatchPolicy and ClusterKernelwatchPolicy resources"
                );
                Some(spawn_policy_watchers(
                    client,
                    policy_store.clone(),
                    pod_ns,
                    cli.policy_lease_name.clone(),
                    holder,
                ))
            }
            Err(e) => {
                tracing::warn!("cannot start policy watchers: {e:#}");
                None
            }
        }
    } else {
        None
    };
    sink.metrics.set_ready(true);
    tracing::info!(prefixes = filter.entries().len(), "kernelwatch running");

    let mut emitted = 0u64;
    let mut batch: Vec<Vec<u8>> = Vec::new();
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
            _ = sighup.recv() => {
                if let Some(engine) = sink.engine.as_mut()
                    && reload(cli, &mut base_rules, &policy_store, &mut source, &mut probes, engine, &sink.metrics, sink.hub.as_deref())
                    && probes.enforcing()
                {
                    enforcer.install(cli, &mut probes, engine, &mut pipeline, &sink.metrics)?;
                }
                continue;
            }
            Ok(()) = async {
                match policy_rx.as_mut() {
                    Some(rx) => rx.changed().await,
                    None => std::future::pending().await,
                }
            } => {
                if let Some(engine) = sink.engine.as_mut() {
                    match apply_merged_rules(cli, &base_rules, &policy_store, &mut probes, engine, &sink.metrics, sink.hub.as_deref()) {
                        Ok(()) if probes.enforcing() => {
                            enforcer.install(cli, &mut probes, engine, &mut pipeline, &sink.metrics)?;
                        }
                        Ok(()) => {}
                        Err(e) => {
                            sink.metrics.reload_failed();
                            tracing::error!("failed to apply policy update: {e:#}");
                        }
                    }
                }
                continue;
            }
            _ = poll.tick() => {
                sink.metrics.set_dropped(probes.dropped()?);
                sink.metrics.set_decisions(probes.decisions()?);
                // Polling by content also follows Kubernetes ConfigMap symlink swaps.
                if let (Some(path), Some(engine)) = (&cli.rules, sink.engine.as_mut())
                    && std::fs::read_to_string(path).is_ok_and(|t| t != source)
                    && reload(cli, &mut base_rules, &policy_store, &mut source, &mut probes, engine, &sink.metrics, sink.hub.as_deref())
                    && probes.enforcing()
                {
                    enforcer.install(cli, &mut probes, engine, &mut pipeline, &sink.metrics)?;
                }
                if let Some(engine) = &sink.engine {
                    enforcer.sync(&mut probes, engine, &mut pipeline);
                }
                continue;
            }
            res = probes.next_batch(|r| batch.push(r.to_vec())) => res?,
        }
        for record in batch.drain(..) {
            let mut raw = match RawEvent::decode(&record) {
                Ok(raw) => raw,
                Err(e) => {
                    tracing::warn!("skipping record: {e}");
                    continue;
                }
            };
            kernelwatch::procfs::resolve_ptrace(
                &mut raw,
                kernelwatch::event::ptrace_depth(&record),
            );
            let now = raw.ktime_ns;
            let event = pipeline.enrich(raw.clone());
            if let Some(d) = decision(&record) {
                if d.generation == enforcer.generation
                    && let Some(id) = enforcer.policy.rule_for(d.hook, d.slot)
                {
                    sink.decided(id, d.outcome, &event, now)?;
                }
                continue;
            }
            // Pick up a new container without waiting for the next poll.
            if enforcer.policy.has_scoped()
                && event.workload.cgroup_path.is_some()
                && !enforcer.known.contains(&raw.cgroup_id)
                && let Some(engine) = &sink.engine
            {
                enforcer.sync(&mut probes, engine, &mut pipeline);
                enforcer.known.insert(raw.cgroup_id);
            }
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
