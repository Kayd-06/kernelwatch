use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};
use kernelwatch::{
    cgroup::CgroupIndex,
    event::RawEvent,
    event::Scope,
    filter::PathFilter,
    kube::{PodIndex, PodInfo, watch_node},
    pipeline::{Pipeline, emit},
    probe::{Probes, epoch_offset_ns},
    replay::{Record, replay},
};
use std::{
    collections::{HashMap, HashSet},
    fs::File,
    io::{self, BufReader, BufWriter, Write},
    path::PathBuf,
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

/// eBPF runtime security agent for Kubernetes. Writes NDJSON events to stdout.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Replay recorded events from FILE instead of attaching probes.
    #[arg(long, value_name = "FILE")]
    replay: Option<PathBuf>,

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

    let filter = if cli.watch_paths.is_empty() {
        PathFilter::defaults()
    } else {
        PathFilter::new(&cli.watch_paths)?
    };

    let mut out = BufWriter::new(io::stdout());
    let result = match &cli.replay {
        Some(path) => {
            let input = File::open(path).with_context(|| format!("open {}", path.display()))?;
            let filter = (!cli.watch_paths.is_empty()).then_some(&filter);
            replay(BufReader::new(input), &mut out, filter)
                .map(|n| tracing::info!(events = n, "replay finished"))
        }
        None => live(&cli, &filter, &mut out).await,
    };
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

async fn live(cli: &Cli, filter: &PathFilter, out: &mut impl Write) -> Result<()> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;

    let cgroups = CgroupIndex::live(&cli.cgroup_root)
        .with_context(|| format!("scan cgroups in {}", cli.cgroup_root.display()))?;
    let pods = PodIndex::default();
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
    tracing::info!(prefixes = filter.entries().len(), "kernelwatch running");

    let mut emitted = 0u64;
    let mut batch: Vec<Vec<u8>> = Vec::new();
    loop {
        tokio::select! {
            _ = sigint.recv() => break,
            _ = sigterm.recv() => break,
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
            emit(out, &event)?;
            emitted += 1;
        }
        out.flush()?;
        if let Some(r) = recorder.as_mut() {
            r.out.flush()?;
        }
    }
    let dropped = probes.dropped()?;
    tracing::info!(emitted, dropped, "kernelwatch stopped");
    Ok(())
}
