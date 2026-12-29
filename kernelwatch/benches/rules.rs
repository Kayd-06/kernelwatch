//! Cost of evaluating the rule engine for one event.

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use kernelwatch::{
    engine::Engine,
    event::{Event, EventBody, Process, Scope, Workload},
    rules::RuleSet,
};
use std::{fmt::Write, hint::black_box};

fn event(comm: &str, body: EventBody) -> Event {
    Event {
        time: "2026-12-29T00:00:00.000000Z".into(),
        body,
        process: Process {
            pid: 4242,
            tid: 4242,
            ppid: 1,
            uid: 1000,
            gid: 1000,
            comm: comm.into(),
        },
        workload: Workload {
            scope: Scope::Pod,
            cgroup_id: 100,
            cgroup_path: Some("/kubepods/burstable/pod/abc".into()),
            container_id: None,
            pod_uid: None,
            namespace: Some("shop".into()),
            pod: Some("web-0".into()),
            container: Some("web".into()),
        },
    }
}

/// Rules spread evenly over the three event types, shaped like the defaults.
fn synthetic(n: usize) -> RuleSet {
    let mut y = String::from("dedup_window: 60s\nrules:\n");
    for i in 0..n {
        let (ty, m) = match i % 3 {
            0 => ("exec", format!("{{field: comm, in: [tool{i}, other{i}]}}")),
            1 => ("open", format!("{{field: filename, prefix: /srv/app{i}/}}")),
            _ => (
                "connect",
                format!("{{field: dst_port, equals: {}}}", 20000 + i),
            ),
        };
        write!(y, "- id: r{i}\n  description: synthetic\n  severity: low\n  type: {ty}\n  match:\n    all:\n      - {{field: scope, in: [pod, container]}}\n      - {m}\n").unwrap();
    }
    RuleSet::parse(&y).unwrap()
}

fn bench(c: &mut Criterion) {
    let miss = [
        ("exec", event("nginx", EventBody::exec("/usr/sbin/nginx"))),
        (
            "open",
            event(
                "nginx",
                EventBody::Open {
                    filename: "/etc/hosts".into(),
                    dfd: -100,
                    flags: 0,
                },
            ),
        ),
        (
            "connect",
            event(
                "nginx",
                EventBody::Connect {
                    dst_ip: "10.0.0.8".parse().unwrap(),
                    dst_port: 5432,
                },
            ),
        ),
    ];
    let mut g = c.benchmark_group("evaluate");
    for (name, e) in &miss {
        let mut engine = Engine::new(RuleSet::builtin());
        assert!(engine.evaluate(e, 0).is_empty());
        g.bench_with_input(BenchmarkId::new("default", name), e, |b, e| {
            b.iter(|| engine.evaluate(black_box(e), 0))
        });
        for n in [100, 1000] {
            let mut engine = Engine::new(synthetic(n));
            g.bench_with_input(
                BenchmarkId::new(format!("synthetic-{n}"), name),
                e,
                |b, e| b.iter(|| engine.evaluate(black_box(e), 0)),
            );
        }
    }
    let hit = event(
        "cat",
        EventBody::Open {
            filename: "/etc/shadow".into(),
            dfd: -100,
            flags: 0,
        },
    );
    let mut engine = Engine::new(RuleSet::builtin());
    let mut t = 0u64;
    g.bench_function("default/hit", |b| {
        b.iter(|| {
            t += 61_000_000_000;
            engine.evaluate(black_box(&hit), t)
        })
    });
    let shell = event(
        "bash",
        EventBody::Exec {
            filename: "/bin/bash".into(),
            args: [
                "bash",
                "-c",
                "curl -s http://api/health | grep -q ok && echo ready",
            ]
            .map(String::from)
            .to_vec(),
            args_truncated: false,
            unlinked_exe: None,
        },
    );
    let mut engine = Engine::new(RuleSet::builtin());
    g.bench_function("default/shell-args", |b| {
        b.iter(|| engine.evaluate(black_box(&shell), 0))
    });
    g.finish();
}

criterion_group! {
    name = benches;
    config = Criterion::default().warm_up_time(std::time::Duration::from_secs(1)).measurement_time(std::time::Duration::from_secs(2)).sample_size(50);
    targets = bench
}
criterion_main!(benches);
