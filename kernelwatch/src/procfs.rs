//! Looks up ptrace targets in `/proc`. Only world-readable files are used,
//! because the agent runs without `CAP_SYS_PTRACE`.

use crate::event::{EventBody, RawEvent};
use std::fs;

struct Status {
    comm: String,
    tracer: u32,
    nspid: Vec<u32>,
}

fn parse(text: &str) -> Status {
    let mut s = Status {
        comm: String::new(),
        tracer: 0,
        nspid: Vec::new(),
    };
    for line in text.lines() {
        match line.split_once(':') {
            Some(("Name", v)) => s.comm = v.trim().to_owned(),
            Some(("TracerPid", v)) => s.tracer = v.trim().parse().unwrap_or(0),
            Some(("NSpid", v)) => {
                s.nspid = v
                    .split_whitespace()
                    .filter_map(|n| n.parse().ok())
                    .collect();
            }
            _ => {}
        }
    }
    s
}

fn status(pid: u32) -> Option<Status> {
    fs::read(format!("/proc/{pid}/status"))
        .ok()
        .map(|b| parse(&String::from_utf8_lossy(&b)))
}

/// Finds the process that `inner` names inside a nested namespace.
fn translate(tracer: u32, inner: u32, depth: usize) -> Option<(u32, Status)> {
    let cgroup = |pid: u32| fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
    let home = cgroup(tracer);
    let mut near = Vec::new();
    for entry in fs::read_dir("/proc").ok()?.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse().ok()) else {
            continue;
        };
        let Some(s) = status(pid) else { continue };
        if s.nspid.get(depth) != Some(&inner) {
            continue;
        }
        if s.tracer == tracer {
            return Some((pid, s));
        }
        // Without access to namespace links, the cgroup is the best hint.
        if home.is_some() && cgroup(pid) == home {
            near.push((pid, s));
        }
    }
    if near.len() == 1 { near.pop() } else { None }
}

/// Translates a ptrace target into the agent's namespace and adds its name.
pub fn resolve_ptrace(raw: &mut RawEvent, depth: u32) {
    let EventBody::Ptrace {
        target_pid,
        target_comm,
        ..
    } = &mut raw.body
    else {
        return;
    };
    let found = if depth == 0 {
        status(*target_pid).map(|s| (*target_pid, s))
    } else {
        translate(raw.tid, *target_pid, depth as usize)
    };
    if let Some((pid, s)) = found {
        *target_pid = pid;
        *target_comm = Some(s.comm);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::sample;

    #[test]
    fn parses_status() {
        let s = parse("Name:\tnginx\nTracerPid:\t9\nNSpid:\t4000\t12\n");
        assert_eq!((s.comm.as_str(), s.tracer), ("nginx", 9));
        assert_eq!(s.nspid, [4000, 12]);
    }

    #[test]
    fn resolves_own_process() {
        let mut raw = sample(EventBody::Ptrace {
            request: "attach".into(),
            target_pid: std::process::id(),
            target_comm: None,
            success: true,
        });
        resolve_ptrace(&mut raw, 0);
        assert!(matches!(
            raw.body,
            EventBody::Ptrace {
                target_comm: Some(_),
                ..
            }
        ));
    }
}
