//! The decode, enrich and emit path shared by live and replay modes.

use crate::{
    cgroup::{CgroupIndex, parse_cgroup_path},
    event::{DecodeError, Event, Process, RawEvent, Scope, Workload, rfc3339},
    kube::PodIndex,
};
use std::io::{self, Write};

pub struct Pipeline {
    pub cgroups: CgroupIndex,
    pub pods: PodIndex,
    /// Unix time in nanoseconds at `ktime_ns == 0`.
    pub epoch_offset_ns: u64,
}

impl Pipeline {
    pub fn new(cgroups: CgroupIndex, pods: PodIndex, epoch_offset_ns: u64) -> Self {
        Self {
            cgroups,
            pods,
            epoch_offset_ns,
        }
    }

    pub fn handle(&mut self, record: &[u8]) -> Result<Event, DecodeError> {
        Ok(self.enrich(RawEvent::decode(record)?))
    }

    /// An empty event carrying the workload identity of cgroup `id`.
    pub fn workload_of(&mut self, id: u64) -> Event {
        self.enrich(RawEvent {
            ktime_ns: 0,
            cgroup_id: id,
            pid: 0,
            tid: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            comm: String::new(),
            body: crate::event::EventBody::exec(""),
        })
    }

    pub fn enrich(&mut self, raw: RawEvent) -> Event {
        let path = self
            .cgroups
            .resolve(raw.cgroup_id, raw.pid)
            .map(str::to_owned);
        let id = path.as_deref().map(parse_cgroup_path).unwrap_or_default();
        let pod = self
            .pods
            .lookup(id.container_id.as_deref(), id.pod_uid.as_deref());
        let scope = match (&pod, &id.container_id) {
            (Some(_), _) => Scope::Pod,
            (None, Some(_)) => Scope::Container,
            (None, None) => Scope::Host,
        };
        let (namespace, name, container, pod_uid) = match pod {
            Some(p) => (Some(p.namespace), Some(p.name), p.container, Some(p.uid)),
            None => (None, None, None, id.pod_uid),
        };
        Event {
            time: rfc3339(self.epoch_offset_ns.saturating_add(raw.ktime_ns)),
            body: raw.body,
            process: Process {
                pid: raw.pid,
                tid: raw.tid,
                ppid: raw.ppid,
                uid: raw.uid,
                gid: raw.gid,
                comm: raw.comm,
            },
            workload: Workload {
                scope,
                cgroup_id: raw.cgroup_id,
                cgroup_path: path,
                container_id: id.container_id,
                pod_uid,
                namespace,
                pod: name,
                container,
            },
        }
    }
}

pub fn emit(out: &mut impl Write, event: &Event) -> io::Result<()> {
    serde_json::to_writer(&mut *out, event)?;
    out.write_all(b"\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        event::{EventBody, sample},
        kube::PodInfo,
    };
    use std::collections::HashMap;

    const CID: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const UID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";

    fn run(path: Option<&str>, with_pod: bool) -> Event {
        let mut cg = CgroupIndex::fixed();
        if let Some(p) = path {
            cg.insert(42, p);
        }
        let pods = PodIndex::default();
        if with_pod {
            pods.upsert(PodInfo {
                uid: UID.into(),
                name: "api".into(),
                namespace: "prod".into(),
                containers: HashMap::from([(CID.into(), "server".into())]),
                labels: Default::default(),
            });
        }
        let raw = sample(EventBody::exec("/bin/sh"));
        Pipeline::new(cg, pods, 0).handle(&raw.encode()).unwrap()
    }

    #[test]
    fn attributes_pod_container() {
        let w = run(Some(&format!("/kubepods/pod{UID}/{CID}")), true).workload;
        assert_eq!(w.scope, Scope::Pod);
        assert_eq!(w.namespace.as_deref(), Some("prod"));
        assert_eq!(w.pod.as_deref(), Some("api"));
        assert_eq!(w.container.as_deref(), Some("server"));
    }

    #[test]
    fn falls_back_outside_kubernetes() {
        assert_eq!(run(None, false).workload.scope, Scope::Host);
        assert_eq!(run(Some("/init.scope"), false).workload.scope, Scope::Host);
        let w = run(Some(&format!("/docker/{CID}")), false).workload;
        assert_eq!(w.scope, Scope::Container);
        assert_eq!(w.container_id.as_deref(), Some(CID));
    }

    #[test]
    fn emits_one_json_line() {
        let ev = run(None, false);
        let mut out = Vec::new();
        emit(&mut out, &ev).unwrap();
        let line = String::from_utf8(out).unwrap();
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["type"], "exec");
        assert_eq!(v["workload"]["scope"], "host");
        assert!(v["workload"].get("pod").is_none());
        assert_eq!(serde_json::from_str::<Event>(&line).unwrap(), ev);
    }
}
