//! Replay of recorded events through the live pipeline.

use crate::{
    cgroup::CgroupIndex,
    event::{Event, EventBody, RawEvent},
    filter::PathFilter,
    kube::{PodIndex, PodInfo},
    pipeline::{Pipeline, emit},
};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, Write};

/// One line of a replay file.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "record", rename_all = "snake_case")]
pub enum Record {
    /// Sets the wall clock that `ktime_ns == 0` corresponds to.
    Clock {
        epoch_offset_ns: u64,
    },
    Cgroup {
        id: u64,
        path: String,
    },
    Pod(PodInfo),
    PodDeleted {
        uid: String,
    },
    Event(RawEvent),
}

/// Runs every record through `Pipeline`. Events are re-encoded to the kernel
/// wire layout first, so decoding is exercised too. With `filter`, `open`
/// events outside the watched prefixes are dropped as the kernel would.
/// Returns the number of events emitted.
pub fn replay(
    input: impl BufRead,
    out: &mut impl Write,
    filter: Option<&PathFilter>,
) -> Result<u64> {
    let n = replay_with(input, filter, |event, _| Ok(emit(out, &event)?))?;
    out.flush()?;
    Ok(n)
}

/// Like [`replay`], but hands each event and its `ktime_ns` to `sink`.
pub fn replay_with(
    input: impl BufRead,
    filter: Option<&PathFilter>,
    sink: impl FnMut(Event, u64) -> Result<()>,
) -> Result<u64> {
    replay_into(input, filter, PodIndex::default(), sink)
}

/// Like [`replay_with`], recording pods in the given index.
pub fn replay_into(
    input: impl BufRead,
    filter: Option<&PathFilter>,
    pods: PodIndex,
    mut sink: impl FnMut(Event, u64) -> Result<()>,
) -> Result<u64> {
    let mut pipeline = Pipeline::new(CgroupIndex::fixed(), pods, 0);
    let mut emitted = 0;
    for (n, line) in input.lines().enumerate() {
        let line = line?;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let record: Record =
            serde_json::from_str(line).with_context(|| format!("replay line {}", n + 1))?;
        match record {
            Record::Clock { epoch_offset_ns } => pipeline.epoch_offset_ns = epoch_offset_ns,
            Record::Cgroup { id, path } => pipeline.cgroups.insert(id, path),
            Record::Pod(pod) => pipeline.pods.upsert(pod),
            Record::PodDeleted { uid } => pipeline.pods.remove(&uid),
            Record::Event(raw) => {
                if let (Some(f), EventBody::Open { filename, .. }) = (filter, &raw.body)
                    && f.matches(filename).is_none()
                {
                    continue;
                }
                let now = raw.ktime_ns;
                let event = pipeline.handle(&raw.encode())?;
                sink(event, now)?;
                emitted += 1;
            }
        }
    }
    Ok(emitted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::sample;

    fn line(r: &Record) -> String {
        serde_json::to_string(r).unwrap() + "\n"
    }

    #[test]
    fn replays_and_filters() {
        let open = |f: &str| {
            Record::Event(sample(EventBody::Open {
                filename: f.into(),
                dfd: -100,
                flags: 0,
            }))
        };
        let input = [
            "# comment\n\n".to_owned(),
            line(&Record::Clock { epoch_offset_ns: 0 }),
            line(&Record::Cgroup {
                id: 42,
                path: "/init.scope".into(),
            }),
            line(&open("/etc/shadow")),
            line(&open("/tmp/x")),
        ]
        .concat();
        let mut out = Vec::new();
        assert_eq!(replay(input.as_bytes(), &mut out, None).unwrap(), 2);
        out.clear();
        assert_eq!(
            replay(input.as_bytes(), &mut out, Some(&PathFilter::defaults())).unwrap(),
            1
        );
        assert!(String::from_utf8(out).unwrap().contains("/init.scope"));
    }

    #[test]
    fn reports_bad_line_number() {
        let err = replay("# ok\n{nope}\n".as_bytes(), &mut Vec::new(), None).unwrap_err();
        assert!(err.to_string().contains("line 2"));
    }
}
