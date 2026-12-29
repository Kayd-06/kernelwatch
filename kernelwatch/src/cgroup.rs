//! Maps cgroup ids to cgroup paths and extracts container and pod identity.

use std::{
    collections::HashMap,
    fs, io,
    os::unix::fs::{DirEntryExt, MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CgroupIdentity {
    pub container_id: Option<String>,
    pub pod_uid: Option<String>,
}

fn is_container_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn container_id(component: &str) -> Option<&str> {
    let name = component.strip_suffix(".scope").unwrap_or(component);
    let id = [
        "cri-containerd-",
        "crio-",
        "docker-",
        "libpod-",
        "crio-conmon-",
    ]
    .iter()
    .find_map(|p| name.strip_prefix(p))
    .unwrap_or(name);
    is_container_id(id).then_some(id)
}

fn pod_uid(component: &str) -> Option<String> {
    let name = component.strip_suffix(".slice").unwrap_or(component);
    let start = name.rfind("pod")? + 3;
    let uid = name[start..].replace('_', "-");
    let groups: Vec<&str> = uid.split('-').collect();
    let is_uuid = groups.iter().map(|g| g.len()).eq([8, 4, 4, 4, 12])
        && groups
            .iter()
            .all(|g| g.bytes().all(|b| b.is_ascii_hexdigit()));
    // Static pods use a 32 character hash instead of a UUID.
    let is_hash = uid.len() == 32 && uid.bytes().all(|b| b.is_ascii_hexdigit());
    (is_uuid || is_hash).then_some(uid)
}

/// Parses cgroupfs and systemd layouts used by containerd, CRI-O and Docker.
pub fn parse_cgroup_path(path: &str) -> CgroupIdentity {
    let mut id = CgroupIdentity::default();
    for component in path.split('/') {
        if let Some(uid) = pod_uid(component) {
            id.pod_uid = Some(uid);
            // A nested cluster (kind) resets the identity found so far.
            id.container_id = None;
        } else if let Some(cid) = container_id(component) {
            id.container_id = Some(cid.to_owned());
        }
    }
    id
}

/// Cache of cgroup id (the directory inode on cgroup v2) to path.
#[derive(Debug, Default)]
pub struct CgroupIndex {
    root: Option<PathBuf>,
    paths: HashMap<u64, String>,
    last_scan: Option<Instant>,
}

const RESCAN_INTERVAL: Duration = Duration::from_millis(200);

impl CgroupIndex {
    /// An index with no backing filesystem, for replay and tests.
    pub fn fixed() -> Self {
        Self::default()
    }

    pub fn live(root: impl Into<PathBuf>) -> io::Result<Self> {
        let mut index = Self {
            root: Some(root.into()),
            ..Self::default()
        };
        index.rescan()?;
        Ok(index)
    }

    pub fn insert(&mut self, id: u64, path: impl Into<String>) {
        self.paths.insert(id, path.into());
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Rescans the hierarchy and returns every known cgroup.
    pub fn refresh(&mut self) -> io::Result<Vec<(u64, String)>> {
        self.rescan()?;
        Ok(self.paths.iter().map(|(k, v)| (*k, v.clone())).collect())
    }

    fn rescan(&mut self) -> io::Result<()> {
        let Some(root) = self.root.clone() else {
            return Ok(());
        };
        let mut paths = HashMap::new();
        paths.insert(fs::metadata(&root)?.ino(), "/".to_owned());
        walk(&root, "", &mut paths);
        self.paths = paths;
        self.last_scan = Some(Instant::now());
        Ok(())
    }

    /// Looks up `id`. On a miss, asks `/proc/<pid>/cgroup` and then rescans.
    pub fn resolve(&mut self, id: u64, pid: u32) -> Option<&str> {
        if !self.paths.contains_key(&id) && self.root.is_some() {
            if let Some(path) = self.lookup_proc(id, pid) {
                self.paths.insert(id, path);
            } else if self
                .last_scan
                .is_none_or(|t| t.elapsed() >= RESCAN_INTERVAL)
                && let Err(e) = self.rescan()
            {
                tracing::warn!("cgroup rescan failed: {e}");
            }
        }
        self.paths.get(&id).map(String::as_str)
    }

    fn lookup_proc(&self, id: u64, pid: u32) -> Option<String> {
        let root = self.root.as_ref()?;
        let content = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
        let path = content.lines().find_map(|l| l.strip_prefix("0::"))?;
        let meta = fs::metadata(root.join(path.trim_start_matches('/'))).ok()?;
        (meta.ino() == id).then(|| path.to_owned())
    }
}

fn walk(dir: &Path, rel: &str, out: &mut HashMap<u64, String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_dir()) {
            let path = format!("{rel}/{}", entry.file_name().to_string_lossy());
            out.insert(entry.ino(), path.clone());
            walk(&entry.path(), &path, out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CID: &str = "3f2a9c1d4e5b6a7980a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f607";
    const UID: &str = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0";

    fn check(path: &str, cid: Option<&str>, uid: Option<&str>) {
        let got = parse_cgroup_path(path);
        assert_eq!(got.container_id.as_deref(), cid, "{path}");
        assert_eq!(got.pod_uid.as_deref(), uid, "{path}");
    }

    #[test]
    fn parses_kubernetes_layouts() {
        let u = UID.replace('-', "_");
        for p in [
            format!("/kubepods/burstable/pod{UID}/{CID}"),
            format!("/kubepods/pod{UID}/{CID}"),
            format!(
                "/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{u}.slice/cri-containerd-{CID}.scope"
            ),
            format!("/kubepods.slice/kubepods-pod{u}.slice/crio-{CID}.scope"),
            format!(
                "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-pod{u}.slice/cri-containerd-{CID}.scope/init"
            ),
        ] {
            check(&p, Some(CID), Some(UID));
        }
    }

    #[test]
    fn parses_plain_containers_and_host() {
        check(&format!("/docker/{CID}"), Some(CID), None);
        check(
            &format!("/system.slice/docker-{CID}.scope"),
            Some(CID),
            None,
        );
        check("/user.slice/user-1000.slice/session-2.scope", None, None);
        check("/system.slice/podcast.service", None, None);
        check("/", None, None);
    }

    #[test]
    fn nested_kind_pod_wins_over_outer_container() {
        let outer = "a".repeat(64);
        check(
            &format!("/docker/{outer}/kubepods/pod{UID}/{CID}"),
            Some(CID),
            Some(UID),
        );
        check(
            &format!("/docker/{outer}/kubepods/pod{UID}"),
            None,
            Some(UID),
        );
    }

    #[test]
    fn live_index_maps_inodes() {
        let root = std::env::temp_dir().join(format!("kw-cg-{}", std::process::id()));
        let leaf = root.join("kubepods/leaf");
        fs::create_dir_all(&leaf).unwrap();
        let ino = fs::metadata(&leaf).unwrap().ino();
        let mut idx = CgroupIndex::live(&root).unwrap();
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.resolve(ino, 0), Some("/kubepods/leaf"));
        assert_eq!(idx.resolve(u64::MAX, 0), None);
        fs::remove_dir_all(root).unwrap();
    }
}
