//! Pod metadata for the local node, kept current by a kube-rs watcher.

use futures::StreamExt;
use k8s_openapi::api::core::v1::Pod;
use kube::{
    Api, Client, ResourceExt,
    runtime::{WatchStreamExt, watcher},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::oneshot;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PodInfo {
    pub uid: String,
    pub name: String,
    pub namespace: String,
    /// Container id (without the `containerd://` scheme) to container name.
    #[serde(default)]
    pub containers: HashMap<String, String>,
    /// Pod labels used to evaluate KernelwatchPolicy label selectors.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}

impl PodInfo {
    pub fn from_pod(pod: &Pod) -> Option<Self> {
        // Static pods are mirrored in the API under a different uid; the
        // cgroup carries the config hash.
        let uid = pod
            .annotations()
            .get("kubernetes.io/config.hash")
            .cloned()
            .or_else(|| pod.uid())?;
        let mut containers = HashMap::new();
        if let Some(status) = &pod.status {
            let all = [
                &status.container_statuses,
                &status.init_container_statuses,
                &status.ephemeral_container_statuses,
            ];
            for cs in all.into_iter().flatten().flatten() {
                if let Some(id) = cs.container_id.as_deref() {
                    let id = id.split_once("://").map_or(id, |(_, rest)| rest);
                    containers.insert(id.to_owned(), cs.name.clone());
                }
            }
        }
        let labels = pod.metadata.labels.clone().unwrap_or_default();
        Some(Self {
            uid,
            name: pod.name_any(),
            namespace: pod.namespace()?,
            containers,
            labels,
        })
    }
}

#[derive(Debug, Default)]
struct Inner {
    pods: HashMap<String, PodInfo>,
    by_container: HashMap<String, String>,
}

/// Result of attributing a cgroup to a pod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PodMatch {
    pub uid: String,
    pub name: String,
    pub namespace: String,
    pub container: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct PodIndex(Arc<RwLock<Inner>>);

impl PodIndex {
    pub fn upsert(&self, pod: PodInfo) {
        let mut inner = self.0.write().unwrap();
        inner.remove(&pod.uid);
        for id in pod.containers.keys() {
            inner.by_container.insert(id.clone(), pod.uid.clone());
        }
        inner.pods.insert(pod.uid.clone(), pod);
    }

    pub fn remove(&self, uid: &str) {
        self.0.write().unwrap().remove(uid);
    }

    fn replace(&self, pods: Vec<PodInfo>) {
        let mut inner = self.0.write().unwrap();
        *inner = Inner::default();
        for pod in pods {
            for id in pod.containers.keys() {
                inner.by_container.insert(id.clone(), pod.uid.clone());
            }
            inner.pods.insert(pod.uid.clone(), pod);
        }
    }

    pub fn get(&self, uid: &str) -> Option<PodInfo> {
        self.0.read().unwrap().pods.get(uid).cloned()
    }

    pub fn labels(&self, uid: &str) -> Option<BTreeMap<String, String>> {
        self.0
            .read()
            .unwrap()
            .pods
            .get(uid)
            .map(|p| p.labels.clone())
    }

    pub fn len(&self) -> usize {
        self.0.read().unwrap().pods.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Matches on container id first, then on the pod uid from the cgroup path.
    /// The fallback covers containers that start before their status is published.
    pub fn lookup(&self, container_id: Option<&str>, pod_uid: Option<&str>) -> Option<PodMatch> {
        let inner = self.0.read().unwrap();
        let uid = container_id
            .and_then(|c| inner.by_container.get(c))
            .map(String::as_str)
            .or(pod_uid)?;
        let pod = inner.pods.get(uid)?;
        Some(PodMatch {
            uid: pod.uid.clone(),
            name: pod.name.clone(),
            namespace: pod.namespace.clone(),
            container: container_id.and_then(|c| pod.containers.get(c)).cloned(),
        })
    }
}

impl Inner {
    fn remove(&mut self, uid: &str) {
        if let Some(old) = self.pods.remove(uid) {
            for id in old.containers.keys() {
                self.by_container.remove(id);
            }
        }
    }
}

/// Starts watching pods scheduled on `node` and waits for the first full list.
pub async fn watch_node(node: &str, index: PodIndex, timeout: Duration) -> anyhow::Result<()> {
    let client = Client::try_default().await?;
    let api: Api<Pod> = Api::all(client);
    let config = watcher::Config::default().fields(&format!("spec.nodeName={node}"));
    let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();

    let task = tokio::spawn(async move {
        let mut stream = watcher(api, config).default_backoff().boxed();
        let mut ready = Some(ready_tx);
        let mut pending = Vec::new();
        while let Some(item) = stream.next().await {
            match item {
                Ok(watcher::Event::Init) => pending.clear(),
                Ok(watcher::Event::InitApply(p)) => pending.extend(PodInfo::from_pod(&p)),
                Ok(watcher::Event::InitDone) => {
                    index.replace(std::mem::take(&mut pending));
                    tracing::debug!(pods = index.len(), "pod list synced");
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(Ok(()));
                    }
                }
                Ok(watcher::Event::Apply(p)) => {
                    if let Some(info) = PodInfo::from_pod(&p) {
                        index.upsert(info);
                    }
                }
                Ok(watcher::Event::Delete(p)) => {
                    if let Some(info) = PodInfo::from_pod(&p) {
                        index.remove(&info.uid);
                    }
                }
                Err(e) => {
                    if let Some(tx) = ready.take() {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                    tracing::warn!("pod watch error, retrying: {e}");
                }
            }
        }
    });

    let result = match tokio::time::timeout(timeout, ready_rx).await {
        Ok(Ok(Ok(()))) => return Ok(()),
        Ok(Ok(Err(e))) => anyhow::anyhow!(e),
        Ok(Err(_)) => anyhow::anyhow!("pod watcher stopped"),
        Err(_) => anyhow::anyhow!("timed out listing pods after {timeout:?}"),
    };
    task.abort();
    Err(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pod() -> Pod {
        serde_json::from_value(serde_json::json!({
            "metadata": {"name": "web-0", "namespace": "shop", "uid": "u1"},
            "status": {
                "containerStatuses": [{"name": "nginx", "image": "nginx", "imageID": "", "ready": true, "restartCount": 0, "containerID": "containerd://abc"}],
                "initContainerStatuses": [{"name": "setup", "image": "busybox", "imageID": "", "ready": true, "restartCount": 0, "containerID": "cri-o://def"}]
            }
        }))
        .unwrap()
    }

    #[test]
    fn extracts_container_ids() {
        let info = PodInfo::from_pod(&pod()).unwrap();
        assert_eq!(info.containers["abc"], "nginx");
        assert_eq!(info.containers["def"], "setup");
    }

    #[test]
    fn static_pods_use_config_hash() {
        let mut p = pod();
        p.annotations_mut()
            .insert("kubernetes.io/config.hash".into(), "hash".into());
        assert_eq!(PodInfo::from_pod(&p).unwrap().uid, "hash");
    }

    #[test]
    fn lookup_by_container_then_uid() {
        let idx = PodIndex::default();
        idx.upsert(PodInfo::from_pod(&pod()).unwrap());
        let m = idx.lookup(Some("abc"), None).unwrap();
        assert_eq!(
            (
                m.name.as_str(),
                m.namespace.as_str(),
                m.container.as_deref()
            ),
            ("web-0", "shop", Some("nginx"))
        );
        let m = idx.lookup(Some("new"), Some("u1")).unwrap();
        assert_eq!((m.name.as_str(), m.container), ("web-0", None));
        assert!(idx.lookup(Some("zzz"), Some("u2")).is_none());
    }

    #[test]
    fn restart_and_delete_drop_stale_ids() {
        let idx = PodIndex::default();
        let mut info = PodInfo::from_pod(&pod()).unwrap();
        idx.upsert(info.clone());
        info.containers = HashMap::from([("new".into(), "nginx".into())]);
        idx.upsert(info.clone());
        assert!(idx.lookup(Some("abc"), None).is_none());
        assert!(idx.lookup(Some("new"), None).is_some());
        idx.remove("u1");
        assert!(idx.is_empty());
        idx.replace(vec![info]);
        assert_eq!(idx.len(), 1);
    }
}
