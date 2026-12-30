//! Watches `KernelwatchPolicy` and `ClusterKernelwatchPolicy` CRDs, merges
//! their rules with the base rule set, and reports status via a single
//! Lease-elected agent pod.

use crate::{
    crd::{
        ClusterKernelwatchPolicy, KernelwatchPolicy, KernelwatchPolicyStatus, PolicyCondition,
        PolicyRule,
    },
    event::rfc3339,
    rules::{
        Action, DEFAULT_DEDUP, PolicyScope, RawRule, Rule, RuleSet, compile_raw_rule,
        parse_duration,
    },
};
use futures::StreamExt;
use k8s_openapi::{
    api::coordination::v1::{Lease, LeaseSpec},
    apimachinery::pkg::apis::meta::v1::{MicroTime, ObjectMeta},
    jiff::Timestamp,
};
use kube::{
    Api, Client, ResourceExt,
    api::{Patch, PatchParams, PostParams},
    runtime::{WatchStreamExt, watcher},
};
use serde_json::json;
use std::{
    collections::{BTreeMap, HashSet},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{Notify, watch};

pub const DEFAULT_LEASE_NAME: &str = "kernelwatch-policy-status";
const LEASE_DURATION_SECS: i32 = 15;
const LEASE_RENEW_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PolicyKey {
    Cluster { name: String },
    Namespaced { namespace: String, name: String },
}

impl PolicyKey {
    fn prefix(&self) -> String {
        match self {
            Self::Cluster { name } => format!("cluster/{name}"),
            Self::Namespaced { namespace, name } => format!("{namespace}/{name}"),
        }
    }
}

#[derive(Clone, Debug)]
struct PolicyEntry {
    generation: Option<i64>,
    rules: Result<Vec<Rule>, String>,
    enforced_count: i32,
    total_enforce_wanted: i32,
    rejected_enforce: Vec<(String, String)>,
    current_status: Option<KernelwatchPolicyStatus>,
}

impl PolicyEntry {
    fn rule_fingerprint(&self) -> Vec<(String, u8)> {
        match &self.rules {
            Ok(rs) => rs.iter().map(|r| (r.id.clone(), r.action as u8)).collect(),
            Err(_) => Vec::new(),
        }
    }
}

struct StoreInner {
    entries: BTreeMap<PolicyKey, PolicyEntry>,
    enforcement_active: bool,
}

/// Thread-safe store of active CRD policies, used to merge rules and compute status.
#[derive(Clone)]
pub struct PolicyStore(Arc<RwLock<StoreInner>>);

impl PolicyStore {
    pub fn new(enforcement_active: bool) -> Self {
        Self(Arc::new(RwLock::new(StoreInner {
            entries: BTreeMap::new(),
            enforcement_active,
        })))
    }

    pub fn set_enforcement_active(&self, active: bool) {
        let mut inner = self.0.write().unwrap();
        if inner.enforcement_active == active {
            return;
        }
        inner.enforcement_active = active;
        for entry in inner.entries.values_mut() {
            if let Ok(rules) = &entry.rules {
                let (enforced, wanted, rejected) = count_enforceable(rules, active);
                entry.enforced_count = enforced;
                entry.total_enforce_wanted = wanted;
                entry.rejected_enforce = rejected;
            }
        }
    }

    pub fn policy_count(&self) -> usize {
        self.0.read().unwrap().entries.len()
    }

    pub fn all_keys(&self) -> Vec<PolicyKey> {
        self.0.read().unwrap().entries.keys().cloned().collect()
    }

    pub fn upsert_namespaced(&self, p: &KernelwatchPolicy) -> bool {
        let Some(namespace) = p.namespace() else {
            return false;
        };
        let key = PolicyKey::Namespaced {
            namespace: namespace.clone(),
            name: p.name_any(),
        };
        let scope = PolicyScope {
            namespace: Some(namespace),
            selector: p.spec.selector.clone(),
        };
        self.upsert_entry(
            key,
            p.metadata.generation,
            p.spec.dedup_window.as_deref(),
            &p.spec.rules,
            scope,
            p.status.clone(),
        )
    }

    pub fn remove_namespaced(&self, namespace: &str, name: &str) -> bool {
        self.remove_key(&PolicyKey::Namespaced {
            namespace: namespace.to_owned(),
            name: name.to_owned(),
        })
    }

    pub fn replace_namespaced(&self, list: &[KernelwatchPolicy]) -> bool {
        let mut inner = self.0.write().unwrap();
        let active = inner.enforcement_active;
        let old_fp = snapshot_fingerprint(&inner.entries);
        inner
            .entries
            .retain(|k, _| !matches!(k, PolicyKey::Namespaced { .. }));
        for p in list {
            let Some(namespace) = p.namespace() else {
                continue;
            };
            let key = PolicyKey::Namespaced {
                namespace: namespace.clone(),
                name: p.name_any(),
            };
            let scope = PolicyScope {
                namespace: Some(namespace),
                selector: p.spec.selector.clone(),
            };
            let entry = build_entry(
                &key,
                p.metadata.generation,
                p.spec.dedup_window.as_deref(),
                &p.spec.rules,
                scope,
                p.status.clone(),
                active,
            );
            inner.entries.insert(key, entry);
        }
        snapshot_fingerprint(&inner.entries) != old_fp
    }

    pub fn upsert_cluster(&self, p: &ClusterKernelwatchPolicy) -> bool {
        let key = PolicyKey::Cluster { name: p.name_any() };
        let scope = PolicyScope {
            namespace: None,
            selector: p.spec.selector.clone(),
        };
        self.upsert_entry(
            key,
            p.metadata.generation,
            p.spec.dedup_window.as_deref(),
            &p.spec.rules,
            scope,
            p.status.clone(),
        )
    }

    pub fn remove_cluster(&self, name: &str) -> bool {
        self.remove_key(&PolicyKey::Cluster {
            name: name.to_owned(),
        })
    }

    pub fn replace_cluster(&self, list: &[ClusterKernelwatchPolicy]) -> bool {
        let mut inner = self.0.write().unwrap();
        let active = inner.enforcement_active;
        let old_fp = snapshot_fingerprint(&inner.entries);
        inner
            .entries
            .retain(|k, _| !matches!(k, PolicyKey::Cluster { .. }));
        for p in list {
            let key = PolicyKey::Cluster { name: p.name_any() };
            let scope = PolicyScope {
                namespace: None,
                selector: p.spec.selector.clone(),
            };
            let entry = build_entry(
                &key,
                p.metadata.generation,
                p.spec.dedup_window.as_deref(),
                &p.spec.rules,
                scope,
                p.status.clone(),
                active,
            );
            inner.entries.insert(key, entry);
        }
        snapshot_fingerprint(&inner.entries) != old_fp
    }

    fn upsert_entry(
        &self,
        key: PolicyKey,
        generation: Option<i64>,
        dedup_window: Option<&str>,
        rules: &[PolicyRule],
        scope: PolicyScope,
        current_status: Option<KernelwatchPolicyStatus>,
    ) -> bool {
        let mut inner = self.0.write().unwrap();
        let active = inner.enforcement_active;
        let entry = build_entry(
            &key,
            generation,
            dedup_window,
            rules,
            scope,
            current_status,
            active,
        );
        let new_fp = (
            entry.generation,
            entry.rules.is_ok(),
            entry.rule_fingerprint(),
        );
        let prev = inner.entries.insert(key, entry);
        // Status-only patches do not increment metadata.generation and must not
        // trigger unnecessary rule/BPF reloads.
        match prev {
            None => true,
            Some(old) => {
                let old_fp = (old.generation, old.rules.is_ok(), old.rule_fingerprint());
                old_fp != new_fp
            }
        }
    }

    fn remove_key(&self, key: &PolicyKey) -> bool {
        let mut inner = self.0.write().unwrap();
        inner.entries.remove(key).is_some()
    }

    /// Merges all valid CRD policy rules with `base` in deterministic order.
    pub fn merge(&self, base: &RuleSet) -> RuleSet {
        let inner = self.0.read().unwrap();
        let mut extra = Vec::new();
        for entry in inner.entries.values() {
            if let Ok(rules) = &entry.rules {
                extra.extend(rules.iter().cloned());
            }
        }
        RuleSet::merge(base, extra)
    }

    /// Computes the desired status for `key` and whether it differs from the
    /// last observed status on the API server.
    pub fn desired_status(
        &self,
        key: &PolicyKey,
        now_rfc3339: &str,
    ) -> Option<(KernelwatchPolicyStatus, bool)> {
        let inner = self.0.read().unwrap();
        let entry = inner.entries.get(key)?;
        let prev = entry.current_status.as_ref();

        let prev_time = |cond_type: &str, new_status: &str| -> String {
            prev.and_then(|s| s.conditions.iter().find(|c| c.type_ == cond_type))
                .filter(|c| c.status == new_status)
                .map(|c| c.last_transition_time.clone())
                .unwrap_or_else(|| now_rfc3339.to_owned())
        };

        let status = match &entry.rules {
            Ok(rules) => {
                let rule_count = rules.len() as i32;
                let (reason, message) = if entry.total_enforce_wanted > 0
                    && !inner.enforcement_active
                {
                    (
                        "EnforcementDisabled".to_owned(),
                        format!(
                            "Loaded {rule_count} rule(s); global enforcement is disabled so {} block/kill rule(s) alert only",
                            entry.total_enforce_wanted
                        ),
                    )
                } else if !entry.rejected_enforce.is_empty() {
                    let details = entry
                        .rejected_enforce
                        .iter()
                        .map(|(id, why)| format!("{id}: {why}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    (
                        "PartiallyEnforced".to_owned(),
                        format!(
                            "Loaded {rule_count} rule(s) ({} enforced); alert-only fallback: {details}",
                            entry.enforced_count
                        ),
                    )
                } else {
                    (
                        "Reconciled".to_owned(),
                        format!(
                            "Loaded {rule_count} rule(s) ({} enforced)",
                            entry.enforced_count
                        ),
                    )
                };
                KernelwatchPolicyStatus {
                    observed_generation: entry.generation,
                    rule_count,
                    enforced_rule_count: entry.enforced_count,
                    conditions: vec![PolicyCondition {
                        type_: "Ready".into(),
                        status: "True".into(),
                        observed_generation: entry.generation,
                        last_transition_time: prev_time("Ready", "True"),
                        reason,
                        message,
                    }],
                }
            }
            Err(err) => KernelwatchPolicyStatus {
                observed_generation: entry.generation,
                rule_count: 0,
                enforced_rule_count: 0,
                conditions: vec![
                    PolicyCondition {
                        type_: "Ready".into(),
                        status: "False".into(),
                        observed_generation: entry.generation,
                        last_transition_time: prev_time("Ready", "False"),
                        reason: "InvalidPolicy".into(),
                        message: err.clone(),
                    },
                    PolicyCondition {
                        type_: "Invalid".into(),
                        status: "True".into(),
                        observed_generation: entry.generation,
                        last_transition_time: prev_time("Invalid", "True"),
                        reason: "ValidationFailed".into(),
                        message: err.clone(),
                    },
                ],
            },
        };

        let needs_patch = prev != Some(&status);
        Some((status, needs_patch))
    }

    /// Records the status that was just written so we avoid redundant patches.
    pub fn mark_status_written(&self, key: &PolicyKey, status: KernelwatchPolicyStatus) {
        if let Some(entry) = self.0.write().unwrap().entries.get_mut(key) {
            entry.current_status = Some(status);
        }
    }
}

type PolicyFingerprint = (PolicyKey, Option<i64>, Vec<(String, u8)>);

fn snapshot_fingerprint(entries: &BTreeMap<PolicyKey, PolicyEntry>) -> Vec<PolicyFingerprint> {
    entries
        .iter()
        .map(|(k, v)| (k.clone(), v.generation, v.rule_fingerprint()))
        .collect()
}

fn count_enforceable(
    rules: &[Rule],
    enforcement_active: bool,
) -> (i32, i32, Vec<(String, String)>) {
    let mut enforced = 0i32;
    let mut wanted = 0i32;
    let mut rejected = Vec::new();
    for r in rules {
        if r.action == Action::Alert {
            continue;
        }
        wanted += 1;
        if !enforcement_active {
            continue;
        }
        match r.kernel_targets() {
            Ok(_) => enforced += 1,
            Err(why) => rejected.push((r.id.clone(), why)),
        }
    }
    (enforced, wanted, rejected)
}

fn compile_policy_rules(
    prefix: &str,
    dedup_window: Option<&str>,
    raw_rules: &[PolicyRule],
    scope: PolicyScope,
) -> Result<Vec<Rule>, String> {
    if raw_rules.is_empty() {
        return Err("policy must define at least one rule".into());
    }
    let default_dedup = match dedup_window {
        Some(d) => parse_duration(d)?,
        None => DEFAULT_DEDUP,
    };
    let mut seen = HashSet::new();
    let mut compiled = Vec::new();
    for r in raw_rules {
        if !seen.insert(r.id.clone()) {
            return Err(format!("duplicate rule id {:?}", r.id));
        }
        if let Some(rule) =
            compile_raw_rule(RawRule::from(r), default_dedup, Some(prefix), scope.clone())
                .map_err(|e| e.to_string())?
        {
            compiled.push(rule);
        }
    }
    Ok(compiled)
}

fn build_entry(
    key: &PolicyKey,
    generation: Option<i64>,
    dedup_window: Option<&str>,
    raw_rules: &[PolicyRule],
    scope: PolicyScope,
    current_status: Option<KernelwatchPolicyStatus>,
    enforcement_active: bool,
) -> PolicyEntry {
    let prefix = key.prefix();
    let rules = compile_policy_rules(&prefix, dedup_window, raw_rules, scope);
    let (enforced_count, total_enforce_wanted, rejected_enforce) = match &rules {
        Ok(rs) => count_enforceable(rs, enforcement_active),
        Err(_) => (0, 0, Vec::new()),
    };
    PolicyEntry {
        generation,
        rules,
        enforced_count,
        total_enforce_wanted,
        rejected_enforce,
        current_status,
    }
}

fn now_rfc3339() -> String {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    rfc3339(ns)
}

/// Acquires and renews a `coordination.k8s.io/v1` Lease so only one DaemonSet
/// pod writes `.status` on policy objects.
async fn run_lease_election(
    client: Client,
    namespace: String,
    lease_name: String,
    holder: String,
    is_leader: Arc<AtomicBool>,
    on_elected: Arc<Notify>,
) {
    let api: Api<Lease> = Api::namespaced(client, &namespace);
    let mut tick = tokio::time::interval(LEASE_RENEW_INTERVAL);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tick.tick().await;
        let now = Timestamp::now();
        let acquired = try_acquire_or_renew(&api, &lease_name, &holder, now).await;
        let prev = is_leader.swap(acquired, Ordering::SeqCst);
        if acquired && !prev {
            tracing::info!(
                lease = %lease_name,
                namespace = %namespace,
                holder = %holder,
                "acquired policy status writer lease"
            );
            on_elected.notify_waiters();
        } else if !acquired && prev {
            tracing::info!(
                lease = %lease_name,
                namespace = %namespace,
                holder = %holder,
                "lost policy status writer lease"
            );
        }
    }
}

async fn try_acquire_or_renew(api: &Api<Lease>, name: &str, holder: &str, now: Timestamp) -> bool {
    match api.get_opt(name).await {
        Ok(None) => {
            let lease = Lease {
                metadata: ObjectMeta {
                    name: Some(name.to_owned()),
                    ..Default::default()
                },
                spec: Some(LeaseSpec {
                    holder_identity: Some(holder.to_owned()),
                    lease_duration_seconds: Some(LEASE_DURATION_SECS),
                    acquire_time: Some(MicroTime(now)),
                    renew_time: Some(MicroTime(now)),
                    lease_transitions: Some(0),
                    ..Default::default()
                }),
            };
            match api.create(&PostParams::default(), &lease).await {
                Ok(_) => true,
                Err(e) => {
                    tracing::debug!("lease create contention for {name}: {e}");
                    false
                }
            }
        }
        Ok(Some(mut lease)) => {
            let spec = lease.spec.get_or_insert_with(LeaseSpec::default);
            let current_holder = spec.holder_identity.as_deref().unwrap_or("");
            let duration_s = spec.lease_duration_seconds.unwrap_or(LEASE_DURATION_SECS) as i64;
            let expired = spec
                .renew_time
                .as_ref()
                .map(|t| now.as_second().saturating_sub(t.0.as_second()) > duration_s)
                .unwrap_or(true);

            if current_holder == holder {
                spec.renew_time = Some(MicroTime(now));
                spec.lease_duration_seconds = Some(LEASE_DURATION_SECS);
                match api.replace(name, &PostParams::default(), &lease).await {
                    Ok(_) => true,
                    Err(e) => {
                        tracing::warn!("failed to renew lease {name}: {e}");
                        false
                    }
                }
            } else if expired || current_holder.is_empty() {
                spec.holder_identity = Some(holder.to_owned());
                spec.lease_duration_seconds = Some(LEASE_DURATION_SECS);
                spec.acquire_time = Some(MicroTime(now));
                spec.renew_time = Some(MicroTime(now));
                spec.lease_transitions = Some(spec.lease_transitions.unwrap_or(0) + 1);
                match api.replace(name, &PostParams::default(), &lease).await {
                    Ok(_) => true,
                    Err(e) => {
                        tracing::debug!("lease takeover contention for {name}: {e}");
                        false
                    }
                }
            } else {
                false
            }
        }
        Err(e) => {
            tracing::warn!("cannot read lease {name}: {e}");
            false
        }
    }
}

async fn patch_status_if_leader(
    client: &Client,
    store: &PolicyStore,
    is_leader: &AtomicBool,
    key: &PolicyKey,
) {
    if !is_leader.load(Ordering::SeqCst) {
        return;
    }
    let Some((status, needs_patch)) = store.desired_status(key, &now_rfc3339()) else {
        return;
    };
    if !needs_patch {
        return;
    }
    let patch = Patch::Merge(json!({ "status": status }));
    let pp = PatchParams::default();
    let res = match key {
        PolicyKey::Namespaced { namespace, name } => {
            let api: Api<KernelwatchPolicy> = Api::namespaced(client.clone(), namespace);
            api.patch_status(name, &pp, &patch).await.map(|_| ())
        }
        PolicyKey::Cluster { name } => {
            let api: Api<ClusterKernelwatchPolicy> = Api::all(client.clone());
            api.patch_status(name, &pp, &patch).await.map(|_| ())
        }
    };
    match res {
        Ok(()) => store.mark_status_written(key, status),
        Err(e) => tracing::warn!(?key, "failed to patch policy status: {e}"),
    }
}

/// Starts background watchers for `KernelwatchPolicy` and `ClusterKernelwatchPolicy`
/// plus Lease-based leader election for status updates.
/// Returns a watch receiver whose revision increments whenever active policy rules change.
pub fn spawn_policy_watchers(
    client: Client,
    store: PolicyStore,
    pod_namespace: String,
    lease_name: String,
    holder: String,
) -> watch::Receiver<u64> {
    let (rev_tx, rev_rx) = watch::channel(0u64);
    let rev_tx = Arc::new(rev_tx);
    let is_leader = Arc::new(AtomicBool::new(false));
    let on_elected = Arc::new(Notify::new());

    // 1. Lease election task
    tokio::spawn(run_lease_election(
        client.clone(),
        pod_namespace,
        lease_name,
        holder,
        is_leader.clone(),
        on_elected.clone(),
    ));

    // 2. Reconcile all statuses immediately whenever this pod becomes leader
    {
        let client = client.clone();
        let store = store.clone();
        let is_leader = is_leader.clone();
        let on_elected = on_elected.clone();
        tokio::spawn(async move {
            loop {
                on_elected.notified().await;
                for key in store.all_keys() {
                    patch_status_if_leader(&client, &store, &is_leader, &key).await;
                }
            }
        });
    }

    // 3. Namespaced KernelwatchPolicy watcher
    {
        let client = client.clone();
        let store = store.clone();
        let rev_tx = rev_tx.clone();
        let is_leader = is_leader.clone();
        tokio::spawn(async move {
            let api: Api<KernelwatchPolicy> = Api::all(client.clone());
            let mut stream = watcher(api, watcher::Config::default())
                .default_backoff()
                .boxed();
            let mut pending = Vec::new();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(watcher::Event::Init) => pending.clear(),
                    Ok(watcher::Event::InitApply(p)) => pending.push(p),
                    Ok(watcher::Event::InitDone) => {
                        let batch = std::mem::take(&mut pending);
                        let keys: Vec<_> = batch
                            .iter()
                            .filter_map(|p| {
                                Some(PolicyKey::Namespaced {
                                    namespace: p.namespace()?,
                                    name: p.name_any(),
                                })
                            })
                            .collect();
                        if store.replace_namespaced(&batch) {
                            rev_tx.send_modify(|r| *r += 1);
                        }
                        for key in keys {
                            patch_status_if_leader(&client, &store, &is_leader, &key).await;
                        }
                    }
                    Ok(watcher::Event::Apply(p)) => {
                        if let Some(ns) = p.namespace() {
                            let key = PolicyKey::Namespaced {
                                namespace: ns,
                                name: p.name_any(),
                            };
                            if store.upsert_namespaced(&p) {
                                rev_tx.send_modify(|r| *r += 1);
                            }
                            patch_status_if_leader(&client, &store, &is_leader, &key).await;
                        }
                    }
                    Ok(watcher::Event::Delete(p)) => {
                        if let Some(ns) = p.namespace()
                            && store.remove_namespaced(&ns, &p.name_any())
                        {
                            rev_tx.send_modify(|r| *r += 1);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("KernelwatchPolicy watch error, retrying: {e}");
                    }
                }
            }
        });
    }

    // 4. ClusterKernelwatchPolicy watcher
    {
        let client = client.clone();
        let store = store.clone();
        let rev_tx = rev_tx.clone();
        let is_leader = is_leader.clone();
        tokio::spawn(async move {
            let api: Api<ClusterKernelwatchPolicy> = Api::all(client.clone());
            let mut stream = watcher(api, watcher::Config::default())
                .default_backoff()
                .boxed();
            let mut pending = Vec::new();
            while let Some(item) = stream.next().await {
                match item {
                    Ok(watcher::Event::Init) => pending.clear(),
                    Ok(watcher::Event::InitApply(p)) => pending.push(p),
                    Ok(watcher::Event::InitDone) => {
                        let batch = std::mem::take(&mut pending);
                        let keys: Vec<_> = batch
                            .iter()
                            .map(|p| PolicyKey::Cluster { name: p.name_any() })
                            .collect();
                        if store.replace_cluster(&batch) {
                            rev_tx.send_modify(|r| *r += 1);
                        }
                        for key in keys {
                            patch_status_if_leader(&client, &store, &is_leader, &key).await;
                        }
                    }
                    Ok(watcher::Event::Apply(p)) => {
                        let key = PolicyKey::Cluster { name: p.name_any() };
                        if store.upsert_cluster(&p) {
                            rev_tx.send_modify(|r| *r += 1);
                        }
                        patch_status_if_leader(&client, &store, &is_leader, &key).await;
                    }
                    Ok(watcher::Event::Delete(p)) => {
                        if store.remove_cluster(&p.name_any()) {
                            rev_tx.send_modify(|r| *r += 1);
                        }
                    }
                    Err(e) => {
                        tracing::warn!("ClusterKernelwatchPolicy watch error, retrying: {e}");
                    }
                }
            }
        });
    }

    rev_rx
}

/// Resolves the pod's namespace from an explicit flag/env or the in-cluster
/// service account file, falling back to `"default"`.
pub fn detect_pod_namespace(explicit: Option<&str>) -> String {
    if let Some(ns) = explicit.filter(|s| !s.is_empty()) {
        return ns.to_owned();
    }
    std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crd::{ClusterKernelwatchPolicySpec, KernelwatchPolicySpec},
        enforce::{Mode, Policy},
        engine::Engine,
        event::{Event, EventBody, Process, Scope, Workload},
        kube::{PodIndex, PodInfo},
        rules::{EventType, Severity},
    };
    use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, LabelSelectorRequirement};
    use std::collections::HashMap;

    fn sample_rule(id: &str, filename: &str, action: Action) -> PolicyRule {
        PolicyRule {
            id: id.into(),
            description: format!("rule {id}"),
            severity: Severity::High,
            event_type: EventType::Open,
            mitre: vec!["T1003".into()],
            enabled: true,
            dedup_window: None,
            matcher: json!({ "field": "filename", "equals": filename }),
            except: None,
            action,
        }
    }

    fn ns_policy(
        ns: &str,
        name: &str,
        generation: i64,
        selector: Option<LabelSelector>,
        rules: Vec<PolicyRule>,
    ) -> KernelwatchPolicy {
        let mut p = KernelwatchPolicy::new(
            name,
            KernelwatchPolicySpec {
                selector,
                dedup_window: None,
                rules,
            },
        );
        p.metadata.namespace = Some(ns.into());
        p.metadata.generation = Some(generation);
        p
    }

    fn cluster_policy(
        name: &str,
        generation: i64,
        selector: Option<LabelSelector>,
        rules: Vec<PolicyRule>,
    ) -> ClusterKernelwatchPolicy {
        let mut p = ClusterKernelwatchPolicy::new(
            name,
            ClusterKernelwatchPolicySpec {
                selector,
                dedup_window: None,
                rules,
            },
        );
        p.metadata.generation = Some(generation);
        p
    }

    fn open_event(ns: Option<&str>, pod_uid: Option<&str>, filename: &str) -> Event {
        let cgroup_id = pod_uid.map_or(100, |u| {
            u.bytes()
                .fold(100u64, |a, b| a.wrapping_mul(31).wrapping_add(u64::from(b)))
        });
        Event {
            time: "2026-12-31T00:00:00.000000Z".into(),
            body: EventBody::Open {
                filename: filename.into(),
                dfd: -100,
                flags: 0,
            },
            process: Process {
                pid: 42,
                tid: 42,
                ppid: 1,
                uid: 0,
                gid: 0,
                comm: "cat".into(),
            },
            workload: Workload {
                scope: if ns.is_some() {
                    Scope::Pod
                } else {
                    Scope::Host
                },
                cgroup_id,
                cgroup_path: Some("/kubepods/pod-test".into()),
                container_id: None,
                pod_uid: pod_uid.map(str::to_owned),
                namespace: ns.map(str::to_owned),
                pod: ns.map(|_| "victim".into()),
                container: ns.map(|_| "app".into()),
            },
        }
    }

    #[test]
    fn namespaced_policy_scopes_to_its_own_namespace_only() {
        let store = PolicyStore::new(false);
        let p = ns_policy(
            "payments",
            "watch-secrets",
            1,
            None,
            vec![sample_rule("no-hostname", "/etc/hostname", Action::Alert)],
        );
        assert!(store.upsert_namespaced(&p));

        let merged = store.merge(&RuleSet { rules: Vec::new() });
        assert_eq!(merged.rules.len(), 1);
        assert_eq!(merged.rules[0].id, "payments/watch-secrets/no-hostname");

        let mut engine = Engine::new(merged);
        let hit = engine.evaluate(
            &open_event(Some("payments"), Some("u1"), "/etc/hostname"),
            1,
        );
        assert_eq!(hit.len(), 1);
        assert_eq!(hit[0].rule_id, "payments/watch-secrets/no-hostname");

        // Identical pod in another namespace must NOT match.
        let miss_ns = engine.evaluate(&open_event(Some("staging"), Some("u2"), "/etc/hostname"), 2);
        assert!(miss_ns.is_empty());

        // Host process must NOT match a namespaced policy.
        let miss_host = engine.evaluate(&open_event(None, None, "/etc/hostname"), 3);
        assert!(miss_host.is_empty());
    }

    #[test]
    fn label_selector_narrows_namespaced_policy() {
        let store = PolicyStore::new(false);
        let selector = LabelSelector {
            match_labels: Some(BTreeMap::from([("app".into(), "vault".into())])),
            match_expressions: Some(vec![
                LabelSelectorRequirement {
                    key: "tier".into(),
                    operator: "In".into(),
                    values: Some(vec!["critical".into(), "high".into()]),
                },
                LabelSelectorRequirement {
                    key: "exempt".into(),
                    operator: "DoesNotExist".into(),
                    values: None,
                },
            ]),
        };
        let p = ns_policy(
            "prod",
            "vault-only",
            1,
            Some(selector),
            vec![sample_rule("read-secret", "/run/secret", Action::Block)],
        );
        store.upsert_namespaced(&p);

        let pods = PodIndex::default();
        pods.upsert(PodInfo {
            uid: "u-match".into(),
            name: "vault-0".into(),
            namespace: "prod".into(),
            containers: HashMap::new(),
            labels: BTreeMap::from([
                ("app".into(), "vault".into()),
                ("tier".into(), "critical".into()),
            ]),
        });
        pods.upsert(PodInfo {
            uid: "u-exempt".into(),
            name: "vault-debug".into(),
            namespace: "prod".into(),
            containers: HashMap::new(),
            labels: BTreeMap::from([
                ("app".into(), "vault".into()),
                ("tier".into(), "critical".into()),
                ("exempt".into(), "true".into()),
            ]),
        });
        pods.upsert(PodInfo {
            uid: "u-other-app".into(),
            name: "web-0".into(),
            namespace: "prod".into(),
            containers: HashMap::new(),
            labels: BTreeMap::from([("app".into(), "web".into())]),
        });

        let merged = store.merge(&RuleSet { rules: Vec::new() });
        let rules_ref: Vec<&Rule> = merged.rules.iter().collect();

        // Check BPF LSM enforcement cgroup_mask scoping respects label selector too.
        let compiled = Policy::compile(merged.rules.iter(), Mode::Enforce, true);
        assert!(compiled.has_scoped());
        assert_ne!(
            compiled.cgroup_mask_with_labels(
                &rules_ref,
                &open_event(Some("prod"), Some("u-match"), "/run/secret"),
                pods.labels("u-match").as_ref(),
            ),
            [0; 4]
        );
        assert_eq!(
            compiled.cgroup_mask_with_labels(
                &rules_ref,
                &open_event(Some("prod"), Some("u-exempt"), "/run/secret"),
                pods.labels("u-exempt").as_ref(),
            ),
            [0; 4]
        );
        assert_eq!(
            compiled.cgroup_mask_with_labels(
                &rules_ref,
                &open_event(Some("prod"), Some("u-other-app"), "/run/secret"),
                pods.labels("u-other-app").as_ref(),
            ),
            [0; 4]
        );

        // And userspace engine respects label selector.
        let mut engine = Engine::new(merged);
        engine.set_pods(pods);
        assert_eq!(
            engine
                .evaluate(&open_event(Some("prod"), Some("u-match"), "/run/secret"), 1)
                .len(),
            1
        );
        assert!(
            engine
                .evaluate(
                    &open_event(Some("prod"), Some("u-exempt"), "/run/secret"),
                    2
                )
                .is_empty()
        );
        assert!(
            engine
                .evaluate(
                    &open_event(Some("prod"), Some("u-other-app"), "/run/secret"),
                    3
                )
                .is_empty()
        );
    }

    #[test]
    fn cluster_policy_applies_across_namespaces() {
        let store = PolicyStore::new(false);
        let cp = cluster_policy(
            "global-audit",
            1,
            None,
            vec![sample_rule("etc-passwd", "/etc/passwd", Action::Alert)],
        );
        store.upsert_cluster(&cp);
        let merged = store.merge(&RuleSet { rules: Vec::new() });
        let mut engine = Engine::new(merged);
        assert_eq!(
            engine
                .evaluate(&open_event(Some("ns-a"), Some("u1"), "/etc/passwd"), 1)
                .len(),
            1
        );
        assert_eq!(
            engine
                .evaluate(&open_event(Some("ns-b"), Some("u2"), "/etc/passwd"), 2)
                .len(),
            1
        );
    }

    #[test]
    fn invalid_policy_reports_invalid_condition_without_breaking_valid_rules() {
        let store = PolicyStore::new(true);
        let valid = ns_policy(
            "ns-a",
            "good",
            1,
            None,
            vec![sample_rule("ok-rule", "/etc/hostname", Action::Block)],
        );
        let mut bad_rule = sample_rule("bad-rule", "/etc/hostname", Action::Alert);
        bad_rule.matcher = json!({ "field": "nonexistent_field", "equals": "x" });
        let invalid = ns_policy("ns-a", "bad", 2, None, vec![bad_rule]);

        store.upsert_namespaced(&valid);
        store.upsert_namespaced(&invalid);

        let base = RuleSet::builtin();
        let base_len = base.rules.len();
        let merged = store.merge(&base);
        // Base rules + 1 valid policy rule; invalid policy is excluded.
        assert_eq!(merged.rules.len(), base_len + 1);

        let (good_status, needs_patch) = store
            .desired_status(
                &PolicyKey::Namespaced {
                    namespace: "ns-a".into(),
                    name: "good".into(),
                },
                "2026-12-31T00:00:00Z",
            )
            .unwrap();
        assert!(needs_patch);
        assert_eq!(good_status.observed_generation, Some(1));
        assert_eq!(good_status.rule_count, 1);
        assert_eq!(good_status.enforced_rule_count, 1);
        assert_eq!(good_status.conditions[0].type_, "Ready");
        assert_eq!(good_status.conditions[0].status, "True");

        let (bad_status, _) = store
            .desired_status(
                &PolicyKey::Namespaced {
                    namespace: "ns-a".into(),
                    name: "bad".into(),
                },
                "2026-12-31T00:00:00Z",
            )
            .unwrap();
        assert_eq!(bad_status.observed_generation, Some(2));
        assert_eq!(bad_status.rule_count, 0);
        assert_eq!(bad_status.enforced_rule_count, 0);
        assert!(
            bad_status
                .conditions
                .iter()
                .any(|c| c.type_ == "Ready" && c.status == "False" && c.reason == "InvalidPolicy")
        );
        assert!(
            bad_status
                .conditions
                .iter()
                .any(|c| c.type_ == "Invalid" && c.status == "True")
        );
    }

    #[test]
    fn enforcement_gate_prevents_policy_from_enabling_blocking_alone() {
        let store = PolicyStore::new(false);
        let p = ns_policy(
            "prod",
            "block-policy",
            1,
            None,
            vec![sample_rule("block-it", "/etc/shadow", Action::Block)],
        );
        store.upsert_namespaced(&p);
        let (status, _) = store
            .desired_status(
                &PolicyKey::Namespaced {
                    namespace: "prod".into(),
                    name: "block-policy".into(),
                },
                "2026-12-31T00:00:00Z",
            )
            .unwrap();
        assert_eq!(status.rule_count, 1);
        assert_eq!(status.enforced_rule_count, 0);
        assert_eq!(status.conditions[0].status, "True");
        assert_eq!(status.conditions[0].reason, "EnforcementDisabled");

        // When global enforcement is turned on, the policy reports enforced_rule_count = 1.
        store.set_enforcement_active(true);
        let (status2, _) = store
            .desired_status(
                &PolicyKey::Namespaced {
                    namespace: "prod".into(),
                    name: "block-policy".into(),
                },
                "2026-12-31T00:00:00Z",
            )
            .unwrap();
        assert_eq!(status2.enforced_rule_count, 1);
        assert_eq!(status2.conditions[0].reason, "Reconciled");
    }
}
