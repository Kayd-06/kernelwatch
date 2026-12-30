//! Kubernetes CustomResourceDefinitions for KernelwatchPolicy and
//! ClusterKernelwatchPolicy (`kernelwatch.kayd.dev/v1alpha1`).

use crate::rules::{Action, EventType, RawRule, Severity};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::LabelSelector;
use kube::{CustomResource, CustomResourceExt};
use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const API_GROUP: &str = "kernelwatch.kayd.dev";
pub const API_VERSION: &str = "v1alpha1";

pub const NAMESPACED_CRD_FILE: &str = "kernelwatch.kayd.dev_kernelwatchpolicies.yaml";
pub const CLUSTER_CRD_FILE: &str = "kernelwatch.kayd.dev_clusterkernelwatchpolicies.yaml";

fn default_enabled() -> bool {
    true
}

fn freeform_object_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "x-kubernetes-preserve-unknown-fields": true
    })
}

fn optional_freeform_object_schema(_gen: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "nullable": true,
        "x-kubernetes-preserve-unknown-fields": true
    })
}

/// A single detection or enforcement rule inside a policy CRD.
/// Matches the schema of rules in `rules.yaml`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyRule {
    /// Unique identifier within the policy (letters, digits, '-', '_' or '.').
    pub id: String,
    /// Human-readable description included in alerts.
    pub description: String,
    /// Alert severity: low, medium, high, or critical.
    pub severity: Severity,
    /// Kernel event type this rule inspects.
    #[serde(rename = "type")]
    pub event_type: EventType,
    /// MITRE ATT&CK technique tags (e.g. T1059, T1059.004).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mitre: Vec<String>,
    /// Whether this rule is active. Defaults to true.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Deduplication window (e.g. 60s, 5m, 0 to disable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_window: Option<String>,
    /// Condition tree that must match the event.
    #[serde(rename = "match")]
    #[schemars(schema_with = "freeform_object_schema")]
    pub matcher: Value,
    /// Optional condition tree that suppresses the rule when it matches.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "optional_freeform_object_schema")]
    pub except: Option<Value>,
    /// Action when matched: alert (default), block, or kill.
    /// Enforcement actions still require global enforcement to be enabled on the agent.
    #[serde(default)]
    pub action: Action,
}

impl From<&PolicyRule> for RawRule {
    fn from(r: &PolicyRule) -> Self {
        Self {
            id: r.id.clone(),
            description: r.description.clone(),
            severity: r.severity,
            event_type: r.event_type,
            mitre: r.mitre.clone(),
            enabled: r.enabled,
            dedup_window: r.dedup_window.clone(),
            matcher: r.matcher.clone(),
            except: r.except.clone(),
            action: r.action,
        }
    }
}

/// Spec for a namespaced `KernelwatchPolicy`.
/// Rules apply only to pods in this policy's namespace, optionally narrowed by `selector`.
#[derive(CustomResource, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "kernelwatch.kayd.dev",
    version = "v1alpha1",
    kind = "KernelwatchPolicy",
    plural = "kernelwatchpolicies",
    singular = "kernelwatchpolicy",
    shortname = "kwp",
    namespaced,
    status = "KernelwatchPolicyStatus",
    printcolumn = r#"{"name":"Rules","type":"integer","jsonPath":".status.ruleCount"}"#,
    printcolumn = r#"{"name":"Enforced","type":"integer","jsonPath":".status.enforcedRuleCount"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct KernelwatchPolicySpec {
    /// Optional pod label selector within this namespace. When omitted, all pods
    /// in the policy's namespace are matched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<LabelSelector>,
    /// Default deduplication window for rules in this policy (e.g. 60s, 5m, 0).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "dedup_window"
    )]
    pub dedup_window: Option<String>,
    /// Detection and enforcement rules scoped to this policy.
    pub rules: Vec<PolicyRule>,
}

/// Spec for a cluster-scoped `ClusterKernelwatchPolicy`.
/// Rules apply cluster-wide, optionally narrowed to pods matching `selector`.
#[derive(CustomResource, Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[kube(
    group = "kernelwatch.kayd.dev",
    version = "v1alpha1",
    kind = "ClusterKernelwatchPolicy",
    plural = "clusterkernelwatchpolicies",
    singular = "clusterkernelwatchpolicy",
    shortname = "ckwp",
    status = "KernelwatchPolicyStatus",
    printcolumn = r#"{"name":"Rules","type":"integer","jsonPath":".status.ruleCount"}"#,
    printcolumn = r#"{"name":"Enforced","type":"integer","jsonPath":".status.enforcedRuleCount"}"#,
    printcolumn = r#"{"name":"Ready","type":"string","jsonPath":".status.conditions[?(@.type==\"Ready\")].status"}"#,
    printcolumn = r#"{"name":"Age","type":"date","jsonPath":".metadata.creationTimestamp"}"#
)]
#[serde(rename_all = "camelCase")]
pub struct ClusterKernelwatchPolicySpec {
    /// Optional pod label selector across all namespaces. When omitted, rules
    /// apply cluster-wide.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<LabelSelector>,
    /// Default deduplication window for rules in this policy (e.g. 60s, 5m, 0).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "dedup_window"
    )]
    pub dedup_window: Option<String>,
    /// Detection and enforcement rules in this policy.
    pub rules: Vec<PolicyRule>,
}

/// Status subresource reported by the elected status-writer agent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct KernelwatchPolicyStatus {
    /// Most recent `.metadata.generation` reconciled by the agent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// Number of active (enabled) rules loaded from this policy.
    #[serde(default)]
    pub rule_count: i32,
    /// Number of rules from this policy currently enforced via BPF LSM.
    #[serde(default)]
    pub enforced_rule_count: i32,
    /// Standard status conditions (Ready, and Invalid when validation fails).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conditions: Vec<PolicyCondition>,
}

/// One status condition on a policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct PolicyCondition {
    /// Condition type: `Ready` or `Invalid`.
    #[serde(rename = "type")]
    pub type_: String,
    /// `True`, `False`, or `Unknown`.
    pub status: String,
    /// Generation this condition reflects.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_generation: Option<i64>,
    /// RFC 3339 timestamp of the last status transition.
    pub last_transition_time: String,
    /// Machine-readable CamelCase reason.
    pub reason: String,
    /// Human-readable explanation.
    pub message: String,
}

fn enrich_crd_json(mut val: Value) -> Value {
    if let Some(versions) = val
        .pointer_mut("/spec/versions")
        .and_then(Value::as_array_mut)
    {
        for ver in versions {
            if let Some(spec) = ver.pointer_mut("/schema/openAPIV3Schema/properties/spec") {
                if let Some(dw) = spec
                    .pointer_mut("/properties/dedupWindow")
                    .and_then(Value::as_object_mut)
                {
                    dw.insert("pattern".into(), json!("^(0|[0-9]+(ms|s|m|h))$"));
                }
                if let Some(rules) = spec
                    .pointer_mut("/properties/rules")
                    .and_then(Value::as_object_mut)
                {
                    rules.insert("minItems".into(), json!(1));
                    rules.insert("maxItems".into(), json!(256));
                    rules.insert("x-kubernetes-list-type".into(), json!("map"));
                    rules.insert("x-kubernetes-list-map-keys".into(), json!(["id"]));
                    if let Some(item) = rules.get_mut("items").and_then(Value::as_object_mut) {
                        item.insert(
                            "x-kubernetes-validations".into(),
                            json!([
                                {
                                    "rule": "self.action == 'alert' || self.type in ['exec', 'open', 'connect']",
                                    "message": "action 'block' or 'kill' is only supported for exec, open, and connect events"
                                }
                            ]),
                        );
                        if let Some(props) =
                            item.get_mut("properties").and_then(Value::as_object_mut)
                        {
                            if let Some(id) = props.get_mut("id").and_then(Value::as_object_mut) {
                                id.insert("minLength".into(), json!(1));
                                id.insert("maxLength".into(), json!(128));
                                id.insert("pattern".into(), json!("^[A-Za-z0-9._-]+$"));
                            }
                            if let Some(dw) =
                                props.get_mut("dedup_window").and_then(Value::as_object_mut)
                            {
                                dw.insert("pattern".into(), json!("^(0|[0-9]+(ms|s|m|h))$"));
                            }
                            if let Some(mitre_item) = props
                                .get_mut("mitre")
                                .and_then(|m| m.get_mut("items"))
                                .and_then(Value::as_object_mut)
                            {
                                mitre_item
                                    .insert("pattern".into(), json!("^T[0-9]{4}(\\.[0-9]{3})?$"));
                            }
                        }
                    }
                }
            }
        }
    }
    val
}

fn render_crd(crd: CustomResourceDefinition) -> String {
    let val = enrich_crd_json(serde_json::to_value(crd).expect("CRD serializes to JSON"));
    let yaml = serde_norway::to_string(&val).expect("CRD serializes to YAML");
    format!("# Code generated by `kernelwatch crds`. DO NOT EDIT.\n{yaml}")
}

/// Returns `(filename, yaml)` for every CRD shipped by kernelwatch.
pub fn crd_yamls() -> [(&'static str, String); 2] {
    [
        (NAMESPACED_CRD_FILE, render_crd(KernelwatchPolicy::crd())),
        (
            CLUSTER_CRD_FILE,
            render_crd(ClusterKernelwatchPolicy::crd()),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn generated_crds_have_validation_and_print_columns() {
        for (name, yaml) in crd_yamls() {
            assert!(
                yaml.contains("x-kubernetes-preserve-unknown-fields: true"),
                "{name} missing preserve-unknown-fields"
            );
            assert!(
                yaml.contains("x-kubernetes-validations:"),
                "{name} missing CEL validations"
            );
            assert!(yaml.contains("name: Rules"), "{name} missing Rules column");
            assert!(
                yaml.contains("name: Enforced"),
                "{name} missing Enforced column"
            );
            assert!(yaml.contains("name: Ready"), "{name} missing Ready column");
        }
    }

    #[test]
    fn checked_in_crds_match_generated() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../deploy/helm/kernelwatch/crds");
        for (name, expected) in crd_yamls() {
            let path = dir.join(name);
            let actual = std::fs::read_to_string(&path).unwrap_or_else(|e| {
                panic!(
                    "missing CRD file {}: {e} (run `cargo run -p kernelwatch -- crds --write`)",
                    path.display()
                )
            });
            assert_eq!(
                actual,
                expected,
                "CRD drift in {}; run `cargo run -p kernelwatch -- crds --write`",
                path.display()
            );
        }
    }
}
