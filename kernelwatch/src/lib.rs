//! Userspace half of kernelwatch: decodes kernel events, attributes them to
//! containers and pods, and writes NDJSON.

pub mod api;
pub mod btf;
pub mod cgroup;
pub mod crd;
pub mod enforce;
pub mod engine;
pub mod event;
pub mod filter;
pub mod kube;
pub mod metrics;
pub mod pipeline;
pub mod policy;
pub mod probe;
pub mod procfs;
pub mod redact;
pub mod replay;
pub mod rules;
pub mod tui;
pub mod webhook;
