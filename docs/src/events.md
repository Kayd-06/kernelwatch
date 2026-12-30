# Event schema

Captured from a pod in a kind cluster, pretty-printed:

```json
{
  "time": "2026-12-29T13:12:57.957059Z",
  "type": "connect",
  "dst_ip": "10.96.0.1",
  "dst_port": 443,
  "process": {
    "pid": 1884033,
    "tid": 1884033,
    "ppid": 1884022,
    "uid": 100,
    "gid": 101,
    "comm": "curl"
  },
  "workload": {
    "scope": "pod",
    "cgroup_id": 56121,
    "cgroup_path": "/docker/9d3413bc99bf95e077154066c738e3ceb9d6ee2d0177eb68099061b52f108219/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-poda14862cd_2bf5_4a22_ba87_f3e8b1aafd92.slice/cri-containerd-b3edf28cc34b59a3444b86c2d0997ced82ba5d9d649950ba2cd8e2d4bf174cab.scope",
    "container_id": "b3edf28cc34b59a3444b86c2d0997ced82ba5d9d649950ba2cd8e2d4bf174cab",
    "pod_uid": "a14862cd-2bf5-4a22-ba87-f3e8b1aafd92",
    "namespace": "shop",
    "pod": "checkout",
    "container": "checkout"
  }
}
```

| Field | Description |
| --- | --- |
| `time` | RFC 3339 UTC timestamp |
| `type` | `exec`, `connect`, `open`, `cred`, `ptrace`, `module`, `memfd`, `chmod` or `setns` |
| `filename` | `exec` and `open`: path, truncated at 255 bytes |
| `args` | `exec`: up to 16 arguments within 1024 bytes, including `argv[0]`. Omitted when empty, as in older recordings |
| `args_truncated` | `exec`: `true` when arguments were cut off. Omitted otherwise |
| `unlinked_exe` | `exec`: name of the executed file when it has no link on disk, such as `memfd:payload` |
| `dst_ip`, `dst_port` | `connect`: destination address and port |
| `dfd`, `flags` | `open`: directory fd and open flags |
| `syscall`, `old_*`, `new_*`, `to_root` | `cred`: the call, before and after values of `uid`, `euid`, `gid`, `egid` and `caps` (effective set, hex), and whether a non-root uid became 0 |
| `request`, `target_pid`, `target_comm`, `success` | `ptrace`: `attach` or `seize` and the target. `target_comm` is omitted if the target is gone |
| `module`, `taints`, `success` | `module`: module name (empty on failure) and taint flags |
| `name`, `flags`, `fd` | `memfd`: requested name and flags, and the new fd or a negative errno |
| `syscall`, `filename`, `fd`, `mode`, `setuid`, `setgid` | `chmod`: the call (`chmod`, `fchmod`, `fchmodat` or `fchmodat2`), the path (empty for `fchmod`), the fd (`fchmod`) or directory fd, the requested mode in octal, and which of the setuid and setgid bits it sets |
| `fd`, `flags`, `namespaces`, `success`, `errno` | `setns`: the namespace fd, the requested namespace type flags, their names (`any` when flags is 0), whether the call succeeded, and the negative errno of a failed call |
| `process.pid`, `tid`, `ppid` | Process, thread and parent ids in the agent's PID namespace |
| `process.uid`, `gid` | Real user and group ids |
| `process.comm` | Task name, up to 15 bytes |
| `workload.scope` | `host`, `container` or `pod` |
| `workload.cgroup_id` | cgroup v2 id |
| `workload.cgroup_path`, `container_id`, `pod_uid` | Present when known |
| `workload.namespace`, `pod`, `container` | Present for `pod` scope. `container` is omitted until the API reports its id |

## Fields by type

These examples come from [probes.ndjson](https://github.com/Kayd-06/kernelwatch/blob/main/examples/replay/probes.ndjson), with `time`, `process` and `workload` left out.

```json
{"type":"exec","filename":"/proc/self/fd/3","args":["kworker/0:1"],"unlinked_exe":"memfd:stage2"}
{"type":"cred","syscall":"setresuid","old_uid":1000,"new_uid":0,"old_euid":1000,"new_euid":0,"old_gid":1000,"new_gid":1000,"old_egid":1000,"new_egid":1000,"old_caps":"0x0","new_caps":"0xa80425fb","to_root":true}
{"type":"ptrace","request":"attach","target_pid":4242,"target_comm":"frontend","success":true}
{"type":"module","module":"diamorphine","taints":4096,"success":true}
{"type":"memfd","name":"stage2","flags":1,"fd":3}
{"type":"chmod","syscall":"fchmodat","filename":"/tmp/.sh","fd":-100,"mode":"04755","setuid":true,"setgid":false}
{"type":"setns","fd":5,"flags":1073741824,"namespaces":["net"],"success":true}
```

- Invalid UTF-8 in names, paths and arguments is replaced with U+FFFD.
- `unlinked_exe`, `module` and the `memfd` `name` are truncated at 63 bytes.
- `syscall` is one of `execve`, `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid` or `capset`. `execve` also covers `execveat`.
- `to_root` is true when the real or effective uid changed from non-zero to 0.
- A failed module load has an empty `module` and `taints` of 0. `EEXIST` failures are not reported.

## Default watched paths

Unless `--watch-path` is given, `open` events are captured for these prefixes plus those needed by the active rules:

```text
/etc/shadow
/etc/gshadow
/etc/sudoers
/etc/ssh/ssh_host_
/root/.ssh/
/var/run/secrets/kubernetes.io/serviceaccount/
/run/secrets/kubernetes.io/serviceaccount/
/etc/kubernetes/
/var/lib/kubelet/
```

## Enforced events

Events attached to an [enforced alert](enforcement.md#alerts) come from the LSM hooks. `filename` is the resolved path, `dfd` is `-100`, and `exec` events carry no arguments.

## chmod events

A `chmod` event is emitted when `chmod` (x86_64 only; arm64 has no such syscall), `fchmod`, `fchmodat` or `fchmodat2` (Linux 6.6 and later) succeeds and the requested mode has `S_ISUID` or `S_ISGID` set. Ordinary permission changes, and calls that fail, produce no event. The event reports the requested mode, so a call that sets a bit that was already set is reported too.

`fchmod` names its target by file descriptor, which the probe does not resolve to a path, so its `filename` is empty and `fd` is the file descriptor. Paths are recorded as the caller passed them and are not resolved against the directory fd.

## setns events

A `setns` event is emitted for every `setns` call, successful or not. `flags` is the namespace type passed to the call, and `namespaces` lists the matching types: `mnt`, `cgroup`, `uts`, `ipc`, `user`, `pid`, `net` and `time`, or `any` when the flags are 0 and the type comes from the fd. Failed calls carry `success: false` and the negative `errno`.

Unlike `namespace-escape-tool`, which matches the process name of `nsenter`, `chroot` or `unshare`, the `container-setns` rule sees the syscall itself, so renaming the tool does not hide it. Container runtimes join namespaces with `setns` while starting containers, so processes whose name starts with `runc`, `containerd`, `crio` or `crun` are excepted.

## Argument redaction

`--redact-args` replaces secret values in captured command-line arguments with `[REDACTED]`. It is off by default. It covers:

- `--password`, `--passwd`, `--pass`, `--token`, `--secret`, `--api-key`, `--api_key` and `--apikey`, both as `--flag=value` and as `--flag value`. Flag names are matched case-insensitively.
- `KEY=value` arguments whose key is, or contains as a `_` or `-` separated word, `password`, `passwd`, `token`, `secret` or `apikey`, or contains `api_key` or `api-key`, such as `DB_PASSWORD=...` or `GITHUB_TOKEN=...`.

```json
{"type":"exec","filename":"/usr/bin/mysql","args":["mysql","--password=[REDACTED]","--token","[REDACTED]"]}
```

Redaction happens after detection, so rules still match the original arguments. It applies to NDJSON on stdout, alerts, webhooks, the dashboard and API, and to `kernelwatch tui --replay FILE --redact-args`. A TUI connected to a running agent shows whatever that agent emits.

`--record` writes raw events before redaction, so recordings keep the original arguments. Protect recording files, and pass `--redact-args` when replaying them if the output will be shared. Redaction is best effort: a secret passed in a form that is not listed, such as a bare positional argument or inside a shell command string, is not hidden, and a secret beyond the 16 arguments or 1024 bytes that are captured is never recorded.
