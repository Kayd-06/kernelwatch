# Enforcement

By default kernelwatch only observes. With enforcement turned on, rules can deny file opens, executions and connections inside the kernel through BPF LSM hooks.

## Turn it on

```sh
cat /sys/kernel/security/lsm   # must contain "bpf"

# See what would happen first.
sudo kernelwatch --rules policy.yaml --enforce-dry-run
sudo kernelwatch --rules policy.yaml --enforce
```

With Helm:

```yaml
enforcement:
  enabled: true    # default false
  dryRun: false    # true logs "would block" and denies nothing; implies enabled
```

| Flag | Meaning |
| --- | --- |
| `--enforce` | Apply `block` and `kill` actions. Off by default |
| `--enforce-dry-run` | Evaluate in the kernel and report `would block` or `would kill` without acting. Takes precedence over `--enforce`. `--dry-run` is an alias |
| `--lsm-list FILE` | File listing active security modules. Default `/sys/kernel/security/lsm` |

None of the built-in rules enforce anything. Enforcement cannot be combined with `--output events`.

## Actions

Add `action` to a rule:

| `action` | Effect |
| --- | --- |
| `alert` | Report only. This is the default |
| `block` | The hook returns `-EPERM`, so the call fails with "Operation not permitted" |
| `kill` | The hook sends `SIGKILL` with `bpf_send_signal` and also returns `-EPERM` |

```yaml
rules:
  - id: block-token-read
    description: Service account token opened in the shop namespace
    severity: high
    type: open
    action: block
    match:
      all:
        - {field: namespace, equals: shop}
        - {field: filename, prefix: /run/secrets/kubernetes.io/}
    except: {field: pod, glob: "operator-*"}
```

## Hooks

| Rule type | LSM hook | What is matched |
| --- | --- | --- |
| `open` | `file_open` | The resolved path from `bpf_d_path` |
| `exec` | `bprm_check_security` | The resolved path of the file being executed |
| `connect` | `socket_connect` | Destination address and port of any IPv4 or IPv6 socket, including UDP |

Connect matching follows what the kernel does with the address: IPv4-mapped IPv6 addresses count as IPv4, a TCP connect that claims `AF_UNSPEC` counts as IPv4, and `0.0.0.0` and `::` also match rules for loopback. The alert shows the address as given.

Because the path is resolved by the kernel, relative paths, `..` segments and symlinks lead to the same decision. The hook sits below the syscall layer, so it also sees `openat2`. Write rules with the resolved path: `/usr/bin/nc` rather than `/bin/nc` on systems where `/bin` is a symlink, and `/run/secrets/...` rather than `/var/run/secrets/...`.

## What the kernel can evaluate

An enforceable rule is one target condition, or an `all` of target and workload conditions.

| Part | Allowed |
| --- | --- |
| `filename` (`open`, `exec`) | `equals`, `in`, `prefix`. Required. Absolute paths of at most 128 bytes |
| `dst_ip` (`connect`) | `equals`, `in`, `cidr` |
| `dst_port` (`connect`) | `equals`, `in` |
| Workload: `scope`, `namespace`, `pod`, `container`, `cgroup_path` | Any operator and any combination, including `except` |

A `connect` rule needs `dst_ip`, `dst_port` or both. Each target field may appear once. Each hook holds 32 entries, where every path and every address and port combination is one entry.

Any other `block` or `kill` rule, such as one using `comm`, `args`, `regex` or another event type, stays alert-only. The agent logs `cannot enforce, keeping alert-only` with the reason, and `--validate-rules` prints the same warning.

## How it works

```mermaid
flowchart LR
  R[Rules] --> C[Compile policy]
  C -->|path and CIDR tries, port map| K[LSM hooks]
  C -->|entries per cgroup| K
  K -->|EPERM or SIGKILL| P[Process]
  K -->|decision| A[Alert]
```

Each entry owns one bit. A decision is the intersection of the bits that apply to the caller's cgroup and the bits that match the target. Workload conditions are evaluated in userspace for every cgroup and stored in a map. If several entries match, `kill` wins over `block`, and otherwise the rule with the lowest id is reported.

## Alerts

Every alert has two fields:

| `action` | `blocked` | Meaning |
| --- | --- | --- |
| `alert` | `false` | Observed only |
| `block` | `true` | Denied |
| `kill` | `true` | Denied and the process was killed |
| `would_block`, `would_kill` | `false` | Dry run |

The dashboard and the terminal UI mark these alerts, and Slack messages include the action. Deduplication applies to the alerts, but every matching call is still denied. `kernelwatch_enforcement_decisions_total` counts them all.

In an enforced alert, `filename` is the resolved path cut to 255 bytes, `dfd` is always `-100`, and `exec` events have no `args` and carry the caller's `comm`, because the new program has not started.

## Fallback

If `bpf` is missing from the LSM list, a hook fails to load, or the hooks attach but do not run, the agent logs `enforcement unavailable, falling back to alert-only`, sets `kernelwatch_enforcement_state{state="unavailable"}` to 1 and keeps running. When the list cannot be read, as inside some containers, the agent relies on that self-test. To enable BPF LSM, add `bpf` to the `lsm=` kernel boot parameter, keeping the modules already in use.

## Safety

- The agent itself and PID 1 are never affected.
- With `--containers-only`, which the Helm chart sets by default, enforcement applies only inside containers. Without it, a rule with no workload condition applies to the whole host.
- Stopping the agent removes all enforcement.
- The chart adds `CAP_KILL` and a read-only mount of `/sys/kernel/security` only while enforcement is on.

## Try it without root

```sh
kernelwatch --replay examples/replay/sample.ndjson --rules examples/enforce/rules.yaml --enforce
kernelwatch tui --replay examples/replay/sample.ndjson --rules examples/enforce/rules.yaml --enforce
```

Replay models the kernel decision on the recorded paths, which are not resolved.

## Limitations

- Rules with workload conditions, and all rules under `--containers-only`, reach a new container only after the agent has seen its cgroup. That happens on the container's first traced event or within 2 seconds. Rules on `namespace`, `pod` or `container` also wait for pod metadata.
- Reloading rules pauses enforcement briefly while the tables are replaced.
- Paths are matched as text. A hard link or bind mount at another path is not covered. An open that is already done is unaffected.
- Executing a file also opens it, so an `open` rule denies execution of that file too.
- For scripts, `bprm_check_security` checks both the script and its interpreter.
- `connect` rules do not cover datagrams sent with `sendto` on an unconnected socket.
- If a path cannot be resolved because it does not fit in 4096 bytes, the call is denied for any cgroup that has entries on that hook.
- Enforced decisions are not written by `--record`.
- Up to 16384 cgroups can be in scope.
