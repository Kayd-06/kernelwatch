# Rule language

Every event is checked against the rules for its type. `--rules FILE` replaces the built-in set, and `--rules FILE --validate-rules` checks a file without starting the agent.

```yaml
dedup_window: 60s
rules:
  - id: curl-outside-cluster
    description: curl in a pod connected outside the cluster network
    severity: medium
    type: connect
    mitre: [T1105]
    dedup_window: 5m
    match:
      all:
        - {field: scope, equals: pod}
        - {field: comm, in: [curl, wget]}
        - {not: {field: dst_ip, cidr: [10.0.0.0/8, 172.16.0.0/12]}}
    except:
      any:
        - {field: namespace, equals: monitoring}
        - {field: pod, glob: "healthcheck-*"}
```

## Rule keys

| Key | Required | Meaning |
| --- | --- | --- |
| `id` | yes | Unique. Letters, digits, `-`, `_` and `.` |
| `description` | yes | Text shown in alerts |
| `severity` | yes | `low`, `medium`, `high` or `critical` |
| `type` | yes | `exec`, `open`, `connect`, `cred`, `ptrace`, `module`, `memfd`, `chmod` or `setns` |
| `match` | yes | Condition that triggers the rule |
| `action` | no | `alert` (default), `block` or `kill`. See [Enforcement](enforcement.md) |
| `except` | no | Condition that suppresses the rule |
| `mitre` | no | List of ATT&CK ids such as `T1059` or `T1059.004` |
| `enabled` | no | Default `true` |
| `dedup_window` | no | Overrides the file-level `dedup_window`, which defaults to `60s` |

Durations use `ms`, `s`, `m` or `h`. `0` disables deduplication. Unknown keys are rejected.

## Fields

| Type | Fields |
| --- | --- |
| all | `comm`, `parent_comm`, `uid`, `namespace`, `pod`, `container`, `scope` (`host`, `container`, `pod`), `cgroup_path` |
| `exec` | `filename`, `args`, `cmdline`, `args_truncated` (bool), `unlinked_exe` |
| `open` | `filename`, `access` (`read` or `write`) |
| `connect` | `dst_ip`, `dst_port` |
| `cred` | `syscall`, `old_uid`, `new_uid`, `old_euid`, `new_euid`, `old_gid`, `new_gid`, `old_egid`, `new_egid`, `to_root` (bool), `caps_gained` (bool) |
| `ptrace` | `request` (`attach` or `seize`), `target_pid`, `target_comm`, `success` (bool) |
| `module` | `module`, `success` (bool) |
| `memfd` | `name` |
| `chmod` | `syscall`, `filename`, `mode`, `setuid`, `setgid` |
| `setns` | `namespaces` (list), `success` |

- `args` matches when any single argument matches. `cmdline` is all arguments joined by spaces.
- `access` is `write` for `O_WRONLY`, `O_RDWR`, `O_CREAT` or `O_TRUNC`.
- `caps_gained` is true when the effective set gained any capability.
- `parent_comm` comes from processes the agent has already seen. In live mode it also checks `/proc`.
- IPv4-mapped IPv6 addresses are compared as IPv4.

## Operators

Each condition has one `field` and exactly one operator.

| Operator | Applies to | Meaning | Example |
| --- | --- | --- | --- |
| `equals` | all | Exact match | `{field: comm, equals: bash}` |
| `in` | string, integer, IP | Matches any value in a list | `{field: dst_port, in: [22, 23]}` |
| `prefix` | string | Starts with | `{field: filename, prefix: /srv/secrets/}` |
| `suffix` | string | Ends with | `{field: filename, suffix: .sh}` |
| `contains` | string | Contains the substring | `{field: cmdline, contains: '--insecure'}` |
| `glob` | string | Glob pattern | `{field: pod, glob: 'web-*'}` |
| `regex` | string | Rust regular expression, unanchored | `{field: cmdline, regex: 'chmod\s+[0-7]*777'}` |
| `cidr` | IP | Address inside a network | `{field: dst_ip, cidr: 10.0.0.0/8}` |

- `prefix`, `suffix`, `contains`, `glob`, `regex` and `cidr` take one value or a list, and match if any value does.
- Boolean fields take only `equals`, as in `{field: to_root, equals: true}`.
- String operators also work on `args`.
- Regexes are compiled when rules load, run in linear time, and are limited to 1024 bytes of pattern and 1 MiB compiled.

### Shorthand for arguments

| Shorthand | Same as | Example |
| --- | --- | --- |
| `args_contains` | `{field: args, contains: ...}` | `{args_contains: /etc/shadow}` |
| `args_glob` | `{field: args, glob: ...}` | `{args_glob: '--token=*'}` |
| `args_regex` | `{field: args, regex: ...}` | `{args_regex: '^-?-pass(word)?'}` |

## Combining conditions

`all` and `any` take a non-empty list. `not` takes one condition. Nesting is limited to 16 levels.

A missing field never matches, so `not` around a missing field is true.

## Behavior

- **Deduplication.** Repeats with the same rule, cgroup, process name and target inside the window are suppressed. For `exec` the target is `filename`. The next alert reports the count in `suppressed`.
- **Reload.** The agent rereads `--rules` on `SIGHUP` and checks the file every 2 seconds. An invalid file is logged and the previous rules stay active.
- **Kernel filter.** Unless `--watch-path` is given, prefixes from `open` rules are added to the kernel filter. Only `equals`, `in` and `prefix` on `filename` provide a prefix. Other `open` rules see only paths that are already watched.
