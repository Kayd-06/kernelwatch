# Troubleshooting

Set `RUST_LOG=debug`, or `agent.logLevel=debug` in the chart, for more detail.

## `kernel BTF is required`

`/sys/kernel/btf/vmlinux` is missing or unreadable. The kernel must be built with `CONFIG_DEBUG_INFO_BTF=y`. Check with `ls -l /sys/kernel/btf/vmlinux`. On a cluster, make sure the node's file is mounted into the pod.

## `cannot read tracefs`

Run as root and check that tracefs is mounted: `mount -t tracefs nodev /sys/kernel/tracing`. If your nodes keep it elsewhere, set `security.tracefsPath`.

## `unsupported layout of ...`

The running kernel lays out a tracepoint differently from what the probes expect. Open an issue with `uname -r` and the contents of that tracepoint's `format` file.

## `this binary has no embedded eBPF object`

The binary came from a plain `cargo build` or `cargo bench`. Rebuild with `cargo xtask build`.

## Loading or attaching a probe fails

Check that the process has `CAP_BPF` and `CAP_PERFMON`. If a seccomp profile blocks `bpf` or `perf_event_open`, set `security.seccompProfile=Unconfined`.

## Missing events on some 7.x kernels

Some 7.0 and 7.1 kernels ([Ubuntu bug 2170225](https://bugs.launchpad.net/bugs/2170225)) run syscall BPF probes only on CPUs that have their own perf event. With the usual single event on CPU 0, most events silently disappear.

kernelwatch works around this by opening one perf counter per CPU for every syscall probe. This uses roughly 25 file descriptors per CPU, and the agent raises its soft descriptor limit to the hard limit at startup. If you see `open perf events on CPU N`, check that limit.

## No pod metadata

`Kubernetes unavailable, continuing without pod metadata` means `--kube auto` could not reach a cluster. Use `--kube on` to fail instead. If events show `scope: container` inside a cluster, check that `--node-name` matches the Kubernetes node name and that the service account can list and watch pods.

## An `open` rule never fires

The kernel only forwards watched prefixes. Bound the rule with `equals`, `in` or `prefix` on `filename`, or add `--watch-path`.

## Port already in use

Change `--metrics-addr` or `--ui-addr`, or pass an empty value to disable the listener.

## kind quirks

- **ClusterIP services time out.** Hosts without the `xt_statistic` module cannot run kube-proxy in iptables mode. The e2e and demo scripts switch it to nftables. By hand, set `mode: nftables` in the `kube-proxy` ConfigMap and restart the DaemonSet.
- **`kind load docker-image` fails.** With Docker's containerd image store, pulled multi-arch images can lack layers for other platforms. Import the image with `ctr --namespace=k8s.io images import --digests` on the node instead.
- **The agent cannot reach the API from the host.** Pass `KUBECONFIG` through `sudo` and set `--node-name kind-control-plane`.

## `enforcement unavailable, falling back to alert-only`

Check that `/sys/kernel/security/lsm` contains `bpf`. If not, the kernel needs `CONFIG_BPF_LSM=y` and `bpf` in its `lsm=` boot parameter. If the message names a hook that failed to load, the kernel may be too old for that hook or lack a permission. Enforcement is tested on Linux 6.12 and on the kernels of the GitHub-hosted runners.

## A `block` rule does not block

Run `--validate-rules` to see whether the rule can be enforced. Check that the path in the rule is fully resolved with `readlink -f`, and that `--enforce` or `enforcement.enabled` is set.
