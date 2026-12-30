# Default rules

The built-in set has 22 rules, defined in [default.yaml](https://github.com/Kayd-06/kernelwatch/blob/main/kernelwatch/rules/default.yaml). In the Helm chart, turn rules off with `rules.disabledRules` and add or replace them with `rules.customRules`.

| Rule | Severity | Type | Description | ATT&CK |
| --- | --- | --- | --- | --- |
| `shell-in-container` | medium | exec | Shell started inside a container | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1609](https://attack.mitre.org/techniques/T1609/) |
| `read-shadow` | high | open | Password hash file opened in a container, or by a generic file tool on the host | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) |
| `service-account-token-read` | high | open | Kubernetes service account token opened by a shell or common tool | [T1528](https://attack.mitre.org/techniques/T1528/), [T1552.007](https://attack.mitre.org/techniques/T1552/007/) |
| `write-below-etc` | medium | open | File below /etc opened for writing inside a container | [T1565.001](https://attack.mitre.org/techniques/T1565/001/) |
| `package-manager-in-container` | medium | exec | Package manager run inside a container | [T1072](https://attack.mitre.org/techniques/T1072/) |
| `crypto-mining-port` | high | connect | Outbound connection to a port commonly used by crypto-mining pools | [T1496](https://attack.mitre.org/techniques/T1496/) |
| `api-server-access-from-pod` | high | connect | kubectl, curl or wget in a pod connected to a Kubernetes API server port | [T1613](https://attack.mitre.org/techniques/T1613/) |
| `shell-outbound-connection` | medium | connect | Shell process opened an outbound TCP connection, a possible reverse shell | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1071](https://attack.mitre.org/techniques/T1071/) |
| `netcat-in-container` | high | exec | Netcat or socat started inside a container | [T1095](https://attack.mitre.org/techniques/T1095/) |
| `namespace-escape-tool` | critical | exec | nsenter, chroot or unshare executed inside a container | [T1611](https://attack.mitre.org/techniques/T1611/) |
| `cloud-metadata-access` | medium | connect | Container connected to the cloud instance metadata service | [T1552.005](https://attack.mitre.org/techniques/T1552/005/) |
| `exec-from-tmp` | medium | exec | Binary executed from a world-writable temporary directory in a container | [T1105](https://attack.mitre.org/techniques/T1105/) |
| `reverse-shell` | critical | exec | Command line matches a known reverse shell pattern | [T1059.004](https://attack.mitre.org/techniques/T1059/004/), [T1071](https://attack.mitre.org/techniques/T1071/) |
| `download-pipe-to-shell` | high | exec | Downloaded content piped straight into a shell | [T1105](https://attack.mitre.org/techniques/T1105/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| `base64-payload-exec` | high | exec | Base64-decoded content executed by a shell | [T1027](https://attack.mitre.org/techniques/T1027/), [T1140](https://attack.mitre.org/techniques/T1140/), [T1059.004](https://attack.mitre.org/techniques/T1059/004/) |
| `container-setuid-root` | high | cred | Container process changed from a non-root user to root | [T1548.001](https://attack.mitre.org/techniques/T1548/001/), [T1068](https://attack.mitre.org/techniques/T1068/) |
| `ptrace-in-container` | high | ptrace | Container process tried to attach to another process with ptrace | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) |
| `kernel-module-load` | high | module | Kernel module load from a container or from an unexpected host process | [T1547.006](https://attack.mitre.org/techniques/T1547/006/), [T1014](https://attack.mitre.org/techniques/T1014/) |
| `fileless-exec` | critical | exec | Program executed from an anonymous memory file or a deleted file | [T1620](https://attack.mitre.org/techniques/T1620/), [T1027.011](https://attack.mitre.org/techniques/T1027/011/) |
| `chmod-setuid` | high | exec | chmod used to set the setuid or setgid bit inside a container | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) |
| `setuid-bit-set` | high | chmod | setuid or setgid bit set through a chmod-family syscall inside a container | [T1548.001](https://attack.mitre.org/techniques/T1548/001/) |
| `container-setns` | high | setns | Container process joined a namespace with setns | [T1611](https://attack.mitre.org/techniques/T1611/) |

[`examples/replay/probes.ndjson`](https://github.com/Kayd-06/kernelwatch/blob/main/examples/replay/probes.ndjson) exercises the newer rules.

These rules are starting points. Most rely on the process name, which an attacker can change, and `shell-in-container` also fires for legitimate `kubectl exec` sessions and entrypoint scripts.

Detections that need probes kernelwatch does not have yet: direct `setns` calls, `process_vm_writev`, direct `chmod` syscalls, and log clearing through `unlink` or `truncate`.

## MITRE ATT&CK coverage

Each row is an Enterprise tactic. A technique that belongs to several tactics appears under each. Coverage means at least one rule targets some behavior in that technique, not that the technique is fully covered. Tactics follow the ATT&CK layout before v19.

| Tactic | Rules | Techniques |
| --- | ---: | --- |
| Reconnaissance | 0 | None |
| Resource Development | 0 | None |
| Initial Access | 0 | None |
| Execution | 6 | [T1059.004](https://attack.mitre.org/techniques/T1059/004/) Command and Scripting Interpreter: Unix Shell (`shell-in-container`, `shell-outbound-connection`, `reverse-shell`, `download-pipe-to-shell`, `base64-payload-exec`)<br>[T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools (`package-manager-in-container`)<br>[T1609](https://attack.mitre.org/techniques/T1609/) Container Administration Command (`shell-in-container`) |
| Persistence | 1 | [T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions (`kernel-module-load`) |
| Privilege Escalation | 5 | [T1055.008](https://attack.mitre.org/techniques/T1055/008/) Process Injection: Ptrace System Calls (`ptrace-in-container`)<br>[T1068](https://attack.mitre.org/techniques/T1068/) Exploitation for Privilege Escalation (`container-setuid-root`)<br>[T1547.006](https://attack.mitre.org/techniques/T1547/006/) Boot or Logon Autostart Execution: Kernel Modules and Extensions (`kernel-module-load`)<br>[T1548.001](https://attack.mitre.org/techniques/T1548/001/) Abuse Elevation Control Mechanism: Setuid and Setgid (`container-setuid-root`, `chmod-setuid`)<br>[T1611](https://attack.mitre.org/techniques/T1611/) Escape to Host (`namespace-escape-tool`, `container-setns`) |
| Defense Evasion | 6 | [T1014](https://attack.mitre.org/techniques/T1014/) Rootkit (`kernel-module-load`)<br>[T1027](https://attack.mitre.org/techniques/T1027/) Obfuscated Files or Information (`base64-payload-exec`)<br>[T1027.011](https://attack.mitre.org/techniques/T1027/011/) Fileless Storage (`fileless-exec`)<br>[T1055.008](https://attack.mitre.org/techniques/T1055/008/) Process Injection: Ptrace System Calls (`ptrace-in-container`)<br>[T1140](https://attack.mitre.org/techniques/T1140/) Deobfuscate/Decode Files or Information (`base64-payload-exec`)<br>[T1548.001](https://attack.mitre.org/techniques/T1548/001/) Abuse Elevation Control Mechanism: Setuid and Setgid (`container-setuid-root`, `chmod-setuid`)<br>[T1620](https://attack.mitre.org/techniques/T1620/) Reflective Code Loading (`fileless-exec`) |
| Credential Access | 3 | [T1003.008](https://attack.mitre.org/techniques/T1003/008/) OS Credential Dumping: /etc/passwd and /etc/shadow (`read-shadow`)<br>[T1528](https://attack.mitre.org/techniques/T1528/) Steal Application Access Token (`service-account-token-read`)<br>[T1552.005](https://attack.mitre.org/techniques/T1552/005/) Unsecured Credentials: Cloud Instance Metadata API (`cloud-metadata-access`)<br>[T1552.007](https://attack.mitre.org/techniques/T1552/007/) Unsecured Credentials: Container API (`service-account-token-read`) |
| Discovery | 1 | [T1613](https://attack.mitre.org/techniques/T1613/) Container and Resource Discovery (`api-server-access-from-pod`) |
| Lateral Movement | 1 | [T1072](https://attack.mitre.org/techniques/T1072/) Software Deployment Tools (`package-manager-in-container`) |
| Collection | 0 | None |
| Command and Control | 5 | [T1071](https://attack.mitre.org/techniques/T1071/) Application Layer Protocol (`shell-outbound-connection`, `reverse-shell`)<br>[T1095](https://attack.mitre.org/techniques/T1095/) Non-Application Layer Protocol (`netcat-in-container`)<br>[T1105](https://attack.mitre.org/techniques/T1105/) Ingress Tool Transfer (`exec-from-tmp`, `download-pipe-to-shell`) |
| Exfiltration | 0 | None |
| Impact | 2 | [T1496](https://attack.mitre.org/techniques/T1496/) Resource Hijacking (`crypto-mining-port`)<br>[T1565.001](https://attack.mitre.org/techniques/T1565/001/) Data Manipulation: Stored Data Manipulation (`write-below-etc`) |
