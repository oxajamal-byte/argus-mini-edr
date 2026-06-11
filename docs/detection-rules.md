# Detection Rules

| Rule ID | Rule name | Behavior detected | MITRE mapping | Evidence used | Likely false positives | Tuning ideas |
| --- | --- | --- | --- | --- | --- | --- |
| ARGUS-001 | Suspicious Office Child Process | Office creates PowerShell, cmd, wscript, or mshta | T1204.002, T1059; Execution | User, image, command line, parent image, parent command line, process identifiers | Approved macros, add-ins, and administrative workflows | Allowlist signed or approved automation; raise confidence when paired with encoded commands or external document sources |
| ARGUS-002 | Encoded PowerShell Command | PowerShell uses an encoded-command switch | T1059.001; Execution | User, PowerShell image, command line, parent process, process identifiers | Deployment and administration tools | Allowlist known management tooling; decode commands for analysis; correlate with parent and network activity |
| ARGUS-003 | LSASS Process Access | A process requests access to LSASS | T1003.001; Credential Access | Source image, target image, access mask, user, process identifiers | Security, backup, monitoring, and diagnostic products | Baseline approved source processes and signers; evaluate access masks; increase priority for unusual users or unsigned binaries |
| ARGUS-004 | Ransomware-like File Modification Burst | One process is associated with many file modifications in a short window | T1486; Impact | Process image, command line, modification count, time window, scope, user | Backup, synchronization, indexing, build, and bulk-edit tools | Tune count and time thresholds by workload; exclude approved paths and tools; consider file-extension and rename patterns |

## ARGUS-002 Live Validation

`ARGUS-002 | Encoded PowerShell Command` has been validated against live Sysmon
telemetry. The safe trigger used a harmless encoded PowerShell command whose
only action was printing `ARGUS_SAFE_TEST` to the console.

Argus collected 80 recent events and emitted one alert. The matching evidence
came from a real Sysmon Event ID 1 Process Create record and included `Image`,
`CommandLine`, `ParentImage`, `User`, `ProcessGuid`, and `ProcessId`.

## ARGUS-004 Real Telemetry Design

`ARGUS-004 | Ransomware-like File Modification Burst` processes real Sysmon
Event ID 11 FileCreate telemetry scoped to the Argus `data/sandbox/` path. The
rule maintains a stateful count per `ProcessGuid`, falling back to `Image`, and
alerts when one process reaches the configured threshold within the sliding
time window. The defaults are 20 FileCreate events within 10 seconds.

Alert evidence includes the process image and identifiers, observed count,
window, an example `TargetFilename`, and the sandbox scope. Likely false
positives include build tools, backup tools, synchronization tools, and
installers. The rule remains alert-only and does not terminate processes.

## ARGUS-004 Live Validation

`ARGUS-004 | Ransomware-like File Modification Burst` has been validated with
real Sysmon Event ID 11 FileCreate telemetry scoped to `data/sandbox/`. The
stateful rule detected 20 FileCreate events from one process within a 10-second
window and emitted an `ARGUS-004` alert mapped to MITRE ATT&CK `T1486 | Impact`.

Likely false positives include backup and synchronization tools, installers,
build systems, and approved bulk file-management tools. These workloads should
be baselined and tuned before applying the rule outside the controlled lab
scope.
