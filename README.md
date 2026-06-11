# Argus Mini EDR

Argus Mini EDR is a defensive Windows behavioral detection project written in
Python. Its goal is to normalize Sysmon and Windows Event Log telemetry, run
detection-as-code rules, emit structured alerts, and map findings to MITRE
ATT&CK techniques.

## Current Status

Argus supports synthetic demonstrations and read-only collection from an
existing Sysmon installation. Real Sysmon telemetry collection has been
validated against the `Microsoft-Windows-Sysmon/Operational` channel.

A benign baseline run collected normal process activity and produced no alerts,
which is the expected result for events that do not match the current detection
rules. Real encoded PowerShell detection has also been validated from live
Sysmon telemetry: a harmless safe trigger produced `ARGUS-002 | Encoded
PowerShell Command`.

Live file-burst detection has been validated from real Sysmon Event ID 11
FileCreate telemetry. The benign safe fixture operated only inside
`data/sandbox/` and produced the expected `ARGUS-004 | Ransomware-like File
Modification Burst` alert.

The next step is final project polish, including screenshots, an architecture
diagram, and a GitHub release.

The starter demo uses only built-in fake event dictionaries. It does not connect
to real Sysmon, inspect user files, or take response actions. Future test
fixtures must operate only on dummy files inside `data/sandbox/`.

Behavioral rules require careful false-positive tuning. A process relationship
or command-line flag can be suspicious without being malicious, so detections
should be validated against expected activity before response automation is
introduced.

## Demo

```powershell
python -m argus.cli demo
```

Alerts are printed with Rich and appended to `alerts/alerts.jsonl`.

## Sysmon Parser Demo

Parse and display a synthetic Sysmon XML event without connecting to Sysmon or
Windows Event Log:

```powershell
python -m argus.cli parse-demo
```

## Read-only Collector

The collector reads recent events from the existing Sysmon Operational channel
if Sysmon is installed and the current user has access. It does not install or
configure Sysmon, change Windows settings, or take response actions.

```powershell
python -m argus.cli collect-demo
python -m argus.cli collect-demo --max-events 30
python -m argus.cli collect-demo --max-events 30 --alerts-only
```

By default, collected events and any alerts are printed. Use `--alerts-only` to
hide routine event output while still processing every collected event through
the detection engine.

## Safe File-Burst Fixture

The benign file-burst fixture creates its own dummy text files and appends
harmless text only inside `data/sandbox/`. It does not encrypt, delete, or
rename files. The fixture refuses any scope that resolves outside the project
sandbox and is intended to validate file-burst detection safely.

```powershell
python examples/safe_ransomware_fixture.py --files 30 --rounds 3 --scope data/sandbox
```

## Optional Sysmon Lab Configuration for File-Burst Testing

The project-local lab configuration keeps Process Create telemetry enabled and
enables Sysmon Event ID 11 FileCreate telemetry only for the Argus
`data/sandbox/` path. It avoids broad file logging across the system and is
intended for real telemetry validation of `ARGUS-004`.

Applying the configuration is a manual Windows administration action. Argus
does not update Sysmon configuration or Windows settings from code.

```powershell
cd C:\tools\Sysmon
.\Sysmon64.exe -c C:\Users\Owner\Documents\Projects\argus-mini-edr\sysmon\argus-sysmon-config.xml
```

## Testing

The test suite uses only synthetic events and pytest-managed temporary
directories. It does not require Sysmon or write to the real alert log.

```powershell
python -m pytest
```
