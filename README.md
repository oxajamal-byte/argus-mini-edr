# Argus Mini EDR

Argus Mini EDR is a defensive Windows detection project that reads live Sysmon
telemetry, applies Python detection rules, and emits MITRE ATT&CK-mapped alerts.

## What Argus Mini EDR Does

Argus reads recent events from the Windows Sysmon Operational event channel,
parses process and file telemetry into dictionaries, and passes each event
through a small detection engine. Matching rules print analyst-oriented alerts
and append structured JSONL records to `alerts/alerts.jsonl`.

The project supports synthetic demonstrations and live, read-only Sysmon
collection. It does not perform automated response actions.

## Why I Built It

I built Argus to learn how endpoint telemetry becomes an actionable detection:
collection, parsing, stateful correlation, rule evaluation, alert design,
testing, false-positive analysis, and safe live validation.

## Core Features

- Read-only collection from `Microsoft-Windows-Sysmon/Operational`
- Parsing for Sysmon process and file events
- Detection-as-code rules with MITRE ATT&CK mappings
- Stateful file-burst detection across multiple events
- Rich terminal alerts and JSONL alert logging
- Synthetic demos, mocked tests, and safe live trigger validation
- Project-scoped Sysmon configuration for FileCreate telemetry
- Benign file-burst fixture restricted to `data/sandbox/`

## Detection Rules

| Rule | Detection | MITRE ATT&CK | Status |
| --- | --- | --- | --- |
| `ARGUS-001` | Suspicious Office child process | T1204.002, T1059; Execution | Tested with synthetic events |
| `ARGUS-002` | Encoded PowerShell command | T1059.001; Execution | Validated with real Sysmon telemetry |
| `ARGUS-003` | Process access targeting LSASS | T1003.001; Credential Access | Tested with synthetic events |
| `ARGUS-004` | Ransomware-like file modification burst | T1486; Impact | Validated with real Sysmon Event ID 11 telemetry |

See [docs/detection-rules.md](docs/detection-rules.md) for evidence fields,
false-positive considerations, and validation notes.

## Architecture Overview

```text
Windows activity
    -> Sysmon
    -> Windows Event Log
    -> collector.py
    -> event_parser.py
    -> DetectionEngine
    -> rules.py
    -> alert.py
    -> terminal output + alerts/alerts.jsonl
```

The CLI connects the collection, parsing, demonstration, and detection paths.
See [docs/architecture.md](docs/architecture.md) for a component-level
explanation.

## Safe Testing Approach

Live validation uses controlled, benign triggers:

- The `ARGUS-002` trigger runs an encoded PowerShell command that only prints
  text to the console.
- The `ARGUS-004` fixture creates and appends harmless text only within
  `data/sandbox/`.
- The fixture refuses scopes outside `data/sandbox/`.
- The project-local Sysmon configuration limits FileCreate telemetry to the
  Argus sandbox instead of enabling broad system-wide file logging.
- Automated tests use synthetic events, mocks, and pytest temporary paths.

## Demo Commands

Run the test suite:

```powershell
python -m pytest
```

Run the built-in synthetic demo:

```powershell
python -m argus.cli demo
```

Collect and process recent live Sysmon events:

```powershell
python -m argus.cli collect-demo --max-events 150 --alerts-only
```

Run the benign file-burst fixture:

```powershell
python examples/safe_ransomware_fixture.py --files 30 --rounds 3 --scope data/sandbox
```

Apply the optional scoped Sysmon lab configuration manually from an elevated
PowerShell terminal:

```powershell
cd C:\tools\Sysmon
.\Sysmon64.exe -c C:\Path\To\argus-mini-edr\sysmon\argus-sysmon-config.xml
```

See [docs/demo-script.md](docs/demo-script.md) for the complete safe demo flow.

## Validated Results

- The automated test suite passes with 33 tests.
- A benign live baseline produced zero alerts.
- A harmless encoded PowerShell trigger produced one live `ARGUS-002` alert
  from real Sysmon Process Create telemetry.
- The safe file-burst fixture produced one live `ARGUS-004` alert from real
  Sysmon Event ID 11 FileCreate telemetry.
- `ARGUS-004` correlated 20 FileCreate events from one process within a
  10-second window while processing 150 recent events.

## Demo Evidence

### Test Suite

Test suite passing with 33 tests.

![Test suite passing with 33 tests](docs/screenshots/tests-passing.png)

### Live ARGUS-002 Alert

Live `ARGUS-002` encoded PowerShell alert.

![Live ARGUS-002 encoded PowerShell alert](docs/screenshots/argus-002-alert.png)

### Live ARGUS-004 Alert

Live `ARGUS-004` file-burst alert from real Sysmon Event ID 11 telemetry.

![Live ARGUS-004 file-burst alert from real Sysmon Event ID 11 telemetry](docs/screenshots/argus-004-alert.png)

### Project Overview

README project overview.

![README project overview](docs/screenshots/readme-preview.png)

### Architecture And Safe Testing

README architecture and safe testing.

![README architecture and safe testing](docs/screenshots/readme-overview2.png)

### Demo Commands And Validated Results

README demo commands and validated results.

![README demo commands and validated results](docs/screenshots/readme-overview3.png)

### Safety, Tech Stack, And Future Work

README safety boundaries, tech stack, and future work.

![README safety boundaries, tech stack, and future work](docs/screenshots/readme-overview4.png)

## Safety Boundaries

- Alert-only behavior; Argus does not terminate or isolate processes.
- No malware, encryption, persistence, credential access, exfiltration, or
  destructive behavior.
- No deletion or renaming of files by the safe fixture.
- No access to real user files for file-burst testing.
- All fixture activity is restricted to project-owned dummy files under
  `data/sandbox/`.
- Sysmon configuration changes are manual and are never made by Argus code.

## Tech Stack

- Python 3.11
- Sysmon and Windows Event Log
- pywin32 for read-only event collection
- Rich for terminal alert output
- pytest for automated testing
- XML parsing with the Python standard library
- JSONL structured alert logs

## Future Work

- Tune detections against broader benign baselines.
- Add more representative saved Sysmon fixtures.
- Improve configuration portability for different lab paths.
- Add a visual architecture diagram.
- Package a documented GitHub release.

## Disclaimer

Argus Mini EDR is a defensive educational project only. It is not a production
EDR product and should be evaluated in a controlled lab before use on any
system.
