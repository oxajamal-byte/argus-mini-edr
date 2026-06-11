# Build Log

## Starter Scaffold

**What was built:** A Python detection engine, four detection-as-code rules, a
structured alert model, a safe synthetic-event CLI demo, Rich terminal output,
and JSONL alert logging.

**Why it matters:** The scaffold separates telemetry, detections, and alerts so
each layer can be tested and explained before real endpoint collection is added.

**How it was tested:** The demo was run with four fake events. Three suspicious
events produced four alerts because the Office-to-PowerShell event matched both
the Office child-process and encoded PowerShell rules. A benign Notepad event
did not alert.

**Next step:** Improve alert context and documentation before adding a real
Sysmon collector.

## Alert-Quality Upgrade

**What changed:** Alerts now include confidence, ATT&CK tactic, analyst context,
key evidence, recommended triage, false-positive notes, and explicit action
taken. Demo events now resemble Sysmon records, and terminal output presents
each alert as a compact analyst-oriented report.

**Why it matters:** A detection is useful only when an analyst can understand
what happened, why it needs review, and how to investigate it. False-positive
context also makes later rule tuning more disciplined.

**How it was tested:** Demo mode and Python compilation were run locally. The
terminal output and appended JSONL records were checked for the expanded alert
fields.

**Next step:** Add a parser that converts representative saved Sysmon event
samples into a stable normalized event schema, without connecting to live
telemetry yet.

## Detection Test Suite

**What was added:** A pytest suite now covers positive and negative cases for
all four detection rules, engine alert processing, temporary JSONL logging, and
the professional alert dictionary contract.

**Why it matters:** Security detections need repeatable tests to prevent rule
changes from silently increasing false negatives, introducing false positives,
or removing evidence that analysts depend on. Tests also make later parser and
collector changes safer.

**How to run it:**

```powershell
python -m pytest
```

The suite uses synthetic events only. Any generated alert log is written under
pytest's temporary directory rather than the project's real `alerts/` folder.

**Next step:** Add representative saved Sysmon event fixtures and parser tests
before connecting the collector to live Windows Event Log telemetry.

## Sysmon XML Parser

**What was added:** `event_parser.py` now parses one Sysmon XML event into a
clean dictionary containing supported system metadata and named event fields.
The parser is namespace-tolerant, converts numeric event IDs to integers, and
omits missing or empty fields without failing.

**Why it matters:** Detection rules need a stable event representation that is
independent of the original XML structure. A tested parser creates that boundary
and keeps collection concerns separate from detection logic.

**How it was tested:** Pytest cases cover synthetic Process Create and Process
Access XML records, field extraction, integer Event ID conversion, and missing
fields. The `parse-demo` CLI mode provides a readable manual demonstration.

**Next step:** Implement a read-only Windows Event Log collector that passes
retrieved Sysmon XML records through the parser without changing Sysmon
configuration.

## Read-only Windows Event Log Collector

**What was added:** `collector.py` can check for the Sysmon Operational channel,
query recent events in reverse chronological order, render each event as XML,
parse it, and pass normalized dictionaries to the detection engine through the
`collect-demo` command.

**Why it matters:** Read-only collection allows detection logic to be validated
against endpoint telemetry while preserving a clear safety boundary. The
collector does not install or configure Sysmon, change Windows settings, or
perform response actions.

**How it was tested:** The Windows Event Log API boundary was mocked in pytest.
Tests cover a missing channel, parsed mocked XML, event-handle cleanup, and the
CLI collection path without requiring Sysmon or reading the real event log.

**Next step:** Install Sysmon manually in a controlled lab and validate the
read-only collector against real events before expanding collection scope.

## Pywin32 Event Handle Compatibility Fix

**What broke:** The collector queried the Sysmon channel successfully but
crashed during cleanup because the installed `win32evtlog` module did not expose
`EvtClose`.

**Why it broke:** Pywin32 Event Log API availability varies across installed
versions and builds. The collector assumed that explicit handle cleanup was
always exposed by the module.

**How it was fixed:** All cleanup now goes through `safe_evt_close`, which closes
a non-null handle only when the installed module provides `EvtClose`. Mocked
tests exercise channel checks and event reads with `EvtClose` absent.

**Why it matters:** Defensive tools need graceful platform and library handling
so telemetry collection failures remain visible and controlled instead of
interrupting monitoring workflows.

## Real Sysmon Collection Validation

**What was validated:** Sysmon was installed manually, and the `Sysmon64`
service, `SysmonDrv` driver, and
`Microsoft-Windows-Sysmon/Operational` channel were available. Argus
`collect-demo` successfully read and parsed 10 real events from the channel.

**Telemetry observed:** The sample contained normal Process Create activity from
Python, PowerShell, Teams updater, `backgroundTaskHost.exe`, `conhost.exe`,
`consent.exe`, and `ctfmon.exe`. Sysmon provided the endpoint process telemetry
through Windows Event Log, and Argus passed it through the collector, parser,
detection engine, and rules.

**Detection result:** Argus emitted 0 alerts. This is the correct outcome for
benign baseline telemetry that does not match the current rules. A collection
pipeline should not generate findings solely because events are present.

**Why it matters:** Validating a clean baseline helps measure false-positive
behavior before testing suspicious scenarios. Reliable false-positive control
is necessary for alerts to remain actionable and for later tuning decisions to
be based on observed endpoint activity.

**Next step:** Create safe, controlled trigger scenarios for specific
detections and confirm that expected alerts are produced without affecting real
user files or adding response behavior.

## Safer Trigger-Test CLI Options

**Why it matters:** Safe trigger testing needs enough recent telemetry to
capture a controlled command without burying the expected alert in routine
event output. Clear collection and display options make validation repeatable
while preserving the collector's read-only safety boundary.

**What changed:** `collect-demo` now accepts `--max-events N`, with a default of
10. The `--alerts-only` option suppresses parsed event output but still sends
every collected event through the detection engine, and `--show-events`
explicitly prints parsed events. Every run ends with the collected-event and
emitted-alert counts.

**How to test it:**

```powershell
python -m argus.cli collect-demo
python -m argus.cli collect-demo --max-events 30
python -m argus.cli collect-demo --max-events 30 --alerts-only
python -m argus.cli collect-demo --max-events 30 --show-events
python -m pytest
```

The pytest coverage mocks collector output and does not require real Sysmon.

**Next step:** In the controlled lab, run a harmless encoded PowerShell command
that only writes text to the console, then confirm `ARGUS-002` fires from real
Sysmon telemetry:

```powershell
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'Argus safe trigger'"))
powershell.exe -NoProfile -EncodedCommand $encoded
python -m argus.cli collect-demo --max-events 30 --alerts-only
```

## Live ARGUS-002 Detection Validation

**Safe trigger used:** A harmless PowerShell command was encoded and executed
with PowerShell's encoded-command option. Its only behavior was printing
`ARGUS_SAFE_TEST` to the console. It did not modify files, change Windows
settings, establish network connections, or perform response actions.

**Command behavior tested:** The test exercised whether Argus could identify
PowerShell process creation containing an encoded-command switch in real
endpoint telemetry. The encoded content was intentionally benign so the test
validated the detection behavior without introducing harmful activity.

**Telemetry and detection result:** Sysmon recorded the PowerShell launch as a
real Event ID 1 Process Create event. Argus collected 80 recent Sysmon events,
parsed and processed each event, and emitted one alert:
`ARGUS-002 | Encoded PowerShell Command`. The alert mapped to MITRE ATT&CK
`T1059.001 | Execution` and included process evidence from the live Sysmon
record.

**Why it validates the pipeline:** The result confirms the complete live path
from Windows process creation, through Sysmon and Windows Event Log collection,
into Argus parsing, rule evaluation, and alert emission. The alert was produced
from real telemetry rather than a synthetic event or mocked collector output.

**Why it matters:** Detection engineering requires both negative and positive
validation. The benign baseline produced zero alerts, while the controlled safe
trigger produced the expected single alert. Together, these results show that
the current rule can distinguish the tested benign baseline from its intended
encoded PowerShell behavior and preserve useful investigation evidence.

**Next step:** Build and validate a safe ransomware-like file-modification burst
fixture that creates or modifies only dummy files inside `data/sandbox/`.

## Safe File-Burst Fixture

**What was added:** `examples/safe_ransomware_fixture.py` creates a unique set
of dummy text files and repeatedly appends harmless text to those files. It
prints every create and append operation plus a final count of files and safe
modifications. The fixture does not encrypt, delete, or rename files.

**Why it matters:** Ransomware-like file activity must be simulated without
using ransomware behavior or placing real data at risk. A controlled burst of
harmless writes provides repeatable file activity for defensive telemetry and
detection validation.

**Safety boundaries:** The fixture resolves the requested scope before doing
any work and refuses to run unless that path is inside the project's
`data/sandbox/` directory. Each run creates a unique fixture directory, creates
its own dummy files, and modifies only those files. Tests use pytest temporary
directories and confirm existing and outside files remain unchanged.

**How to test it:**

```powershell
python examples/safe_ransomware_fixture.py --files 30 --rounds 3 --scope data/sandbox
python -m pytest tests/test_safe_fixture.py
python -m pytest
```

**Next step:** Connect the safe fixture's file-write activity to the telemetry
and aggregation needed to validate `ARGUS-004`.

## Scoped Sysmon FileCreate Lab Configuration

**Decision:** Option B was selected for `ARGUS-004` validation: use real Sysmon
file telemetry produced by the safe fixture instead of generating a fake
file-burst summary event.

**Why it matters:** Raw Sysmon Event ID 11 FileCreate records provide a more
realistic validation path because Argus must collect and parse actual endpoint
telemetry before applying stateful burst logic. This exercises the same
collection boundary that a production-oriented detection would depend on and
preserves the original event evidence for analysis.

**Safety boundary:** `sysmon/argus-sysmon-config.xml` keeps Process Create
telemetry enabled but includes FileCreate telemetry only when `TargetFilename`
begins with the exact Argus `data/sandbox/` path. The configuration intentionally
avoids broad file logging across the system. Applying it remains a manual lab
administration action; project code does not modify Sysmon or Windows settings.

**Next step:** Update `event_parser.py`, `collector.py`, and the stateful
`ARGUS-004` rule to process bursts of Sysmon Event ID 11 FileCreate telemetry.

## Stateful ARGUS-004 FileCreate Detection

**What changed:** The Sysmon parser and collector now identify Event ID 11 as
`file_create` telemetry and preserve `TargetFilename` and `CreationUtcTime`.
`ARGUS-004` now tracks sandbox-scoped FileCreate timestamps per process and
emits one alert when a process reaches the configured threshold within the
sliding time window. The existing synthetic burst-event path remains available.

**Why state matters:** Individual file creations are common and usually benign.
A burst detection must correlate multiple events from the same process across
time before deciding that the pattern warrants an alert. Keeping this history
inside one detection-engine run allows Argus to evaluate real event sequences
without treating each file operation as independently suspicious.

**How it will be tested:** Automated tests use synthetic Sysmon XML and event
dictionaries to verify parsing, sandbox scoping, threshold behavior, and
below-threshold behavior. Live validation will run the benign fixture inside
`data/sandbox/`, then collect recent Sysmon events and confirm that `ARGUS-004`
is emitted from the resulting Event ID 11 telemetry.

## Live ARGUS-004 Detection Validation

**What was validated:** The safe file-burst fixture generated benign file
creation activity using only dummy files inside `data/sandbox/`. Sysmon logged
the activity as real Event ID 11 FileCreate telemetry, and Argus collected,
parsed, and evaluated those events through the live telemetry pipeline.

**Detection result:** Argus collected 150 recent Sysmon events and emitted one
`ARGUS-004 | Ransomware-like File Modification Burst` alert. The stateful rule
identified 20 FileCreate events from one process within a 10-second window. The
alert mapped to MITRE ATT&CK `T1486 | Impact`.

**Why stateful detection matters:** A single file creation is routine endpoint
activity and is not sufficient evidence of a suspicious burst. Stateful
tracking allows the rule to correlate multiple events by process and time
window, producing an alert only after the configured activity threshold is
reached.

**Safety controls:** The project-local Sysmon configuration limited FileCreate
telemetry to the Argus `data/sandbox/` path. The fixture created and modified
only its own dummy files within that boundary. No real user files were touched,
and the test used no encryption, deletion, renaming, malware, persistence, or
destructive behavior.

**Why it matters:** The result validates the complete Option B pipeline from
benign fixture activity, through real Sysmon FileCreate telemetry, into Argus
collection, parsing, stateful detection, and alert emission. It also confirms
that the scoped lab controls can support realistic detection validation without
placing user data at risk.

**Next step:** Complete final project polish, capture screenshots, prepare an
architecture diagram, and create a GitHub release.

## Finished MVP

**What was completed:** Argus Mini EDR now provides a tested, read-only Windows
telemetry pipeline from Sysmon through collection, XML parsing, detection rules,
and structured alert output. The MVP includes four documented behavioral rules,
Rich terminal alerts, JSONL logging, a safe synthetic demo, a sandbox-restricted
file-burst fixture, a scoped Sysmon lab configuration, and 33 automated tests.

**Live validation:** A benign baseline produced zero alerts. A harmless encoded
PowerShell command produced `ARGUS-002` from real Sysmon Process Create
telemetry. The safe file-burst fixture produced `ARGUS-004` from real Sysmon
Event ID 11 telemetry after the stateful rule observed 20 FileCreate events
within 10 seconds.

**Safety and scope:** Argus remains alert-only and does not perform containment
or response actions. Live file testing was restricted to project-owned dummy
files inside `data/sandbox/`, and the project used no malware, encryption,
deletion, persistence, credential access, exfiltration, or destructive
behavior.

**MVP assessment:** The project demonstrates the core detection-engineering
workflow: collect telemetry, normalize events, implement and test rules,
consider false positives, validate expected negative and positive outcomes, and
document the result. It is an educational lab project rather than a production
EDR.

**Next step:** Add portfolio screenshots, create a visual architecture diagram,
and prepare the first documented GitHub release.
