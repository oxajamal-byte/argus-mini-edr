# Safe Demonstration Script

This demo shows the automated tests, a benign live baseline, and two validated
live detections. Run it only in the controlled Argus lab with Sysmon installed.

## Safety Boundaries

- The PowerShell trigger only prints `ARGUS_SAFE_TEST`.
- The file-burst fixture operates only inside `data/sandbox/`.
- The fixture does not encrypt, delete, or rename files.
- The scoped Sysmon configuration limits FileCreate telemetry to the sandbox.
- Argus is alert-only and does not terminate processes or modify Windows
  settings.

## 1. Show Tests Passing

```powershell
python -m pytest
```

Expected result: `33 passed`.

This demonstrates repeatable coverage for parsing, collection boundaries,
detection rules, engine behavior, and fixture safety controls.

## 2. Show A Benign Baseline

```powershell
python -m argus.cli collect-demo --max-events 30 --alerts-only
```

Expected result: routine Sysmon telemetry is processed without an alert when no
rule matches. The validated benign baseline produced zero alerts.

This demonstrates that Argus does not alert solely because endpoint events are
present.

## 3. Show The ARGUS-002 Safe Trigger

Create and run a harmless encoded PowerShell command:

```powershell
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output 'ARGUS_SAFE_TEST'"))
powershell.exe -NoProfile -EncodedCommand $encoded
python -m argus.cli collect-demo --max-events 80 --alerts-only
```

Expected result: `ARGUS-002 | Encoded PowerShell Command`, mapped to
`T1059.001 | Execution`.

The command only prints text. The alert proves that Argus can collect a real
Sysmon Process Create event, parse its process evidence, and apply a behavioral
rule.

## 4. Show The ARGUS-004 Safe File-Burst Trigger

Confirm the scoped Sysmon lab configuration has already been applied manually,
then run:

```powershell
python examples/safe_ransomware_fixture.py --files 30 --rounds 3 --scope data/sandbox
python -m argus.cli collect-demo --max-events 150 --alerts-only
```

Expected result: one `ARGUS-004 | Ransomware-like File Modification Burst`
alert, mapped to `T1486 | Impact`.

The validated result correlated 20 real Sysmon Event ID 11 FileCreate events
from one process within a 10-second window. This proves that Argus can maintain
state across multiple real events and alert on a burst rather than treating
each file creation independently.

## 5. Explain The Results

- The benign baseline demonstrates basic false-positive control.
- `ARGUS-002` demonstrates live process telemetry collection and stateless rule
  evaluation.
- `ARGUS-004` demonstrates live file telemetry collection and stateful
  correlation.
- Both live triggers are benign, controlled, and produce alert-only outcomes.

The exact number of collected events can vary with normal endpoint activity.
The expected finding is the named alert, not a fixed total event count.
