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
