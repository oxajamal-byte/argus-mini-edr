# Architecture

## Pipeline

```text
Windows process and file activity
            |
            v
          Sysmon
            |
            v
Microsoft-Windows-Sysmon/Operational
            |
            v
      argus/collector.py
            |
            v
    argus/event_parser.py
            |
            v
    argus/engine.py: DetectionEngine
            |
            v
       argus/rules.py
            |
            v
       argus/alert.py
            |
            v
Rich terminal alert + alerts/alerts.jsonl
```

`argus/cli.py` provides the user-facing entry points that connect these
components. The safe fixture and documentation support controlled validation
without becoming part of the production telemetry path.

## Components

### Sysmon

Sysmon records selected Windows activity. Argus currently uses Process Create
events for process detections and Event ID 11 FileCreate events for the
stateful file-burst detection.

The optional project-local configuration in
`sysmon/argus-sysmon-config.xml` keeps Process Create telemetry enabled and
limits FileCreate telemetry to `data/sandbox/`.

### Windows Event Log

Sysmon writes its records to the
`Microsoft-Windows-Sysmon/Operational` channel. This channel is the boundary
between endpoint telemetry generation and Argus collection.

### `collector.py`

The collector queries the Sysmon Operational channel in read-only mode, renders
recent records as XML, passes them to the parser, and labels supported event
types. It does not install or configure Sysmon or change Windows settings.

### `event_parser.py`

The parser converts provider-specific Sysmon XML into dictionaries used by the
detection engine. It extracts shared process fields and FileCreate fields such
as `TargetFilename` and `CreationUtcTime`.

### `DetectionEngine`

The detection engine passes each parsed event through every configured rule. It
owns state for the duration of one run, allowing stateful rules to correlate
multiple events. When a rule returns an alert, the engine prints and logs it.

### `rules.py`

Rules contain the behavioral detection logic. Stateless rules evaluate one
event at a time. `ARGUS-004` uses engine state to count FileCreate events per
process within a sliding time window. Rules only return alerts; they do not
perform response actions.

### `alert.py`

The alert model defines the structured result returned by a matching rule. An
alert includes severity, confidence, MITRE ATT&CK mapping, evidence, recommended
triage, false-positive notes, and the action taken.

### CLI

`argus/cli.py` exposes synthetic demos, parser demonstrations, and live
collection. `collect-demo` reads recent telemetry, processes every event, and
can suppress routine event output with `--alerts-only`.

### Documentation And Safe Fixture

The `docs/` directory records architecture, rule design, validation results,
and a repeatable demo flow. `examples/safe_ransomware_fixture.py` creates and
modifies only its own dummy files inside `data/sandbox/`; it refuses paths
outside that boundary.

## Validated Paths

```text
Harmless encoded PowerShell command
  -> Sysmon Event ID 1
  -> collector
  -> parser
  -> ARGUS-002
  -> alert

Safe file-burst fixture in data/sandbox
  -> Sysmon Event ID 11
  -> collector
  -> parser
  -> stateful ARGUS-004
  -> alert
```

The architecture remains alert-only. Automated response, process termination,
and containment are outside the finished MVP scope.
