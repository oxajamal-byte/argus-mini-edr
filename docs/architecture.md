# Architecture

## Current Safe Architecture

```text
fake event -> parser/engine -> rules -> alert -> JSONL log
```

The CLI creates synthetic dictionaries with realistic Sysmon-style fields. No
live endpoint telemetry is collected. The detection engine passes each event to
independent rule functions. Matching rules return structured alerts, which are
displayed in the terminal and appended to `alerts/alerts.jsonl`.

The current parser boundary is minimal: rules accept both Sysmon-style field
names and normalized lowercase aliases. A dedicated parser will eventually own
that translation.

## Parser Pipeline

```text
Sysmon XML -> event_parser.py -> normalized event dictionary -> DetectionEngine -> rules -> alerts
```

`event_parser.py` uses the Python standard library to extract supported fields
from one XML event. Missing fields are omitted, allowing different Sysmon event
types to share the same parser without requiring every field.

## Read-only Collection Pipeline

```text
Sysmon Operational channel -> collector.py -> event_parser.py -> DetectionEngine -> rules -> alerts
```

`collector.py` uses the read-only Windows Event Log query and render APIs. It
does not install or configure Sysmon, change the channel, or modify Windows
settings. Parsed Event IDs receive a normalized event type before being passed
to the detection engine.

## Future Real-Telemetry Architecture

```text
Sysmon -> Windows Event Log -> collector -> parser -> detection engine -> rules -> alerts
```

Sysmon will record endpoint activity in Windows Event Log. A collector will read
selected records, and a parser will convert provider-specific fields into a
stable event dictionary. The detection engine and rules can then operate without
depending directly on Windows Event Log details.

Response remains alert-only until detections have been validated and tuned.
