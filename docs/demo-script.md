# Safe Demonstration Script

## Safe File-Burst Demonstration

This demonstration uses only benign activity inside `data/sandbox/`. The
fixture creates its own dummy files, appends harmless text, and does not
encrypt, delete, or rename files.

1. Run a benign baseline collection:

```powershell
python -m argus.cli collect-demo --max-events 30 --alerts-only
```

2. Run the safe file-burst fixture:

```powershell
python examples/safe_ransomware_fixture.py --files 30 --rounds 3 --scope data/sandbox
```

3. Collect recent Sysmon events:

```powershell
python -m argus.cli collect-demo --max-events 100 --alerts-only
```

Once file-write telemetry and burst aggregation are connected to the detection
engine, the expected result is an `ARGUS-004` alert. Until then, this
demonstration validates only the fixture's controlled file activity and safety
boundaries.
