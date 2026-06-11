# Argus Mini EDR Design

## Telemetry to Detection to Response

Argus is organized as a simple pipeline:

1. **Telemetry:** Sysmon and Windows Event Log records will eventually be read
   and normalized into Python dictionaries. The starter demo supplies fake
   dictionaries instead.
2. **Detection:** Each normalized event is passed to independent Python rule
   functions. A matching rule returns a structured alert with evidence and a
   MITRE ATT&CK mapping.
3. **Response:** The current response is alert-only: print the alert and append
   it to a JSONL log. Automated containment is intentionally out of scope for
   the starter scaffold.

## Behavior Versus Signatures

Signature detection looks for a known artifact, such as a specific file hash.
Behavioral detection looks for meaningful activity patterns, such as an Office
application spawning a script interpreter or a process accessing LSASS.
Behavioral rules can identify previously unseen threats, but context is needed
to distinguish attacks from legitimate administration.

## False Positives

Suspicious behavior is not proof of malicious intent. Administrators, software
installers, and security tools can trigger the same telemetry as an attack.
Rules therefore need documented evidence, severity, ATT&CK context, and tuning
against the environment before any response is automated.

## Safe Demo Boundaries

Demo telemetry is synthetic. Any future ransomware-like fixture must create and
modify only dummy files under `data/sandbox/`. It must not add persistence,
evade detection, access credentials, exfiltrate data, or touch real user files.
