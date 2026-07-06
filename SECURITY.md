# Security Policy

Argus Mini EDR is a defensive cybersecurity project built for safe endpoint detection learning, Windows telemetry analysis, and detection engineering practice.

The project is designed to help people understand how endpoint activity can be collected, parsed, evaluated, and turned into useful security alerts.

## Intended Use

Argus Mini EDR is intended for:

- Defensive security education
- Blue team learning
- Local lab testing
- Detection engineering practice
- Sysmon telemetry research
- Portfolio and academic demonstration

This project should only be used on systems you own or have explicit permission to monitor.

## Not Allowed

This project does not support or accept contributions related to:

- Malware
- Credential theft
- Persistence
- Evasion
- Exploitation of third party systems
- Unauthorized access
- Destructive file behavior
- Data theft or exfiltration
- Bypassing security tools

Argus Mini EDR is an alerting and learning project. It is not designed for offensive operations.

## Reporting Security Issues

If you discover a security issue in this repository, please do not post exploit details publicly in an issue.

Instead, report it privately through GitHub Security Advisories or contact the maintainer directly.

A helpful report should include:

- A clear description of the issue
- Steps to reproduce it
- The possible impact
- Any suggested fix, if available

## Safe Testing

All demos, fixtures, and examples in this repository should remain harmless and controlled.

Safe tests should use synthetic events, mocked data, or benign local lab activity. Any test involving file activity must stay inside the project sandbox and must not touch real user files.

## Project Goal

The goal of Argus Mini EDR is to make defensive endpoint detection easier to understand through readable code, safe demos, and clear documentation.
