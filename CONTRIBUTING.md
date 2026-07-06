# Contributing to Argus Mini EDR

Thank you for your interest in contributing to Argus Mini EDR.

Argus is a defensive Windows detection project focused on readable detection logic, safe Sysmon telemetry analysis, MITRE ATT&CK mapping, and beginner friendly blue team learning.

The goal is to keep the project practical, safe, and easy to understand for people learning how endpoint detection works.

## Good Contributions

Helpful contributions include:

- New safe detection rules
- Better false positive handling
- Cleaner alert output
- Sysmon parsing improvements
- More tests
- Safer demo fixtures
- Documentation improvements
- MITRE ATT&CK mapping improvements
- Bug fixes
- Beginner friendly explanations

## Contribution Rules

Contributions must stay defensive, educational, and safe.

Please do not submit code, documentation, or examples that include malware, credential theft, persistence, evasion, exploitation, destructive file behavior, or instructions for attacking real systems.

If a detection rule needs a test case, use synthetic events, mocks, or harmless local lab activity.

## How to Contribute

1. Fork the repository.
2. Create a new branch for your change.
3. Make your update.
4. Add or update tests when needed.
5. Update documentation if your change affects usage.
6. Open a pull request with a clear explanation of what changed.

## Pull Request Checklist

Before opening a pull request, please make sure:

- The change is defensive and safe
- Tests pass
- Documentation is updated if needed
- No secrets, tokens, passwords, or private data are included
- The change fits the purpose of the project

## Project Direction

Argus Mini EDR is not trying to be a production EDR replacement. It is a clear and safe learning project that shows how endpoint telemetry can become useful security alerts.

The best contributions make the project more accurate, more understandable, and safer for people learning detection engineering.
