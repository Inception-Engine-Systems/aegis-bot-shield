# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.1.x` | Yes |
| `< 1.1.0` | Upgrade to `1.1.0` |

## Reporting a Vulnerability

Inception Engine Systems investigates all credible security vulnerability reports for `aegis-bot-shield`.

- **Preferred Channel:** Use GitHub Private Vulnerability Reporting on `Inception-Engine-Systems/aegis-bot-shield` (`Security` -> `Advisories` -> `Report a vulnerability`).
- **Direct Security Contact:** Email `engineering@inceptionengine.systems` with `[SECURITY] aegis-bot-shield` in the subject line.

Please include:
1. Affected module (`prompt_filter`, `passport`, `github_gate`, `velocity`, `soar`, `asgi`, or `edge`) and version.
2. Minimal reproduction payload or test case (please do not run automated flood tests against live hosted endpoints).
3. Potential impact (e.g., Unicode normalization bypass, passport replay, signature validation).

## Response Targets

- **Acknowledgment:** Within 48 hours of receipt.
- **Triage & Patch Plan:** Within 5 business days.
- **Coordinated Disclosure:** Security advisories are cross-linked with updated test vectors and archival version releases (`CITATION.cff` / CERN Zenodo Concept DOI `10.5281/zenodo.25301477`).
