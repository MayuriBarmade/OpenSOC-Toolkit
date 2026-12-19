# Security policy

## Scope

The current 0.1.x development series is supported on a best-effort basis. This project is for defensive analysis in authorized lab or operational environments; it is not a security guarantee or a replacement for production controls.

## Reporting

For a suspected vulnerability, use GitHub private vulnerability reporting if available in the repository's Security tab. If not enabled, contact the maintainer privately to coordinate a report. Do not disclose exploitable details, secrets, or real client logs in public issues.

Please include affected version, a minimal synthetic reproduction, likely impact, and suggested mitigation if known. Avoid testing systems you do not have permission to assess.

## Safe use

- Keep input logs, output reports, and integrity baselines private and protected.
- Use only trusted local rule files and scan authorized files; do not execute suspicious files.
- Verify results with original evidence before escalating or closing an alert.
- Do not use this toolkit for automated blocking or remediation.
