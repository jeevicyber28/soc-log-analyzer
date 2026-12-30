# Detection Rules

All rules operate strictly on supplied log files and preserve evidence line numbers for analyst review.

| Rule ID | MITRE ATT&CK Tactic | Technique | Default Trigger | Severity |
|---|---|---|---|---|
| `SSH-BRUTE-FORCE-001` | Credential Access | `T1110` (Brute Force) | `>= threshold` failed logins (default `5`) from one IP within `window` seconds | `medium` (`high` at `2× threshold`) |
| `SSH-USER-PROBING-001` | Discovery | `T1087` (Account Discovery) | `>= 3` invalid-user failures from one IP within `window` seconds | `medium` |
| `SSH-SUCCESS-AFTER-FAIL-001` | Initial Access | `T1078` (Valid Accounts) | Successful login preceded by `>= threshold` failures from one IP within `window` seconds (same-second tie-broken by line order) | `high` |

## SSH Brute Force (`SSH-BRUTE-FORCE-001`)

Identifies repeated failed SSH login attempts from the same source IP within the configured sliding window.
- **Common false positives:** Users mistyping expired credentials, misconfigured automation/CI SSH keys, or shared NAT/VPN egress IPs.

## Invalid Username Probing (`SSH-USER-PROBING-001`)

Identifies repeated authentication attempts targeting non-existent usernames (`Invalid user ...` or `Failed ... for invalid user ...`, case-insensitive).
- **Common false positives:** Outdated scripts referencing decommissioned service accounts or automated internal inventory scanners.

## Successful Login After Failures (`SSH-SUCCESS-AFTER-FAIL-001`)

Identifies a successful authentication closely following repeated failures from the same source IP.
- **Common false positives:** Authorized admins rotating SSH keys or fixing password typos during maintenance windows.

## Investigation guidance

These rules are triage heuristics and are not proof of compromise. Analysts should correlate alerts with asset criticality, known maintenance activity, VPN or NAT behavior, user context, and other available security telemetry.

## Safety note

Use this project only with logs that you own or are explicitly authorized to inspect. Do not commit real authentication logs, passwords, tokens, or personal data.
