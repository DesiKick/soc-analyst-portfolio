# Detection Rules

Rules from the labs, with an honest status for each. **Validated** means the logic was run against real attack telemetry.

| File | Detects | ATT&CK | Status | Lab |
| :--- | :--- | :--- | :--- | :--- |
| `lsass-access-suspicious.spl` / `.yml` | Suspicious LSASS memory access | T1003.001 | Validated in Splunk | 03 |
| `kerberoasting-rc4-tickets.kql` | Several RC4 service tickets from one user | T1558.003 | Logic validated with PowerShell; KQL not yet run in Sentinel | 08 |
| `aws-runinstances-trigger.json` | Stolen key launching compute | T1078.004, T1496 | Validated: fired live and triggered containment | 10 |
| `bruteforce-failure-then-success.kql` | Failed logons, then a success | T1110.001 | Tested on simulated data; pattern confirmed in real logs | 05, 07 |
| `password-spray-single-source.kql` | One source, many accounts | T1110.003 | Logic only | 05, 07 |
| `aws-iam-denied-escalation.json` | Denied IAM privilege escalation | T1098 | Attack event confirmed; rule not yet deployed | 09 |
| `office-spawning-shell.spl` | Office app starting a shell | T1059, T1204.002 | Logic only | 01 |
| `outbound-cleartext-http.spl` | Cleartext HTTP with an odd user agent | T1071.001 | Logic only | 02 |

Explanations are on the [Detections page](https://desikick.github.io/soc-analyst-portfolio/detections/).
