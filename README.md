# Security Portfolio

Detection rules, security lab write-ups and projects by **Muhammad Umar**
(B.Sc. Cyber Security, Curtin University Dubai, graduating December 2026).

I am looking for entry-level roles in SOC / Security Operations, Incident Response,
Technical Pre-Sales or Systems Engineering in the UAE.

## What is in this repository

| Folder | Contents |
|---|---|
| `detections/sigma/` | Sigma-style rule: Office application launching encoded PowerShell |
| `detections/suricata/` | Suricata rules: SSH brute force and repeated DNS queries |
| `detections/python/` | Small Python detections: SSH brute-force counter and DNS beacon finder |

All examples are written from scratch and tested on synthetic data only.
They contain no coursework datasets, credentials or private keys.

## Detection ideas behind the examples

| Behaviour | MITRE ATT&CK | Approach |
|---|---|---|
| Office launches encoded PowerShell | T1059.001 | Parent-child process plus an encoded-command switch, so approved admin scripts do not alert |
| SSH brute force | T1110 | Count failed logins per source in a time window; ignore successes |
| DNS beaconing | T1071.004 | Measure how regular the gaps between queries are; allowlist known monitoring |

Each rule documents its false positives and trade-offs. Thresholds are starting points and
should be tuned against a real baseline before production use.

## Skills shown

Log analysis, detection engineering and tuning, Sigma, Suricata, Python, MITRE ATT&CK mapping.

## Contact

umarmughal96361@gmail.com
