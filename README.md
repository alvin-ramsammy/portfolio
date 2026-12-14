# Alvin Ramsammy

I'm a Cybersecurity student focused on Windows hardening, threat hunting and detection engineering. This repo has the work I'm most proud of, with the tools / queries I built and the write ups behind them.

[LinkedIn](https://www.linkedin.com/in/alvinram21/)

## Projects

### [STIG Hardening Toolkit](stig-hardening)

A PowerShell module I built to audit, fix and roll back DISA Windows 10 STIG controls. Each control is a small data file instead of its own script, so adding a new one only takes a few lines. It checks a machine without changing anything by default, verifies every setting it writes, and saves the old values so any run can be undone.

It's tested with Pester and PSScriptAnalyzer in GitHub Actions on Windows PowerShell 5.1, PowerShell 7 on Windows and PowerShell 7 on Linux.

`PowerShell` `DISA STIG` `Pester` `GitHub Actions`

### [Threat Hunt: Hide Your RDP](threat-hunts/hide-your-rdp/report.md)

A cloud VM was brute forced over RDP, and I traced the attack from the first login all the way to the data leaving the network, using Microsoft Defender for Endpoint logs. The report has the full timeline, the KQL I used for every finding, a MITRE ATT&CK mapping, and five detection rules I wrote to catch each step that went unnoticed.

`KQL` `Microsoft Defender for Endpoint` `MITRE ATT&CK` `Incident Response`

## Skills

| Area | What I use |
|---|---|
| Threat hunting | KQL, Defender for Endpoint Advanced Hunting, timeline reconstruction |
| Detection engineering | Custom detection rules, ATT&CK mapping, tuning |
| Hardening / compliance | DISA STIGs, Windows registry and service policy |
| Automation | PowerShell modules, Pester, PSScriptAnalyzer, GitHub Actions |
| Incident response | Containment, cleanup and hardening recommendations |

This repo is under the [MIT License](LICENSE).
