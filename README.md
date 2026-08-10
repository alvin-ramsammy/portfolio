# Cybersecurity Portfolio — Alvin Ramsammy

Hands-on security work: a full threat-hunt investigation written up as an incident report, and a set of PowerShell scripts that automate Windows 10 hardening against DISA STIG requirements.

📫 [LinkedIn](https://www.linkedin.com/in/alvinram21/)

---

## 🔎 Threat Hunt Report — ["Hide Your RDP"](hide_your_rdp.md)

An end-to-end investigation of a compromised cloud-hosted Windows VM, performed with **Microsoft Defender for Endpoint** and **KQL**.

Starting from suspicious RDP login activity, I reconstructed the entire intrusion:

**Brute-forced RDP access → malicious binary execution → scheduled-task persistence → Defender exclusion (defense evasion) → host discovery → data staging → C2 beaconing → exfiltration via `curl`**

The report includes:

- A complete **timeline of events** built from endpoint telemetry
- The **KQL queries** used to uncover each stage, with screenshots of the evidence
- Mapping of attacker behavior to **MITRE ATT&CK** techniques (T1562.001, T1082, T1560.001, T1071.001, T1048.003, and more)
- **After-action recommendations** covering containment, detection engineering, and prevention

*Skills demonstrated: threat hunting, KQL / Advanced Hunting, MITRE ATT&CK, incident timeline reconstruction, technical report writing.*

---

## 🛡️ Windows 10 STIG Remediations — [`/STIGS`](STIGS)

PowerShell scripts that remediate individual **DISA Windows 10 STIG** findings. Each script configures the required registry settings, **verifies the change by reading the value back**, and returns a meaningful exit code — so they can be dropped into automated remediation pipelines (e.g., Tenable/Nessus scan-and-fix workflows).

| STIG ID | Remediation |
|---|---|
| [WN10-00-000031](STIGS/WIN10-00-000031) | Enforce BitLocker TPM + PIN for pre-boot authentication |
| [WN10-CC-000005](STIGS/WN10-CC-000005) | Disable camera access from the lock screen |
| [WN10-CC-000052](STIGS/WIN10-CC-000052) | Prioritize ECC curves with longer key lengths |
| [WN10-CC-000175](STIGS/WIN10-CC-000175) | Disable the Secondary Logon (RunAs) service |
| [WN10-CC-000205](STIGS/WIN10-CC-000205) | Limit Windows Telemetry (prevent "Full" diagnostic data) |
| [WN10-CC-000295](STIGS/WN10-CC-000295) | Block attachment downloads from RSS feeds |
| [WN10-CC-000326](STIGS/WN10-CC-000326) | Enable PowerShell Script Block Logging |
| [WN10-CC-000370](STIGS/WIN10-CC-000370) | Disable convenience PIN sign-in for domain users |
| [WN10-SO-000030](STIGS/WIN10-SO-000030) | Force audit policy subcategory settings |

*Skills demonstrated: PowerShell scripting, Windows registry & Group Policy internals, DISA STIG compliance, system hardening, remediation automation.*

---

## Core Competencies

- **Threat hunting & detection:** Microsoft Defender for Endpoint, KQL, MITRE ATT&CK
- **Security automation:** PowerShell remediation scripting with built-in verification
- **Compliance & hardening:** DISA STIGs, Windows 10 security baselines
- **Communication:** clear, evidence-backed incident reporting
