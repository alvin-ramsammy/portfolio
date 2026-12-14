# Threat Hunt: "Hide Your RDP" — Cloud VM Compromise via Exposed RDP

| | |
|---|---|
| **Analyst** | Alvin Ramsammy |
| **Platform** | Microsoft Defender for Endpoint — Advanced Hunting (KQL) |
| **Compromised host** | `slflarewinsysmo` (internet-facing Windows VM) |
| **Compromised account** | `slflare` |
| **Activity window** | 16 September 2025, 06:40 – 07:44 (UTC+09:00) |
| **Outcome** | Full intrusion chain reconstructed from initial access to exfiltration; 5 detection rules produced |

---

## Executive Summary

An internet-exposed Windows VM was brute-forced over RDP. After repeated failed logons, the attacker authenticated as `slflare` from `159.26.106.84` and opened an interactive RDP session. Within an hour they:

1. dropped and ran `msupdate.exe` from `C:\Users\Public\` with an execution-policy bypass,
2. persisted through a scheduled task named `MicrosoftUpdateSync`,
3. blinded Microsoft Defender by excluding `C:\Windows\Temp`,
4. profiled the host with `systeminfo`,
5. staged data into `backup_sync.zip`, and
6. uploaded the archive with `curl` to `185.92.220.87:8081`, the same server it had beaconed to on port 80.

Every stage of the chain was confirmed from endpoint telemetry alone. The root cause is RDP reachable from the internet with password-only authentication; the remaining stages succeeded because nothing alerted on Defender tampering, masqueraded binaries or uploads to raw IP addresses. The detection rules in [`detections/`](detections) close those gaps.

---

## Attack Chain

```mermaid
flowchart LR
    A["Brute force<br/>159.26.106.84"] --> B["RDP logon<br/>slflare"]
    B --> C["Execution<br/>msupdate.exe -ExecutionPolicy Bypass"]
    C --> D["Persistence<br/>MicrosoftUpdateSync task"]
    C --> E["Defense evasion<br/>Defender exclusion C:\Windows\Temp"]
    E --> F["Discovery<br/>systeminfo"]
    F --> G["Collection<br/>backup_sync.zip"]
    G --> H["C2<br/>185.92.220.87:80"]
    H --> I["Exfiltration<br/>curl POST :8081/upload"]
```

## Timeline (UTC+09:00)

| Time | Stage | Event |
|---|---|---|
| 06:40:57 | Initial Access | Successful logon from `159.26.106.84` as `slflare` after repeated failures |
| 06:43:46 | Initial Access | `RemoteInteractive` logon — RDP session established |
| 07:38:01 | Execution | `msupdate.exe` written to `C:\Users\Public\` by PowerShell |
| 07:38:40 | Execution | `msupdate.exe -ExecutionPolicy Bypass -File C:\Users\Public\update_check.ps1` |
| 07:39:45 | Persistence | Scheduled task `MicrosoftUpdateSync` created (TaskCache registry key) |
| 07:39:48 | Defense Evasion | Defender exclusion added for `C:\Windows\Temp` |
| 07:40:28 | Discovery | `"cmd.exe" /c systeminfo` |
| 07:41:30 | Collection | `backup_sync.zip` created by `slflare` |
| 07:42:17 | Command & Control | Outbound connection to `185.92.220.87:80` from PowerShell |
| 07:43:42 | Exfiltration | `curl` POSTs `backup_sync.zip` to `http://185.92.220.87:8081/upload` |

## MITRE ATT&CK Mapping

| Tactic | Technique | Evidence |
|---|---|---|
| Credential Access | [T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) | Burst of failed logons from `159.26.106.84` |
| Initial Access | [T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Successful logon as `slflare` |
| Lateral Movement / Access | [T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/) | `RemoteInteractive` session |
| Execution | [T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/) | `-ExecutionPolicy Bypass -File update_check.ps1` |
| Defense Evasion | [T1036.005 — Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/) | `msupdate.exe`, `MicrosoftUpdateSync` |
| Persistence | [T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/) | `MicrosoftUpdateSync` |
| Defense Evasion | [T1562.001 — Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/) | Defender exclusion `C:\Windows\Temp` |
| Discovery | [T1082 — System Information Discovery](https://attack.mitre.org/techniques/T1082/) | `systeminfo` |
| Collection | [T1560 — Archive Collected Data](https://attack.mitre.org/techniques/T1560/) | `backup_sync.zip` |
| Command and Control | [T1071.001 — Web Protocols](https://attack.mitre.org/techniques/T1071/001/) | `185.92.220.87:80` |
| Exfiltration | [T1048.003 — Exfiltration Over Unencrypted Non-C2 Protocol](https://attack.mitre.org/techniques/T1048/003/) | `curl` POST to `:8081/upload` |

## Indicators of Compromise

| Type | Value | Context |
|---|---|---|
| IPv4 | `159.26.106.84` | Brute-force source and RDP logon origin |
| IPv4:port | `185.92.220.87:80` | C2 beacon |
| IPv4:port | `185.92.220.87:8081` | Exfiltration endpoint (`/upload`) |
| File | `C:\Users\Public\msupdate.exe` | Executed payload |
| File | `C:\Users\Public\update_check.ps1` | Script run by the payload |
| File | `backup_sync.zip` | Staged archive |
| Scheduled task | `MicrosoftUpdateSync` | Persistence |
| Defender exclusion | `C:\Windows\Temp` | Defense evasion |

---

## Findings

### 1. Attacker IP address

**Objective:** Identify the external IP that logged in over RDP after repeated failures.
**Finding:** `159.26.106.84` — repeated failed logons followed by a successful logon at 06:40:57.

```kql
DeviceLogonEvents
| where DeviceName contains "flare"
| where ActionType == "LogonAttempted"
| where RemoteIP != "-"
| summarize FailedAttempts = count() by RemoteIP, AccountName, DeviceName, bin(Timestamp, 15m)
| order by FailedAttempts desc
```

**Analysis:** A cluster of failures from one source that ends in a success is the signature of password guessing that worked. That single IP anchors every pivot that follows.

<img width="865" height="208" alt="Failed logon counts by remote IP" src="https://github.com/user-attachments/assets/492a31a9-6104-4207-8425-4df95be9165a" />

### 2. Compromised account

**Objective:** Identify the account the attacker used.
**Finding:** `slflare` — `LogonSuccess` at 06:40:57 (Network) and 06:43:46 (RemoteInteractive).

```kql
DeviceLogonEvents
| where Timestamp between (datetime(2025-09-13) .. datetime(2025-09-16T23:59:59Z))
| where DeviceName contains "slflarewinsysmo"
| where AccountName == "slflare"
| where RemoteIP == "159.26.106.84"
| where ActionType == "LogonSuccess"
| project Timestamp, AccountName, RemoteIP, DeviceName, LogonType, ActionType
| order by Timestamp asc
```

**Analysis:** A Network logon followed by RemoteInteractive is the normal NLA-then-session pattern for RDP, confirming a hands-on-keyboard session rather than a single credential check.

<img width="1053" height="207" alt="Successful logons for slflare" src="https://github.com/user-attachments/assets/8e6e9cab-e474-4c2d-88c3-96cb5edbe112" />

### 3. Executed binary

**Objective:** Identify the binary the attacker ran after logging in.
**Finding:** `msupdate.exe`, written to `C:\Users\Public\` by `powershell.exe` at 07:38:01.

```kql
DeviceFileEvents
| where DeviceName contains "slflarewinsysmo"
| where Timestamp between (datetime(2025-09-15) .. datetime(2025-09-18))
| where InitiatingProcessFileName contains "powershell"
| where FileName endswith ".exe"
| where FolderPath has_any ("\\Users\\Public", "\\Users\\", "\\Downloads", "\\Temp")
| where RequestAccountName contains "slflare"
| project Timestamp, FileName, FolderPath, InitiatingProcessFileName, ActionType, RequestAccountName
```

**Analysis:** `C:\Users\Public` is world-writable and rarely holds executables. The name imitates a Windows Update component to survive a casual process-list review.

<img width="456" height="212" alt="msupdate.exe file creation" src="https://github.com/user-attachments/assets/6765052d-c87f-46a8-954f-622a1faed2d5" />

### 4. Command line

**Objective:** Recover the command line used to execute the binary.
**Finding:** `"msupdate.exe" -ExecutionPolicy Bypass -File C:\Users\Public\update_check.ps1` at 07:38:40.

```kql
DeviceProcessEvents
| where DeviceName contains "slflarewinsysmo"
| where Timestamp between (datetime(2025-09-15) .. datetime(2025-09-18))
| where FileName == "msupdate.exe"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, FileName, FolderPath, ActionType
```

**Analysis:** These are PowerShell host arguments, which strongly suggests `msupdate.exe` is a renamed copy of `powershell.exe` used to dodge name-based rules. `ProcessVersionInfoOriginalFileName` exposes that kind of rename, and the masquerading detection below relies on it.

<img width="763" height="236" alt="msupdate.exe command line" src="https://github.com/user-attachments/assets/a7de38aa-9011-4c50-9a77-303fbdd65b0e" />

### 5. Persistence

**Objective:** Identify the persistence mechanism.
**Finding:** Scheduled task `MicrosoftUpdateSync`, created under the TaskCache registry tree at 07:39:45.

```kql
DeviceRegistryEvents
| where Timestamp between (datetime(2025-09-16T18:40:57Z) .. datetime(2025-09-18))
| where DeviceName contains "slflarewinsysmo"
| where RegistryKey has "Schedule"
| where ActionType contains "RegistryKeyCreated"
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RegistryKey
```

**Analysis:** Every scheduled task leaves a key under `Schedule\TaskCache\Tree`, so the registry is a reliable fallback when task-creation events are missing. A task outside the `\Microsoft\` folder that borrows a Microsoft-style name is a strong signal.

<img width="1441" height="635" alt="TaskCache registry key for MicrosoftUpdateSync" src="https://github.com/user-attachments/assets/7e36b755-4010-47f9-9147-22d0ee11ff86" />

### 6. Defender tampering

**Objective:** Identify the Defender setting the attacker changed.
**Finding:** Path exclusion for `C:\Windows\Temp`, set at 07:39:48.

```kql
DeviceRegistryEvents
| where DeviceName contains "slflarewinsysmo"
| where RegistryKey contains "Windows Defender" and RegistryKey contains "Exclusions"
| where ActionType == "RegistryValueSet"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName
```

**Analysis:** The exclusion lets anything staged in `C:\Windows\Temp` go unscanned, and it persists across reboots until someone removes it. Exclusion changes are rare enough in a managed fleet that every one deserves an alert.

<img width="802" height="170" alt="Defender exclusion registry change" src="https://github.com/user-attachments/assets/b7eb1e1e-5c25-489e-89f2-26f7e34c11d1" />

### 7. Discovery

**Objective:** Identify the reconnaissance command.
**Finding:** `"cmd.exe" /c systeminfo` at 07:40:28.

```kql
DeviceProcessEvents
| where DeviceName contains "slflarewinsysmo"
| where ProcessCommandLine contains "systeminfo"
| project Timestamp, DeviceName, AccountName, ActionType, ProcessCommandLine
```

**Analysis:** `systeminfo` returns OS build, patch level and domain membership — what an operator checks before deciding on privilege escalation or what to take.

<img width="420" height="174" alt="systeminfo execution" src="https://github.com/user-attachments/assets/a066a34e-49c3-45b4-9dcb-5925c3e27553" />

### 8. Staged archive

**Objective:** Identify the archive prepared for exfiltration.
**Finding:** `backup_sync.zip`, created by `slflare` at 07:41:30.

```kql
DeviceFileEvents
| where DeviceName contains "slflarewinsysmo"
| where InitiatingProcessAccountName contains "slflare"
| where FileName contains "zip"
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, FileName
```

**Analysis:** The archive appears one minute after discovery and two minutes before the upload, which ties collection directly to the exfiltration below.

<img width="896" height="94" alt="backup_sync.zip creation" src="https://github.com/user-attachments/assets/4a22a995-04cd-46a7-bcad-7c79e12b9a4d" />

### 9. Command and control

**Objective:** Identify the attacker's C2 destination.
**Finding:** `185.92.220.87` on port 80, contacted from PowerShell at 07:42:17.

```kql
DeviceNetworkEvents
| where DeviceName contains "slflarewinsysmo"
| where InitiatingProcessFileName contains "powershell"
| where RemotePort between (80 .. 443)
| project Timestamp, DeviceName, InitiatingProcessAccountName, ActionType, RemoteIP, RemotePort
```

**Analysis:** Plain HTTP to a bare IP address from PowerShell, minutes after the payload ran, is consistent with beaconing or tool transfer.

<img width="434" height="206" alt="Outbound connection to 185.92.220.87" src="https://github.com/user-attachments/assets/ba791d54-d8f4-4af6-8f29-38ac7088a0c7" />

### 10. Exfiltration

**Objective:** Identify where the data was sent.
**Finding:** `185.92.220.87:8081` — `curl` POST of `backup_sync.zip` to `/upload` at 07:43:42.

```kql
DeviceNetworkEvents
| where DeviceName contains "slflarewinsysmo"
| where InitiatingProcessAccountName contains "slflare"
| where InitiatingProcessCommandLine contains "backup_sync.zip"
| where RemoteIP == "185.92.220.87"
| project Timestamp, DeviceName, InitiatingProcessAccountName, RemoteIP, RemotePort, InitiatingProcessCommandLine
```

**Analysis:** Built-in `curl.exe` uploading an archive over unencrypted HTTP to a non-standard port on the C2 address completes the chain. The shared IP across C2 and exfiltration indicates a single piece of attacker infrastructure.

<img width="965" height="209" alt="curl upload of backup_sync.zip" src="https://github.com/user-attachments/assets/5d9c5e01-7894-4130-b5c1-03a4356650c0" />

---

## Detection Engineering

Each stage that went unnoticed became a rule. The queries are written for Defender for Endpoint custom detections and return `Timestamp`, `DeviceId` and `ReportId` so they can be scheduled as-is.

| Rule | Stage covered | ATT&CK |
|---|---|---|
| [`rdp-brute-force-then-success.kql`](detections/rdp-brute-force-then-success.kql) | Public IP with 10+ failed logons that then succeeds | T1110, T1078 |
| [`masqueraded-powershell-execution.kql`](detections/masqueraded-powershell-execution.kql) | Renamed PowerShell binaries, execution-policy bypass from staging folders | T1036, T1059.001 |
| [`suspicious-scheduled-task.kql`](detections/suspicious-scheduled-task.kql) | User-created tasks outside `\Microsoft\` with vendor-like names | T1053.005 |
| [`defender-exclusion-added.kql`](detections/defender-exclusion-added.kql) | Exclusions added through the registry or `Add-MpPreference` | T1562.001 |
| [`curl-upload-to-public-ip.kql`](detections/curl-upload-to-public-ip.kql) | `curl` uploads to public IPs, flagging archives and non-standard ports | T1048.003 |

## Recommendations

**Contain and eradicate**
- Isolate `slflarewinsysmo` in Defender for Endpoint and collect an investigation package.
- Delete the `MicrosoftUpdateSync` task, `msupdate.exe` and `update_check.ps1`; remove the `C:\Windows\Temp` exclusion.
- Reset `slflare`, revoke its sessions, and review every account that logged on from `159.26.106.84`.
- Block `159.26.106.84` and `185.92.220.87` at the network edge and in Defender indicators.
- Rebuild the VM from a known-good image; a host with attacker persistence cannot be trusted after cleanup.

**Harden**
- Remove public RDP exposure: Azure Bastion, a VPN, or just-in-time VM access.
- Require MFA for remote access and enforce an account lockout threshold.
- Enable tamper protection so Defender exclusions cannot be changed locally.
- Restrict outbound traffic from servers to approved destinations.
- Enable PowerShell script block logging (STIG WN10-CC-000326, automated in [`stig-hardening`](../../stig-hardening)).

**Detect**
- Deploy the five rules above as custom detections, tuned against a week of baseline data.
