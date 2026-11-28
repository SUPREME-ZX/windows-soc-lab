# Incident Report: Windows Threat Detection with Sysmon and Wazuh

| | |
|---|---|
| **Report type** | Detection and analysis (home lab exercise) |
| **Lab dates** | November 14 to 27, 2026 |
| **Time zone** | IST (UTC+5:30), as shown in the Wazuh dashboard and Kali terminal. Raw Windows event logs are in UTC |
| **Scenarios** | 1. RDP brute force · 2. Encoded PowerShell · 3. Privilege escalation |
| **Outcome** | All three techniques detected. No lasting compromise |
| **MITRE ATT&CK** | T1110 (Credential Access), T1059.001 (Execution), T1098 / T1484 (Persistence / Privilege Escalation) |

---

## 1. Executive summary

This lab extends an earlier Wazuh SIEM project (an SSH brute-force detection lab against an Ubuntu victim) to a Windows Server 2025 endpoint. A Wazuh agent and Sysmon were deployed on the Windows VM, Windows audit policy and PowerShell script block logging were enabled, and three attacker techniques were simulated from a Kali Linux attack box and from the Windows VM itself:

1. An RDP brute-force attack from Kali using Hydra, detected first by Wazuh's built-in rules and then by a custom correlation rule written for this lab.
2. A base64-encoded PowerShell command, the kind used to hide a real payload behind an obfuscated command line, detected by two of Wazuh's built-in rules working together.
3. The creation of a new local account and its addition to the Administrators group, a classic persistence and privilege-escalation move, detected entirely by Wazuh's built-in Windows ruleset.

All three techniques were detected, and in each case the alerts carried enough detail (source IP, user account, process lineage, decoded script content) to reconstruct exactly what happened.

## 2. Environment

| Component | Details |
|---|---|
| SIEM | Wazuh server (manager name `wazuh`), reused from the earlier SSH lab |
| Victim | Windows Server 2025 Datacenter (Evaluation), Standard with Desktop Experience; hostname `WIN-9GNJOC58HAN`; Wazuh agent name `windows-victim` (ID 002) |
| Victim IP | 192.168.1.108 at the time of the attacks (changed more than once during setup on the bridged network) |
| Attacker | Kali Linux, IP 192.168.1.110 |
| Endpoint telemetry | Sysmon (SwiftOnSecurity base config) plus native Windows Security and PowerShell/Operational event logs, collected by the Wazuh agent |
| Audit settings | `auditpol` enabled for Logon, User Account Management, Security Group Management, Process Creation, and Other Object Access Events (Success and Failure, except Process Creation which is Success only) |
| PowerShell logging | Script Block Logging enabled via `HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging`; command-line logging enabled via `ProcessCreationIncludeCmdLine_Enabled` |
| Account lockout policy | Threshold 10 attempts, 10-minute lockout duration, 10-minute observation window |

## 3. Setup verification

Before any attack scenario, the agent, Sysmon, and the new logging settings were confirmed working:

- `Get-Service Sysmon64` and `Get-Service WazuhSvc` both showed **Running** ([01](../screenshots/01-sysmon-wazuh-services-running.png)).
- Sysmon events were visible in the Wazuh dashboard within minutes of install ([02](../screenshots/02-sysmon-events-flowing-baseline.png)).
- `auditpol /get` confirmed all five audit subcategories were enabled as intended ([03](../screenshots/03-auditpol-audit-policy-enabled.png)).
- A test command (`whoami`, `Get-Process`) produced both a process-creation event (4688) with the full command line ([04](../screenshots/04-event-4688-process-creation-verified.png)) and a PowerShell script block event (4104) with the literal script text ([05](../screenshots/05-event-4104-scriptblock-logging-verified.png)), confirming both logging paths worked end to end.

## 4. Scenario 1: RDP brute force

### 4.1 Method

From Kali, the victim's RDP port was confirmed open, then Hydra was run against it multiple times across two days with a six-entry password list and a single target account (`Shubham`):

```bash
nmap -p 3389 192.168.1.108
hydra -l Shubham -p/-P password.txt rdp://192.168.1.108 -t <tasks>
```

Hydra was run with `-t 4`, `-t 6`, and `-t 10` (RDP's connection negotiation overhead meant higher parallelism did not translate into more completed authentication attempts; most runs completed only one or two full NTLM exchanges per invocation).

### 4.2 Timeline

| Date | Time (IST) | Event | Evidence |
|---|---|---|---|
| Nov 25 | 10:33 | Nmap confirms RDP (`ms-wbt-server`) open on 192.168.1.108 | [06](../screenshots/06-kali-nmap-rdp-recon-nov25.png) |
| Nov 25 | 10:34–10:38 | Hydra runs at `-t 4` and `-t 10` | [07](../screenshots/07-kali-hydra-rdp-attack-t4.png), [08](../screenshots/08-kali-hydra-rdp-attack-t10.png) |
| Nov 25 | 10:30–11:00 | Baseline: 929 total events, 1 authentication failure, 0 successes | [09](../screenshots/09-dashboard-baseline-before-attack.png) |
| Nov 25 | 10:34–10:37 | 4 hits of event 4625 (Logon Failure), rule 60122, level 5 | [10](../screenshots/10-events-4625-logon-failures.png) |
| Nov 25 | — | Alert detail confirms `data.win.eventdata.ipAddress: 192.168.1.110` (Kali) and `targetUserName: Shubham` | [11](../screenshots/11-event-4625-details-source-ip.png) |
| Nov 25 | — | `net accounts` confirms lockout threshold of 10 attempts | [12](../screenshots/12-net-accounts-lockout-policy.png) |
| Nov 25 | 11:00–11:26 | 14 hits of rule 60122 across a further attack run | [13](../screenshots/13-rule-60122-14-hits.png) |
| Nov 26 | 09:51 | Nmap re-confirms RDP open | [14](../screenshots/14-kali-nmap-rdp-recon-nov26.png) |
| Nov 26 | 10:33 | Hydra run at `-t 6` | [15](../screenshots/15-kali-hydra-rdp-attack-t6.png) |
| Nov 26 | 10:33 | Custom rule **100101** fires 12 times, level 12 | [16](../screenshots/16-rule-100101-fired-12-times.png) |
| Nov 26 | 10:30–11:00 | Window totals: 22 events, 12 at level 12 or above, 3 authentication failures, 0 successes | [17](../screenshots/17-dashboard-22-total-12-level12-alerts.png) |
| Nov 26 | 10:33:12 | Rule **60115** fires: "User account locked out (multiple login errors)" | [18](../screenshots/18-event-details-account-locked-out.png) |

### 4.3 Detection

**Built-in rule 60122** ("Logon Failure - Unknown user or bad password", level 5) fired on every individual failed RDP logon (Windows event 4625). It carried the attacker's source IP in `data.win.eventdata.ipAddress` and the targeted account in `targetUserName`.

**Custom rule 100101** was written to escalate repeated failures from the same source IP to a high-severity alert, mirroring the approach used in the earlier SSH lab (rule 100100):

```xml
<group name="local,windows,">
  <rule id="100101" level="12" frequency="2" timeframe="300">
    <if_matched_sid>60122</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <description>Persistent RDP brute force: repeated logon failures from the same source IP</description>
    <mitre>
      <id>T1110</id>
    </mitre>
  </rule>
</group>
```

Writing this rule surfaced an important lesson: the SSH rule's `<same_source_ip />` directive relies on Wazuh's generic `srcip` field, which the Windows RDP decoder does not populate. The fix was `<same_field>win.eventdata.ipAddress</same_field>`, which matches on the Windows-specific field the decoder actually fills in. The full XML is in [rules/rule-100101.md](../rules/rule-100101.md).

**Outcome:** the account locked out after repeated failures (rule 60115), which is a native Windows control working as intended, independent of Wazuh.

## 5. Scenario 2: Encoded PowerShell

### 5.1 Method

On the Windows VM, a base64-encoded PowerShell command was run to simulate a common attacker obfuscation technique:

```powershell
$command = 'Write-Host "Simulated recon"; whoami; Get-ComputerInfo | Select-Object WindowsProductName, OsArchitecture'
$bytes = [System.Text.Encoding]::Unicode.GetBytes($command)
$encoded = [Convert]::ToBase64String($bytes)
powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand $encoded
```

### 5.2 Timeline and detection

| Time (IST) | Event | Evidence |
|---|---|---|
| Nov 26, 10:54 | A new PowerShell process launches another PowerShell process with `-EncodedCommand`, `-WindowStyle Hidden` | [19](../screenshots/19-events-powershell-executable-dropped.png), [20](../screenshots/20-event-commandline-encoded-command.png) |
| Nov 26, 10:54:43 | **Rule 92057** fires: "Powershell.exe spawned a powershell process which executed a base64 encoded command", level 12 | [21](../screenshots/21-rule-92057-base64-encoded-command.png) |
| Nov 26, 10:54:43 | Rule 92057's MITRE mapping: `T1059.001`, tactic Execution, technique PowerShell | [22](../screenshots/22-rule-92057-mitre-t1059-001.png) |
| Nov 26, 11:18 | 8 hits of event 4104 (script block logging), **rule 91816**, level 4 | [23](../screenshots/23-event-4104-rule-91816-8-hits.png) |
| Nov 26, 11:18 | A 4104 event's `scriptBlockText` shows the fully decoded command in plain text, even though the process command line only showed base64 | [24](../screenshots/24-event-4104-scriptblocktext-decoded.png) |

### 5.3 Analysis

Both detections are built-in to Wazuh's Windows ruleset; no custom rule was needed for this scenario. This is itself a useful finding: Wazuh already has specific coverage for the "PowerShell spawning PowerShell with an encoded command" pattern, at an appropriately high severity (level 12) and with correct MITRE tagging.

The two rules work at different layers and demonstrate defense in depth:
- **Rule 92057** looks at process lineage and command-line arguments (Sysmon event 1 / Windows event 4688).
- **Rule 91816** (and PowerShell's own script block logging) captures the *decoded* script content, so even if an attacker's encoding evaded the process-level rule, the actual payload is still visible in `scriptBlockText`.

## 6. Scenario 3: Privilege escalation via group membership

### 6.1 Method

A new local account was created and added to the built-in Administrators group, simulating a backdoor admin account:

```powershell
net user backdoor P@ssw0rd123! /add
net localgroup Administrators backdoor /add
```

### 6.2 Timeline and detection

| Time (IST) | Event | Rule | Level | MITRE |
|---|---|---|---|---|
| Nov 27, 10:03:47 | Event 4720: user `backdoor` created by `Shubham` | 60109 | 8 | T1098, Persistence, Account Manipulation |
| Nov 27, 10:03:47 | Event 4732: `backdoor` added to the default **Users** group | 60170 | 5 | T1484, Defense Evasion / Privilege Escalation, Domain Policy Modification |
| Nov 27, 10:04:09 | Event 4732: `backdoor` added to the **Administrators** group | **60154** | **12** | T1484, Defense Evasion / Privilege Escalation, Domain Policy Modification |

Evidence: [25](../screenshots/25-event-4720-rule-60109-user-created.png), [26](../screenshots/26-event-4720-details-target-backdoor.png), [27](../screenshots/27-event-4732-rule-60154-60170-2-hits.png), [28](../screenshots/28-event-4732-details-administrators-group.png), [29](../screenshots/29-event-4732-details-users-group.png), [30](../screenshots/30-rule-60170-mitre-t1484.png), [31](../screenshots/31-rule-60154-mitre-t1484-level12.png).

### 6.3 Analysis

No custom rule was needed. Wazuh's built-in ruleset already distinguishes a routine group membership change (the automatic add to the default Users group, level 5) from a security-sensitive one (the Administrators group, level 12), and both were correctly attributed to the account that performed the action (`Shubham`) and the account that was created (`backdoor`).

One imprecision worth noting: Wazuh tags both group-change rules with **T1484 (Domain Policy Modification)**, which is really intended for Active Directory Group Policy changes, not local group membership edits on a standalone server. A more precise mapping for this specific action would be **T1098 (Account Manipulation)** or **T1136.001 (Create Account: Local Account)** — the mapping rule 60109 already uses correctly for the account-creation event. This is a minor but genuine limitation in Wazuh's default MITRE tagging for workgroup (non-domain) machines.

## 7. MITRE ATT&CK mapping summary

| Scenario | Technique | Tactic | Rule(s) | Custom rule? |
|---|---|---|---|---|
| RDP brute force | T1110 (Brute Force) | Credential Access | 60122, 100101 | Yes (100101) |
| Encoded PowerShell | T1059.001 (PowerShell) | Execution | 92057, 91816 | No |
| Privilege escalation | T1098 / T1484* | Persistence / Privilege Escalation | 60109, 60170, 60154 | No |

*See Section 6.3 for a note on the imprecision of the T1484 mapping for local (non-domain) group changes.

## 8. Lessons learned

1. **Field names differ between log sources.** A correlation directive that works for SSH (`<same_source_ip />`, which reads the generic `srcip` field) silently does nothing for Windows RDP events, which store the source IP under `win.eventdata.ipAddress`. The fix is `<same_field>` pointed at the exact field path, confirmed by inspecting a real alert's JSON before writing the rule.
2. **RDP's connection handshake reduces the brute-force "hit rate".** Compared to SSH, where nearly every Hydra attempt produced a logged failure, RDP's negotiation overhead meant many attempts never completed a full NTLM exchange, so fewer alerts were generated per attempt. Running the attack with lower parallelism (`-t 4`) was more reliable than higher parallelism (`-t 10`), since RDP servers are not built for many simultaneous connection attempts.
3. **Built-in detections often already cover common techniques.** Two of the three scenarios needed no custom rule at all; Wazuh's own Windows ruleset already detects encoded PowerShell execution and sensitive group membership changes at appropriate severity. Recognizing this, rather than writing a redundant custom rule, is itself a useful SOC skill.
4. **Script block logging defeats simple command-line obfuscation.** Even though the process command line only showed a base64 blob, `scriptBlockText` captured the real, decoded command, which is exactly the control's purpose.
5. **Not every MITRE tag is precise.** Wazuh's default ATT&CK mapping for local group changes (T1484) is built for a different (domain) context; a SOC analyst should sanity-check automatic tags rather than take them at face value.
6. **IP addresses on a bridged lab network change often.** Both the Wazuh server's and the Windows VM's addresses changed more than once during this project, breaking the agent connection each time. Troubleshooting that (checking `ossec.conf`, confirming the current IP, restarting the agent) was a recurring but realistic exercise in itself.

## 9. Evidence index

All screenshots are in the [`screenshots`](../screenshots/) folder, numbered in the order referenced above. The Windows VM's and Kali's IP addresses are private lab addresses. The MAC address shown by Nmap was redacted in both reconnaissance screenshots.
