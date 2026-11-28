# Windows Threat Detection with Sysmon and Wazuh

A hands-on SOC lab extending a Wazuh SIEM home lab to a Windows endpoint. Three attacker techniques — RDP brute force, encoded PowerShell execution, and local privilege escalation — were simulated and detected, with one custom correlation rule written and two scenarios caught entirely by Wazuh's built-in Windows ruleset.

**Full write-up:** [report/incident-report.md](report/incident-report.md)

**Companion project:** [wazuh-ssh-bruteforce-detection-lab](https://github.com/SUPREME-ZX/wazuh-ssh-bruteforce-detection-lab) — the earlier SSH brute-force lab this one builds on.

## What this lab demonstrates

- Deploying Sysmon and the Wazuh agent on a Windows Server 2025 endpoint
- Enabling Windows audit policy and PowerShell script block logging
- Simulating three MITRE ATT&CK techniques from an attacker machine and from the victim itself
- Writing a custom Wazuh correlation rule for Windows events, including diagnosing why a rule pattern that works for Linux/syslog silently fails for Windows events
- Recognizing when Wazuh's built-in ruleset already provides adequate detection, rather than reflexively writing custom rules
- Critically evaluating a SIEM's default MITRE ATT&CK tagging rather than taking it at face value

## Architecture

| Role | Machine | Details |
|---|---|---|
| SIEM | Wazuh server | Same server used in the companion SSH lab |
| Victim | Windows Server 2025 VM | Wazuh agent `windows-victim` (ID 002), Sysmon, audit policy and script block logging enabled |
| Attacker | Kali Linux | 192.168.1.110, Nmap and Hydra |

```
 Kali (attacker)  --- RDP brute force --->  Windows Server 2025 (Wazuh agent + Sysmon)
                                                        |
                                          Security / Sysmon / PowerShell logs
                                                        v
                                                  Wazuh server
                                          (built-in rules + custom rule 100101)
```

## Scenario summary

| # | Technique | MITRE | Detection | Custom rule? |
|---|---|---|---|---|
| 1 | RDP brute force (Hydra) | T1110 Brute Force | Built-in rule 60122 + custom rule **100101** (level 12) | Yes |
| 2 | Encoded PowerShell execution | T1059.001 PowerShell | Built-in rules **92057** (level 12) and 91816 | No |
| 3 | New local admin account | T1098 / T1484 | Built-in rules 60109, 60170, **60154** (level 12) | No |

All three techniques were detected. The RDP brute force also triggered Windows' own account lockout after repeated failures, and the encoded PowerShell command's real payload was recovered in full from script block logging even though the process command line was obfuscated.

## Repository structure

```
.
├── README.md
├── report/
│   └── incident-report.md      Full report: timeline, detection analysis, MITRE table, lessons learned
├── rules/
│   └── rule-100101.md          Custom RDP brute-force correlation rule, with the same_field fix explained
└── screenshots/                31 numbered screenshots covering setup and all three scenarios
```

## Key takeaways

- A correlation pattern that works for one log source (SSH/syslog) does not automatically work for another (Windows Security log); field names must be checked per decoder.
- Not every attack needs a custom rule — two of three scenarios here were fully covered by Wazuh's default Windows ruleset.
- Script block logging is a strong control against simple PowerShell obfuscation, independent of process-level detection.
- A SIEM's default MITRE ATT&CK tags are a starting point, not ground truth — they should be sanity-checked against the actual technique.

## Disclaimer

All attacks were performed in my own home lab against machines I own, for learning purposes only. The IP addresses shown are private lab addresses, and the attacker machine's MAC address was redacted from the Nmap screenshots.
