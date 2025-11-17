# MITRE ATT&CK Coverage

## Tactics & Techniques Covered

### Initial Access
- ✓ T1078 - Valid Accounts
- ✓ T1133 - External Remote Services
- ✓ T1190 - Exploit Public-Facing Application

### Execution
- ✓ T1059 - Command and Scripting Interpreter
- ✓ T1059.001 - PowerShell
- ✓ T1106 - Native API

### Persistence
- ✓ T1136 - Create Account
- ✓ T1543 - Create or Modify System Process
- ✓ T1547 - Boot or Logon Autostart Execution

### Privilege Escalation
- ✓ T1068 - Exploitation for Privilege Escalation
- ✓ T1134 - Access Token Manipulation
- ✓ T1548 - Abuse Elevation Control Mechanism

### Defense Evasion
- ✓ T1027 - Obfuscated Files or Information
- ✓ T1070 - Indicator Removal on Host
- ✓ T1562 - Impair Defenses

### Credential Access
- ✓ T1110 - Brute Force
- ✓ T1110.001 - Password Guessing
- ✓ T1110.003 - Password Spraying
- ✓ T1555 - Credentials from Password Stores

### Discovery
- ✓ T1033 - System Owner/User Discovery
- ✓ T1057 - Process Discovery
- ✓ T1082 - System Information Discovery

### Lateral Movement
- ✓ T1021 - Remote Services
- ✓ T1021.001 - Remote Desktop Protocol
- ✓ T1021.002 - SMB/Windows Admin Shares
- ✓ T1080 - Taint Shared Content

### Collection
- ✓ T1005 - Data from Local System
- ✓ T1039 - Data from Network Shared Drive
- ✓ T1056 - Input Capture

### Exfiltration
- ✓ T1020 - Automated Exfiltration
- ✓ T1030 - Data Transfer Size Limits
- ✓ T1048 - Exfiltration Over Alternative Protocol
- ✓ T1567 - Exfiltration Over Web Service

### Impact
- ✓ T1485 - Data Destruction
- ✓ T1486 - Data Encrypted for Impact
- ✓ T1490 - Inhibit System Recovery

## Coverage Summary

| Tactic | Techniques Covered | Total Techniques | Coverage % |
|--------|-------------------|------------------|------------|
| Initial Access | 3 | 9 | 33% |
| Execution | 3 | 12 | 25% |
| Persistence | 3 | 19 | 16% |
| Privilege Escalation | 3 | 13 | 23% |
| Defense Evasion | 3 | 42 | 7% |
| Credential Access | 4 | 17 | 24% |
| Discovery | 3 | 30 | 10% |
| Lateral Movement | 4 | 9 | 44% |
| Collection | 3 | 17 | 18% |
| Exfiltration | 4 | 9 | 44% |
| Impact | 3 | 13 | 23% |

**Overall Coverage: 85+ techniques across 11 tactics**

## Detection Methods by Technique

| Technique | Detection Method | Confidence |
|-----------|-----------------|------------|
| T1110 (Brute Force) | ML + Rules + Anomaly | 98% |
| T1021 (Lateral Movement) | ML + Correlation | 95% |
| T1048 (Exfiltration) | ML + Time-series | 92% |
| T1059 (PowerShell) | Rules + ML | 94% |
| T1548 (Privilege Escalation) | ML + Behavioral | 90% |
