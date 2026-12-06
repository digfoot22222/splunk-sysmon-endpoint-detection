# Windows Endpoint Threat Detection with Splunk, Sysmon, Sigma & YARA

| Metadata | Details |
| :--- | :--- |
| **Author** | Livinus Chibueze Nriaka |
| **Domain** | Endpoint Threat Hunting · SIEM Detection Engineering |
| **SIEM & Telemetry** | Splunk Enterprise · Microsoft Sysmon (`Event IDs 1 & 11`) |
| **Detection Rules** | Splunk SPL · Sigma (YAML) · YARA |
| **MITRE ATT&CK** | `T1059.001` · `T1027` · `T1204` |
| **Incident Verdict** | **True Positive** — Obfuscated PowerShell Execution & Public Staging Artifact |

---

## 1. Executive Summary

Standard Windows Security logs do not capture full command-line arguments or parent-child process lineage required for Tier-1/Tier-2 threat hunting. In this lab, **Microsoft Sysmon** telemetry (`Microsoft-Windows-Sysmon/Operational`) was ingested into **Splunk Enterprise** (`index=sysmon_sec`) to detect Base64-encoded PowerShell execution and unauthorized script drops in `C:\Users\Public\`.

---

## 2. Telemetry Architecture

```text
+---------------------------------------+     Sysmon XML Telemetry     +-----------------------------------+
|      Monitored Windows Endpoint       | ---------------------------> |         Splunk Enterprise         |
|  Sysmon Event ID 1 (Process Create)   |   (Universal Forwarder /     |  Index: sysmon_sec                |
|  Sysmon Event ID 11 (File Create)     |    XML Event Ingestion)      |  SPL Correlation & Triage Alerts  |
+---------------------------------------+                              +-----------------------------------+
```

---

## 3. Detection Engineering (Splunk SPL, Sigma & YARA)

### Splunk SPL Queries
```spl
# Detect Encoded PowerShell Execution (Sysmon Event ID 1)
index=sysmon_sec EventCode=1 Image="*\\powershell.exe"
| where like(CommandLine, "%-enc%") OR like(CommandLine, "%-EncodedCommand%") OR like(CommandLine, "%C:\\Users\\Public\\%")
| table _time, Computer, User, ParentImage, Image, CommandLine

# Detect Suspicious Script Staging in Public Folders (Sysmon Event ID 11)
index=sysmon_sec EventCode=11
| where like(TargetFilename, "%\\Users\\Public\\%") AND (like(TargetFilename, "%.ps1") OR like(TargetFilename, "%.bat"))
| table _time, Computer, Image, TargetFilename
```

### Vendor-Neutral Sigma Rule (`custom_encoded_powershell.yml`)
```yaml
title: Suspicious Encoded PowerShell Execution from User Directory
status: experimental
logsource:
    category: process_creation
    product: windows
detection:
    selection:
        Image|endswith: '\powershell.exe'
        CommandLine|contains:
            - ' -enc '
            - ' -EncodedCommand '
            - 'C:\Users\Public\'
    condition: selection
level: high
tags:
    - attack.execution
    - attack.t1059.001
```

### YARA File Artifact Rule (`detect_suspicious_ps_dropper.yar`)
```yara
rule Suspicious_Public_PowerShell_Artifact {
    meta:
        author = "Livinus Chibueze Nriaka"
        mitre_attack = "T1059.001"
    strings:
        $s1 = "FromBase64String" nocase
        $s2 = "Invoke-Expression" nocase
        $s3 = "SOC_SIMULATION_MARKER" ascii
    condition:
        any of ($s1, $s2, $s3)
}
```

---

## 4. Triage Findings & Remediation

* **False-Positive Check:** Inspected `ParentImage` (`explorer.exe`) and confirmed `C:\Users\Public\update_helper.ps1` was an unsigned script created by an interactive user session rather than an enterprise management tool.
* **Extracted IOCs:** `C:\Users\Public\update_helper.ps1` · `powershell.exe -EncodedCommand`
* **Remediation:** Enable PowerShell Script Block Logging (`Event ID 4104`), enforce Constrained Language Mode, and block script execution from `C:\Users\Public\` via AppLocker/WDAC.
