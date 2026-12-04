[README_Project3.md](https://github.com/user-attachments/files/35860401/README_Project3.md)

# Digital Forensics & Incident Response — Windows Incident Investigation & Evidence Analysis

> A controlled Windows DFIR laboratory that simulates `-EncodedCommand` PowerShell execution, a Windows Firewall modification, and Scheduled Task persistence, then follows the resulting telemetry through **Wazuh SIEM**, offline evidence acquisition with **KAPE**, and forensic hunting with **Chainsaw**. The investigation reconstructs the incident timeline, assesses impact, documents what was *not evidenced*, and validates remediation.

![Status](https://img.shields.io/badge/Status-DFIR_Workflow_Validated-brightgreen)
![Wazuh](https://img.shields.io/badge/Wazuh-4.x-blue)
![Tools](https://img.shields.io/badge/Tools-KAPE_%7C_Chainsaw-orange)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-T1059.001_%7C_T1053.005_%7C_T1562.004-red)
![Platform](https://img.shields.io/badge/Platform-Windows_11_%7C_Kali_Linux-informational)
![License](https://img.shields.io/badge/License-MIT-yellow)

**Controlled Simulation → Windows Security & PowerShell Telemetry → Wazuh Parsing & Rule 60228 → KAPE Acquisition → Chainsaw Hunting → Timeline Correlation → Eradication & Post-Remediation Validation**

> **Important — Controlled Simulation Notice:** References to an "attacker", "malicious activity", "backdoor", or "system compromised" in this repository describe **simulated behavior and its detection context** inside an isolated laboratory. The evidence does **not** establish the presence of a real-world malware infection. No real malware, credential theft, or unauthorized access is involved.

---

## Table of Contents

1. [Project Overview & Metadata](#1-project-overview--metadata)
2. [Objectives](#2-objectives)
3. [Scope & Evidence Classification Tiers](#3-scope--evidence-classification-tiers)
4. [Architecture & Logical Data Flow](#4-architecture--logical-data-flow)
5. [Laboratory Environment](#5-laboratory-environment)
6. [Step-by-Step Investigation Workflow & Capture Analysis (Steps 1–6)](#6-step-by-step-investigation-workflow--capture-analysis-steps-16)
7. [Incident Timeline & Event Correlation](#7-incident-timeline--event-correlation)
8. [Security Analysis, Impact Assessment & MITRE ATT&CK Mapping](#8-security-analysis-impact-assessment--mitre-attck-mapping)
9. [Incident Response, Remediation & Post-Validation](#9-incident-response-remediation--post-validation)
10. [Detection Gap Analysis](#10-detection-gap-analysis)
11. [Evaluation, Lessons Learned & Conclusion](#11-evaluation-lessons-learned--conclusion)
12. [Limitations & Evidence Retention Checklist](#12-limitations--evidence-retention-checklist)
13. [Suggested Repository Structure](#13-suggested-repository-structure)
14. [Reproduction Guide](#14-reproduction-guide)
15. [Security and Responsible Use](#15-security-and-responsible-use)
16. [Evidence Matrix (Figures 1–9)](#16-evidence-matrix-figures-19)
17. [Project Outcome & Portfolio Roadmap](#17-project-outcome--portfolio-roadmap)
18. [Author](#18-author)
19. [License](#19-license)

---

## 1. Project Overview & Metadata

This project documents the design, execution, and forensic validation of a controlled Windows incident investigation laboratory. It simulates suspicious PowerShell execution, a Windows Firewall modification, and Scheduled Task persistence, then follows the resulting telemetry through Wazuh, KAPE, and Chainsaw.

The investigation is intentionally framed as a **defensive DFIR exercise**. The simulated PowerShell payload uses controlled commands to generate observable security events without deploying a real malicious backdoor. The investigation correlates:

- process creation (Event ID `4688`),
- Scheduled Task creation (Event ID `4698`),
- PowerShell execution context,
- Wazuh detection (Rule `60228`), and
- offline Windows Event Log analysis.

The workflow extends beyond detection into **incident reconstruction, impact assessment, containment, eradication, recovery, validation, and detection-gap analysis**. The evidence supports a coherent execution-and-persistence storyline *within the collected scope*, while the report explicitly distinguishes **confirmed evidence** from **inference** and from **activity that was not evidenced**.

### End-to-End Investigation Workflow

1. **Controlled simulation** — elevated PowerShell runs a Base64 (`Unicode`) `-EncodedCommand` payload containing a firewall rule change and a Scheduled Task creation.
2. **Payload decoding** — the Base64 content is decoded before any conclusion is drawn.
3. **Process-creation evidence** — Event ID `4688` in Wazuh Discover.
4. **Persistence evidence** — Event ID `4698` and Wazuh Rule `60228`.
5. **Offline acquisition** — KAPE collects Windows Event Log artifacts.
6. **Forensic hunting** — Chainsaw hunts the collected logs with Sigma rules; output is treated as a triage workload.
7. **Timeline correlation, impact assessment, eradication, and point-in-time validation.**

### Metadata

| Item | Detail |
|---|---|
| **Author** | Labib Rahmattullah |
| **Role** | Security Operations Center (SOC) / Cybersecurity Engineer |
| **Evidence Period** | 21–23 September 2026 |
| **Target Host** | Windows 11 — `LAPTOP-0P6CIVM4`, `192.168.56.1`, Wazuh Agent ID `003` |
| **Environment** | Isolated Virtual Laboratory — Hyper-V / VirtualBox Host-Only Network |

---

## 2. Objectives

1. Demonstrate how Windows process and PowerShell telemetry can be used to reconstruct suspicious execution.
2. Identify and correlate a simulated Scheduled Task persistence mechanism using Event ID `4698`.
3. Validate Wazuh parsing and detection of the persistence event through Rule `60228`.
4. Collect Windows forensic evidence using KAPE and conduct event hunting using Chainsaw.
5. Reconstruct a chronological incident timeline from endpoint and SOC evidence.
6. Assess observable impact and document activity that was not evidenced within the investigation scope.
7. Perform controlled containment, eradication, recovery, and post-remediation validation.
8. Identify detection gaps and propose improvements for future SOC detection engineering.

---

## 3. Scope & Evidence Classification Tiers

### 3.1 Scope

The scope is limited to a **single Windows 11 endpoint** monitored by Wazuh in an isolated laboratory. The project covers controlled PowerShell execution, firewall modification, Scheduled Task persistence, Windows event collection, forensic hunting, incident correlation, and remediation validation. No real credential theft, malware deployment, or unauthorized access is performed.

> **Scope Clarification:** Unlike Project 1, Project 3 focuses on **DFIR incident reconstruction, offline KAPE evidence acquisition, Chainsaw Sigma hunting, impact assessment, and post-remediation validation**. The supplied Project 3 evidence does not demonstrate an end-to-end TheHive / Telegram / Active Response chain. Accordingly, this project **does not claim automated containment** via TheHive, Telegram, or Wazuh Active Response.

### 3.2 Evidence Classification Tiers

Every claim in this repository is tagged with one of three tiers so that confirmed evidence is never blended with hunting output or open scope limits.

| Tier | Meaning | Items in this project |
|---|---|---|
| ✅ **Validated / Confirmed Evidence** | Directly evidenced by a capture and central to the investigation storyline | Event ID `4688`; Event ID `4698`; PowerShell operational context; Wazuh Rule `60228`; KAPE acquisition; point-in-time Scheduled Task removal |
| 🔍 **Hunting Baseline / Triage Workload** | Real tool output that has **not** been reduced to confirmed findings | Chainsaw's `15,274` detections across `14,629` documents |
| ⚠️ **Not Evidenced / Scope Limitation** | Not identified in the collected scope, or documented without a dedicated capture | Credential Access, Privilege Escalation, Lateral Movement, Data Exfiltration; containment procedure (no dedicated capture); encoded PowerShell and firewall modification without dedicated standalone Wazuh alerts |

> **Reading "not evidenced":** it means the activity was not identified in the collected evidence and investigation scope. It does **not** prove the activity was impossible or absent outside that scope.

---

## 4. Architecture & Logical Data Flow

### 4.1 High-Level Architecture

```mermaid
flowchart LR
    subgraph SIM["Simulation Side"]
        K["Kali Linux /<br/>Controlled PowerShell"]
    end

    subgraph WIN["Windows 11 Target — LAPTOP-0P6CIVM4<br/>192.168.56.1 · Agent 003"]
        L1["Security Log<br/>4688 · 4698"]
        L2["PowerShell /<br/>Operational Log"]
        AG["Wazuh Agent"]
    end

    subgraph WZ["Wazuh Manager / Indexer — kali"]
        R["Rule 60228<br/>Scheduled Task Created"]
        D["Wazuh Discover"]
    end

    subgraph DFIR["Offline DFIR Toolkit"]
        KP["KAPE v1.3.0.2<br/>EventLogs target"]
        EV["521.3 MiB · 170 artefacts"]
        CS["Chainsaw<br/>+ Sigma rules"]
    end

    AN["SOC / DFIR Analyst<br/>Timeline Correlation,<br/>Eradication & Validation"]

    K -->|"controlled test activity"| WIN
    L1 --> AG
    L2 --> AG
    AG --> WZ
    R --> D
    WIN -->|"evidence acquisition"| KP
    KP --> EV
    EV --> CS
    D --> AN
    CS --> AN
    AN -->|"remediation commands"| WIN
```

### 4.2 Logical Data Flow

```text
 [1]  Controlled Simulation
        │   elevated PowerShell · -EncodedCommand payload
        ▼
 [2]  Windows Security / PowerShell Event Logs
        │   4688 · 4698 · PowerShell operational context
        ▼
 [3]  Wazuh Agent
        │   eventchannel collection
        ▼
 [4]  Wazuh Manager / Discover
        │   parsing into win.system / win.eventdata
        ▼
 [5]  Detection & Alert Validation
        │   Rule 60228 — "A scheduled task was created"
        ▼
 [6]  KAPE Evidence Collection
        │   EventLogs target → Zip container
        ▼
 [7]  Chainsaw Hunting
        │   Sigma rules → sigma.csv (hunting baseline)
        ▼
 [8]  Timeline / Correlation
        │   4688 + PowerShell + 4698 + Wazuh
        ▼
 [9]  Incident Response
        │   containment (procedure) · eradication
        ▼
 [10] Remediation Validation
          point-in-time Scheduled Task query
```

---

## 5. Laboratory Environment

| Role | Component / Software | Function |
|---|---|---|
| **Endpoint / Target** | Windows 11 + Wazuh Agent (`LAPTOP-0P6CIVM4`, `192.168.56.1`, Agent ID `003`) | Generates Windows Security and PowerShell telemetry and receives controlled simulation/remediation commands |
| **SIEM / Manager** | Wazuh Manager / Indexer (`manager.name: kali`) | Collects, parses, correlates, and displays endpoint telemetry |
| **Simulation Side** | Kali Linux / controlled commands | Initiates the controlled test activity used to generate forensic evidence |
| **Forensic Collection** | KAPE (`gkape v1.3.0.2`) | Collects Windows Event Log artifacts for offline analysis |
| **Forensic Hunting** | Chainsaw (with Sigma rules and `sigma-event-logs-all.yml` mapping) | Searches and triages collected Windows event evidence using detection rules / Sigma mappings |
| **Detection Layer** | Wazuh local rules | Maps observed events to detection logic and MITRE ATT&CK context |

The environment is an **isolated virtual laboratory** on Hyper-V / VirtualBox using a **host-only network**.

---

## 6. Step-by-Step Investigation Workflow & Capture Analysis (Steps 1–6)

### Step 1 — Controlled Incident Simulation (Figure 1)

The first stage generates a controlled execution chain that leaves multiple, independently observable Windows artifacts: PowerShell with an encoded command, a Windows Firewall change, and Scheduled Task creation.

**Procedure**

1. Execute the controlled PowerShell simulation from an elevated Windows PowerShell session.
2. Record the encoded PowerShell command and preserve the original event evidence.
3. Decode the Base64 content to determine the intended actions.
4. Use the decoded content as the basis for event correlation rather than treating the encoded string alone as proof of malicious behavior.

```powershell
$AttackCode = {
    Write-Host "T1059: Executing LotL Payload..." -ForegroundColor Red
    netsh advfirewall firewall add rule name="Win_Update_4444" dir=in action=allow protocol=TCP localport=4444
    schtasks /create /tn "Windows_Update_Check_System" /tr "cmd.exe /c echo 'Backdoor Active'" /sc daily /st 12:00
    Write-Host "T1053: Persistence Created. System Compromised." -ForegroundColor Red
}

$EncodedPayload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($AttackCode))
powershell.exe -EncodedCommand $EncodedPayload
```

Observed console output: `T1059: Executing LotL Payload...` → `Ok.` (the `netsh` result) → `SUCCESS: The scheduled task "Windows_Update_Check_System" has successfully been created.` → `T1053: Persistence Created. System Compromised.`

![Figure 1](assets/images/fig01-controlled-powershell-simulation.png)

> **Image analysis:** The capture shows the controlled activity used to generate the investigation artifacts: a firewall change and creation of the Scheduled Task used as the simulated persistence mechanism. The "Backdoor Active" and "System Compromised" strings are **simulation labels**, not evidence of a real compromise.

### Step 2 — PowerShell Encoded Command & Operational Context Analysis (Figures 2 & 3)

The process command line shows *execution context*; decoding provides the analyst with the *underlying command behavior*. The Base64 content was therefore decoded before conclusions were drawn.

**Figure 2 — Decoded Base64 content**

![Figure 2](assets/images/fig02-decoded-base64-payload.png)

The decoded output (six lines) exposes the same four-command sequence as Step 1: the `Write-Host` banner, `netsh advfirewall firewall add rule name="Win_Update_4444" dir=in action=allow protocol=TCP localport=4444`, `schtasks /create /tn "Windows_Update_Check_System" ...`, and the closing `Write-Host`. This gives the behavioral context needed to connect the PowerShell execution to the later firewall and Scheduled Task events.

> *Consistency check (analyst arithmetic):* the capture's output panel shows 384 characters and the input panel 1,024 Base64 characters. 384 UTF-16LE characters = 768 bytes, which encodes to exactly 1,024 Base64 characters — consistent with `-EncodedCommand`'s Unicode encoding.

**Figure 3 — PowerShell operational evidence (encoded script context)**

| Field | Value |
|---|---|
| `Image` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `OriginalFileName` / `Description` | `PowerShell.EXE` / Windows PowerShell |
| `FileVersion` | `10.0.26100.9278 (WinBuild.160101.0800)` |
| `ProcessId` | `14864` |
| `ParentProcessId` / `ParentImage` | `12824` / `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `User` / `ParentUser` | `LAPTOP-0P6CIVM4\acer` |
| `LogonId` | `0x343ba3` |
| `IntegrityLevel` | `High` |
| `TerminalSessionId` | `2` |
| `CurrentDirectory` | `C:\WINDOWS\system32\` |
| `CommandLine` | `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand <Base64>` |
| `UtcTime` | `2026-09-21 14:34:31.351` |
| `MD5` | `61F649A6FDC374A6BF36C860519E017C` |
| `SHA256` | `8BB6FA8C283B4D92120B1EF249A9B311B0F804D4CABBE9981159976C8BE76A5E` |
| `IMPHASH` | `2F87CE4617F593D7148B739BBF06D059` |

![Figure 3](assets/images/fig03-powershell-operational-context.png)

> **Image analysis:** This record provides the execution context around the encoded command. It is endpoint telemetry supporting the timeline — **not standalone proof of a malware family**. The hashes identify the legitimate Windows PowerShell binary that hosted the simulation. The "Cell contents" view does not display its source log or channel.

### Step 3 — Process Creation Evidence: Event ID `4688` (Figure 4)

Event ID `4688` establishes that PowerShell executed and exposes command-line context. It is the primary **execution-stage** artifact in the timeline.

**Procedure:** query process-creation telemetry in Wazuh Discover → locate the PowerShell process and inspect command-line fields → record timestamp, user context, process name, and command-line indicators → correlate with the decoded content and subsequent child-process activity.

| Wazuh Discover Field | Value |
|---|---|
| `_index` | `wazuh-alerts-4.x-2026.09.21` |
| `agent.id` / `agent.ip` / `agent.name` | `003` / `192.168.56.1` / `LAPTOP-0P6CIVM4` |
| `data.win.eventdata.commandLine` | `"C:\WINDOWS\System32\WindowsPowerShell\v1.0\powershell.exe" -EncodedCommand CgAgACAAIAAgAFcAcgBpAHQAZQAt…` (Base64 truncated in capture) |
| `data.win.eventdata.newProcessName` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `data.win.eventdata.newProcessId` | `0x3a10` |
| `data.win.eventdata.parentProcessName` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `data.win.eventdata.processId` | `0x3218` |
| `data.win.eventdata.subjectUserName` / `subjectDomainName` | `acer` / `LAPTOP-0P6CIVM4` |
| `data.win.eventdata.subjectLogonId` | `0x343ba3` |
| `data.win.eventdata.mandatoryLabel` | `S-1-16-12288` |
| `data.win.eventdata.tokenElevationType` | `%%1937` |
| `data.win.eventdata.targetLogonId` | `0x0` |
| `data.win.system.channel` / `computer` / `eventID` | `Security` / `LAPTOP-0P6CIVM4` / `4688` |

![Figure 4](assets/images/fig04-wazuh-event-4688.png)

> **Image analysis:** The Wazuh view shows process-creation evidence tied to the PowerShell execution. It establishes the execution stage and provides fields (logon ID, process IDs, user) that can be correlated with the later Scheduled Task event.

### Step 4 — Scheduled Task Persistence: Event ID `4698` & Wazuh Rule `60228` (Figures 5 & 6)

Event ID `4698` records Scheduled Task creation. The observed task name is `\Windows_Update_Check_System`.

**Procedure:** locate `4698` in the Windows/Wazuh event stream → inspect `win.eventdata.taskName` and the `taskContent` XML → compare the task name and action with the decoded command → record the Wazuh rule that parsed and alerted on the event.

**Figure 5 — Event ID `4698`**

| Wazuh Discover Field | Value |
|---|---|
| `_index` | `wazuh-alerts-4.x-2026.09.21` |
| `data.win.eventdata.taskName` | `\\Windows_Update_Check_System` *(JSON-escaped display of `\Windows_Update_Check_System`)* |
| `data.win.eventdata.taskContent` (visible portion) | Task XML v1.2 · `Date: 2026-09-21T21:34:32` · `Author: LAPTOP-0P6CIVM4\acer` · `URI: \Windows_Update_Check_System` · `CalendarTrigger` · `StartBoundary: 2026-09-21T12:00:00` · `ScheduleByDay` / `DaysInterval: 1` |
| `data.win.eventdata.parentProcessId` | `14864` |
| `data.win.eventdata.clientProcessId` | `4816` |
| `data.win.eventdata.subjectUserName` / `subjectLogonId` | `acer` / `0x343ba3` |
| `data.win.system.channel` / `eventID` | `Security` / `4698` |
| `data.win.system.eventRecordID` | `1191911` |
| `data.win.system.message` | `A scheduled task was created.` |

![Figure 5](assets/images/fig05-wazuh-event-4698.png)

> **Image analysis:** The event contains the Scheduled Task creation evidence, including task identity and task content — the direct endpoint artifact supporting the persistence stage.

**Figure 6 — Wazuh Rule `60228`**

| Wazuh Alert Field | Value |
|---|---|
| `rule.id` | `60228` |
| `rule.level` | `4` |
| `rule.description` | `A scheduled task was created` |
| `rule.firedtimes` | `4` |
| `rule.groups` | `windows`, `windows_security`, `ipsec` |
| `rule.mitre.id` | `T1053` |
| `rule.mitre.technique` | `Scheduled Task/Job` |
| `rule.mail` | `false` |
| `decoder.name` / `location` | `windows_eventchannel` / `EventChannel` |
| `manager.name` | `kali` |
| `data.win.system.providerName` / `severityValue` | `Microsoft-Windows-Security-Auditing` / `AUDIT_SUCCESS` |
| `data.win.system.systemTime` | `2026-09-21T14:34:32.1410217Z` |
| `timestamp` | `Sep 21, 2026 @ 21:34:31.973` |

![Figure 6](assets/images/fig06-wazuh-rule-60228.png)

> **Image analysis:** The Scheduled Task event was parsed and surfaced through Rule `60228`, demonstrating SOC visibility for the persistence stage **without claiming that every related activity generated an alert**.

> **Analyst notes (derived from the captures, not stated in the report):**
> - Rule `60228`'s `rule.mitre.tactic` lists *Execution, Persistence, Privilege Escalation*. These are **rule-level ATT&CK metadata**, not evidence of privilege escalation — that area remains *not evidenced* ([Section 8](#8-security-analysis-impact-assessment--mitre-attck-mapping)).
> - The visible portion of `taskContent` does not include the task's action element, so the "task action matches the decoded command" comparison rests on the task **name** and the Figure 1 console output.
> - The Discover `timestamp` (`21:34:31.973`) is ~0.17 s earlier than the event's `systemTime` (`14:34:32.141Z`) once a UTC+7 display offset is assumed — plausibly endpoint/manager clock offset. This was not investigated.

### Step 5 — Forensic Evidence Collection with KAPE (Figure 7)

After live telemetry was validated, KAPE was used to collect Windows Event Log evidence for offline analysis, preserving the relevant event artifacts and providing a repeatable evidence set for hunting.

**Procedure:** select the Windows Event Log artifacts → collect them into a dedicated forensic location → **retain the original evidence before any filtering or triage** → use the collected EVTX files as the input to Chainsaw.

```powershell
.\kape.exe --tsource C: --tdest D:\DFIR_Toolkit\Evidence_Data%d --tflush --target EventLogs --zip Project3_Evidence --gui
```

| `gkape v1.3.0.2` Setting | Value |
|---|---|
| Target source | `C:\` |
| Target destination | `D:\DFIR_Toolkit\Evidence_Data` (Flush ✔, Add `%d` ✔) |
| Target selected | `EventLogs` (Windows — *Event logs*) |
| Deduplicate | ✔ |
| Container / base name | `Zip` / `Project3_Evidence` |
| Module options | Not used |

**Collected evidence set (as loaded by Chainsaw, Figure 8):** `170` forensic artefacts, `521.3 MiB`, in the folder `2026-09-21T145947_Project3_Evidence`.

![Figure 7](assets/images/fig07-kape-evidence-collection.png)

> **Image analysis:** The KAPE configuration demonstrates the acquisition stage. The collected event logs become the offline evidence source for hunting and correlation. The step that stages the KAPE zip into the `Analysis_Result` folder read by Chainsaw is not captured.

### Step 6 — Chainsaw Forensic Hunting & Triage (Figure 8)

```powershell
# Working directory: D:\DFIR_Toolkit\Chainsaw\chainsaw_x86_64-pc-windows-msvc\chainsaw
.\chainsaw.exe hunt "D:\DFIR_Toolkit\Analysis_Result\2026-09-21T145947_Project3_Evidence" -s sigma/ --mapping mappings/sigma-event-logs-all.yml --csv --output "D:\DFIR_Toolkit\Analysis_Result\Chainsaw_Report"
```

| Chainsaw Output Metric | Value |
|---|---|
| Sigma rules loaded | `3,627` (`1,908` not loaded) |
| Forensic artefacts loaded (`.evtx`, `.evt`) | `170` (`521.3 MiB`) |
| Hunting duration | `00:02:24` (`170/170`) |
| Output file | `sigma.csv` |
| **Detections / documents** | **`15,274` detections found on `14,629` documents** |

![Figure 8](assets/images/fig08-chainsaw-hunting-output.png)

> 🔍 **These numbers are a hunting baseline, not a malicious-event count.** A detection total this large across the full event-log set is a **triage workload**. (Inference: detections exceed documents because a single document can match more than one rule.)

**Triage methodology (6 steps)**

1. Run Chainsaw against the collected EVTX evidence.
2. Record the initial detection volume as a **hunting baseline**.
3. Filter findings to the **incident timeframe**.
4. Prioritize the **affected endpoint** and relevant **user / process** context.
5. Cross-reference findings with Event ID `4688`, Event ID `4698`, PowerShell evidence, and Wazuh alerts.
6. Retain only findings that contribute to the incident storyline or the detection-gap analysis.

> **Image analysis:** The output demonstrates broad forensic visibility across the collected event logs. The large detection count is a triage workload rather than a count of confirmed malicious activity. The capture does not show the filtered, incident-relevant subset.

---

## 7. Incident Timeline & Event Correlation

The timeline reconstructs the incident from the strongest available evidence. Correlation is based on matching execution context, command content, process behavior, task name, and the corresponding Wazuh event.

| Phase | Evidence | Observed Activity | Correlation | Tier |
|---|---|---|---|---|
| **T0 — Execution** | `4688` / PowerShell | `powershell.exe` executes with `-EncodedCommand` | Establishes the initial execution stage | ✅ |
| **T0 — Analysis** | Decoded PowerShell | Decoded content contains firewall and Scheduled Task instructions | Provides behavioral context for subsequent events | ✅ |
| **T1 — Defense Modification** | Process / command evidence | `netsh.exe` is associated with the firewall change | Connects the decoded payload to the firewall behavior | ✅ payload & console output · ⚠️ no standalone `netsh` process or firewall-state capture |
| **T2 — Persistence** | `4698` | `\Windows_Update_Check_System` is created | Task identity matches the persistence action in the decoded command | ✅ |
| **T3 — SOC Detection** | Wazuh Rule `60228` | Scheduled Task creation is parsed and alerted | Centralized SOC detection of the persistence stage | ✅ |
| **T4 — DFIR Hunting** | KAPE + Chainsaw | Collected EVTX is searched and triaged | Extends the investigation from the live alert into offline evidence | 🔍 |

> **Correlation Finding:** The strongest evidence relationship is the match between the **decoded PowerShell command**, the **observed child-process behavior**, and the **exact Scheduled Task name** recorded by Event ID `4698`. Together these artifacts support one coherent controlled execution-and-persistence storyline.

### Field-Level Correlation Anchors (derived from Figures 3–5)

| Anchor | Figure 3 (PowerShell context) | Figure 4 (`4688`) | Figure 5 (`4698`) |
|---|---|---|---|
| Host | `LAPTOP-0P6CIVM4` | `LAPTOP-0P6CIVM4` | `LAPTOP-0P6CIVM4` |
| User | `LAPTOP-0P6CIVM4\acer` | `acer` | `acer` |
| Logon ID | `0x343ba3` | `0x343ba3` | `0x343ba3` |
| Encoded PowerShell PID | `ProcessId: 14864` | `newProcessId: 0x3a10` (= 14864) | `parentProcessId: 14864` |
| Launching PowerShell PID | `ParentProcessId: 12824` | `processId: 0x3218` (= 12824) | — |

> The hexadecimal-to-decimal conversions are analyst arithmetic. They show that the Scheduled Task creation (`4698`) was parented to the same PowerShell process (PID `14864`) that Event ID `4688` records as the `-EncodedCommand` process.

### Timestamp Anchors

| Time | Source | Event |
|---|---|---|
| `2026-09-21 14:34:31.351` (UTC) | Figure 3 `UtcTime` | Encoded PowerShell process created |
| `2026-09-21T14:34:32.141Z` | Figure 6 `systemTime` | Event ID `4698` logged |
| `2026-09-21T21:34:32` (task-local) | Figure 5 task XML `Date` | Task registration date inside the XML |
| `Sep 21, 2026 @ 21:34:31.973` | Figure 6 Discover `timestamp` | Rule `60228` alert |
| `2026-09-21T14:59:47` (folder name) | Figure 8 path | KAPE evidence folder `…145947_Project3_Evidence` |

---

## 8. Security Analysis, Impact Assessment & MITRE ATT&CK Mapping

### 8.1 Impact Assessment

| Area | Observed Result | Assessment | Tier |
|---|---|---|---|
| **Affected Endpoint** | Windows test endpoint | Execution and persistence artifacts were observed on the endpoint | ✅ |
| **User Context** | User `acer` | Associated with the observed PowerShell execution context | ✅ |
| **Execution** | PowerShell / `netsh` | Process-creation and command-line evidence observed | ✅ |
| **Persistence** | Scheduled Task | `\Windows_Update_Check_System` was created | ✅ |
| **Network Exposure** | Inbound TCP/4444 | Firewall modification was observed in the controlled simulation | ✅ |
| **Credential Access** | Not evidenced | No supporting evidence identified within the supplied collection | ⚠️ |
| **Privilege Escalation** | Not evidenced | No supporting evidence identified within the supplied collection | ⚠️ |
| **Lateral Movement** | Not evidenced | No supporting evidence identified within the supplied collection | ⚠️ |
| **Data Exfiltration** | Not evidenced | No supporting evidence identified within the supplied collection | ⚠️ |

> **Methodological note:** "Not evidenced" is used deliberately. It indicates the activity was **not identified in the collected evidence and investigation scope**; it does **not** prove the activity was impossible or absent outside that scope.

### 8.2 MITRE ATT&CK Mapping

| Technique | Technique Name | Evidence Basis |
|---|---|---|
| `T1059.001` | Command and Scripting Interpreter: PowerShell | PowerShell execution and encoded command observed |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | Event ID `4698` records creation of the simulated Scheduled Task |
| `T1562.004` | Impair Defenses: Disable or Modify System Firewall | Simulation modifies Windows Firewall to allow inbound TCP/4444 |

> The ATT&CK mappings describe **observed behavior in the controlled scenario**. They do not independently establish attacker intent or prove the presence of a real-world threat actor.

---

## 9. Incident Response, Remediation & Post-Validation

### 9.1 Containment

The response procedure identifies the affected endpoint and limits the simulated exposure before eradication. ⚠️ **The supplied capture set contains no dedicated containment screenshot for Project 3.** Containment is therefore documented as a **response procedure**, not as an independently verified or automated action.

### 9.2 Eradication

The simulated persistence mechanism and associated firewall modification were removed with controlled PowerShell remediation commands:

```powershell
Unregister-ScheduledTask -TaskName "Windows_Update_Check_System" -Confirm:$false
Remove-NetFirewallRule -DisplayName "Win_Update_4444" -ErrorAction SilentlyContinue
```

### 9.3 Recovery & Post-Remediation Validation (Figure 9)

After remediation, the Scheduled Task was queried again to determine whether the simulated persistence remained.

```powershell
# Before remediation — task present
Get-ScheduledTask -TaskName "Windows_Update_Check_System"
#   TaskPath  TaskName                     State
#   \         Windows_Update_Check_System  Ready

# After remediation — task absent
Get-ScheduledTask -TaskName "Windows_Update_Check_System"
#   Get-ScheduledTask : No MSFT_ScheduledTask objects found with property 'TaskName'
#   equal to 'Windows_Update_Check_System'.
#   CategoryInfo        : ObjectNotFound: (Windows_Update_Check_System:String) [Get-ScheduledTask], CimJobException
#   FullyQualifiedErrorId : CmdletizationQuery_NotFound_TaskName,Get-ScheduledTask
```

![Figure 9](assets/images/fig09-post-remediation-validation.png)

> **Image analysis:** The query returns no matching Scheduled Task object, supporting the conclusion that the simulated persistence task was no longer present **at the time of validation**.
>
> **This is a point-in-time observation**, not a claim of permanent deletion. Figure 9 validates the **Scheduled Task only**; no capture of the firewall rule's state after `Remove-NetFirewallRule` is included.

---

## 10. Detection Gap Analysis

The investigation separates **telemetry visibility** from **alerting**. A behavior may be logged and parsed successfully without generating a dedicated alert.

| Activity | Telemetry | Logged / Parsed | Alerted | Improvement |
|---|---|---|---|---|
| PowerShell `-EncodedCommand` | `4688` / PowerShell | Yes | Not separately demonstrated | Develop contextual detection for suspicious encoded PowerShell execution |
| Firewall Modification | Process / command-line evidence | Yes / observable | Not separately demonstrated | Add detection for `netsh advfirewall` rule creation and correlate with PowerShell context |
| Scheduled Task Creation | `4698` | Yes | **Yes — Rule `60228`** | Retain and tune task-context detection; evaluate false positives |

> **Tuning note:** Rule `60228` demonstrated detection of Scheduled Task creation in this lab scenario. It should **not** be described as "optimal" on the basis of one successful test; further tuning and additional benign/negative test cases are required to establish operational quality.

---

## 11. Evaluation, Lessons Learned & Conclusion

### 11.1 Evaluation of the DFIR Workflow

| Metric / Stage | Observed Result | Assessment |
|---|---|---|
| Evidence Collection | KAPE collected Windows Event Log artifacts | ✅ Collection stage demonstrated |
| Execution Visibility | Event ID `4688` and PowerShell evidence available | ✅ Sufficient for execution-stage reconstruction |
| Persistence Visibility | Event ID `4698` parsed by Wazuh | ✅ Direct evidence of Scheduled Task creation |
| Forensic Hunting | Chainsaw generated broad detection output | 🔍 Useful hunting source; requires triage |
| Correlation | `4688` + PowerShell + `4698` + Wazuh correlated | ✅ Supports a coherent controlled storyline |
| Eradication | Scheduled Task and firewall remediation executed | ✅ Controlled remediation performed |
| Validation | Scheduled Task query returned no matching task | ✅ Point-in-time remediation validation demonstrated |
| Automated Containment | No dedicated Project 3 evidence supplied | ⚠️ Not claimed as an automated capability |

### 11.2 Lessons Learned

1. Event correlation is more valuable than treating individual Windows events as isolated indicators.
2. Encoded PowerShell should be analyzed by decoding the content, then validating the resulting behavior against endpoint telemetry.
3. Scheduled Task creation provides a strong persistence artifact when combined with task XML and process-creation evidence.
4. Chainsaw output must be triaged; a large detection count is not equivalent to a large number of malicious events.
5. Remediation should always be followed by validation, so the report can distinguish an action *taken* from an action *confirmed*.
6. Detection engineering should separate **logging, parsing, alerting, and response** as distinct stages of the SOC workflow.

### 11.3 Final Conclusion

The controlled investigation reconstructed a Windows execution-and-persistence scenario involving PowerShell with `-EncodedCommand`. The decoded content was consistent with two observable behaviors: modification of the Windows Firewall to allow inbound TCP/4444, and creation of the Scheduled Task `\Windows_Update_Check_System`.

Event ID `4688` provided process-creation evidence for the PowerShell execution and related process activity, while Event ID `4698` provided direct evidence of Scheduled Task creation. Wazuh parsed and alerted on the Scheduled Task through Rule `60228`. KAPE and Chainsaw extended the investigation from live SOC telemetry into offline forensic collection and hunting.

The simulated persistence mechanism was removed, and post-remediation validation found no matching Scheduled Task at the time of verification. Within the supplied evidence scope, no evidence of credential access, privilege escalation, lateral movement, or data exfiltration was identified. The main improvement opportunities are **dedicated alerting for encoded PowerShell and firewall-rule modification**, plus **stronger evidence capture for containment and recovery phases**.

---

## 12. Limitations & Evidence Retention Checklist

### 12.1 Limitations & Evidence Handling Notes

1. The incident is a **controlled simulation** and must not be interpreted as a real malware infection.
2. Conclusions are limited to the Windows event, Wazuh, KAPE, and Chainsaw evidence supplied for this project.
3. **Containment and some recovery steps are documented but have no dedicated screenshots** in the supplied capture set.
4. Chainsaw's initial detection volume is treated as a **hunting workload**, not a malicious-event count.
5. Absence of evidence within the collected scope is **not proof** that an activity could not have occurred outside the scope.
6. Rule effectiveness should be validated with additional **positive and negative test cases** before production deployment.

### 12.2 Recommended Evidence Retention Checklist

The right-hand column maps each item to the captures in this repository (README mapping, not part of the original checklist).

| # | Artifact to Retain | In This Capture Set? |
|---|---|---|
| 1 | Original EVTX files collected before filtering | ✅ KAPE collection configured (Figure 7); loaded by Chainsaw (Figure 8) |
| 2 | Wazuh alert JSON for Event ID `4688` and Event ID `4698` | ✅ Discover views (Figures 4–6); raw JSON export not shown |
| 3 | Original and decoded PowerShell content | ✅ Figures 1–3 |
| 4 | Scheduled Task XML before remediation | ◐ Partially visible in `taskContent` (Figure 5) |
| 5 | Firewall state before and after remediation | ⚠️ Not captured |
| 6 | Containment evidence where available | ⚠️ Not captured |
| 7 | Post-remediation Scheduled Task and firewall validation | ◐ Task ✅ (Figure 9); firewall ⚠️ not captured |
| 8 | Chainsaw raw output and the incident-relevant filtered subset | ◐ Raw run output ✅ (Figure 8, `sigma.csv` created); filtered subset ⚠️ not shown |

### 12.3 Additional Capture-Coverage Observations

*Derived from the figures by the README author; not stated in the source report.*

- The firewall change is evidenced by the decoded payload and the `Ok.` output in Figure 1. **No capture shows the resulting firewall rule or a standalone `netsh.exe` process-creation event.**
- Figure 9 validates the Scheduled Task only; the firewall rule removal is **executed but not independently validated**.
- The KAPE destination (`Evidence_Data%d`) and the folder Chainsaw reads (`Analysis_Result\…_Project3_Evidence`) differ, and the staging step between them is not captured.
- No integrity hashes for the KAPE container are shown.

---

## 13. Suggested Repository Structure

```text
windows-dfir-incident-investigation/
├── README.md
├── LICENSE
├── SECURITY.md
├── docs/
│   ├── project-3-dfir-report.docx
│   ├── incident-timeline.md
│   ├── detection-gap-analysis.md
│   └── evidence-retention-checklist.md
├── scripts/
│   ├── 01-controlled-simulation.ps1        # $AttackCode, Base64 encoding, -EncodedCommand execution
│   ├── 02-decode-payload.ps1               # offline Base64 (UTF-16LE) decoding
│   └── 03-eradication-and-validation.ps1   # Unregister-ScheduledTask, Remove-NetFirewallRule, validation queries
├── dfir-commands/
│   └── kape-and-chainsaw.md                # KAPE collection + Chainsaw hunt commands
└── assets/
    └── images/
        ├── fig01-controlled-powershell-simulation.png
        ├── fig02-decoded-base64-payload.png
        ├── fig03-powershell-operational-context.png
        ├── fig04-wazuh-event-4688.png
        ├── fig05-wazuh-event-4698.png
        ├── fig06-wazuh-rule-60228.png
        ├── fig07-kape-evidence-collection.png
        ├── fig08-chainsaw-hunting-output.png
        └── fig09-post-remediation-validation.png
```

---

## 14. Reproduction Guide

> **Warning:** Run these steps **only on systems you own or are explicitly authorized to test**, inside an isolated laboratory. The simulation **creates an inbound allow rule for TCP/4444 and a daily Scheduled Task**. Always remove both afterwards (Step 5). Use an elevated PowerShell session.

### Step 1 — Controlled Simulation

```powershell
$AttackCode = {
    Write-Host "T1059: Executing LotL Payload..." -ForegroundColor Red
    netsh advfirewall firewall add rule name="Win_Update_4444" dir=in action=allow protocol=TCP localport=4444
    schtasks /create /tn "Windows_Update_Check_System" /tr "cmd.exe /c echo 'Backdoor Active'" /sc daily /st 12:00
    Write-Host "T1053: Persistence Created. System Compromised." -ForegroundColor Red
}
$EncodedPayload = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($AttackCode))
powershell.exe -EncodedCommand $EncodedPayload
```

### Step 2 — Decode the Payload (offline)

The original report decoded the string in a Base64 decoder (Figure 2). The equivalent offline PowerShell decoding below is provided for convenience (not shown in the original capture):

```powershell
[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($EncodedPayload))
```

### Step 3 — Verify Live Telemetry in Wazuh Discover

Suggested filters (field names as observed in the captures):

```text
data.win.system.eventID: 4688 AND data.win.eventdata.commandLine: *EncodedCommand*
data.win.system.eventID: 4698 AND data.win.eventdata.taskName: *Windows_Update_Check_System*
rule.id: 60228
```

### Step 4 — KAPE Acquisition, then Chainsaw Hunting

```powershell
# 4a. KAPE — collect Windows Event Logs into a zip container
.\kape.exe --tsource C: --tdest D:\DFIR_Toolkit\Evidence_Data%d --tflush --target EventLogs --zip Project3_Evidence --gui

# 4b. Chainsaw — hunt the collected evidence (adjust paths to your staging folder)
.\chainsaw.exe hunt "D:\DFIR_Toolkit\Analysis_Result\2026-09-21T145947_Project3_Evidence" -s sigma/ --mapping mappings/sigma-event-logs-all.yml --csv --output "D:\DFIR_Toolkit\Analysis_Result\Chainsaw_Report"
```

Then apply the [6-step triage methodology](#step-6--chainsaw-forensic-hunting--triage-figure-8) to `sigma.csv`. Preserve the original evidence before any filtering.

### Step 5 — Eradication & Validation

```powershell
# Confirm the task exists, then remove the simulated persistence and firewall rule
Get-ScheduledTask -TaskName "Windows_Update_Check_System"
Unregister-ScheduledTask -TaskName "Windows_Update_Check_System" -Confirm:$false
Remove-NetFirewallRule -DisplayName "Win_Update_4444" -ErrorAction SilentlyContinue

# Point-in-time validation (Figure 9) — expected: ObjectNotFound
Get-ScheduledTask -TaskName "Windows_Update_Check_System"

# Optional, closes the gap noted in Section 12.3 (not in the original capture set)
Get-NetFirewallRule -DisplayName "Win_Update_4444" -ErrorAction SilentlyContinue   # expected: no output
```

---

## 15. Security and Responsible Use

- Use this project for **defensive, blue-team, and DFIR learning purposes only**.
- Perform all testing in an **isolated laboratory** on systems you own or are explicitly authorized to assess. Keep the lab on a **host-only network**.
- Never run the simulation on production or third-party systems, and never swap the benign payload for real malware or real post-exploitation tooling.
- **Evidence handling:** preserve original evidence before filtering, work on copies, and record who collected what and when.
- **Screenshot and evidence sanitization:** before publishing, review every capture and redact sensitive values — SIDs, logon GUIDs, hostnames and IPs from non-lab environments, usernames, and any tokens or keys. Never commit raw production EVTX files, Wazuh credentials, or agent registration keys.
- Report security issues with this repository through `SECURITY.md`.

---

## 16. Evidence Matrix (Figures 1–9)

| Figure | Evidence | Investigation Phase | Purpose |
|---|---|---|---|
| Figure 1 | Controlled PowerShell simulation | Simulation | Generate the execution/persistence artifacts |
| Figure 2 | Decoded PowerShell content | Analysis | Determine the behavior represented by the encoded command |
| Figure 3 | PowerShell operational evidence | Telemetry | Provide execution context |
| Figure 4 | Event ID `4688` | Detection / telemetry | Establish process creation |
| Figure 5 | Event ID `4698` | Endpoint evidence | Establish Scheduled Task creation |
| Figure 6 | Wazuh Rule `60228` | SOC detection | Validate Scheduled Task detection |
| Figure 7 | KAPE collection | Evidence acquisition | Collect Windows event artifacts |
| Figure 8 | Chainsaw hunting | Forensic triage | Search and filter collected event evidence |
| Figure 9 | Post-remediation validation | Response validation | Confirm the task is no longer present at validation time |

---

## 17. Project Outcome & Portfolio Roadmap

### 17.1 Project Outcome

```text
Controlled Simulation (-EncodedCommand · netsh · schtasks)
        │
        ▼
Windows Event Logs ── 4688 · 4698 · PowerShell context
        │
        ▼
Wazuh Agent ──► Wazuh Manager / Discover
        │
        ├──► Rule 60228 (L4, T1053) ........ ✅ Persistence detected
        ├──► Encoded PowerShell ............ ⚠️ logged/parsed, no dedicated alert
        └──► Firewall modification ......... ⚠️ observable, no dedicated alert
        │
        ▼
KAPE (EventLogs) ──► 170 artefacts · 521.3 MiB
        │
        ▼
Chainsaw + Sigma ──► 15,274 detections / 14,629 documents ... 🔍 triage workload
        │
        ▼
Timeline Correlation: decoded payload ⇄ PID 14864 ⇄ \Windows_Update_Check_System
        │
        ▼
Impact: execution ✅ · persistence ✅ · TCP/4444 exposure ✅
        credential access · privilege escalation ·
        lateral movement · data exfiltration ... ⚠️ not evidenced
        │
        ▼
Containment (procedure, no capture) ──► Eradication ──► Get-ScheduledTask = ObjectNotFound
                                                         ✅ point-in-time validation
```

### 17.2 Portfolio Roadmap

| Project | Focus | Status |
|---|---|---|
| **Project 1** | SOC Operations — Wazuh / TheHive / Telegram | ✅ Completed / Validated |
| **Project 2** | Detection Engineering & Endpoint Visibility — Windows Backdoor & Persistence | ✅ Completed / Validated |
| **Project 3** | DFIR & Incident Investigation — Windows Evidence Analysis with KAPE & Chainsaw *(this repository)* | ✅ Completed / Validated |
| **Project 4** | Mini Enterprise SOC — Multi-Source Correlation | 🔜 Planned |

---

## 18. Author

**Labib Rahmattullah**
Security Operations Center (SOC) / Cybersecurity Engineer

- LinkedIn: [linkedin.com/in/labib-rahmattullah](https://linkedin.com/in/labib-rahmattullah)
- GitHub: [github.com/labibrahmattullah](https://github.com/labibrahmattullah)

---

## 19. License

This project is licensed under the **MIT License**.

```text
MIT License

Copyright (c) 2026 Labib Rahmattullah

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
