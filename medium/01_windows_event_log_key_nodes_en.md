# Where Are the Critical Nodes in Windows Event Logs? Reverse-Engineering Actionable Detection Nodes from 278 Attack Samples

*A data-driven empirical study of 37,364 events, 150 log-node combinations, why 79% of all records live in two raw ETW-RPC traces, and seven empirically verified traps that break detection rules.*

**Reading time:** about 24 minutes · **Topics:** Windows Security, Detection Engineering, DFIR, SIEM, Threat Hunting

> **TL;DR**
> - I parsed all **278 `.evtx` files and 37,364 events** in the public sample repository [`sbousseaden/evtx-attack-samples`](https://github.com/sbousseaden/evtx-attack-samples), yielding **150 `(Channel, Provider, Event ID)` node combinations**.
> - **79.0% of all records come from just two files**: `CA_PetiPotam_etw_rpc_efsr_5_6.evtx` and `etw_rpc_zerologon.evtx`. Both are raw ETW-RPC traces without a `System.Channel`. A detection program limited to Security and Sysmon would miss this entire 29,524-record trace.
> - A “critical node” is not an Event ID ranking; it is the combination of **(Channel, Provider, Event ID, Task/Level, key fields and observed values, joinable keys)**. Without the last two items you have a list, not an actionable detection node.
> - This article provides a node map across ATT&CK phases, XPath starting points that can be pasted into Event Viewer, and traps observed directly in the data: mislabeled Sysmon `RuleName`, the `ProcessGuid` versus `ProcessGUID` case difference, the `GrantedAccess` bitmask, the anonymous-logon `LogonId=0x3e6` exception, MSSQL 18456 with `Level=0`, empty 4688 command lines, and `1102` as a collection-boundary forensic trap.

---

## 1. Introduction: Why a “Critical Node” Is Not an Event ID List

Almost every Windows event log cheat sheet tells you to look at 4624, 4688, Sysmon 1, Sysmon 10, and PowerShell 4104. Those answers are all correct, but incomplete. After working with the raw data, the more common failure patterns are:

- You know to look at **Sysmon EID 8**, but write the field as `SourceProcessGUID`, while the raw event actually uses `SourceProcessGuid`;
- You filter with `Level=4` without realizing that almost all Security events have `Level=0` (the only exception in this corpus is 24 records of 1102 log-clearing at `Level=4`), and even MSSQL 18456 logon-failure events use `Level=0`;
- You rely on the author's Sysmon configuration `RuleName` to classify T1003, but that field is a hand-written rule label; the data contains mislabels and `undefined`;
- You assume 4688 always shows the process command line, but every 4688 `CommandLine` in this corpus is an empty string;
- You see 1102 (Security log cleared) and conclude the attacker wiped the logs, only to discover that in these samples it is always the first record in the file and `EventRecordID` continues into the attack — it is a **collection boundary**, not an attack ending.

Therefore, this article defines a log node as a queryable, verifiable quadruple:

> **Log node = (Channel / Provider / Event ID / required attributes) + (key fields and values sufficient to separate attack from background) + (fields usable to join with other events).**

With that definition, this article answers three questions:

1. **What does this public sample repository actually contain?** Which channels and nodes are high-volume, and which are high-value?
2. **What are the critical nodes for execution, credential access, persistence, lateral movement, and defense evasion?** What are their key fields and values observed in this corpus?
3. **Which implementation details cause rules to fail or over-alert?** How do we write conservative, replayable XPath starting points, and how do we avoid biases in the data itself?

> **Methodological boundary, stated up front:** This is a public red-team sample repository manually constructed by a security researcher. It is not an enterprise production environment and not a statistical sample survey. Every number and conclusion in this article is a **descriptive analysis of these 278 files**. Its purpose is to build a reproducible node list and test corpus, not to estimate the false-positive rate or universal coverage of a real SIEM.

---

## 2. Data and Method

### 2.1 Corpus

The analysis target is the GitHub project [`sbousseaden/evtx-attack-samples`](https://github.com/sbousseaden/evtx-attack-samples) (HEAD at analysis time: `4ceed2f4706daf601c212a8f91c113dd85349a2c`). Directories are grouped into 11 attack-technique categories; file counts and event counts are:

- AutomatedTestingTools: 8 files / 800 records
- C2: 6 files / 1,969 records
- **Credential Access: 39 files / 29,853 records** (29,524 of these come from 2 ETW-RPC files)
- Defense Evasion: 36 files / 431 records
- Discovery: 11 files / 172 records
- Execution: 34 files / 541 records
- Lateral Movement: 47 files / 1,288 records
- Other: 8 files / 750 records
- Persistence: 22 files / 411 records
- Privilege Escalation: 66 files / 1,142 records
- Root directory: 1 file / 7 records

This distribution is itself the first important finding: **the event count of an attack category does not equal its defensive importance.** Persistence has only 411 records, yet includes service installation, registry persistence, scheduled tasks, and WMI subscriptions. Credential Access rises to 29,853 records mainly because of two large ETW-RPC traces. Prioritizing purely by event volume puts attention in the wrong place.

### 2.2 Parsing and Annotation

- Rust [`evtx_dump`](https://github.com/omerbenamram/evtx) (`-o jsonl --separate-json-attributes`) converted all 278 `.evtx` files into 278 JSONL files, with **0 parse failures and 0 skipped events**.
- Python scripts computed statistics for every `(Channel, Provider, Event ID)` combination: Task, Level, Opcode, Qualifiers, named and unnamed fields, `UserData` structure, observed values, and file provenance.
- I produced file-by-file deep notes for **150 representative samples** (attack chain, critical nodes, observed values, noise, and traps), and additionally generated automatic node cards for all 278 files so that long-tail files are also covered.
- XPath statements in this article use a conservative XPath 1.0 subset, checked with ElementTree/lxml for well-formedness and for whether referenced fields exist in that node. They have **not yet been replayed one by one in real Windows Event Viewer**; before production use, validate them on a target host with `Get-WinEvent -FilterXPath`.

### 2.3 Figure 1: Named-Channel Volume Versus Raw ETW

![Figure 1: Event counts per named channel; raw ETW-RPC traces are excluded from this chart](assets/fig1_named_channel_volume.png)

*Figure 1: Event count and file count for the top 12 named channels. The two ETW-RPC traces without a `System.Channel` total 29,524 records (79.0% of all 37,364 records) and are excluded from this chart. Source: `parsed/*.jsonl`.*

Among named channels, **Sysmon/Operational ranks first with 3,241 records / 193 files**, followed by **Security with 1,577 records / 54 files**, **BITS-Client/Operational with 1,548 records / 3 files**, and **RdpCoreTS/Operational with 794 records / 3 files**. Note that BITS contributes 1,548 records from only 3 files—close to, but slightly fewer than, Security's 1,577 (29 fewer), while Sysmon's 3,241 records are spread across 193 files; file count and event count must be read together.

---

## 3. Results: Six Families of Cross-Phase Critical Nodes

The nodes below are grouped by their position in the attack chain. Each group first gives the core node combination, then representative values and common pitfalls.

### 3.1 Execution and Scripts: Sysmon 1, PowerShell 4104, and 4688

**Sysmon Event ID 1 (Process Create)** is the starting point at the process level. Key fields are `Image`, `CommandLine`, `ParentImage`, `ParentCommandLine`, `User`, `Hashes`, and `ProcessGuid`/`ProcessId`. In this corpus it provides the process lineage and command line missing from 4688; for example, the parent-child relation in `cmd.exe → ppldump.exe → lsass.exe` is linked through Sysmon 1 and 10.

**PowerShell has three types of logs with different content depth:**

- Classic **EID 800** in `Windows PowerShell` contains only a parameter summary, not the full script content.
- **EID 4104** in `Microsoft-Windows-PowerShell/Operational` provides `ScriptBlockText`, `ScriptBlockId`, `MessageNumber`, `MessageTotal`, and `Path`. This corpus has only 4 records / 3 files; one has `Path='C:\Users\Public\lsass_wer_ps.ps1'`, and its `ScriptBlockText` includes a script that handles LSASS memory through the Windows Error Reporting mechanism. The other 4104 records have an empty-string `Path`. Relying on 800 to recover script content is futile.
- Windows also has **4103 (Module Logging)**, but it does **not appear in this corpus (0 records)**; this corpus has **WinRM Operational 169/193/91**. The `username` and `authenticationMechanism` (observed as `NTLM` in this corpus) on 169 are indicators of remote PowerShell ingress.

**Security 4688:** In this corpus, **every `CommandLine` is an empty string** (the collection environment did not enable command-line auditing). It can still use `NewProcessName` and `ParentProcessName` to associate process creation, but it is not a command-line source. This is the best example of the difference between “the node exists” and “the field is usable.”

**MSSQL:** Two easily overlooked Application-channel nodes:

- `MSSQLSERVER` **EID 15457**: the data uses **unnamed `<Data>` elements**, so positional indexing is required. Observed `Data[1]` is the option name (`show advanced options`, `xp_cmdshell`), `Data[2]` is the old value `0`, and `Data[3]` is the new value `1`. To catch `xp_cmdshell` being re-enabled, positional indexing is more reliable than guessing field names.
- `MSSQLSERVER` **EID 18456**: failed logon, with `Level=0`, `Qualifiers=49152`, and no `Security_attributes`. `Data[1]` is the user (for example `sa`), `Data[2]` is the failure reason with a leading space (`" Reason: Password did not match that for the login provided."`), and `Data[3]` is `" [CLIENT: 10.0.2.17]"`. Filtering by `Level=4` or looking for named `Data[@Name='...']` misses the event entirely.

### 3.2 Credential Access and Privilege Escalation: Sysmon 10, 4662, 4768/4769/4771

**Sysmon EID 10 (ProcessAccess)** is not just about `TargetImage=lsass.exe`; the core is the bit combination in `GrantedAccess`. This corpus contains many observed values: `0x1410` (56 records), `0x1fffff` (65 records), `0x1f1fff`, `0x1014c0`, `0x1010`, `0x1000`, `0x800`, and `0x147a` (the only record in this corpus is teamviewer-dumper's Frida helper `frida-winjector-helper-32.exe` accessing `TeamViewer.exe`, an attack tool rather than a normal tool), among others. If a rule matches only `0x1fffff`, it will miss accesses that request only `PROCESS_VM_READ` (`0x10`). Use a bitmask (`granted & 0x10`) or Event Viewer XPath `band(Data[@Name='GrantedAccess'], 16)`, then build a baseline from `SourceImage`, `CallTrace`, and temporal context.

**Security EID 4662 (Directory Service object access)** is the core node for DCSync. Observed key values:

- `ObjectServer='DS'`
- `AccessMask='0x100'`
- `Properties` contains replication-rights GUIDs such as `{1131f6aa-…}` for `DS-Replication-Get-Changes` and `{1131f6ad-…}` for `DS-Replication-Get-Changes-All`; other extended GUIDs also appear in `%{…}` form.

This corpus has 33 records of 4662, 3 of which are routine replication background from the domain-controller computer account `DC1$`. **DCSync rules must exclude computer accounts (account names ending in `$`)**, and confirm that “Audit Directory Service Access” plus an appropriate SACL are enabled in the domain. The prerequisite event for an ACL change is **5136** (`nTSecurityDescriptor`); this corpus shows `OperationType` values `%%14675`/`%%14674` and `OpCorrelationID` that can link old and new values.

**Kerberos/NTLM authentication nodes:**

- **4768** (TGT request; requires “Audit Kerberos Authentication Service”): `TargetUserName`, `ServiceName`, `TicketEncryptionType`, `IpAddress`, `Status`. **4771** (Kerberos pre-auth failure): `Status='0x18'`, `ServiceName='krbtgt/THREEBEESCO.COM'`, etc.
- **4769** (TGS request): the key is `TicketEncryptionType`. **`0x12` is AES256-CTS-HMAC-SHA1-96; `0x17` is RC4-HMAC**. Both 4769 records in this corpus are normal machine-account tickets using `0x12`, not Kerberoasting. Do not guess from the presence of 4769 or a hex value.
- **4776** (NTLM credential validation, with the outcome in `Status`; all 12 records in this corpus are `0x0`, success) and **4625** (logon failure): the former uses `TargetUserName`, `Workstation`, and `Status`; the latter uses `LogonType`, `IpAddress`, `Status`, and `AuthenticationPackageName`.
- **4624** `TargetLogonId` is the join key for subsequent events (see 3.7), except for anonymous logons as described in the traps section.

**ETW-RPC nodes for ZeroLogon/PetitPotam:** Neither appears in the Security channel. They appear in `Microsoft-Windows-RPC` EID 5/6 traces that have no `System.Channel`, identified by `InterfaceUuid` + `ProcNum`:

- **MS-EFSR** (PetitPotam): `InterfaceUuid='{c681d488-d850-11d0-8c52-00c04fd90f7e}'`, `ProcNum=0` (`EfsRpcOpenFileRaw`). This corpus has 1 EID 5 and 1 EID 6, with `Endpoint` `\pipe\lsarpc` and `\pipe\lsass` respectively, `NetworkAddress` `\\10.0.2.14` / `NULL`, `Protocol=2`, and `AuthenticationLevel=1`.
- **MS-NRPC** (ZeroLogon): `InterfaceUuid='{12345678-1234-abcd-ef00-01234567cffb}'`, `ProcNum=4` (`NetrServerReqChallenge`), `15` (`NetrServerAuthenticate2`), and `30` (`NetrServerPasswordSet2`). The corpus shares 5 EID 6 records, with `Endpoint` a dynamic port `49668`, `Protocol=1`, `AuthenticationLevel=1`, and `AuthenticationService=0`.

Note that the **MS-NRPC GUID looks very similar to LSARPC/SAMR**: `{12345678-…cffb}` is Netlogon, `{12345778-…89ab}` is LSARPC, and `{12345778-…89ac}` is SAMR. A few characters distinguish completely different protocols.

### 3.3 Persistence and Privilege Escalation: Sysmon 12/13, 4698/4702, 7045, WMI 19/20/21

**Sysmon EID 12/13 (Registry)** is the main source for registry persistence:

- EID 12 has `EventType` values `CreateKey`, `DeleteKey`, and `DeleteValue`; `DeleteValue` has no `Details`.
- EID 13 has `EventType='SetValue'` and includes `TargetObject` and `Details`. Observed `Details` may be `Binary Data`, and default-value paths end with `\(Default)` (for example `HKLM\SECURITY\Policy\Secrets\$MACHINE.ACC\CurrVal\(Default)`); rules must not omit that suffix.
- `TargetObject` values covered in this corpus include Run keys, the `Debugger` value under Image File Execution Options, Winlogon `Shell`, `AppInit_DLLs`, and LSA/SSP and SAM-related paths. **Sysmon 11 (FileCreate)** covers Startup files, scheduled-task `.xml` files, and dropped DLLs.

**Security 4698/4699/4702** (scheduled-task creation/deletion/update) requires the “Audit Other Object Access Events” SACL. Observed `TaskName` values include `\CYAlyNSS` and `\FullPowersTask`; `TaskContent` is embedded XML, suitable for substring matching in a SIEM but not for direct equality comparison in XPath. **System 7045** (service installation) has key fields `ServiceName`, `ImagePath`, `ServiceType`, `StartType`, and `AccountName`; observed service names in this corpus include `spoolfool`, `remotesvc`, and `WinPwnage`. **System 7036** records service state changes (see the traps section).

**WMI persistence:** Sysmon EID 19 (`EventNamespace`/`Name`/`Query`; all 4 `EventNamespace` records in this corpus are `root\CimV2`/`root\cimv2`, with sample names `AtomicRedTeam-WMIPersistence-Example` and `BotFilter82`), 20 (`Operation`/`User`/`Name`/`Type`/`Destination`; in this corpus `Type` is `Command Line` or `Script`, and the command or script content is in `Destination`; there are no `CommandLine`/`Script` fields), and 21 (`Consumer`/`Filter`). `root\subscription` appears only in Sysmon EID 1 command lines that create or manipulate subscriptions (WMIC `/namespace:...`) and in some Sysmon EID 21 `Filter`/`Consumer` paths; Security 4662 (33 records, `ObjectServer='DS'`, `ObjectName` in `%{GUID}` form) and 5136 (42 AD DS `ObjectDN` records) in this corpus are directory-service objects, with no WMI namespace audit events for `root/subscription`—do not use Security 4662/5136 as evidence of a WMI namespace.

**Privilege and account manipulation:** This corpus actually contains 4720 (account created), 4724 (password reset), 4732 (added to a local group), 4738 (account changed), 4741 (computer account created), 4742 (computer account changed), and 4781 (account renamed). Common events that do **not appear in this corpus (0 records)**—4726 (account deleted), 4728 (added to a global group), and 4756 (added to a universal group)—must not be listed as observed nodes here. In particular, **4732** (adding an account to local Administrators) is the typical “group member added” signal in this corpus.

### 3.4 Lateral Movement, Remote Access, and File Transfer

**Security 5140/5145 (network share access):** `ShareName`, `ShareLocalPath`, `RelativeTargetName`, `SubjectUserName`, `IpAddress`, and `AccessMask`. This corpus shows `ShareName='\\*\ADMIN$'`, `ShareLocalPath='\??\C:\Windows'`, and `RelativeTargetName` pointing to the file read or written. 5145 appears **958 times** in the corpus, mostly background file access. It is a **high-value detailed file-access log, but alerts must rely on account, source IP, target name, and time-window correlation**; do not alert on individual records.

**Logon types:**

- 4624 `LogonType=3` (Network): SMB / network logon. Often paired with 5140/5145.
- 4624 `LogonType=10` (RemoteInteractive): this is what indicates a **successful interactive RDP logon**. **1149** in `TerminalServices-RemoteConnectionManager/Operational` indicates successful network-level authentication, not an interactive logon; read it together with 4624 Type 10 and the connection-phase events in `RdpCoreTS/Operational` (148/72/132/227/131/104, etc.). Inside 1149, `UserData/EventXML` contains `Param1` (account), `Param2` (source workstation/domain), and `Param3` (source IP); XPath must go through `UserData[*/Param1='...']`, not `Data[@Name='...']`.

**Remote execution:** Sysmon 1 with `Image` `PSEXESVC.exe` and `ParentImage` `services.exe` is the classic PsExec signature (1 record here). However, **none of the 4 PSEXESVC.exe records in this corpus has `-service` in `CommandLine`** (observed values include `C:\WINDOWS\PSEXESVC.exe`, `"C:\Windows\PSEXESVC.exe" `, and `C:\Windows\PSEXESVC.exe`), so do not rely on that string. For WinRM, inspect `username` and `authenticationMechanism='NTLM'` on `WinRM/Operational` 169, then use Sysmon 1 to find child processes of `wsmprovhost.exe`.

**BITS (C2/download and persistence):** In `Microsoft-Windows-Bits-Client/Operational`, **59** (transfer started), **60** (transfer completed), and **61** (job lifecycle events; in this corpus it contains `transferId`, `name`, `Id`, `url`, etc., but no `NotifyCmdLine`) are the core nodes. The join keys are `transferId` and `ActivityID` (59 and 60 can be paired); for an ordinary download, inspect `url`, `name`, and `transferId` on **59/60**. **EID 3/4 have no `url` field**: EID 3 records job creation/attributes (`jobId`, `jobOwner`, `jobTitle`, `processId`, `processPath`; two records instead carry the job information in `string`/`string2`/`string3` fields), while EID 4 records transfer statistics (`fileCount`, `bytesTransferred`, etc.). **EID 61 has no `NotifyCmdLine` field.** The notify abuse in this corpus is found in **EID 59/60** of the `persist_bitsadmin` file: `name` is `backdoor`/`hola` and `url` points to the local `C:\Windows\system32\cmd.exe` (the `SetNotifyCmdLine` target, not a download source). That file contains BITS events only; the `/setnotifycmdline AtomicBITS ... notepad.exe ... bitsadmin_flag.ps1` command line is recorded in a separate sample, `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx`, in Sysmon EID 1 (not the same job as `persist_bitsadmin`). Inspect actual fields rather than treating 3/4 or 61 as Notify URL/command-line sources.

### 3.5 Defense Evasion and Anti-Forensics: 1102/104, 7036, 4985

**Security 1102/System 104 (LogFileCleared):** Neither has `<EventData>`; the data is in `<UserData><LogFileCleared>` (1102 in the Security channel, 104 in the System channel). In this corpus, the 24 recorded 1102 `LogFileCleared` blocks have only four child fields: `SubjectUserName`, `SubjectDomainName`, `SubjectUserSid`, and `SubjectLogonId`. This corpus has no `Channel` or `BackupPath` field (other Windows versions may include additional fields; trust the actual file). **Every Security event in this corpus (including all 24 records of 1102) has an empty `<System><Security UserID>`**, so do not assume that attribute supplies the operator SID; use the `UserData` fields `SubjectUserSid`/`SubjectUserName` for the operator identity. Because of the default namespace under `<UserData>`, use `UserData[*/SubjectUserName='...']` for XPath child fields.

**In real incidents 1102 is a highest-priority anti-forensic indicator:** if it appears, immediately preserve the original `.evtx`, record its hash, check the operator account, logon ID, time, and change ticket; “the Event Viewer was cleared” is itself behavior requiring investigation. **In this sample repository, however, it is a collection boundary:** across the 24 files containing 1102, it is always the first record of the file, and `EventRecordID` is not reset (for example starting at `452811`); in 20 of those files, the next EventRecordID is exactly the 1102 RID+1; in the remaining 4 files the IDs jump, but the next record is still an attack event (4624/4662). In other words, the author cleared the Security log once before each test to collect clean samples. Taking “1102 means the attacker cleared the logs” at face value would misclassify the collection methodology as an attack technique.

**System 7036 (service state change):** `EventData` has named `param1` and `param2`, where `param2` is `running` or `stopped`. The raw XML `<Binary>` is **Base64 text** (for example `VwBlAHIAUwB2AGMALwA0AAAA`); Base64-decode it to bytes, then decode those bytes as UTF-16LE to obtain `WerSvc/4` (suffix `/4` means running) or `wisvc/1` (`/1` means stopped; the stopped `wisvc` event in this corpus provides a comparison). The `parsed/*.jsonl` files generated by this project render Binary as hexadecimal (for example `5700650072005300760063002F0034000000`), which is **not the raw XML representation**; distinguish Base64, hex, and UTF-16LE layers when matching. Service-change events in this corpus include `Windows Error Reporting Service` and `wisvc` (Windows Insider Service); checking only `param2` or only `ServiceName` easily causes false positives. The `Binary` suffix is supporting verification, not the sole basis.

**Other defense-evasion nodes:**

- **Security 4985** (TxF transaction): `TransactionId`, `NewState` (this corpus contains values such as `48` and `56`, corresponding to TxF behavior of `PPLdump.exe`).
- **MSSQL 15457:** When an attacker re-enables `xp_cmdshell`, you see `Data[1]='xp_cmdshell'` and new value `1`. This is a configuration change, not command execution.
- **Sysmon 10 and 12/13:** Combinations of LSASS access and registry changes are often related to credential-dumping tools (such as PPL bypass, Dumpert, and the Mimikatz family), but legitimate EDR and backup tools also access LSASS; judge by `SourceImage` and a baseline.

### 3.6 Three Coordinates for Authentication Packages, Windows Event Types, and APIs

Finally, do not treat “Event ID” as the only coordinate. A complete node usually has three coordinates:

1. **Channel/Provider:** The same Event ID can mean different events under different providers (for example, 15457 comes only from MSSQLSERVER; the Disk channel also has its own Event ID 11, unrelated to Sysmon 11).
2. **Task/Level/Qualifiers/EventID_attributes:** MSSQL 18456 has `Level=0`, `Qualifiers=49152`; almost all Security events have `Level=0`, with the only exception in this corpus being 24 records of 1102 log-clearing (`Level=4`). Every Security record here (including 1102) has an empty `<System><Security UserID>`, so it cannot be used as a logon SID source. The summary text shown by a WEV custom view often differs from the event structure; trust the raw XML/JSONL.
3. **Fields and values:** `Data[@Name='X']` maps to named `<Data Name="X">`; unnamed `<Data>` can only be accessed by positional index `Data[1]`; `<Binary>` is `EventData[Binary='...']`, not `Data[@Name='Binary']`; `<UserData>` (1102, 104, RDP 1149, etc.) appears under `Event.UserData.*` in JSONL, and XPath must go through `UserData[*/Field='Value']`.

---

## 4. Node Quick Reference and Ready-to-Use XPath Starting Points

### 4.1 High-Value Node Quick Reference (Compiled from Observed Data)

![High-Value Node Quick Reference: 15 node families compiled from observed data, with key fields and detection notes](assets/fig_quick_reference_en.png)

*Quick-reference table image (English). Field names and observed values come from the 278 EVTX files and 37,364 events in this corpus.*

Text version of the table (same content as the image above):

| Node | Key fields / observed values | Detection use and notes |
|---|---|---|
| Sysmon 1 | `Image`, `CommandLine`, `ParentImage`, `User`, `Hashes` | Process lineage and command line; do not rely on `RuleName` |
| Sysmon 10 | `TargetImage='…\lsass.exe'`, `GrantedAccess`, `SourceImage`, `CallTrace` | LSASS access; use a bitmask, not only `0x1fffff` |
| Sysmon 12/13 | `EventType`, `TargetObject` (Run / IFEO `Debugger` / Winlogon `Shell` / AppInit / LSA / SSP), `Details` | Registry persistence; `DeleteValue` has no `Details`; default values end with `\(Default)` |
| Security 4688 | `NewProcessName`, `ParentProcessName` | `CommandLine` is empty throughout this corpus; complement with Sysmon 1 |
| Security 4662 | `ObjectServer='DS'`, `AccessMask='0x100'`, DCSync GUIDs in `Properties` | DCSync; requires SACL; exclude computer accounts ending in `$` |
| Security 4698/4702 | `TaskName` (such as `\CYAlyNSS`), `TaskContent` | Scheduled-task persistence; requires the “Other Object Access” SACL |
| Security 5140/5145 | `ShareName='\\*\ADMIN$'`, `ShareLocalPath='\??\C:\Windows'`, `RelativeTargetName`, `SubjectUserName`, `IpAddress` | Lateral file access; 5145 has 958 records in this corpus and needs multi-field correlation and baselines |
| Security 1102/System 104 | `UserData/*/SubjectUserName`, `SubjectDomainName`, `SubjectUserSid`, `SubjectLogonId` (in this corpus) | Anti-forensic log clearing; however, all 24 1102 records here are at file start and represent a collection boundary |
| System 7045 | `ServiceName`, `ImagePath`, `ServiceType`, `StartType`, `AccountName` | Service installation; correlate with 7036 and Sysmon 1/13 |
| System 7036 | `param1`, `param2`, `Binary` suffix `/4` running, `/1` stopped | Service state; `wisvc` with `/1` has caused misreads |
| PowerShell 4104 | `ScriptBlockText`, `ScriptBlockId`, `MessageNumber`, `MessageTotal`, `Path` | Full script content; classic 800 has no script body |
| BITS 59/60/61 | `transferId`, `ActivityID`; `url`/`name` on 59/60; 3/4 have no `url`; 61 has no `NotifyCmdLine` | For ordinary downloads inspect 59/60; in `persist_bitsadmin`, 59/60 `url` points to local `cmd.exe` (the notify target), and the command line is in Sysmon 1 |
| MSSQL 15457/18456 | Unnamed `Data[1]`/`Data[2]`/`Data[3]`; 18456 `Level=0`, `Qualifiers=49152` | `xp_cmdshell` configuration change, logon failure; cannot hard-filter with `Data[@Name]` or `Level=4` |
| RDP 1149 + RdpCoreTS + 4624 | 1149 `Param1` (account) / `Param2` (workstation) / `Param3` (IP); 4624 `LogonType=10` | Network authentication ≠ interactive logon; inspect together |
| ETW-RPC EID 5/6 | `InterfaceUuid`, `ProcNum`, `Endpoint`, `Protocol`, `NetworkAddress` | PetitPotam: EFSR `ProcNum=0`; ZeroLogon: MS-NRPC `ProcNum=4/15/30` |

### 4.2 XPath Starting Points

The following two queries are conservative **starting points** that can be used directly in a Windows Event Viewer custom view or `Get-WinEvent -FilterXPath`. They are not complete detection rules; production rules still need exclusions, time windows, and baselines.

```xml
*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=10]
  and EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe']]
```

`TargetImage` path casing varies with the source process (in this corpus, 25 records use `C:\Windows\system32\lsass.exe` and 3 use `C:\windows\system32\lsass.exe`; none uses the capitalized `System32`). XPath `=` is a case-sensitive string comparison, so the lowercase form above is only a directly replayable starting point; production rules should enumerate case variants with `or` or normalize in the SIEM.

```xml
*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4662]
  and EventData[Data[@Name='ObjectServer']='DS' and Data[@Name='AccessMask']='0x100']]
```

Three reminders:

1. **Hexadecimal representation differs:** JSONL/Rust parsers often record `AccessMask` without zero padding as `0x100`, while native Windows XML may use `0x00000100`. Event Viewer XPath compares `'0x…'` literals numerically, but SIEM string matching must normalize hex first. The same field such as `ProcessId` may be zero-padded to either 8 or 16 digits depending on the event; do not assume fixed string length.
2. **Conservative XPath subset:** Windows Event Log's XPath 1.0 subset supports only exact equality `=`/`!=`, `and`/`or`, positional indexing (such as `Data[1]`), and — in some implementations — `band()` (support differs across Windows versions, tools, and SIEMs, and **this article did not replay it record-by-record in the real Windows Event Viewer**; convert to integers in SIEM). `contains()`, `not()`, `starts-with()`, `ends-with()`, `local-name()`, `string()`, `last()`, and the `//` descendant axis are not part of this conservative subset. Do not use `Level=4` to filter Security or MSSQL 18456 either (almost all Security events here have Level 0; the only exception is 24 records of 1102 log-clearing at Level=4; MSSQL 18456 has Level 0 plus Qualifiers 49152). For embedded XML such as `TaskContent` or long text, exact-equality XPath is usually impractical; hand substring matching to the SIEM.
3. 4662 `Properties` contains multi-line `\r\n\t` and `%%…` codes, so exact string-equality XPath easily misses. First narrow with `ObjectServer='DS'` and `AccessMask='0x100'`, then inspect replication GUIDs and exclude machine accounts in the SIEM.

---

## 5. Seven Empirically Observed Traps: Why Rules Fail

1. **Sysmon `RuleName` is not ground truth:** This corpus uses the author's custom `panache_sysmon` configuration. `RuleName` is a hand-written rule label, not a native Windows field. Observed values include `undefined`; `Sysmon.exe` itself is labeled T1130; `cryptdll.dll`/`wlanapi.dll` are labeled T1003; even normal DLL loads are labeled T1003 (note that `samba` has 0 records in this corpus and should not be cited as an example). Use native fields such as `Image`, `TargetImage`, `TargetObject`, and `CommandLine` as primary sources.
2. **`ProcessGuid` and `ProcessGUID` differ in case:** Sysmon EID 8 uses `SourceProcessGuid`/`TargetProcessGuid` (ending in lowercase `uid`), while EID 10 uses `SourceProcessGUID`/`TargetProcessGUID` (ending in uppercase `GUID`). XPath and some SIEM field names are case-sensitive; a wrong spelling will never match.
3. **`GrantedAccess` is a combination of bit flags, not a single constant:** This corpus contains `0x1410`, `0x1fffff`, `0x1014c0`, `0x1010`, `0x1000`, `0x800`, and `0x147a`, among others. Comparing only full access or a single hex string misses `PROCESS_VM_READ`. Also, `0x1010` can occur for normal tools; inspect `SourceImage` and process lineage.
4. **Anonymous logon `LogonId` values do not match:** The 4624 anonymous logon (`TargetUserSid='S-1-5-7'`, `TargetUserName='ANONYMOUS LOGON'`) has `TargetLogonId='0x31ff6e'`, but the subsequent 4742 has `SubjectLogonId` equal to the reserved value `0x3e6`, not `0x31ff6e`. For anonymous logons, correlate by SID, IP, workstation, and time window; do not force `TargetLogonId → SubjectLogonId`.
5. **`LogonProcessName` has trailing spaces:** In this corpus, 4624/4625 `LogonProcessName` values include `'NtLmSsp '` (one trailing space) and `'Advapi  '` (two trailing spaces). Writing `='NtLmSsp'` misses them. Prefer `AuthenticationPackageName` (`NTLM`, `Kerberos`, `Negotiate`, etc.) or trim/normalize in the SIEM.
6. **MSSQL 18456 has no named fields and is not `Level=4`:** It has `Level=0`, `Qualifiers=49152`, no `Security_attributes`, and `<EventData>` with unnamed `Data[1]`/`Data[2]`/`Data[3]`. Looking up field names or filtering with `Level=4` misses it. 15457 similarly uses unnamed positional fields and requires indexed access.
7. **1102 at the start of a file is a collection boundary, not attack evidence:** All 24 1102 records in this corpus are the first record in their file, `EventRecordID` is not reset, and the next record often continues directly with attack activity — the author clears the Security log before starting each test. **In real environments 1102 remains a highest-priority anti-forensic signal.** The point is not to infer attacker behavior merely from “the file starts with 1102,” and not to import the lab's collection order as causal reasoning in a real SOC.

**Other easily overlooked points:**

- **BITS notify abuse requires EID 59/60, Sysmon 1, and attention to telemetry coverage—not fields of EID 3/4 or 61:** EID 3/4 have no `url`; in `persist_bitsadmin`, the 59/60 `url` points to the local `C:\Windows\system32\cmd.exe` (the `SetNotifyCmdLine` target), but that file contains no Sysmon events. The `/setnotifycmdline` command line appears in a different sample in this corpus, `PanacheSysmon_vs_AtomicRedTeam01.evtx`, in Sysmon EID 1. For ordinary downloads, inspect the `url` and `name` on 59/60 (paired by `transferId`/`ActivityID`).
- **Windows PowerShell 800 has no script body**, only a parameter summary; inspect 4104 for script content.
- **5145 has substantial background noise:** 958 records in this corpus make single-record alerting infeasible; correlate `SubjectUserName`, `IpAddress`, `RelativeTargetName`, and `LogonId` with 4624 in time windows.
- **Get Kerberos `TicketEncryptionType` values right:** `0x12` is AES256; `0x17` is RC4. Do not treat every 4769 as Kerberoasting.
- **The absence of a `BackupPath` field on 1102 is specific to this corpus's Windows version**; other Windows versions may differ. Inspect actual XML and do not write XPath against fields that do not exist.
- **`ActivityID` has limited uses:** it can link BITS 59↔60, RdpCoreTS connection events, and some 4624↔4672 pairs. **It cannot pair RPC EID 5↔6**: in this corpus's PetitPotam file, only 1 of the 14,507/14,539 ActivityIDs has an incidental intersection, and it is not the EFSR call; ZeroLogon's MS-NRPC EID 6 records all have empty ActivityIDs. Pair RPC by `InterfaceUuid` + `ProcNum` + `Endpoint`/`Protocol` + time window (the two ends of the EFSR call here are about 53 milliseconds apart).

---

## 6. Discussion: From Nodes to Operable Detection

### 6.1 A Three-Layer Node Model

The results can be organized into three layers:

1. **Macro nodes (event types):** for example Sysmon 10, Security 4662, System 7045, PowerShell 4104, BITS 60, ETW-RPC InterfaceUuid/ProcNum. They determine whether a log channel is worth collecting.
2. **Micro nodes (fields and values):** for example the `GrantedAccess` bits, `ObjectServer='DS'` + `AccessMask='0x100'`, `TaskName`, `ServiceName`, `RelativeTargetName`, `InterfaceUuid`. They determine how to separate an attack from background within the same Event ID.
3. **Bridge nodes (join keys):** `TargetLogonId → SubjectLogonId` (with the anonymous exception); PID (mind the base: Security 4663 `ProcessId` is hexadecimal; 4688 uses hexadecimal `NewProcessId`/`ParentProcessId`; Sysmon uses decimal; 5156 uses decimal `ProcessID`); BITS `transferId`/`ActivityID`; RDP 1149 Params with 4624 Type 10; RPC interface GUID + ProcNum + time window. They determine whether events can be assembled into a story.

### 6.2 Recommended Implementation Order

1. **First confirm audit and telemetry switches:** Security needs advanced audit settings (for example Kerberos, object access, directory service changes/access SACLs, other object access). Sysmon needs events 1, 8, 10, 11, 12, 13, 19, 20, and 21 deployed. PowerShell 4104, BITS, WinRM, MSSQL error logs, and RDP Operational channels are collected according to the threat model. ETW-RPC traces require correct enablement and preservation of raw ETL/EVTX; otherwise Security-channel rules cannot see the RPC calls of ZeroLogon/PetitPotam at all.
2. **Build test cases per node:** Use this corpus to build a minimal regression set — for example, the 3 background DC-account records among 4662 DCSync candidates, the 1102 collection boundary, MSSQL 18456 `Level=0`, and the 100+ normal-tool Sysmon 10 accesses. Rules should hit core events on these known samples while keeping explainable exclusions for background noise.
3. **Build alert logic last:** First cluster by join keys (account/host/logon ID/time window), then add allowlists or baselines. Avoid relying on a single `RuleName`, a single Event ID, or a single hex value.

### 6.3 Validity and Limitations

- **The sample repository is not a production environment:** The 278 files come from the researcher's test environment (event times span 2017-06-09 to 2023-01-24 UTC: the earliest is Security 4794 in `Credential Access/4794_DSRM_password_change_t1098.evtx`, and the latest is Security 4799 in `Discovery/4799_remote_local_groups_enumeration.evtx`), with the Security log cleared before each test and sample domains/usernames used. It is well suited for reproducing techniques and testing rules, but it cannot represent the background noise of an enterprise network.
- **Collection settings change which nodes exist:** 4688 `CommandLine` is empty throughout; Sysmon `RuleName` is author-defined; some events may never have been recorded. Therefore “an Event ID does not appear in this corpus” does not mean an attack cannot produce that event.
- **Manual deep review of 150 files plus automated extraction of all 278:** Deep notes focus on high-value files in Credential Access, Defense Evasion, Execution, Lateral Movement, Discovery, and C2; smaller remaining files are covered by automatic node cards, with shallower analysis of obscure nodes.
- **XPath has not been replayed on a real host:** This article checks syntax and field existence, but did not test every Windows version difference (for example `band()` behavior, namespaces, `Props` field length limits). Before production deployment, validate with `Get-WinEvent -FilterXPath` against the saved `.evtx` files or a small set of production events.
- **This is not an attack guide:** The article deliberately presents nodes and query ideas without providing attack execution steps; sample details for ZeroLogon/PetitPotam are included only for detection identification.

---

## 7. Conclusion

The most important lesson from this public sample repository of 37,364 events is not “which Event IDs Windows attacks usually produce,” but three more fundamental conclusions:

1. **Look at what the data looks like before writing rules:** 79% of all records live in two ETW-RPC traces without `System.Channel`. If your SIEM ingests only Security/Sysmon events, these techniques are outside your visibility.
2. **A critical node is event type × field values × join keys:** the bitmasks of Sysmon 10, DCSync conditions plus machine-account exclusions on 4662, account/IP/filename correlation on 5145, `transferId` on BITS 60, RDP 1149 with 4624 Type 10, and ETW-RPC `InterfaceUuid` + `ProcNum` are the actionable parts.
3. **Truth lies in raw fields, not configuration labels:** Sysmon `RuleName`, a wrong `Level`, trailing spaces, the anonymous `LogonId` exception, and file-initial 1102 treated as attack evidence will all cause an apparently reasonable rule to fail or over-alert.

The next article builds these nodes into a directed attack graph, demonstrates time-increasing Beam Search and heuristic scoring for candidate path prediction, and uses explainable path signatures for similar-attack detection — along with why “high similarity” does not automatically mean “safe to deploy standalone.”

---

## References

1. S. Bousseaden, *evtx-attack-samples* (GitHub repository), analysis version `4ceed2f4706daf601c212a8f91c113dd85349a2c`. https://github.com/sbousseaden/evtx-attack-samples
2. MITRE ATT&CK Knowledge Base. https://attack.mitre.org/
3. Microsoft, *Sysmon — Windows Sysinternals*. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
4. Microsoft, *Windows Event Log (Win32)*. https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log
5. O. Ben Amram, *evtx — A fast parser written in Rust for EVTX files* (evtx_dump). https://github.com/omerbenamram/evtx

> **Reproducibility note:** All numbers in this article are compiled from the project's `parsed/*.jsonl` and `analysis/channel_eid_stats.json`. Original sources for the node quick reference, XPath, and traps are the project reports “Windows Event Log Node and XPath Quick Reference” (`docs/02`), “Research Overview and Key Findings” (`docs/01`), and “SIEM Field Guide” (`docs/10`).
