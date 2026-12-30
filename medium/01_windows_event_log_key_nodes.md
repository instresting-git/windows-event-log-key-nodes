# Windows Event Log 的關鍵節點在哪裡？──從 278 份攻擊樣本反推可操作的偵測節點

*一項資料驅動的實證研究：37,364 筆事件、150 個日誌節點、79% 的筆數集中在兩份原始 ETW-RPC 追蹤，以及七個會讓規則失效的實測陷阱。*

**閱讀時間：** 約 24 分鐘　·　**主題：** Windows Security、Detection Engineering、DFIR、SIEM、Threat Hunting

> **TL;DR**
> - 我解析了公開樣本庫 [`sbousseaden/evtx-attack-samples`](https://github.com/sbousseaden/evtx-attack-samples) 的全部 **278 個 `.evtx`、37,364 筆事件**，得到 **150 個（Channel、Provider、Event ID）節點組合**。
> - **79.0% 的筆數只來自 2 個檔案**：`CA_PetiPotam_etw_rpc_efsr_5_6.evtx` 與 `etw_rpc_zerologon.evtx`，兩者都是沒有 `System.Channel` 的原始 ETW-RPC 追蹤。若只做 Security/Sysmon 規則，會直接漏掉這條橫跨 29,524 筆事件的追蹤。
> - 「關鍵節點」不是 Event ID 排名，而是 **(Channel, Provider, Event ID, Task/Level, 關鍵欄位與實測值, 可關聯鍵)** 的組合。少了最後兩項，你得到的是清單，不是可用的偵測節點。
> - 本文整理出跨 ATT&CK 階段的節點地圖、可直接放進 Event Viewer 的 XPath 起點，以及從原始資料實測出的陷阱：Sysmon `RuleName` 誤標、`ProcessGuid` 與 `ProcessGUID` 大小寫不同、`GrantedAccess` 位元遮罩、匿名登入 `LogonId=0x3e6`、MSSQL 18456 的 `Level=0`、4688 命令列為空、以及 `1102` 被當成「採集邊界」的取證陷阱。

---

## 1. 引言：為什麼「關鍵節點」不是一份 Event ID 清單

幾乎每一份 Windows 事件日誌速查表都會告訴你：「看 4624、4688、Sysmon 1、Sysmon 10、PowerShell 4104」。這些答案都對，但都不夠。實測之後，更常見的情況是：

- 你知道要看 **Sysmon EID 8**，卻把欄位寫成 `SourceProcessGUID`，而原始事件其實是 `SourceProcessGuid`；
- 你在規則裡寫了 `Level=4`，卻沒意識到 Security 事件絕大多數的 `Level` 是 `0`（本集唯一例外是 24 筆 1102 清日誌事件的 `Level=4`），連 MSSQL 18456 登入失敗事件也是 `Level=0`；
- 你依賴作者 Sysmon 設定裡的 `RuleName` 來分類 T1003，但那個欄位是手寫規則標籤，實測有誤標與 `undefined`；
- 你以為 4688 一定能看到行程命令列，但這個語料庫裡 4688 的 `CommandLine` 全部是空字串；
- 你看到 1102（Security log cleared）就判定攻擊者清日誌，卻發現它在樣本裡永遠是檔案第 1 筆，`EventRecordID` 還接著攻擊事件——那其實是**採集邊界**，不是攻擊結尾。

因此，本文把「日誌節點」定義成一個可查詢、可驗證的四元組：

> **日誌節點 =（Channel / Provider / Event ID / 必要附帶屬性）+（足以區分攻擊與背景的關鍵欄位與值）+（能被拿來和其他事件關聯的欄位）。**

以此為標準，以下回答三個問題：

1. **這個公開樣本庫實際包含什麼？** 哪些通道與節點是「高頻」、哪些是「高價值」？
2. **跨執行、憑證存取、持久化、橫向移動、防禦規避的關鍵節點有哪些？** 它們的關鍵欄位與本語料實測值是什麼？
3. **哪些實作細節會讓規則失效或誤報？** 怎麼寫出保守、可回放的 XPath 起點，以及如何避開資料本身的偏差？

> **方法邊界先講清楚：** 這是一個由安全研究者人工建構的公開紅隊樣本庫，不是企業生產環境，也不是統計抽樣調查。本文所有數字與結論都是**對此 278 個檔案的描述性分析**，用途是建立可重現的節點清單與測試語料，不是估計真實 SIEM 的誤報率或通用覆蓋率。

---

## 2. 資料與方法

### 2.1 語料庫

分析對象是 GitHub 專案 [`sbousseaden/evtx-attack-samples`](https://github.com/sbousseaden/evtx-attack-samples)（分析時 HEAD 為 `4ceed2f4706daf601c212a8f91c113dd85349a2c`）。目錄依攻擊技術主題分成 11 個類別；檔案數與事件數如下：

- AutomatedTestingTools：8 檔／800 筆
- C2：6 檔／1,969 筆
- **Credential Access：39 檔／29,853 筆**（其中 29,524 筆來自 2 個 ETW-RPC 檔）
- Defense Evasion：36 檔／431 筆
- Discovery：11 檔／172 筆
- Execution：34 檔／541 筆
- Lateral Movement：47 檔／1,288 筆
- Other：8 檔／750 筆
- Persistence：22 檔／411 筆
- Privilege Escalation：66 檔／1,142 筆
- 根目錄：1 檔／7 筆

這種分佈本身就是第一個重要發現：**攻擊類別的「事件筆數」並不等於它的防禦重要性**。Persistence 只有 411 筆，但裡面包含系統服務安裝、登錄檔持久化、排程工作與 WMI 訂閱；Credential Access 衝到 29,853 筆，主要是因為兩份龐大的 ETW-RPC 追蹤。若只按事件量排優先級，會把重點放錯地方。

### 2.2 解析與標註

- 使用 Rust 的 [`evtx_dump`](https://github.com/omerbenamram/evtx)（`-o jsonl --separate-json-attributes`）將全部 278 個 `.evtx` 轉成 278 份 JSONL，**0 解析失敗、0 跳過**。
- 以 Python 統計每個 `(Channel, Provider, Event ID)` 組合、Task、Level、Opcode、Qualifiers、具名與無名欄位、`UserData` 結構、實測值與檔案歸屬。
- 對 **150 個代表樣本**做逐檔深入筆記（攻擊鏈、關鍵節點、代表值、噪音與陷阱）；對全部 278 檔另外產生自動節點卡，確保長尾檔案也被覆蓋。
- 文中 XPath 以保守的 XPath 1.0 子集撰寫，並以 ElementTree/lxml 檢查語法良構性與欄位是否存在於該節點；**尚未在真實 Windows 事件檢視器逐條回放**，實戰套用前仍應在目標主機以 `Get-WinEvent -FilterXPath` 驗證。

### 2.3 圖 1：命名通道的事件量與原始 ETW 的落差

![圖 1：各命名通道的事件筆數；原始 ETW-RPC 追蹤不在此圖中](assets/fig1_named_channel_volume.png)

*圖 1：命名通道前 12 名的事件量與檔案數。兩份沒有 `System.Channel` 的 ETW-RPC 追蹤共 29,524 筆（占全部 37,364 筆的 79.0%），不計入本圖。資料來源：`parsed/*.jsonl`。*

命名通道中，**Sysmon/Operational 以 3,241 筆／193 檔居首**，其次是 **Security 1,577 筆／54 檔**、**BITS-Client/Operational 1,548 筆／3 檔**、**RdpCoreTS/Operational 794 筆／3 檔**。注意 BITS 只用 3 個檔案就貢獻 1,548 筆，接近 Security 的 1,577 筆（少 29 筆；並非超過 Security），而 Sysmon 的 3,241 筆分散在 193 個檔案；檔案數與事件量必須一起看。

---

## 3. 結果：六組跨階段的核心節點

以下把節點按攻擊鏈位置分組。每一組先給「核心節點組合」，再說明代表值與容易踩的坑。

### 3.1 執行與腳本：Sysmon 1、PowerShell 4104、4688 的互補

**Sysmon Event ID 1（Process Create）** 是行程層級的起點。關鍵欄位是 `Image`、`CommandLine`、`ParentImage`、`ParentCommandLine`、`User`、`Hashes`、`ProcessGuid`／`ProcessId`。在本語料中它提供了 4688 缺失的行程血緣與命令列，例如 `cmd.exe → ppldump.exe → lsass.exe` 的父行程關係便是由 Sysmon 1 與 10 串起。

**PowerShell 有三種日誌，內容深度不同：**

- `Windows PowerShell` 的經典 **EID 800** 只有參數摘要，沒有完整腳本內容。
- `Microsoft-Windows-PowerShell/Operational` 的 **EID 4104** 才有 `ScriptBlockText`、`ScriptBlockId`、`MessageNumber`、`MessageTotal`、`Path`。本集僅 4 筆／3 檔，其中一筆 `Path='C:\Users\Public\lsass_wer_ps.ps1'`，`ScriptBlockText` 包含以 Windows Error Reporting 機制處理 lsass 記憶體的腳本；其餘 4104 的 `Path` 是空字串。要靠 800 抓腳本等於緣木求魚。
- Windows 另有常見的 **4103（Module Logging）**，但**本語料未出現（0 筆）**；本集另有 **WinRM Operational 169／193／91**，169 的 `username`、`authenticationMechanism`（本集實測 `NTLM`）是遠端 PowerShell 的入口指標。

**Security 4688：** 在本語料裡，`CommandLine` **全部是空字串**（擷取環境未啟用命令列稽核）。它仍可用 `NewProcessName` 與 `ParentProcessName` 做行程建立關聯，但不能當作命令列來源；這是「節點存在」與「欄位可用」不同的最好例子。

**MSSQL：** 兩個容易被忽略的 Application 通道節點：

- `MSSQLSERVER` **EID 15457**：資料是**無名 `<Data>`**，以位置索引為準。實測 `Data[1]` 為選項名（`show advanced options`、`xp_cmdshell`），`Data[2]` 是舊值 `0`，`Data[3]` 是新值 `1`。要抓 `xp_cmdshell` 重新啟用，位置索引比猜欄位名可靠。
- `MSSQLSERVER` **EID 18456**：登入失敗，`Level=0`、`Qualifiers=49152`，也沒有 `Security_attributes`；`Data[1]` 是使用者（例如 `sa`）、`Data[2]` 帶前導空白的失敗原因（`" Reason: Password did not match that for the login provided."`）、`Data[3]` 是 `" [CLIENT: 10.0.2.17]"`。用 `Level=4` 過濾或找具名 `Data[@Name='...']` 都會漏掉。

### 3.2 憑證存取與權限提升：Sysmon 10、4662、4768/4769/4771

**Sysmon EID 10（ProcessAccess）** 的核心不是只有 `TargetImage=lsass.exe`，而是 `GrantedAccess` 的位元組合。本語料出現多種值：`0x1410`（56 筆）、`0x1fffff`（65 筆）、`0x1f1fff`、`0x1014c0`、`0x1010`、`0x1000`、`0x800`、`0x147a`（本集唯一一筆是 teamviewer-dumper 的 Frida helper `frida-winjector-helper-32.exe` 存取 `TeamViewer.exe`，屬攻擊工具，不是正常工具）等。若規則只比對 `0x1fffff`，會漏掉只要求 `PROCESS_VM_READ`（`0x10`）的存取。建議用位元遮罩（`granted & 0x10`）或事件檢視器 XPath 的 `band(Data[@Name='GrantedAccess'], 16)`，再依 `SourceImage`、`CallTrace` 與時間脈絡建立基線。

**Security EID 4662（目錄服務物件存取）** 是 DCSync 的核心節點。實測關鍵值：

- `ObjectServer='DS'`
- `AccessMask='0x100'`
- `Properties` 內含複寫權限 GUID（例如 `DS-Replication-Get-Changes` 的 `{1131f6aa-…}` 與 `DS-Replication-Get-Changes-All` 的 `{1131f6ad-…}`）；另以 `%{…}` 形式出現其他延伸 GUID。

本集共 33 筆 4662，其中 3 筆是網域控制站電腦帳戶 `DC1$` 的例行複寫背景。**DCSync 規則一定要排除電腦帳戶（帳號以 `$` 結尾）**，並確認網域已啟用「稽核目錄服務存取」與適當 SACL。變更 ACL 的前置事件則看 **5136**（`nTSecurityDescriptor`），本集列有 `OperationType` 的 `%%14675`／`%%14674` 與 `OpCorrelationID` 可串接舊值／新值。

**Kerberos／NTLM 認證節點：**

- **4768**（TGT 要求，需「稽核 Kerberos 驗證服務」）：`TargetUserName`、`ServiceName`、`TicketEncryptionType`、`IpAddress`、`Status`；**4771**（Kerberos pre-auth 失敗）：`Status='0x18'`、`ServiceName='krbtgt/THREEBEESCO.COM'` 等。
- **4769**（TGS 要求）：關鍵在 `TicketEncryptionType`。**0x12 是 AES256-CTS-HMAC-SHA1-96，0x17 才是 RC4-HMAC**；本集 2 筆 4769 都是 `0x12` 的正常機器帳號 TGS，不是 Kerberoasting。不要看到 4769 或十六進位值就亂猜。
- **4776**（NTLM 憑證驗證，成敗看 `Status`；本集 12 筆全部為 `0x0` 成功）與 **4625**（登入失敗）：前者看 `TargetUserName`、`Workstation`、`Status`；後者看 `LogonType`、`IpAddress`、`Status`、`AuthenticationPackageName`。
- **4624** 的 `TargetLogonId` 是後續事件的關聯鑰匙（見 3.7），但匿名登入例外見陷阱章節。

**ZeroLogon／PetitPotam 的 ETW-RPC 節點：** 這兩者不出現在 Security 通道，而是在沒有 `System.Channel` 的 `Microsoft-Windows-RPC` EID 5／6 追蹤中，靠 `InterfaceUuid` + `ProcNum` 識別：

- **MS-EFSR**（PetitPotam）：`InterfaceUuid='{c681d488-d850-11d0-8c52-00c04fd90f7e}'`、`ProcNum=0`（`EfsRpcOpenFileRaw`）；本集 EID 5 與 EID 6 各 1 筆，`Endpoint` 分別為 `\pipe\lsarpc` 與 `\pipe\lsass`，`NetworkAddress` 為 `\\10.0.2.14`／`NULL`，`Protocol=2`，`AuthenticationLevel=1`。
- **MS-NRPC**（ZeroLogon）：`InterfaceUuid='{12345678-1234-abcd-ef00-01234567cffb}'`、`ProcNum=4`（`NetrServerReqChallenge`）、`15`（`NetrServerAuthenticate2`）、`30`（`NetrServerPasswordSet2`）；本集共享 5 筆 EID 6，`Endpoint` 是動態埠 `49668`、`Protocol=1`、`AuthenticationLevel=1`、`AuthenticationService=0`。

注意 **MS-NRPC 的 GUID 與 LSARPC/SAMR 非常像**：`{12345678-…cffb}` 是 Netlogon，`{12345778-…89ab}` 是 LSARPC，`{12345778-…89ac}` 是 SAMR；差幾個字元就是不同協定。

### 3.3 持久化與權限提升：Sysmon 12/13、4698/4702、7045、WMI 19/20/21

**Sysmon EID 12/13（Registry）** 是登錄檔持久化的主力：

- EID 12 的 `EventType` 為 `CreateKey`、`DeleteKey`、`DeleteValue`；`DeleteValue` 沒有 `Details`。
- EID 13 的 `EventType` 是 `SetValue`，有 `TargetObject` 與 `Details`；實測 `Details` 可能是 `Binary Data`，而預設值路徑會以 `\(Default)` 結尾（例如 `HKLM\SECURITY\Policy\Secrets\$MACHINE.ACC\CurrVal\(Default)`），撰寫規則時不要漏掉這個後綴。
- 本語料涵蓋的 `TargetObject` 包括 Run key、Image File Execution Options 的 `Debugger`、Winlogon 的 `Shell`、`AppInit_DLLs`、LSA/SSP 與 SAM 相關路徑。**Sysmon 11（FileCreate）** 則覆蓋 Startup 檔案、排程工作 `.xml` 與被投放的 DLL。

**Security 4698／4699／4702**（排程工作建立／刪除／更新）需要 SACL「稽核其他物件存取事件」。實測 `TaskName` 有 `\CYAlyNSS`、`\FullPowersTask` 等；`TaskContent` 是內嵌 XML，適合在 SIEM 做子字串比對，不適合直接放進 XPath 等值比較。**System 7045**（服務安裝）的關鍵欄位是 `ServiceName`、`ImagePath`、`ServiceType`、`StartType`、`AccountName`——本集出現 `spoolfool`、`remotesvc`、`WinPwnage` 等；**System 7036** 則是服務狀態變更（見陷阱章節）。

**WMI 持久化：** Sysmon EID 19（`EventNamespace`／`Name`／`Query`；本集 4 筆 `EventNamespace` 皆為 `root\CimV2`／`root\cimv2`，樣本名為 `AtomicRedTeam-WMIPersistence-Example` 與 `BotFilter82`）、20（`Operation`／`User`／`Name`／`Type`／`Destination`；本語料 `Type` 為 `Command Line` 或 `Script`，命令／腳本內容在 `Destination`，沒有 `CommandLine`／`Script` 欄位）、21（`Consumer`／`Filter`）。`root\subscription` 只出現在建立或操作訂閱的 Sysmon EID 1 命令列（WMIC `/namespace:...`）與部分 Sysmon EID 21 的 `Filter`／`Consumer` 路徑；本語料的 Security 4662（33 筆，`ObjectServer='DS'`、`ObjectName` 為 `%{GUID}`）與 5136（42 筆 AD DS `ObjectDN`）都是目錄服務物件，沒有 `root/subscription` 的 WMI 審計事件，不能拿 Security 4662/5136 當 WMI 命名空間的依據。

**權限與帳號操縱：** 本語料實際觀察到 4720（建立帳號）、4724（重設密碼）、4732（加入本機群組）、4738（帳號變更）、4741（電腦帳號建立）、4742（電腦帳號變更）、4781（帳號重新命名）。常見但**本語料未出現（0 筆）**的 4726（刪除帳號）、4728（加入全域群組）與 4756（加入通用群組）不應列為本集已觀察節點。尤其 **4732**（將帳號加入本機 Administrators）是本集「新增群組成員」的典型訊號。

### 3.4 橫向移動、遠端存取與檔案傳輸

**Security 5140／5145（網路共用存取）：** `ShareName`、`ShareLocalPath`、`RelativeTargetName`、`SubjectUserName`、`IpAddress`、`AccessMask`。本集實測 `ShareName='\\*\ADMIN$'`、`ShareLocalPath='\??\C:\Windows'`、`RelativeTargetName` 指向被讀取或寫入的檔名；5145 在語料中有 **958 筆**，多數是背景檔案存取。它是**高價值的詳細檔案存取日誌，警報必須靠帳號、來源 IP、目標名稱與時間窗關聯**，不能單筆告警。

**登入類型：**

- 4624 `LogonType=3`（Network）：SMB／網路登入。常與 5140／5145 成對出現。
- 4624 `LogonType=10`（RemoteInteractive）：**才代表互動式 RDP 登入成功**。`TerminalServices-RemoteConnectionManager/Operational` 的 **1149** 是網路層認證成功，不等於互動式登入——要與 4624 Type 10 及 `RdpCoreTS/Operational` 的連線階段事件（148／72／132／227／131／104 等）一起看。1149 的 `UserData/EventXML` 內有 `Param1`（帳號）、`Param2`（來源工作站／網域）、`Param3`（來源 IP），XPath 要經 `UserData[*/Param1='...']`，不是 `Data[@Name='...']`。

**遠端執行：** Sysmon 1 中 `Image` 為 `PSEXESVC.exe`、`ParentImage` 為 `services.exe` 是 PsExec 的經典特徵（本集 1 筆）；但**本集 4 筆 `PSEXESVC.exe` 的命令列都沒有 `-service`**（例如 `C:\WINDOWS\PSEXESVC.exe`、`"C:\Windows\PSEXESVC.exe" `、`C:\Windows\PSEXESVC.exe`），不要依賴該字串。WinRM 則看 `WinRM/Operational` 169 的 `username` 與 `authenticationMechanism='NTLM'`，再用 Sysmon 1 找 `wsmprovhost.exe` 的子行程。

**BITS（C2／下載與持久化）：** `Microsoft-Windows-Bits-Client/Operational` 的 **59**（transfer started）、**60**（transfer completed）、**61**（job 生命週期事件；本集有 `transferId`、`name`、`Id`、`url` 等欄位，但**沒有 `NotifyCmdLine`**）是核心。關聯鍵是 `transferId` 與 `ActivityID`（59 與 60 可配對）；一般下載的來源（`url`）、`name` 與 `transferId` 請看 **59／60**。**EID 3／4 沒有 `url` 欄位**：3 是 job 建立/屬性（`jobId`、`jobOwner`、`jobTitle`、`processId`、`processPath`；本集有 2 筆改以 `string`／`string2`／`string3` 欄位承載 job 資訊），4 是流量統計（`fileCount`、`bytesTransferred` 等）。**EID 61 也沒有 `NotifyCmdLine` 欄位。** 本集的 notify 濫用出現在 `persist_bitsadmin` 檔的 **EID 59／60**：`name` 為 `backdoor`／`hola`，`url` 指向本地 `C:\Windows\system32\cmd.exe`（`SetNotifyCmdLine` 的目標，不是下載來源）。該檔本身只有 BITS 事件；本集另一份樣本 `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` 的 Sysmon EID 1 才記錄 `/setnotifycmdline AtomicBITS ... notepad.exe ... bitsadmin_flag.ps1` 的命令列（與 `persist_bitsadmin` 的 job 不是同一筆）。撰寫規則時要看實際欄位，不要把 3／4 或 61 當成 Notify URL／命令列來源。

### 3.5 防禦規避與反鑑識：1102/104、7036、4985

**Security 1102／System 104（LogFileCleared）：** 兩者都**沒有 `<EventData>`**，資料在 `<UserData><LogFileCleared>`（1102 在 Security 通道，104 在 System 通道）。本語料 24 筆 1102 實測的 `LogFileCleared` 只有四個子欄位：`SubjectUserName`、`SubjectDomainName`、`SubjectUserSid`、`SubjectLogonId`；本集沒有 `Channel` 或 `BackupPath`（不同 Windows 版本可能加入其他欄位，以實檔為準）。**本語料全部 Security 事件（含 24 筆 1102）的 `<System><Security UserID>` 都是空的**，不能假設該屬性可提供操作者 SID；操作者身分要看 `UserData` 的 `SubjectUserSid`／`SubjectUserName`。XPath 子欄位因 `<UserData>` 的預設命名空間，建議用 `UserData[*/SubjectUserName='...']`。

**1102 在真實事件中屬最高優先級反鑑識指標**：出現時應立刻保全原始 `.evtx`、記錄雜湊，檢查操作者帳號、登入 ID、時間與變更單；「事件檢視器被清除」本身就是需要調查的行為。**但在本樣本庫，它是採集邊界**：24 個含 1102 的檔案中，1102 全部是該檔第 1 筆，且 EventRecordID 沒有歸零（例如自 `452811` 起），其中 20 個檔案的下一筆 EventRecordID 恰為 1102 的 RID+1；其餘 4 個檔案雖有跳號，下一筆仍直接是攻擊事件（4624／4662）。換句話說，作者是在每次測試前先清一次 Security log 以便乾淨採集；若照單全收「有 1102 就是攻擊者清日誌」，會把採集方法誤判為攻擊手法。

**System 7036（服務狀態變更）：** `EventData` 有具名 `param1`、`param2`，其中 `param2` 是 `running`／`stopped`。原始 XML 的 `<Binary>` 是 **Base64 文字**（例如 `VwBlAHIAUwB2AGMALwA0AAAA`）；先 Base64 解碼得到 bytes，再以 UTF-16LE 解碼得到 `WerSvc/4`（尾碼 `/4` 表示 running）或 `wisvc/1`（`/1` 表示 stopped；本集 stopped 的 `wisvc` 可作對照）。本工具產生的 `parsed/*.jsonl` 把 Binary 轉成十六進位（例如 `5700650072005300760063002F0034000000`），**不是原始 XML 的表示法**；比對時要分清楚 Base64、hex 與 UTF-16LE 三層。本集服務變更事件包含 `Windows Error Reporting Service` 與 `wisvc`（Windows Insider Service），若只看 `param2` 或只看 `ServiceName` 容易誤報；`Binary` 尾碼是輔助驗證，不是唯一依據。

**其他防禦規避節點：**

- **Security 4985**（TxF 交易）：`TransactionId`、`NewState`（本集有 `48`／`56` 等值；可對應 `PPLdump.exe` 的 TxF 行為）。
- **MSSQL 15457**：攻擊者重新啟用 `xp_cmdshell` 時，會看到 `Data[1]='xp_cmdshell'`、新值 `1`。這是「設定變更」而非「命令執行」。
- **Sysmon 10 與 12／13**：LSASS 存取與登錄檔變更的組合常與憑證傾印工具相關（如 PPL bypass、Dumpert、Mimikatz 系列），但正常 EDR／備份工具也會存取 LSASS，需依 `SourceImage` 與基線判斷。

### 3.6 認證套件、Windows 事件類型與 API 的三個座標

最後，不要把「Event ID」當成唯一座標。完整節點通常有三個座標：

1. **Channel／Provider**：同一個 Event ID 在不同 Provider 可能是不同事件（例如 15457 只來自 MSSQLSERVER；Disk 通道也有自己的 Event ID 11，和 Sysmon 11 無關）。
2. **Task／Level／Qualifiers／EventID_attributes**：MSSQL 18456 的 `Level=0`、`Qualifiers=49152`；Security 事件絕大多數 `Level=0`，本集唯一例外是 24 筆 1102 清日誌（`Level=4`）。本語料 Security 通道（含 1102）的 `<System><Security UserID>` 全為空，不能把它當成登入 SID 來源。WEV 自訂檢視的摘要文字與事件結構常不同，應以原始 XML／JSONL 為準。
3. **欄位與值**：`Data[@Name='X']` 對應具名 `<Data Name="X">`；無名 `<Data>` 只能位置索引 `Data[1]`；`<Binary>` 是 `EventData[Binary='...']`，不是 `Data[@Name='Binary']`；`<UserData>`（1102、104、RDP 1149 等）在 JSONL 是 `Event.UserData.*`，XPath 要經 `UserData[*/欄位='值']`。

---

## 4. 節點速查表與可直接使用的 XPath 起點

### 4.1 高價值節點速查（依實測結果整理）

![高價值節點速查：依 278 個 EVTX 檔、37,364 筆事件實測整理的 15 類節點、關鍵欄位與偵測備註](assets/fig_quick_reference_zh.png)

*高價值節點速查表（繁體中文）；欄位名稱與實測值均保留本語料庫 278 個 EVTX 檔、37,364 筆事件的觀察結果。*

表格文字版（與上圖相同）：

| 節點 | 關鍵欄位／實測值 | 偵測用途與備註 |
|---|---|---|
| Sysmon 1 | `Image`、`CommandLine`、`ParentImage`、`User`、`Hashes` | 行程血緣與命令列；勿依賴 `RuleName` |
| Sysmon 10 | `TargetImage='…\lsass.exe'`、`GrantedAccess`、`SourceImage`、`CallTrace` | LSASS 存取；用位元遮罩，不要只比 `0x1fffff` |
| Sysmon 12／13 | `EventType`、`TargetObject`（Run／IFEO `Debugger`／Winlogon `Shell`／AppInit／LSA／SSP）、`Details` | 登錄檔持久化；`DeleteValue` 無 `Details`，預設值帶 `\(Default)` |
| Security 4688 | `NewProcessName`、`ParentProcessName` | 本語料 `CommandLine` 全空；需與 Sysmon 1 互補 |
| Security 4662 | `ObjectServer='DS'`、`AccessMask='0x100'`、`Properties` 內 DCSync GUID | DCSync；需 SACL，排除 `$` 結尾電腦帳戶 |
| Security 4698／4702 | `TaskName`（如 `\CYAlyNSS`）、`TaskContent` | 排程工作持久化；需 SACL「其他物件存取」 |
| Security 5140／5145 | `ShareName='\\*\ADMIN$'`、`ShareLocalPath='\??\C:\Windows'`、`RelativeTargetName`、`SubjectUserName`、`IpAddress` | 橫向檔案存取；5145 本集 958 筆，需多欄關聯與基線 |
| Security 1102／System 104 | `UserData/*/SubjectUserName`、`SubjectDomainName`、`SubjectUserSid`、`SubjectLogonId`（本集） | 反鑑識清日誌；但本語料 24 筆 1102 全在檔首，是採集邊界 |
| System 7045 | `ServiceName`、`ImagePath`、`ServiceType`、`StartType`、`AccountName` | 服務安裝；與 7036 及 Sysmon 1／13 關聯 |
| System 7036 | `param1`、`param2`、`Binary` 尾碼 `/4` running、`/1` stopped | 服務狀態；`wisvc` 曾以 `/1` 造成誤讀 |
| PowerShell 4104 | `ScriptBlockText`、`ScriptBlockId`、`MessageNumber`、`MessageTotal`、`Path` | 完整腳本內容；經典 800 沒有腳本本文 |
| BITS 59／60／61 | `transferId`、`ActivityID`；59／60 的 `url`／`name`；3／4 無 `url`；61 無 `NotifyCmdLine` | 一般下載來源看 59／60；`persist_bitsadmin` 的 59／60 `url` 指向本地 `cmd.exe`（notify 目標），命令列看 Sysmon 1 |
| MSSQL 15457／18456 | 無名 `Data[1]`／`Data[2]`／`Data[3]`；18456 `Level=0`、`Qualifiers=49152` | `xp_cmdshell` 設定變更、登入失敗；不可用 `Data[@Name]` 或 `Level=4` 硬過濾 |
| RDP 1149＋RdpCoreTS＋4624 | 1149 `Param1`（帳號）／`Param2`（工作站）／`Param3`（IP）；4624 `LogonType=10` | 網路認證≠互動登入，需合併看 |
| ETW-RPC EID 5／6 | `InterfaceUuid`、`ProcNum`、`Endpoint`、`Protocol`、`NetworkAddress` | PetitPotam：EFSR `ProcNum=0`；ZeroLogon：MS-NRPC `ProcNum=4/15/30` |

### 4.2 XPath 起點

以下兩條是保守、可直接在 Windows 事件檢視器自訂檢視或 `Get-WinEvent -FilterXPath` 使用的**起點**，不是完整規則；實戰仍要加上排除條件、時間窗與基線。

```xml
*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=10]
  and EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe']]
```

`TargetImage` 的路徑大小寫隨來源行程而異（本集 25 筆為 `C:\Windows\system32\lsass.exe`、3 筆為 `C:\windows\system32\lsass.exe`，沒有任何一筆是大寫 `System32`）；XPath 的 `=` 是大小寫敏感比較，上面用小寫只是可直接重放的起點，完整規則要用 `or` 列出變體或在 SIEM 正規化。

```xml
*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4662]
  and EventData[Data[@Name='ObjectServer']='DS' and Data[@Name='AccessMask']='0x100']]
```

三點提醒：

1. **十六進位表示差異**：JSONL／Rust 解析常把 `AccessMask` 記為未補零的 `0x100`，Windows 原生 XML 可能是 `0x00000100`；事件檢視器 XPath 對 `'0x…'` 字面字串會做數值比較，但 SIEM 字串比對前要先正規化十六進位。同一欄位在 `ProcessId` 可能因事件而為 8 位或 16 位補零，不要假設字串等長。
2. **XPath 保守子集**：Windows Event Log 的 XPath 1.0 子集只支援精確等值 `=`／`!=`、`and`／`or`、位置索引（如 `Data[1]`），以及部分實作支援的 `band()`（不同 Windows 版本、工具與 SIEM 對其支援未必一致，且**本文未在真實 Windows 事件檢視器逐條回放**；SIEM 端建議先轉整數）；`contains()`、`not()`、`starts-with()`、`ends-with()`、`local-name()`、`string()`、`last()` 與 `//` descendant 軸都不屬於這個保守子集。不要用 `Level=4` 過濾 Security 或 MSSQL 18456（本集 Security 絕大多數是 Level 0，唯一例外是 24 筆 1102 清日誌的 Level=4；MSSQL 18456 是 Level 0＋Qualifiers 49152）。對 `TaskContent` 等內嵌 XML 或長文字，XPath 用精確等值通常不實用，交給 SIEM 端做子字串比對。
3. 4662 的 `Properties` 含多行 `\r\n\t` 與 `%%…` 代碼，XPath 逐字串等值很容易漏；先用 `ObjectServer='DS'` 與 `AccessMask='0x100'` 縮小，再在 SIEM 檢查複寫 GUID 與排除機器帳戶。

---

## 5. 七個實測陷阱：為什麼規則會失效

1. **Sysmon `RuleName` 不能當真相**：本語料使用作者自訂的 `panache_sysmon` 設定檔；`RuleName` 是手寫規則標籤，不是 Windows 原生欄位。實測出現 `undefined`、`Sysmon.exe` 自己被標成 T1130、`cryptdll.dll`／`wlanapi.dll` 被標成 T1003，甚至正常 DLL 載入也被標成 T1003（`samba` 在本語料 0 筆，不能拿來當例子）。請以 `Image`、`TargetImage`、`TargetObject`、`CommandLine` 等原生欄位為主。
2. **`ProcessGuid` 與 `ProcessGUID` 大小寫不同**：Sysmon EID 8 的欄位是 `SourceProcessGuid`／`TargetProcessGuid`（結尾小寫 `uid`），EID 10 是 `SourceProcessGUID`／`TargetProcessGUID`（結尾全大寫 `GUID`）。XPath 與某些 SIEM 欄位名大小寫敏感，寫錯就永遠匹配不到。
3. **`GrantedAccess` 是多種位元旗標，不是單一常數**：本集 `0x1410`、`0x1fffff`、`0x1014c0`、`0x1010`、`0x1000`、`0x800`、`0x147a` 都會出現；只比二進位全權限或單一 hex 字串會漏掉 `PROCESS_VM_READ`。另外 `0x1010` 對某些正常工具也可能出現，必須看 `SourceImage` 與行程血緣。
4. **匿名登入的 `LogonId` 不相等**：4624 匿名登入（`TargetUserSid='S-1-5-7'`、`TargetUserName='ANONYMOUS LOGON'`）的 `TargetLogonId='0x31ff6e'`，但後續 4742 的 `SubjectLogonId` 是保留值 `0x3e6`，不是 `0x31ff6e`。遇到匿名登入要以 SID、IP、工作站與時間窗關聯，不能硬套 `TargetLogonId → SubjectLogonId`。
5. **`LogonProcessName` 有尾隨空白**：本集 4624／4625 的 `LogonProcessName` 實測出現 `'NtLmSsp '`（一個尾空白）與 `'Advapi  '`（兩個尾空白）。把值寫成 `='NtLmSsp'` 會漏；優先用 `AuthenticationPackageName`（`NTLM`、`Kerberos`、`Negotiate` 等）或在 SIEM 做 trim／正規化。
6. **MSSQL 18456 不是具名欄位，也不是 `Level=4`**：`Level=0`、`Qualifiers=49152`、無 `Security_attributes`，`<EventData>` 是 `Data[1]`／`Data[2]`／`Data[3]` 的無名資料；查錯欄位名或加 `Level=4` 都會漏掉。15457 同樣是無名位置欄位，需要索引存取。
7. **1102 在檔首是採集邊界，不是攻擊證據**：本集 24 筆 1102 全在檔案第 1 筆、EventRecordID 未歸零，且下一筆常直接接攻擊事件——作者先清 Security log 再開始測試。**在真實環境中，1102 仍是最高優先級反鑑識訊號**；重點是不要用「檔案開頭有 1102」來推論攻擊者行為，也別把實驗室的採集順序寫進真實 SOC 的因果推斷。

**其他容易忽略的點：**

- **BITS 的 Notify 濫用要看 EID 59／60、Sysmon 1 與實際遙測範圍，不是 EID 3／4 或 61 的欄位**：EID 3／4 沒有 `url`；`persist_bitsadmin` 的 59／60 `url` 指向本地 `C:\Windows\system32\cmd.exe`（`SetNotifyCmdLine` 的目標），但該檔沒有 Sysmon 事件；`/setnotifycmdline` 的命令列在本集另一個樣本 `PanacheSysmon_vs_AtomicRedTeam01.evtx` 的 Sysmon EID 1；一般下載 URL 與檔名應看 59／60（以 `transferId`／`ActivityID` 配對）。
- **Windows PowerShell 800 沒有腳本本文**，只有參數摘要；要看腳本內容找 4104。
- **5145 大量背景噪音**：本集 958 筆，單筆告警不可行；需把 `SubjectUserName`、`IpAddress`、`RelativeTargetName`、`LogonId` 與 4624 做時間窗聚類。
- **Kerberos `TicketEncryptionType` 值要查對**：`0x12` 是 AES256，`0x17` 才是 RC4；不要把 4769 全部當 Kerberoasting。
- **1102 沒有 `BackupPath` 欄位是本語料版本如此**，其他 Windows 版本可能不同；查詢時以實際 XML 為準，別對不存在的欄位硬寫 XPath。
- **`ActivityID` 的用途有限**：可用於 BITS 59↔60、RdpCoreTS 連線事件、部分 4624↔4672；**不能用來配對 RPC EID 5↔6**（本集 PetitPotam 的 14,507／14,539 個 ActivityID 只有 1 個偶然交集且不是 EFSR 呼叫；ZeroLogon 的 MS-NRPC EID 6 ActivityID 全空）。RPC 要靠 `InterfaceUuid`＋`ProcNum`＋`Endpoint`／`Protocol`＋時間窗配對（本集 EFSR 兩端相隔約 53 毫秒）。

---

## 6. 討論：從節點到可運作的偵測

### 6.1 三層節點模型

本文的結果可以用三層來組織：

1. **宏觀節點（事件類型）**：例如 Sysmon 10、Security 4662、System 7045、PowerShell 4104、BITS 60、ETW-RPC InterfaceUuid／ProcNum。決定「這個日誌通道值不值得收」。
2. **微觀節點（欄位與值）**：例如 `GrantedAccess` 的位元、`ObjectServer='DS'`＋`AccessMask='0x100'`、`TaskName`、`ServiceName`、`RelativeTargetName`、`InterfaceUuid`。決定「同一 Event ID 裡怎麼把攻擊從背景切出來」。
3. **橋接節點（關聯鍵）**：`TargetLogonId → SubjectLogonId`（匿名例外）、PID（注意進制：Security 4663 的 `ProcessId` 是十六進位、4688 是 `NewProcessId`／`ParentProcessId` 十六進位、Sysmon 是十進位、5156 是 `ProcessID` 十進位）、BITS `transferId`／`ActivityID`、RDP 1149 的 Param 與 4624 Type 10、RPC 的介面 GUID＋ProcNum＋時間窗。決定「事件能不能被串成故事」。

### 6.2 建議的落地順序

1. **先確認稽核與遙測開關**：Security 需要進階稽核（例如 Kerberos、物件存取、目錄服務變更／存取 SACL、其他物件存取）；Sysmon 需部署事件 1、8、10、11、12、13、19、20、21；PowerShell 4104、BITS、WinRM、MSSQL 錯誤日誌與 RDP Operational 通道則依威脅模型收集。ETW-RPC 追蹤需要正確啟用並保存原始 ETL／EVTX，否則 Security 規則完全看不到 ZeroLogon／PetitPotam 的 RPC 呼叫。
2. **以節點為單位建立測試案例**：使用此語料庫建立「回歸最小集」——例如 4662 的 DCSync 3 筆背景 DC 帳號、1102 採集邊界、MSSQL 18456 `Level=0`、100 多筆 Sysmon 10 的正常工具存取。規則應能在這些已知樣本上命中核心事件，同時在背景噪音上保持可解釋的排除條件。
3. **最後才做告警邏輯**：先用關聯鍵聚類（帳號／主機／登入 ID／時間窗），再加上白名單或基線；避免只憑單一 `RuleName`、單一 Event ID 或單一 hex 值。

### 6.3 效度與限制

- **樣本庫不是生產環境**：278 個檔案來自研究者測試環境（事件時間跨度為 2017-06-09 至 2023-01-24 UTC：最早是 `Credential Access/4794_DSRM_password_change_t1098.evtx` 的 Security 4794，最晚是 `Discovery/4799_remote_local_groups_enumeration.evtx` 的 Security 4799），每次測試前清空 Security log，使用範例網域／使用者名稱；它很適合重現手法與測試規則，但不能代表企業網路的背景雜訊。
- **擷取設定會改變節點**：4688 `CommandLine` 全空、Sysmon `RuleName` 由作者自訂、部分事件可能根本沒被錄下。因此「本集未出現某 Event ID」不等於攻擊不會產生該事件。
- **人工深入 150 檔、自動抽取 278 檔**：深入筆記集中在 Credential Access、Defense Evasion、Execution、Lateral Movement、Discovery、C2 等高價值檔；其餘較小檔案靠自動節點卡覆蓋，對冷門節點的判讀深度較淺。
- **XPath 未在主機回放**：本文檢查語法與欄位存在性，但沒有測試每一條 Windows 版本差異（例如 `band()` 行為、命名空間、`Props` 欄位長度限制）。在生產部署前，請以 `Get-WinEvent -FilterXPath` 對已保存的 `.evtx` 或小量生產事件驗證。
- **不是攻擊指南**：本文刻意列出節點與查詢思路，不提供攻擊執行步驟；ZeroLogon／PetitPotam 的樣本資訊僅用於偵測識別。

---

## 7. 結論

這個包含 37,364 筆事件的公開樣本庫，最重要的啟示不是「Windows 攻擊常看哪幾個 Event ID」，而是三個更根本的結論：

1. **先看資料長什麼樣，再寫規則**：79% 的筆數在兩份沒有 `System.Channel` 的 ETW-RPC 追蹤裡；若你的 SIEM 只接 Security／Sysmon 事件，這類手法在你的可視範圍之外。
2. **關鍵節點是「事件類型 × 欄位值 × 關聯鍵」**：Sysmon 10 的位元遮罩、4662 的 DCSync 條件與電腦帳戶排除、5145 的帳號／IP／檔名關聯、BITS 60 的 `transferId`、RDP 1149 與 4624 Type 10、ETW-RPC 的 `InterfaceUuid`＋`ProcNum`，才是可操作的部分。
3. **真相在原始欄位，不在設定標籤**：Sysmon `RuleName`、錯的 `Level`、尾隨空白、匿名 `LogonId` 例外、以及被當成攻擊證據的檔首 1102，都會讓一條看似合理的規則失效或誤報。

後續文章將把這些節點進一步建成有向攻擊圖，示範如何用時間遞增的 Beam Search 與啟發式評分預測候選路徑，並用可解釋的路徑簽名做相似攻擊檢測——以及為什麼「相似度很高」並不自動等於「可以單獨部署」。

---

## 參考文獻

1. S. Bousseaden, *evtx-attack-samples* (GitHub repository), 分析版本 `4ceed2f4706daf601c212a8f91c113dd85349a2c`. https://github.com/sbousseaden/evtx-attack-samples
2. MITRE ATT&CK Knowledge Base. https://attack.mitre.org/
3. Microsoft, *Sysmon — Windows Sysinternals*. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
4. Microsoft, *Windows Event Log (Win32)*. https://learn.microsoft.com/en-us/windows/win32/wes/windows-event-log
5. O. Ben Amram, *evtx — A fast parser written in Rust for EVTX files* (evtx_dump). https://github.com/omerbenamram/evtx

> **可重現性備註：** 本文所有數字由專案內 `parsed/*.jsonl` 與 `analysis/channel_eid_stats.json` 彙整；節點速查、XPath 與陷阱的原始出處見專案報告《Windows Event Log 節點與 XPath 速查》（`docs/02`）、《研究總覽與關鍵發現》（`docs/01`）與《SIEM 實戰指南》（`docs/10`）。
