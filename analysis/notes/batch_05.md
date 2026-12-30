# Batch 05 — Defense Evasion（前半，共 18 個 `.evtx`）關鍵日誌節點逐檔分析

> **資料核實基準與通用閱讀說明**
> - 本文件所有欄位名稱、階層結構與實測值均直接核實自原始 `.evtx` 的 XML（`tools/evtx_dump`）與 `parsed/<idx>.jsonl` 原始 JSONL，未採用 dossier 展平後的自創鍵名（例如 dossier 的 `LogFileCleared.SubjectUserName` 在原始 XML 中其實是 `UserData/LogFileCleared` 的子元素，而非 `<EventData><Data>`）。
> - **XPath 1.0 子集硬性限制（Windows 事件檢視器自訂檢視 `<Select>` 與 `Get-WinEvent -FilterXPath` 通用）**：僅支援子元素軸（`/`）與屬性軸（`@`）、運算子 `and` / `or` / `=` / `!=` / `<=` / `<` / `>=` / `>` 與括號；函數僅支援 `position()`（含葉節點位置索引簡寫 `[n]`）、`band(a,b)`、`timediff(@SystemTime)`。**不支援 `contains()`、`starts-with()`、`not()`、`local-name()`、`normalize-space()`，也不支援 `/` 開頭的絕對路徑，且不支援命名空間前綴綁定**（因此 `UserData/*/SubjectUserName` 這類寫法會依元素 local-name 比對，可避開命名空間差異）。下列所有可直接貼入事件檢視器的 XPath **皆嚴格遵守此子集，全部只用精確值比對與邏輯運算子，絕不使用子字串函數**。若某個通用偵測思路需要子字串或正規表達式比對（例如 `PipeName` 尾碼或 `CallTrace` 含 `UNKNOWN(`），一律以**純文字補充「SIEM 中可用子字串關鍵字過濾」**說明，不寫成函數 XPath 範例，避免被誤貼進事件檢視器導致查詢失敗。
> - **通道對應與 `<Select>` 外層結構**：事件檢視器自訂檢視的 XML 外層結構是 `<QueryList><Query Id="0" Path="通道名稱"><Select Path="通道名稱">...</Select></Query></QueryList>`，本文件每條 XPath 上方或說明中已註明應貼在哪個 `<Select Path="...">`（例如 `Security`、`System`、`Application`、`Microsoft-Windows-Sysmon/Operational`）。
> - **`%%NNNN` 訊息資源 ID**：Security / 部分 System 事件的 `<Data>` 原文常直接存成 `%%1842`、`%%1843`（雙百分號），事件檢視器「一般」頁籤才會渲染成本地化文字（如 `Yes`/`No`、權限名稱）。**XPath 比對的是原始 XML 文字，因此必須比對 `'%%1842'`，不能寫 `'Yes'`**。同理，`AccessList`、`UserAccountControl` 等多值欄位含 `\r\n` 與 `\t` 換行縮排，不宜整串精確比對，應改用 `AccessMask` 等單值欄位。
> - **十六進位字串與大小寫**：`LogonId`、`GrantedAccess`、`AccessMask`、`NewUacValue` 等 `0x...` 值在原始 XML 中為字串，XPath 中應加單引號（如 `'0x3e7'`）以免被當成無效數字。本批原始 XML 實測這些十六進位字串長度不一（例如 `GrantedAccess` 是 `0x1fffff` 共 6 碼而非補滿 8 碼、`AccessMask` 是 `0x1` 或 `0x83` 未補零、`LogonId` 是 `0x3e7` 變動長度字串）。官方 `EvtQuery` 會將 `'0x...'` 字串轉成 uint64 數值處理（因此在 WEV XPath 中 `='0x10'` 與 `='0x00000010'` 等價，不受補零位數影響，也可用 `band()` 做位元運算）；但**跨管道 SIEM（Winlogbeat / Elastic Agent 等）收集轉換後的 `AccessMask` 或 `LogonId` 可能被補零成 8 碼或 16 碼**（例如轉成 `0x00000083` 或 `0x00000000000003e7`），在 SIEM 用字串等號比對前務必先轉整數或統一補零格式，不要拿本文件的短 hex 字串直接去比 SIEM 的補零字串。此外字串比對不宜假設大小寫不變（實測同一份樣本 `system32` 與 `System32`、`c:\` 與 `C:\` 會並存），必要時用 `or` 涵蓋多種實測大小寫。
> - **`<QueryList><Select>` XML 跳脫與 Level 提醒**：若 XPath 內含 `<` 或 `>` 比較運算子，貼進事件檢視器「自訂檢視 → 編輯 XML」的 `<Select>` 文字內容時，必須做 XML 跳脫：**`<` 寫成 `&lt;`、`>` 寫成 `&gt;`**（例如 `Level&lt;3`），由 XML 解析器還原後交給 `EvtQuery`；**本文件提供的所有 XPath 都已刻意避免使用 `<` 或 `>`**，因此可直接原樣貼上。另外 Security 事件的 `Level` 固定為 `0`，過濾 Security 事件時不需要也不建議加 `Level` 條件。
> - **PID 欄位命名陷阱**：Sysmon 的行程 PID 欄位是 `ProcessId`（十進位字串，如 `'5016'`）；Security 4624/4663 的 `ProcessId` 是十六進位字串（如 `'0x5a8'`）；Security 5156 則是 **`ProcessID`（大寫 D）** 且為十進位字串（如 `'812'`）；而 `System/Execution` 屬性上的 `ProcessID` 是**產生該事件的服務 PID**（例如 Sysmon 常駐服務 PID 或 EventLog 服務 PID `5424`），不是攻擊目標行程 PID，串聯時切勿混用。Sysmon EID 10 沒有 `ProcessGuid`/`ProcessId`/`Image`，而是用 **`SourceProcessGUID`/`SourceProcessId`/`SourceImage` 與 `TargetProcessGUID`/`TargetProcessId`/`TargetImage`（大寫 `GUID`）**，也**沒有 `Hashes` 欄位**。Sysmon EID 6（驅動載入）則沒有 `Image`/`ProcessGuid`/`ProcessId` 欄位。
> - **廣義 XPath vs 欄位精準 XPath**：「廣義 XPath」指只按 Channel / Provider / Event ID（或不加內容條件）過濾。當 Event ID 本身極罕見且語意明確（如 `1102` 稽核日誌清除、`104` 系統/非稽核日誌清除）時，廣義 XPath 訊噪比極高、且不依賴易被本地化的欄位；反之，像 `4826`（每次開機都會產生，無關稽核原則設定）、`7036`（一般服務啟停）、`5145`（所有網路共用存取）、Sysmon `1/7/12/13/17/18` 等，廣義過濾噪音極大，必須疊加 `<Data>` 欄位精準條件才有實戰價值。
> - **`RuleName` 與 Sysmon 設定的關係**：Sysmon 的 `<Data Name="RuleName">` 只有在 Sysmon config 的該規則設定了 `name` 屬性（或預設規則名）時才會出現自訂標籤；未命名規則命中時實測會是**空字串 `''`**，部分版本/環境或規則則是 **`'-'`**。本批次實測更出現作者 config 把標籤打在不相關事件上（例如把 `\eventlog` 管線標成 `PrivEsc - Rogue Spool named pipe`）、拼字錯誤（`Supicious`）、同一動作在不同 Event ID 被標成不同 MITRE 編號（`T1112` vs `T1088`）的情況。**因此本文件所有精準 XPath 一律以原生欄位（`Image`、`CommandLine`、`TargetImage`、`GrantedAccess`、`CallTrace`、`TargetObject`、`PipeName`、`SourceProcessGUID` 等）為主，`RuleName` 僅作環境內輔助參考。**

---

## `Defense Evasion/DE_104_system_log_cleared.evtx`
- **攻擊手法 / 技術**：清除 Windows 事件日誌（此筆清除的是 `System` 系統通道日誌，企圖抹除事件紀錄器或服務相關痕跡）。MITRE ATT&CK：**T1070.001 Indicator Removal: Clear Windows Event Logs**（防禦規避 Defense Evasion）。典型工具如 `wevtutil cl System`、`Clear-EventLog`、`el` 或 `danderSpritz`/`DanderSpritz` 類清 log 工具。
- **記錄數與通道**：共 **1** 筆（與 XML 記錄數一致）。全部位於 `Channel` = `System`：Event ID `104` × 1（`Computer` = `PC01.example.corp`，`EventRecordID` = `27736`，`TimeCreated` = `2019-03-19T23:34:25.8943413Z`）。
- **關鍵日誌節點（核心訊號）**：
  - `Channel` = `System` / Provider `Name` = `Microsoft-Windows-Eventlog`（Guid `{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`）/ Event ID `104`（Task `104`，Opcode `0`，Level `4`，Version `0`，Keywords `0x8000000000000000`）：**`EventData` 為 null**，真實欄位位於 `<UserData><LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">` 的子元素中：`SubjectUserName`（實測值：`user01`，執行清除操作的使用者帳號）、`SubjectDomainName`（實測值：`EXAMPLE`）、`Channel`（實測值：`System`，表示被清除的日誌通道名稱）、`BackupPath`（實測為空元素 `<BackupPath></BackupPath>`，代表清除時未備份；若使用者選擇先封存則會有備份路徑）。
  - `<System>` 內的 `<Security UserID="..."/>`：實測屬性值 `S-1-5-21-1587066498-1489273250-1035260531-1106`（在 XML `System` 節點屬性/子元素上，不在 `EventData`/`UserData` 內，可輔助確認 SID 尾碼 `1106` 對應 `user01`）。
  - 本檔 `System/Execution` 的 `ProcessID` 實測為 `812`（產生此事件的 Eventlog 服務託管行程 PID）。
- **關鍵 XPath**：
  - Event ID `104`（廣義，放在 `<Select Path="System">`；`104` 本身即代表非 Security 日誌被清除，日常極少見，**廣義訊噪比很高，適合直接告警**）：`*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104]]`
  - Event ID `104`（欄位精準 — 鎖定清除的是 System 通道、無備份、特定使用者，放在 `<Select Path="System">`）：`*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104] and UserData/*/Channel='System']`
  - Event ID `104`（欄位精準 — 結合操作帳號與通道）：`*[System[EventID=104] and UserData/*/SubjectUserName='user01' and UserData/*/SubjectDomainName='EXAMPLE' and UserData/*/Channel='System']`
- **輔助/背景節點**：本檔僅 1 筆，無背景記錄。跨檔對照時需注意 `104` 也會在其他非 Security 日誌被清除時產生（例如 Application 日誌被清時 `UserData/*/Channel` 會是 `Application`），因此查 `Channel='System'` 可精確區分；同樣使用 `wevtutil cl` 清 Application/System 的攻擊也會落在這個節點。
- **攻擊鏈關聯欄位**：`TimeCreated`（`2019-03-19T23:34:25.8943413Z`）與 `EventRecordID`（`27736`）用於排序與判斷日誌缺口（`EventRecordID` 斷號、時間斷層）；`UserData` 的 `SubjectUserName`（`user01`）、`SubjectDomainName`（`EXAMPLE`）與 `System/Security` 的 `UserID` SID（`S-1-5-21-1587066498-1489273250-1035260531-1106`）可用於關聯同一主機（`Computer` = `PC01.example.corp`）上前後的 Security `4624` 登入（找 `TargetUserName`=`user01` 或 `TargetSid` 相符、`LogonId` 對應時間窗）與 `4688` / Sysmon `1` 的 `wevtutil.exe` 執行記錄。注意此事件本身不記錄執行清除的用戶端 `ProcessId`（只記 `Execution` 的 Eventlog 服務 PID `812`）。
- **啟用條件與偵測備註**：
  - 不需額外開啟稽核原則，`Microsoft-Windows-Eventlog` Provider 預設即啟用，只要 Event Log 服務還活著就會寫入 System 通道。本檔直接是「清除後新日誌的第一筆記錄」，所以清除當下若 EventLog 服務仍在運作，這筆一定會留下。
  - **廣義 XPath 特別實用的代表**：Event ID `104` 在正常營運中幾乎不會出現（除非管理員手動維護清 log），單靠 `EventID=104` 就有極高價值。
  - **反鑑識盲點**：(1) 若攻擊者先讓 EventLog 服務崩潰或停止（見本批 `DE_EventLog_Service_Crashed.evtx`、`DE_WinEventLogSvc_Crash_System_7036.evtx`），清除期間的新事件不會被記錄（包含新的 1102/104），事後重啟才恢復寫入；(2) `104` 只代表「日誌被清」且不含清除工具的 CommandLine，需搭配同時間窗的 `4688`/Sysmon `1`（`wevtutil.exe`、`powershell.exe`）；(3) 若日誌已即時轉送至遠端 SIEM（WEF/WinRM/Syslog），本機清除無法抹除已外送的副本——這也是為什麼要同步監控清除行為本身。

## `Defense Evasion/DE_1102_security_log_cleared.evtx`
- **攻擊手法 / 技術**：清除 `Security` 安全稽核日誌以掩蓋入侵痕跡。MITRE ATT&CK：**T1070.001 Indicator Removal: Clear Windows Event Logs**。實測主機在 Security 日誌被清除後約 7 秒恢復稽核寫入（記錄 LSA 登錄檔存取與 DHCPv6 網路活動）。
- **記錄數與通道**：共 **112** 筆（與 XML 一致），全在 `Channel` = `Security`（`Computer` = `PC01.example.corp`）：Event ID `4663` × **110**、Event ID `1102` × **1**（核心！）、Event ID `5156` × **1**。時間跨度集中在 `2019-03-19T23:35:07Z` ～ `2019-03-19T23:35:15Z`。
- **關鍵日誌節點（核心訊號）**：
  - `Channel` = `Security` / Provider `Name` = **`Microsoft-Windows-Eventlog`**（Guid `{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`，**絕對不是** `Microsoft-Windows-Security-Auditing`！）/ Event ID `1102`（Task **`104`**，Opcode `0`，Level `4`，Version `0`，Keywords `0x4020000000000000`）：
    - **`EventData` 為 null**（在 JSONL 中 `EventData` 是 `null`），資料在 `UserData/LogFileCleared` 子元素：
    - `SubjectUserName`（實測值：`user01`）、`SubjectDomainName`（`EXAMPLE`）、`SubjectUserSid`（`S-1-5-21-1587066498-1489273250-1035260531-1106`，與檔案 53 的 104 是同一個使用者和同一台 `PC01.example.corp`！）、`SubjectLogonId`（`0x17dad`）。
    - `TimeCreated` 實測 `2019-03-19T23:35:07.5242021Z`，`EventRecordID` = `452811`（清除後重開的新日誌序號重新編排的起始記錄之一），`Execution` `ProcessID` = `812`。語意上代表「先前的 Security 稽核日誌已被清除，以下是重新開始的日誌」，列出的是清除動作發起者的身分資訊。
- **關鍵 XPath**：
  - Event ID `1102`（廣義，放在 `<Select Path="Security">`；1102 極罕見且直接代表安全日誌被抹除，**廣義訊噪比極高，強烈建議直接告警**）：`*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102]]`（或簡寫 `*[System[EventID=1102]]`，因 Security 通道內 1102 即此 Provider）
  - Event ID `1102`（欄位精準 — 注意用 `UserData/*/` 而非 `Data[@Name=...]`，後者永遠查不到！放在 `<Select Path="Security">`）：`*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102] and UserData/*/SubjectUserName='user01' and UserData/*/SubjectDomainName='EXAMPLE']`
  - Event ID `1102`（欄位精準 — 以登入工作階段 LogonId 或 SID 鎖定，避免帳號名改變，通用性高）：`*[System[EventID=1102] and UserData/*/SubjectLogonId='0x17dad']` 或 `*[System[EventID=1102] and UserData/*/SubjectUserSid='S-1-5-21-1587066498-1489273250-1035260531-1106']`
- **輔助/背景節點**：
  - **Event ID `4663` × 110（本檔主要數量，但屬背景噪音，非攻擊主訊號）**：全部發生在 1102 之後（`23:35:14.63` ～ `23:35:15.36`，`EventRecordID` `452813`～`452922`），內容高度一致：`SubjectUserName` = `LOCAL SERVICE`（`SubjectUserSid` = `S-1-5-19`，`SubjectLogonId` = `0x3e5`）、`ProcessName` = `C:\Windows\System32\svchost.exe`（`ProcessId` = `0x5a8`）、`ObjectServer` = `Security`、`ObjectType` = `Key`（登錄檔機碼）、`ObjectName` 全部只有兩個值：`\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`（55 筆）與 `\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa\FipsAlgorithmPolicy`（55 筆），`AccessMask` = `0x1`（查詢機碼值 `%%4432`）。**這是 Security 日誌重啟後 LSA 元件讀取自身登錄設定的 SACL 稽核背景，並非讀取 `Security.evtx` 檔案，也不是攻擊者的操作**，切勿因為它在「清 log 檔案」裡就把它當攻擊指標，否則會產生大量誤報。
  - **Event ID `5156` × 1（背景噪音）**：`23:35:08.786Z` 記錄 `svchost.exe` 的 UDP IPv6 流量：`Application` = `\device\harddiskvolume1\windows\system32\svchost.exe`、`Protocol` = `17`（UDP）、`SourcePort` = `546`、`DestPort` = `547`、`SourceAddress` = `fe80::80ac:4126:fa58:1b81`、`DestAddress` = `ff02::1:2`（DHCPv6 多播位址）、`Direction` = `%%14593`、`ProcessID` = `812`。這是正常的 DHCPv6 網路背景流量（`ProcessID`=`812` 與 EventLog `Execution` PID `812` 同數字純屬巧合/共用服務行程，勿過度解讀）。
- **攻擊鏈關聯欄位**：1102 的 `UserData/*/SubjectLogonId`（`0x17dad`）與 `SubjectUserSid`（`...-1106`）是串聯 Security `4624`（對應 `TargetLogonId`=`0x17dad`、`TargetSid`）或 `4625`、RDP/網路登入記錄的關鍵鍵值；時間上若向前找得到未清掉的舊 `Security` 記錄（在集中式日誌平台），可用 `user01` + `0x17dad` 追溯其登入來源 IP（`IpAddress`）。本檔 1102 與檔案 53 的 `104` 相隔約 **42 秒**（23:34:25 清 System → 23:35:07 清 Security），同一 SID（`...1106`）、同一帳號 `EXAMPLE\user01`、同一台主機 `PC01.example.corp`，明顯是同一個清 log 序列（例如攻擊腳本先後執行 `wevtutil cl System` 與 `wevtutil cl Security`）。
- **啟用條件與偵測備註**：
  - `1102` 由 Windows Eventlog 服務在 Security 日誌被清空後自動產生，**不需要開啟任何額外稽核原則**，只要原本有啟用 Security 日誌記錄且清除當下 EventLog 服務有在寫入就會產生。
  - 相較於在 `4663` 裡大海撈針，**`1102` 廣義 XPath 訊噪比接近完美**；真正需要防範的是「清 log 後 Service 重啟產生大量 `4663`/`5156` 混在匯出的 EVTX 裡，讓研究者誤判主要記錄類型」（本檔 112 筆裡 110 筆是無關的 LSA 登錄檔 4663，正是一個活生生的反例！）。
  - **反鑑識盲點**：若攻擊者使用 `wevtutil cl Security` 正常清除，1102 一定會留在新檔最前面；但若先讓 EventLog 服務停止（例如本批次檔 62/63/65 的 EventLog 崩潰手法）或開機離線用工具刪除 `Security.evtx`（如 `cd %windir%\System32\winevt\Logs` 刪檔），則不會留下正常的 1102（離線刪檔重開機時頂多產生 `1101` 或日誌序號異常），且刪檔前若未外送日誌即無法靠本機 1102 察覺。另注意 `1102` 只能告訴你是哪個登入工作階段清的（`SubjectLogonId`），要抓具體指令必須靠前後窗的 `4688` / Sysmon `1`。

## `Defense Evasion/DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx`
- **攻擊手法 / 技術**：以非標準路徑執行記憶體轉儲工具 `ppldump.exe`（來自 PPLDump 專案，用於繞過 PPL（Protected Process Light）保護並轉儲 LSASS 記憶體），並透過 `-o a.png` 將轉儲結果偽裝成 `.png` 圖檔輸出（掩飾 dump 檔案副檔名以利後續外洩或躲避副檔名掃描）。雖然放在 Defense Evasion 目錄且手法具防禦規避性質（繞過 PPL 憑證保護），其核心 ATT&CK 對應為 **T1003.001 OS Credential Dumping: LSASS Memory**，並結合 **T1036 / T1564.001（偽裝副檔名掩飾轉儲檔）** 與防禦規避（User-Mode / PPL 繞過）。原始工具雖非驅動本身，但目錄標為 BYOV 情境下的憑證轉儲實測。
- **記錄數與通道**：共 **6** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`，`2020-02-10` 10:08:24～10:08:27 UTC）：Sysmon Event ID `1`（進程建立）× 1、Event ID `10`（行程記憶體存取）× 1、Event ID `7`（映像載入）× 3、Event ID `5`（進程結束）× 1。Sysmon Provider 均為 `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`，Opcode `0`，Keywords `0x8000000000000000`，Task 等於各 Event ID）。
- **關鍵日誌節點（核心訊號）**：
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon` / Event ID `10`（Task `10`，Level `4`，Version `3`）——**本檔最核心、跨環境最通用的 LSASS 存取訊號**：
    - `SourceImage`（實測值：`c:\Users\Public\BYOV\ZAM64\ppldump.exe`，注意開頭是小寫 `c:`！）、`SourceProcessId`（`5016`）、`SourceProcessGUID`（`{747f3d96-2b98-5e41-0000-00109c904700}`，大寫 `GUID`）、`SourceThreadId`（`8364`）。
    - `TargetImage`（實測值：`C:\Windows\system32\lsass.exe`，`system32` 小寫 s）、`TargetProcessId`（`624`）、`TargetProcessGUID`（`{747f3d96-a042-5e41-0000-0010e4560000}`）。
    - `GrantedAccess`（實測值：`0x1fffff`，即 `PROCESS_ALL_ACCESS`，十六進位字串！）、`CallTrace`（實測完整字串：`C:\Windows\SYSTEM32\ntdll.dll+9f844|C:\Windows\System32\KERNELBASE.dll+1ef87|C:\Windows\System32\KERNEL32.DLL+15310|c:\Users\Public\BYOV\ZAM64\ppldump.exe+1b0c|c:\Users\Public\BYOV\ZAM64\ppldump.exe+1844|c:\Users\Public\BYOV\ZAM64\ppldump.exe+13a5|c:\Users\Public\BYOV\ZAM64\ppldump.exe+150b|C:\Windows\System32\KERNEL32.DLL+17974|C:\Windows\SYSTEM32\ntdll.dll+6a271` — 呼叫堆疊中直接出現非系統目錄的 `ppldump.exe` 模組幀！）。
    - 此筆 **`RuleName` 實測為空字串 `''`**！若只過濾 `RuleName` 會完全漏掉這筆核心 EID 10。
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon` / Event ID `1`（Task `1`，Level `4`，Version `5`）：`Image`（`C:\Users\Public\BYOV\ZAM64\ppldump.exe`）、`CommandLine`（實測值：`ppldump.exe  -p lsass.exe -o a.png` — **`ppldump.exe` 後面有兩個空格**！）、`ParentImage`（`C:\Windows\System32\cmd.exe`）、`ParentCommandLine`（實測 `"C:\Windows\system32\cmd.exe" ` — 末尾有空白字元！）、`User`（`MSEDGEWIN10\IEUser`）、`IntegrityLevel`（`High`）、`ProcessId`（`5016`）、`ProcessGuid`（`{747f3d96-2b98-5e41-0000-00109c904700}`）、`LogonId`（`0x97734`）、版本資訊 `FileVersion`/`Description`/`Product`/`Company`/`OriginalFileName` 全部實測為 `?`、`Hashes` 含 `SHA256=70908F9BBC59198FEBE0D1CA0E34A9E79C68F5053A39A0BA0C6F6CEC9ED1A875`、`RuleName` 實測 `suspicious execution path`（此為作者 config 自訂規則名）。
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon` / Event ID `7`（Task `7`，Level `4`，Version `3`）：`Image` = `C:\Windows\System32\lsass.exe`（`ProcessId` = `624`）載入 `ImageLoaded` = `C:\Windows\System32\dbgcore.dll`（1 筆）與 `C:\Windows\System32\dbghelp.dll`（2 筆）；三筆 `Signed` = `true`、`Signature` = `Microsoft Windows`、`SignatureStatus` = `Valid`，`RuleName` = `Suspicious ImageLoad - Possible Memdump`，`UtcTime` 分別為 `2020-02-10 10:08:24.667`（dbgcore 與 dbghelp 各一）及 `10:08:25.027`。
    - 作用說明：LSASS 載入除錯/轉儲輔助函式庫 `dbgcore.dll`/`dbghelp.dll` 是記憶體轉儲發生後的典型副作用（轉儲工具觸發 lsass 內部 MiniDump 路徑）；但這兩個是**微軟正常簽章 DLL**，單獨出現屬中低特異度（見輔助/背景說明），必須與 `Image` = lsass 及時間/EID 10 關聯。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `10`（廣義 — Sysmon 10 在預設設定下不開啟，開啟後若環境廣泛記錄則有一定噪音，適合配合 `TargetImage` 過濾）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=10]]`
  - Event ID `10`（欄位精準 — LSASS 被存取 + 高權限 GrantedAccess；`GrantedAccess` 涵蓋 `0x1fffff` 與常見 dump 權限 `0x1410`/`0x143a` 等多值可用 `or` 列出，或直接先鎖 `TargetImage`）：`*[System[EventID=10] and EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe' or Data[@Name='TargetImage']='C:\Windows\System32\lsass.exe']]`
  - Event ID `10`（欄位精準 — 同時限定 `TargetImage` 與 `GrantedAccess='0x1fffff'`）：`*[System[EventID=10] and EventData[Data[@Name='TargetImage']='C:\Windows\system32\lsass.exe'] and EventData[Data[@Name='GrantedAccess']='0x1fffff']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（**極吵，純系統進程建立廣義篩選實戰不建議單獨用，僅作語法層次對照**）
  - Event ID `1`（欄位精準 — 用 `Image` 路徑比對，避免 `CommandLine` 雙空格與末尾空白的精確比對陷阱）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Users\Public\BYOV\ZAM64\ppldump.exe']]`
  - Event ID `1`（欄位精準 — 若要精確比對本檔實測 CommandLine，必須保留兩個空格）：`*[System[EventID=1] and EventData[Data[@Name='CommandLine']='ppldump.exe  -p lsass.exe -o a.png']]`
  - Event ID `7`（廣義）：`*[System[EventID=7]]`（**超級吵**，正常每秒數十筆 DLL 載入，僅作層次對照）
  - Event ID `7`（欄位精準 — lsass 載入 `dbgcore.dll`/`dbghelp.dll`，原生欄位組合，不依賴 `RuleName`）：`*[System[EventID=7] and EventData[(Data[@Name='Image']='C:\Windows\System32\lsass.exe' and (Data[@Name='ImageLoaded']='C:\Windows\System32\dbgcore.dll' or Data[@Name='ImageLoaded']='C:\Windows\System32\dbghelp.dll'))]]`
  - **SIEM 子字串/位元補充（非事件檢視器語法，請勿貼進 `<Select>`）**：若需判斷 `GrantedAccess` 含特定權限位元（如 `0x40`）或 `CallTrace` 包含 `ppldump.exe` 模組字串，**SIEM 中可用子字串關鍵字過濾**（例如 KQL 關鍵字比對）或位元運算來處理；事件檢視器請使用上述 `=` 精確比對 XPath。
- **輔助/背景節點**：
  - Sysmon `5`（Process Terminated ×1）：`Image` = `C:\Users\Public\BYOV\ZAM64\ppldump.exe`、`ProcessId` = `5016`、`UtcTime` = `2020-02-10 10:08:27.779`、`RuleName` = `''`，可用於確認 `ppldump` 執行週期結束，屬**輔助節點**。
  - EID `7` 的 `dbghelp.dll`/`dbgcore.dll` 載入：在本檔中因為緊接在 `ppldump` 開啟 lsass 句柄後（EID 10 在 `10:08:24.652`，EID 7 在 `10:08:24.667`），且 `Image` 是 lsass，所以具有攻擊佐證意義；但在一般環境中，`Taskmgr.exe`（工作管理員建立 dump）、`procdump.exe`、WER 或任何呼叫 DbgHelp 的工具也會載入這些簽章 DLL，**若只按 `RuleName='Suspicious ImageLoad - Possible Memdump'` 或直接過濾所有 EID 7 都會有誤報**。本批檔案 68 就實測到 `TiWorker.exe` 載入 `dbghelp.dll`/`dbgcore.dll` 也被打上同樣的 `RuleName`（背景噪音），是最直接的證明。
- **攻擊鏈關聯欄位**：
  - `ProcessGuid` ↔ `SourceProcessGUID`：EID 1 的 `ProcessGuid` = `{747f3d96-2b98-5e41-0000-00109c904700}` 與 EID 10 的 `SourceProcessGUID` 完全一致（`SourceProcessId` = `5016` 也對應 EID 1 的 `ProcessId` = `5016`）。
  - `TargetProcessGUID` ↔ `ProcessGuid`（跨行程）：EID 10 的 `TargetProcessGUID` = `{747f3d96-a042-5e41-0000-0010e4560000}` 與 EID 7 中 lsass 行程的 `ProcessGuid`（`{747f3d96-a042-5e41-0000-0010e4560000}`）完全一致——這展示了如何用 `TargetProcessGUID` 把「誰開了 lsass」串到「lsass 隨後載入了哪些 DLL」。
  - `ParentProcessGuid`（`{747f3d96-27fe-5e41-0000-0010dd653800}`）、`ParentProcessId`（`4236`）串到父層 `cmd.exe`（本檔未收錄父層 EID 1）；`User` = `MSEDGEWIN10\IEUser`、`LogonId` = `0x97734` 可關聯 Security `4624` 的 `TargetLogonId`（十六進位字串格式相同，如 `'0x97734'`）。
  - 時間戳：`UtcTime`（`2020-02-10 10:08:24.525` 等，Sysmon 原始事件時間）與 `TimeCreated`（如 `2020-02-10T10:08:24.5350953Z` 寫入日誌時間）幾乎同步，可雙向用於時間窗串聯。
- **啟用條件與偵測備註**：
  - **Sysmon 設定依賴**：EID 1 通常開啟；**EID 7（ImageLoad）與 EID 10（ProcessAccess）在 Sysmon 預設/官方基線中不一定預設開啟，且必須設定 `<ImageLoad>` 與 `<ProcessAccess>` 過濾規則才會記錄**——很多環境 `<ProcessAccess>` 只記錄特定目標（如 lsass）或乾脆全記導致海量日誌。若沒開 EID 10，`TargetImage='...lsass.exe'` 的規則將完全失效。EID 5 預設也常關閉（設定中 `ProcessTerminate` 才會記）。
  - **原生欄位為主**：本檔最有力的證明就是核心 EID 10 的 `RuleName` 是空的 `''`！實戰規則應以 `TargetImage` = `lsass.exe`（注意大小寫 `or` 涵蓋）+ `GrantedAccess`（`0x1fffff` 等高位元權限）+ `CallTrace` 模組組合 + `SourceImage` 非白名單路徑（本例位於 `C:\Users\Public\` 公開可寫目錄）為主。
  - `CommandLine` 實測有雙空格（`'ppldump.exe  -p lsass.exe -o a.png'`），且 `ParentCommandLine` 結尾有空白（`'"C:\Windows\system32\cmd.exe" '`），寫 WEV XPath 精確比對整串 CommandLine 極易因一個空格差異而漏報，**務必優先用 `Image` / `TargetImage` / `TargetObject` 精確比對**。
  - 繞過盲點：PPLDump 利用的是 `KnownDlls` 或 DLL 載入劫持技巧讓保護行程載入非受信模組來執行轉儲；若攻擊者以核心驅動直接讀取記憶體（實體記憶體 dump）則使用者模式 `lsass.exe` 不會產生 EID 7 `dbghelp` 載入，甚至可能連 EID 10（依 Sysmon 監控的 `ObRegisterCallbacks` 行程句柄回呼是否攔截到核心句柄開啟而定）都不會觸發——核心記憶體直接讀取可能完全繞過 Sysmon EID 10。

## `Defense Evasion/DE_EventLog_Service_Crashed.evtx`
- **攻擊手法 / 技術**：使 Windows Event Log 服務（`svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog`）崩潰以干擾/中斷系統日誌記錄。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**（讓防禦/稽核記錄機制失效；與本批檔 63、65 的遠端 `\eventlog` 命名管線 DoS 手法同類）。本檔透過 Sysmon EID 1 側錄到 EventLog 服務行程崩潰時觸發的 Windows Error Reporting（WER）子行程 `WerFault.exe`。
- **記錄數與通道**：共 **4** 筆，全部是 Sysmon Event ID `1`（進程建立，`Task` `1`，Level `4`，Version `5`，Provider `Microsoft-Windows-Sysmon`，Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`），位於 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`）。
- **關鍵日誌節點（核心訊號）**：
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon` / Event ID `1`（Task `1`，Level `4`）：兩筆核心崩潰記錄的關鍵欄位與實測值：
    - `Image` = `C:\Windows\System32\WerFault.exe`（注意 `Image` 大寫 `System32`，而 `CommandLine` 是小寫 `system32`！）
    - `CommandLine` 實測兩種：`C:\Windows\system32\WerFault.exe -u -p 3004 -s 632`（`ProcessId` = `3424`，`ParentProcessId` = `3004`，`UtcTime` = `2020-09-05 13:28:40.584`，`TimeCreated` = `2020-09-05T13:28:40.5854621Z`）與 `C:\Windows\system32\WerFault.exe -u -p 3668 -s 4420`（`ProcessId` = `4688`，`ParentProcessId` = `3668`，`UtcTime` = `2020-09-05 13:33:34.588`，`TimeCreated` = `2020-09-05T13:33:34.5907024Z`）
    - `ParentImage` = `C:\Windows\System32\svchost.exe`
    - `ParentCommandLine` = **`C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog`**（兩筆此欄位完全相同且無額外首尾空格，是極佳的精準比對欄位！明確指出崩潰的父行程就是 EventLog 服務的 `svchost.exe`）
    - `User` = `NT AUTHORITY\LOCAL SERVICE`、`LogonId` = `0x3e5`、`IntegrityLevel` = `System`
    - `RuleName` 實測兩筆均為 `'-'`（連字號）——**若規則依賴 `RuleName` 或過濾掉 `RuleName='-'` 的事件就會漏報**。
    - 偵測邏輯：`-p <數字>` 是 WerFault 正在處理的崩潰行程 PID，本檔中 `-p 3004` 對應 `ParentProcessId` `3004`、`-p 3668` 對應 `ParentProcessId` `3668`，加上父行程命令列明確為 EventLog 服務群組，即可高置信度判定「EventLog 服務託管行程崩潰並啟動錯誤回報」。在同一時間窗內 13:28 與 13:33 連續兩次不同 PID（3004、3668）的 EventLog `svchost` 崩潰，符合服務反覆重啟又反覆被打掛的 DoS 循環。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（全機所有進程建立，噪音極高，不建議直接做告警查詢，僅供語法層次展示）
  - Event ID `1`（欄位精準 — 以 `ParentCommandLine` 精確鎖定 EventLog 服務群組，不依賴 `-p` PID 數字變化，推薦首選）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\WerFault.exe' and Data[@Name='ParentCommandLine']='C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog']]`
  - Event ID `1`（欄位精準 — 針對本檔實測的特定崩潰行程 PID 完整 CommandLine 比對，示範精確值）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\WerFault.exe' and (Data[@Name='CommandLine']='C:\Windows\system32\WerFault.exe -u -p 3004 -s 632' or Data[@Name='CommandLine']='C:\Windows\system32\WerFault.exe -u -p 3668 -s 4420')]]`
- **輔助/背景節點**：
  - 另外 2 筆 Sysmon EID `1` 是 `LogonUI.exe`（鎖定/登入畫面程序）：
    - `Image` = `C:\Windows\System32\LogonUI.exe`、`ParentImage` = `C:\Windows\System32\winlogon.exe`、`ParentCommandLine` = `winlogon.exe`、`User` = `NT AUTHORITY\SYSTEM`、`LogonId` = `0x3e7`、`CommandLine` 分別為 `"LogonUI.exe" /flags:0x4 /state0:0xa3cea855 /state1:0x41c64e6d`（`13:34:11.982`）與 `"LogonUI.exe" /flags:0x2 /state0:0xa3bd2855 /state1:0x41c64e6d`（`13:37:07.245Z`）。
    - 這是正常 Windows 登入/鎖定畫面由 winlogon 啟動的**背景/噪音節點**。但它們的時間點（13:34 和 13:37）緊接在 EventLog 崩潰之後，且 `LogonId` 為 `0x3e7`（SYSTEM），若在分析時誤把所有 EID 1 都當攻擊會混入此類正常系統進程。
- **攻擊鏈關聯欄位**：
  - `ParentProcessId`（`3004`、`3668`）與 `CommandLine` 內 `-p` 後的 PID 相互印證崩潰對象；`ParentImage` 指向 `svchost.exe`（本檔未收錄這些 `svchost.exe` 的原始啟動 EID 1，但可用 `ParentProcessId` 去其他 Sysmon/4688 記錄搜尋對應 `ProcessId` 且 `UtcTime` 更早的父行程啟動記錄）。
  - 時間軸串聯：若同一台機器同時有 SCM `7036`（服務狀態變更，`param1` = `Windows Event Log`）與 Eventlog `104`（`Channel` 欄位非空、`SubjectUserName` 等），可用 `TimeCreated` 前後 1～60 秒視窗串起「服務狀態異常 → WerFault 產生 → 服務重啟（7036 `running`）」。
  - 注意本檔 Sysmon `Execution` `ProcessID` 前 3 筆為 `3252`、最後 1 筆 LogonUI 為 `3288`，顯示 Sysmon 服務本身在這段期間也可能經歷了重啟（或不同時間段抓取彙整），因此跨記錄比對時**不要用 `Execution` 的 PID 去關聯 `ProcessId`**。
- **啟用條件與偵測備註**：
  - 只需開啟 Sysmon 並啟用 Process Create（EID 1，Sysmon 核心功能預設開啟）即可捕獲，不需要 Windows 稽核原則（Security `4688` 若啟用也會記錄同樣的 WerFault 命令列，但 Security 通道恰恰是最依賴 EventLog 服務的通道——一旦 EventLog 掛掉，`4688` 自己也可能記不下來！）。
  - **本節點的核心價值與反鑑識盲點**：
    - 傳統上「EventLog 服務被停掉/打掛」在 Security/System/Application 通道會出現紀錄真空（日誌空白期），防守者往往只能事後從 `System` 的 `7036` 或 `6008`（異常關機）推測。而 Sysmon 有其獨立核心驅動與事件提供器，在 EventLog 服務短暫崩潰/重啟窗口期間，本機 Sysmon 仍可能捕捉到觸發崩潰的進程或崩潰後拉起的 WerFault（`WerFault.exe` 由 Win32 錯誤報告子系統啟動）。
    - 但若 EventLog 服務長時間處於停止狀態，Sysmon 的事件也必須透過 Windows Eventing（ETW/事件日誌服務）寫入 `Microsoft-Windows-Sysmon/Operational` 通道，**寫入仍可能失敗或延遲到重啟後才落地**（本檔 EID 7/EID 3 類延遲可見於檔 68 的 `UtcTime` 與 `TimeCreated` 落差）。因此集中轉送（SIEM 端發現某台主機 Sysmon/Security 心跳中斷）與端點本機 `WerFault` 規則必須併用。
    - 不同主機崩潰時父層 `svchost` 的 `ParentCommandLine` 參數不一定完全相同（對比本批檔案 63：`C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted` 後面就沒有 `-p -s EventLog`！），因此通用偵測若要寫子字串比對（同時要求 `svchost` 與 `EventLog` 字串存在）只能在 SIEM 層做（SIEM 中可用子字串關鍵字過濾）；在事件檢視器裡提供 `ParentCommandLine` 實測兩種寫法的 `or` 組合即可（本檔已給出完整 `=` 版本）。

## `Defense Evasion/DE_Fake_ComputerAccount_4720.evtx`
- **攻擊手法 / 技術**：建立/偽造異常的「電腦帳戶」名稱但歸類在一般使用者群組（Fake Computer Account）。MITRE ATT&CK：**T1136.002 Create Domain Account: Create Domain Account**（防禦規避/持久化與權限維持；在 AD 攻擊中常被用於 RBCD（Resource-Based Constrained Delegation）濫用、帳戶偽裝或結合 T1558 票證欺騙的前置帳號準備，攻擊者利用機器帳戶預設命名慣例 `$` 混淆視聽，但繞過標準電腦帳戶屬性以規避針對電腦物件的偵測）。本檔最顯著的異常是**帳號名稱直接就是單獨一個 `$` 字元**，且主群組是 Domain Users（`513`）而非 Domain Computers（`515`），而且是由機器帳戶自身（`SubjectUserName` = `01566S-WIN16-IR$`）以本機 SYSTEM（`S-1-5-18`）身分建立。
- **記錄數與通道**：共 **2** 筆，全在 `Channel` = `Security`，Provider `Name` = `Microsoft-Windows-Security-Auditing`（Guid `{54849625-5478-4994-a5ba-3e3b0328c30d}`），Event ID `4720`（Task `13824`，Opcode `0`，Level `0`，Version `0`，Keywords `0x8020000000000000`）。`Computer` = `01566s-win16-ir.threebeesco.com`（網域控制站 DC），`TargetDomainName` = `3B`。
  - 第 1 筆：`EventRecordID` = `769629`，`TimeCreated` = `2020-09-16T09:31:19.1332724Z`。
  - 第 2 筆：`EventRecordID` = `769634`，`TimeCreated` = `2020-09-16T09:32:13.6471559Z`（約晚 54.5 秒，建立第 2 個同樣名稱為 `$` 的不同帳戶物件！）。
- **關鍵日誌節點（核心訊號）**：
  - `Security` / `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`）/ Event ID `4720`（Task `13824`，Level `0`）：
    - 被建立帳戶（Target）欄位：
      - `TargetUserName`（實測值：**`$`** — 注意這是字面單字元 `$`！正常電腦帳戶應是 `HOSTNAME$`）
      - `SamAccountName`（實測值：**`$`**，與 `TargetUserName` 相同）
      - `TargetDomainName`（實測值：`3B`）
      - `TargetSid`（實測值：`S-1-5-21-308926384-506822093-3341789130-107103` 與 `S-1-5-21-308926384-506822093-3341789130-107104` — 兩個不同的新帳戶 RID，尾碼連續 `107103`→`107104`）
      - **`PrimaryGroupId`**（實測值：**`513`** = Domain Users 主要群組 RID！標準電腦帳戶 `PrimaryGroupId` 應為 **`515`** Domain Computers；此處用 `513` 是一大結構異常）
      - `NewUacValue`（實測值：**`0x15`**）、`OldUacValue`（`0x0`）：`0x15` = `0x1`（`USER_ACCOUNT_DISABLED` 帳戶剛建立時預設停用旗標）+ `0x4`（`UF_PASSWD_NOTREQD`）+ `0x10`（`UF_NORMAL_ACCOUNT` 一般帳戶類型，而非 `0x1000` `UF_WORKSTATION_TRUST_ACCOUNT` 工作站信任帳戶或 `0x2000` 伺服器信任帳戶！）——從 `userAccountControl` 旗標看，AD 實際把它當成**一般使用者帳戶**（`0x15`）而不是機器帳戶（`0x1011` 之類）建立！
      - `UserAccountControl`（原始 XML 文字含換行與定位字元：`%%2080`、`%%2082`、`%%2084`，對應訊息字串中的旗標說明）、`UserPrincipalName`（實測值：`-`，即空/未設定；正常電腦帳戶 UPN 通常非空或依建立方式而異）
      - 多個未填欄位值為訊息資源 ID 字串：`DisplayName`、`HomeDirectory`、`HomeDrive`、`ScriptPath`、`ProfilePath`、`UserWorkstations`、`LogonHours` 等為 `%%1793`（訊息表中的 `%%1793` = `<未設定>`/None 之類的渲染文字）、`PasswordLastSet`/`AccountExpires` = `%%1794`、`UserParameters` = `%%1792`，`PrivilegeList`、`SidHistory`、`AllowedToDelegateTo` = `-`（**XPath 請用 `PrimaryGroupId`、`TargetUserName`、`NewUacValue` 等乾淨單值欄位，不要比對這些含 `%%` 或多行空白欄位**）。
    - 建立者（Subject）欄位（攻擊鏈身分關鍵！）：
      - `SubjectUserName`（實測值：`01566S-WIN16-IR$` — 是**這台機器自己的機器帳戶名稱**，大寫主機名 + `$`！）
      - `SubjectDomainName`（實測值：`3B`）
      - `SubjectUserSid`（實測值：`S-1-5-18` — 本機 LocalSystem SID）、`SubjectLogonId`（實測值：`0x3e7` — 本機 SYSTEM 工作階段）
      - `System/Execution` `ProcessID` = `584`（DC 上執行帳戶建立的 lsass.exe 行程 PID）。
- **關鍵 XPath**：（均放在 `<Select Path="Security">`）
  - Event ID `4720`（廣義 — 所有新增使用者帳戶事件；在一般 DC 上 `4720` 不算超高頻，廣義已有一定可用性，但在頻繁開帳環境仍需過濾）：`*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4720]]`
  - Event ID `4720`（欄位精準 — 鎖定本檔異常組合：`TargetUserName='$'` 且 `PrimaryGroupId='513'`，或 `SamAccountName='$'`，事件檢視器可直接用）：`*[System[EventID=4720] and EventData[Data[@Name='TargetUserName']='$' and Data[@Name='PrimaryGroupId']='513']]`
  - Event ID `4720`（欄位精準 — 偵測以非預期群組 `513` 或 `NewUacValue` 異常搭配機器帳戶名 `$` 建立的帳戶，涵蓋一般命名的假機器帳戶情境可用 `NewUacValue` + `SubjectUserName` 判斷）：`*[System[EventID=4720] and EventData[(Data[@Name='TargetUserName']='$' or Data[@Name='SamAccountName']='$') and (Data[@Name='PrimaryGroupId']='513' or Data[@Name='NewUacValue']='0x15')]]`
  - （僅供 SIEM / Python 完整 XPath 腳本使用，事件檢視器不支援）若要找出「帳號名以 `$` 結尾，但 `PrimaryGroupId != 515` 或 `NewUacValue` 不含 `0x1000`（工作站台信任位元）」的廣義假機器帳戶（比單一 `$` 名稱更能抓到改名變種），需用 SIEM 字串結尾函數或 PowerShell `Where-Object { $_.TargetUserName.EndsWith('$') -and $_.PrimaryGroupId -ne '515' }`。
- **輔助/背景節點**：本檔僅 2 筆 4720，沒有混入背景帳戶建立記錄。在真實企業中，正常 `4720` 來自 `SubjectUserName` 為域管或 IT 佈署帳號（人類/服務帳號），而這裡 `SubjectUserName` 是 `01566S-WIN16-IR$`（機器帳戶自身或借用本機電腦帳戶憑證在本機執行帳戶建立 API）並配 `SubjectUserSid`=`S-1-5-18`/`SubjectLogonId`=`0x3e7`，屬於明顯偏離基線的來源身分，可列為**核心訊號的上下文輔助特徵**。
- **攻擊鏈關聯欄位**：
  - `TargetSid`（`...-107103`、`...-107104`）是後續追蹤這兩個假帳戶登入（`4624`/`4625` 的 `TargetSid`）、群組變更（`4728`/`4732`/`4756` 新增成員的 `MemberSid`）、`4768`/`4769` Kerberos 票證申請或目錄物件修改（`5136`/`5137`）的直接外鍵。
  - `SubjectLogonId` = `0x3e7`（本機系統）表示建立動作是在本機以 SYSTEM 權限呼叫 LSA/SAMR 本地介面完成；若攻擊者在該主機上執行了建立工具，可用時間點（`09:31:19` 與 `09:32:13` 附近）往回找同主機的 Sysmon `1` / Security `4688`（工具進程建立，且這些 EID 1/4688 的 `User` 會是啟動者帳號、`LogonId` 可能不同）與網路連線（Sysmon `3`）。
  - `Computer`（`01566s-win16-ir.threebeesco.com`）與 `SubjectUserName`（`01566S-WIN16-IR$`）揭示該動作與這台主機本身的機器帳戶上下文高度相關（在本機 NT AUTHORITY\SYSTEM 下呼叫 SAMR）。
- **啟用條件與偵測備註**：
  - 稽核原則依賴：Windows 進階稽核原則 **帳戶管理 (Account Management) → 稽核使用者帳戶管理 (Audit User Account Management)** 必須啟用（至少 Success）。**在網域控制站 (DC) 上，此子類別預設即啟用（Success）**，所以在 DC 上建立域帳戶預設就會產生 `4720`；但若攻擊者是在非 DC 成員主機或工作站本地 SAM 建立帳戶則語意與網域不同（此檔是 DC 上的網域 `3B` 帳戶）。
  - 防禦規避與改名陷阱：攻擊者之所以用 `$` 命名（或 `SRV01$` 等看似電腦名）並掛在 `PrimaryGroupId`=`513`（預設使用者的主群組在 AD 中以 RID 儲存，就算改 `PrimaryGroupID` 屬性，透過標準 net user / AD 使用者 API 建出來的預設主群組就是 Domain Users `513`），正是為了利用許多 SIEM 規則「看到 `$` 結尾就當電腦帳戶排除告警」的心理盲點！很多 SOC 規則會把 `TargetUserName` 結尾是 `$` 的事件排除或降權，結果這個叫 `$` 的帳戶反而完美隱身。
  - 偵測上應同時檢查：**命名看似機器帳戶（`$` 結尾）但 `PrimaryGroupId` 不是 `515`**，或 `NewUacValue` 屬於一般帳戶（如 `0x15`、`0x10` 系列）而非機器信任帳戶；配合 `4724`/`4723` 密碼重設事件可進一步觀察後續密碼設定（本檔未含 `4724`）。

## `Defense Evasion/DE_KernelDebug_and_TestSigning_ON_Security_4826.evtx`
- **攻擊手法 / 技術**：透過開機組態資料（BCD）開啟 Kernel Debug（核心除錯）與 Test Signing（測試簽章），弱化 Windows 驅動程式簽章強制（DSE）與核心保護，以利載入未簽章/測試簽章 rootkit 驅動或附加核心偵錯器（類似 `bcdedit /debug on`、`bcdedit /set testsigning on`）。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**（搭配 **T1112 Modify Registry** / 修改 BCD 存放區、**T1014 Rootkit** 前置準備）。記錄本身為 Security `4826`（BCD 開機載入快照），並非 `bcdedit` 執行當下的命令列記錄。
- **記錄數與通道**：共 **6** 筆，全在 `Channel` = `Security`，Provider `Name` = `Microsoft-Windows-Security-Auditing`（Guid `{54849625-5478-4994-a5ba-3e3b0328c30d}`），Event ID `4826`（Task `13573`，Opcode `0`，Level `0`，Version `0`，Keywords `0x8020000000000000`）。`Computer` = `MSEDGEWIN10`。
  - **重要實測觀察**：此 `.evtx` 中的記錄**並非按時間順序排列**！依檔案出現順序的 `TimeCreated` 與 `EventRecordID` 如下：
    - RID `382006`：`2020-03-10T01:01:24.4170241Z`（`TestSigning`=`%%1843`）
    - RID `392357`：`2020-03-09T21:17:15.8731274Z`（`TestSigning`=`%%1843`）
    - RID `394186`：`2020-03-09T21:22:56.4276459Z`（`TestSigning`=`%%1843`）
    - RID `395852`：`2020-03-10T06:09:32.4599518Z`（`TestSigning`=`%%1843`）
    - RID `397543`：`2020-03-09T22:17:17.5297621Z`（`TestSigning`=`%%1843`）
    - RID `403082`：`2020-03-09T22:54:06.1084650Z`（`TestSigning`=`%%1842` — **唯一開啟的一筆！**）
    - （注意：EVTX 導出/合併工具可能重排記錄順序，分析時務必以 `TimeCreated` 或 `EventRecordID` 排序，不能假設檔案第 N 行就是第 N 早的事件。）
- **關鍵日誌節點（核心訊號）**：
  - `Security` / `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`）/ Event ID `4826`（Task `13573`，Level `0`；事件正式名稱為 **Boot Configuration Data loaded**）：
    - `KernelDebug`：全 6 筆實測值均為 **`%%1842`**（代表 `Yes`，即核心偵錯開啟；微軟預設基準值是 `%%1843` = `No`）。這是本檔最持續的異常訊號——從 `2020-03-09T21:17` 到 `2020-03-10T06:09` 跨越 6 次開機，`KernelDebug` 一直維持開啟。
    - `TestSigning`：`5` 筆為 `%%1843`（`No`，預設正常值），只有 RID `403082`（`2020-03-09T22:54:06.1084650Z`）為 **`%%1842`**（`Yes`，測試簽章模式開啟）！依 `TimeCreated` 排序還原時間線：
      1. `21:17:15` (`%%1843` 關) → `21:22:56` (`%%1843` 關) → `22:17:17` (`%%1843` 關)
      2. **`22:54:06` (`%%1842` 開啟！)**
      3. `2020-03-10T01:01:24` (`%%1843` 又關回) → `06:09:32` (`%%1843` 關)
      這顯示攻擊者（或測試者）在 `22:17`～`22:54` 之間設定開啟 `testsigning` 並重開機，之後又在 `01:01` 前把它關掉——典型「短暫開啟測試簽章載入驅動後恢復設定以避人耳目」的痕跡（若只抽查首尾兩筆會誤以為一切正常）。
    - `DisableIntegrityChecks`：全 6 筆實測均為 **`%%1843`**（`No`，BCD `nointegritychecks` **沒有**被開啟！）。這點很重要：**不要看到檔名是 KernelDebug/TestSigning 就以為 `DisableIntegrityChecks` 也是 `Yes`**，務必依實測區分三個獨立開關。
    - 其他 BCD 欄位實測基線（正常/背景值）：`AdvancedOptions`、`FlightSigning`、`HypervisorDebug`、`RemoteEventLogging` 均為 `%%1843`（No）；`ConfigAccessPolicy` = `%%1846`；`HypervisorLaunchType` 與 `VsmLaunchType` 均為 `%%1848`（Off，注意 `%%1848` 在 HypervisorLaunchType 語意是 Off 而非 Yes/No）；`LoadOptions`、`HypervisorLoadOptions`、`SubjectUserName`、`SubjectDomainName` 均為 `-`。
    - `SubjectUserSid` = `S-1-5-18`、`SubjectLogonId` = `0x3e7`；`System/Execution` 的 `ProcessID` = **`4`**（核心 System 行程 PID 4 —— 因為這是開機階段核心/啟動載入器階段產生的事件，不是某個使用者行程寫的！）。
- **關鍵 XPath**：（均放在 `<Select Path="Security">`）
  - Event ID `4826`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4826]]`（**注意：4826 廣義訊噪比偏低到中！因為微軟官方規格規定每次系統啟動載入 BCD 都會產生一筆 4826，不受稽核子類別開關影響，所以每台機器每次開機都會有一筆 4826。廣義過濾只適合用來觀察開機次數或配合 `KernelDebug` 欄位一起看**）
  - Event ID `4826`（欄位精準 — 任一高風險 BCD 開關開啟即告警，直接比對 `'%%1842'`，這是廣義過濾最佳升級版）：`*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4826] and EventData[(Data[@Name='KernelDebug']='%%1842' or Data[@Name='TestSigning']='%%1842' or Data[@Name='DisableIntegrityChecks']='%%1842' or Data[@Name='FlightSigning']='%%1842' or Data[@Name='HypervisorDebug']='%%1842')]]`
  - Event ID `4826`（欄位精準 — 鎖定本檔特定測試簽章開啟的那一次開機）：`*[System[EventID=4826] and EventData[Data[@Name='KernelDebug']='%%1842' and Data[@Name='TestSigning']='%%1842']]`
- **輔助/背景節點**：本檔的 5 筆 `TestSigning=%%1843` 記錄雖然 `TestSigning` 正常，但因為 `KernelDebug=%%1842` 也屬於異常，**本檔沒有完全乾淨的背景記錄**。在一般企業環境中，`4826` 且 `KernelDebug`/`TestSigning`/`DisableIntegrityChecks` 全是 `%%1843` 的記錄就是**純背景開機節點**（每次開機必發），代表正常基線；開發人員工作站或驅動測試實驗室若常態開 `TestSigning`/`KernelDebug`，則需列入資產白名單。
- **攻擊鏈關聯欄位**：
  - `TimeCreated`（開機後寫入的時間）+ `Computer`（`MSEDGEWIN10`）+ `EventRecordID`（`403082` 為異常核心）。
  - 串聯手法：**4826 發生在「重開機之後」**，而修改 BCD 的 `bcdedit.exe` 命令執行發生在「前一次重開機之前」！因此正確的攻擊鏈重建方式是：發現 `TimeCreated = 22:54:06` 的 `4826`（`TestSigning=%%1842`）→ 向前推時間窗（例如當天 `22:17`～`22:54` 之間）搜尋同一台主機的 **Sysmon EID 1 / Security 4688** 中 `Image` 或 `OriginalFileName` 為 `bcdedit.exe`（或 `CommandLine` 含 `testsigning` / `debug`）的進程建立事件，以及 System 通道 `1074`（使用者發起關機/重開機原因事件）或 `6005`/`6006`（事件記錄服務啟動/停止標記開關機邊界）。
- **啟用條件與偵測備註**：
  - **預設是否產生**：微軟官方文件（Event 4826: Boot Configuration Data loaded）明確指出：「This event is logged at every system startup, **regardless of whether the Audit Other Policy Change Events subcategory is enabled or disabled**」，最低支援 Windows 8 / Windows Server 2012。也就是說 **`4826` 預設每次開機都會記錄，不受「稽核其他原則變更事件」稽核原則開關影響**，這對防禦者是非常友善的特性！
  - **`%%1842` vs `Yes` 陷阱再強調**：在原始 XML/JSONL 裡是 `%%1842` 與 `%%1843`（`1842` 是訊息表 `Yes` 的 ID、`1843` 是 `No` 的 ID、`1846`/`1848` 為其他狀態字串 ID），在事件檢視器 UI 上才顯示 `Yes`/`No`。直接拿 UI 看到的 `'Yes'` 去寫 WEV XPath 會得到 **0 筆結果**，這是初學者最常踩的坑之一。
  - **反鑑識/規避盲點**：
    1. 若攻擊者以 BYOVD 核心漏洞驅動（如本批檔 67 TDL/VBoxDrv）在核心層直接載入未簽章程式碼而**沒有**修改 BCD（不開 `testsigning`、不開 `nointegritychecks`），則 `4826` 完全不會顯示異常（這就是為什麼檔 67 沒有搭配 4826 出現，而 DSE bypass 仍成功了——BYOVD 繞過 DSE 不需改 BCD！）。
    2. `4826` 是開機後的狀態快照，無法告訴你是誰在什麼時間執行 `bcdedit`（`SubjectUserName` 欄位在實測中就是 `-`）；而且若攻擊者開啟測試簽章載入惡意驅動後立刻改回 `%%1843` 並重開機，中間窗口內的每次開機快照若未被收集（例如只取最新開機快照），就會錯過 `%%1842` 的那一筆。因此務必對**每一次開機產生的 4826** 做持續即時收集與告警，不能只抽查。

## `Defense Evasion/DE_Powershell_CLM_Disabled_Sysmon_12.evtx`
- **攻擊手法 / 技術**：刪除登錄檔中的系統環境變數 `__PSLockdownPolicy`，使 Windows PowerShell 的受限語言模式（Constrained Language Mode，CLM）失效，讓攻擊者後續啟動的 PowerShell 能執行完整語言模式（Full Language Mode）命令以繞過 AppLocker/Device Guard 或 WDAC 對 PowerShell 的語言限制。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**、**T1112 Modify Registry**（以及 **T1059.001 Command and Scripting Interpreter: PowerShell** 與 **T1552/T1600** 類繞過鎖定政策的防禦規避意圖）。對應環境 `DC1.insecurebank.local`（InsecureBank 測試域環境）。
- **記錄數與通道**：共 **1** 筆，位於 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `DC1.insecurebank.local`），Sysmon Event ID `12`（RegistryEvent，`Task` `12`，Level `4`，Opcode `0`，Version `2`，Provider `Microsoft-Windows-Sysmon`，Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`）。
- **關鍵日誌節點（核心訊號）**：
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon` / Event ID `12`（Task `12`，Level `4`）：
    - `EventType`（實測值：**`DeleteValue`** — **重要實測結構確認**：許多舊文檔以為 `DeleteValue` 屬於 EID 13 或不清楚，但本檔原始 XML 明確證實 `DeleteValue` 由 **EID 12（登錄物件建立/刪除）** 記錄！而 **EID 13 是 `SetValue`**。EID 12 在 Sysmon 手冊定義是 Registry object create and delete，實測涵蓋 `CreateKey`、`DeleteKey`、`DeleteValue` 等物件/值刪除事件）
    - `TargetObject`（實測值：`HKLM\System\CurrentControlSet\Control\SESSION MANAGER\Environment\__PSLockdownPolicy` — **注意 `SESSION MANAGER` 是全大寫且中間有空格**，這是 `Control\Session Manager\Environment` 的實際登錄路徑表現；用來鎖定 PowerShell CLM 政策鍵值）
    - `Image`（實測值：`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` — **修改它的行程本身就是 PowerShell！** 這也是典型自我篡改/自我解除鎖定的特徵：PowerShell 執行腳本或 `reg.exe`/ cmdlet 去刪自己的 `__PSLockdownPolicy`。不過這裡 `Image` 直接就是 `powershell.exe` 代表是透過 PowerShell 內建 `Remove-ItemProperty` 或 .NET Registry API 直接改的，若改用外部 `reg.exe` 則 `Image` 會是 `reg.exe`，所以偵測時不應只鎖定 `Image` = `powershell.exe`！）
    - `ProcessId`（`3580`）、`ProcessGuid`（`{dfae8213-5b49-5cdd-0000-0010ee520500}`）
    - `UtcTime`（`2019-05-16 13:10:13.759`）、`TimeCreated`（`2019-05-16T13:10:13.7609174Z`）、`EventRecordID`（`18527`）
    - `RuleName`（實測值：`Defense Evasion - PowerShell CLM Setting Changed` — 作者 Sysmon config 自訂標籤）
    - **EID 12 沒有 `Details` 欄位**：實測本檔 7 個欄位為 `EventType`、`Image`、`ProcessGuid`、`ProcessId`、`RuleName`、`TargetObject`、`UtcTime`（`Details` 只在 EID 13 `SetValue` 記錄新值時才出現；刪除值本身不需要記 Details）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `12`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=12]]`（Sysmon 12/13 若未設窄過濾會非常吵，僅供層次對照）
  - Event ID `12`（欄位精準 — 鎖定 `TargetObject` 完整路徑；建議以 `TargetObject` 為主、保留大小寫彈性或精確實測值）：`*[System[EventID=12] and EventData[Data[@Name='TargetObject']='HKLM\System\CurrentControlSet\Control\SESSION MANAGER\Environment\__PSLockdownPolicy']]`
  - Event ID `12`（欄位精準 — `EventType='DeleteValue'` + `TargetObject`，並以 `or` 涵蓋常見大小寫變體如 `Session Manager` 以提高跨環境命中率）：`*[System[EventID=12] and EventData[(Data[@Name='EventType']='DeleteValue' and (Data[@Name='TargetObject']='HKLM\System\CurrentControlSet\Control\SESSION MANAGER\Environment\__PSLockdownPolicy' or Data[@Name='TargetObject']='HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\__PSLockdownPolicy'))]]`
  - **SIEM 子字串補充（非事件檢視器語法，請勿貼進 `<Select>`）**：若要通用涵蓋所有指向 `__PSLockdownPolicy` 結尾的路徑（不擔心前面 `SESSION MANAGER` 的大小寫寫法差異），**SIEM 中可用子字串關鍵字過濾** `__PSLockdownPolicy`（或 PowerShell 比對結尾字串）；事件檢視器請使用上方列出的完整 `TargetObject` 精確值組合。
- **輔助/背景節點**：本檔僅 1 筆核心記錄，無背景記錄。在一般企業環境中，`Environment` 機碼下的值刪除若來自 `msiexec.exe` 安裝程式或系統維護（`System` PID 4）屬偶發背景，而針對特定名稱 `__PSLockdownPolicy` 的值刪除幾乎沒有合法商業軟體會這樣做，因此**`TargetObject` 精確鎖定 `__PSLockdownPolicy` 的訊噪比極高，不會誤報一般登錄檔噪音**。另外同鍵下的值若被 `SetValue` 改成 `0` 或空字串也會達到禁用 CLM 的效果（那是 EID 13 而非 EID 12，見啟用備註）。
- **攻擊鏈關聯欄位**：
  - `ProcessGuid` = `{dfae8213-5b49-5cdd-0000-0010ee520500}` 與 `ProcessId` = `3580`：可用此 `ProcessGuid` 往前搜尋同一 `ProcessGuid` 的 Sysmon EID 1（進程建立，找出這個 `powershell.exe` 的完整 `CommandLine`、父行程 `ParentImage`/`ParentProcessGuid`、啟動 `User` 與 `LogonId`——本筆 EID 12 **本身沒有 `User` 與 `LogonId` 欄位**！這是 Sysmon Registry 類事件的重要特性：EID 12/13 記錄的是 `Image` 與 `ProcessGuid`/`ProcessId`，不像 EID 1 自帶 `User`/`LogonId`，所以**要拿使用者與 LogonId 必須用 `ProcessGuid` 回連 EID 1**！）。
  - `UtcTime` / `TimeCreated`：前後幾秒鐘找同一 `ProcessGuid` 或同一父行程的其他登錄操作（EID 12/13）或後續產生的子進程（EID 1）以及最終執行的 PowerShell 命令（若 4104 腳本區塊記錄未被關閉）。
- **啟用條件與偵測備註**：
  - Sysmon 依賴：必須在 Sysmon 設定檔中啟用 `<RegistryEvent>`（EID 12/13/14）的收集規則（Sysmon 預設安裝若無自訂 config，RegistryEvent 預設只涵蓋極少數路徑或根本不記特定值——Sysmon 出廠預設設定非常保守，多數 Registry 規則需明確在 XML config 的 `<RegistryEvent onmatch="...">` 中設定 `TargetObject` include 條件才會上報）。**若沒在 Sysmon config 裡 include `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment` 或 `__PSLockdownPolicy`，這筆事件根本不會產生**。
  - `RuleName` 僅在作者 config 設了名稱時才有 `Defense Evasion - PowerShell CLM Setting Changed`；換個環境沒設規則名時 `RuleName` 就是空字串 `''`，請以 `TargetObject` + `EventType` 原生欄位為準。
  - 生效時機與規避：`__PSLockdownPolicy` 環境變數是在 **PowerShell 行程啟動時**讀取的，所以刪除它後，**已經在執行中的 PowerShell 行程不會立刻變回 Full Language Mode**，必須新開 PowerShell 行程（或攻擊者下指令重啟自身子 PowerShell）才會生效。此外攻擊者也可以不走登錄檔刪除，而是在單一命令中透過環境變數/程式內初始化或 ETW patching、AMSI bypass 直接執行，此時不會觸發本登錄檔事件。若改用 `Set-ItemProperty` 改值則會產生 EID 13，因此跨手法防禦應同時監控 EID 12（DeleteValue）與 EID 13（SetValue）於 `TargetObject` 指向 `__PSLockdownPolicy` 的所有事件（用 `[System[(EventID=12 or EventID=13)]]`）。

## `Defense Evasion/DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx`
- **攻擊手法 / 技術**：**Process Herpaderping**（進程映像覆寫/進程詐騙注入）。原理：先建立一個目標進程（本例攻擊者想用 `iexplore.exe` 名義），在進程初始化過程中/建立早期將**磁碟上的執行檔案**覆寫成真正的惡意 payload，讓核心中已載入或已驗證的記憶體映像（或稽核者看到的原始檔案標頭）與後來檢查磁碟檔案時看到的內容不一致（保護機制如在建立時檢查磁碟檔案特徵會被騙過，之後再改寫檔案內容，使「執行中的映像」與「磁碟路徑的檔案內容」脫鉤）。MITRE ATT&CK：**T1055.013 Process Injection: Process Herpaderping**（同時具 T1036 Masquerading 與防禦規避性質）。
- **記錄數與通道**：共 **4** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `LAPTOP-JU4M3I0E`），全為 Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：Event ID `11`（FileCreate）× 1、Event ID `10`（ProcessAccess）× 1、Event ID `1`（ProcessCreate）× 1、Event ID `7`（ImageLoad）× 1。時間集中在 `2020-10-27T10:17:18.369Z`～`10:17:18.439Z`（不到 100 毫秒內連環發生！），四筆的 **`RuleName` 全部實測為空字串 `''`**！
- **關鍵日誌節點（核心訊號）**：
  - Sysmon Event ID `10`（Task `10`，Level `4`，Version `3`）：
    - `SourceImage`（`c:\Users\bouss\Downloads\ProcessHerpaderping.exe` — 小寫 `c:` 與 `c:\`）、`SourceProcessId`（`21756`）、`SourceProcessGUID`（`{00247c92-f3ae-5f97-0000-00106aba0418}`）、`SourceThreadId`（`7732`）
    - `TargetImage`（實測值：**`samir.exe`** — **只有檔名、沒有任何目錄路徑！** 這是極其罕見的結構異常：正常 Sysmon 10 的 `TargetImage` 都是完整 NT/DOS 路徑如 `C:\Windows\system32\...`，因 Herpaderping 改寫了行程映像檔案物件名稱緩衝區，導致核心回報的 ImageFileName 只剩檔名 `samir.exe`！這是比一般 `GrantedAccess` 更精準的 Herpaderping 原生特徵之一）
    - `TargetProcessId`（`21048`）、`TargetProcessGUID`（`{00247c92-f3ae-5f97-0000-00104ebd0418}`）、`GrantedAccess`（`0x1fffff`）
    - `CallTrace`（實測完整值：`C:\windows\SYSTEM32\ntdll.dll+9ca64|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+d5b9c|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+ed6cc|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+1595e9|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+15948e|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+15934e|c:\Users\bouss\Downloads\ProcessHerpaderping.exe+159679|C:\windows\System32\KERNEL32.DLL+17c24|C:\windows\SYSTEM32\ntdll.dll+6cea1` — `ntdll` 第一幀之後**沒有經過 `kernel32`/`kernelbase` 的 `CreateProcess`/`OpenProcess` API 包裝，而是直接進入 `ProcessHerpaderping.exe` 自己模組的大量幀**，符合直接呼叫內部 syscall/原生 NT API 的工具特徵）。
  - Sysmon Event ID `1`（Task `1`，Level `4`，Version `5`）：
    - `Image`（實測值：`C:\Users\bouss\Downloads\samir.exe` — **真實子行程映像路徑是下載目錄的 `samir.exe`**，不是 `iexplore.exe`！）
    - `CommandLine`（實測值：`".\samir.exe"`）
    - `ParentImage`（實測值：`C:\Users\bouss\Downloads\ProcessHerpaderping.exe`）、`ParentCommandLine`（實測值：**`ProcessHerpaderping.exe  "c:\Program Files\Internet Explorer\iexplore.exe" .\samir.exe`** — `ProcessHerpaderping.exe` 後有兩個空格！攻擊者原始命令列參數寫著要啟動 `iexplore.exe`，但實際產生的子行程 `Image` 卻是 `samir.exe`，**父行程命令列宣稱的映像與子行程實際 `Image` 不一致**正是此類注入/欺騙工具最鮮明的比對證據）
    - `ProcessId`（`21048`）、`ProcessGuid`（`{00247c92-f3ae-5f97-0000-00104ebd0418}`，與 EID 10 的 `TargetProcessGUID` 相同）、`ParentProcessId`（`21756`）、`ParentProcessGuid`（`{00247c92-f3ae-5f97-0000-00106aba0418}`）
    - `User`（`LAPTOP-JU4M3I0E\bouss`）、`LogonId`（`0x1478dc6e`）、`IntegrityLevel`（`High`）、`UtcTime`（`2020-10-27 10:17:18.377`）、版本資訊全為 `?`（版本資訊已被覆寫或讀取不到，也與後面 EID 7 的版本資訊形成對比！）。
  - Sysmon Event ID `7`（Task `7`，Level `4`，Version `3`）：
    - `Image`（`C:\Users\bouss\Downloads\samir.exe`）與 `ImageLoaded`（**`C:\Users\bouss\Downloads\samir.exe`** — 兩者相同！EID 7 一般載入的是 DLL，主執行檔自身映射記錄會讓 `Image` = `ImageLoaded`）；
    - `OriginalFileName`（`IEXPLORE.EXE` — 全大寫！）、`Description`（`Internet Explorer`）、`Product`（`Internet Explorer`）、`Company`（`Microsoft Corporation`）、`FileVersion`（`11.00.18362.1 (WinBuild.160101.0800)`）—— **版本資源資訊偽裝成 IE 瀏覽器**；
    - 但 **`Signed` = `false`**、**`SignatureStatus` = `Unavailable`**、**`Signature` = `''`（空字串）**！微軟正版 IE 絕對是 `Signed` = `true` 且有 Microsoft 簽章，這裡「頂著 Microsoft 公司名與 `IEXPLORE.EXE` 原名、卻完全沒有簽章」是極佳的核心判定特徵！
    - `Hashes` 中的 SHA256（`SHA256=164691E78D5AC947B9DDB782E4C3E052C366D974B7D010774501992EF71CB762`）與 EID 1 的 `Hashes` SHA256 完全一致！（注意：Herpaderping 雖然在記憶體與磁碟做手腳，但 Sysmon 在 EID 1 與 EID 7 計算 `Hashes` 時讀到的是當下磁碟 `samir.exe` 的雜湊，兩者彼此相同，不代表它與記憶體中的原始代碼相同。）
  - Sysmon Event ID `11`（Task `11`，Level `4`，Version `2`）：
    - `Image`（`c:\Users\bouss\Downloads\ProcessHerpaderping.exe`）、`ProcessId`（`21756`）、`ProcessGuid`（`{00247c92-f3ae-5f97-0000-00106aba0418}`）
    - `TargetFilename`（實測值：`C:\Users\bouss\Downloads\samir.exe`）
    - `CreationUtcTime`（實測值：`2020-10-27 10:15:20.376`）與事件 `UtcTime`（`2020-10-27 10:17:18.369`）相差約 **1 分 58 秒**！這是因為 Herpaderping 工具在 `10:15:20` 就先寫入/準備了 `samir.exe` 檔案（或修改了時間戳），實際觸發程序建立與檔案關閉通知是在 `10:17:18` 才由 Sysmon 記錄（`CreationUtcTime` 反映檔案建立時間屬性，可能是早先寫入或 timestomping 殘留值，須與 `UtcTime` 區分）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `10`（廣義）：`*[System[EventID=10]]`（噪音中高，建議加條件）
  - Event ID `10`（欄位精準 — 原生異常 `TargetImage` 無路徑特徵，事件檢視器可用 `=` 比對本檔實測值；搭配 `GrantedAccess` 更精準）：`*[System[EventID=10] and EventData[Data[@Name='TargetImage']='samir.exe' and Data[@Name='GrantedAccess']='0x1fffff']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（噪音極高）
  - Event ID `1`（欄位精準 — `Image` 與 `ParentImage` 原生路徑比對，避開 ParentCommandLine 雙空格）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Users\bouss\Downloads\samir.exe' and Data[@Name='ParentImage']='C:\Users\bouss\Downloads\ProcessHerpaderping.exe']]`
  - Event ID `7`（廣義）：`*[System[EventID=7]]`（噪音極高）
  - Event ID `7`（欄位精準 — 微軟產品名/OriginalFileName 偽裝但未簽章的原生欄位組合，跨環境對同類假 IE 極具通用性）：`*[System[EventID=7] and EventData[Data[@Name='Company']='Microsoft Corporation' and Data[@Name='OriginalFileName']='IEXPLORE.EXE' and (Data[@Name='Signed']='false' or Data[@Name='SignatureStatus']!='Valid')]]`
  - Event ID `11`（廣義）：`*[System[EventID=11]]`（檔案建立事件極多，務必加過濾）
  - Event ID `11`（欄位精準 — 寫入 exe 到 Downloads 的行為，用原生欄位鎖定本檔實例）：`*[System[EventID=11] and EventData[Data[@Name='TargetFilename']='C:\Users\bouss\Downloads\samir.exe' and (Data[@Name='Image']='c:\Users\bouss\Downloads\ProcessHerpaderping.exe' or Data[@Name='Image']='C:\Users\bouss\Downloads\ProcessHerpaderping.exe')]]`
- **輔助/背景節點**：本檔 4 筆全部屬於同一攻擊鏈（無無關背景噪音，非常純淨的單一事件切片）。其中 EID 11（檔案寫入）與 EID 7（主程式自身映射 + 版本資訊不符）屬**關鍵佐證節點**，EID 10（父對子以全權限開啟句柄）與 EID 1（子行程建立）是核心主訊號。在真實環境中，`Downloads` 資料夾本來就常出現使用者下載的合法軟體（常見 `RuleName` 或基線難以單靠 `Downloads` 路徑定生死），因此要抓的是**結構性矛盾**而非單純路徑：`TargetImage` 無路徑、父命令列聲稱啟動 IE 但 `Image` 不是 IE、`Company='Microsoft Corporation'` 但 `Signed='false'`。
- **攻擊鏈關聯欄位**：
  - 父子行程四元組完美對應：工具行程 `ProcessId`=`21756` / `ProcessGuid`=`{00247c92-...-00106aba0418}` 在 EID 11（作為寫檔 `ProcessGuid`）、EID 10（作為 `SourceProcessGUID`/`SourceProcessId`）、EID 1（作為 `ParentProcessGuid`/`ParentProcessId`）三種事件中同時出現。
  - 子行程 `ProcessGuid`=`{00247c92-f3ae-5f97-0000-00104ebd0418}` / `ProcessId`=`21048` 串起 EID 10（`TargetProcessGUID`）、EID 1（`ProcessGuid`）、EID 7（`ProcessGuid`，本檔 EID 7 的 `Image` 也為該路徑）。
  - `LogonId`（`0x1478dc6e`）與 `User`（`LAPTOP-JU4M3I0E\bouss`）連結本機登入工作階段與 Security 4624；`UtcTime` 四筆全在 `10:17:18.369`～`10:17:18.386` 這 17 毫秒內，可用極窄時間窗過濾。
- **啟用條件與偵測備註**：
  - Sysmon 事件依賴：需同時啟用 EID 1（進程建立）、EID 10（ProcessAccess，需 config 開放或 include）、EID 11（FileCreate）與 EID 7（ImageLoad）。若企業只開了 Sysmon 預設最小集合（很多預設設定只開 EID 1/3/11 或不開 EID 10/7），則 **`TargetImage='samir.exe'` 與 `OriginalFileName` 異常這兩個最漂亮的節點都會消失**，剩下 EID 1 的父子路徑不一致與 EID 11。
  - `RuleName` 全部為空：再次強調本檔 4 筆 `RuleName` 全是 `''`，搜尋 `herpaderping` 或任何 `RuleName` 關鍵字都會得到 0 筆。唯一出路就是**原生欄位與邏輯組合**。
  - 時序與記錄延遲：這 4 筆的 `TimeCreated`（`10:17:18.369`、`10:17:18.377`、`10:17:18.397`、`10:17:18.439`）排序與 `UtcTime` 大致對應，但事件間隔僅數毫秒；SIEM 若以 1 秒粒度關聯需注意同一秒內事件先後要靠 `EventRecordID` 或精確時間戳輔助判斷。
  - 現代 Sysmon 改進：Sysmon 後續版本針對 Process Herpaderping / Hollowing 加強了處理（部分版本在偵測到映像被篡改時會記錄不同的 `Image` 或標記），且 Defender 等現代 EDR 具內核回呼與映像完整性驗證可攔截 Herpaderping；但在本樣本（2020 年 10 月）的 Sysmon 輸出中，`TargetImage` 裸露檔名、`Image` 顯示被覆寫後路徑就是留給鑑識的黃金線索。

## `Defense Evasion/DE_UAC_Disabled_Sysmon_12_13.evtx`
- **攻擊手法 / 技術**：透過修改登錄檔機碼 `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System` 下的 `EnableLUA` 為 `0`（`REG_DWORD`），關閉 Windows 使用者帳戶控制（UAC），使管理員群組帳戶在後續登入時不再受到 UAC 權杖過濾（直接取得完整高完整性權限權杖）。MITRE ATT&CK：**T1548.002 Abuse Elevation Control Mechanism: Bypass User Account Control**（關閉 UAC 為其經典子技術；舊版編號為 T1088，本檔 Sysmon 標籤即仍用舊編號！）與 **T1112 Modify Registry**（寫入登錄檔機制）。
- **記錄數與通道**：共 **3** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `DC1.insecurebank.local`），Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：Event ID `1`（進程建立，Version `5`）× 1、Event ID `12`（RegistryEvent，Version `2`）× 1、Event ID `13`（RegistryEvent SetValue，Version `2`）× 1。三筆 `UtcTime` 全部落在 `2019-05-16 14:17:15.753`～`14:17:15.758` 的 5 毫秒之內！
- **關鍵日誌節點（核心訊號）**：
  - Sysmon Event ID `13`（Task `13`，Level `4`）——**最精準的核心寫值訊號**：
    - `EventType`（實測值：`SetValue`）、`TargetObject`（實測值：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\system\EnableLUA`）、`Details`（實測值：**`DWORD (0x00000000)`** — Sysmon 原生字串格式，`DWORD` + 括號內 `0x` 八位十六進位）
    - `Image`（實測值：`C:\Windows\system32\reg.exe` — 注意是小寫 `system32`，與 EID 1 的大寫 `System32` 不同！）
    - `ProcessId`（`3788`）、`ProcessGuid`（`{dfae8213-70eb-5cdd-0000-0010f66d0a00}`）、`UtcTime`（`2019-05-16 14:17:15.758`）
    - `RuleName`（實測值：`technique_id=T1088,technique_name=Bypass User Account Control` — 作者 config 的 MITRE 標籤格式）
  - Sysmon Event ID `1`（Task `1`，Level `4`）—— **寫登錄的工具進程（命令列原始意圖）**：
    - `Image`（`C:\Windows\System32\reg.exe` — 大寫 S）、`CommandLine`（實測值：**`reg  add hklm\software\microsoft\windows\currentversion\policies\system /v EnableLUA /t REG_DWORD /d 0x0 /f`** — `reg` 後面有**兩個空格** `reg  add`！路徑全小寫）
    - `ParentImage`（`C:\Windows\System32\cmd.exe`）、`ParentCommandLine`（實測 `"C:\Windows\system32\cmd.exe" ` 末尾帶空格）
    - `User`（`insecurebank\Administrator`）、`LogonId`（`0x585e6`）、`IntegrityLevel`（`High` — 執行時已是高完整性管理員，先取得管理員權限再關閉 UAC 以利後續持久高權限執行/繞過偵測）
    - `ProcessId`（`3788`）、`ProcessGuid`（`{dfae8213-70eb-5cdd-0000-0010f66d0a00}`）、`ParentProcessId`、`ParentProcessGuid`（`{dfae8213-702c-5cdd-0000-0010e8c50600}`）、`UtcTime`（`2019-05-16 14:17:15.753`）
    - `RuleName`（實測值：**`technique_id=T1112,technique_name=Modify Registry`**）
  - Sysmon Event ID `12`（Task `12`，Level `4`）—— **輔助鍵開啟/建立事件（本檔非主訊號）**：
    - `EventType` = `CreateKey`、`TargetObject` = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\system`（**只有機碼路徑，末尾沒有 `\EnableLUA`**，無 `Details`），`Image` = `C:\Windows\system32\reg.exe`，`RuleName` 同為 T1088 標籤。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `13`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=13]]`（登錄值修改在實務上非常頻繁，廣義過濾不適合直接告警）
  - Event ID `13`（欄位精準 — 原生欄位 `TargetObject` + `Details` 鎖定關閉 UAC，忽略大小寫差異透過 `or` 提供大寫 `System` 版本，通用性最佳）：`*[System[EventID=13] and EventData[Data[@Name='EventType']='SetValue' and (Data[@Name='TargetObject']='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\system\EnableLUA' or Data[@Name='TargetObject']='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA') and Data[@Name='Details']='DWORD (0x00000000)']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（極吵）
  - Event ID `1`（欄位精準 — 避免雙空格陷阱：用 `Image` + 精確比對「本檔實測完整 CommandLine」或直接以 `Image` + 環境中常見 reg.exe 用法由 SIEM 處理；這裡給保留雙空格的精確寫法與備用 `Image` 精準寫法）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\reg.exe' and Data[@Name='CommandLine']='reg  add hklm\software\microsoft\windows\currentversion\policies\system /v EnableLUA /t REG_DWORD /d 0x0 /f']]`
  - Event ID `12`（廣義）：`*[System[EventID=12]]`（噪音高）
  - Event ID `12`（欄位精準）：`*[System[EventID=12] and EventData[Data[@Name='EventType']='CreateKey' and Data[@Name='TargetObject']='HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\system']]`
- **輔助/背景節點**：本檔 EID `12`（`CreateKey`）應歸類為**輔助/半背景節點**：`reg.exe add` 在寫入機碼值之前必須先開啟（或嘗試建立）上層機碼 `...\policies\system`，因此 Sysmon 會記一筆 `CreateKey`（在 Windows 核心登錄回呼中，`RegCreateKeyEx` 對已存在機碼也會觸發 object create 類通知或 Sysmon 對 `CreateKey` 的映射），這不代表該機碼真的是「新建立」的（`...\Policies\System` 在所有 Windows 電腦上本來就存在！）。所以真正代表「UAC 被關閉」的決定性訊號是 **EID 13 `SetValue` 且 `TargetObject` 以 `\EnableLUA` 結尾且 `Details='DWORD (0x00000000)'**，EID 12 `CreateKey` 只是過程痕跡，且若攻擊者用直接 `RegSetValueEx`（不呼叫 CreateKeyEx）寫值，EID 12 甚至不一定會出現。EID 1（`reg.exe` 命令列）則是**關鍵輔助證據**（同時補上 EID 12/13 所缺少的 `User` 與 `LogonId`！）。
- **攻擊鏈關聯欄位**：
  - 三筆事件（EID 1、12、13）的 **`ProcessId` = `3788`** 與 **`ProcessGuid` = `{dfae8213-70eb-5cdd-0000-0010f66d0a00}`** 完全相同，直接串成單一 `reg.exe` 行程的完整行為鏈。
  - 由於 EID 12/13 沒有 `User` 和 `LogonId` 欄位，必須靠 `ProcessGuid` 回連 EID 1 才能取得操作者身分：`User` = `insecurebank\Administrator`、`LogonId` = `0x585e6`（可連結 Security `4624` 的 `TargetLogonId` = `'0x585e6'` 查這個管理員從哪個 IP/終端登入）。
  - `ParentProcessGuid` = `{dfae8213-702c-5cdd-0000-0010e8c50600}` 與 `ParentImage` = `C:\Windows\System32\cmd.exe` 指向發號施令的 `cmd.exe` 父行程（若再向上追 `ParentProcessGuid` 可找到是遠端 SMB 服務、WinRM 或互動式終端發起）。
- **啟用條件與偵測備註**：
  - `RuleName` 不一致的絕佳教材：同一次 UAC 關閉動作，EID 1 被作者 config 標為 **`technique_id=T1112,technique_name=Modify Registry`**，而 EID 12/13 被標為 **`technique_id=T1088,technique_name=Bypass User Account Control`**（`T1088` 是舊版 ATT&CK 編號，現行已改為 `T1548.002`）。這同時說明了兩件事：(1) 同一技術會有多個 ATT&CK 子技術同時命中，標籤是依各事件的 Sysmon 規則而定的；(2) 依賴特定 `technique_id=` 字串或舊編號 T1088 做規則必然漏報其他環境——請用 `TargetObject` / `Details` 原生欄位。
  - Sysmon config 依賴：EID 12 與 EID 13 必須在 Sysmon 設定的 `<RegistryEvent>` 中 include `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`（或該機碼下所有值），否則預設規則可能只涵蓋 Autoruns 位置而不會記錄這個 UAC 機碼。
  - 生效時間：**`EnableLUA` 設為 `0` 需要重新開機後才會真正生效**（登錄後下次系統啟動時 LSA 讀取設定，不再過濾管理員權杖）。所以事後鑑識若看到這筆事件，應同時去查隨後的 `1074`（重開機發起）、`6006`/`6005` 或 Security `4826` 等開機記錄來確認攻擊者是否已重開機完成規避；此外在 UAC 關閉後，還可觀察後續高完整性行程是否不再需要 UAC 同意（配對 Sysmon `1` 的 `IntegrityLevel`）。
  - 其他路徑：攻擊者也可使用 `reg.exe` 以外的工具（PowerShell `Set-ItemProperty` → 則 `Image` 變成 `powershell.exe` 而不是 `reg.exe`），因此基於 EID 13 的 `TargetObject` 規則不受 `Image` 工具名稱改變影響，比只過濾 `Image`=`reg.exe` 的規則穩健得多。

## `Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx`
- **攻擊手法 / 技術**：Windows Event Log 服務（`EventLog`）在遭遇異常/崩潰後由服務控制管理員（SCM）重新啟動恢復（本批檔 63、65 的同一攻擊事件鏈末端的服務狀態變化記錄）。對應攻擊手法：干擾/阻斷 Windows Event Log 服務以影響安全記錄（MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**）。`7036` 本身是微軟 SCM 的一般服務狀態通知事件（屬於基礎設施節點），在攻擊鏈中扮演「驗證 EventLog 服務曾中斷並於何時恢復」的**輔助確認核心證據**。
- **記錄數與通道**：共 **6** 筆，全在 `Channel` = `System`，Provider `Name` = **`Service Control Manager`**（**Name 含空格**！Guid `{555908d1-a6d7-4695-8e1e-26931d2012f4}`，另有屬性 `EventSourceName="Service Control Manager"`），Event ID `7036`（`<EventID Qualifiers="16384">7036</EventID>`，Task `0`，Opcode `0`，Level `4`，Version `0`，Keywords `0x8080000000000000`），`Computer` = `01566s-win16-ir.threebeesco.com`。
  - 6 筆逐筆實測明細（`TimeCreated` 皆在 `2020-09-23T16:57:41`～`16:58:45`）：
    1. RID `65371` `16:57:41.3726306Z`：`param1`=`Windows Error Reporting Service`、`param2`=`running`、短名 `WerSvc`（`/4`）
    2. RID `65376` `16:57:45.8257823Z`：`param1`=`Windows Insider Service`、`param2`=`running`、短名 `wisvc`（`/4`）
    3. **RID `65377` `16:58:17.0144614Z`：`param1`=`Windows Event Log`、`param2`=`running`、短名 `EventLog`（`/4`）—— 本檔與攻擊鏈直接相關的核心記錄！**
    4. RID `65378` `16:58:21.7176382Z`：`param1`=`Time Broker`、`param2`=`running`、短名 `TimeBrokerSvc`（`/4`）
    5. RID `65379` `16:58:24.3270432Z`：`param1`=`TCP/IP NetBIOS Helper`、`param2`=`running`、短名 `lmhosts`（`/4`）
    6. RID `65380` `16:58:45.8359556Z`：`param1`=`Windows Insider Service`、`param2`=`stopped`、短名 `wisvc`（`/1`）——**全檔唯一一筆 `stopped`，卻是 `Windows Insider Service`（`wisvc`），不是 Event Log！**
- **關鍵日誌節點（核心訊號）**：
  - `System` / `Service Control Manager`（`{555908d1-a6d7-4695-8e1e-26931d2012f4}`）/ Event ID `7036`（Task `0`，Level `4`）：
    - `<EventData>` 欄位是**小寫**的 `param1` 與 `param2`（**注意大小寫**：不是 `Param1`/`Param2`，也不是 `ServiceName`！），外加一個**沒有 `Name` 屬性的獨立元素 `<Binary>`**：
    - `param1`（實測值：`Windows Event Log` — 服務「顯示名稱 DisplayName」，英文系統上的值；中文系統會是 `Windows Event Log` 或本地化字串如 `Windows 事件記錄`，依語系而異！）
    - `param2`（實測值：**`running`** — 對應本檔中 Event Log 這筆是崩潰後**恢復執行（running）** 的記錄，不是 `stopped`！）
    - `<Binary>`（XML 標籤名 `Binary`、無 `Name` 屬性，XPath 須用 `EventData/Binary` 而非 `Data[@Name=...]`）：本筆實測 hex = `4500760065006E0074004C006F0067002F0034000000`，解碼為 UTF-16LE 字串 **`EventLog/4\0`**（`EventLog` 是**服務短名 ServiceName**，`/4` 尾碼代表狀態碼 `4`！）。
      - **狀態碼對照（已核實 Win32 `SERVICE_RUNNING`/`SERVICE_STOPPED` 常數）**：`SERVICE_STOPPED = 1 (0x1)`、`SERVICE_START_PENDING = 2`、`SERVICE_STOP_PENDING = 3`、`SERVICE_RUNNING = 4 (0x4)`。本檔 5 筆 `param2='running'` 的 `<Binary>` 尾碼**全部**是 `/4`（`WerSvc/4`、`wisvc/4`、`EventLog/4`、`TimeBrokerSvc/4`、`lmhosts/4`），唯一 `param2='stopped'` 的那筆 `<Binary>` 是 `770069007300760063002F0031000000` = `wisvc/1`（尾碼 `/1` = 狀態 1 = Stopped）！因此 `/4` 對應 running、`/1` 對應 stopped（**不要記反成 `/4` 是 stopped**）。
      - `lmhosts/4` 的例子也證明 `<Binary>` 裡的短名（`lmhosts`）與 `param1` 顯示名（`TCP/IP NetBIOS Helper`）可以完全不同——短名是永不隨語系改變的 `EventLog`，比顯示名更穩定！
- **關鍵 XPath**：（均放在 `<Select Path="System">`）
  - Event ID `7036`（廣義）：`*[System[Provider[@Name='Service Control Manager'] and EventID=7036]]`（**訊噪比很低！** 系統日常服務啟停會產生大量 7036，廣義過濾只會被洗版，必須疊加 `param1`/`param2` 或 `<Binary>`）
  - Event ID `7036`（欄位精準 — 鎖定 `Windows Event Log` 狀態變更，本檔實測可用，也可同時含 running 與 stopped 完整捕捉停止與復原兩面）：`*[System[Provider[@Name='Service Control Manager'] and EventID=7036] and EventData[Data[@Name='param1']='Windows Event Log']]`
  - Event ID `7036`（欄位精準 — 更精準過濾 `param1` 與 `param2`，若查「恢復 running」用下式，若查「停止 stopped」把 `'running'` 換成 `'stopped'`）：`*[System[Provider[@Name='Service Control Manager'] and EventID=7036] and EventData[Data[@Name='param1']='Windows Event Log' and Data[@Name='param2']='running']]`
  - Event ID `7036`（欄位精準 — 跨語系替代方案：直接比對 `<Binary>` 完整 hex，鎖定英文/中文系統皆相同的短名 `EventLog`；注意 `Binary` 在 XML 標籤上無 `@Name`）：`*[System[EventID=7036] and EventData[Binary='4500760065006E0074004C006F0067002F0034000000' or Binary='4500760065006E0074004C006F0067002F0031000000']]`（後者 `4500...2F0031...` 即 `EventLog/1\0` 的 UTF-16LE hex，代表 `stopped`）
- **輔助/背景節點**：
  - 其餘 5 筆 7036（`Windows Error Reporting Service` 啟動、`Windows Insider Service` 啟動/停止、`Time Broker` 啟動、`TCP/IP NetBIOS Helper` 啟動）在一般系統運作中都是**常見背景服務狀態噪音**。不過在這次特定攻擊時間線中，`Windows Error Reporting Service`（`WerSvc`，`16:57:41` 啟動 running）與 `Time Broker` 的啟動可能是系統穩定性事件或錯誤報告機制啟動後的連帶現象，只適合當弱背景上下文，**不能直接當成 EventLog 崩潰證據**（真正對應 EventLog 的只有 `param1='Windows Event Log'` 或 `<Binary>` 短名 `EventLog` 的那筆）。
- **攻擊鏈關聯欄位**：
  - 這筆 Event Log `running` 發生在 `2020-09-23T16:58:17.014Z`，而檔案 63（`DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx`）同一台主機（`Computer` 完全一致：`01566s-win16-ir.threebeesco.com`）在 **`16:50:16.890`** 發生了 EventLog `svchost`（PID `5424`）崩潰觸發 `WerFault.exe`（`-p 5424`），且在 **`16:50:45.489`** 就有新的 `svchost.exe`（PID `6924`）重新建立了 `\eventlog` 命名管線（Sysmon EID 17）！
  - **時間差值得注意**：`\eventlog` 管線在 `16:50:45` 就由新 svchost（PID `6924`）重建，但 SCM 7036 記錄 `Windows Event Log` 狀態變更（`running`）卻到 `16:58:17` 才出現（晚了近 7 分 32 秒），且檔內沒有對應的 EventLog `stopped` 7036。這說明：
    1. 此 `.evtx` 很可能只是節錄（部分時段或部分記錄被作者擷取），而非完整未過濾的 System 日誌（6 筆記錄中還混有 16:57:41、16:57:45 的無關服務啟動，卻沒有 16:50:xx 的 EventLog stopped 事件）；
    2. 真實鑑識中若服務崩潰後由 SCM 依復原策略（Recovery Options，例如「第一次失敗：重新啟動服務」）自動重啟，EventLog 可能極快完成 process 層級重建，而 `7036` 是 SCM 送出狀態通知給事件記錄器的非同步結果；若日誌被篩選過，也可能缺漏 `stopped`。
  - 可用 `TimeCreated` 前後時間窗搭配同主機的 `System` `7045`（新安裝服務）、`7031`/`7034`（服務意外終止 — **其實 `7031`（服務意外終止）與 `7034` 比 `7036` 更適合抓「崩潰」本身**，本批未收錄但建議在總章一併提及：`7031` 代表服務非預期終止、`7034` 代表服務多次意外終止）做更完整的確認。
- **啟用條件與偵測備註**：
  - **本檔狀態碼總結（精確計數）**：全檔 6 筆 7036 中，**5 筆是 `/4`（`running`）**（`WerSvc`、`wisvc`、`EventLog`、`TimeBrokerSvc`、`lmhosts`），**1 筆是 `/1`（`stopped`）**——就是那筆 `Windows Insider Service`（`wisvc/1`，`Binary` hex 尾段 `...2F0031000000`）；**Event Log 本身的那 1 筆是 `/4`（`running`）**，且**本檔不含 `7031`（服務意外終止）或 `7034`（服務多次意外終止）事件**（`7031`/`7034` 僅是環境中建議搭配監控的其他 System 節點，非本檔實際收錄記錄）。因此本檔的核心價值是與檔 63、檔 65 的跨檔時間鏈互相印證，而非單獨從 `7036` 看出崩潰。
  - 啟用條件：SCM `7036` 由 `Service Control Manager` 寫入 `System` 通道，**預設開啟、不需要任何稽核原則**。只要 EventLog 服務能寫入 `System` 日誌就會記錄（當然 EventLog 服務自己掛掉時，`System` 日誌也是由它負責寫入，所以停止/崩潰當下的 7036 可能要在它恢復後才由 SCM 補記或遺失，這正是「自己記錄自己的生死」的內在矛盾！）。
  - **廣義 vs 精準**：7036 是「廣義 XPath 不可用、欄位精準才實用」的典型代表（日常服務啟停不斷）。同時若只寫 `param2='stopped'` 去找「Event Log 服務停止」在本檔會**完全落空**——本檔 Event Log 那筆是 `running`（重啟後狀態），唯一的 `stopped` 是 `wisvc`。因此規則設計應以「`param1='Windows Event Log'` 的所有狀態轉變（特別是從 stopped 恢復 running 或在短時間內多次狀態切換）」為核心，而非只盯 `stopped`。
  - 語系陷阱：非英文 Windows 上 `param1`（顯示名）與 `param2`（`stopped`/`running` 文字）會被本地化成作業系統語言（例如繁體中文的「已停止」或狀態字串），因此**跨語系 SIEM 規則最好使用 `<Binary>` 的短名與狀態碼（或 `Provider`+`EventID`+正規表達式，在 KQL/PowerShell 中轉換）**，或至少同時列多語系 `param1` 值。事件檢視器內若用完整 `<Binary>` hex `=` 比對則不受語系影響（缺點是無法做部分字串比對，需把 hex 整串寫全）。

## `Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx`
- **攻擊手法 / 技術**：byt3bl33d3r 公開的遠端 Windows Event Log 服務崩潰攻擊（PoC）—— 攻擊者透過遠端 SMB 連線連接目標上的 `\eventlog` 命名管線並傳送特制/畸形請求，導致宿主 `EventLog` 服務的 `svchost.exe`（PID `5424`）崩潰，使 Windows 事件日誌服務中斷（阻斷安全日誌寫入）。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**（使稽核與記錄工具失效），結合遠端管道存取（T1021.002 SMB/Windows Admin Shares 或 T1078 Valid Accounts — 本檔攻擊使用了 `3B\Administrator` 網域管理員憑證透過 `IPC$` 存取，見檔案 65）。
- **記錄數與通道**：共 **11** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `01566s-win16-ir.threebeesco.com`），時間 `2020-09-23` `16:49:26`～`16:51:27` UTC，Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：
  - Event ID `1` × 4（Version `5`）：DllHost × 2、WerFault × 1、wermgr × 1
  - Event ID `3` × 5（NetworkConnect，Version `5`）
  - Event ID `17` × 1（PipeCreated，Version `1`）
  - Event ID `18` × 1（PipeConnected，Version `1`）
- **關鍵日誌節點（核心訊號）**：
  - Event ID `18`（PipeConnected，`Task` `18`，Level `4`，Version `1`）—— **攻擊瞬間最直接的原生管道觸發節點**：
    - `PipeName`（實測值：**`\eventlog`**，開頭單一反斜線，與 Security 5145 的 `RelativeTargetName` = `eventlog` 寫法差一個前導 `\`）
    - `EventType`（`ConnectPipe`）、`Image`（實測值：**`System`** — 因為這是透過網路 SMB 從遠端連入核心重定向器（`mrxsmb`/`rdbss`）的命名管線連線，Sysmon 將發起/連接端記為核心 `System`！）、`ProcessId`（實測值：**`4`**）、`ProcessGuid`（`{83989f29-3374-5f6b-0100-000000000301}`）
    - `UtcTime`（`2020-09-23 16:50:16.693`）、`TimeCreated`（`2020-09-23T16:50:16.7031406Z`）、`EventRecordID`（`7378`）
    - `RuleName`（實測值：**`PrivEsc - Rogue Spool named pipe`** — **嚴重誤導性的作者標籤**！規則名寫著 Rogue Spool（欺詐印表機後台 spoolss 管線，通常用於 PrintSpooler 提權）和 PrivEsc（權限提升），但這裡的實際 `PipeName` 是 `\eventlog`，手法是遠端讓 EventLog 服務崩潰（DoS / 防禦規避）！若你用 `RuleName='PrivEsc - Rogue Spool named pipe'` 去建提權告警，既會在攻擊分類上標錯，又會在所有環境沒這條自訂 tag 時完全漏報！）
  - Event ID `1`（ProcessCreate，`Task` `1`，Level `4`，Version `5`）—— **服務崩潰的決定性副作用（WerFault 由崩潰的 EventLog 行程觸發）**：
    - `Image`（`C:\Windows\System32\WerFault.exe`）、`CommandLine`（實測值：`C:\Windows\system32\WerFault.exe -u -p 5424 -s 4616`）
    - `ParentImage`（`svchost.exe` 完整路徑請以實測為準：父映像指向 `svchost.exe`）、`ParentCommandLine`（實測值：**`C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted`** — 注意這裡父命令列後面**沒有** `-p -s EventLog` 尾碼，與檔 56 的 `ParentCommandLine` 寫法不同！）
    - `ParentProcessId`（`5424`）——與 `CommandLine` 中 `-p 5424` 的 PID 一致，證明 PID `5424` 的 `svchost.exe` 正是崩潰的 EventLog 服務託管行程（也與檔 65 中 1102 的 `Execution` PID `5424` 相同）
    - `User`（`NT AUTHORITY\LOCAL SERVICE`）、`LogonId`（`0x3e5`）、`IntegrityLevel`（`System`）、`ProcessId`（`6868`）、`UtcTime`（`2020-09-23 16:50:16.890` — 距離 EID 18 ConnectPipe `\eventlog` 的 `16:50:16.693` 僅 **0.197 秒**！）
    - `RuleName` 實測 `'-'`。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `18`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=18]]`（`PipeConnected` 必須在 Sysmon config 額外開啟 `<PipeEvent>` 才會記錄，一旦開啟 pipe 事件量中等，廣義不如加 `PipeName` 精準）
  - Event ID `18`（欄位精準 — 原生欄位 `PipeName` 與 `Image` 鎖定 `\eventlog` 管線連線，不依賴錯誤的 `RuleName`）：`*[System[EventID=18] and EventData[Data[@Name='PipeName']='\eventlog' and Data[@Name='EventType']='ConnectPipe']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（極吵）
  - Event ID `1`（欄位精準 — 鎖定 `-p 5424` 對應的這次崩潰 WerFault，含完整精確 `CommandLine`）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\WerFault.exe' and Data[@Name='CommandLine']='C:\Windows\system32\WerFault.exe -u -p 5424 -s 4616']]`
  - Event ID `1`（欄位精準 — 較通用：`ParentProcessId` 與 `Image` 鎖定本檔特定崩潰 PID 與 WerFault 行為）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\WerFault.exe' and Data[@Name='ParentProcessId']='5424']]`
  - Event ID `17`（廣義與欄位精準 — 本檔 EID 17 記錄服務重啟後重建 `\eventlog` 管線）：廣義 `*[System[EventID=17]]`；欄位精準 `*[System[EventID=17] and EventData[Data[@Name='PipeName']='\eventlog']]`
- **輔助/背景節點**：
  - Event ID `1` `DllHost.exe` × 2（RID `7376`、`7377`）：`CommandLine` 實測為 `C:\Windows\system32\DllHost.exe /Processid:{DC4537C3-CA73-4AC7-9E1D-B2CE27C3A7A6}` 與 `C:\Windows\system32\DllHost.exe /Processid:{49F6E667-6658-4BD1-9DE9-6AF87F9FAF85}`（注意 `CommandLine` 用大小寫混合的 `DllHost.exe`，`Image` 則是小寫開頭的 `C:\Windows\System32\dllhost.exe`），`ParentCommandLine` = `C:\Windows\system32\svchost.exe -k DcomLaunch`，`User` = `3B\Administrator`，`LogonId` = `0x7b186`，`UtcTime` = `16:49:44.350` 與 `16:49:44.377`。這是 1102 清 Security 日誌（`16:49:41`）之後幾秒鐘由 DCOM 啟動的 COM Surrogate 行程，屬 **COM 啟用背景/弱輔助節點**（單獨看 `/Processid:{GUID}` 是非常普遍的系統正常現象，不能當攻擊指標；但其 `LogonId` = `0x7b186` 與 1102 操作者 LogonId 相同，顯示同工作階段活動）。
  - Event ID `1` `wermgr.exe -upload` × 1（`16:50:19.817`，父 `svchost.exe -k netsvcs`）：Windows 錯誤報告在崩潰後嘗試上傳錯誤報告的**輔助後續節點**（常見於各種軟體崩潰，屬正常 OS 錯誤處理行為）。
  - Event ID `17` CreatePipe `\eventlog`（`16:50:45.489`，`Image` = `C:\Windows\System32\svchost.exe`，新 `ProcessId` = `6924`，新 `ProcessGuid` = `{83989f29-7cc9-5f6b-2201-000000000301}`）：EventLog 服務被重啟後重新建立自己的 `\eventlog` RPC/命名管線——屬**輔助恢復證據**（`PipeName='\eventlog'` 本身在開機和服務啟動時都會正常建立，**只有搭配 `Image` = System PID 4 的遠端 `ConnectPipe` 與 WerFault 時間鏈才有攻擊意義**）。
  - Event ID `3` NetworkConnect × 5：
    - **2 筆核心佐證（非背景）**：`Image` = `System`（`ProcessId` = `4`），`SourceIp` = `172.16.66.37`、`SourcePort` = `50106` 與 `50107`、`DestinationIp` = `172.16.66.36`（本機 IP）、`DestinationPort` = `445`、`DestinationPortName` = `microsoft-ds`（SMB）、`Initiated` = **`false`**（入站連線，由遠端主動發起）、`SourceHostname` = `-`、`RuleName` = `'-'`。這兩條來自 `172.16.66.37` 的入站 SMB 連線來源埠 `50106`/`50107` **與檔案 65 中的 `4624`（`IpPort`）和 `5145`（`IpPort`）一模一樣**！
    - **3 筆背景噪音**：`Image` = `C:\Windows\ADWS\Microsoft.ActiveDirectory.WebServices.exe`（Active Directory Web Services，DC 內建服務）在 IPv6 loopback（`0:0:0:0:0:0:0:1` ↔ `0:0:0:0:0:0:0:1`）之間對 `DestinationPort` = `389`（`DestinationPortName` = `ldap`）的連線（來源埠 `52246` 等）——這是 AD 伺服器日常 ADWS/ldap 內部通訊背景噪音，與攻擊完全無關。
- **攻擊鏈關聯欄位**：
  - **與檔案 65（Security）及檔案 62（System 7036）構成完整的跨通道三向證據鏈（同一台 DC `01566s-win16-ir.threebeesco.com`）**：
    1. `16:49:41.578Z`：檔 65 Security **1102**（清除 Security 日誌，`SubjectUserName`=`Administrator`、`SubjectDomainName`=`3B`、`SubjectLogonId`=`0x7b186`，記錄此事件的 EventLog 服務行程 PID 為 `5424`）。
    2. `16:49:44.350Z`：本檔 Sysmon **EID 1** 兩個 `DllHost.exe` 啟動，`LogonId` 同樣是 **`0x7b186`**（同登入工作階段）。
    3. `16:50:16.697Z` / `16:50:17.194Z`：檔 65 Security **4624**（來自 `172.16.66.37`，來源埠 `50106`/`50107`，NTLM Type 3，`TargetLogonId`=`0x1136e95`/`0x1137987`）與 **5145**（存取 `\\*\IPC$` 下的 `RelativeTargetName` = `eventlog`，`SubjectLogonId` 相同）。
    4. 同一毫秒級窗口（`16:50:16.693`）：本檔 Sysmon **EID 18** `ConnectPipe` `PipeName`=`\eventlog`、`Image`=`System`、PID `4`；同一台機器入站網路連線由 Sysmon **EID 3** 記錄 `SourceIp`=`172.16.66.37`、`SourcePort`=`50106`/`50107` → 目的 `172.16.66.36:445`（網路來源埠 `50106`/`50107` 與 Security `IpPort` 完全對上！）。
    5. `16:50:16.890`：本檔 Sysmon **EID 1** `WerFault.exe -u -p 5424 -s 4616`（`ParentProcessId`=`5424`），EventLog 行程崩潰（PID `5424` 正好就是步驟 1 裡寫 1102 的那個 EventLog 行程！）。
    6. `16:50:45.489`：本檔 Sysmon **EID 17** 新 `svchost.exe`（PID `6924`）重建 `\eventlog` 管線；至 `16:58:17.014Z` 檔 62 System **7036** 記錄 `Windows Event Log` `running`。
  - 關聯鍵值整理：管道名 `PipeName` ↔ 5145 `RelativeTargetName`（差一個 `\` 前綴）、`ProcessId`（Sysmon）↔ 5145 無 PID（5145 沒有 `ProcessId` 欄位，靠 `SubjectLogonId` 與 `IpAddress`/`IpPort` 關聯）、`SourceProcessGUID`/`ProcessGuid`（本機內行程）、`LogonId`（十六進位字串）、`SourceIp`+`SourcePort` ↔ `IpAddress`+`IpPort`（跨 Sysmon EID 3 與 Security 4624/5145 最強力的網路五元組橋樑！）。
- **啟用條件與偵測備註**：
  - Sysmon 依賴：**EID 17（PipeCreated）與 EID 18（PipeConnected）在 Sysmon 中必須明確設定 `<PipeEvent>` 過濾規則才會產生**（Sysmon 預設配置通常只設 named pipe 關鍵字 include 如 `\lsass`、`\winreg` 或自訂規則；作者 config 顯然有 include `\eventlog` 或廣泛 pipe 條件並掛上了 `PrivEsc - Rogue Spool named pipe` 這個誤導名稱）。若企業沒開 PipeEvent，則只能靠 Sysmon EID 1（`WerFault.exe`）或 EID 3（445 連線）間接偵測。
  - Security 對應稽核依賴（見檔 65）：5145 需要啟用「稽核檔案共用 (Audit File Share)」，4624 需要「稽核登入 (Audit Logon)」。
  - `RuleName` 不可靠的鐵證：`RuleName='PrivEsc - Rogue Spool named pipe'` 實際打在 `\eventlog` 管道上，證明完全不能用 RuleName 去推斷攻擊技術或管道類型，必須回頭看 `PipeName`（這裡 `\eventlog`）與後果（`WerFault -p <EventLog PID>`）。
  - 偵測通用化：對於遠端 EventLog 崩潰攻擊，跨環境高價值的組合是「**`PipeName='\eventlog'` 且 `EventType='ConnectPipe'` 且 `Image='System'`（或來自遠端入站 445 連線之後極短時間窗）緊接著 `Image` = `WerFault.exe` 且父行程為 `LocalServiceNetworkRestricted` svchost 崩潰**」。一般系統上本機存取 `\eventlog` 管線的通常是有權限的服務行程（如 `svchost.exe` 或事件檢視器 `mmc.exe`），而不是 `System`（PID 4）透過 SMB 重定向器發起的 ConnectPipe——本機命名管線連線通常由具體行程發起（`Image` 是該 exe 路徑），而遠端 SMB 管線連線才會呈現 `Image` = `System`、PID `4`（本檔正是如此）。這是分辨「本機正常管理員開事件檢視器」與「遠端打 EventLog 管道」的關鍵差異！

## `Defense Evasion/DE_renamed_psexec_service_sysmon_17_18.evtx`
- **攻擊手法 / 技術**：改名（偽裝）的 PsExec 遠端服務執行。攻擊者不使用預設的 `PSEXESVC.exe`（或 `PsExecSvc`）服務名稱與管線名稱，而是將服務執行檔改名並放到 **`C:\Windows\svchost.exe`**（Windows 根目錄下，刻意模仿系統進程名 `svchost.exe`），命名管線基底也自訂為 `\svchost`（而非預設 `PSEXESVC`），但保留了 PsExec 特有的 IPC 管線命名尾碼結構。MITRE ATT&CK：**T1021.002 Remote Services: SMB/Windows Admin Shares**（PsExec 本體）、**T1569.002 System Services: Service Execution**（遠端服務啟動執行）、**T1036.005 Masquerading: Match Legitimate Resource Name or Location**（命名為 `C:\Windows\svchost.exe` 與管線 `\svchost` 模仿合法系統檔案/管道以規避簽章字串比對偵測）。
- **記錄數與通道**：共 **11** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`），時間 `2020-09-27` `13:42:00`～`13:42:15` UTC，Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：Event ID `17`（PipeCreated）× 4（Version `1`）、Event ID `18`（PipeConnected）× 7（Version `1`）。**全檔 11 筆的 `RuleName` 全部實測為空字串 `''`**！
- **關鍵日誌節點（核心訊號）**：
  - Sysmon Event ID `17`（PipeCreated，`Task` `17`，Level `4`）—— 服務端（偽冒 `svchost`）建立管道：
    - 服務端共同欄位：`Image` = **`C:\Windows\svchost.exe`**（**在 `C:\Windows\` 根目錄，而非 `C:\Windows\System32\` 或 `SysWOW64\`**！這是第一眼就能抓到的假 `svchost.exe` 路徑異常；正版 `svchost.exe` 幾乎只存在於 `System32\` / `SysWOW64\`），`ProcessId` = `1120`，`ProcessGuid` = `{747f3d96-96a8-5f70-0000-0010c0f02d00}`，`EventType` = `CreatePipe`。
    - 建立的 4 個管線 `PipeName` 實測值與 `UtcTime`：
      1. `\svchost`（`13:42:00.713` — 自訂的 PsExec 服務管線基底名，與系統真實常見管道如 `\lsass`、`\svcctl` 名稱風格極像）
      2. `\svchost-MSEDGEWIN10-8116-stdin`（`13:42:01.089`）
      3. `\svchost-MSEDGEWIN10-8116-stdout`（`13:42:01.089`）
      4. `\svchost-MSEDGEWIN10-8116-stderr`（`13:42:01.089`）
    - **PsExec 命名結構核心特徵**：後三條管道遵循 PsExec 固定格式 `<服務名>-<目標電腦名>-<客戶端PsExec進程PID>-<stdin|stdout|stderr>`！這裡 `MSEDGEWIN10` 是目標電腦名，`8116` 則是**客戶端 `PsExec.exe` 的 PID**（見下方 EID 18 完全吻合），改名只改了基底（`\svchost`），改不了這套三條串流（stdin/stdout/stderr）三連管的骨架與編號邏輯。
  - Sysmon Event ID `18`（PipeConnected，`Task` `18`，Level `4`）—— 客戶端連接管道（抓出真正的 PsExec 本體）：
    - `C:\Windows\system32\PsExec.exe`（客戶端真身！注意這台機器上也跑了 `PsExec.exe` 作為管理端/橫向移動發起端），`ProcessId` = `8116`（正好就是上面三條管道名裡的數字 `8116`！）、`ProcessGuid` = `{747f3d96-96a8-5f70-0000-001028e92d00}`，`EventType` = `ConnectPipe`，`UtcTime` = `13:42:01.167`，連接了上述 `-stdin`、`-stdout`、`-stderr` 三條管線（3 筆，`EventRecordID` `409650`～`409652`）。
    - 另有 `Image` = `System`、`ProcessId` = `4` 於 `13:42:00.948` 連接 `\svchost`（`EventRecordID` `409646`）——透過 SMB（系統核心重定向器）存取服務控制管道（類似本批檔 63 的 `\eventlog` 遠端連入呈現 `System` PID 4），對應遠端 PsExec 客戶端透過 SMB 與目標主機上的 PsExec 服務通訊（或同機內模擬遠端）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `17`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=17]]`（需開 PipeEvent，廣義噪音中等偏高，不建議單用）
  - Event ID `17`（欄位精準 — 用 `Image` 路徑異常精確鎖定根目錄假 svchost 建立的所有管道，完全不需 `contains`！）：`*[System[EventID=17] and EventData[Data[@Name='Image']='C:\Windows\svchost.exe']]`
  - Event ID `17`（欄位精準 — 三連管線尾碼在本檔實測的完整值用 `or` 精確比對，不動態匹配 PID 時也能覆蓋本樣本）：`*[System[EventID=17] and EventData[(Data[@Name='PipeName']='\svchost-MSEDGEWIN10-8116-stdin' or Data[@Name='PipeName']='\svchost-MSEDGEWIN10-8116-stdout' or Data[@Name='PipeName']='\svchost-MSEDGEWIN10-8116-stderr') and Data[@Name='Image']='C:\Windows\svchost.exe']]`
  - Event ID `18`（廣義）：`*[System[EventID=18]]`
  - Event ID `18`（欄位精準 — 客戶端 `PsExec.exe` 連接管道的原生 `Image` 精確比對；若要抓本機有 `PsExec.exe` 在跑，這條簡單精準）：`*[System[EventID=18] and EventData[Data[@Name='Image']='C:\Windows\system32\PsExec.exe']]`
  - Event ID `18`（欄位精準 — 抓連線到 `\svchost` 這條偽裝管道的異常組合）：`*[System[EventID=18] and EventData[Data[@Name='PipeName']='\svchost']]`
  - **SIEM 正規表達式補充（非事件檢視器語法，請勿貼進 `<Select>`）**：若要通用抓所有 `<自訂名>-<電腦名>-<PID>-stdin/stdout/stderr` 三連管線（不限本檔實測 PID `8116`），**SIEM 中可用子字串關鍵字過濾（如篩選包含 `-stdin`、`-stdout`、`-stderr` 的管道）或正規表達式**比對 `PipeName`（例如尾碼符合 `-stdin`、`-stdout`、`-stderr` 且中間含連字號與數字段的結構），準確率極高；事件檢視器則用上方 `Image='C:\Windows\svchost.exe'` 的路徑條件即可覆蓋整類假 `svchost` 管線。
- **輔助/背景節點**：
  - 7 筆 EID 18 中有 **3 筆是正常的系統管道連線背景噪音**（`13:42:15` 左右才發生，與 13:42:00 的 PsExec 波次無關，而且都由 `System32` 下正常路徑連接知名系統管道）：
    1. `Image` = `C:\Windows\system32\svchost.exe`（PID `1000`）連接 `PipeName` = `\lsass`（`13:42:15.010`）——本機 `lsass` 正常服務通訊，背景噪音。
    2. `Image` = `C:\Windows\system32\mmc.exe`（Microsoft 管理主控台，PID `6096`）連接 `PipeName` = `\wkssvc`（`13:42:15.511`，Workstation 服務管道）——正常管理介面（如電腦管理 MMC 連線）背景噪音。
    3. `Image` = `C:\Windows\system32\mmc.exe`（PID `6096`）連接 `PipeName` = `\browser`（`13:42:15.526`，Browser 電腦瀏覽器服務管道）——正常系統/管理管道背景噪音。
  - 這 3 筆的背景噪音特性恰好反襯出：若只過濾 `EventID=17/18` 廣義事件，你會看到 `\lsass`、`\wkssvc`、`\browser` 這些看起來「名字也很像系統管道」的正常記錄，必須透過 `Image` 路徑合理性（是不是正當 System32 svchost）與 `-stdin/-stdout/-stderr` 模式來區分。
- **攻擊鏈關聯欄位**：
  - `ProcessGuid` = `{747f3d96-96a8-5f70-0000-0010c0f02d00}`（PID `1120`）把所有 EID 17 管道建立事件串成同一個假 `svchost.exe` 服務行程；若同一環境有 EID 1（本檔未收錄）可由此 `ProcessGuid` 找到它的啟動命令列（通常是服務啟動方式）、帳號與父行程 `services.exe`。
  - 客戶端 `PsExec.exe` 的 `ProcessGuid` = `{747f3d96-96a8-5f70-0000-001028e92d00}`（PID `8116`）串起三筆 EID 18 連線；而管道名中的數字 `8116` 與客戶端 `ProcessId` `8116` 之間的數值對應本身就是一個獨特的跨事件關聯指紋（可用 SIEM 解析 `PipeName` 中的數字段比對連接端 `ProcessId`）。
  - 時間窗口：所有 PsExec 管道建立與連線發生在 `13:42:00.713`～`13:42:01.167` 之間（不到 0.5 秒完成服務管道建立與 stdio 連接），而背景管道在 `13:42:15`（晚 14 秒），時間聚類非常明顯。
- **啟用條件與偵測備註**：
  - Sysmon 設定：必須開啟 `<PipeEvent>`（EID 17/18）才會有這些事件（預設 Sysmon 安裝在沒有設定檔時不會全面記錄 Pipe 事件）。本檔 `RuleName` 全空，代表作者的 Pipe 規則是單純 include 過濾而沒給 `name` 標籤，進一步證明只能用原生 `Image`/`PipeName`。
  - 偵測改名 PsExec 的思路層次：
    1. **最簡單無腦可靠**：抓 `Image` = `C:\Windows\svchost.exe`（假 svchost 根目錄路徑）或任何 `Image` 檔名為 `svchost.exe` 但路徑不在 `C:\Windows\System32\` / `C:\Windows\SysWOW64\` 的行程建立（Sysmon EID 1）或管道建立（EID 17）。注意 Windows 某些例外路徑（例如 WinSxS 內組件、特殊容器環境）需白名單，但 `C:\Windows\svchost.exe` 幾乎必屬惡意。
    2. **抓 PsExec 行為骨架而非名稱**：`PipeName` 滿足 `*-stdin`、`*-stdout`、`*-stderr` 三件套在毫秒級同時建立，且有另一行程幾乎同時對三條管道 ConnectPipe。攻擊者就算把基底 `\svchost` 改成 `\lsass`、`\spoolss` 或隨機字串，只要不改 PsExec 客戶端原始碼的 stdio 管道命名協議，三連管結構就會留痕。
    3. 局限：若攻擊者連 PsExec 二進位都修改（自編碼/自編譯 Impacket `psexec.py` 或修改管道名生成邏輯），`stdin/stdout/stderr` 尾碼可能改變；但 Impacket 預設 `psexec.py` 通常使用隨機 8 字元服務名 + 固定 `stdin`/`stdout`/`stderr` 管道（格式如 `<服務名>-stdin` 等），依然能靠同模式抓到。
  - 與本批檔案 17/18 背景管道的差異在於：管道名字面上像系統名（`\svchost`）**不代表連線安全**——`\lsass` 管道的主人是正常系統 `svchost.exe`，而這裡 `\svchost` 管道的擁有者（CreatePipe 的 `Image`）卻是異常路徑 `C:\Windows\svchost.exe`。**永遠先檢查 `Image`（誰擁有這條管道）再看 `PipeName`（管道叫什麼名字）**，這是防範「以系統管道名偽裝」原則的核心。

## `Defense Evasion/DE_suspicious_remote_eventlog_svc_access_5145.evtx`
- **攻擊手法 / 技術**：從遠端 IP（`172.16.66.37`）使用網域管理員帳號（`3B\Administrator`）以 NTLM Type 3 網路登入存取目標機器的 `IPC$` 共用下的 `\eventlog` 命名管線（`RelativeTargetName` = `eventlog`），在清 Security 日誌（1102）後對遠端 EventLog 命名管線進行連線與寫入/讀取存取（引發後續的 EventLog 服務崩潰，完整現象對應檔 63）。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**（EventLog 服務阻斷）、前置憑證濫用與橫向移動 **T1078.002 Valid Accounts: Domain Accounts** / **T1021.002 SMB/Windows Admin Shares**（使用 `IPC$` 與命名管線）及 **T1070.001 Clear Windows Event Logs**（檔內含 1 筆 1102！）。
- **記錄數與通道**：共 **8** 筆，全在 `Channel` = `Security`（`Computer` = `01566s-win16-ir.threebeesco.com`）：
  - Event ID `1102` × 1（Provider `Microsoft-Windows-Eventlog`，Guid `{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`，Task `104`，Level `4`）
  - Event ID `4624` × 3（Provider `Microsoft-Windows-Security-Auditing`，Guid `{54849625-5478-4994-a5ba-3e3b0328c30d}`，Task `12544`，Level `0`）：其中 2 筆為網路登入（`LogonType` = `3`，攻擊相關）、1 筆為本機服務登入（`LogonType` = `5`，背景噪音）
  - Event ID `4776` × 2（Provider `Microsoft-Windows-Security-Auditing`，Task `14336`，Level `0`）：NTLM 憑證驗證（輔助）
  - Event ID `5145` × 2（Provider `Microsoft-Windows-Security-Auditing`，Task `12811`，Level `0`）：詳細檔案共用存取檢查（核心訊號之一！）
- **關鍵日誌節點（核心訊號）**：
  - Event ID `5145`（Task `12811`，Level `0`）× 2 —— **本檔命名主題的直接關鍵節點**（`16:50:16.702Z` 與 `16:50:17.200Z`）：
    - `SubjectUserSid`、`SubjectDomainName`（實測值：`3B`）、`SubjectUserName`（實測值：`Administrator`）
    - `SubjectLogonId`（實測值：`0x1136e95` 與 `0x1137987` — 與同檔兩筆 Type 3 的 4624 `TargetLogonId` **完全一致**，直接串起登入與共用存取！）
    - `ObjectType`（實測值：`File` — 在 5145 中命名管線也歸類為 `File` 物件，不要期待看到 `Pipe` 這個字！）
    - **`ShareName`**（實測原始字串為 8 個字元 `['\', '\', '*', '\', 'I', 'P', 'C', '$']` = **`\\*\IPC$`** — 前面是**兩個反斜線**然後 `*` 然後**一個反斜線**接 `IPC$`！這是 Windows 5145 標準寫法 `\\*\<共用名>`，在 XPath 單引號字串中反斜線不需跳脫，直接寫 `'\\*\IPC$'`）
    - **`RelativeTargetName`**（實測值：**`eventlog`** — **沒有前導反斜線**！不要寫成 `'\eventlog'`，在 5145 的 `RelativeTargetName` 中它是相對於 share 根目錄的路徑，所以實測是 `'eventlog'`，而 Sysmon EID 17/18 的 `PipeName` 才有前導反斜線 `'\eventlog'`！兩者格式差異務必牢記！）
    - `AccessMask`（實測值：`0x83`）與 `AccessList`（原始值 `'%%4416\r\n\t\t\t\t%%4417\r\n\t\t\t\t%%4423\r\n\t\t\t\t'`，含 `\r\n` 與 tab，故比對用 `AccessMask='0x83'` 就好；`0x83` = `0x80` 附加/同步存取控制旗標類與 `0x3` 讀寫/管線存取組合，數值固定即可比對）
    - 網路與來源欄位：`IpAddress`（實測值：**`172.16.66.37`** — 攻擊者來源 IP，與檔 63 Sysmon EID 3 的 `SourceIp` 相同）、`IpPort`（實測值：**`50106`** 與 **`50107`** — 與 4624 的 `IpPort` 以及 Sysmon EID 3 的 `SourcePort` 完全一樣！）
  - Event ID `1102` × 1（`16:49:41.5786921Z`，RID `772605`）：
    - Provider 是 **`Microsoft-Windows-Eventlog`**（`{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`），`EventData` 為 null，資料在 `UserData/LogFileCleared`：`SubjectUserName` = `Administrator`、`SubjectDomainName` = `3B`、`SubjectLogonId` = `0x7b186`。
    - 本筆 1102 的 `System/Execution` `ProcessID` = **`5424`** — 就是後來在 `16:50:16.890` 崩潰的那個 EventLog `svchost.exe`（檔 63 中 `WerFault -p 5424` 的 PID）！因為 1102 是由 EventLog 服務行程自己記錄並重開日誌檔的，所以它的 `Execution` PID 剛好就是 EventLog 服務自己的宿主 PID。
- **關鍵 XPath**：（均放在 `<Select Path="Security">`）
  - Event ID `5145`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=5145]]`（**極度噪音！** 企業網路中每次透過網路開資料夾、印表機、檔案共用、GPO 讀取都會觸發 5145，絕對不能只靠 `EventID=5145` 做告警，必須用 `RelativeTargetName` 收斂）
  - Event ID `5145`（欄位精準 — 精確鎖定 `IPC$` 下的 `eventlog` 命名管線存取，原生欄位 `=` 比對，訊噪比極高！）：`*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=5145] and EventData[Data[@Name='ShareName']='\\*\IPC$' and Data[@Name='RelativeTargetName']='eventlog']]`
  - Event ID `5145`（欄位精準 — 只按 `RelativeTargetName`（不要求 `ShareName` 字串完全一致，以防個別系統寫法差異），或結合特定來源 IP）：`*[System[EventID=5145] and EventData[Data[@Name='RelativeTargetName']='eventlog']]`（或加 ` and Data[@Name='IpAddress']='172.16.66.37'` 鎖本檔來源 IP）
  - Event ID `1102`（廣義 — 極高訊噪比）：`*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102]]`
  - Event ID `1102`（欄位精準 — 本檔實測 LogonId / 帳號鎖定）：`*[System[EventID=1102] and UserData/*/SubjectUserName='Administrator' and UserData/*/SubjectDomainName='3B' and UserData/*/SubjectLogonId='0x7b186']`
  - Event ID `4624`（廣義與欄位精準 — 廣義 4624 在所有域環境都超級吵，必須過濾 `LogonType='3'` 與來源 IP 或 NTLM 認證包）：廣義 `*[System[EventID=4624]]`；欄位精準 `*[System[EventID=4624] and EventData[Data[@Name='LogonType']='3' and Data[@Name='TargetUserName']='Administrator' and Data[@Name='IpAddress']='172.16.66.37' and Data[@Name='AuthenticationPackageName']='NTLM']]`
- **輔助/背景節點**：
  - 第 3 筆 4624（非 Type 3）：`LogonType` = `5`（Service 服務登入），`TargetUserName` = `SYSTEM`（本機系統帳號由 `services.exe` 發起，`LogonProcessName` = `Advapi  ` — 注意原始字串末尾有兩個空格 `'Advapi  '`），這是正常的**本機系統服務登入背景噪音**，跟遠端 `172.16.66.37` 無關。
  - 2 筆 Event ID `4776`（Credential Validation）：`TargetUserName` = `Administrator`、`PackageName` = `MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`、`Status` = `0x0`（`0x0` 代表驗證成功！）、`Workstation` = `''`（空字串）。屬於 NTLM 網路登入時本機 SAM/DC 驗證雜湊的**輔助節點**（每筆 NTLM 驗證都可能產生，成功 `0x0` 很常見，僅作帳號驗證時間點的旁證，不能單獨當告警依據）。
  - 2 筆 4624 Type `3`（雖然是攻擊鏈的登入基礎，但單看 NTLM Type 3 `Administrator` 登入在域管理員日常維運中也可能發生——真正讓它變成核心上下文的是 `IpAddress`=`172.16.66.37` 非預期來源、`AuthenticationPackageName`=`NTLM`（繞過 Kerberos 使用 NTLM，常見於橫向工具直接送 NTLM 或傳遞雜湊 PtH）以及緊接著 `RelativeTargetName='eventlog'` 的 5145 和 `\eventlog` 崩潰）。
- **攻擊鏈關聯欄位**：
  - **三層 LogonId 區分（非常重要的鑑識細節）**：本檔同時出現兩種不同的 LogonId 不要混淆：
    - `0x7b186`：在 **1102** 的 `UserData/*/SubjectLogonId` 中（且在檔 63 的 `DllHost.exe` `LogonId` 中也出現），代表本機互動/遠端桌面等擁有 `Administrator` 完整權杖的**本機登入工作階段**。
    - `0x1136e95` 與 `0x1137987`：在 **4624** 的 `TargetLogonId`（同時也在 `SubjectLogonId` 嗎？實測 5145 的 `SubjectLogonId` 就是 `0x1136e95`/`0x1137987`，而 **4624 對應欄位是 `TargetLogonId`**，4624 的 `SubjectLogonId` 則是發起登入呼叫的系統帳號 LogonId 如 `0x0`！）——在 5145 中反向叫作 **`SubjectLogonId`**！這是 Windows 稽核欄位命名的經典陷阱：**4624 新產生的工作階段叫 `TargetLogonId`，到了後續用該工作階段去存取資源的 4624/5145/4663 事件裡，它變成了主體，所以改名叫 `SubjectLogonId`**。串聯公式是：`4624[Data[@Name='TargetLogonId']] == 5145[Data[@Name='SubjectLogonId']]`（本檔實測 `0x1136e95` 與 `0x1137987` 完全成立！）。
  - `IpAddress` + `IpPort`（`172.16.66.37` + `50106`/`50107`）：跨 Security `4624`、`5145` 與 Sysmon EID `3`（`SourceIp` + `SourcePort`，加上 `Initiated='false'` 表示入站）的精確對應橋樑。對應目標主機 IP 是 `172.16.66.36`（檔 63 Sysmon EID 3 `DestinationIp`）。
  - `TimeCreated` / `UtcTime` 高精度時間戳對齊：4624 第一筆（`16:50:16.697`）→ 5145 第一筆（`16:50:16.702`）→ Sysmon EID 18 ConnectPipe `\eventlog`（`16:50:16.693`，Sysmon 核心時間戳甚至略早於 Security 寫入落盤時間約 4 毫秒！）→ 4624 第二筆（`16:50:17.194`）→ 5145 第二筆（`16:50:17.200`）。注意**跨 Sysmon 與 Security 比毫秒級先後順序時，Sysmon 核心回呼時間戳與 Security 稽核寫入時間可能因內部佇列緩衝相差數毫秒，不應強求嚴格單向因果先後**。
- **啟用條件與偵測備註**：
  - 稽核原則依賴（關鍵！）：
    - `5145`（Detailed File Share）：屬於「物件存取 (Object Access) → **稽核檔案共用 (Audit File Share)**」子類別。**在 Windows 工作站/一般成員伺服器上預設通常是「未設定/不稽核」（關閉），在部分網域控制站基線中有開啟但需確認**！如果企業沒有在 DC/伺服器 GPO 啟用「稽核檔案共用」的成功稽核，本檔最重要的 `RelativeTargetName='eventlog'` 事件**完全不會產生**。此外 5145 不需要設定特定物件 SACL（這是它與 4663 的差異：5145 只針對網路共用層級存取稽核，由稽核政策直接開關；4663 則需要物件本身有 SACL 才會記）。
    - `4624`：來自「登入/登出 (Logon/Logoff) → **稽核登入 (Audit Logon)**」（預設在 DC 上啟用 Success，工作站建議也啟用）。
    - `4776`：來自「帳戶登入 (Account Logon) → **稽核認證 (Audit Credential Validation)**」。
    - `1102`：由 Eventlog 服務自動產生，不需要稽核原則。
  - **廣義 vs 精準訊噪比對照**：這個檔案一次展示了三種極端——`1102` 廣義超乾淨（1 筆即警報）；`5145` 廣義超吵（在啟用了 File Share 稽核的環境中一天數十萬筆）但加上 `RelativeTargetName='eventlog'` 後立刻變成超精準指紋（企業正常業務幾乎沒有透過遠端 SMB 連入 `\eventlog` 命名管線的需求——一般事件檢視器連線是用 `\\<電腦名>\IPC$` 的 `eventlog` RPC 介面？注意：Windows 事件檢視器 / `wevtutil` 遠端連線其實也是透過 MS-EVEN / EventLog Remoting Protocol over RPC `eventlog` 命名管道來存取！**所以 `RelativeTargetName='eventlog'` 並非 100% 只有攻擊才會出現——IT 管理員從遠端用「事件檢視器」連到這台電腦查看日誌，或是執行 `wevtutil qe` / 遠端事件轉送收集（WEC）時也會合法存取 `eventlog` 管線！** 這是非常專業的偵測盲點提醒：**`5145 RelativeTargetName='eventlog'` 單獨看代表「有人從遠端開啟了 EventLog 命名管線」，當它結合了短時間內的 `1102` 或後續的 EventLog 服務崩潰（WerFault）或異常來源 IP 時才是高置信度攻擊**！這也解釋了為什麼本檔名稱叫 `suspicious_remote_eventlog_svc_access`（可疑的遠端 eventlog 服務存取）而非斷言單靠 5145 就能定罪）。
  - 反鑑識盲點：攻擊者如果已先讓 EventLog 服務崩潰（本檔攻擊者策略反而是先用本機/既有權限清 1102 再遠端連 `eventlog` 管線打掛），則後續產生的 5145/4624 是否寫入成功取決於崩潰時序；若攻擊者改用本機直接執行程序崩潰 EventLog（不經過網路 SMB），就不會產生 5145，只會有 7036 / WerFault / Sysmon 17/18。

## `Defense Evasion/DE_xp_cmdshell_enabled_MSSQL_EID_15457.evtx`
- **攻擊手法 / 技術**：在 Microsoft SQL Server 中透過 `sp_configure` 啟用 `show advanced options` 與 `xp_cmdshell`（將值從 `0` 改為 `1`），使攻擊者能透過 SQL Server（`xp_cmdshell`）執行作業系統層級命令（常見於 SQL 注入（SQLi）後的 RCE 武器化，例如 `xp_cmdshell 'whoami'`），隨後在極短時間內（約 0.17 秒後）將 `xp_cmdshell` 與 `show advanced options` 關回 `0` 以消除組態異常。MITRE ATT&CK：**T1059.003 Command and Scripting Interpreter: Windows Command Shell**（透過 `xp_cmdshell` 呼叫 `cmd.exe`）、**T1190 Exploit Public-Facing Application**（SQLi 常見初始利用途徑）或 **T1078 Valid Accounts**（若濫用 SQL 帳號），並具有強烈的 **T1562.001 Impair Defenses**（改完立刻改回預設值以規避組態檢查，屬於防禦規避式快速開關）特徵。
- **記錄數與通道**：共 **4** 筆，全在 `Channel` = `Application`（**注意是 Application 通道，不是 Security 或 MSSQLSERVER 專屬通道**），Provider `Name` = `MSSQLSERVER`（**`Provider` 元素上沒有 `Guid` 屬性，也沒有 `EventSourceName` 屬性**——實測 `Provider_attributes` 只有 `{'Name': 'MSSQLSERVER'}`！），Event ID `15457`（`<EventID Qualifiers="16384">15457</EventID>`，Task `2`，Level `4`，**沒有 `Version` 屬性、沒有 `Opcode` 屬性**，Keywords `0x80000000000000` — 注意這個 Keywords 是 **15 個十六進位數字**（`0x080000000000000` 少寫一個 0 的前導樣式，原始字串就是 `'0x80000000000000'`），`System` 上沒有 `Execution` 節點，`<Security/>` 為空）。`Computer` = `MSEDGEWIN10`。
  - 依 `EventRecordID` 與 `TimeCreated` 時間順序（全發生在 2019-11-04 `09:27:26` 的 **0.172 秒內**！）：
    1. RID `9691`（`09:27:26.1430643Z`）：`Data` = `["show advanced options", "0", "1"]`
    2. **RID `9692`（`09:27:26.1586215Z`）：`Data` = `["xp_cmdshell", "0", "1"]` —— 啟用 `xp_cmdshell` 的核心記錄！**
    3. RID `9696`（`09:27:26.3150666Z`）：`Data` = `["xp_cmdshell", "1", "0"]` —— 關閉 `xp_cmdshell`（清理痕跡）
    4. RID `9706`（`09:27:26.3150666Z`）：`Data` = `["show advanced options", "1", "0"]` —— 關閉 `show advanced options`（清理痕跡）
- **關鍵日誌節點（核心訊號）**：
  - `Application` / `MSSQLSERVER`（無 Guid）/ Event ID `15457`（Task `2`，Level `4`）：
    - **結構重點（無名 `<Data>`）**：`<EventData>` 下有 **3 個完全沒有 `Name` 屬性的 `<Data>` 元素**（原始 XML 為 `<EventData><Data>xp_cmdshell</Data><Data>0</Data><Data>1</Data><Binary>...</Binary></EventData>`，在 JSONL 中呈現為 `EventData.Data` = `{"#text": ["xp_cmdshell", "0", "1"]}`）。因此**絕對不能寫 `Data[@Name='...']`（永遠為 false！），必須用位置索引 `Data[1]`、`Data[2]`、`Data[3]`**：
      - `Data[1]`（位置 1）= **選項名稱**：實測值 `xp_cmdshell` 或 `show advanced options`（全小寫英文字串）
      - `Data[2]`（位置 2）= **舊值（`changed from` 的 from 值）**：實測啟用時為 `'0'`
      - `Data[3]`（位置 3）= **新值（`to` 的 to 值）**：實測啟用時為 `'1'`
    - **官方訊息文本佐證**：SQL Server 訊息 ID `15457` 的官方訊息範本為 `Configuration option '%ls' changed from %ld to %ld. Run the RECONFIGURE statement to install.`，因此位置 2 就是 `changed from`（舊值），位置 3 就是 `to`（新值）。本檔序列也完全吻合 SQL Server 規則（預設 `show advanced options=0`、`xp_cmdshell=0`，必須先開 `show advanced options` 才能啟用 `xp_cmdshell`，用完後攻擊者把它們關回 `0`）。這推翻了部分摘要工具或人為直覺可能寫的 `Data[2]=新值` 錯誤假設。
    - `<Binary>`：實測 hex 例如 `613C00000A0000000C0000004D0053004500440047004500570049004E00310030000000070000006D00610073007400650072000000`，結構是長度前綴（DWORD）+ UTF-16LE 字串序列：解碼可見 `0C000000`（長度 12）後接 `MSEDGEWIN10`（UTF-16LE `4D0053004500440047004500570049004E00310030000000`）以及 `07000000`（長度 7）後接 `master`（預設連線的 SQL 資料庫名稱 `master`）！**這裡沒有 `Data[@Name]` 可讀主機名/DB 名，dossier 中看到的 `DecodedStrings` 是腳本把 `<Binary>` hex 解碼後自己加的名字，在 XPath 中不能查 `Data[@Name='DecodedStrings']`，只能查完整 `<Binary>` 字串（無 `@Name`，用 `EventData/Binary`）**。
- **關鍵 XPath**：（均放在 `<Select Path="Application">`）
  - Event ID `15457`（廣義）：`*[System[Provider[@Name='MSSQLSERVER'] and EventID=15457]]`（在 SQL Server 主機上，`15457` 代表任何 `sp_configure` 伺服器組態變更——正常 DBA 調整 max memory、cost threshold 等都會產生 15457，**廣義 15457 在 SQL 伺服器上有中等噪音，不如鎖定 `xp_cmdshell` 來得精準**；非 SQL Server 主機則完全沒有 15457）
  - Event ID `15457`（欄位精準 — 鎖定 `xp_cmdshell` 被改為啟用 `1`；推薦主條件為 `Data[1]='xp_cmdshell'` + `Data[3]='1'`）：`*[System[Provider[@Name='MSSQLSERVER'] and EventID=15457] and EventData[Data[1]='xp_cmdshell' and Data[3]='1']]`
  - Event ID `15457`（欄位精準 — 嚴格鎖定本檔從 `0` 啟用到 `1` 的轉變，並展示位置索引 `[1]`/`[2]`/`[3]` 用法）：`*[System[Provider[@Name='MSSQLSERVER'] and EventID=15457] and EventData[Data[1]='xp_cmdshell' and Data[2]='0' and Data[3]='1']]`
  - Event ID `15457`（欄位精準 — 同時涵蓋 `show advanced options` 被開啟的前置步驟，兩者同時抓可捕捉完整啟用鏈；若只抓 `xp_cmdshell` 則去掉前半段）：`*[System[EventID=15457] and EventData[(Data[1]='xp_cmdshell' and Data[3]='1') or (Data[1]='show advanced options' and Data[3]='1')]]`
- **輔助/背景節點**：
  - 本檔的 `show advanced options` 兩筆（RID `9691` 0→1 開啟、RID `9706` 1→0 關閉）是 `xp_cmdshell` 啟用的**前置步驟與清理步驟（輔助節點）**——單獨開啟 `show advanced options` 在正規 DBA 調校伺服器時也很常見（例如設定 `max server memory`、`optimize for ad hoc workloads` 都需要 advanced options），所以 `show advanced options` 的 `Data[3]='1'` 單獨告警會有誤報，應與 `xp_cmdshell` 在毫秒級內相鄰出現時才升級為高置信度攻擊鏈。
  - 後兩筆把 `xp_cmdshell` 改回 `0`、把 `show advanced options` 改回 `0`（`Data[3]='1'` 為假）的記錄，從「當下狀態是否危險」看是恢復預設（正常管理員也可能做），但從「開啟後 0.157 秒立刻關回」的行為模式看，是**攻擊者事後清痕跡的關鍵證據**——如果偵測規則只過濾 `xp_cmdshell` 保持 `1` 的持續狀態檢查（例如定時掃 `sys.configurations` 的 `value_in_use=1`），這種「閃電式開關（僅開 0.15 秒執行完指令後立即關閉）」會完全躲過定時輪詢，唯有靠 **15457 事件日誌即時記錄**才能抓到它曾經被打開過！
- **攻擊鏈關聯欄位**：
  - `EventRecordID`（`9691`、`9692`、`9696`、`9706`）與 `TimeCreated`：四筆的 `EventRecordID` 不連號（中間跳了 9693～9695、9697～9705），代表這份 `.evtx` **是經過作者過濾/篩選後匯出的**（原始 Application 日誌在這些 RID 之間還有其他 MSSQL 或應用程式事件沒有被收進來）——這提醒我們不要拿這種研究樣本的 `EventRecordID` 跳號去推論「攻擊者刪了中間的日誌」！
  - 真正執行 `sp_configure` 的 SQL 連線工作階段（session_id / SPID）與用戶端 IP **不在 `15457` 的 `<EventData>` 裡**（`15457` 只記選項名與新舊值），若要找是「哪個帳號、哪台來源機器執行了 `sp_configure`」，需搭配：
    - SQL Server ErrorLog（`xp_cmdshell` 啟用時 ErrorLog 也會記錄類似文字，但同樣不含 IP）或 **SQL Server Audit**（`SERVER_OBJECT_CHANGE` / `SERVER_ROLE_MEMBER_CHANGE` 等稽核群組）；
    - Windows 本機 `sqlservr.exe` 的子行程記錄：**若 `xp_cmdshell` 被實際執行命令，會產生 `sqlservr.exe` 啟動 `cmd.exe` 的進程建立事件**（Sysmon EID 1 或 Security 4688，其中 `ParentImage` = `C:\Program Files\Microsoft SQL Server\...\sqlservr.exe` 或 `Image` 路徑下的 `sqlservr.exe`）——這是 `xp_cmdshell` 從「組態改變」走到「命令執行」的最強下游佐證！
    - 來源主機 IP 則需查 SQL Server 連線稽核、登入觸發器日誌或網路防火牆連往 TCP `1433` 的連線記錄（Sysmon EID 3 在 `sqlservr.exe` 的 `SourcePort`/`DestinationPort`）。
- **啟用條件與偵測備註**：
  - 啟用條件：`MSSQLSERVER` 這個傳統 Win32 EventLog Provider **預設就會將 SQL Server 的重要訊息寫入 Windows Application 日誌**，不需要 Windows 稽核原則（不需要 Audit Policy 的 Object Access），也不依賴 SQL Server Audit 是否啟用——只要 SQL Server 本身在寫入伺服器層級錯誤/訊息日誌，當有權限者（`sysadmin` 或 `serveradmin` 固定伺服器角色成員）執行 `sp_configure 'xp_cmdshell', 1` 並 `RECONFIGURE` 時，`15457` 就會進 Application 日誌。注意 `15457` 文字帶有「Run the RECONFIGURE statement to install.」，代表它記錄的是 **configured value（`sp_configure` 設定值）變更**；通常 `sp_configure` 搭配 `RECONFIGURE` 才會寫入這筆事件（SQL Server 的 `xp_cmdshell` 是 dynamic configuration 選項，`RECONFIGURE` 後即生效，不像 `clr enabled` 或某些選項需要重啟），但若要確認 runtime 實際生效值 `value_in_use`，最終仍是以 `sqlservr.exe` 是否成功產生子行程來佐證。
  - 位置索引 `Data[1]` 的注意事項：WEV XPath 支援葉節點的 `[n]` 位置索引（`Data[1]` 表示 `EventData` 下第一個 `<Data>` 子元素，`Data[2]` 第二個，`Data[3]` 第三個）。部分較老文件對非葉節點位置函數描述保守，若環境對 `Data[1]` 寫法相容性有疑慮，可直接使用上面給出的**廣義 XPath**（`Provider[@Name='MSSQLSERVER'] and EventID=15457`）或搭配 `EventID=15457` 廣義先拉出，再在 PowerShell/SIEM 內檢查 `Data` 陣列索引 `[0]`、`[2]`（注意 PowerShell/JSON 陣列是 0-based：`$data[0]` 是選項名、`$data[1]` 是舊值、`$data[2]` 是新值！與 XPath 1-based `Data[1]/Data[2]/Data[3]` 剛好差 1，寫腳本時別寫錯！）。
  - `<Binary>` 在 XPath 寫法提醒：因為 XML 是 `<Binary>...</Binary>` 沒有 `Name` 屬性，要精確比對就寫 `EventData/Binary='完整hex'`，不要寫 `Data[@Name='Binary']`（會查無結果）。

## `Defense Evasion/DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx`
- **攻擊手法 / 技術**：**BYOVD（Bring Your Own Vulnerable Driver，自備易受攻擊驅動）搭配 Turla Driver Loader（TDL，`Furutaka.exe`）繞過驅動程式簽章強制（DSE Bypass）**。攻擊者投放合法的、有完整簽章但存在已知漏洞/可利用介面的 VirtualBox 驅動 `VBoxDrv.sys`（簽章者 `innotek GmbH`）到 `System32\drivers\` 作為「幌子/代理驅動（dummy driver）」，透過登錄檔建立服務（`HKLM\...\Services\VBoxDrv`）並觸發 SCM 載入它（EID 6），利用它來繞過 DSE 映射並執行未簽章的核心驅動 `dummy2.sys`（作為參數傳給 `Furutaka.exe`），載入完成後立刻把服務的啟動類型 `Start` 改回 `4`（`SERVICE_DISABLED`）清理痕跡，並在使用者模式把核心 `ntoskrnl.exe` 映射進自身行程以解析核心函式位址/偏移量。MITRE ATT&CK：**T1562.001 Impair Defenses: Disable or Modify Tools**（BYOVD 繞過 DSE 瓦解核心安全機制）、**T1068 Exploitation for Privilege Escalation**（利用驅動漏洞）、**T1547.006 Boot or Logon Autostart Execution: Kernel Modules and Extensions**（註冊核心驅動服務機碼）與 **T1036/T1027**（drop 檔名與簽章偽裝）。
- **記錄數與通道**：共 **8** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`），時間 `2020-02-10` `08:28:12`～`08:28:13` UTC（全部擠在 **1 秒鐘內**！），Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：
  - Event ID `1`（ProcessCreate）× 1（Version `5`）
  - Event ID `11`（FileCreate）× 1（Version `2`）
  - Event ID `13`（RegistryEvent SetValue）× 3（Version `2`）
  - Event ID `6`（Driver Load）× 1（Version `3`）
  - Event ID `5`（Process Terminate）× 1（Version `3`）
  - Event ID `7`（ImageLoad）× 1（Version `3`）
- **關鍵日誌節點（核心訊號）**：
  - Sysmon Event ID `6`（Driver Load，`Task` `6`，Level `4`）—— **載入帶有合法簽章的易受攻擊驅動（BYOVD 核心特徵）**：
    - `ImageLoaded`（實測值：`C:\Windows\System32\drivers\VBoxDrv.sys`）
    - **`Signed` = `true`、`Signature` = `innotek GmbH`（VirtualBox 背後的簽章公司名，後來被 Oracle 收購但舊版簽章憑證名就是 `innotek GmbH`！）、`SignatureStatus` = `Valid`** —— 證明這是**正版合法簽章驅動**被拿來做惡意用途（LolDriver/BYOVD 範式）！所以不能看到 `Signed='true'`、`SignatureStatus='Valid'` 就認定是良性！
    - `UtcTime`（`2020-02-10 08:28:12.870` — 與 EID 11 寫檔 `CreationUtcTime` 同一刻，驅動檔剛落地就被載入）、`RuleName` = `''`（空！）
    - **重要結構提醒**：Sysmon **EID 6 的欄位只有 `ImageLoaded`、`Hashes`、`Signed`、`Signature`、`SignatureStatus`、`UtcTime`、`RuleName`，沒有 `Image`（沒有指出是哪個行程載入它的！），也沒有 `ProcessId` / `ProcessGuid`**！因此要找出「誰叫 SCM 載入這個驅動」不能靠 EID 6 自己，必須用 `TimeCreated` / `UtcTime` 去關聯前後的 EID 13 服務登錄檔寫入與 EID 1 工具執行。`Hashes` 是該 `VBoxDrv.sys` 檔案的雜湊（可用於在企業內比對已知易受攻擊驅動雜湊清單 LOLDrivers.io）。
  - Sysmon Event ID `13`（RegistryEvent SetValue，`Task` `13`，Level `4`）—— **核心驅動服務登錄檔建立與事後 `Start=4` 停用清理**：
    - 三筆的 `EventType` 全為 `SetValue`，`Image` 全為 **`C:\Windows\system32\services.exe`**（**服務控制管理員 SCM 行程！PID = `564`**，`ProcessGuid` = `{747f3d96-12f2-5e41-0000-00101c510000}`），`RuleName` 全為 `''`：
      1. `TargetObject` = `HKLM\System\CurrentControlSet\Services\VBoxDrv\Start`、`Details` = **`DWORD (0x00000003)`**（`3` = `SERVICE_DEMAND_START` 手動/按需啟動；`TimeCreated` `08:28:12.888`）
      2. `TargetObject` = `HKLM\System\CurrentControlSet\Services\VBoxDrv\ImagePath`、`Details` = **`\??\C:\Windows\system32\drivers\VBoxDrv.sys`**（`Details` 直接是字串路徑含 `\??\` 原生前綴！`TimeCreated` `08:28:12.899`）
      3. `TargetObject` = `HKLM\System\CurrentControlSet\Services\VBoxDrv\Start`、`Details` = **`DWORD (0x00000004)`**（**`4` = `SERVICE_DISABLED` 服務已停用！** 剛載入完驅動後立刻把啟動類型設為 4 停用，避免重開機或檢查時被發現服務設定，屬反鑑識清理動作！`TimeCreated` `08:28:13.091`）
    - **重大串聯陷阱**：這三筆 EID 13 的 `ProcessId`/`ProcessGuid` 是 **`services.exe`（PID 564）**，**不是** `Furutaka.exe`（PID 3768）！因為 `Furutaka.exe` 是透過 Win32 Service Control Manager API（`CreateService`/`ChangeServiceConfig` RPC 給 `services.exe`）間接改登錄檔的，所以登錄檔稽核看到的主體是 `services.exe`——**若用 `ProcessGuid` 去串 `Furutaka.exe` 的 EID 1 與這些 EID 13 會串不到！必須靠時間戳（`UtcTime` 前後幾毫秒）與 `TargetObject` 路徑（`Services\VBoxDrv`）來串聯**！
  - Sysmon Event ID `7`（ImageLoad，`Task` `7`，Level `4`）—— **使用者模式行程載入核心映像 `ntoskrnl.exe` 解析偏移**：
    - `Image`（`C:\Users\Public\BYOV\TDL\Furutaka.exe`）、`ImageLoaded`（**`C:\Windows\System32\ntoskrnl.exe`** — **一個使用者模式 exe 載入核心核心映像 `ntoskrnl.exe` 到使用者行程空間**！TDL 會把 `ntoskrnl.exe` 讀進自己的記憶體映射來定位 `PsLoadedModuleList` 等核心符號位址以便手動映射惡意驅動）
    - `OriginalFileName` = `ntkrnlmp.exe`、`Description` = `NT Kernel & System`、`Signature` = `Microsoft Windows`、`Signed` = `true`
    - `UtcTime` = `2020-02-10 08:28:13.062`（與 EID 5 的 `UtcTime` `08:28:13.062` 同毫秒，但 `TimeCreated` `08:28:13.147` 比 EID 5 `TimeCreated` `08:28:13.098` 晚寫入——又是 `UtcTime` 順序與 `TimeCreated` 落盤順序不同的實例）
    - `RuleName` = **`Supicious image loaded - ntoskrnl`**（作者標籤，注意 `Supicious` 是 `Suspicious` 拼錯字的原文！若用 `'Suspicious*'` 通配或正確拼字去過濾這個標籤也會漏！）
  - Sysmon Event ID `1`（ProcessCreate，`Task` `1`，Level `4`）：
    - `Image`（`C:\Users\Public\BYOV\TDL\Furutaka.exe`）、`CommandLine`（實測值：**`Furutaka.exe  dummy2.sys`** — `Furutaka.exe` 後**兩個空格**，參數 `dummy2.sys` 就是要被偷偷載入的未簽章目標驅動檔名！）
    - `ParentImage`（`C:\Windows\System32\cmd.exe`）、`ParentCommandLine`（實測 `"C:\Windows\system32\cmd.exe" ` 末尾帶空格）、`User`（`MSEDGEWIN10\IEUser`）、`LogonId`（`0x31a17`）、`IntegrityLevel`（`High`）
    - `ProcessId`（`3768`）、`ProcessGuid`（`{747f3d96-141c-5e41-0000-0010788b1e00}`）、`ParentProcessId`（實測值：`8864`）、`ParentProcessGuid`（實測值：`{747f3d96-1363-5e41-0000-0010356f1500}` — 對應父行程 cmd.exe）
    - 版本資訊：`Company` = `UG North`、`Description` = `Turla Driver Loader`、`Product` = `TurlaDriverLoader`、`OriginalFileName` = `Furutaka.exe`、`FileVersion` = `1.1.5.1904`（這個載入器明碼把工具名與版本寫在 PE 版本資源裡！）、SHA256 `SHA256=37805CC7AE226647753ACA1A32D7106D804556A98E1A21AC324E5B880B9A04DA`、`RuleName` = `suspicious execution path`。
  - Sysmon Event ID `11`（FileCreate，`Task` `11`，Level `4`）：`Image` = `c:\Users\Public\BYOV\TDL\Furutaka.exe`（小寫 c 與路徑大小寫不同！）、`TargetFilename` = `C:\Windows\System32\drivers\VBoxDrv.sys`、`CreationUtcTime` = `2020-02-10 08:28:12.870`、`RuleName` = `''`——證明 `VBoxDrv.sys` 是 `Furutaka.exe` 從自身資源釋放（drop）出來寫進 `drivers` 目錄的（這筆 EID 11 的 `ProcessGuid` 與 `Furutaka.exe` EID 1 相同！）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `6`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=6]]`（驅動載入通常發生在開機階段或安裝軟體時，日常運作頻率中等，廣義 6 比廣義 7 乾淨不少，可當初篩；但多數是正常驅動，仍需後續過濾）
  - Event ID `6`（欄位精準 — 用 `ImageLoaded` 精確鎖定本檔的 VirtualBox 驅動路徑或 `Signature`）：`*[System[EventID=6] and EventData[Data[@Name='ImageLoaded']='C:\Windows\System32\drivers\VBoxDrv.sys']]`
  - Event ID `13`（廣義）：`*[System[EventID=13]]`（超吵）
  - Event ID `13`（欄位精準 — 鎖定 `VBoxDrv` 服務 `Start` 與 `ImagePath` 機碼寫入，原生欄位 `=` 比對）：`*[System[EventID=13] and EventData[Data[@Name='TargetObject']='HKLM\System\CurrentControlSet\Services\VBoxDrv\Start' or Data[@Name='TargetObject']='HKLM\System\CurrentControlSet\Services\VBoxDrv\ImagePath']]`
  - Event ID `13`（欄位精準 — 專抓「事後將驅動服務 Start 改為 4 (Disabled)」的反鑑識清理動作，通用於任何驅動名稱的 `\Start` 結尾需 SIEM，這裡精確鎖本檔路徑與 Details）：`*[System[EventID=13] and EventData[Data[@Name='TargetObject']='HKLM\System\CurrentControlSet\Services\VBoxDrv\Start' and Data[@Name='Details']='DWORD (0x00000004)']]`
  - Event ID `7`（廣義）：`*[System[EventID=7]]`（極吵）
  - Event ID `7`（欄位精準 — 使用者行程載入 `ntoskrnl.exe` 的異常 `ImageLoaded` 精確比對；注意 EID 7 其實連 ntoskrnl 都會在某些正常 debug 工具（如 WinDbg 本地核心偵錯、Process Explorer）中載入，但 `Image` 是公開目錄下的 exe 時高度可疑）：`*[System[EventID=7] and EventData[Data[@Name='ImageLoaded']='C:\Windows\System32\ntoskrnl.exe']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`
  - Event ID `1`（欄位精準 — 以 `Image` 精確比對，附帶版本資源 `Description` 亦為強指標）：`*[System[EventID=1] and EventData[(Data[@Name='Image']='C:\Users\Public\BYOV\TDL\Furutaka.exe' or (Data[@Name='OriginalFileName']='Furutaka.exe' and Data[@Name='Description']='Turla Driver Loader'))]]`
- **輔助/背景節點**：
  - Sysmon `5`（Process Terminate）：`Furutaka.exe` 結束（PID `3768`，`UtcTime` `08:28:13.062`，`RuleName` = `''`）——屬**輔助節點**，與 EID 7 載入 `ntoskrnl.exe` 的 `UtcTime` 完全相同（工具完成一次性映射與驅動載入工作後立刻結束退出，典型的「打一槍就跑」載入器生命週期，整個生命週期不到 0.25 秒！）。
  - EID 13 `services.exe` 寫入 `ImagePath` 與第一筆 `Start=3`：屬於攻擊鏈中的核心必要步驟（註冊驅動服務），不過在系統正常安裝硬體驅動/更新驅動（例如 Windows Update 或顯卡驅動安裝由 `services.exe` 或 `TrustedInstaller.exe` 寫 `...\Services\...` 機碼）時也會產生類似 EID 13，因此**`services.exe` 寫 `Services\*` 不能廣泛告警**，只有配合 `Furutaka` drop 檔案、短時間 `Start` 由 `3` 變 `4`（先是 Demand 啟動、馬上又改成 Disabled）的異常序列才是 BYOVD 清理指紋。
- **攻擊鏈關聯欄位**：
  - **兩組不同的行程識別碼（串聯時要分組）**：
    - 載入器本體：`ProcessGuid` = `{747f3d96-141c-5e41-0000-0010788b1e00}`（`ProcessId` = `3768`）——貫穿 EID 1（`ProcessGuid`）、EID 11（`ProcessGuid` 寫 `VBoxDrv.sys`）、EID 7（`ProcessGuid` 載入 `ntoskrnl.exe`）、EID 5（`ProcessGuid` 結束）。
    - 服務管理員：`ProcessGuid` = `{747f3d96-12f2-5e41-0000-00101c510000}`（`ProcessId` = `564`）——所有 EID 13 的 `ProcessGuid` 都是它。
    - 跨組橋樑：**時間（`UtcTime` / `TimeCreated`）** 與 **`TargetFilename` / `TargetObject` / `ImageLoaded` 共用的路徑字串 `VBoxDrv.sys`**！EID 11 的 `TargetFilename`（`C:\Windows\System32\drivers\VBoxDrv.sys`）→ EID 13 `ImagePath` 的 `Details`（`\??\C:\Windows\system32\drivers\VBoxDrv.sys`，多了 `\??\` NT 路徑前綴）→ EID 6 的 `ImageLoaded`（`C:\Windows\System32\drivers\VBoxDrv.sys`）在文字上同指一個驅動檔案（注意 `Details` 比另外兩者多了 `\??\` 前綴，XPath 直接比對時字串不完全一樣！）。
  - `User`（`MSEDGEWIN10\IEUser`）、`LogonId`（`0x31a17`）串 Security 4624；`ParentProcessGuid` 串父層 `cmd.exe`。
- **啟用條件與偵測備註**：
  - Sysmon 設定依賴：需開啟 EID 1、EID 6（DriverLoad）、EID 11（FileCreate，尤其路徑需涵蓋 `\drivers\` 或 `.sys` 檔案——很多 Sysmon config 只 include 特定目錄的檔案建立或排除 `.dll`/`.sys` 來省噪音，若排除 `.sys` 就看不到 EID 11 drop `VBoxDrv.sys`）、EID 13（RegistryEvent 需 include `HKLM\System\CurrentControlSet\Services\` 的 `Start`/`ImagePath`）與 EID 7（ImageLoad 需開啟才看得到 `ntoskrnl.exe` 載入）。若其中一兩個沒開，就靠剩下的事件組合判斷（例如只剩 EID 6 + EID 1 時，可在數秒時間窗內關聯「`Furutaka` 類工具執行 → 立刻有非微軟第三方簽章驅動載入」）。
  - **反鑑識與簽章盲點（核心章節建議）**：
    - BYOVD 的最大特點就是**載入的驅動 `Signed='true'`、`SignatureStatus='Valid'`、簽章者是知名合法廠商（`innotek GmbH` / Oracle / 老牌硬體廠）**，因此任何寫「只告警未簽章驅動（`Signed != true`）」的防禦規則對 BYOVD **100% 無效**！正確思路是：維護已知易受攻擊驅動（LolDrivers 清單）的雜湊/簽章憑證/版本名單（注意事件檢視器 XPath 無 `contains` 也無清單函數，可在 SIEM 端比對 `Hashes` 的 `SHA256=...` 部分），或偵測異常驅動載入行為鏈（非驅動安裝程式在 `C:\Users\Public\` 之類路徑執行後 1 秒內落地並載入 `.sys` 驅動，載入後立即將 `Start` 改成 `4`）。
    - 與檔案 58 的對照教學：**這份 DSE bypass 完全沒有改 BCD（沒有 `testsigning` 或 `nointegritychecks`），所以 `4826` 事件抓不到它，而且驅動 `SignatureStatus` 是 `Valid`**——只有「檔案落地（11）+ 服務登錄寫入與停用（13）+ 驅動載入（6）+ 工具執行（1）」的 Sysmon 行為鏈能抓到。這完美展示了為什麼企業不能只靠單一通道（Security 4826 或 Defender 簽章檢查）來擋 BYOVD。
    - 本檔 `RuleName` 除了 EID 1 (`suspicious execution path`) 和 EID 7 (`Supicious image loaded - ntoskrnl`) 有標籤外，最關鍵的 EID 6（驅動載入）與 EID 13（服務機碼修改）`RuleName` 都是空字串 `''`。

## `Defense Evasion/Sysmon 7  Update Session Orchestrator Dll Hijack.evtx`
- **攻擊手法 / 技術**：針對 Windows Update Session Orchestrator / `wuauserv`（Windows Update 服務）的 **DLL 搜尋順序劫持 / 幽靈 DLL 劫持（DLL Hijacking / Phantom DLL）**。攻擊者將一個未簽章的惡意 DLL 命名為 `WindowsCoreDeviceInfo.dll` 放到 `C:\Windows\System32\`（利用該元件名稱被 `wuauserv` 載入的機制），接著以一般使用者身分執行 `UsoClient.exe StartInteractiveScan` 觸發 USO 掃描，引發 `wuauserv` 的 `svchost.exe` 載入惡意 DLL，並透過 DLL 匯出函式 `CreateBackdoor` 大量啟動 `rundll32.exe windowscoredeviceinfo.dll,CreateBackdoor` 子行程建立後門（其中一個 `rundll32.exe` 進程監聽並接受本地 TCP `1337` 連線、產生 `cmd.exe` shell）。MITRE ATT&CK：**T1574.001 / T1574.002 Hijack Execution Flow: DLL Search Order Hijacking / DLL Side-Loading**（將本類惡意 DLL 放置於系統路徑攔截載入）、**T1218.011 System Binary Proxy Execution: Rundll32**（利用簽章系統工具 `rundll32.exe` 代理執行惡意 DLL 匯出函式 `CreateBackdoor`，典型防禦規避與執行手段），並關聯到 **T1543 / T1068** 提升為 `NT AUTHORITY\SYSTEM` 權限（觀察子行程均為 SYSTEM）。
- **記錄數與通道**：共 **64** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`），`2020-03-21` `05:00:16`～`05:00:54` UTC，Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：
  - Event ID `7`（ImageLoad）× **40**（Version `3`）——數量最多，其中與攻擊直接相關的是 **36** 筆未簽章 `WindowsCoreDeviceInfo.dll`，另外 **4** 筆為系統正常 DLL 背景噪音。
  - Event ID `1`（ProcessCreate）× **23**（Version `5`）——`usoclient` ×1、`rundll32 windowscoredeviceinfo.dll,CreateBackdoor` ×**18**、`cmd.exe` ×1、`nc.exe` ×1、`whoami.exe` ×1、`svchost.exe ... -s fdPHost` ×1（共 23 筆）。
  - Event ID `3`（NetworkConnect）× **1**（Version `5`）——本檔唯一網路連線事件（`rundll32.exe` PID `4848` 在本地 `127.0.0.1:1337` 接受入站連線）。
- **關鍵日誌節點（核心訊號）**：
  - Event ID `7`（ImageLoad，`Task` `7`，Level `4`）—— **未簽章 DLL 被系統 `svchost.exe`（`wuauserv`）與 `rundll32.exe` 載入（最核心節點）**：
    - 共 **36 筆** `ImageLoaded` = `C:\Windows\System32\WindowsCoreDeviceInfo.dll`：
      - 其中 **18 筆** `Image` = `C:\Windows\System32\svchost.exe`、`ProcessId` = `1652`（`ProcessGuid` = `{747f3d96-9dbc-5e75-0000-00102c390100}`）——這個 `svchost.exe` 就是 `wuauserv` 服務行程（從後面 EID 1 `rundll32` 的 `ParentCommandLine` = `C:\Windows\system32\svchost.exe -k netsvcs -p -s wuauserv` 完全證實其服務身分！）。
      - 另外 **18 筆** `Image` = `C:\Windows\System32\rundll32.exe`，`ProcessId` 分別為 `4848`、`8116`、`6620`、`7124`、`7380`、`8076`、`3300`、`7420`、`2536`、`1828`、`7836`、`6400`、`8160`、`6572`、`6136`、`1388`、`2028`、`3536`（18 個不同 PID 的 rundll32 各自載入一次該 DLL）。
    - 這 36 筆共同的異常欄位值（**原生欄位比 RuleName 更強大**）：
      - `Signed` = **`false`**、`SignatureStatus` = **`Unavailable`**、`Signature` = **`''`（空字串）** —— 位於 `System32` 卻完全沒有 Microsoft 簽章的 `WindowsCoreDeviceInfo.dll`！
      - `Company` / `Description` / `Product` / `OriginalFileName` / `FileVersion` 全部實測為 **`?`**（無 PE 版本資源資訊）——放在 `System32` 的「像系統元件名字」的 DLL 卻沒有任何微軟版本資訊且未簽章，高度可疑！
      - `Hashes` 中的 SHA256（全 36 筆一致）：`SHA256=9DB9D7A8AFD33E3E1936FC591A3ADD3FD720E5E7192E3F27CF7382D2D0411647`（`Hashes` 欄位原字串是逗號分隔清單，開頭即 `SHA256=...`）。
      - `RuleName` 在這 36 筆中**剛好**實測都是 `DLL Hijack - Update Session Orchestrator svc`（**但在其他環境沒設這個 tag 時就是空字串！而且注意：`Image` 也是合法的 `C:\Windows\System32\svchost.exe` 和 `C:\Windows\System32\rundll32.exe`——如果偵測條件寫「`Image` 在 System32 就當正常排除」會把 DLL 劫持完全放掉！這正是 DLL 劫持的精妙之處：執行檔 `Image` 看起來 100% 乾淨是系統檔，問題出在 `ImageLoaded` 載入的模組上**！）。
  - Event ID `1`（ProcessCreate，`Task` `1`，Level `4`）—— **DLL 匯出函式後門透過 `rundll32.exe` 大量派生（核心執行訊號）**：
    - 18 筆 `CommandLine` 全為 **`rundll32 windowscoredeviceinfo.dll,CreateBackdoor`**（全小寫 `rundll32` 開頭、無路徑、DLL 名與匯出函式 `CreateBackdoor` 以逗號相連）：
      - `Image` = `C:\Windows\System32\rundll32.exe`（又是合法的簽章系統執行檔 `Image`，所以只看 `Image` 路徑正不正常完全抓不到，**要看 `CommandLine` / `OriginalFileName` / 父行程**！）
      - `ParentImage` = `C:\Windows\System32\svchost.exe`、`ParentProcessId` = **`1652`**（就是那個被劫持的 `wuauserv` 行程！）、`ParentProcessGuid` = `{747f3d96-9dbc-5e75-0000-00102c390100}`、`ParentCommandLine` = `C:\Windows\system32\svchost.exe -k netsvcs -p -s wuauserv`
      - `User` = **`NT AUTHORITY\SYSTEM`**、`LogonId` = `0x3e7`、`IntegrityLevel` = `System`（DLL 劫持讓攻擊者直接從服務上下文中取得了 **SYSTEM** 權限！）
      - **這 18 筆 EID 1 的 `RuleName` 全部實測為空字串 `''`**——儘管行為極度明顯，作者 config 沒有針對 `rundll32` 命令列設 `name` 規則，完全只能靠 `CommandLine` 原生欄位抓！
  - Event ID `3`（NetworkConnect，`Task` `3`，Level `4`）—— **後門回連/接收本地連線與整條攻擊閉環**：
    - 本檔唯一 1 筆 EID 3：`Image` = `C:\Windows\System32\rundll32.exe`、`ProcessId` = **`4848`**、`ProcessGuid` = `{747f3d96-9f61-5e75-0000-0010686a1e00}`（這個 `4848` 正是 18 個 `rundll32 ...CreateBackdoor` 子行程中的第一個！可由其 EID 1 `ProcessGuid` 回連）：
    - `Initiated` = **`false`**（**入站連線**！代表是這個 `rundll32.exe` 被動監聽等別人連進來，或接受連線——本機後門監聽行為）、`DestinationIp` = **`127.0.0.1`**、`SourceIp` = `127.0.0.1`（loopback 本機自連，來源埠 `SourcePort` = `49674`）、`DestinationPort` = **`1337`**（駭客經典 port `1337` = leet！）、`User` = `NT AUTHORITY\SYSTEM`、`RuleName` = `''`。
    - 時間異常小彩蛋：該筆 `UtcTime` = `2020-03-21 05:00:33.272`，但 `TimeCreated` = `2020-03-21T05:00:40.502Z`（落盤晚了約 **7.2 秒**！系統忙碌/事件通道堵塞時 Sysmon 的 `UtcTime` 與實際寫入時間會有明顯落差）。
  - 觸發器與下游活動（EID 1 中輔助但有關聯的記錄）：
    - 觸發器：`CommandLine` = `usoclient  StartInteractiveScan`（`Image` = `C:\Windows\System32\UsoClient.exe`，`ProcessId` = `2276`，`User` = `MSEDGEWIN10\IEUser`，`LogonId` = `0x2935f`，`IntegrityLevel` = **`Medium`**，CurrentDirectory = `C:\Users\Public\Tools\`，`RuleName` = `''`，`UtcTime` = `05:00:16.290`）——使用者以 Medium IL 啟動合法的 USO 掃描作為引爆點。
    - Shell 與工具：由 PID `4848` 的 rundll32 產生的 `cmd.exe`（`CommandLine` = `"C:\Windows\system32\cmd.exe"`，`User` = `NT AUTHORITY\SYSTEM`，`LogonId` = `0x3e7`，`ParentCommandLine` = `rundll32 windowscoredeviceinfo.dll,CreateBackdoor`），以及攻擊者從 `C:\Users\Public\Tools\nc.exe` 執行的 `nc.exe  127.0.0.1 1337`（`Image` = `C:\Users\Public\Tools\nc.exe`，`User` = `MSEDGEWIN10\IEUser`，`LogonId` = `0x2935f`，`IntegrityLevel` = `Medium`，`ParentCommandLine` = `"C:\Windows\system32\cmd.exe" ` 尾部有空白，`RuleName` = `suspicious execution path`）——完美解釋了為什麼 rundll32 的 EID 3 是 `127.0.0.1:49674` → `127.0.0.1:1337` 入站連線：攻擊者在**同一台機器的本機桌面**上用 `nc.exe` 連向本機 `1337` 的 rundll32 後門（本機實驗室測試方式；若在真實入侵中這個後門監聽非 loopback 位址，就會是外部 IP 連入，或反彈連出）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `7`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=7]]`（**最吵的 Sysmon 事件之一**，每秒大量系統 DLL 載入，廣義絕不可用於實戰查詢，僅作層次對照）
  - Event ID `7`（欄位精準 — 用 `ImageLoaded` 精確鎖定本檔的異常 DLL，完全避開 `RuleName` 依賴）：`*[System[EventID=7] and EventData[Data[@Name='ImageLoaded']='C:\Windows\System32\WindowsCoreDeviceInfo.dll']]`
  - Event ID `7`（欄位精準 — 泛用「微軟核心服務載入路徑異常的未簽章 DLL」：鎖定 `Image` 為本檔的 `svchost.exe` 或 `rundll32.exe` 且 `ImageLoaded` 是這個特定檔名，並用原生 `Signed`/`SignatureStatus` 交叉驗證）：`*[System[EventID=7] and EventData[Data[@Name='ImageLoaded']='C:\Windows\System32\WindowsCoreDeviceInfo.dll' and (Data[@Name='Signed']='false' or Data[@Name='SignatureStatus']='Unavailable') and (Data[@Name='Image']='C:\Windows\System32\svchost.exe' or Data[@Name='Image']='C:\Windows\System32\rundll32.exe')]]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（極吵）
  - Event ID `1`（欄位精準 — 精確比對本檔 18 筆 `CommandLine`；因 `rundll32` 沒有空格，這串字串沒有雙空格問題，可直接精準 `=`！）：`*[System[EventID=1] and EventData[Data[@Name='CommandLine']='rundll32 windowscoredeviceinfo.dll,CreateBackdoor']]`
  - Event ID `1`（欄位精準 — 結合 `ParentProcessId`/`ParentCommandLine` 精確鎖定 `wuauserv` 產生的 rundll32，零背景誤報）：`*[System[EventID=1] and EventData[Data[@Name='Image']='C:\Windows\System32\rundll32.exe' and Data[@Name='ParentProcessId']='1652' and Data[@Name='ParentCommandLine']='C:\Windows\system32\svchost.exe -k netsvcs -p -s wuauserv']]`
  - Event ID `3`（廣義）：`*[System[EventID=3]]`（網路連線頻繁，需收窄）
  - Event ID `3`（欄位精準 — 鎖定 `rundll32.exe` 發生網路連線至 1337 port，或 `rundll32.exe` 在 `127.0.0.1` 的非 `Initiated='true'` 入站連線）：`*[System[EventID=3] and EventData[Data[@Name='Image']='C:\Windows\System32\rundll32.exe' and Data[@Name='DestinationPort']='1337']]`
  - **SIEM 子字串補充（非事件檢視器語法，請勿貼進 `<Select>`）**：若要通用抓取 `rundll32` 命令列中包含特定 DLL 名或匯出函式（例如 `windowscoredeviceinfo.dll` 或 `CreateBackdoor`），**SIEM 中可用子字串關鍵字過濾**比對 `CommandLine` 更靈活；在事件檢視器內建議用 `OriginalFileName` 或本檔實測完整 `CommandLine` 的 `=` / `or` 精確列表。
- **輔助/背景節點**：（本檔最重要的「RuleName 誤報」實證如下）
  - **40 筆 EID 7 裡有 4 筆不是攻擊 DLL，而且這 4 筆全部被作者 Sysmon config 打上了看起來很像攻擊的 `RuleName`！**
    - `C:\Windows\System32\taskschd.dll` × 2（在 `svchost.exe` PID `7696` 與 PID `4696` 中載入）：**`Signed` = `true`、`SignatureStatus` = `Valid`（正版微軟簽章 DLL！）**，但 `RuleName` 實測是 **`Persistence - Suspicious Schedule.Service Module Load`**！這是典型的「作者自訂規則寫得太寬（例如監控所有載入 `taskschd.dll` 的行程而非異常行程載入）導致正常系統排程服務載入也被貼上 Persistence 標籤」——若你拿 `RuleName` 當真理，就會誤報兩次排程持久化攻擊！
    - `C:\Windows\System32\dbghelp.dll` × 1 與 `C:\Windows\System32\dbgcore.dll` × 1：由 WinSxS 路徑下的 **`TiWorker.exe`**（Windows Modules Installer Worker，系統更新維護工作行程，`C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.17763.1090_none_5715d73398f9ea47\TiWorker.exe`，PID `6420`）載入，`Signed` = `true`、`SignatureStatus` = `Valid`，但 `RuleName` 實測是 **`Suspicious ImageLoad - Possible Memdump`**！因為此刻 Windows Update 正在背景跑掃描（剛好被 `usoclient StartInteractiveScan` 觸發或同期運行），更新服務堆疊 `TiWorker` 載入診斷 DLL 屬於**正常更新背景噪音**（比對方式：`Signed='true'` 且 `Signature='Microsoft Windows'` 且 `Image` 是 WinSxS 更新維護行程）。
  - **特殊結構邊界案例**：36 筆 `WindowsCoreDeviceInfo.dll` 的 EID 7 中，其中 1 筆（`rundll32.exe` PID `7420`）的 **`ProcessGuid` 實測為全零 GUID `{00000000-0000-0000-0000-000000000000}`**！原因是 `rundll32` 行程生命週期太短，當 Sysmon 去查詢行程對應的 ProcessGuid 時該行程已經終止退出，Sysmon 只能回填全零 GUID——這提醒我們：**短生命週期惡意行程的 EID 7/3 記錄 `ProcessGuid` 可能變成 `{00000000-0000-0000-0000-000000000000}`，用 `ProcessGuid` 做關聯時必須排除全零 GUID（改用 `ProcessId` + 時間窗輔助）**！
  - 其他 EID 1 中的背景/邊緣項目：`whoami`（RID `243570`，`Image` = `C:\Windows\System32\whoami.exe`，`CommandLine` = `whoami`，`ProcessId` = `2484`，`ParentProcessId` = `2416`（即前述由 rundll32 `4848` 產生的那個 `cmd.exe` 的 PID），`User` = `NT AUTHORITY\SYSTEM`，`LogonId` = `0x3e7`，`ParentCommandLine` = `"C:\Windows\system32\cmd.exe"` — 攻擊者進 shell 後做的權限確認偵察命令，屬後滲透輔助活動）；最後一筆 EID 1（RID `243571`，`05:00:54.684`）是 `C:\Windows\system32\svchost.exe -k LocalService -p -s fdPHost`（`ProcessId` = `4680`，`ParentProcessId` = `592` 的 `services.exe`，功能探索服務 `fdPHost` 一般背景啟動，與攻擊無直接關係，純背景噪音）。
- **攻擊鏈關聯欄位**：
  - 完整 `ProcessGuid` 關聯樹：
    - 觸發層：`usoclient`（PID `2276`，User `IEUser`，LogonId `0x2935f`）
      ↓（間接觸發 Windows Update 服務掃描，由服務排程啟動，非直接父子行程）
    - 被劫持服務宿主：`svchost.exe -k netsvcs -p -s wuauserv`（PID `1652`，`ProcessGuid` = `{747f3d96-9dbc-5e75-0000-00102c390100}`）載入惡意 DLL（18 筆 EID 7 的 `ProcessGuid` 皆為 `{747f3d96-9dbc-5e75-0000-00102c390100}`）→ 並作為 `ParentProcessGuid`（`{747f3d96-9dbc-5e75-0000-00102c390100}`）與 `ParentProcessId`（`1652`）生出 18 個 `rundll32.exe`（User 變為 `NT AUTHORITY\SYSTEM`，`LogonId` 變為 `0x3e7`）。
    - 後門子行程：18 個 `rundll32` 各自 `ProcessGuid` 不同；其中 PID `4848`（`ProcessGuid` = `{747f3d96-9f61-5e75-0000-0010686a1e00}`）在其子代 EID 3 中以 `ProcessGuid` 出現並產生 `cmd.exe`（`ProcessId` = `2416`、`ProcessGuid` = `{747f3d96-9f77-5e75-0000-001090f32000}`、`ParentProcessId` = `4848`）。
  - `LogonId` 變化看權限提升：攻擊者本機操作的 `usoclient` 與 `nc.exe` 都是 `IEUser` / `LogonId` = `0x2935f` / `Medium` IL；而透過 DLL 劫持跑出來的 `rundll32` 後門、`cmd.exe`、`whoami` 全部變成 **`SYSTEM` / `LogonId` = `0x3e7` / `System` IL**——這種 LogonId 與 User 上下文的跳躍是追蹤 DLL 劫持達成權限提升的黃金證據。
  - 時間順序小結（依 `UtcTime`）：`05:00:16.290` `usoclient` 觸發 → 約 `05:00:17` 起 `svchost`（1652）載入惡意 DLL 並開始生出 `rundll32` → `05:00:33.272` 後門監聽連線（EID 3，但 `TimeCreated` 延遲到 `05:00:40.502`）→ `05:00:39.222` `nc.exe` 連線 → `05:00:39.417` `cmd.exe`（SYSTEM）→ `05:00:45.082` `whoami`。注意 `05:00:33` 的 EID 3 `UtcTime` 比 `05:00:39` 的 `nc.exe` 早 6 秒（可能是 rundll32 內部先開了某個 socket/連線或 `UtcTime` 記錄點與 socket accept 時間差），總之鑑識時以 `TimeCreated` + `UtcTime` 並列、不要死卡 1 毫秒先後順序。
- **啟用條件與偵測備註**：
  - Sysmon 依賴：需開啟 EID 1（預設開）、EID 7（ImageLoad 必須在 config 開啟才會有，這也是本檔 42 筆 EID 7 的來源——作者 config 有設 ImageLoad 規則並給部分規則命名）、EID 3（NetworkConnect 需在 config 啟用才會記錄網路連線，預設 Sysmon 安裝若無 config 不一定開啟）。若沒開 EID 3，你會漏掉 `1337` 後門網路連線，只剩 EID 1 與 EID 7。
  - **廣義 vs 精準的重點**：本檔同時具備「`RuleName` 很準確的 36 筆（`DLL Hijack - Update Session Orchestrator svc`）」與「`RuleName` 完全空的 18 筆核心 `rundll32` 後門」，以及「`RuleName` 名字聳動但 `Signed='true'` 是正版 DLL 的背景 4 筆」——這三組現象拼在一起就是一份教科書級的「**為什麼不能用 `RuleName` 取代原生欄位**」教案。
  - 檔名陷阱：本 EVTX 檔名是 `Sysmon 7  Update Session Orchestrator Dll Hijack.evtx`（`7` 後面有**兩個空格**），在 shell 或腳本引用路徑時務必保留雙空格並加引號；同理在文件索引中複製路徑要核對。
  - 通用偵測原則：抓 `Image` 為 `svchost.exe` / `rundll32.exe` / `UsoClient.exe` 等系統檔，但 `ImageLoaded` 指向**非 Microsoft 簽章**（`Signed` = `'false'` 或 `SignatureStatus` != `'Valid'`）且位於非預期目錄或無版本資訊（`OriginalFileName` = `'?'`）的 DLL。注意事件檢視器裡 `Signed` 欄位的原始 XML 值是小寫字串 `'true'`/`'false'`（不是布林值 True/False），XPath 寫 `Data[@Name='Signed']='false'` 即可精確比對（這一點非常實用，寫進總章能避免別人寫成 `='False'` 而漏掉）。

## `Defense Evasion/Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx`
- **攻擊手法 / 技術**：針對 Windows Connected Devices Platform Service（`CDPSvc`，已連線裝置平台服務）的 **DLL 搜尋順序劫持（DLL Search Order Hijacking）與服務重啟觸發**。攻擊者先停止 `CDPSvc`，並利用 `PATH` 環境變數或 DLL 搜尋順序，把惡意 DLL 命名為 `cdpsgshims.dll`（**注意實際檔名中有 `g`，是 `cdpsgshims.dll`，不是 EVTX 檔名寫的 `cdpsshims.dll`！**）放置在 **`C:\ProgramData\chocolatey\bin\`**（Chocolatey 套件管理器的 bin 目錄，在系統 `PATH` 中通常優先於 `C:\Windows\System32` 被搜尋！），然後重新啟動 `CDPSvc`（`sc` / `net start CDPSvc`），使 `CDPSvc` 的宿主 `svchost.exe` 在啟動時從 Chocolatey `bin` 目錄載入了這個未簽章惡意 DLL，最終達到以 **LocalService 服務執行 → 後續活動取得 `SYSTEM` 權限** 並開啟後門連線的效果。MITRE ATT&CK：**T1574.001 Hijack Execution Flow: DLL Search Order Hijacking**（利用可寫非系統路徑與 PATH 搜尋順序植入同名 DLL）、**T1059.003 / T1569.002**（使用 `sc.exe`、`net.exe`/`net1.exe` 停止與啟動服務來觸發載入），以及服務濫用提權/執行面向（常關聯 **T1543.003 Windows Service** 或 **T1548** 類權限提升脈絡）。
- **記錄數與通道**：共 **13** 筆，全在 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`），`2020-03-21` `12:35:35`～`12:36:38` UTC，Sysmon Provider `Microsoft-Windows-Sysmon`（Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，Level `4`）：
  - Event ID `1`（ProcessCreate）× **8**（Version `5`）
  - Event ID `7`（ImageLoad）× **1**（Version `3`，本檔唯一 1 筆 EID 7 就是核心劫持證據！）
  - Event ID `5`（ProcessTerminate）× **4**（Version `3`）
- **關鍵日誌節點（核心訊號）**：
  - Event ID `7`（ImageLoad，`Task` `7`，Level `4`）—— **全檔最精準、最無雜訊的核心節點（僅 1 筆）**：
    - `Image`（實測值：`C:\Windows\System32\svchost.exe`）與 `ImageLoaded`（實測值：**`C:\ProgramData\chocolatey\bin\cdpsgshims.dll`**）**路徑強烈反差**：一個正統 `System32` 系統服務宿主，竟然去載入放在 `C:\ProgramData\chocolatey\bin\`（第三方套件 bin 目錄，非 DLL 正常應在的系統路徑）的 `cdpsgshims.dll`！
    - `ProcessId` = **`3896`**、`ProcessGuid` = **`{747f3d96-0a2b-5e76-0000-00101e2f3d00}`**（與啟動 `CDPSvc` 的那筆 EID 1 的 `ProcessGuid` **完全一致**，直接鎖定這就是被重啟的 `CDPSvc` 宿主行程本身！）
    - `Signed` = **`false`**、`SignatureStatus` = **`Unavailable`**、`Signature` = **`''`**（未簽章！對比正常微軟 DLL 應為 `Signed='true'`）
    - `Company` / `Description` / `FileVersion` / `OriginalFileName` 全部實測為 **`?`**（無 PE 版本資源資訊）
    - `Hashes` 的 SHA256：`SHA256=CCCE37A8276ACE489A237A31181DF7E2B6F58D576C2410DE0A9C21F9F9937D12`
    - `RuleName` 實測值：`DLL Hijack - CDPSvc`（作者 config 的 tag；跨環境仍應以 `ImageLoaded` 路徑 + `Signed`/`OriginalFileName` 原生欄位為主）。
  - Event ID `1`（ProcessCreate，`Task` `1`，Level `4`）—— 服務停止/查詢/啟動與劫持後果：
    - **服務控制指令（前置觸發階段）**：
      - `sc  stop CDPSvc`（`Image` = `C:\Windows\System32\sc.exe`，`ProcessId` = `4876`，`UtcTime` = `12:35:35.023`，`RuleName` = `Persistence or Exec - Services Management`）
      - `sc  query CDPSvc`（`Image` = `C:\Windows\System32\sc.exe`，`ProcessId` = `1236`，`UtcTime` = `12:35:43.097`，`RuleName` = `Persistence or Exec - Services Management` — 攻擊者查詢服務狀態確認已停止，以便放入 DLL 後重啟！注意 `CommandLine` 中 `sc` 後面有**兩個空格** `sc  stop`、`sc  query`！）
      - `net  start CDPSvc`（`Image` = `C:\Windows\System32\net.exe`，`ProcessId` = `7072`，`UtcTime` = `12:35:55.872`，`CommandLine` `net` 後也是兩個空格；`RuleName` = `''` 空字串！）→ 派生 `C:\Windows\system32\net1  start CDPSvc`（`Image` = `C:\Windows\System32\net1.exe`，`ProcessId` = `7664`，`net1` 後同樣雙空格，`RuleName` = `''` —— `net.exe` 呼叫 `net1.exe` 實際執行服務啟動是 Windows 標準內部機制）。
      - 這些 `sc` / `net` 指令的共同身分：`User` = `MSEDGEWIN10\IEUser`、`LogonId` = `0x2de43`、`IntegrityLevel` = `High`（攻擊者在 High 完整性終端下操作服務）。
    - **被劫持的 `CDPSvc` 宿主啟動（核心橋樑節點）**：
      - `CommandLine` = `C:\Windows\system32\svchost.exe -k LocalService -p -s CDPSvc`（明確標明服務名 `-s CDPSvc`！）、`Image` = `C:\Windows\System32\svchost.exe`、`ProcessId` = **`3896`**、`ProcessGuid` = **`{747f3d96-0a2b-5e76-0000-00101e2f3d00}`**（與下一刻 `12:35:56` 載入惡意 DLL 的 EID 7 同一 ProcessGuid！）、`ParentImage` = `C:\Windows\System32\services.exe`（由 SCM 啟動）、`User` = `NT AUTHORITY\LOCAL SERVICE`、`LogonId` = `0x3e5`、`IntegrityLevel` = `System`、`UtcTime` = `12:35:55.891`、`RuleName` = `''`。
    - **攻擊成果 / 權限跳躍後果（輔助核心佐證）**：
      - `whoami`（`Image` = `C:\Windows\System32\whoami.exe`，`CommandLine` = `whoami`，`ProcessId` = `3696`，**`User` = `NT AUTHORITY\SYSTEM`、`LogonId` = `0x3e7`** —— `CDPSvc` 原本是 `LocalService`（`0x3e5`）啟動，但後面跑出的 `whoami` 卻是 **SYSTEM（`0x3e7`）**，顯示惡意 DLL 執行後在服務宿主或後續鏈中取得了系統最高權限！時間約 `12:36:03.901`，Parent 為 `cmd.exe`，`RuleName` = `''`）。
      - `nc.exe  127.0.0.1 1337`（`Image` = `C:\Users\Public\Tools\nc.exe`，`ProcessId` = `488`，`User` = `MSEDGEWIN10\IEUser`，`LogonId` = `0x2de87`，`RuleName` = `suspicious execution path`）——與檔案 68 相同工具的本地後門連線工具（出現 `127.0.0.1 1337` 代表作者實驗室的後門測試腳本連接本地監聽埠）。
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `7`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=7]]`（超級吵，僅作對照）
  - Event ID `7`（欄位精準 — 本檔精確 `ImageLoaded` 鎖定）：`*[System[EventID=7] and EventData[Data[@Name='ImageLoaded']='C:\ProgramData\chocolatey\bin\cdpsgshims.dll']]`
  - Event ID `7`（欄位精準 — 更通用且具原生欄位判斷：`ImageLoaded` 指向本檔實測 DLL 且確認未簽章，或對 CDPSvc 相關 DLL 名稱鎖定並排除簽章）：`*[System[EventID=7] and EventData[(Data[@Name='ImageLoaded']='C:\ProgramData\chocolatey\bin\cdpsgshims.dll' or Data[@Name='ImageLoaded']='C:\Windows\System32\cdpsgshims.dll') and (Data[@Name='Signed']='false' or Data[@Name='SignatureStatus']!='Valid')]]`
  - Event ID `7`（欄位精準 — 泛用類「系統 `svchost.exe` 從 Chocolatey 或 `C:\ProgramData` 非系統位置載入未簽章 DLL」的具體精確值示範，同時示範 `Image` 合法但 `ImageLoaded` 異常的比對邏輯）：`*[System[EventID=7] and EventData[Data[@Name='Image']='C:\Windows\System32\svchost.exe' and Data[@Name='Signed']='false' and Data[@Name='OriginalFileName']='?']]`
  - Event ID `1`（廣義）：`*[System[EventID=1]]`（極吵）
  - Event ID `1`（欄位精準 — 用 `CommandLine` 精確比對本檔的服務停止與查詢（保留實測雙空格！）與 `CDPSvc` svchost 啟動命令列）：`*[System[EventID=1] and EventData[(Data[@Name='Image']='C:\Windows\System32\sc.exe' and (Data[@Name='CommandLine']='sc  stop CDPSvc' or Data[@Name='CommandLine']='sc  query CDPSvc')) or Data[@Name='CommandLine']='C:\Windows\system32\svchost.exe -k LocalService -p -s CDPSvc']]`
  - （僅供 SIEM / Python 完整 XPath 腳本使用，事件檢視器不支援）通用抓任何 `sc stop <svc>` / `net start <svc>`（不限 `CDPSvc`）因 `CommandLine` 空格數可能不同（`'sc  stop'` vs `'sc stop'`），請用正規表達式 `(?i)\b(sc(\.exe)?|net(\.exe)?|net1(\.exe)?)\s+(stop|start|query)\s+\S+` 在 SIEM/PowerShell 比對。
- **輔助/背景節點**：
  - EID 1 `LocalBridge.exe`（RID `244335`）：`Image` = `C:\Program Files\WindowsApps\Microsoft.MicrosoftOfficeHub_18.2002.1101.0_x64__8wekyb3d8bbwe\LocalBridge.exe`、`CommandLine` = `"C:\Program Files\WindowsApps\Microsoft.MicrosoftOfficeHub_18.2002.1101.0_x64__8wekyb3d8bbwe\LocalBridge.exe" /InvokerPRAID: Microsoft.MicrosoftOfficeHub notifications`、`User` = `MSEDGEWIN10\IEUser`、`LogonId` = `0x2de87` —— Microsoft Office Hub 的通知橋接 UWP 元件，屬**正常背景/噪音進程**（只是時間點恰好夾在 `sc query` 與 `net start` 之間）。它的 `LogonId` = `0x2de87` 與後面 `nc.exe` 的 `LogonId` = `0x2de87` 相同（使用者互動登入工作階段），而前面 `sc`/`net` 指令的 `LogonId` 是 `0x2de43`（攻擊者開的 High IL 終端工作階段）——**同機不同 `LogonId` 幫你區分哪些是使用者在桌面開的另一個程式（`0x2de87`），哪些是攻擊者命令列工作階段（`0x2de43`）**！這是一個很實用的鑑識旁證。
  - EID 1 `svchost.exe -k LocalService -p -s fdPHost`（PID `2560`）：`fdPHost`（Function Discovery Provider Host）服務正常啟動，純背景噪音。
  - Event ID `5` × 4（進程結束）：`nc.exe`（PID `4464`）結束、`OneDriveStandaloneUpdater.exe`（PID `2744`，OneDrive 自動更新器）結束（**明確背景噪音**）、`nc.exe`（PID `488`）結束、`nc.exe`（PID `4464`）早先結束——其中 `nc.exe` 的 EID 5 屬後門工具的**輔助生命週期節點**，OneDrive 的 EID 5 純背景。
- **攻擊鏈關聯欄位**：
  - 核心 `ProcessGuid` 錨點：`CDPSvc` 的 `svchost.exe` 行程 `ProcessGuid` = `{747f3d96-0a2b-5e76-0000-00101e2f3d00}`（`ProcessId` = `3896`）**同時**出現在：
    - EID 1（`svchost.exe ... -s CDPSvc` 啟動，`12:35:55.891`）
    - EID 7（載入 `C:\ProgramData\chocolatey\bin\cdpsgshims.dll`，PID `3896`）
    用這一個 `ProcessGuid` 就把「服務啟動」與「惡意 DLL 載入」鎖死在同一個行程個體上。
  - 服務控制鏈 `ProcessGuid`：`sc.exe`（PID `4876`、`1236`）→ `net.exe`（PID `7072`）→ `net1.exe`（PID `7664`）的父子 `ParentProcessGuid` 關係串起停止與重啟動作，且它們共享 `LogonId` = `0x2de43`（與 `CDPSvc` 本身的 `0x3e5` 不同）。
  - `User`/`LogonId` 串聯：所有操作 `CDPSvc` 的指令都在 `LogonId='0x2de43'`；`LocalBridge.exe` 與一個 `nc.exe` 在 `LogonId='0x2de87'`；被提升的 `whoami` 則在 `NT AUTHORITY\SYSTEM` 的 `LogonId='0x3e7'`。
- **啟用條件與偵測備註**：
  - 檔名與實際欄位值的陷阱：EVTX 檔名寫的是 `dllhijack_cdpsshims_CDPSvc`（`cdpsshims` 少一個 `g`），但 **XML 裡實際 `ImageLoaded` 是 `C:\ProgramData\chocolatey\bin\cdpsgshims.dll`（有 `g`）**！如果你照檔名拼字寫 `ImageLoaded` 精確比對 `cdpsshims.dll`，在事件檢視器會查到 **0 筆**！這正是主代理要求「一切以原始 JSONL/XML 為準，不可照檔名臆測」的最佳範例。
  - Sysmon 依賴：本檔之所以能 1 筆 EID 7 就精準命中攻擊，是因為作者 config 對 `CDPSvc`/`cdpsgshims.dll` 設了特定的 `<ImageLoad>` include 規則（所以整個過程只記了這 1 筆 DLL 載入，其他系統 DLL 全被過濾掉了！）。在一般開啟廣泛 ImageLoad 的環境裡，`svchost` 啟動會產生數十筆 EID 7，但用 **`Image` = `svchost.exe` 搭配 `Signed` = `'false'` 或 `ImageLoaded` 不在 `C:\Windows\` 系統路徑（在事件檢視器可用 `!=` 列已知安全例外；在 SIEM 用 `!startsWith(ImageLoaded, 'C:\\Windows\\')`）** 就能高效抓到這類「System32 的 svchost 從 `C:\ProgramData\chocolatey\bin\` 載入未簽章 DLL」的異常，而且誤報極低。
  - `RuleName` 覆蓋不全：這裡 `net start CDPSvc` 與 `net1 start CDPSvc` 的 `RuleName` 都是空字串 `''`，只有 `sc.exe` 被標為 `Persistence or Exec - Services Management`——說明作者只給 `sc.exe` 寫了規則，忘了或沒寫 `net.exe`/`net1.exe`。如果只用 `RuleName='Persistence or Exec - Services Management'` 偵測服務啟動，攻擊者改用 `net start`（或 PowerShell `Restart-Service`）就能繞過你的 `RuleName` 查詢！
  - 偵測 `cdpsgshims.dll` 放置位置的通用性：`C:\ProgramData\chocolatey\bin\` 通常在系統 `PATH` 順序中排很前面（Chocolatey 安裝程式會把 `%ChocolateyInstall%\bin` 插入系統 PATH），因此凡是被動態載入的「 phantom DLL（系統本身預設沒有實體檔案在 System32 的 DLL 名）」都可能被搜尋到這裡。企業若裝了 Chocolatey，應特別審計 `C:\ProgramData\chocolatey\bin\` 下非套件預期出現的 `.dll` 檔案（本來 bin 目錄應該只放 `.exe` shim 執行檔，出現 `.dll` 就很反常！）。

## `Defense Evasion/Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.evtx`
- **攻擊手法 / 技術**：直接從**非模組映射記憶體（unbacked memory，未對應到任何已載入 DLL/EXE 模組的私有記憶體區域）**呼叫原生 API `NtOpenProcess` 開啟目標行程（此例目標為 `notepad.exe`），並請求最高全存取權限 `0x1fffff`（`PROCESS_ALL_ACCESS`）。`CallTrace` 中唯一的堆疊位址呈現 `UNKNOWN(000001F3C35A0014)`——這代表呼叫 `OpenProcess`/`NtOpenProcess` 的代碼**不存在於任何已知載入模組內**，典型於 shellcode 直接執行、Reflective DLL Injection（反射式 DLL 注入，DLL 不經過 Windows Loader 載入因此不在模組清單中，沒有 `MEM_IMAGE` 對應檔案）或手動映射（manual mapping）的惡意代碼，企圖繞過使用者模式 API hooking 或 EDR 對已載入模組呼叫來源的檢查。MITRE ATT&CK：**T1055 Process Injection**（含 **T1055.001 Dynamic-link Library Injection**、**T1620 Reflective Code Loading** 反射式代碼載入）與 **T1106 Native API**（直接呼叫 `NtOpenProcess` 原生系統呼叫介面，跳過 `kernel32!OpenProcess` / `kernelbase` 高階封裝）。此類記錄用於 Defense Evasion 階段準備開啟目標行程進行後續記憶體寫入注入。
- **記錄數與通道**：共 **1** 筆，位於 `Channel` = `Microsoft-Windows-Sysmon/Operational`（`Computer` = `MSEDGEWIN10`），Sysmon Event ID `10`（ProcessAccess，`Task` `10`，Level `4`，Opcode `0`，Version `3`，Keywords `0x8000000000000000`，Provider `Microsoft-Windows-Sysmon`，Guid `{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`，`EventRecordID` = `303867`）。
- **關鍵日誌節點（核心訊號）**：
  - `Microsoft-Windows-Sysmon/Operational` / `Microsoft-Windows-Sysmon`（`{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`）/ Event ID `10`（Task `10`，Level `4`）：
    - `SourceImage`（實測值：`C:\Users\Public\za3bollo.exe` — 位於公開可寫目錄 `C:\Users\Public\` 下的隨意命名 exe）、`SourceProcessId`（`1972`）、`SourceProcessGUID`（**大寫 `GUID`**，實測值：`{747f3d96-a591-5efb-0000-00109fe4cc01}`）、`SourceThreadId`（`7192` — 發出存取的具體執行緒 ID，可用於區分是行程內哪條 shellcode 執行緒發起的呼叫！）
    - `TargetImage`（實測值：`C:\Windows\system32\notepad.exe` — 注意 `system32` 小寫 s，目標是 `notepad.exe` 而非 lsass）、`TargetProcessId`（`2996`）、`TargetProcessGUID`（實測值：`{747f3d96-59bb-5efb-0000-0010d81b6400}`）
    - `GrantedAccess`（實測值：`0x1fffff` — `PROCESS_ALL_ACCESS`，十六進位字串，XPath 要加引號 `'0x1fffff'`；注入工具常要求全權限以便 `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread`）
    - **`CallTrace`（實測完整值：`UNKNOWN(000001F3C35A0014)`）** —— 全字串就只有一個 `UNKNOWN(<十六進位記憶體位址>)`！正常行程呼叫 `OpenProcess` 的 `CallTrace` 會長得像本批檔 55 的 `C:\Windows\SYSTEM32\ntdll.dll+9f844|C:\Windows\System32\KERNELBASE.dll+...`（一串 `模組路徑+偏移` 以 `|` 分隔，且第一幀通常是 `ntdll.dll` 或 `win32u`/`kernelbase`）；而這裡**整個呼叫堆疊都解析不到任何模組**（連 `ntdll.dll` 都沒出現，說明可能直接以 `syscall` 指令從自訂配置的 shellcode 頁面發出，或堆疊已展開至非模組區域），是 Sysmon 原生欄位中最強的「反射式注入/Shellcode 執行」指標之一！
    - `RuleName`（實測值：`Evasion Suspicious NtOpenProcess Call` — 作者 config 自訂名稱）
    - `UtcTime`（`2020-06-30 20:50:25.539`）、`TimeCreated`（`2020-06-30T20:50:25.5467139Z` — `UtcTime` 與 `TimeCreated` 僅差 7 毫秒）
    - **本事件不包含的欄位（切勿編造）**：EID 10 欄位清單精確只有 `SourceImage`、`SourceProcessGUID`、`SourceProcessId`、`SourceThreadId`、`TargetImage`、`TargetProcessGUID`、`TargetProcessId`、`GrantedAccess`、`CallTrace`、`UtcTime`、`RuleName` 這 11 個 `<Data>`。**沒有 `Hashes`、沒有 `User`、沒有 `LogonId`、沒有 `IntegrityLevel`、沒有 `Image`、沒有 `ProcessGuid`/`ProcessId`**！
- **關鍵 XPath**：（均放在 `<Select Path="Microsoft-Windows-Sysmon/Operational">`）
  - Event ID `10`（廣義）：`*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and EventID=10]]`（Sysmon 10 只有在 config 設定 `<ProcessAccess>` 時才會記錄，若企業設定廣泛記錄所有行程存取則量非常大，廣義僅供層次對照）
  - Event ID `10`（欄位精準 — 精確比對本檔的 `CallTrace` 值；注意這只能抓這個特定記憶體位址 `000001F3C35A0014`，換一次執行位址就變了，適合鑑識查詢本樣本）：`*[System[EventID=10] and EventData[Data[@Name='CallTrace']='UNKNOWN(000001F3C35A0014)']]`
  - Event ID `10`（欄位精準 — 實戰可重用的跨執行環境原生欄位組合：鎖定 `SourceImage` 非系統路徑 + `GrantedAccess` 高權限，不依賴每次隨機變化的記憶體位址；同時用 `RuleName` 為輔）：`*[System[EventID=10] and EventData[(Data[@Name='SourceImage']='C:\Users\Public\za3bollo.exe' and Data[@Name='GrantedAccess']='0x1fffff') or Data[@Name='RuleName']='Evasion Suspicious NtOpenProcess Call']]`
  - Event ID `10`（欄位精準 — 鎖定特定目標 `notepad.exe` 被全權限開啟；`notepad.exe` 正常被開全權限的常見工具少，但在偵錯情境需留意）：`*[System[EventID=10] and EventData[(Data[@Name='TargetImage']='C:\Windows\system32\notepad.exe' or Data[@Name='TargetImage']='C:\Windows\System32\notepad.exe') and Data[@Name='GrantedAccess']='0x1fffff']]`
  - **SIEM 子字串補充（非事件檢視器語法，請勿貼進 `<Select>`）**：本技術**最具跨環境通用性的原生欄位條件其實是 `CallTrace` 包含子字串 `UNKNOWN(` 或 `CallTrace` 不以系統 DLL 模組為首幀**（因為 `UNKNOWN(` 後面的十六進位位址每次執行都隨 ASLR/記憶體配置改變，寫死完整 `UNKNOWN(000001F3C35A0014)` 只能查到這一次執行！）。**SIEM 中可用子字串關鍵字過濾** `CallTrace` 是否包含 `UNKNOWN(`，並與 `GrantedAccess` 高權限條件組合；事件檢視器不支援子字串函數，請用上方廣義 10 加 `SourceImage`/`GrantedAccess` 精確條件的 XPath。
- **輔助/背景節點**：本檔僅 1 筆 EID 10，無背景噪音。在一般環境中，合法的偵錯器（`devenv.exe` Visual Studio、`windbg.exe`）、安全軟體掃描引擎或系統管理工具（Process Hacker/System Informer）對 `notepad.exe` 開啟句柄也會產生 EID 10，但其 `CallTrace` 通常會由 `ntdll.dll` + 該工具自身模組構成；`CallTrace` 完全 `UNKNOWN`（無模組對應）的情況在正常軟體中極其罕見（JIT 編譯代碼如 .NET/Java/V8 可能產生部分非模組記憶體幀，但整串只有單一 `UNKNOWN` 且開 `0x1fffff` 全權限仍高度可疑），因此 `CallTrace` 的 `UNKNOWN(` 特徵在實戰中的訊噪比比 `TargetImage` 單獨比對還要好得多。
- **攻擊鏈關聯欄位**：
  - **跨 EID 10 與 EID 1/7 串聯的正確欄位名**（必須對準大寫 GUID）：
    - EID 10 的 `SourceProcessGUID`（`{747f3d96-a591-5efb-0000-00109fe4cc01}`）= 來源行程 `za3bollo.exe` 的 EID 1 `ProcessGuid`（**不是** `SourceProcessGuid` 小寫 d，也不是 `ProcessGuid`）。同時 `SourceProcessId` = `1972` 對應 EID 1 的 `ProcessId`。
    - EID 10 的 `TargetProcessGUID`（`{747f3d96-59bb-5efb-0000-0010d81b6400}`）= 目標行程 `notepad.exe` 的 EID 1 `ProcessGuid`（也對應後續 `notepad.exe` 若有 EID 7 載入事件時的 `ProcessGuid`）。`TargetProcessId` = `2996` 對應 EID 1 的 `ProcessId`。
  - **使用者與登入資訊缺口**：本事件沒有 `User` 或 `LogonId` 欄位，所以必須用 `SourceProcessGUID` 回查 `za3bollo.exe`（PID `1972`）在 `UtcTime` `20:50:25.539` **之前**的 Sysmon EID 1 記錄，才能拿到它的 `User`、`LogonId`、`IntegrityLevel`、`ParentImage`（父行程是誰？Word/瀏覽器/Office 巨集啟動的嗎？）與完整的啟動 `CommandLine`——這對區分「`za3bollo.exe` 是初始惡意執行檔本身」還是「`za3bollo.exe` 是被利用後注入的宿主」至關重要。
  - `SourceThreadId`（`7192`）可搭配 Sysmon EID 8（CreateRemoteThread，若有開啟）的 `NewThreadId` / `SourceProcessId` 檢查後續是否對 `notepad.exe`（`TargetProcessId` = `2996`）建立了遠端執行緒（本檔未含 EID 8，但時間上 EID 10 `OpenProcess` 後數毫秒內通常就會接著 `WriteProcessMemory`（Sysmon 10 會再產生多筆同 Source→Target 的記錄）與 EID 8 `CreateRemoteThread`）。
- **啟用條件與偵測備註**：
  - Sysmon 設定依賴（極重要）：**Sysmon EID 10（ProcessAccess）預設不安裝即全面開啟**！Sysmon 出廠預設配置會過濾掉絕大多數行程存取（避免 `csrss.exe` 等系統行程每秒開幾千次句柄把硬碟塞爆）。要能記錄到 `za3bollo.exe` → `notepad.exe` 這種非特定目標（`notepad.exe` 不是 lsass，很多企業 config 只 monitor `lsass.exe`！）的 EID 10，Sysmon config 的 `<ProcessAccess onmatch="...">` 必須足夠廣泛（例如僅排除白名單來源行程，而不是只 include `TargetImage` 為 lsass）。**這解釋了為什麼很多企業部署了 Sysmon 卻抓不到這類針對瀏覽器或 `notepad.exe` 的通用 Process Injection**——因為它們的 Sysmon config 只監控了 `lsass.exe` 的 ProcessAccess！
  - `RuleName` 僅為輔助：本筆 `RuleName` 是 `Evasion Suspicious NtOpenProcess Call`，在其他環境若使用 SwiftOnSecurity / Olaf Hartong (sysmon-modular) 等公開 config，這類規則的 `RuleName` 可能完全不同或為空 `''`——公開 config 間的規則命名習慣差異很大，**原生欄位 `CallTrace`、`GrantedAccess`、`SourceImage` 才是跨環境通用語言**。
  - `CallTrace` 的繞過與偽裝盲點：
    1. **攻擊者可以偽造/清理 `CallTrace`**：現代進階注入器（如自訂 shellcode loader）會透過手工整理堆疊（stack spoofing）、呼叫 `NtOpenProcess` 後經由合法模組中的 gadget 跳板（例如借用 `kernel32.dll` 或 `ntdll.dll` 內的指令位址作為第一層返回位址）讓 Sysmon 看到的 `CallTrace` 出現合法的 `ntdll.dll+xxxx` 模組幀（不完全顯示 `UNKNOWN`），這就是檔案 70 雖典型但非無敵的原因——部分進階樣本只會有一兩個模組偏移異常（例如偏移不在正常 `.text` 區段範圍或 `CallTrace` 以 `UNKNOWN` 與模組混雜）。
    2. **直接核心開句柄或既有句柄複製**：若攻擊者用 `DuplicateHandle` 複製已開啟的行程句柄（Sysmon EID 10 不一定對 DuplicateHandle 觸發，Sysmon 後期版本或特定驅動回呼才會抓）、或從核心驅動直接以 `KeStackAttachProcess` 附加到目標記憶體空間讀寫（繞過 `NtOpenProcess` 開句柄動作），則 EID 10 根本不會產生任何記錄。
    3. `GrantedAccess` 若攻擊者請求最小必要權限（例如只要 `0x001f0fff` 或 `0x1f3fff` 甚至只開 `PROCESS_VM_WRITE | PROCESS_VM_OPERATION` 的 `0x38`）而不是 `0x1fffff`，單純過濾 `GrantedAccess='0x1fffff'` 就會漏掉——所以 `GrantedAccess` 的權限位元組合分析（用 `band(GrantedAccess, ...)` 在 SIEM 做）應搭配 `CallTrace` 一起用，不宜死卡單一 `0x1fffff` 值。

---

## 本批次跨檔案關鍵節點總表

下表彙整本批次 18 個檔案中所有重要 `(Channel, Provider, Event ID)` 節點對應的關鍵 `<Data>`（或 `UserData`）欄位、對應攻擊手法（含檔名）與核心/背景分類。完整實測值請見上方逐檔章節。

| Channel | Provider（含 Guid / 特殊結構備註） | Event ID（Task / Level） | 關鍵 `<Data>` 欄位（含位置索引或 `UserData`）與代表實測值 | 對應攻擊手法（含檔名） | 核心訊號 / 背景輔助判定 |
| :--- | :--- | :---: | :--- | :--- | :--- |
| `Security` | `Microsoft-Windows-Eventlog`（`{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`） | `1102`（Task `104` / Level `4`） | **無 `EventData`**；`UserData/*/SubjectUserName`（`user01`、`Administrator`）、`SubjectDomainName`（`EXAMPLE`、`3B`）、`SubjectUserSid`、`SubjectLogonId`（`0x17dad`、`0x7b186`） | 清除安全稽核日誌（T1070.001）：`DE_1102_security_log_cleared.evtx`、`DE_suspicious_remote_eventlog_svc_access_5145.evtx` | **核心訊號（訊噪比極高，廣義 XPath 即可告警）**。注意 Provider 不是 Security-Auditing，欄位不在 `Data[@Name]` |
| `System` | `Microsoft-Windows-Eventlog`（`{fc65ddd8-d6ef-4962-83d5-6e5cfe9ce148}`） | `104`（Task `104` / Level `4`） | **無 `EventData`**；`UserData/*/Channel`（`System`）、`UserData/*/SubjectUserName`（`user01`）、`SubjectDomainName`（`EXAMPLE`）、`UserData/*/BackupPath`（空）；`System/Security` 的 `UserID` | 清除 System 事件日誌（T1070.001）：`DE_104_system_log_cleared.evtx` | **核心訊號（廣義 XPath 訊噪比很高；加 `Channel='System'` 更精準區分被清的通道）** |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `4663`（Task `12801` / Level `0`） | `ProcessName`（`C:\Windows\System32\svchost.exe`）、`ObjectName`（`\REGISTRY\MACHINE\SYSTEM\ControlSet001\Control\Lsa`、`...\FipsAlgorithmPolicy`）、`ObjectType`（`Key`）、`AccessMask`（`0x1`）、`ProcessId`（`0x5a8` hex） | 本檔與清 log 攻擊無關（`DE_1102_security_log_cleared.evtx` 中 110 筆） | **背景噪音（佔該檔 110/112 筆）**：LSA 登錄檔 SACL 稽核，切勿當成清 log 主訊號 |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `5156`（Task `12810` / Level `0`） | `Application`（`\device\harddiskvolume1\windows\system32\svchost.exe`）、`Protocol`（`17`）、`DestPort`（`547`）、`DestAddress`（`ff02::1:2`）、`ProcessID`（**大寫 D**，`812`） | 本檔 DHCPv6 網路流量（`DE_1102_security_log_cleared.evtx`） | **背景噪音**（DHCPv6 多播），僅供網路稽核類型完整性參考 |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`） | `1`（Task `1` / Level `4`，Version `5`） | `Image`（`C:\Windows\System32\WerFault.exe`）、`CommandLine`（`...\WerFault.exe -u -p 3004 -s 632`）、`ParentImage`（`...\svchost.exe`）、`ParentCommandLine`（`...svchost.exe -k LocalServiceNetworkRestricted -p -s EventLog`）、`ParentProcessId`（`3004`） | EventLog 服務崩潰觸發 WER（T1562.001）：`DE_EventLog_Service_Crashed.evtx` | **核心訊號（`WerFault` 父層為 EventLog 服務 svchost 時高價值；`ParentCommandLine` 各機略有不同）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | 同上，`CommandLine` = `C:\Windows\system32\WerFault.exe -u -p 5424 -s 4616`，`ParentProcessId` = `5424`，`ParentCommandLine` = `C:\Windows\System32\svchost.exe -k LocalServiceNetworkRestricted`（**無 `-s EventLog` 尾碼**） | 遠端命名管線攻擊令 EventLog 崩潰（T1562.001）：`DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | **核心訊號**（與檔 65 的 `Execution` PID 5424 直接對上；`-p` 後 PID 變動，勿寫死） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | `Image`（`...\reg.exe`）、`CommandLine`（`reg  add hklm\software\microsoft\windows\currentversion\policies\system /v EnableLUA /t REG_DWORD /d 0x0 /f`，雙空格）、`User`（`insecurebank\Administrator`）、`LogonId`（`0x585e6`） | 關閉 UAC 的 `reg.exe` 執行（T1548.002 / T1112）：`DE_UAC_Disabled_Sysmon_12_13.evtx` | **核心輔助訊號**（補上 EID 12/13 缺少的 `User`/`LogonId`；規則以 `TargetObject` 為主更穩） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | `Image`（`...\samir.exe`）、`CommandLine`（`".\samir.exe"`）、`ParentCommandLine`（`ProcessHerpaderping.exe  "...\iexplore.exe" .\samir.exe`）、`ParentProcessGuid` | Process Herpaderping 子行程建立（T1055.013）：`DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | **核心訊號**（`RuleName=''`；看父命令列宣稱的 IE 與實際 `Image` 不符） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | `Image`（`C:\Windows\System32\rundll32.exe`）、`CommandLine`（`rundll32 windowscoredeviceinfo.dll,CreateBackdoor`）、`ParentCommandLine`（`...svchost.exe -k netsvcs -p -s wuauserv`）、`ParentProcessId`（`1652`）、`User`（`NT AUTHORITY\SYSTEM`） | USO/wuauserv DLL 劫持後用 rundll32 執行後門匯出函式（T1218.011）：`Sysmon 7  Update Session Orchestrator Dll Hijack.evtx`（18 筆） | **核心訊號（18 筆 `RuleName` 全空！）**；相較之下 `usoclient` 是**輔助觸發**，`whoami`/`nc.exe`/`cmd.exe` 是**後滲透佐證** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | `Image`（`...\sc.exe`、`...\net.exe`）、`CommandLine`（`sc  stop CDPSvc`、`sc  query CDPSvc`、`net  start CDPSvc`）、`CommandLine`（`C:\Windows\system32\svchost.exe -k LocalService -p -s CDPSvc`）、`ProcessGuid` | CDPSvc 服務停止/重啟以觸發 DLL 劫持：`Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx` | `svchost ... -s CDPSvc` 是**核心橋樑節點**（與 EID 7 共用 `ProcessGuid`）；`sc`/`net` 是**核心觸發動作但 `RuleName` 不一致**（`net` 是空 `''`） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `1`（Version `5`） | `LogonUI.exe`（`ParentImage` = `winlogon.exe`）、`DllHost.exe /Processid:{...}`（`ParentCommandLine` 含 `-k DcomLaunch`）、`LocalBridge.exe`（OfficeHub） | 各檔中混入之系統正常行程（檔 56、63、69） | **背景噪音**（`DllHost` 的 `LogonId` `0x7b186` 可用作輔助時間線上下文，但不可單獨告警） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `6`（Task `6` / Level `4`，Version `3`） | `ImageLoaded`（`C:\Windows\System32\drivers\VBoxDrv.sys`）、`Signed`（`true`）、`Signature`（`innotek GmbH`）、`SignatureStatus`（`Valid`）。**注意無 `Image`/`ProcessId`/`ProcessGuid` 欄位** | BYOVD 載入有簽章的易受攻擊 VirtualBox 驅動（T1562.001）：`DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx` | **核心訊號**（必須看 `ImageLoaded` 或雜湊清單，絕不能因 `Signed='true'` 就放過；`RuleName=''`） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Task `7` / Level `4`，Version `3`） | `Image`（`lsass.exe`）與 `ImageLoaded`（`dbgcore.dll`、`dbghelp.dll`） | LSASS 記憶體轉儲副作用（T1003.001）：`DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | **情境性輔助/核心佐證**（與 `ppldump` EID 10 同窗口時為佐證；一般軟體載入即背景） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Version `3`） | `Image`（`...\samir.exe`）、`ImageLoaded`（**與 `Image` 相同路徑**）、`OriginalFileName`（`IEXPLORE.EXE`）、`Company`（`Microsoft Corporation`）、`Signed`（**`false`**）、`SignatureStatus`（`Unavailable`） | Process Herpaderping 主映像與版本資訊偽裝：`DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | **核心訊號**（偽冒微軟版本資源但無簽章 + `Image=ImageLoaded` 原生異常；`RuleName=''`） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Version `3`） | `Image`（`...\Furutaka.exe`）、`ImageLoaded`（`C:\Windows\System32\ntoskrnl.exe`） | TDL 在使用者空間映射核心映像以解析符號偏移（T1562.001）：`DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx` | **核心佐證訊號**（此處 `RuleName` 還拼錯成 `Supicious image loaded - ntoskrnl`，原生 `ImageLoaded` 才準） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Version `3`） | `Image`（`C:\Windows\System32\svchost.exe` 或 `C:\Windows\System32\rundll32.exe` — **都是系統合法 exe**）、`ImageLoaded`（`C:\Windows\System32\WindowsCoreDeviceInfo.dll`）、`Signed`（`false`）、`OriginalFileName`（`?`） | 幽靈 DLL 劫持載入（T1574.001 / T1574.002）：`Sysmon 7  Update Session Orchestrator Dll Hijack.evtx`（36 筆） | **核心訊號（最關鍵結構啟示：`Image` 是乾淨系統檔，必須檢查 `ImageLoaded` 與 `Signed`！）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Version `3`） | `Image`（`C:\Windows\System32\svchost.exe` PID 3896）、`ImageLoaded`（`C:\ProgramData\chocolatey\bin\cdpsgshims.dll` — **有 `g`**）、`Signed`（`false`）、`OriginalFileName`（`?`） | CDPSvc 從 Chocolatey bin 目錄劫持載入 DLL：`Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx` | **核心訊號（極精準；`ImageLoaded` 字串以 XML 為準，不要照檔名少打 `g`）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `7`（Version `3`） | `ImageLoaded`（`taskschd.dll`、`dbghelp.dll`、`dbgcore.dll`）、`Signed`（**`true`**）、`Image`（系統 svchost 或 WinSxS `TiWorker.exe`） | 檔 68 中被作者 config 貼上 `Persistence - Suspicious...` / `Possible Memdump` 標籤的系統 DLL | **背景噪音 / RuleName 誤報教材**（正版簽章 DLL，用 `RuleName` 告警必中地雷） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `10`（Task `10` / Level `4`，Version `3`） | `SourceImage`（`c:\Users\Public\BYOV\ZAM64\ppldump.exe`）、`TargetImage`（`...\lsass.exe`）、`GrantedAccess`（`0x1fffff`）、`CallTrace`（含 `ppldump.exe+...`）、**`SourceProcessGUID`/`TargetProcessGUID`** | `ppldump` 開啟 LSASS 記憶體轉儲（T1003.001）：`DE_BYOV_Zam64_CA_Memdump_sysmon_7_10.evtx` | **核心訊號（此筆 `RuleName=''`！）**。EID 10 無 `ProcessGuid`/`Hashes`，用 `SourceProcessGUID` 串聯 |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `10`（Version `3`） | `SourceImage`（`ProcessHerpaderping.exe`）、`TargetImage`（**`samir.exe` — 只有檔名無完整路徑**）、`GrantedAccess`（`0x1fffff`）、`CallTrace`（直接含 `ProcessHerpaderping.exe` 多幀） | Process Herpaderping 開啟子行程句柄：`DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | **核心訊號（`TargetImage` 無路徑是極罕見原生異常）**，`RuleName=''` |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `10`（Version `3`） | `SourceImage`（`C:\Users\Public\za3bollo.exe`）、`TargetImage`（`...\notepad.exe`）、`GrantedAccess`（`0x1fffff`）、`CallTrace`（**`UNKNOWN(000001F3C35A0014)`**）、`SourceThreadId`（`7192`） | 非模組記憶體（shellcode/反射式注入）呼叫 `NtOpenProcess`（T1055 / T1620 / T1106）：`Sysmon_10_Evasion_Suspicious_NtOpenProcess_CallTrace.evtx` | **核心訊號（`CallTrace` 含 `UNKNOWN(` 為跨環境強指標，但 `contains` 只能在 SIEM 用）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `11`（Task `11` / Level `4`，Version `2`） | `Image`（`...\ProcessHerpaderping.exe`）、`TargetFilename`（`...\samir.exe`）、`CreationUtcTime`（早於 `UtcTime` 約 2 分鐘） | Herpaderping 工具寫入/準備目標執行檔：`DE_ProcessHerpaderping_Sysmon_11_10_1_7.evtx` | **輔助佐證節點**（顯示檔案準備與 `CreationUtcTime` 時間差） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `11`（Version `2`） | `Image`（`c:\Users\Public\BYOV\TDL\Furutaka.exe` — `ProcessGuid` 同 EID 1）、`TargetFilename`（`C:\Windows\System32\drivers\VBoxDrv.sys`） | 載入器落地（drop）驅動檔案到 drivers 目錄：`DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx` | **核心輔助訊號**（用 `ProcessGuid` 把 drop 動作直接歸因到 `Furutaka.exe`） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `12`（Task `12` / Level `4`，Version `2`） | `EventType`（**`DeleteValue`** — 實測在 EID 12！）、`TargetObject`（`HKLM\System\CurrentControlSet\Control\SESSION MANAGER\Environment\__PSLockdownPolicy`）。**無 `Details` 欄位** | 刪除 `__PSLockdownPolicy` 解除 PowerShell CLM（T1562.001 / T1112）：`DE_Powershell_CLM_Disabled_Sysmon_12.evtx` | **核心訊號（原生 `TargetObject` 訊噪比極高；`Image` 恰好是 `powershell.exe`）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `12`（Version `2`） | `EventType`（`CreateKey`）、`TargetObject`（`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\policies\system`） | `reg.exe add` 開啟/建立上層機碼副產物：`DE_UAC_Disabled_Sysmon_12_13.evtx` | **輔助節點**（機碼原本就存在，真正寫值是 EID 13） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `13`（Task `13` / Level `4`，Version `2`） | `EventType`（`SetValue`）、`TargetObject`（`...\system\EnableLUA`）、`Details`（`DWORD (0x00000000)`）、`Image`（`C:\Windows\system32\reg.exe`） | 寫入 `EnableLUA=0` 關閉 UAC：`DE_UAC_Disabled_Sysmon_12_13.evtx` | **核心訊號（最有決定性；EID 12/13 `RuleName` 被標成 `T1088` 而 EID 1 標成 `T1112`）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `13`（Version `2`） | `Image`（`C:\Windows\system32\services.exe`，`ProcessGuid` **是 SCM 而非載入器**）、`TargetObject`（`...\Services\VBoxDrv\Start`、`ImagePath`）、`Details`（`DWORD (0x00000003)`、`\??\...VBoxDrv.sys`、`DWORD (0x00000004)`） | BYOVD 驅動服務註冊與事後設為 Disabled（4）清理：`DSE_bypass_BYOV_TDL_dummydriver_sysmon_6_7_13.evtx` | **核心訊號（尤其 `Start` 改為 `DWORD (0x00000004)` 的反向清理）**；**不可用 `ProcessGuid` 直接連載入器，要用時間窗串聯** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `17`（Task `17` / Level `4`，Version `1`） | `EventType`（`CreatePipe`）、`PipeName`（`\eventlog`）、`Image`（`C:\Windows\System32\svchost.exe` PID `6924`） | EventLog 服務恢復重啟後重建管線：`DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | **輔助恢復節點**（服務正常啟動也會建 `\eventlog`，單獨無法定罪） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `17`（Version `1`） | `Image`（**`C:\Windows\svchost.exe`** — 根目錄假 svchost）、`PipeName`（`\svchost`、`\svchost-MSEDGEWIN10-8116-stdin/stdout/stderr`） | 改名 PsExec 服務建立偽裝管線與 stdio 三連管（T1021.002 / T1569.002 / T1036）：`DE_renamed_psexec_service_sysmon_17_18.evtx` | **核心訊號（`Image` 路徑異常 + `PipeName` 三連管結構；`RuleName` 全 `''`）** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `18`（Task `18` / Level `4`，Version `1`） | `EventType`（`ConnectPipe`）、`PipeName`（`\eventlog`）、`Image`（**`System`**）、`ProcessId`（**`4`**） | 遠端透過 SMB 連接 `\eventlog` 管線攻擊（0.2 秒後 EventLog 崩潰）：`DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | **核心訊號（`System` PID 4 的管道連入通常代表遠端 SMB 管線存取）**；其 `RuleName` `PrivEsc - Rogue Spool named pipe` **標錯分類，不可依賴** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `18`（Version `1`） | `Image`（`C:\Windows\system32\PsExec.exe` PID `8116`）、`PipeName`（`...-stdin` 等）；對照組：`Image`（`System`）連 `\svchost` | 客戶端 PsExec 連接改名後的 stdio 管線：`DE_renamed_psexec_service_sysmon_17_18.evtx` | `PsExec.exe` 連線三連管是**核心訊號**；其中 `\lsass`（svchost）、`\wkssvc`/`\browser`（mmc.exe）3 筆是**背景噪音** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `3`（Task `3` / Level `4`，Version `5`） | `Image`（`rundll32.exe`）、`Initiated`（`false`）、`DestinationIp`（`127.0.0.1`）、`DestinationPort`（`1337`） | 被劫持後門監聽/接受連線：`Sysmon 7  Update Session Orchestrator Dll Hijack.evtx` | **核心佐證訊號**（注意 `UtcTime` 與 `TimeCreated` 差 7 秒；`ProcessId` 4848 與 EID 1 對應） |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `3`（Version `5`） | `Image`（`System` PID `4`）、`SourceIp`（`172.16.66.37`）、`SourcePort`（`50106`/`50107`）、`DestinationPort`（`445`）、`Initiated`（`false`）；對照 ADWS IPv6 loopback `389` | 遠端攻擊機入站 SMB 連線：`DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx` | `172.16.66.37:50106/50107` 2 筆是**核心佐證（與 Security `IpAddress`/`IpPort` 對上）**；ADWS `389` loopback 3 筆是**背景噪音** |
| `Microsoft-Windows-Sysmon/Operational` | `Microsoft-Windows-Sysmon`（`{5770385f-...}`） | `5`（Task `5` / Level `4`，Version `3`） | `Image`（`ppldump.exe`、`Furutaka.exe`、`nc.exe`、`OneDriveStandaloneUpdater.exe` 等） | 各攻擊工具快速退出結束記錄 | **輔助節點**（標示工具生命週期結束；`OneDriveStandaloneUpdater` 等屬**背景噪音**） |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `4720`（Task `13824` / Level `0`） | `TargetUserName`（`$`）、`SamAccountName`（`$`）、`PrimaryGroupId`（`513` 而非 `515`）、`NewUacValue`（`0x15` 非 `0x1000` 系列）、`TargetSid`（`...-107103`/`-107104`）、`SubjectUserName`（`01566S-WIN16-IR$`）、`UserAccountControl`（`%%2080...`） | 偽造機器帳戶/異常域帳戶建立（T1136.002）：`DE_Fake_ComputerAccount_4720.evtx` | **核心訊號**（需啟用稽核使用者帳戶管理；DC 預設開啟。用 `PrimaryGroupId` 與 `NewUacValue` 識破 `$` 偽裝） |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `4826`（Task `13573` / Level `0`） | `KernelDebug`（`%%1842` = ON）、`TestSigning`（`%%1842` = ON 僅 1 筆，`%%1843` = OFF 5 筆）、`DisableIntegrityChecks`（`%%1843` = OFF） | 透過 BCD 開啟核心偵錯與測試簽章弱化 DSE（T1562.001）：`DE_KernelDebug_and_TestSigning_ON_Security_4826.evtx` | **核心訊號（欄位精準版）**；**廣義 4826 訊噪比一般**（每次開機必記且不受稽核政策開關影響，預設就會記）。值必須比對 `%%1842`/`%%1843` |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `5145`（Task `12811` / Level `0`） | `ShareName`（**`\\*\IPC$`** — 2 反斜線+`*`+1 反斜線）、`RelativeTargetName`（**`eventlog`** — 無前導反斜線）、`ObjectType`（`File`）、`AccessMask`（`0x83`）、`IpAddress`（`172.16.66.37`）、`IpPort`（`50106`/`50107`）、`SubjectLogonId`（`0x1136e95`/`0x1137987`） | 可疑遠端 `eventlog` 命名管線存取（T1562.001 / T1021.002）：`DE_suspicious_remote_eventlog_svc_access_5145.evtx` | **核心訊號（欄位精準版高價值；廣義 5145 極吵）**。需開啟稽核檔案共用（工作站預設關）。遠端管理員開事件檢視器也可能合法存取此管道，結合 1102/崩潰/IP 更準 |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `4624`（Task `12544` / Level `0`） | `LogonType`（`3` 網路登入 vs `5` 背景服務登入）、`TargetLogonId`（**`0x1136e95`/`0x1137987`** — 對應後續 5145 的 `SubjectLogonId`）、`IpAddress`（`172.16.66.37`）、`IpPort`、`AuthenticationPackageName`（`NTLM`）、`LogonProcessName`（`'NtLmSsp '` 尾空格） | 攻擊者 NTLM Type 3 網路登入：`DE_suspicious_remote_eventlog_svc_access_5145.evtx` | 2 筆 Type 3 + 特定 IP 是**核心上下文節點**（廣義 4624 超吵）；1 筆 Type 5 `services.exe` 是**背景噪音**。需啟用稽核登入 |
| `Security` | `Microsoft-Windows-Security-Auditing`（`{54849625-5478-4994-a5ba-3e3b0328c30d}`） | `4776`（Task `14336` / Level `0`） | `TargetUserName`（`Administrator`）、`PackageName`（`MICROSOFT_AUTHENTICATION_PACKAGE_V1_0`）、`Status`（`0x0`）、`Workstation`（`''`） | NTLM 帳號密碼雜湊驗證：`DE_suspicious_remote_eventlog_svc_access_5145.evtx` | **輔助節點**（單純驗證成功背景也常見，需配合 4624 時間窗） |
| `System` | `Service Control Manager`（`{555908d1-a6d7-4695-8e1e-26931d2012f4}`，`Name` 含空格，`EventSourceName="Service Control Manager"`，EventID 有 `Qualifiers="16384"`） | `7036`（Task `0` / Level `4`，Version `0`） | 小寫 `param1`（`Windows Event Log`）、`param2`（本檔 EventLog 為 **`running`**，非 `stopped`）、`<Binary>`（**無 `@Name`**，hex 解碼 UTF-16LE 為 `EventLog/4`，`/4`=`running`，`/1`=`stopped`） | EventLog 服務狀態變更與崩潰後復原佐證：`DE_WinEventLogSvc_Crash_System_7036.evtx` | **`param1='Windows Event Log'` 是核心上下文佐證（廣義 7036 超吵）**。其餘 `wisvc`（唯一 `stopped` 是 `wisvc`！）、`WerSvc`、`TimeBrokerSvc`、`lmhosts` 屬**背景噪音**。`param1`/`param2` 有語系相依性 |
| `Application` | `MSSQLSERVER`（**無 Guid**，EventID 有 `Qualifiers="16384"`，**無 Version、無 Opcode 屬性**） | `15457`（Task `2` / Level `4`） | **3 個無名 `<Data>`**：`Data[1]`（`xp_cmdshell`、`show advanced options`）、`Data[2]`（**舊值**：`'0'`/`'1'`）、`Data[3]`（**新值**：啟用時為 `'1'`）；`<Binary>`（無 `@Name`，含長度前綴的 `MSEDGEWIN10` 與 `master` UTF-16LE hex） | 啟用 `xp_cmdshell` 執行系統命令後 0.17 秒內關回（T1059.003 / T1190 脈絡）：`DE_xp_cmdshell_enabled_MSSQL_EID_15457.evtx` | **`Data[1]='xp_cmdshell' and Data[3]='1'` 是核心訊號**（注意位置索引不是 `@Name`，`Data[2]` 是舊值）；`show advanced options` 是**輔助前置/清理步驟**；SQL Server 其他一般組態調整 15457 屬**背景噪音** |

---

### 給總章撰寫者的額外結構與陷阱提醒（跨本批 18 檔歸納）

1. **`EventData` 為 null 的三種主要情況與替代結構**：
   - 本批 `1102` 與 `104` 完全沒有 `<EventData>`，資料在 `<UserData><LogFileCleared>`（子元素無 `Name` 屬性，要用 `UserData/*/SubjectUserName` 或 `UserData/LogFileCleared/SubjectUserName` 這種元素路徑，用 `Data[@Name=...]` 保證查不到）。
   - `7036` 與 `15457` 雖然有 `<EventData>`，但 `15457` 的 `<Data>` **沒有 `Name` 屬性**（要寫 `Data[1]`/`Data[2]`/`Data[3]` 位置索引），`7036` 的 `<Binary>` 也是獨立元素 `<Binary>` 而非 `<Data Name="Binary">`。
2. **跨欄位命名一致性雷區**：
   - 管道名：Security `5145` 的 `RelativeTargetName` 是 `eventlog`（**無前導反斜線**），Sysmon `17/18` 的 `PipeName` 是 `\eventlog`（**有前導反斜線**），而 `ShareName` 是 `\\*\IPC$`（**2 個前導反斜線 + `*` + 1 個反斜線**）。
   - 登入工作階段 ID：Security `4624` 產生的新工作階段存在 `TargetLogonId`（如 `0x1136e95`），而在後續 `5145`/`4663` 中引用同一工作階段時改放在 `SubjectLogonId`；`1102` 則放在 `UserData` 的 `SubjectLogonId`（十六進位字串 `'0x7b186'`）。Sysmon EID 1 的 `LogonId` 與 Security `4624` 的 `TargetLogonId` 格式相同（`'0x97734'`），可直接相等串聯。
   - `ProcessID` vs `ProcessId`：Security `5156` 用 `ProcessID`（十進位），其他多數 Security 用 `ProcessId`（十六進位如 `'0x5a8'`），Sysmon 用 `ProcessId`（十進位如 `'3896'`），而 `<Execution ProcessID="...">` 是記錄事件服務的 PID。
   - Sysmon `GUID` 大小寫：EID 1/7/11/12/13/17/18 用 `ProcessGuid`（混合大小寫 `Guid`），EID 10 用 `SourceProcessGUID` / `TargetProcessGUID`（**全大寫 `GUID`**）。
3. **SIEM 關聯時的時間與識別碼可靠性**：
   - Sysmon `UtcTime` 與 `TimeCreated` 在系統忙碌時可差到 **7 秒以上**（檔 68 實測 `05:00:33.272` vs `05:00:40.502Z`），且部分系統有時區或時鐘偏移（檔 56 一筆 LogonUI 的 `UtcTime` 比 `TimeCreated` 晚約 9 小時）。
   - EVTX 檔案內的記錄順序**不保證依時間排序**（檔 58 實測 RID 382006 排在最前，時間卻比後面多筆晚數小時）。
   - 短生命週期行程的 `ProcessGuid` 可能變成全零 `{00000000-0000-0000-0000-000000000000}`（檔 68 的 `rundll32` PID 7420），做 `ProcessGuid` Join 時必須過濾全零值。
   - 透過 SCM 間接產生的登錄檔修改（`CreateService` / 驅動載入）在 Sysmon EID 12/13 中的 `ProcessGuid` 是 **`services.exe`** 而非發起工具（檔 67 的 `Furutaka.exe`），必須靠時間窗與物件路徑而非行程 GUID 串聯。
5. **供總章精確引用的跨檔案證據鏈完整相對路徑對照（`parsed/manifest.json` `rel_path` 與 `batch_manifest.json` `files` 完全一致）**：
   - 同一台 DC `01566s-win16-ir.threebeesco.com` 的 EventLog 清除與遠端崩潰鏈：
     - `idx=65`（1102 `0x7b186`、4624 `0x1136e95`/`0x1137987`、5145 `\\*\IPC$` `eventlog`）：`Defense Evasion/DE_suspicious_remote_eventlog_svc_access_5145.evtx`
     - `idx=63`（EID 18 ConnectPipe `\eventlog` System PID 4、EID 3 `172.16.66.37:50106/50107`→`445`、WerFault `-p 5424`、EID 17 重建 `\eventlog`）：`Defense Evasion/DE_remote_eventlog_svc_crash_byt3bl33d3r_sysmon_17_1_3.evtx`
     - `idx=62`（SCM 7036 `Windows Event Log` `param2`=`running`、`<Binary>`=`EventLog/4`）：`Defense Evasion/DE_WinEventLogSvc_Crash_System_7036.evtx`
   - 本機連續清除兩種日誌鏈（同一台 `PC01.example.corp`、同一 SID `...-1106` / `user01`）：
     - `idx=53`（23:34:25 System `104` 清除）：`Defense Evasion/DE_104_system_log_cleared.evtx`
     - `idx=54`（23:35:07 Security `1102` 清除 `SubjectLogonId=0x17dad`）：`Defense Evasion/DE_1102_security_log_cleared.evtx`
   - EventLog 崩潰的 Sysmon WerFault 側錄與後門 DLL 劫持對照：
     - `idx=56`（EventLog 服務 svchost 崩潰觸發 WerFault）：`Defense Evasion/DE_EventLog_Service_Crashed.evtx`
     - `idx=68`（USO/wuauserv `WindowsCoreDeviceInfo.dll` DLL 劫持 + rundll32 後門）：`Defense Evasion/Sysmon 7  Update Session Orchestrator Dll Hijack.evtx`（注意 `7` 後雙空格）
     - `idx=69`（CDPSvc `cdpsgshims.dll` PATH 劫持）：`Defense Evasion/Sysmon 7 dllhijack_cdpsshims_CDPSvc.evtx`
6. **`RuleName` 與作者實驗室環境的 5 大陷阱**（總章可直接引用為「Sysmon 偵測誤區」案例）：
   - 核心訊號 `RuleName` 為空字串 `''`（檔 55 的 EID 10、檔 60 全部 4 筆、檔 64 全部 11 筆、檔 68 的 18 筆 `rundll32` 後門、檔 67 的 EID 6/13）。
   - `RuleName` 是 `'-'` 連字號（檔 56、63 的 `WerFault.exe`）或完全不存在。
   - 標籤內容與實際事件不符（檔 63 把 `\eventlog` 管線標成 `PrivEsc - Rogue Spool named pipe`）。
   - 作者自訂規則對正常簽章系統檔產生標籤（檔 68 把微軟簽章 `taskschd.dll` 標成 Persistence 可疑載入、`TiWorker.exe` 載入的 `dbghelp.dll`/`dbgcore.dll` 標成 Possible Memdump）。
   - 拼字錯誤、舊版 ATT&CK 編號與跨事件標籤分裂（檔 67 `Supicious` 少一個 s；檔 61 同一動作 EID 1 標 `T1112`、EID 12/13 標舊編號 `T1088`）。
   - 結論：**一切偵測規則以原生欄位（`Image`、`TargetImage`、`CommandLine`、`TargetObject`、`Details`、`PipeName`、`GrantedAccess`、`CallTrace`、`Signed`、`SignatureStatus`、`PrimaryGroupId` 等）為骨幹，`RuleName` 只在特定已盤點環境作為補充**。
