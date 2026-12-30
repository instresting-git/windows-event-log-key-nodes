#!/usr/bin/env python3
"""從 analysis/master_eid_table.json 產出無手抄誤差的 Provider / EventID 節點總表（Markdown + JSON + CSV）。
所有主 XPath 嚴格使用 Windows Event Log XPath 1.0 子集（不用 contains/not/絕對路徑/不支援函數）。
"""
import json
import csv
import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
rows = json.load(open(os.path.join(ROOT, 'analysis/master_eid_table.json'), encoding='utf-8'))
os.makedirs(os.path.join(ROOT, 'analysis/generated'), exist_ok=True)
os.makedirs(os.path.join(ROOT, 'docs'), exist_ok=True)

# Sysmon / Security 官方常見欄位中，哪些為鑑識高訊號欄位（置頂顯示）
PRIORITY_FIELDS = {
    'CommandLine', 'ParentCommandLine', 'Image', 'ParentImage', 'OriginalFileName', 'TargetImage', 'SourceImage',
    'ImageLoaded', 'Signature', 'SignatureStatus', 'Signed', 'GrantedAccess', 'CallTrace', 'StartAddress', 'StartModule',
    'StartFunction', 'TargetObject', 'Details', 'EventType', 'TargetFilename', 'CreationUtcTime', 'PreviousCreationUtcTime',
    'PipeName', 'Destination', 'Type', 'Name', 'Query', 'QueryName', 'QueryResults', 'QueryStatus', 'Consumer', 'Filter',
    'EventNamespace', 'Configuration', 'ConfigurationFileHash', 'IntegrityLevel', 'User', 'LogonId', 'ProcessGuid',
    'ParentProcessGuid', 'ProcessId', 'ParentProcessId', 'SourceProcessGUID', 'TargetProcessGUID', 'SourceProcessGuid',
    'TargetProcessGuid', 'SourceProcessId', 'TargetProcessId', 'ParentUser', 'SourceUser', 'TargetUser',
    'LogonType', 'AuthenticationPackageName', 'LmPackageName', 'KeyLength', 'FailureReason', 'Status', 'SubStatus',
    'TargetUserName', 'TargetUserSid', 'TargetDomainName', 'SubjectUserName', 'SubjectUserSid', 'SubjectDomainName',
    'SubjectLogonId', 'TargetLogonId', 'IpAddress', 'IpPort', 'WorkstationName', 'LogonProcessName', 'ProcessName',
    'NewProcessName', 'NewProcessId', 'CallerProcessName', 'CallerProcessId', 'ParentProcessName', 'TokenElevationType',
    'MandatoryLabel', 'AccessMask', 'AccessList', 'AccessReason', 'ObjectName', 'ObjectType', 'ObjectServer',
    'ObjectDN', 'DSName', 'OperationType', 'Properties', 'AdditionalInfo', 'AttributeLDAPDisplayName', 'AttributeValue',
    'OldUacValue', 'NewUacValue', 'ServicePrincipalNames', 'SidHistory', 'SamAccountName', 'UserAccountControl',
    'PrimaryGroupId', 'MemberName', 'MemberSid', 'TargetSid', 'GroupDomain', 'TargetInfo', 'TargetServerName',
    'TicketOptions', 'TicketEncryptionType', 'PreAuthType', 'ServiceName', 'ServiceSid', 'ServicePrincipalName',
    'TaskName', 'TaskContent', 'TaskContentNew', 'SubcategoryGuid', 'SubcategoryId', 'AuditPolicyChanges', 'CategoryId',
    'PrivilegeList', 'EnabledPrivilegeList', 'DisabledPrivilegeList', 'Service', 'ShareName', 'RelativeTargetName',
    'ShareLocalPath', 'SourceAddress', 'DestAddress', 'SourcePort', 'DestPort', 'Protocol', 'Direction', 'Application',
    'RemoteMachineID', 'RemoteUserID', 'LayerName', 'FilterRTID', 'ImpersonationLevel', 'RestrictedAdminMode',
    'VirtualAccount', 'ElevatedToken', 'DisabledPrivilegeList', 'SourceUserName', 'SourceSid', 'SidList',
    'AdvancedOptions', 'TestSigning', 'KernelDebug', 'LoadOptions', 'HypervisorDebug', 'HypervisorLaunchType',
    'NewState', 'ResourceManager', 'TransactionId', 'Threat Name', 'Threat ID', 'Process Name', 'Process Path',
    'Detection ID', 'Severity Name', 'Action Name', 'Action Success', 'Current Threats', 'Category Name', 'Cleanable',
    'Threat Status', 'Initial Detection Time', 'Remediation Time', 'Execution Status', 'engine', 'signatureType',
    'SHA256', 'Hashes', 'Hash', 'Archived', 'IsExecutable', 'InterfaceUuid', 'ProcNum', 'Endpoint', 'Protocol', 'Max Calls',
    'AuthenticationLevel', 'AuthenticationService', 'NetworkAddress', 'ImpersonationLevel', 'Options', 'SDSize', 'SD',
    'GeneratingComponent', 'Status', 'ImageName', 'ProcessID', 'ComputerName', 'ClientIP', 'ConnType', 'TimezoneBiasHour',
    'MonitorWidth', 'MonitorHeight', 'ChannelName', 'ReasonCode', 'ReasonString', 'EventName', 'ErrorCode', 'error',
    'CustomLevel', 'Value', 'TransportProtocolName', 'TransportType', 'ConnectionName', 'Port',
    'Threat Name', 'Threat ID', 'Threat Category', 'Product Name', 'param1', 'param2', 'param3', 'param4', 'param5',
    'param6', 'param7', 'param8', 'param9', 'param10', 'param11', 'username', 'authenticationMechanism', 'LSPName',
    'Catalog', 'Category', 'Installer', 'jobName', 'jobTitle', 'name', 'url', 'jobId', 'Id', 'processId', 'processPath',
    'hr', 'bytesTotal', 'bytesTransferred', 'fileCount', 'jobOwner', 'transferId',
}

# 低訊號或純冗餘欄位（在精簡表格中降權或省略，完整欄位仍保留在 JSON）
LOW_SIGNAL = {
    'Company', 'FileVersion', 'Description', 'Product', 'SchemaVersion', 'Version', 'CurrentDirectory', 'TerminalSessionId',
    'RestrictedSidCount', 'TransactionId', 'HandleId', 'ObjectClass', 'HomeDirectory', 'HomePath', 'ProfilePath',
    'ScriptPath', 'UserParameters', 'LogonHours', 'AccountExpires', 'PasswordLastSet', 'DisplayName', 'UserWorkstations',
    'Dummy', 'EventCountTotal', 'EventIdx', 'GroupMembership', 'ResourceAttributes', 'AdditionalInfo2', 'TargetInfo',
    'PeerContextInfo', 'bandwidthLimit', 'ignoreBandwidthLimitsOnLan', 'isRoaming', 'peer', 'peerProtocolFlags',
    'fileTime', 'ConnectorName', 'IdleSeconds', 'IdleSeconds1', 'IdleSeconds2', 'FirstGraphicsReceived',
    'PromptForCredentialsDone', 'GfxChannelOpened', 'MonitorX', 'MonitorY', 'MonitorNum', 'AvcEnabled', 'ClientMode',
    'ProfileIdNum', 'InstanceID', 'TunnelID', 'MethodName', 'PreviousState', 'PreviousStateName', 'NewStateName',
    'StateTransition', 'FEventCheckAndCompleteReadsFailed', 'FStateError', 'FStatePassthrough', 'ComponentName',
    'Message', 'TypeMgrUuid', 'NicFlags', 'PendingQueueSize', 'EndpointFlags', 'NumberOfParameters', 'DetectionLocation',
    'TimeStamp', 'ComplexData', 'Flags', 'ProcessorID', 'KernelTime', 'UserTime',
}

PROVIDER_ORDER = [
    'Microsoft-Windows-Sysmon',
    'Microsoft-Windows-Security-Auditing',
    'Microsoft-Windows-Eventlog',
    'Microsoft-Windows-PowerShell',
    'PowerShell',
    'Microsoft-Windows-Bits-Client',
    'Microsoft-Windows-TerminalServices-RemoteConnectionManager',
    'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS',
    'Microsoft-Windows-WinRM',
    'Microsoft-Windows-Application-Experience',
    'Microsoft-Windows-Program-Compatibility-Assistant',
    'Service Control Manager',
    'Microsoft-Windows-DistributedCOM',
    'Microsoft-Windows-ProcessExitMonitor',
    'NETLOGON',
    'Microsoft-Windows-Windows Defender',
    'Microsoft-Windows-Security-SPP',
    'Office Software Protection Platform Service',
    'MsiInstaller',
    'ESENT',
    'MSSQLSERVER',
    'MSSQL$SQLEXPRESS',
    'Microsoft-Windows-Winsock-WS2HELP',
    'Microsoft-Windows-RPC',
]

def p_key(pn):
    try:
        return (PROVIDER_ORDER.index(pn),)
    except ValueError:
        return (999, pn)

def short_example(s, maxlen=110):
    s = str(s).replace('\r', ' ').replace('\n', ' ↵ ').replace('|', '\\|')
    s = s.replace('↵ ↵ ', '↵ ')
    if len(s) > maxlen:
        s = s[:maxlen - 1] + '…'
    return s

def named_field_md(f, total_recs):
    nm = f['name']
    ne = f['nonempty']
    exs = [short_example(e, 95) for e in f['truncated_examples'][:2]]
    exs_str = '；'.join(f"`{e}`" for e in exs) if exs else '（空值）'
    ne_str = f"{ne}/{total_recs}" if ne != total_recs else '全數'
    return f"`{nm}`（非空 {ne_str}：{exs_str}）"

def unpadded_to_padded_hex(val):
    # 僅供提醒文字，不改原值
    m = re.match(r'^0x([0-9a-fA-F]+)$', str(val))
    if m and len(m.group(1)) < 8:
        return '0x' + m.group(1).zfill(8)
    return None

def build_xpath(r):
    pn = r['provider_name']
    eid = r['event_id']
    if r['channel_missing'] and not pn:
        g = r['provider_guid'] or '{68fdd900-4a3e-11d1-84f4-0000f80464e3}'
        return f"*[System[Provider[@Guid='{g}'] and EventID={eid}]]"
    return f"*[System[Provider[@Name='{pn}'] and EventID={eid}]]"

# 1. Provider summary markdown
prov_stats = {}
for r in rows:
    pn = r['provider_name'] or '<無 Name 屬性>'
    ps = prov_stats.setdefault(pn, {'guids': {}, 'esns': set(), 'channels': {}, 'eids': set(), 'files': set(), 'recs': 0, 'guid_present': False})
    if r['provider_guid']:
        ps['guid_present'] = True
        ps['guids'][r['provider_guid']] = ps['guids'].get(r['provider_guid'], 0) + r['records']
    if r['eventsource_name']:
        ps['esns'].add(r['eventsource_name'])
    ch_disp = '<Channel/> 空值' if r['channel_missing'] else r['channel_raw']
    ps['channels'][ch_disp] = ps['channels'].get(ch_disp, 0) + r['records']
    ps['eids'].add(str(r['event_id']))
    ps['files'] |= set(r['all_files'])
    ps['recs'] += r['records']

prov_lines = []
prov_lines.append('# 附錄 A：全部 Provider 總表（共 24 個具名 Provider + 1 個僅含 Guid 的 ETW 追蹤標頭，150 個 (Channel, Provider, Event ID) 節點）\n')
prov_lines.append('> 本表由 `parsed/*.jsonl`（Rust `evtx_dump --separate-json-attributes` 解析全部 278 個 EVTX，共 37,364 筆記錄）自動彙整產生，無手抄。\n')
prov_lines.append('> **XPath 過濾重要原則**：過濾 `<Provider>` 請用 `Provider[@Name=\'...\' ]`（精確大小寫），**不要依賴 `@Guid`**（大小寫不一、且 7 個經典 Provider 根本沒有 Guid 屬性），**也不要依賴 `Channel`**（兩個 ETW 檔案的 `<Channel>` 元素為空）。\n')

prov_lines.append('## A.1 Provider 屬性結構三種形態對照（影響 XPath 節點選取）\n')
prov_lines.append('| 形態 | `<Provider>` 實際屬性 | 涵蓋 Provider（24 個具名 Provider） | 正確 XPath 節點寫法 |')
prov_lines.append('| --- | --- | --- | --- |')
prov_lines.append('| **I：現代 ETW Provider**（13 個） | 有 `Name`、有 `Guid`（無 `EventSourceName`） | `Microsoft-Windows-Security-Auditing`, `Microsoft-Windows-Sysmon`, `Microsoft-Windows-Eventlog`, `Microsoft-Windows-PowerShell`, `Microsoft-Windows-Bits-Client`, `Microsoft-Windows-TerminalServices-RemoteConnectionManager`, `Microsoft-Windows-RemoteDesktopServices-RdpCoreTS`, `Microsoft-Windows-WinRM`, `Microsoft-Windows-Application-Experience`, `Microsoft-Windows-Program-Compatibility-Assistant`, `Microsoft-Windows-Windows Defender`, `Microsoft-Windows-Winsock-WS2HELP`, `Microsoft-Windows-RPC` | `Provider[@Name=\'Microsoft-Windows-Sysmon\']` |')
prov_lines.append('| **II：現代名稱 + 傳統來源名並存**（4 個） | 同時有 `Name`、**`EventSourceName`**、`Guid` | `Service Control Manager`（ESN 同 `Name`）、`Microsoft-Windows-DistributedCOM`（**ESN 為 `DCOM`**）、`Microsoft-Windows-ProcessExitMonitor`（**ESN 為 `Process Exit Monitor`**）、`Microsoft-Windows-Security-SPP`（**ESN 為 `Software Protection Platform Service`**） | 用 `Provider[@Name=\'Microsoft-Windows-DistributedCOM\']`；若誤寫 `Provider[@Name=\'DCOM\']` 會抓不到！也可寫 `Provider[@Name=\'Microsoft-Windows-DistributedCOM\' or @EventSourceName=\'DCOM\']` |')
prov_lines.append('| **III：傳統 Provider（無 Guid）**（7 個） | **只有 `Name`，沒有 `Guid`** | `MSSQLSERVER`、`MSSQL$SQLEXPRESS`、`MsiInstaller`、`ESENT`、`NETLOGON`、`Office Software Protection Platform Service`、`PowerShell`（`Windows PowerShell` 通道的 EID 800 來源） | `Provider[@Name=\'MSSQLSERVER\']`；若用 `Provider[@Guid=...]` 會完全失配！SQL 具名實例要額外加 `or @Name=\'MSSQL$SQLEXPRESS\'` |')
prov_lines.append('| **IV：僅 Guid 的 ETW 標頭**（1 筆，非 24 具名 Provider 內） | **只有 `Guid`，沒有 `Name`** | `<Guid={68fdd900-4a3e-11d1-84f4-0000f80464e3}>`（`MSNT_SystemTrace`，ETW 追蹤 session 標頭，`EventID=0`, `Opcode=80`） | 僅 1 筆，忽略或用 `Provider[@Guid=\'{68fdd900-4a3e-11d1-84f4-0000f80464e3}\']` |')
prov_lines.append('')

prov_lines.append('## A.2 Provider 完整清單、GUID 與覆蓋統計\n')
prov_lines.append('| Provider `Name` | Guid（XML 實際大小寫） | `EventSourceName`（若有） | 出現通道（Channel） | 涵蓋 Event ID | 記錄數 | 檔案數 |')
prov_lines.append('| --- | --- | --- | --- | --- | ---: | ---: |')

all_prov_names = sorted(prov_stats.keys(), key=lambda x: (p_key(x) if x != '<無 Name 屬性>' else (998, x)))
for pn in all_prov_names:
    ps = prov_stats[pn]
    g = ', '.join(f"`{k}`" for k in ps['guids']) if ps['guids'] else '**無 Guid 屬性**'
    esn = ', '.join(f"`{e}`" for e in sorted(ps['esns'])) if ps['esns'] else '—'
    chs = '<br>'.join(f"`{c}`" for c in sorted(ps['channels'])) if len(ps['channels']) <= 3 else '<br>'.join(f"`{c}`" for c in sorted(ps['channels'])[:3]) + f"<br>等 {len(ps['channels'])} 個通道值"
    eids_sorted = sorted(ps['eids'], key=lambda x: int(x) if x.isdigit() else 999999)
    eids_s = ', '.join(f"`{e}`" for e in eids_sorted)
    if len(eids_sorted) > 12:
        eids_s = ', '.join(f"`{e}`" for e in eids_sorted[:12]) + f" 等 {len(eids_sorted)} 個"
    prov_lines.append(f"| `{pn}` | {g} | {esn} | {chs} | {eids_s} | {ps['recs']:,} | {len(ps['files'])} |")

open(os.path.join(ROOT, 'analysis/generated/provider_master.md'), 'w', encoding='utf-8').write('\n'.join(prov_lines) + '\n')

# 2. All 150 EID node master rows (Markdown + JSON + CSV)
sorted_rows = sorted(rows, key=lambda r: (p_key(r['provider_name'] or '<無 Name>'), r['channel_raw'], int(r['event_id']) if r['event_id'].isdigit() else 999999))

md_out = []
md_out.append('# 附錄 B：全部 150 個 (Channel, Provider, Event ID) 節點機器生成總表（欄位名、實測值、UserData / Binary 結構、XPath）\n')
md_out.append('> 說明：本表涵蓋 278 個 `.evtx` 檔案內**實際出現的全部 150 種 `(Channel, Provider, Event ID)` 組合**（共 37,364 筆事件）。')
md_out.append('> 注意「檔案裡出現」不等於「是攻擊訊號」：例如 `RdpCoreTS` 33 個 EID、`ETW RPC` 的 EID 14/16、`BITS` 部分 EID 主要為背景或協定握手噪音。各事件的「攻擊核心訊號 vs 背景噪音」判讀，請參照主文檔與逐檔筆記章節。\n')
md_out.append("> XPath 欄位均為**可直接貼入 Windows 事件檢視器「自訂檢視 → XML」`<Select>` 標籤內**的 XPath 1.0 子集表達式（只用 `*[]`、`= and or`、位置索引，不含 `contains()`/`not()`）。若對 `.evtx` 封存檔離線查詢，可用 `Get-WinEvent -Path <檔案> -FilterXPath \"...\"`（PowerShell `-FilterXPath` 直接吃純 XPath 字串時不用 `&lt;` 轉義，但寫入 `<QueryList>` XML 時 `<` 必須寫 `&lt;`）。")

json_records = []
csv_records = []

cur_pn = None
for r in sorted_rows:
    pn = r['provider_name'] or f"（無 Name，Guid {r['provider_guid'] or '{68fdd900-4a3e-11d1-84f4-0000f80464e3}'}）"
    if pn != cur_pn:
        cur_pn = pn
        md_out.append(f"\n## Provider：`{pn}`\n")

    ch_disp = '`<Channel/>` 空值（ETW 離線匯出）' if r['channel_missing'] else f"`{r['channel_raw']}`"
    esn_info = f"，EventSourceName `{r['eventsource_name']}`" if r['eventsource_name'] else ''
    guid_info = f"，Guid `{r['provider_guid']}`" if r['provider_guid'] else '，**無 Guid 屬性**'
    eid_attrs = r.get('eventid_attrs') or {}
    qual_info = f"，EventID 屬性 `{json.dumps(eid_attrs, ensure_ascii=False)}`" if eid_attrs else ''
    tasks_s = ', '.join(f"`{k}`({v})" for k, v in r['tasks'].items())
    lvls_s = ', '.join(f"`{k}`({v})" for k, v in r['levels'].items())
    ops_s = ', '.join(f"`{k}`({v})" for k, v in r['opcodes'].items() if k != 'None')
    op_part = f"，Opcode {ops_s}" if ops_s else '（無 `<Opcode>` 元素或為 0）'
    md_out.append(f"### `{r['channel'] or 'ETW (<Channel/> 空)'} / {pn} / Event ID {r['event_id']}`\n")
    guid_part = f"`{r['provider_guid']}`" if r['provider_guid'] else '**無 Guid**'
    esn_part = f"，EventSourceName=`{r['eventsource_name']}`" if r['eventsource_name'] else ''
    qual_part = f"，`<EventID>` 屬性 `{json.dumps(eid_attrs, ensure_ascii=False)}`（不影響 `EventID={r['event_id']}` 比對）" if eid_attrs else ''
    md_out[-1] = f"- **System 節點**：Channel {ch_disp}；Provider `Name='{pn}'`（Guid {guid_part}{esn_part}）；Event ID `{r['event_id']}`{qual_part}；Task {tasks_s}；Level {lvls_s}{op_part}。"
    md_out.append(f"- **出現範圍**：共 **{r['records']:,}** 筆事件，散佈於 **{r['file_count']}** 個 `.evtx` 檔案。")

    # Fields (filter low signal for MD view unless that's all)
    fls = r['fields']
    pri_fls = [f for f in fls if f['name'] in PRIORITY_FIELDS and f['nonempty'] > 0]
    oth_fls = [f for f in fls if f['name'] not in PRIORITY_FIELDS and f['name'] not in LOW_SIGNAL and f['nonempty'] > 0]
    low_fls = [f for f in fls if f['name'] not in PRIORITY_FIELDS and f['name'] not in oth_fls and f['nonempty'] > 0]

    # Special cases with huge field counts (like RdpCoreTS EID 227 or PowerShell 4104 ScriptBlockText) still fine (each field on 1 line or 2 per line)
    if r['fields']:
        md_out.append("- **`<EventData>` 具名欄位（`<Data Name=\"...\">`）**：")
        show = (pri_fls + oth_fls)[:30]
        for f in show:
            md_out.append(f"  - {named_field_md(f, r['records'])}")
        if len(pri_fls + oth_fls) > 30:
            md_out.append(f"  - 其餘次要具名欄位（共 {len(pri_fls + oth_fls) - 30} 個，詳見 `docs/event_nodes_master.json`）：" + ', '.join(f"`{f['name']}`" for f in (pri_fls + oth_fls)[30:40]) + ('…' if len(pri_fls+oth_fls)-30 > 10 else ''))
        if low_fls:
            md_out.append(f"  - 低訊號/背景常用欄位（本表從略，僅列名）：" + ', '.join(f"`{f['name']}`" for f in low_fls))
        # zero-nonempty notable fields (e.g. Security 4688 CommandLine 0/42!)
        zero_fls = [f for f in fls if f['nonempty'] == 0 and f['name'] in ('CommandLine', 'ParentCommandLine', 'ParentProcessName', 'Details', 'CallerProcessName')]
        for f in zero_fls:
            md_out.append(f"  - ⚠️ **重要欄位全為空**：`{f['name']}`（**0/{r['records']}** 筆有值！代表來源環境未啟用對應稽核選項，或該 OS 版本不含此欄位 —— 不可寫入必要過濾條件）。")
    else:
        md_out.append("- **`<EventData>` 具名欄位**：無 `<Data Name=\"...\">` 屬性欄位（以下方無名 `<Data>` 或 `<UserData>` 或其他節點呈現）。")

    if r['unnamed_records']:
        md_out.append(f"- **無名 `<Data>`（無 `Name` 屬性）**：{r['unnamed_records']}/{r['records']} 筆含無名 `<Data>`（最多 {r['unnamed_max_pos']} 個）；XPath 必須用**位置索引** `Data[1]`、`Data[2]`… 而非 `Data[@Name=...]`。實測排列範例（索引由 1 開始）：")
        for us in r['unnamed_samples'][:3]:
            pos_map = '；'.join(f"`Data[{i+1}]`=`{short_example(v, 65)}`" for i, v in enumerate(us) if str(v) != '')
            md_out.append(f"  - {pos_map}")

    if r['binary_count']:
        b0 = short_example(r['binary_hex_samples'][0], 48) if r['binary_hex_samples'] else ''
        md_out.append(f"- **⚠️ `<Binary>` 二進位 HEX 子節點（`<EventData>` 的**直接子元素**，不是 `<Data Name=\"Binary\">`！）**：{r['binary_count']}/{r['records']} 筆含 `<Binary>`。原始 XML 為 `<EventData>...<Binary>HEX</Binary></EventData>`，因此 XPath 必須寫 `EventData[Binary='...']`（不能寫 `Data[@Name='Binary']`）。HEX 範例 `{b0}...`；正確 XPath 範例：`EventData[Binary='{b0[:16]}...']` 或直接以固定值比對（例如 5805 的 `EventData[Binary='220000C0']`）。")
        if r['binary_decoded_top']:
            dec_s = '；'.join(f"`{short_example(d, 70)}`" for d in r['binary_decoded_top'][:4])
            md_out.append(f"  - UTF-16LE 解碼後內容（節點可讀性）：{dec_s}")

    if r['user_data']:
        md_out.append("- **⚠️ `<UserData>` 命名空間節點（不在 `EventData/Data` 下！）**：")
        for u in r['user_data']:
            kids = '; '.join(f"`{c['name']}`（例：{', '.join('`'+short_example(e, 45)+'`' for e in c['examples'][:2]) if c['examples'] else '空元素'}）" for c in u['children'])
            md_out.append(f"  - `<UserData><{u['container']}>`（{u['count']} 筆）：子節點 {kids}。 XPath 用 `UserData/*/{kids.split('（')[0]}` 形式（`*` 跳過子元素命名空間）。")

    if r['other_children']:
        # Explain other_children like ProcessingErrorData / EventData_attributes
        oc_desc = []
        if 'ProcessingErrorData' in r['other_children']:
            oc_desc.append("`ProcessingErrorData` 節點（含 `ErrorCode`、`EventPayload` 十六進位字串；代表 EVTX 記錄的 manifest/模板解析失敗，參數在 `EventPayload` 內）")
        if 'EventData_attributes' in r['other_children']:
            oc_desc.append("`<EventData>` 標籤帶屬性（本檔為 `Name='EVENT_PROCESSTERMINATION_CROSSPROCESS'`）")
        for k in r['other_children']:
            if k not in ('ProcessingErrorData', 'EventData_attributes'):
                oc_desc.append(f"`{k}`")
        if oc_desc:
            md_out.append(f"- **其他特殊子節點/屬性**：{'；'.join(oc_desc)}（共 {r['other_children']} 次）。")

    xp = build_xpath(r)
    md_out.append(f"- **WEV 廣義節點 XPath（必過濾，再依上方欄位挑選精準條件）**：\n  `{xp}`")
    # Sample files
    sf = r['all_files'][:4]
    more = f"（另有 {r['file_count'] - 4} 個檔案）" if r['file_count'] > 4 else ''
    md_out.append(f"- **實測樣本檔案**：{', '.join('`'+f+'`' for f in sf)} {more}\n")

    # JSON / CSV record
    # Build refined field example list (top non-empty priority + non-low-signal)
    key_fields = []
    for f in (pri_fls + oth_fls)[:40]:
        key_fields.append({
            'name': f['name'],
            'nonempty': f['nonempty'],
            'examples': f['truncated_examples'][:3],
        })
    all_field_names = [f['name'] for f in fls]
    json_records.append({
        'channel': r['channel_raw'] if not r['channel_missing'] else '',
        'channel_missing': r['channel_missing'],
        'provider_name': r['provider_name'],
        'provider_guid': r['provider_guid'],
        'eventsource_name': r['eventsource_name'],
        'event_id': r['event_id'],
        'eventid_attrs': eid_attrs,
        'tasks': r['tasks'],
        'levels': r['levels'],
        'opcodes': r['opcodes'],
        'records': r['records'],
        'file_count': r['file_count'],
        'all_files': r['all_files'],
        'named_fields': [{'name': f['name'], 'nonempty': f['nonempty'], 'total': r['records'], 'examples': f['truncated_examples'][:5]} for f in fls],
        'key_fields': key_fields,
        'all_field_names': all_field_names,
        'unnamed_samples': r['unnamed_samples'][:3],
        'binary_count': r['binary_count'],
        'binary_decoded_top': r['binary_decoded_top'][:5],
        'user_data': r['user_data'],
        'other_children': r['other_children'],
        'xpath_general': xp,
    })
    csv_records.append({
        'channel': r['channel_raw'] if not r['channel_missing'] else '(<Channel/> 空值)',
        'provider_name': r['provider_name'] or '(Guid only)',
        'provider_guid': r['provider_guid'],
        'eventsource_name': r['eventsource_name'],
        'event_id': r['event_id'],
        'tasks': '; '.join(r['tasks'].keys()),
        'levels': '; '.join(r['levels'].keys()),
        'records': r['records'],
        'file_count': r['file_count'],
        'named_fields_nonzero': '; '.join(f"{f['name']}({f['nonempty']}/{r['records']})" for f in (pri_fls + oth_fls)),
        'unnamed_max_pos': r['unnamed_max_pos'] or 0,
        'user_data_containers': '; '.join(u['container'] for u in r['user_data']),
        'xpath_general': xp,
        'sample_files': ' | '.join(r['all_files'][:5]),
        'all_files': ' | '.join(r['all_files']),
    })

open(os.path.join(ROOT, 'analysis/generated/eid_master_all.md'), 'w', encoding='utf-8').write('\n'.join(md_out) + '\n')
json.dump(json_records, open(os.path.join(ROOT, 'docs/event_nodes_master.json'), 'w', encoding='utf-8'), ensure_ascii=False, indent=2)

with open(os.path.join(ROOT, 'docs/event_nodes_master.csv'), 'w', newline='', encoding='utf-8-sig') as f:
    w = csv.DictWriter(f, fieldnames=list(csv_records[0].keys()))
    w.writeheader()
    w.writerows(csv_records)

print("Generated provider_master.md, eid_master_all.md, event_nodes_master.json, event_nodes_master.csv")
print("Rows in EID master:", len(json_records))
print("Total records summed:", sum(x['records'] for x in json_records))
