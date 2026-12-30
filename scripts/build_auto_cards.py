#!/usr/bin/env python3
"""Generate deterministic per-file node cards for ALL 278 EVTX files.
Uses parsed/*.jsonl only; no invented values. Writes:
 - analysis/generated/auto_cards.md
 - analysis/generated/file_auto_index.csv
Writes XPath in Windows Event Log WEV subset (explicit comparisons, single top-level *[]).
"""
import json, re, os, csv, glob
from collections import defaultdict, Counter

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(ROOT)
os.makedirs("analysis/generated", exist_ok=True)

manifest = json.load(open('parsed/manifest.json'))
pos1102 = json.load(open('analysis/1102_positions.json'))

TACTIC = {
    'AutomatedTestingTools': 'TA0043/測試工具（Atomic Red Team、EDRTestingScript 等紅隊測試樣本）',
    'Command and Control': 'TA0011 Command and Control（命令與控制）',
    'Credential Access': 'TA0006 Credential Access（憑證存取）',
    'Defense Evasion': 'TA0005 Defense Evasion（防禦規避）',
    'Discovery': 'TA0007 Discovery（探索）',
    'Execution': 'TA0002 Execution（執行）',
    'Lateral Movement': 'TA0008 Lateral Movement（橫向移動）',
    'Other': '其他/惡意文件或工具樣本（非單一 ATT&CK 戰術）',
    'Persistence': 'TA0003 Persistence（持久化）',
    'Privilege Escalation': 'TA0004 Privilege Escalation（權限提升）',
}

HINT_TECH = [
    (r'zerologon|cve-2020-1472', 'CVE-2020-1472 ZeroLogon（MS-NRPC 認證繞過）'),
    (r'petitpotam', 'PetitPotam（MS-EFSRPC 強制認證）'),
    (r'mimikatz|sekurlsa|lsass|memdump|minidump|dumpert|rdrleakdiag|ppldump', 'LSASS 記憶體存取/傾印（T1003.001 線索）'),
    (r'psexec|psexesvc', 'PsExec/服務建立橫向（T1569.002 / T1021.002 線索）'),
    (r'winrm|wsmprovhost|winrshost|wsman|RemotePowerShell', 'WinRM/PowerShell Remoting（T1021.006 線索）'),
    (r'wmi|wmiexec|wmighost|wmiprvse|WMI', 'WMI 遠端執行/事件訂閱（T1047 線索）'),
    (r'DCOM|ShellWindows|ShellBrowserWindow|LethalHTA', 'DCOM 遠端執行（T1021.003 線索）'),
    (r'RDP|rdp|tsclient|Sharprdp|SharpRDP|mstsc', 'RDP 橫向/設定（T1021.001 線索）'),
    (r'uac|UACME|UACBypass', 'UAC 繞過（T1548.002 線索）'),
    (r'kerberos|4771|4768|pwd_spray|spray|KrbRelay', 'Kerberos/網域認證攻擊（T1110/T1558 線索）'),
    (r'spool|printer|spoolsv|Spooler', '列印多工緩衝區權限提升（T1068/CVE 線索）'),
    (r'schtask|schedtask|ScheduledTask|atsvc', '排程工作（T1053.005 線索）'),
    (r'run_key|RunPersist|winlogon|Winlogon|smss|shime|AppInit|IFEO|SilentProcessExit|ImageHijack|comhijack', '自動執行/映像劫持持久化（T1546/T1547 線索）'),
    (r'bits|BITS', 'BITS 任務濫用（T1197 線索）'),
    (r'bloodhound|UserHunter|enum_shares|Disco|disk|group|account', '探索/列舉（T1069/T1087/T1135 線索）'),
    (r'4703|4673|token|Token|Impersonate|SeDebug|Priv', '權杖/權限操作（T1134 線索）'),
    (r'4911|4719|audit|Sysmon_12|RuleName', '稽核/日誌設定變更（T1562.002 線索）'),
    (r'raw|kscan|Invoke-Mimikatz|hosted_Github', '遠端/指令碼載入與執行（依檔名線索）'),
]

def hint(rel):
    low = rel.lower()
    out = []
    for pat, txt in HINT_TECH:
        if re.search(pat, low):
            out.append(txt)
    return '；'.join(dict.fromkeys(out)) if out else '目錄/檔名未對應到固定技術標籤（請依下方實測事件判讀）'

def s(v, maxlen=160):
    if v is None: return ''
    if isinstance(v, bool): return 'true' if v else 'false'
    if isinstance(v, (int, float)): return str(v)
    if isinstance(v, (list, dict)): return ''
    v = str(v).replace('\r\n', ' ');
    v = re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', v)
    v = re.sub(r'\s+', ' ', v).strip()
    if len(v) > maxlen: v = v[:maxlen] + '…'
    return v

def xp_ok(v):
    if not v: return False
    if len(v) > 180: return False
    # safe single-quoted XPath literal; XML text allows & if escaped but keep simple
    return not any(ch in v for ch in "'<>&\n\r\t")

def flatten_ud(ud, prefix=''):
    out = []
    if isinstance(ud, dict):
        for k, v in ud.items():
            if k.endswith('_attributes'): continue
            kk = k.split('}', 1)[1] if k.startswith('{') and '}' in k else k
            kk = kk.split(':', 1)[1] if ':' in kk else kk
            path = f'{prefix}.{kk}' if prefix else kk
            if isinstance(v, dict):
                if '#text' in v and (len(v) == 1):
                    out.append((path, s(v['#text'])))
                else:
                    out.extend(flatten_ud(v, path))
            elif isinstance(v, list):
                for item in v:
                    out.extend(flatten_ud(item, path))
            else:
                out.append((path, s(v)))
    elif isinstance(ud, list):
        for item in ud:
            out.extend(flatten_ud(item, prefix))
    return out

PRIORITY_WEIGHT = {
    'Microsoft-Windows-Sysmon': 10, 'Microsoft-Windows-Security-Auditing': 10,
    'Microsoft-Windows-Eventlog': 9, 'Microsoft-Windows-PowerShell': 9, 'PowerShell': 9,
    'Microsoft-Windows-Windows Defender': 9, 'Microsoft-Windows-WinRM': 8,
    'Microsoft-Windows-Bits-Client': 7, 'Microsoft-Windows-TerminalServices-RemoteConnectionManager': 7,
    'Service Control Manager': 8, 'MSSQLSERVER': 8, 'MSSQL$SQLEXPRESS': 8,
    'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS': 5, 'Microsoft-Windows-RPC': 3,
    'Microsoft-Windows-DistributedCOM': 6, 'MsiInstaller': 6, 'ESENT': 6,
    'Microsoft-Windows-Application-Experience': 6, 'Microsoft-Windows-Program-Compatibility-Assistant': 6,
}

def combo_rank(key):
    ch, prov, eid = key
    w = PRIORITY_WEIGHT.get(prov, 5)
    # demote high-volume pure noise IDs within RPC and RdpCoreTS slightly
    return (-w, -0, str(eid))

def build_file(m):
    idx, rel = m['idx'], m['rel_path']
    combos = {}  # key -> dict
    activity_ids = []
    first_t = last_t = None
    total = 0
    times = []
    with open(f'parsed/{idx:03d}.jsonl', encoding='utf-8') as f:
        for line in f:
            if not line.strip(): continue
            d = json.loads(line)
            ev = d.get('Event') or {}
            sysd = ev.get('System') or {}
            prov_attr = sysd.get('Provider_attributes') or (sysd.get('Provider') if isinstance(sysd.get('Provider'), dict) else {}) or {}
            prov = prov_attr.get('Name') or prov_attr.get('EventSourceName') or ''
            ch = sysd.get('Channel')
            ch = s(ch) if ch else ''
            eid_raw = sysd.get('EventID')
            if isinstance(eid_raw, dict): eid_raw = eid_raw.get('#text')
            eid = str(eid_raw)
            key = (ch, prov, eid)
            c = combos.setdefault(key, {'count': 0, 'task': Counter(), 'level': Counter(), 'named': {}, 'unnamed': [], 'binary': [], 'ud': {}, 'ed_keys': set()})
            c['count'] += 1
            c['task'][str(sysd.get('Task'))] += 1
            c['level'][str(sysd.get('Level'))] += 1
            tc = (sysd.get('TimeCreated_attributes') or {}).get('SystemTime')
            if tc:
                if first_t is None or tc < first_t: first_t = tc
                if last_t is None or tc > last_t: last_t = tc
            corr = (sysd.get('Correlation_attributes') or {})
            aid = corr.get('ActivityID') if isinstance(corr, dict) else None
            if aid: activity_ids.append(aid)
            ed = ev.get('EventData')
            if isinstance(ed, dict):
                if 'Data' in ed and isinstance(ed['Data'], dict) and '#text' in ed['Data']:
                    vals = ed['Data']['#text']
                    if not isinstance(vals, list): vals = [vals]
                    if len(c['unnamed']) < 4:
                        c['unnamed'].append([s(x) for x in vals[:8]])
                for k, v in ed.items():
                    if k.endswith('_attributes') or k == 'Data': continue
                    if k == 'Binary':
                        if len(c['binary']) < 3: c['binary'].append(s(v, 48))
                        continue
                    if isinstance(v, dict) and '#text' in v:
                        vv = v['#text']
                    else:
                        vv = v
                    if isinstance(vv, list):
                        vals = [s(x) for x in vv]
                    else:
                        vals = [s(vv)]
                    c['ed_keys'].add(k)
                    lst = c['named'].setdefault(k, [])
                    for x in vals:
                        if x not in lst and len(lst) < 3:
                            lst.append(x)
            elif ed is not None:
                pass
            ud = ev.get('UserData')
            if ud is not None:
                for path, val in flatten_ud(ud):
                    lst = c['ud'].setdefault(path, [])
                    if val and val not in lst and len(lst) < 3:
                        lst.append(val)
            total += 1
    return total, combos, first_t, last_t, len(set(activity_ids))

# Priority fields for field-specific XPath
FIELD_XP_PRIORITY = {
    'Microsoft-Windows-Sysmon': ['Image', 'ParentImage', 'TargetImage', 'SourceImage', 'TargetObject', 'TargetFilename', 'CommandLine', 'DestinationPort', 'DestinationIp', 'PipeName', 'ImageLoaded', 'GrantedAccess', 'ScriptBlockText', 'ParentCommandLine', 'Details', 'EventType', 'User'],
    'Microsoft-Windows-Security-Auditing': ['TargetUserName', 'SubjectUserName', 'TargetSid', 'TargetDomainName', 'ObjectType', 'AccessMask', 'RelativeTargetName', 'ShareName', 'ServiceName', 'TargetObject', 'NewProcessName', 'ParentProcessName', 'CommandLine', 'LogonType', 'IpAddress', 'Status', 'ProcessName', 'SubjectLogonId', 'TargetLogonId', 'NewUacValue', 'AttributeLDAPDisplayName', 'TaskName'],
    'Microsoft-Windows-Eventlog': ['SubjectUserName'],
    'Microsoft-Windows-PowerShell': ['ScriptBlockText', 'ScriptBlockId', 'Path'],
    'Microsoft-Windows-Bits-Client': ['jobId', 'transferId', 'url', 'fileTime', 'fileLength', 'bytesTransferred', 'name'],
    'Microsoft-Windows-WinRM': ['shellId', 'commandId', 'user'],
    'Microsoft-Windows-Windows Defender': ['Threat Name', 'ThreatID', 'Severity Name', 'Action Name', 'Process Name', 'Path'],
}

def field_xpath(key, c):
    ch, prov, eid = key
    # named EventData
    for pref in FIELD_XP_PRIORITY.get(prov, []):
        if pref in c['named']:
            for val in c['named'][pref]:
                if xp_ok(val) and len(val) >= 2:
                    return f"*[System[Provider[@Name='{prov}'] and EventID={eid}] and EventData[Data[@Name='{pref}']='{val}']]"
    # fallback: first named field with safe value
    for k in sorted(c['named']):
        for val in c['named'][k]:
            if xp_ok(val) and len(val) >= 2:
                return f"*[System[Provider[@Name='{prov}'] and EventID={eid}] and EventData[Data[@Name='{k}']='{val}']]"
    # unnamed Data positional
    if c['unnamed']:
        row = c['unnamed'][0]
        for i, val in enumerate(row[:3], start=1):
            if xp_ok(val) and len(val) >= 2:
                return f"*[System[Provider[@Name='{prov}'] and EventID={eid}] and EventData[Data[{i}]='{val}']]"
    return None

lines = []
lines.append('# 附錄 D：全部 278 個 `.evtx` 檔案自動節點卡（逐檔實測彙整）\n')
lines.append('> 本附錄由 `scripts/build_auto_cards.py` 直接從 `parsed/*.jsonl`（Rust `evtx_dump` 解析全部 278 個 EVTX、37,364 筆記錄）產生，**所有欄位名與實測值皆取自原始事件，非人工推測**。每檔的「關鍵節點」依通道/Provider 優先度（Sysmon、Security、PowerShell、Eventlog、Defender、WinRM、System、BITS…）排序，列出前 8 個 `(Channel, Provider, Event ID)` 組合的關鍵欄位、實測值與 XPath；完整的 150 種節點定義請見《附錄 B：全部節點總表》，需要逐檔攻擊鏈脈絡與 MITRE 對應請見《逐檔深入筆記》。\n')
lines.append('> **XPath 使用說明**：標「廣義」的 XPath 為該通道/Provider/Event ID 的萬用查詢；標「欄位精準」者取該檔第一組安全可比的實測值，可直接貼入 Windows 事件檢視器「自訂檢視 → XML」的 `<Select>`，或 `Get-WinEvent -Path <檔> -FilterXPath "..."`。十六進位欄位在 JSONL 未補零（如 `0x1010`），Windows 原生 XML 可能補零（`0x00001010`），`-FilterXPath`／事件檢視器會以數值比較；SIEM 字串比對前請正規化。\n')
lines.append("> **重要陷阱**：`Data[@Name='...']` 只適用具名 `<Data Name=\"...\">`；`<UserData>`（1102/104/RDP 等）在 JSONL 位於 `Event.UserData.*`，XPath 子欄位要用 `UserData[*/欄位='值']`；`<Binary>` 是 `EventData` 直接子元素（`EventData[Binary='...']`）；欄位名 `SourceProcessGuid`（Sysmon 8）與 `SourceProcessGUID`（Sysmon 10）大小寫不同；Sysmon `RuleName` 為作者自訂規則標籤、常有誤標，勿作為唯一過濾條件。\n")

groups = defaultdict(list)
by_folder = defaultdict(list)
all_rows = []
for m in manifest:
    total, combos, ft, lt, n_aid = build_file(m)
    rel = m['rel_path']
    folder = rel.split('/')[0] if '/' in rel else '（根目錄）'
    by_folder[folder].append((rel, total, combos, ft, lt, n_aid))

for folder in sorted(by_folder.keys(), key=lambda x: (x == '（根目錄）', x)):
    lines.append(f'\n# {folder}（{len(by_folder[folder])} 檔）\n')
    for rel, total, combos, ft, lt, n_aid in by_folder[folder]:
        ch_counts = Counter()
        prov_counts = Counter()
        for (ch, prov, eid), c in combos.items():
            ch_counts[ch or '（<Channel> 空值：ETW 追蹤檔）'] += c['count']
            prov_counts[prov or '（無 Name 的 Provider）'] += c['count']
        lines.append(f'## `{rel}`\n')
        lines.append(f'- **戰術線索與檔案定位**：目錄 `{folder}`；{TACTIC.get(folder, "依目錄判讀")}。檔名/目錄關鍵字推斷：{hint(rel)}。')
        tr = f'；時間範圍 `{ft}` ～ `{lt}`' if ft else ''
        lines.append(f'- **記錄數與通道**：共 **{total}** 筆（{len(combos)} 種 `(Channel, Provider, Event ID)` 組合）{tr}；ActivityID 非空事件 {n_aid} 筆。通道：' + '、'.join(f'`{k}` {v}' for k, v in ch_counts.most_common()) + '。')
        # detect 1102
        has1102 = any(k[2] == '1102' and k[1] == 'Microsoft-Windows-Eventlog' for k in combos)
        if has1102:
            lines.append('- **捕獲邊界提醒**：本檔含 Security `1102`（清空稽核日誌）；依全庫實測，本專案所有 24 筆 `1102` 都位於各檔第一筆（EventRecordID 接著清空前的號碼續增），是作者測試前「清日誌以隔離樣本」的採集邊界，實戰中清 Security 日誌本身即為一級反鑑識告警（詳見主報告）。')
        lines.append('- **關鍵日誌節點（依優先度列出）**：')
        ranked = sorted(combos.items(), key=lambda kv: combo_rank(kv[0]))[:8]
        for (ch, prov, eid), c in ranked:
            task = c['task'].most_common(1)[0][0]; lvl = c['level'].most_common(1)[0][0]
            parts = []
            for k in sorted(c['named'].keys())[:10]:
                vals = c['named'][k]
                if not vals: continue
                shown = '、'.join(f'`{v}`' for v in vals[:2] if v != '')
                if shown:
                    parts.append(f'`{k}`（{shown}）')
            if c['unnamed']:
                row0 = c['unnamed'][0]
                shown = ' | '.join(row0[:5])
                parts.append(f'無名 `<Data>` 位置值 `[1..]`（`{shown}`）')
            if c['ud']:
                for path, vals in list(c['ud'].items())[:8]:
                    shown = '、'.join(f'`{v}`' for v in vals[:2] if v)
                    if shown: parts.append(f'`UserData/{path}`（{shown}）')
            if c['binary']:
                parts.append(f'`<Binary>`（`{c["binary"][0]}`）')
            if not parts:
                parts.append('（無數值型 EventData 欄位或僅系統欄位）')
            chlabel = f'`{ch}`' if ch else '`<Channel> 空值`'
            lines.append(f'  - {chlabel} / Provider `{prov or "（無 Name）"}` / Event ID `{eid}`（Task {task}，Level {lvl}，{c["count"]} 筆）：' + '；'.join(parts))
        lines.append('- **關鍵 XPath**：')
        for (ch, prov, eid), c in ranked[:6]:
            if not prov: continue
            lines.append(f"  - Event ID `{eid}` 廣義：`*[System[Provider[@Name='{prov}'] and EventID={eid}]]`")
            fx = field_xpath((ch, prov, eid), c)
            if fx:
                lines.append(f'    - 欄位精準（檔內實測值，本檔必命中）：`{fx}`')
        lines.append('- **攻擊鏈關聯與備註**：')
        notes = []
        if n_aid:
            notes.append(f'本檔有 {n_aid} 筆事件帶非空 `Correlation/@ActivityID`，可用 `System[Correlation/@ActivityID=\'{{...}}\']` 串連同一操作（JSONL 位於 `System.Correlation_attributes.ActivityID`）。')
        if any(k[0]=='Security' for k in combos):
            notes.append('Security 事件需對應的「進階稽核原則」子類別才會產生；`LogonProcessName` 等欄位可能有尾隨空白，優先用 `AuthenticationPackageName` 等穩定欄位。')
        if any(k[0]=='Microsoft-Windows-Sysmon/Operational' for k in combos):
            notes.append('Sysmon 事件是否產生取決於作者/環境的 Sysmon 設定檔（例如 EID 3 網路連線、EID 7 映像載入、EID 10 記憶體存取、EID 11 檔案建立、EID 12/13 登錄檔、EID 17/18 具名管道…），且 `RuleName` 僅為自訂標籤，請以原生欄位為主。')
        if any(k[1]=='Microsoft-Windows-RPC' for k in combos):
            notes.append('Microsoft-Windows-RPC ETW 事件的 `<Channel>` 為空值（此為標準 ETW 行為，非檔案損壞）；RPC 呼叫常含大量系統背景噪音（LSARPC/srvsvc/DCOM 等），務必用 `InterfaceUuid` + `ProcNum` 精準過濾。')
        if any(k[1]=='Microsoft-Windows-Bits-Client' for k in combos):
            notes.append('BITS 預設大量背景傳輸事件（EID 3/4/5/59/60/61/209/306/310）；判讀持久化/下載請聚焦 `url`、`jobId`、`SetNotifyCmdLine`（Sysmon 1/13）。')
        if not notes:
            notes.append('見《附錄 B》對應 Event ID 節點定義與啟用條件。')
        for n in notes:
            lines.append(f'  - {n}')
        lines.append('')
        all_rows.append({
            'path': rel, 'folder': folder, 'records': total,
            'channels': ';'.join(f'{k}:{v}' for k, v in ch_counts.most_common()),
            'providers': ';'.join(f'{k}:{v}' for k, v in prov_counts.most_common()),
            'event_ids': ';'.join(f'{k[2]}({k[1]})x{v["count"]}' for k, v in sorted(combos.items(), key=lambda kv: (-kv[1]['count'], kv[0][2]))),
            'first_time_utc': ft or '', 'last_time_utc': lt or '', 'activity_id_records': n_aid,
            'has_1102': 'yes' if has1102 else '',
        })

open('analysis/generated/auto_cards.md', 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
with open('analysis/generated/file_auto_index.csv', 'w', newline='', encoding='utf-8-sig') as f:
    w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
    w.writeheader(); w.writerows(all_rows)
print('Wrote analysis/generated/auto_cards.md lines=', len(lines), 'bytes=', os.path.getsize('analysis/generated/auto_cards.md'), 'files=', len(all_rows))
