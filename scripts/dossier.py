#!/usr/bin/env python3
"""Generate global inventory + per-batch Markdown dossiers for all EVTX files."""
import os
import json
import collections
import traceback
from common import ROOT, REPO, iter_evtx_files, read_evtx

OUT_DIR = os.path.join(ROOT, "analysis")
DOSSIER_DIR = os.path.join(OUT_DIR, "dossiers")
os.makedirs(DOSSIER_DIR, exist_ok=True)

PRIORITY_FIELDS = [
    "CommandLine", "ParentCommandLine", "Image", "ImagePath", "Data", "DataText", "DecodedStrings", "username", "authenticationMechanism", "Threat Name", "Process Name", "Severity Name", "FixName", "LSPName", "param1", "param2", "param3", "param4", "param5", "ExePath", "FixName", "LSPName", "GroupMembership", "ImagePath", "InterfaceUuid", "ProcNum", "Endpoint", "NetworkAddress", "Protocol", "AuthenticationLevel", "ImpersonationLevel", "ParentImage", "NewProcessName",
    "ProcessCommandLine", "ParentProcessName", "ExecutablePath", "CommandLineTemplate",
    "TargetImage", "TargetFilename", "ImageLoaded", "ScriptBlockText", "Payload",
    "ContextInfo", "TargetObject", "PreviousValue", "Details", "Query", "QueryName",
    "QueryResults", "QueryStatus", "Operation", "OperationName", "NamespaceName",
    "DestinationIp", "DestinationHostname", "DestinationPort", "SourceIp", "SourcePort",
    "SourceHostname", "SourceAddress", "IpAddress", "IpPort", "WorkstationName",
    "ClientAddress", "ClientName", "RemoteHost", "RdpSessionHostName",
    "TargetUserName", "TargetDomainName", "TargetSid", "SubjectUserName",
    "SubjectDomainName", "SubjectLogonId", "TargetLogonId", "LogonId", "LogonType",
    "AuthenticationPackageName", "LogonProcessName", "Status", "FailureReason",
    "SubStatus", "SamAccountName", "DisplayName", "UserPrincipalName", "UserName",
    "AccountName", "AccountDomain", "User", "UserSid", "Sid", "GroupName",
    "MemberName", "MemberSid", "ServiceName", "ServiceFileName", "ServiceType",
    "StartType", "TaskName", "TaskContent", "TaskContentNew", "ActionName",
    "ShareName", "SharePath", "RelativeTargetName", "ObjectName", "ObjectType",
    "ObjectServer", "OperationType", "HandleId", "AccessMask", "AccessList",
    "Properties", "AttributeLDAPDisplayName", "AttributeValue", "AttributeSyntaxOID",
    "DistinguishedName", "LDAPDisplayName", "Computer", "ComputerName",
    "ComputerAccountChangeType", "DnsHostName", "DnsQuery", "Protocol", "ProtocolType",
    "Initiated", "SourceIsIpv6", "DestinationIsIpv6", "GrantedAccess",
    "CallTrace", "OriginalFileName", "Description", "Product", "Hashes",
    "Hash", "HashType", "Algorithm", "RuleName", "RuleId", "RuleDescription",
    "Configuration", "Setting", "AuditPolicyChanges", "CategoryId", "SubcategoryId",
    "ChangeType", "PrivilegeList", "Privileges", "ProcessName", "ProcessId",
    "NewProcessId", "ParentProcessId", "ThreadId", "ClientProcessId",
    "Provider_Name", "ProviderName", "ProviderGuid", "Namespace", "Class",
    "Consumer", "Filter", "FilterName", "FilterDescription", "Binding",
    "EventNamespace", "PossibleCause", "Activity", "ActivityName", "ScriptBlockId",
    "HostApplication", "CommandName", "Parameter", "Param1", "Param2", "Param3",
    "Param4", "Param5", "Param6", "PackageName", "PackageFullName", "AppId",
    "FileName", "FilePath", "FileSize", "FileHash", "Signature", "SignatureStatus",
    "Signer", "DriverName", "DeviceName", "DeviceId", "PrinterName", "DocumentName",
    "TicketEncryptionType", "TicketOptions", "PreAuthType", "EncryptionType",
    "FailureCode", "SupportedEncryptionTypes", "SessionId", "SessionName",
    "TargetOutboundDomainName", "TargetOutboundUserName", "AllowedToDelegateTo",
    "TransmittedServices", "LogonGuid", "TargetLogonGuid", "ProcessGuid",
    "ParentProcessGuid", "SourcePortName", "DestinationPortName", "PipeName",
    "NamedPipeName", "ImpersonationLevel", "MandatoryLabel", "IntegrityLevel",
    "TokenElevationType", "ElevatedToken", "VirtualAccount", "LinkedLogonId",
    "RestrictedAdminMode", "RemoteCredentialGuard", "LsassHandleId", "SecurityPackage",
    "EventType", "Subtype", "Reason", "Comment", "Scenario", "ErrorCode", "ResultCode",
    "ExitCode", "ReturnValue", "HResult", "Message", "MessageNumber", "MessageTotal",
]

MAX_VAL_LEN = 260
TOP_N_FIELDS = 14
TOP_N_VALS = 5
SAMPLES_PER_EID = 2


def short(v, maxlen=MAX_VAL_LEN):
    v = " ".join(str(v).split())
    if len(v) > maxlen:
        return v[:maxlen] + "…"
    return v


def summarize_file(path, evs, rel):
    lines = []
    n = len(evs)
    lines.append(f"### `{rel}`")
    lines.append(f"- 記錄數: **{n}**")

    groups = collections.defaultdict(list)
    chans = collections.Counter()
    providers = collections.Counter()
    for e in evs:
        key = (e["channel"] or "?", e["event_id"], e["provider"] or "?")
        groups[key].append(e)
        chans[e["channel"] or "?"] += 1
        providers[e["provider"] or "?"] += 1

    lines.append("- 通道分佈: " + ", ".join(f"`{k}` ({v})" for k, v in chans.most_common()))
    if len(providers) <= 8:
        lines.append("- 提供者: " + ", ".join(f"{k} ({v})" for k, v in providers.most_common()))
    else:
        lines.append("- 主要提供者: " + ", ".join(f"{k} ({v})" for k, v in providers.most_common(8)) + f" …共 {len(providers)} 個")

    # sort groups by frequency descending, then event id
    sorted_groups = sorted(groups.items(), key=lambda kv: (-len(kv[1]), kv[0][0], int(kv[0][1]) if kv[0][1].isdigit() else 999999))
    for (ch, eid, prov), items in sorted_groups:
        lines.append(f"\n- **`{ch}` / Event ID `{eid}`** (Provider: `{prov}`, {len(items)} 筆)")
        # collect field values
        fvals = collections.defaultdict(collections.Counter)
        for e in items:
            for k, v in e["fields"].items():
                if v is None or v == "" or v == "-" or v == "0" and k in ("MessageNumber", "MessageTotal"):
                    continue
                if k in ("ProcessId", "ThreadId", "NewProcessId", "ParentProcessId", "EventRecordID", "ExecutionProcessID", "ExecutionThreadID"):
                    continue
                fvals[k][short(v)] += 1

        # rank fields: priority fields first (by priority order), then other frequent non-noise fields
        present_prio = list(dict.fromkeys(f for f in PRIORITY_FIELDS if f in fvals))
        other_fields = sorted(
            [f for f in fvals if f not in PRIORITY_FIELDS and not f.endswith("Guid") and f not in ("CorrelationActivityID", "ActivityID", "ProcessGuid", "ParentProcessGuid", "ScriptBlockId", "CommandInvocationId", "CommandOrigin")],
            key=lambda k: -len(fvals[k]),
        )
        chosen = (present_prio + other_fields)[:TOP_N_FIELDS]

        for f in chosen:
            top = fvals[f].most_common(TOP_N_VALS)
            val_str = "; ".join(f"`{val}`" + (f" (×{cnt})" if cnt > 1 else "") for val, cnt in top)
            lines.append(f"  - `{f}`: {val_str}")

        # message snippet if fields sparse
        msgs = [short(e["message"], 200) for e in items if e.get("message")]
        if msgs:
            lines.append(f"  - _訊息範例_: `{msgs[0]}`")

        # full sample records (pick distinct CommandLine / ScriptBlockText if possible)
        picked = []
        seen_sig = set()
        for e in items:
            f = e["fields"]
            sig = (f.get("CommandLine", "")[:120], f.get("ScriptBlockText", "")[:120], f.get("TargetObject", ""), f.get("TargetUserName", ""), f.get("ServiceName", ""), f.get("ShareName", ""), f.get("QueryName", ""))
            if sig not in seen_sig or not picked:
                seen_sig.add(sig)
                picked.append(e)
            if len(picked) >= SAMPLES_PER_EID:
                break

        for idx, e in enumerate(picked, 1):
            kv_parts = []
            for k, v in e["fields"].items():
                if v is None or v == "" or v == "-":
                    continue
                if k in ("ProcessGuid", "ParentProcessGuid", "LogonGuid", "TargetLogonGuid", "ScriptBlockId", "CorrelationActivityID", "ActivityID"):
                    continue
                ml = 500 if k in ("CommandLine", "ParentCommandLine", "ScriptBlockText", "Payload", "TaskContent", "Query", "ContextInfo") else 180
                kv_parts.append(f"{k}={short(v, ml)!r}")
            sample = "; ".join(kv_parts[:26])
            lines.append(f"  - 樣本{idx}: {sample}")

    # Special highlight: PowerShell 4104 script blocks (concatenate by ScriptBlockId)
    sb_groups = collections.defaultdict(list)
    for e in evs:
        if e["event_id"] == "4104" and "ScriptBlockText" in e["fields"]:
            sbid = e["fields"].get("ScriptBlockId", "default")
            sb_groups[sbid].append(e["fields"])
    if sb_groups:
        lines.append("\n- **PowerShell 4104 ScriptBlock 內容節選 (最多 4 段)**:")
        for i, (sbid, flist) in enumerate(list(sb_groups.items())[:4]):
            flist_sorted = sorted(flist, key=lambda f: int(f.get("MessageNumber", "0") or 0))
            full = "".join(f.get("ScriptBlockText", "") for f in flist_sorted)
            lines.append(f"  - Block `{sbid[:8]}…` (共 {len(flist)} 段, 總長 {len(full)}): `{short(full, 1200)}`")

    # Special highlight: Sysmon Config (Event ID 4) or audit policy (4719)
    for e in evs:
        if e["event_id"] == "4" and "Sysmon" in (e["provider"] or "") and "Configuration" in e["fields"]:
            lines.append(f"\n- **Sysmon 設定檔摘要 (ID 4)**: `{short(e['fields'].get('Configuration', ''), 800)}`")
            break

    return "\n".join(lines)


def main():
    evtx_files = iter_evtx_files()
    inventory = []
    dossiers = []
    non_evtx = []

    for dp, dn, fn in os.walk(REPO):
        for f in sorted(fn):
            full = os.path.join(dp, f)
            if not f.lower().endswith(".evtx") and ".git" not in full:
                non_evtx.append(os.path.relpath(full, REPO))

    parsed_manifest = json.load(open(os.path.join(ROOT, "parsed", "manifest.json"), encoding="utf-8"))
    rel_to_pidx = {r["rel_path"]: r["idx"] for r in parsed_manifest}
    for idx, path in enumerate(evtx_files):
        rel = os.path.relpath(path, REPO)
        size = os.path.getsize(path)
        try:
            evs = read_evtx(path)
            err = None
        except Exception as ex:
            evs = []
            err = f"{type(ex).__name__}: {ex}"
            traceback.print_exc()

        ch_counts = collections.Counter(e["channel"] or "?" for e in evs)
        eid_counts = collections.Counter(f"{e['channel'] or '?'}|{e['event_id']}" for e in evs)
        prov_counts = collections.Counter(e["provider"] or "?" for e in evs)
        rec = {
            "rel_path": rel,
            "parsed_idx": rel_to_pidx[rel],
            "size_bytes": size,
            "record_count": len(evs),
            "error": err,
            "channels": dict(ch_counts.most_common()),
            "channel_event_ids": dict(eid_counts.most_common()),
            "providers": dict(prov_counts.most_common()),
            "top_dir": rel.split("/")[0],
        }
        inventory.append(rec)
        md = summarize_file(path, evs, rel)
        dossiers.append((rec, md))
        if idx % 20 == 0:
            print(f"Processed {idx+1}/{len(evtx_files)}: {rel} ({len(evs)} recs)")

    # non-EVTX metadata
    non_evtx_info = []
    for r in sorted(non_evtx):
        full = os.path.join(REPO, r)
        info = {"rel_path": r, "size_bytes": os.path.getsize(full)}
        if r.lower().endswith((".log", ".txt", ".json", ".xml", ".csv", ".yaml", ".yml", ".evtx.xml")) or os.path.getsize(full) < 65536:
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                info["preview"] = txt[:1500]
            except Exception:
                pass
        non_evtx_info.append(info)

    with open(os.path.join(OUT_DIR, "file_inventory.json"), "w", encoding="utf-8") as fh:
        json.dump({"evtx_files": inventory, "non_evtx_files": non_evtx_info}, fh, ensure_ascii=False, indent=2)

    # Global aggregation
    g_chan = collections.Counter()
    g_ce = collections.Counter()
    g_prov = collections.Counter()
    g_dir = collections.Counter()
    for rec in inventory:
        g_dir[rec["top_dir"]] += 1
        for c, n in rec["channels"].items():
            g_chan[c] += n
        for ce, n in rec["channel_event_ids"].items():
            g_ce[ce] += n
        for p, n in rec["providers"].items():
            g_prov[p] += n

    gmd = [
        "# 全庫 EVTX 統計總覽",
        f"\n- EVTX 檔案總數: {len(inventory)}",
        f"- EVTX 記錄總數: {sum(r['record_count'] for r in inventory)}",
        f"- 非 EVTX 檔案數: {len(non_evtx_info)}",
        "\n## 頂層目錄 EVTX 數量\n",
        "| 頂層目錄 | EVTX 檔案數 |",
        "|---|---|",
    ]
    for d, n in sorted(g_dir.items(), key=lambda kv: -kv[1]):
        gmd.append(f"| `{d}` | {n} |")

    gmd.append("\n## 全域通道統計\n\n| Channel | 記錄數 | 檔案覆蓋數 | 不同 Event ID 數 |")
    gmd.append("|---|---|---|---|")
    for c, n in g_chan.most_common():
        fcnt = sum(1 for r in inventory if c in r["channels"])
        eids = {ce.split("|")[1] for ce in g_ce if ce.split("|")[0] == c}
        gmd.append(f"| `{c}` | {n} | {fcnt} | {len(eids)} |")

    gmd.append("\n## 全域 (Channel, EventID) 組合（按記錄數排序）\n\n| Channel | EventID | 記錄數 | 出現檔案數 |")
    gmd.append("|---|---|---|---|")
    for ce, n in g_ce.most_common():
        c, eid = ce.split("|")
        fcnt = sum(1 for r in inventory if ce in r["channel_event_ids"])
        gmd.append(f"| `{c}` | {eid} | {n} | {fcnt} |")

    with open(os.path.join(OUT_DIR, "global_stats.md"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(gmd) + "\n")

    # Partition into directory-aligned batches covering all 278 files exactly once
    by_dir = collections.defaultdict(list)
    for rec, md in dossiers:
        top = rec["rel_path"].split("/")[0] if "/" in rec["rel_path"] else "__root__"
        by_dir[top].append((rec, md))

    def split_half(items, n_parts):
        k = (len(items) + n_parts - 1) // n_parts
        return [items[i:i+k] for i in range(0, len(items), k)]

    groups = []
    groups.append(("AutomatedTestingTools + Other + Root", by_dir["AutomatedTestingTools"] + by_dir["__root__"] + by_dir["Other"]))
    groups.append(("Command and Control + Discovery", by_dir["Command and Control"] + by_dir["Discovery"]))
    ca = by_dir["Credential Access"]
    # put ETW RPC traces at end of CA list so regular Security/Sysmon CA stay together
    ca_nonetw = [x for x in ca if "etw_rpc" not in x[0]["rel_path"] and "etw_rpc_efsr" not in x[0]["rel_path"]]
    ca_etw = [x for x in ca if x not in ca_nonetw]
    ca_ordered = ca_nonetw + ca_etw
    groups.extend((f"Credential Access 第{i+1}批", g) for i, g in enumerate(split_half(ca_ordered, 2)))
    for part_idx, g in enumerate(split_half(by_dir["Defense Evasion"], 2), 1):
        groups.append((f"Defense Evasion 第{part_idx}批", g))
    for part_idx, g in enumerate(split_half(by_dir["Execution"], 2), 1):
        groups.append((f"Execution 第{part_idx}批", g))
    for part_idx, g in enumerate(split_half(by_dir["Lateral Movement"], 2), 1):
        groups.append((f"Lateral Movement 第{part_idx}批", g))
    groups.append(("Persistence", by_dir["Persistence"]))
    for part_idx, g in enumerate(split_half(by_dir["Privilege Escalation"], 3), 1):
        groups.append((f"Privilege Escalation 第{part_idx}批", g))

    # clean old batch files
    for fn in os.listdir(DOSSIER_DIR):
        if fn.startswith("batch_") and fn.endswith(".md"):
            os.remove(os.path.join(DOSSIER_DIR, fn))

    manifest = []
    seen_paths = set()
    for i, (label, items) in enumerate(groups):
        fname = f"batch_{i+1:02d}.md"
        out_path = os.path.join(DOSSIER_DIR, fname)
        header = f"# EVTX 批次摘要 {i+1:02d}：{label}（共 {len(items)} 個檔案）\n\n"
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(header + "\n\n---\n\n".join(md for _, md in items) + "\n")
        manifest.append({
            "batch": i + 1,
            "label": label,
            "file": out_path,
            "char_count": sum(len(md) for _, md in items),
            "files": [r["rel_path"] for r, _ in items],
            "idx_map": {r["rel_path"]: r["parsed_idx"] for r, _ in items},
        })
        for r, _ in items:
            assert r["rel_path"] not in seen_paths, r["rel_path"]
            seen_paths.add(r["rel_path"])
        print(f"Wrote {fname} ({label}): {len(items)} files, {manifest[-1]['char_count']} chars")

    assert len(seen_paths) == len(inventory), (len(seen_paths), len(inventory))

    with open(os.path.join(OUT_DIR, "batch_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
