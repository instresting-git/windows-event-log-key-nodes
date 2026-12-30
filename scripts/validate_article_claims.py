#!/usr/bin/env python3
"""Re-check the empirical claims in the Windows Event Log key-nodes article.

Usage:
    python3 scripts/validate_article_claims.py --parsed /path/to/parsed
    python3 scripts/validate_article_claims.py --parsed parsed --out analysis/article1_claim_checks.json

The script reads only the evtx_dump JSONL files and manifest.json; it needs no
third-party packages. Exit status is 0 only when every check passes.
"""
from __future__ import annotations

import argparse
import base64
import collections
import glob
import json
import os
import re
import sys
from pathlib import Path

SYSMON = "Microsoft-Windows-Sysmon/Operational"
BITS = "Microsoft-Windows-Bits-Client/Operational"
SECURITY = "Security"


def load_events(parsed: Path):
    manifest = json.loads((parsed / "manifest.json").read_text(encoding="utf-8"))
    rel_by_idx = {m["idx"]: m["rel_path"] for m in manifest}
    events = []
    for path in sorted(glob.glob(str(parsed / "[0-9][0-9][0-9].jsonl"))):
        idx = int(Path(path).stem)
        rel = rel_by_idx.get(idx, "")
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                raw = json.loads(line)
                ev = raw["Event"]
                sys_ = ev.get("System", {})
                data = ev.get("EventData")
                if not isinstance(data, dict):
                    data = {}
                events.append({
                    "idx": idx,
                    "rel": rel,
                    "channel": sys_.get("Channel"),
                    "provider": (sys_.get("Provider_attributes") or {}).get("Name", ""),
                    "eid": int(sys_["EventID"]),
                    "level": sys_.get("Level"),
                    "rid": sys_.get("EventRecordID"),
                    "security_user": (sys_.get("Security_attributes") or {}).get("UserID"),
                    "time": (sys_.get("TimeCreated_attributes") or {}).get("SystemTime"),
                    "data": data,
                })
    return manifest, events


def decode_binary_hex(value):
    raw = bytes.fromhex(value)
    return raw.decode("utf-16le", errors="replace").rstrip("\x00")


def run_checks(parsed: Path):
    manifest, events = load_events(parsed)
    checks = []

    def check(name, ok, detail):
        checks.append({"name": name, "passed": bool(ok), "detail": str(detail)})

    check("278 parsed files", len(manifest) == 278, len(manifest))
    check("37,364 records", len(events) == 37364, len(events))

    named = collections.Counter(e["channel"] for e in events)
    check("named-channel counts",
          (named[SYSMON], named[SECURITY], named[BITS]) == (3241, 1577, 1548),
          {"sysmon": named[SYSMON], "security": named[SECURITY], "bits": named[BITS]})
    check("BITS is 29 records below Security", named[BITS] == named[SECURITY] - 29,
          named[SECURITY] - named[BITS])

    # Account/group and PowerShell module-logging events listed as observed.
    counts = {i: sum(1 for e in events if e["channel"] == SECURITY and e["eid"] == i)
              for i in (4720, 4724, 4726, 4728, 4732, 4738, 4741, 4742, 4756, 4781, 4103)}
    check("account events present in corpus", all(counts[i] > 0 for i in (4720, 4724, 4732, 4738, 4741, 4742, 4781)), counts)
    check("4726/4728/4756 and 4103 are absent", all(counts[i] == 0 for i in (4726, 4728, 4756, 4103)), counts)

    # Security Level and System.Security UserID.
    sec = [e for e in events if e["channel"] == SECURITY]
    sec_levels = collections.Counter(e["level"] for e in sec)
    bad_levels = [e for e in sec if not (e["level"] == 0 or (e["level"] == 4 and e["eid"] == 1102))]
    check("Security Level is 0 except 24x 1102 at Level 4",
          not bad_levels and sec_levels.get(0) == 1553 and sec_levels.get(4) == 24,
          dict(sec_levels))
    check("all Security System.Security UserID values are empty",
          all(not e["security_user"] for e in sec), len(sec))

    # 1102 position, RID continuity, and next event type.
    by_file = collections.defaultdict(list)
    for e in events:
        by_file[e["idx"]].append(e)
    rid_plus_1 = 0
    next_bad = []
    for rows in by_file.values():
        for k, e in enumerate(rows):
            if e["channel"] == SECURITY and e["eid"] == 1102:
                nxt = rows[k + 1] if k + 1 < len(rows) else None
                if nxt and nxt["rid"] == e["rid"] + 1:
                    rid_plus_1 += 1
                if not nxt or nxt["channel"] != SECURITY or nxt["eid"] not in {
                    4624, 4628, 4648, 4662, 4663, 4672, 4688, 4768, 4776, 5142, 5145, 5156, 5158
                }:
                    next_bad.append((e["rel"], nxt and nxt["eid"]))
    p1102 = [e for e in sec if e["eid"] == 1102]
    check("24x 1102, all first record in their file",
          len(p1102) == 24 and all(by_file[e["idx"]][0] is e for e in p1102), len(p1102))
    check("1102: 20 next RIDs are RID+1; remaining 4 still precede attack events",
          rid_plus_1 == 20 and not next_bad, {"rid_plus_1": rid_plus_1, "next_bad": next_bad})

    # BITS fields and the persist_bitsadmin case.
    bits = {i: [e for e in events if e["channel"] == BITS and e["eid"] == i] for i in (3, 4, 59, 60, 61)}
    check("BITS 3/4/59/60/61 counts",
          {i: len(bits[i]) for i in bits} == {3: 257, 4: 126, 59: 165, 60: 132, 61: 492},
          {i: len(bits[i]) for i in bits})
    check("BITS EID 3 and 4 contain no url field",
          all("url" not in e["data"] for e in bits[3] + bits[4]),
          {"eid3": len(bits[3]), "eid4": len(bits[4])})
    check("BITS EID 3 has 2 alternate string-field records",
          sum(1 for e in bits[3] if "string" in e["data"]) == 2,
          collections.Counter(tuple(sorted(e["data"].keys())) for e in bits[3]).most_common())
    check("BITS EID 61 has url/name/transferId but no NotifyCmdLine",
          all({"url", "name", "transferId", "Id"}.issubset(e["data"]) and "NotifyCmdLine" not in e["data"] for e in bits[61]),
          len(bits[61]))
    persist = [e for e in events if e["rel"].endswith("persist_bitsadmin_Microsoft-Windows-Bits-Client-Operational.evtx")]
    persist_5960 = [e for e in persist if e["eid"] in (59, 60)]
    check("persist_bitsadmin: 59/60 url is local cmd.exe, names backdoor/hola",
          len(persist_5960) == 4 and
          {e["data"].get("name") for e in persist_5960} == {"backdoor", "hola"} and
          all(str(e["data"].get("url", "")).lower().endswith("\\windows\\system32\\cmd.exe") for e in persist_5960) and
          all(e["channel"] == BITS for e in persist),
          [(e["eid"], e["data"].get("name"), e["data"].get("url")) for e in persist_5960])
    atomic = [e for e in events if e["rel"].endswith("PanacheSysmon_vs_AtomicRedTeam01.evtx")
              and e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] == 1
              and "setnotifycmdline" in str(e["data"].get("CommandLine", "")).lower()]
    check("setnotifycmdline Sysmon EID 1 occurs in a separate sample, not persist_bitsadmin",
          len(atomic) >= 1 and "AtomicBITS" in atomic[0]["data"].get("CommandLine", ""), len(atomic))

    # PsExec command line and launch parent.
    psex = [e for e in events if e["channel"] == SYSMON and e["eid"] == 1
            and str(e["data"].get("Image", "")).lower().endswith("psexesvc.exe")]
    check("4 PSEXESVC.exe Sysmon 1 records, none with '-service'",
          len(psex) == 4 and all("-service" not in str(e["data"].get("CommandLine", "")) for e in psex),
          [e["data"].get("CommandLine") for e in psex])
    check("one PSEXESVC launch has ParentImage services.exe",
          any(str(e["data"].get("ParentImage", "")).lower().endswith("\\services.exe") for e in psex), len(psex))

    # WMI EID 20.
    wmi20 = [e for e in events if e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] == 20]
    check("WMI 20 has Operation/User/Name/Type/Destination and no CommandLine/Script fields",
          len(wmi20) == 5 and all({"Operation", "User", "Name", "Type", "Destination"}.issubset(e["data"]) for e in wmi20) and
          all("CommandLine" not in e["data"] and "Script" not in e["data"] for e in wmi20),
          collections.Counter(e["data"].get("Type") for e in wmi20))

    # GrantedAccess 0x147a.
    t147a = [e for e in events if e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] == 10
             and str(e["data"].get("GrantedAccess", "")).lower() == "0x147a"]
    check("0x147a is one Frida helper -> TeamViewer.exe record, not a normal tool",
          len(t147a) == 1 and "frida-winjector-helper-32.exe" in t147a[0]["data"].get("SourceImage", "") and
          t147a[0]["data"].get("TargetImage", "").lower().endswith("teamviewer.exe"),
          [(e["data"].get("SourceImage"), e["data"].get("TargetImage")) for e in t147a])

    # Second review pass: XPath casing, WMI namespace, account/credential wording.
    lsass = [e for e in events if e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] == 10
             and str(e["data"].get("TargetImage", "")).lower().endswith("\\lsass.exe")]
    lsass_variants = collections.Counter(e["data"].get("TargetImage") for e in lsass)
    check("Sysmon 10 LSASS TargetImage: 28 records, all lowercase system32 (25 + 3), none with capitalized System32",
          len(lsass) == 28 and lsass_variants == {
              r"C:\Windows\system32\lsass.exe": 25,
              r"C:\windows\system32\lsass.exe": 3,
          } and all("System32" not in str(e["data"].get("TargetImage", "")) for e in lsass),
          dict(lsass_variants))

    def strip_quoted(value):
        text = str(value).strip().strip('"').strip("'")
        while "\\\\" in text:
            text = text.replace("\\\\", "\\")
        return text

    sys19 = [e for e in events if e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] == 19]
    namespaces = collections.Counter(strip_quoted(e["data"].get("EventNamespace")) for e in sys19)
    names19 = {strip_quoted(e["data"].get("Name")) for e in sys19}
    check("Sysmon 19 EventNamespace is root\\cimv2 (CimV2/cimv2) in all 4 records; names AtomicRedTeam-WMIPersistence-Example and BotFilter82",
          len(sys19) == 4 and all(ns.lower() == r"root\cimv2" for ns in namespaces) and
          names19 == {"AtomicRedTeam-WMIPersistence-Example", "BotFilter82"},
          {"namespaces": dict(namespaces), "names": sorted(names19)})

    sec4662 = [e for e in events if e["channel"] == SECURITY and e["eid"] == 4662]
    check("Security 4662: 33 DS records with %{GUID} ObjectName and no WMI namespace path",
          len(sec4662) == 33 and all(
              e["data"].get("ObjectServer") == "DS" and
              re.fullmatch(r"%\{[0-9a-fA-F-]+\}", str(e["data"].get("ObjectName", ""))) is not None and
              "subscription" not in json.dumps(e["data"]).lower()
              for e in sec4662
          ),
          collections.Counter(e["data"].get("ObjectServer") for e in sec4662))
    sec5136 = [e for e in events if e["channel"] == SECURITY and e["eid"] == 5136]
    check("Security 5136: 42 AD DS ObjectDN records, no WMI namespace path",
          len(sec5136) == 42 and all(
              "dc=" in str(e["data"].get("ObjectDN", "")).lower() and
              "subscription" not in json.dumps(e["data"]).lower() and
              "root\\" not in json.dumps(e["data"]).lower()
              for e in sec5136
          ),
          collections.Counter(e["data"].get("ObjectClass") for e in sec5136))
    subscription_events = [e for e in events if "subscription" in json.dumps(e["data"]).lower()
                           and "root" in json.dumps(e["data"]).lower()]
    sub_by_eid = collections.Counter(e["eid"] for e in subscription_events)
    sub_fields_ok = all(
        ([k for k, v in e["data"].items() if "subscription" in str(v).lower() and "root" in str(v).lower()] == ["CommandLine"])
        if e["eid"] == 1 else
        (set(k for k, v in e["data"].items() if "subscription" in str(v).lower() and "root" in str(v).lower()) <= {"Filter", "Consumer"})
        for e in subscription_events
    )
    check("root\\subscription occurs only in Sysmon 1 CommandLine (6) and Sysmon 21 Filter/Consumer (3 events), never Security or Sysmon 19 EventNamespace",
          len(subscription_events) == 9 and sub_by_eid == {1: 6, 21: 3} and sub_fields_ok and
          all(e["provider"] == "Microsoft-Windows-Sysmon" and e["eid"] in (1, 21) for e in subscription_events),
          {"by_eid": dict(sub_by_eid), "fields_ok": sub_fields_ok})

    n4776 = [e for e in events if e["channel"] == SECURITY and e["eid"] == 4776]
    check("4776: 12 NTLM credential validations, every Status is 0x0 (success), not failures",
          len(n4776) == 12 and all(e["data"].get("Status") == "0x0" for e in n4776),
          collections.Counter(e["data"].get("Status") for e in n4776))
    a4741 = [e for e in events if e["channel"] == SECURITY and e["eid"] == 4741]
    a4742 = [e for e in events if e["channel"] == SECURITY and e["eid"] == 4742]
    check("4741 = 1 computer account created (DC012$), 4742 = 8 computer account changed",
          len(a4741) == 1 and a4741[0]["data"].get("TargetUserName") == "DC012$" and
          len(a4742) == 8 and all("ComputerAccountChange" in e["data"] for e in a4742),
          {"4741": [e["data"].get("TargetUserName") for e in a4741],
           "4742_count": len(a4742)})

    # RuleName labels / samba absence.
    sysmon = [e for e in events if e["provider"] == "Microsoft-Windows-Sysmon"]
    check("samba appears in 0 Sysmon events",
          not any("samba" in json.dumps(e["data"], ensure_ascii=False).lower() for e in sysmon), len(sysmon))
    for dll in ("cryptdll.dll", "wlanapi.dll"):
        rows = [e for e in sysmon if dll in str(e["data"].get("ImageLoaded", "")).lower()
                and "T1003" in str(e["data"].get("RuleName", ""))]
        check(f"{dll} loaded under T1003 RuleName", len(rows) >= 1, len(rows))

    # System 7036 Binary is hex in parsed JSON and Base64+UTF-16LE in raw XML.
    s7036 = [e for e in events if e["channel"] == "System" and e["eid"] == 7036]
    decoded = [(e["data"].get("param1"), e["data"].get("param2"), decode_binary_hex(e["data"].get("Binary", ""))) for e in s7036]
    wer = [x for x in decoded if x[2] == "WerSvc/4"]
    wi_stop = [x for x in decoded if x[2] == "wisvc/1"]
    check("System 7036: 6 records; hex -> UTF-16LE WerSvc/4 (running), wisvc/1 (stopped), wisvc/4",
          len(s7036) == 6 and len(wer) == 1 and wer[0][1] == "running" and
          len(wi_stop) == 1 and wi_stop[0][1] == "stopped" and any(x[2] == "wisvc/4" for x in decoded),
          decoded)
    hexbytes = next(e["data"]["Binary"] for e in s7036 if decode_binary_hex(e["data"]["Binary"]) == "WerSvc/4")
    check("Base64 example matches raw XML representation",
          base64.b64encode(bytes.fromhex(hexbytes)).decode() == "VwBlAHIAUwB2AGMALwA0AAAA", hexbytes)

    # Time span.
    times = sorted((e for e in events if e["time"]), key=lambda e: e["time"])
    first, last = times[0], times[-1]
    check("earliest event: 2017-06-09 Security 4794 in DSRM sample",
          first["time"] == "2017-06-09T19:21:26.9686699Z" and first["eid"] == 4794 and
          first["rel"].endswith("4794_DSRM_password_change_t1098.evtx"), (first["time"], first["rel"]))
    check("latest event: 2023-01-24 Security 4799 in group-enumeration sample",
          last["time"] == "2023-01-24T11:54:42.8999934Z" and last["eid"] == 4799 and
          last["rel"].endswith("4799_remote_local_groups_enumeration.evtx"), (last["time"], last["rel"]))

    return checks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--parsed", default="parsed", help="directory with manifest.json and NNN.jsonl files")
    ap.add_argument("--out", help="optional path to write the JSON report")
    args = ap.parse_args()
    parsed = Path(args.parsed)
    if not (parsed / "manifest.json").exists():
        print(f"manifest not found: {parsed / 'manifest.json'}", file=sys.stderr)
        return 2
    checks = run_checks(parsed)
    passed = sum(c["passed"] for c in checks)
    report = {"passed": passed, "total": len(checks), "checks": checks}
    for c in checks:
        print(("PASS " if c["passed"] else "FAIL ") + c["name"] + " :: " + c["detail"])
    print(f"\n{passed}/{len(checks)} checks passed")
    if args.out:
        Path(args.out).write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    raise SystemExit(main())
