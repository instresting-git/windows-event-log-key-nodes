#!/usr/bin/env python3
"""Shared helpers for reading EVTX records already decoded into parsed/*.jsonl."""
import os
import json
import collections
import binascii
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
REPO = os.environ.get("EVTX_REPO_DIR", os.path.join(ROOT, "repo"))
PARSED = os.environ.get("EVTX_PARSED_DIR", os.path.join(ROOT, "parsed"))

_MANIFEST = None
_REL_TO_IDX = None


def _load_manifest():
    global _MANIFEST, _REL_TO_IDX
    if _MANIFEST is None:
        with open(os.path.join(PARSED, "manifest.json"), encoding="utf-8") as f:
            _MANIFEST = json.load(f)
        _REL_TO_IDX = {r["rel_path"]: r["idx"] for r in _MANIFEST}
    return _MANIFEST


def iter_evtx_files():
    """Return sorted absolute paths of all .evtx files in repo (matching manifest order)."""
    m = _load_manifest()
    rels = sorted(r["rel_path"] for r in m)
    return [os.path.join(REPO, r) for r in rels]


def _scalar(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    if isinstance(v, str):
        return v
    if isinstance(v, dict):
        for k in ("#text", "text", "value", "Value"):
            if k in v and not isinstance(v[k], (dict, list)):
                return _scalar(v[k])
        return None
    if isinstance(v, list):
        parts = [_scalar(x) for x in v]
        return " | ".join(p for p in parts if p)
    return str(v)


def flatten_fields(obj, fields, prefix="", leaf_alias=True):
    if obj is None:
        return
    if isinstance(obj, list):
        # list of Data entries -> positional
        for i, item in enumerate(obj, 1):
            if isinstance(item, dict) and ("Name" in item or "name" in item):
                name = item.get("Name") or item.get("name")
                val = item.get("#text") or item.get("value") or ""
                key = f"{prefix}{name}" if prefix else str(name)
                fields[key] = _scalar(val) if _scalar(val) is not None else ""
            else:
                flatten_fields(item, fields, f"{prefix}item{i}" if prefix else f"item{i}", leaf_alias)
        return
    if not isinstance(obj, dict):
        s = _scalar(obj)
        if s is not None and prefix:
            fields[prefix] = s
        return

    # EventData style dict: {"Name": value, ...} (evtx_dump separates attrs into *_attributes)
    for k, v in obj.items():
        if k.endswith("_attributes"):
            continue
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            # check if inner tag container (e.g. UserData -> EventXML -> {Param1: ...})
            s = _scalar(v)
            if s is not None and not any(not kk.endswith("_attributes") for kk in v.keys()):
                if s:
                    fields[key] = s
                    if leaf_alias and prefix and k not in fields and not k.startswith("item"):
                        fields[k] = s
            else:
                flatten_fields(v, fields, key, leaf_alias)
                # also expose direct child leaf names (e.g., User, IpAddress from inner EventXML)
                if leaf_alias:
                    for ck, cv in v.items():
                        if ck.endswith("_attributes"):
                            continue
                        cs = _scalar(cv)
                        if cs is not None and cs != "" and ck not in fields and not ck.startswith("item"):
                            fields[ck] = cs
        elif isinstance(v, list):
            vals = []
            for item in v:
                s = _scalar(item)
                if s is not None:
                    vals.append(s)
            if vals:
                fields[key] = " | ".join(vals)
            else:
                flatten_fields(v, fields, key, leaf_alias)
        else:
            s = _scalar(v)
            if s is not None:
                fields[key] = s


def parse_json_record(obj):
    ev = obj.get("Event", obj)
    system = ev.get("System", {}) or {}
    prov = system.get("Provider_attributes", {})
    provider = prov.get("Name", "") if isinstance(prov, dict) else (prov or system.get("Provider", ""))
    pguid = prov.get("Guid", "") if isinstance(prov, dict) else ""
    if not provider:
        provider = f"Guid:{pguid}" if pguid else "?"
    eid = system.get("EventID", "?")
    if isinstance(eid, dict):
        eid = eid.get("#text") or eid.get("text") or str(eid)
    channel = system.get("Channel")
    if not channel:
        channel = f"ETW:{provider}"
    tc = system.get("TimeCreated_attributes", {})
    tcreated = tc.get("SystemTime") if isinstance(tc, dict) else None
    rid = system.get("EventRecordID")
    computer = system.get("Computer")
    level = system.get("Level")

    fields = collections.OrderedDict()
    if not system.get("Channel"):
        fields["Task"] = str(system.get("Task", ""))
        fields["Opcode"] = str(system.get("Opcode", ""))
        fields["ProviderGuid"] = pguid
    ed = ev.get("EventData")
    if ed:
        flatten_fields(ed, fields, prefix="")
    ud = ev.get("UserData")
    if ud:
        flatten_fields(ud, fields, prefix="")
    ped = ev.get("ProcessingErrorData")
    if ped:
        flatten_fields(ped, fields, prefix="ProcessingErrorData")

    # Normalize positional <Data> (unnamed) into Data (joined) and Data[0], Data[1]...
    dkeys = [k for k in list(fields.keys()) if k == "Data" or k.startswith("Data.")]
    if dkeys:
        parts = []
        for dk in dkeys:
            val = fields.pop(dk)
            if val != "" and val is not None:
                parts.append(val)
        if parts:
            joined = " | ".join(parts)
            fields["Data"] = joined
            # if single <Data> item vs multiple separated by " | "
            fields["DataText"] = joined

    # Extract readable UTF-16LE strings from hex payloads (Binary / EventPayload / ComplexData)
    decoded_runs = []
    for k in ("Binary", "ProcessingErrorData.EventPayload", "ComplexData", "EventPayload"):
        if k in fields and isinstance(fields[k], str):
            hx = re.sub(r"[^0-9a-fA-F]", "", fields[k])
            if len(hx) >= 8 and len(hx) % 2 == 0:
                try:
                    b = binascii.unhexlify(hx)
                    u16 = b.decode("utf-16-le", errors="ignore")
                    runs = [r for r in re.findall(r"[\x20-\x7e]{4,}", u16)]
                    decoded_runs.extend(runs)
                except Exception:
                    pass
    if decoded_runs:
        # dedupe preserving order
        seen = set()
        uniq = []
        for r in decoded_runs:
            if r not in seen:
                seen.add(r)
                uniq.append(r)
        fields["DecodedStrings"] = " | ".join(uniq[:12])[:500]

    msg = None
    ri = ev.get("RenderingInfo")
    if isinstance(ri, dict):
        m = ri.get("Message")
        if isinstance(m, str):
            msg = " ".join(m.split())[:300]

    return {
        "channel": channel,
        "event_id": str(eid),
        "provider": provider or "?",
        "computer": computer,
        "time": tcreated,
        "record_id": str(rid) if rid is not None else None,
        "level": str(level) if level is not None else None,
        "fields": fields,
        "message": msg,
    }


def read_evtx(path, limit=None):
    rel = os.path.relpath(path, REPO)
    _load_manifest()
    idx = _REL_TO_IDX[rel]
    jpath = os.path.join(PARSED, f"{idx:03d}.jsonl")
    out = []
    with open(jpath, encoding="utf-8") as f:
        for i, line in enumerate(f):
            if limit is not None and i >= limit:
                break
            line = line.strip()
            if not line:
                continue
            try:
                out.append(parse_json_record(json.loads(line)))
            except Exception as e:
                out.append({"channel": "?", "event_id": "ERR", "provider": str(e), "fields": {}})
    return out
