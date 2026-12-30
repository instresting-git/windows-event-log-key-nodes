#!/usr/bin/env python3
import json, os, re, binascii, collections

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(ROOT)

manifest = json.load(open("parsed/manifest.json", encoding="utf-8"))
idx2rel = {m["idx"]: m["rel_path"] for m in manifest}

def dec_str(v):
    if v is None: return ""
    if isinstance(v, (int, float)): return str(v)
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, str): return v
    return None

def hex_strings(hx):
    if not isinstance(hx, str): return []
    hx2 = re.sub(r"[^0-9a-fA-F]", "", hx)
    if len(hx2) < 8 or len(hx2) % 2 != 0: return []
    try:
        b = binascii.unhexlify(hx2)
    except Exception:
        return []
    u = b.decode("utf-16-le", errors="ignore")
    runs = [s for s in re.findall(r"[\x20-\x7e]{3,}", u) if s.strip()]
    return runs[:10]

groups = {}
all_ed_keys_union = collections.Counter()
all_event_attr_keys = collections.Counter()
guid_only_providers = collections.Counter()

for m in manifest:
    rel = m["rel_path"]
    folder = rel.split("/")[0] if "/" in rel else "(根目錄)"
    with open(f"parsed/{m['idx']:03d}.jsonl", encoding="utf-8") as f:
        for line in f:
            obj = json.loads(line)
            ev = obj.get("Event") or obj
            s = ev.get("System") or {}
            pa = s.get("Provider_attributes") or {}
            prov_name = pa.get("Name") or ""
            if not prov_name and pa.get("EventSourceName"):
                prov_name = pa["EventSourceName"]
            guid = pa.get("Guid") or ""
            esn = pa.get("EventSourceName") or ""
            eid = s.get("EventID", "?")
            if isinstance(eid, dict): eid = eid.get("#text", "?")
            eid = str(eid)
            if isinstance(s.get("EventID"), dict):
                eid_attrs = {kk: vv for kk, vv in s["EventID"].items() if kk.endswith("_attributes")}
            else:
                eid_attrs = {}
            ch_present = "Channel" in s
            ch = s.get("Channel")
            ch_key = ch if ch else ("__ETW_EMPTY_CHANNEL__" if ch_present else "__ETW_NO_CHANNEL_KEY__")
            key = (ch_key, prov_name, guid, eid)
            if prov_name == "" and guid:
                guid_only_providers[(ch_key, guid)] += 1

            g = groups.setdefault(key, {
                "channel_raw": ch, "channel_key": ch_key,
                "provider_name": prov_name, "guid": guid, "eventsource_name": esn,
                "event_id": eid,
                "records": 0, "files": set(), "folders": collections.Counter(),
                "tasks": collections.Counter(), "opcodes": collections.Counter(),
                "levels": collections.Counter(), "versions": collections.Counter(),
                "keywords": collections.Counter(), "computers": set(),
                "named_fields": collections.defaultdict(lambda: {"nonempty": 0, "examples": collections.Counter(), "types": collections.Counter()}),
                "all_named_keys": set(),
                "unnamed_count": 0, "unnamed_samples": [], "unnamed_max_pos": 0,
                "binary_count": 0, "binary_decoded": collections.Counter(), "binary_hex_samples": [],
                "ud_containers": collections.Counter(), "ud_children": collections.defaultdict(collections.Counter), "ud_child_examples": collections.defaultdict(lambda: collections.Counter()),
                "other_children": collections.Counter(),
                "event_attr_keys": collections.Counter(), "eventid_attrs": collections.Counter(),
                "event_record_ids": []
            })
            g["records"] += 1
            g["files"].add(rel)
            g["folders"][folder] += 1
            g["tasks"][str(s.get("Task"))] += 1
            g["opcodes"][str(s.get("Opcode"))] += 1
            g["levels"][str(s.get("Level"))] += 1
            g["versions"][str(s.get("Version"))] += 1
            g["keywords"][str(s.get("Keywords"))] += 1
            if s.get("Computer"): g["computers"].add(str(s["Computer"]))
            for ak in (obj.get("Event_attributes") or {}).keys() if isinstance(obj, dict) else []:
                g["event_attr_keys"][ak] += 1
            for ea_k, ea_v in eid_attrs.items():
                g["eventid_attrs"][f"{ea_k}={ea_v}"] += 1
                all_event_attr_keys[ak] += 1

            ed = ev.get("EventData")
            if isinstance(ed, dict):
                non_attr_keys = [k for k in ed.keys() if not k.endswith("_attributes") and k != "Binary"]
                if "Data" in non_attr_keys and len(non_attr_keys) <= 2:
                    dv = ed["Data"]
                    vals = []
                    if isinstance(dv, dict):
                        t = dv.get("#text")
                        if isinstance(t, list): vals = [dec_str(x) or "" for x in t]
                        elif t is not None: vals = [dec_str(t) or ""]
                    elif isinstance(dv, list):
                        for x in dv:
                            if isinstance(x, dict):
                                vals.append(dec_str(x.get("#text")) or "")
                            else:
                                vals.append(dec_str(x) or "")
                    else:
                        vals = [dec_str(dv) or ""]
                    if len(non_attr_keys) == 1 and vals and vals[0] != "":
                        g["unnamed_count"] += 1
                        g["unnamed_max_pos"] = max(g["unnamed_max_pos"], len(vals))
                        if len(g["unnamed_samples"]) < 8:
                            g["unnamed_samples"].append(vals)
                    # handle any non-Data keys too
                    for k in non_attr_keys:
                        if k == "Data": continue
                        v = dec_str(ed[k])
                        g["all_named_keys"].add(k)
                        all_ed_keys_union[k] += 1
                        if v is not None:
                            g["named_fields"][k]["types"][type(ed[k]).__name__] += 1
                            if v != "":
                                g["named_fields"][k]["nonempty"] += 1
                                if v in g["named_fields"][k]["examples"] or len(g["named_fields"][k]["examples"]) < 200:
                                    g["named_fields"][k]["examples"][v] += 1
                else:
                    for k in non_attr_keys:
                        g["all_named_keys"].add(k)
                        all_ed_keys_union[k] += 1
                        v = dec_str(ed[k])
                        if v is not None:
                            g["named_fields"][k]["types"][type(ed[k]).__name__] += 1
                            if v != "":
                                g["named_fields"][k]["nonempty"] += 1
                                if v in g["named_fields"][k]["examples"] or len(g["named_fields"][k]["examples"]) < 200:
                                    g["named_fields"][k]["examples"][v] += 1
                        else:
                            # nested dict inside EventData (rare)
                            g["other_children"][f"EventData.{k}(dict/list)"] += 1
            elif ed is not None:
                g["other_children"][f"EventData(type={type(ed).__name__})"] += 1

            if "Binary" in ed if isinstance(ed, dict) else False:
                g["binary_count"] += 1
                b = ed.get("Binary")
                if isinstance(b, str) and len(g["binary_hex_samples"]) < 3:
                    g["binary_hex_samples"].append(b[:80])
                for r in hex_strings(b):
                    g["binary_decoded"][r] += 1
            # Binary might be sibling of EventData in ev or in ed
            if isinstance(ed, dict) and "Binary" in ed:
                pass

            ud = ev.get("UserData")
            if isinstance(ud, dict):
                for ck, cv in ud.items():
                    if ck.endswith("_attributes"): continue
                    g["ud_containers"][ck] += 1
                    if isinstance(cv, dict):
                        for kk, vv in cv.items():
                            if kk.endswith("_attributes"): continue
                            vs = dec_str(vv) or (json.dumps(vv, ensure_ascii=False)[:100] if vv is not None else "")
                            g["ud_children"][ck][kk] += 1
                            if vs != "" and len(g["ud_child_examples"][(ck, kk)]) < 50:
                                g["ud_child_examples"][(ck, kk)][vs] += 1
                    elif cv is not None:
                        g["ud_children"][ck]["(text)"] += 1
                        sval = dec_str(cv) or ""
                        if sval and len(g["ud_child_examples"][(ck, "(text)")]) < 50:
                            g["ud_child_examples"][(ck, "(text)")][sval] += 1

            for ck in ev.keys():
                if ck not in ("System", "EventData", "UserData"):
                    g["other_children"][ck] += 1

# Serialize cleanly
out = []
for key, g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1], int(kv[0][3]) if kv[0][3].isdigit() else 999999)):
    ch_label = g["channel_raw"] if g["channel_raw"] else ("(Channel 元素為空 <Channel/>)" if g["channel_key"] == "__ETW_EMPTY_CHANNEL__" else "(無 Channel 元素)")
    fields_summary = []
    for k in sorted(g["all_named_keys"]):
        nf = g["named_fields"][k]
        examples = [v for v, _ in nf["examples"].most_common(6)][:4]
        fields_summary.append({
            "name": k, "nonempty": nf["nonempty"], "total": g["records"],
            "examples": examples[:4],
            "max_example_len": max((len(e) for e in examples), default=0),
            "truncated_examples": [ (e[:110] + "…") if len(e) > 110 else e for e in examples[:4] ],
            "types": dict(nf["types"])
        })
    ud_summary = []
    for cname, cnt in g["ud_containers"].most_common():
        kids = []
        for k in g["ud_children"][cname].keys():
            ex = list(g["ud_child_examples"][(cname, k)].keys())[:3]
            kids.append({"name": k, "examples": [ (e[:100] + "…") if len(e)>100 else e for e in ex ]})
        ud_summary.append({"container": cname, "count": cnt, "children": kids})
    # provider xml attr check
    out.append({
        "channel": ch_label, "channel_raw": g["channel_raw"], "channel_missing": g["channel_raw"] is None,
        "provider_name": g["provider_name"], "provider_guid": g["guid"], "eventsource_name": g["eventsource_name"],
        "event_id": g["event_id"], "records": g["records"], "file_count": len(g["files"]),
        "all_files": sorted(g["files"]),
        "folders": dict(g["folders"]),
        "tasks": dict(g["tasks"].most_common()), "opcodes": dict(g["opcodes"].most_common()),
        "levels": dict(g["levels"].most_common()), "versions": dict(g["versions"].most_common()),
        "keywords_top": dict(g["keywords"].most_common(5)),
        "computers": sorted(g["computers"]),
        "fields": fields_summary,
        "unnamed_records": g["unnamed_count"], "unnamed_max_pos": g["unnamed_max_pos"],
        "unnamed_samples": g["unnamed_samples"],
        "binary_count": g["binary_count"], "binary_hex_samples": g["binary_hex_samples"],
        "binary_decoded_top": [s for s, _ in g["binary_decoded"].most_common(8)],
        "user_data": ud_summary,
        "other_children": dict(g["other_children"]),
        "event_attr_keys": dict(g["event_attr_keys"]), "eventid_attrs": dict(g["eventid_attrs"]),
    })

json.dump(out, open("analysis/master_eid_table.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)

# Also save canonical Provider Guid lookup
pguid_map = collections.defaultdict(lambda: {"names": collections.Counter(), "channels": collections.Counter(), "eids": collections.Counter()})
for row in out:
    key = row["provider_guid"] or f"NO_GUID::{row['provider_name']}"
    pguid_map[key]["names"][row["provider_name"]] += row["records"]
    pguid_map[key]["channels"][row["channel"]] += row["records"]
    pguid_map[key]["eids"][row["event_id"]] += row["records"]
prov_summary = []
for k, v in sorted(pguid_map.items(), key=lambda kv: -sum(kv[1]["names"].values())):
    prov_summary.append({
        "guid": k if not k.startswith("NO_GUID::") else "",
        "names": [n for n, _ in v["names"].most_common()],
        "channels": dict(v["channels"]),
        "event_ids": sorted(v["eids"].keys(), key=lambda x: int(x) if x.isdigit() else 999999),
        "records": sum(v["names"].values())
    })
json.dump(prov_summary, open("analysis/provider_summary.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)

print(f"Wrote {len(out)} distinct (channel, provider, guid, event_id) rows to analysis/master_eid_table.json")
print(f"Distinct providers/GUIDs: {len(prov_summary)}")
print("Event_attributes keys:", dict(all_event_attr_keys))
print("Guid-only providers (no Name in System.Provider):", dict(guid_only_providers))

print("\n=== Providers summary ===")
for p in prov_summary:
    print(f"GUID={p['guid'] or '(none)'} names={p['names']} recs={p['records']} ch={list(p['channels'].keys())} eids={p['event_ids']}")
