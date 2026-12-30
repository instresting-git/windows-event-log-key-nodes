#!/usr/bin/env python3
"""Rebuild Article 1's aggregated channel/EventID statistics from parsed JSONL.

Outputs:
  - analysis/channel_eid_stats.json : one row per (Channel, Provider, Event ID)
  - analysis/article1_metrics.json  : headline numbers used by the article/figure

Reads only parsed/*.jsonl and parsed/manifest.json produced by dump_all.py.
All values are counts from the corpus; no event content is fabricated.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW_CHANNEL = "ETW-RAW (System.Channel missing)"
UPSTREAM_COMMIT = "4ceed2f4706daf601c212a8f91c113dd85349a2c"


def scalar(value) -> str:
    if value is None:
        return "None"
    if isinstance(value, dict):
        for key in ("#text", "text", "value", "Value"):
            if key in value and not isinstance(value[key], (dict, list)):
                return str(value[key])
        return str(value)
    return str(value)


def parse_event(obj: dict) -> dict:
    ev = obj.get("Event", obj)
    system = ev.get("System", {}) or {}
    attrs = system.get("Provider_attributes")
    attrs = attrs if isinstance(attrs, dict) else {}
    provider = attrs.get("Name", "") or ""
    if not provider:
        raw_provider = system.get("Provider", "")
        provider = raw_provider.get("Name", "") if isinstance(raw_provider, dict) else str(raw_provider or "")
    guid = attrs.get("Guid")
    channel = system.get("Channel") or RAW_CHANNEL
    return {
        "channel": channel,
        "provider": provider,
        "event_id": scalar(system.get("EventID", "")),
        "guid": guid,
        "task": scalar(system.get("Task")),
        "opcode": scalar(system.get("Opcode")),
        "level": scalar(system.get("Level")),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--parsed", type=Path, default=ROOT / "parsed", help="directory containing manifest.json and NNN.jsonl")
    parser.add_argument("--out", type=Path, default=ROOT / "analysis", help="output directory (default: <repo>/analysis)")
    args = parser.parse_args()

    parsed = args.parsed.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    manifest = json.loads((parsed / "manifest.json").read_text(encoding="utf-8"))
    groups: dict[tuple[str, str, str], dict] = {}
    bad_lines = 0
    files_with_bad_lines = 0
    for m in sorted(manifest, key=lambda r: int(r["idx"])):
        idx = int(m["idx"])
        rel = m["rel_path"]
        jpath = parsed / f"{idx:03d}.jsonl"
        file_bad = 0
        with jpath.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = parse_event(json.loads(line))
                except Exception:
                    bad_lines += 1
                    file_bad += 1
                    continue
                key = (rec["channel"], rec["provider"], rec["event_id"])
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {
                        "channel": rec["channel"],
                        "provider": rec["provider"],
                        "event_id": rec["event_id"],
                        "guids": set(),
                        "files": set(),
                        "records": 0,
                        "tasks": Counter(),
                        "opcodes": Counter(),
                        "levels": Counter(),
                    }
                g["records"] += 1
                g["files"].add(rel)
                if rec["guid"]:
                    g["guids"].add(str(rec["guid"]))
                g["tasks"][rec["task"]] += 1
                g["opcodes"][rec["opcode"]] += 1
                g["levels"][rec["level"]] += 1
        if file_bad:
            files_with_bad_lines += 1

    stats = []
    for g in sorted(groups.values(), key=lambda x: (x["channel"], x["provider"], x["event_id"])):
        all_files = sorted(g["files"])
        stats.append({
            "channel": g["channel"],
            "provider": g["provider"],
            "event_id": g["event_id"],
            "guids": sorted(g["guids"]),
            "files": len(all_files),
            "records": g["records"],
            "tasks": [[k, v] for k, v in g["tasks"].most_common()],
            "opcodes": [[k, v] for k, v in g["opcodes"].most_common()],
            "levels": [[k, v] for k, v in g["levels"].most_common()],
            "sample_files": all_files[:5],
            "all_files": all_files,
        })

    total_records = sum(r["records"] for r in stats)
    raw_records = sum(r["records"] for r in stats if r["channel"] == RAW_CHANNEL)
    named_records = total_records - raw_records
    channel_files: dict[str, set[str]] = defaultdict(set)
    channel_records: Counter = Counter()
    for r in stats:
        channel_files[r["channel"]].update(r["all_files"])
        channel_records[r["channel"]] += r["records"]
    channels = [
        {
            "channel": ch,
            "records": channel_records[ch],
            "files": len(channel_files[ch]),
            "is_raw_etw": ch == RAW_CHANNEL,
        }
        for ch in sorted(channel_records, key=lambda c: (-channel_records[c], c))
    ]
    metrics = {
        "source": "https://github.com/sbousseaden/evtx-attack-samples",
        "upstream_commit": UPSTREAM_COMMIT,
        "decoder": "evtx_dump -o jsonl --separate-json-attributes",
        "evtx_files": len(manifest),
        "total_records": total_records,
        "raw_etw_channel": RAW_CHANNEL,
        "raw_etw_records": raw_records,
        "raw_etw_share_pct": round(100.0 * raw_records / total_records, 1) if total_records else 0.0,
        "named_channel_records": named_records,
        "log_node_combinations": len(stats),
        "parse_failures": sum(1 for m in manifest if int(m.get("returncode", 0)) != 0),
        "bad_lines": bad_lines,
        "zero_record_files": sum(1 for m in manifest if int(m.get("records", 0)) == 0),
        "channels": channels,
    }

    (out / "channel_eid_stats.json").write_text(json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    (out / "article1_metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"files={len(manifest)} records={total_records} bad_lines={bad_lines} combinations={len(stats)}")
    print(f"raw_etw_records={raw_records} ({metrics['raw_etw_share_pct']}%) named_channel_records={named_records}")
    print(f"Wrote {out / 'channel_eid_stats.json'} and {out / 'article1_metrics.json'}")


if __name__ == "__main__":
    main()
