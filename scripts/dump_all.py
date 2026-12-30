#!/usr/bin/env python3
"""Decode every upstream .evtx file to JSONL and build parsed/manifest.json.

The upstream corpus is intentionally NOT bundled in this repository. Fetch it
with `scripts/fetch_corpus.sh`, install the Rust `evtx_dump` CLI, then run:

    python3 scripts/dump_all.py

Requires only Python's standard library plus an external `evtx_dump` binary.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPO = Path(os.environ.get("EVTX_REPO_DIR", ROOT / "repo"))
DEFAULT_OUT = Path(os.environ.get("EVTX_PARSED_DIR", ROOT / "parsed"))


def find_evtx_dump(value: str) -> str:
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return str(candidate.resolve())
    resolved = shutil.which(value)
    if resolved:
        return resolved
    sys.exit(
        f"error: evtx_dump not found ({value!r}). Install the Rust evtx CLI "
        "(https://github.com/omerbenamram/evtx) and pass --evtx-dump /path/to/evtx_dump "
        "or put it on PATH."
    )


def discover(repo_dir: Path) -> list[str]:
    evtx_files: list[str] = []
    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for fn in sorted(files):
            if fn.lower().endswith(".evtx"):
                evtx_files.append(os.path.relpath(os.path.join(root, fn), repo_dir))
    evtx_files.sort()
    return evtx_files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO, help="upstream clone directory (default: <repo>/repo)")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="JSONL output directory (default: <repo>/parsed)")
    parser.add_argument("--evtx-dump", default=os.environ.get("EVTX_DUMP", "evtx_dump"), help="path to evtx_dump binary or command name")
    parser.add_argument("--workers", type=int, default=10)
    args = parser.parse_args()

    repo_dir = args.repo.resolve()
    out_dir = args.out.resolve()
    tool = find_evtx_dump(args.evtx_dump)
    if not repo_dir.is_dir():
        sys.exit(f"error: upstream directory not found: {repo_dir}. Run scripts/fetch_corpus.sh first.")
    out_dir.mkdir(parents=True, exist_ok=True)

    evtx_files = discover(repo_dir)
    if not evtx_files:
        sys.exit(f"error: no .evtx files under {repo_dir}")

    def process(idx_rel: tuple[int, str]) -> dict:
        idx, rel = idx_rel
        inp = repo_dir / rel
        out_path = out_dir / f"{idx:03d}.jsonl"
        cmd = [tool, "-o", "jsonl", "--separate-json-attributes", "-f", str(out_path), "--overwrite", str(inp)]
        p = subprocess.run(cmd, capture_output=True, text=True)
        stderr = p.stderr.strip()
        combo: Counter = Counter()
        n = 0
        bad_lines = 0
        if out_path.exists():
            with out_path.open("r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        ev = obj.get("Event", obj)
                        sys_ = ev.get("System", {}) or {}
                        prov = sys_.get("Provider", "")
                        if isinstance(prov, dict):
                            prov = prov.get("Name", "")
                        if not prov and isinstance(sys_.get("Provider_attributes"), dict):
                            prov = sys_["Provider_attributes"].get("Name", "")
                        ch = sys_.get("Channel", "")
                        eid = sys_.get("EventID", "")
                        if isinstance(eid, dict):
                            eid = eid.get("#text", "")
                        combo[(ch, str(prov), str(eid))] += 1
                        n += 1
                    except Exception:
                        bad_lines += 1
        return {
            "idx": idx,
            "rel_path": rel,
            "size_bytes": inp.stat().st_size,
            "returncode": p.returncode,
            "records": n,
            "bad_lines": bad_lines,
            "stderr_tail": stderr[-600:] if stderr else "",
            "combos": [
                {"channel": k[0], "provider": k[1], "event_id": k[2], "count": v}
                for k, v in combo.most_common()
            ],
        }

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
        futures = [ex.submit(process, (i, rel)) for i, rel in enumerate(evtx_files)]
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda x: x["idx"])

    manifest_path = out_dir / "manifest.json"
    manifest_path.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")

    total_recs = sum(r["records"] for r in results)
    rc_nonzero = [r for r in results if r["returncode"] != 0]
    zero_recs = [r for r in results if r["records"] == 0]
    bad_lines = sum(r["bad_lines"] for r in results)
    print(f"Files: {len(results)}, Total records: {total_recs}, Bad lines: {bad_lines}")
    print(f"Non-zero exit codes: {len(rc_nonzero)}")
    for r in rc_nonzero[:20]:
        print("  RC!=0:", r["idx"], r["rel_path"], r["returncode"], r["records"], r["stderr_tail"][-200:])
    print(f"Zero-record files: {len(zero_recs)}")
    for r in zero_recs:
        print("  ZERO:", r["idx"], r["rel_path"], r["stderr_tail"][-200:])
    print(f"Wrote {manifest_path}")


if __name__ == "__main__":
    main()
