# Windows Event Log Key Nodes: Data Processing Code for Medium Article 1

Standalone code and reproducibility data for the Medium article **“Where Are the Critical Nodes in Windows Event Logs? Reverse-Engineering Actionable Detection Nodes from 278 Attack Samples”**.

![Article 1 preview: Windows Event Log Key Nodes](medium/assets/preview.png)

**Languages:** English (this page) · [Traditional Chinese](README.md)

> License: [MIT + No Capture License (MITNC-1.1)](https://github.com/the-shop/mitnc) (SPDX: `LicenseRef-MITNC-1.1`; source-available, not an OSI-approved open-source license). See [`LICENSE`](LICENSE) for the full text.

- Article Figure 1: [`medium/assets/fig1_named_channel_volume.png`](medium/assets/fig1_named_channel_volume.png)
- §4.1 High-Value Node Quick Reference image (English): [`medium/assets/fig_quick_reference_en.png`](medium/assets/fig_quick_reference_en.png)
- §4.1 High-Value Node Quick Reference image (Traditional Chinese): [`medium/assets/fig_quick_reference_zh.png`](medium/assets/fig_quick_reference_zh.png)
- Repository preview image: [`medium/assets/preview.png`](medium/assets/preview.png)

This repository contains only **the code, aggregate statistics, figures, and reproducibility documentation written by the author**; the Medium article itself is not included. The upstream [`sbousseaden/evtx-attack-samples`](https://github.com/sbousseaden/evtx-attack-samples) corpus (278 `.evtx` files, GPLv3) is **not redistributed here**; `scripts/fetch_corpus.sh` fetches the pinned commit into the git-ignored `repo/` directory when needed.

## Data Flow

```text
upstream evtx-attack-samples @ 4ceed2f4…
        │  scripts/fetch_corpus.sh
        ▼
repo/  ── scripts/dump_all.py (external evtx_dump CLI) ──▶ parsed/manifest.json + parsed/NNN.jsonl
        │                                                         │
        │                         scripts/analyze_parsed.py ◀─────┘
        ▼
analysis/channel_eid_stats.json + analysis/article1_metrics.json
        │
        ▼
scripts/make_fig1.py ──▶ medium/assets/fig1_named_channel_volume.png
        │
        ▼
scripts/validate_article_claims.py ──▶ analysis/article1_claim_checks.json
```

Core numbers from the article (all reproducible from the flow above):

| Item | Value |
|---|---:|
| EVTX files | 278 |
| Total events | 37,364 |
| `(Channel, Provider, Event ID)` log-node combinations | 150 |
| Raw ETW-RPC events with no `System.Channel` | 29,524 (79.0%, across 2 files) |
| Named-channel events | 7,840 (total minus raw ETW records) |
| Parse failures | 0 |

> Note: Figure 1's bar chart lists only **named channels**; `analysis/channel_eid_stats.json` also contains 7 raw nodes normalized as `ETW-RAW (System.Channel missing)`, and both groups together account for all 37,364 records.

## Contents

| Path | Purpose |
|---|---|
| `medium/assets/preview.png` | Repository / social preview cover (1200×630, English in-image text) |
| `medium/assets/fig1_named_channel_volume.png` | Article Figure 1 (1440×880) |
| `medium/assets/fig_quick_reference_en.png` | §4.1 High-Value Node Quick Reference (English, 1800×2223; rendered from table data) |
| `medium/assets/fig_quick_reference_zh.png` | §4.1 High-Value Node Quick Reference (Traditional Chinese, 1800×2043; rendered from table data) |
| `scripts/fetch_corpus.sh` | Fetch the upstream corpus and check out the pinned commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` |
| `scripts/dump_all.py` | Decode all EVTX files in parallel with `evtx_dump`, producing `parsed/manifest.json` and JSONL |
| `scripts/analyze_parsed.py` | Rebuild aggregate statistics `analysis/channel_eid_stats.json` and `analysis/article1_metrics.json` from `parsed/` |
| `scripts/make_fig1.py` | Re-render Article Figure 1 from the aggregate statistics (Pillow) |
| `scripts/make_preview.py` | Re-render the repository preview cover from `analysis/article1_metrics.json` (Pillow) |
| `scripts/make_quick_reference_figure.py` | Render the English and Traditional Chinese §4.1 quick-reference images from `analysis/quick_reference_table.json` (HTML/CSS + headless Chrome) |
| `scripts/validate_article_claims.py` | Re-verify Article 1's factual claims (BITS fields, 1102, WMI, PsExec, 7036, time range, etc.; standard library only) |
| `scripts/build_master_dictionary.py` | Deep-dive report helper: build a cross-file Provider/EventID/field dictionary |
| `scripts/build_auto_cards.py` | Deep-dive report helper: generate one automatic node card per file |
| `scripts/build_node_reference.py` | Deep-dive report helper: generate the node reference table (Markdown/JSON/CSV) |
| `scripts/common.py`, `scripts/dossier.py` | Deep-dive report helpers: shared field extraction and batched dossiers |
| `scripts/validate_notes.py` | Deep-dive report helper: validate XPath syntax and field existence in research notes |
| `scripts/verify_xpath_hits.py` | Deep-dive report helper: run XPath queries against parsed events and count hits (requires `lxml`) |
| `analysis/channel_eid_stats.json` | Committed aggregate statistics (150 rows, derived from `parsed/`; no raw events included) |
| `analysis/article1_metrics.json` | Committed article metrics summary (values referenced by figures and tables) |
| `analysis/quick_reference_table.json` | English and Traditional Chinese §4.1 table content (15 node families: node names, key fields, detection notes) |
| `analysis/article1_claim_checks.json` | Article 1 claim-validation report (34 checks, all PASS) |
| `analysis/eid_lookup_index.json`, `analysis/1102_positions.json`, `analysis/notes/` | Small research inputs used by the deep XPath/1102 verification |

## Reproducing the Results

Requirements: Python 3.10+, `git`, and the Rust [`evtx`](https://github.com/omerbenamram/evtx) CLI tool `evtx_dump` (on `PATH`, or pass `--evtx-dump /path/to/evtx_dump`). Core scripts need no third-party Python packages; figure generation needs Pillow, rendering the §4.1 quick-reference images additionally needs Google Chrome/Chromium (or `CHROME_BIN`), and deep XPath verification needs lxml.

```bash
# 1) Install dependencies (only Pillow for figures and lxml for XPath verification; see requirements.txt)
python3 -m pip install -r requirements.txt

# 2) Fetch the upstream corpus (GPLv3; downloads only into git-ignored repo/)
bash scripts/fetch_corpus.sh

# 3) Decode all EVTX files (--evtx-dump can point to the executable)
python3 scripts/dump_all.py --evtx-dump /path/to/evtx_dump
# Expected output: Files: 278, Total records: 37364, Bad lines: 0 / parse failures: 0

# 4) Rebuild aggregate statistics and Article Figure 1
python3 scripts/analyze_parsed.py
python3 scripts/make_fig1.py
# Produces analysis/channel_eid_stats.json, analysis/article1_metrics.json,
# and medium/assets/fig1_named_channel_volume.png

# 5) Re-render the §4.1 quick-reference images from analysis/quick_reference_table.json
python3 scripts/make_quick_reference_figure.py
# Produces medium/assets/fig_quick_reference_en.png and
# medium/assets/fig_quick_reference_zh.png

# 6) Re-verify Article 1's claims against the corpus (BITS, 1102, WMI, PsExec, 7036, time range, etc.)
python3 scripts/validate_article_claims.py --parsed parsed \
  --out analysis/article1_claim_checks.json
# Expected output: 34/34 checks passed

# 7) Optional: re-render the repository preview cover (Pillow)
python3 scripts/make_preview.py
# Produces medium/assets/preview.png (1200×630)
```

If you already have a cleanly parsed `parsed/` directory (`manifest.json` + `000.jsonl`…), you can skip steps 2–3; both `scripts/analyze_parsed.py --parsed /path/to/parsed` and `scripts/dump_all.py --repo ... --out ...` accept custom paths.

### Rerun Deep-Dive Reports (Optional)

The following scripts support the workflow behind the article (chapters, node cards, XPath spot checks). Their outputs are large derived artifacts and are not committed to the repo:

```bash
python3 scripts/build_master_dictionary.py   # requires parsed/
python3 scripts/build_auto_cards.py          # requires parsed/ + analysis/1102_positions.json
python3 scripts/build_node_reference.py      # requires analysis/master_eid_table.json
python3 scripts/validate_notes.py            # requires analysis/eid_lookup_index.json + notes/
python3 scripts/verify_xpath_hits.py         # requires lxml + parsed/ + notes/
# Optional: python3 scripts/dossier.py       # requires repo/ (raw EVTX) + parsed/
```

`scripts/dump_all.py` accepts the `EVTX_DUMP` environment variable to specify the decoder; `common.py` accepts `EVTX_REPO_DIR` / `EVTX_PARSED_DIR` to override the default `repo/` and `parsed/` paths.

## Article Errata and Validation (2026-12-30)

Both language versions of Article 1 were re-checked against all 278 files and 37,364 events in `parsed/` and corrected as follows. `scripts/validate_article_claims.py` locks in these facts with 34 automated checks; the report is in `analysis/article1_claim_checks.json`:

- **Security Level**: Security events are not all Level 0. In this corpus, 1,553 Security records are Level 0; the only exception is the 24 `1102` log-clearing records (Level 4).
- **BITS**: EID 3 and 4 do not have `url`. EID 3 is a job property event (255 records with `jobId/jobOwner/jobTitle/processId/processPath`, 2 with `string/string2/string3`); EID 4 reports traffic statistics. EID 59/60 `url` is the SetNotifyCmdLine target, and EID 61 has no `NotifyCmdLine` field. `persist_bitsadmin` contains only BITS events (`backdoor`/`hola` → local `cmd.exe`); the actual `/setnotifycmdline AtomicBITS ...` command line is in a Sysmon EID 1 record in `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx`.
- **Absent events**: 4103, 4726, 4728, and 4756 have 0 records in this corpus and are no longer listed as observed events.
- **PsExec**: None of the 4 `PSEXESVC.exe` Sysmon EID 1 records has `-service` in `CommandLine`; only 1 has `services.exe` as `ParentImage`.
- **WMI EID 20 and namespaces**: EID 20 has fields `Operation/User/Name/Type/Destination`, not `CommandLine`/`Script`; `Type` is `Command Line` (4 records) or `Script` (1). All 4 Sysmon EID 19 `EventNamespace` values are `root\CimV2`/`root\cimv2` (samples `AtomicRedTeam-WMIPersistence-Example` and `BotFilter82`). `root\subscription` appears only in Sysmon EID 1 WMIC command lines (6 records) and in Sysmon EID 21 `Filter`/`Consumer` fields (3 events), never in Security. Security 4662 (33 records, `ObjectServer='DS'`, `ObjectName='%{GUID}'`) and 5136 (42 records with AD DS `ObjectDN`) are directory-service objects, not WMI audit events.
- **`0x147a`**: Only 1 record in this corpus: the Frida helper `frida-winjector-helper-32.exe` accessing `TeamViewer.exe`. It is an attack tool, not a normal tool. In addition, `samba` appears 0 times in Sysmon and was removed from the mislabeled `RuleName` examples.
- **1102**: All 24 records are at the start of their files; Security `System.Security@UserID` is empty in every record. 20 files have a next record with RID+1; the other 4 skip RIDs but the next record is still an attack event. RID continuity alone is not sufficient.
- **7036 Binary**: In raw XML, the Base64 `VwBlAHIAUwB2AGMALwA0AAAA` decodes to UTF-16LE `WerSvc/4` (running); in parsed JSONL it is already hex (`5700650072005300760063002F0034000000`).
- **XPath and time range**: `band()` was not replayed record-by-record in Event Viewer for this corpus. The lsass example's `TargetImage` was changed to lowercase `C:\Windows\system32\lsass.exe` (25 records use this; 3 use lowercase `windows\system32`; none uses capitalized `System32`), with a note that XPath `=` is case-sensitive. The observed time range is 2017-06-09 (Security 4794) to 2023-01-24 (Security 4799).
- **Account and authentication wording**: 4741 means a computer account was created (1 record here, `DC012$`), while 4742 means a computer account was changed (8 records). 4776 is NTLM credential validation; all 12 records in this corpus have `Status=0x0` (success), so they are not validation failures.

## Method Notes and Limitations

- `evtx_dump` uses `-o jsonl --separate-json-attributes`, preserving attributes such as `System.Provider_attributes.Name/Guid` and `EventData`/`UserData`. Raw ETW nodes in `channel_eid_stats.json` are normalized under the name `ETW-RAW (System.Channel missing)`.
- `all_files` in `analysis/channel_eid_stats.json` comes from every file actually scanned; the distinct-file count for a channel is the union of `all_files`, not the sum of each EventID's `files` count.
- All 278 files decoded successfully; Figure 1 and the article numbers are descriptive statistics of this pinned corpus, **not** a baseline for event volume or false-positive rates in enterprise environments.
- The original research also included handwritten event-node notes and XPath spot checks; this repo carries only the code and small input data needed to reproduce the article, not the full long-form report.
- `analysis/notes/` contains archived raw research notes and may retain preliminary values that were not adopted; public article claims are governed by the Chinese/English articles published on Medium and the 34 checks in `scripts/validate_article_claims.py`.
- The code, figures, and documentation authored in this repo are licensed under the [MIT + No Capture License (MITNC-1.1)](https://github.com/the-shop/mitnc) (SPDX: `LicenseRef-MITNC-1.1`; source-available, not an OSI-approved open-source license; `LICENSE` is the unmodified MITNC-1.1 text except for the copyright holder line, replaced per the official instructions to identify this repo). The upstream `sbousseaden/evtx-attack-samples` corpus is released by its authors under GPLv3, is not included in this repo, and remains subject to its own license.
