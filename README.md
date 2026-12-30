# Windows Event Log 關鍵節點：Medium 文章一的資料處理程式

對應 Medium 文章 **《Windows Event Log 的關鍵節點在哪裡？──從 278 份攻擊樣本反推可操作的偵測節點》** 的獨立程式碼與重現用資料。

- 中文文章：[`medium/01_windows_event_log_key_nodes.md`](medium/01_windows_event_log_key_nodes.md)
- English article: [`medium/01_windows_event_log_key_nodes_en.md`](medium/01_windows_event_log_key_nodes_en.md)
- 文章圖 1：[`medium/assets/fig1_named_channel_volume.png`](medium/assets/fig1_named_channel_volume.png)

本 repo 只包含**自行撰寫的程式碼、彙整統計與文章**。上游 `sbousseaden/evtx-attack-samples` 語料（278 份 `.evtx`，GPLv3）**不隨 repo 散布**；`scripts/fetch_corpus.sh` 會在需要時把固定 commit 抓進已忽略的 `repo/`。

## 這個 repo 的資料流

```text
upstream evtx-attack-samples @ 4ceed2f4…
        │  scripts/fetch_corpus.sh
        ▼
repo/  ── scripts/dump_all.py（外部 evtx_dump CLI）──▶ parsed/manifest.json + parsed/NNN.jsonl
        │                                                         │
        │                         scripts/analyze_parsed.py ◀─────┘
        ▼
analysis/channel_eid_stats.json + analysis/article1_metrics.json
        │
        ▼
scripts/make_fig1.py ──▶ medium/assets/fig1_named_channel_volume.png
```

文章核心數字（可由上述流程重建）：

| 項目 | 數值 |
|---|---:|
| EVTX 檔數 | 278 |
| 事件總數 | 37,364 |
| `(Channel, Provider, Event ID)` log-node 組合 | 150 |
| 無 `System.Channel` 的原始 ETW-RPC 事件 | 29,524（79.0%，分布於 2 檔） |
| 具名 named-channel 事件 | 7,840（由總數扣除 raw ETW 所得） |
| 解析失敗 | 0 |

> 注意：文章圖 1 的長條圖只列 **named channels**；`analysis/channel_eid_stats.json` 則包含 7 個被正規化為 `ETW-RAW (System.Channel missing)` 的 raw 節點，兩者合計才是 37,364 筆。

## 目錄

| 路徑 | 用途 |
|---|---|
| `medium/01_windows_event_log_key_nodes.md` | 中文文章原文（與 Medium 版一致） |
| `medium/01_windows_event_log_key_nodes_en.md` | 英文對照版 |
| `medium/assets/fig1_named_channel_volume.png` | 文章圖 1（1440×880） |
| `scripts/fetch_corpus.sh` | 抓取上游語料並切到 pinned commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` |
| `scripts/dump_all.py` | 平行呼叫 `evtx_dump` 解碼所有 EVTX，產生 `parsed/manifest.json` 與 JSONL |
| `scripts/analyze_parsed.py` | 從 `parsed/` 重建聚合統計 `analysis/channel_eid_stats.json`、`analysis/article1_metrics.json` |
| `scripts/make_fig1.py` | 由聚合統計重畫文章圖 1（Pillow） |
| `scripts/build_master_dictionary.py` | 深入報告用：建立跨檔 Provider/EventID/欄位字典 |
| `scripts/build_auto_cards.py` | 深入報告用：產生每檔自動節點卡 |
| `scripts/build_node_reference.py` | 深入報告用：產生節點總表（Markdown/JSON/CSV） |
| `scripts/common.py`、`scripts/dossier.py` | 深入報告用：共用欄位抽取與逐批 dossier |
| `scripts/validate_notes.py` | 深入報告用：驗證研究筆記中的 XPath 語法與欄位存在性 |
| `scripts/verify_xpath_hits.py` | 深入報告用：用 `lxml` 實跑 XPath 命中數（需 `lxml`） |
| `analysis/channel_eid_stats.json` | 已提交的聚合統計（150 rows，來自 `parsed/`，不含原始事件） |
| `analysis/article1_metrics.json` | 已提交的文章指標摘要（圖表與表格引用值） |
| `analysis/eid_lookup_index.json`、`analysis/1102_positions.json`、`analysis/notes/` | XPath/1102 深入驗證所需的小型研究輸入資料 |

## 重現方式

需求：Python 3.10+、`git`、可用的 Rust [`evtx`](https://github.com/omerbenamram/evtx) 命令列工具 `evtx_dump`（放在 `PATH`，或用 `--evtx-dump /path/to/evtx_dump` 指定）。核心腳本無第三方 Python 套件；畫圖需要 Pillow，深入 XPath 驗證需要 lxml。

```bash
# 1) 安裝相依（只有畫圖/Pillow、XPath/lxml 需要；見 requirements.txt）
python3 -m pip install -r requirements.txt

# 2) 抓上游語料（GPLv3；只會下載到被 .gitignore 忽略的 repo/）
bash scripts/fetch_corpus.sh

# 3) 解碼所有 EVTX（--evtx-dump 可指定執行檔）
python3 scripts/dump_all.py --evtx-dump /path/to/evtx_dump
# 預期輸出：Files: 278, Total records: 37364, Bad lines: 0 / parse failures: 0

# 4) 重建聚合統計與文章圖 1
python3 scripts/analyze_parsed.py
python3 scripts/make_fig1.py
# 生成 analysis/channel_eid_stats.json、analysis/article1_metrics.json、
# medium/assets/fig1_named_channel_volume.png
```

若你手上已經有乾淨解析好的 `parsed/`（`manifest.json` + `000.jsonl`…），可以跳過 2–3 步；`scripts/analyze_parsed.py --parsed /path/to/parsed` 與 `scripts/dump_all.py --repo ... --out ...` 都支援自訂路徑。

### 重跑深入報告（可選）

以下腳本供文章背後的作業流程（章節/節點卡/XPath 抽驗）使用，輸出是大型衍生產物、不隨 repo 提交：

```bash
python3 scripts/build_master_dictionary.py   # 需要 parsed/
python3 scripts/build_auto_cards.py          # 需要 parsed/ + analysis/1102_positions.json
python3 scripts/build_node_reference.py      # 需要 analysis/master_eid_table.json
python3 scripts/validate_notes.py            # 需要 analysis/eid_lookup_index.json + notes/
python3 scripts/verify_xpath_hits.py         # 需要 lxml + parsed/ + notes/
# 可選：python3 scripts/dossier.py           # 需要 repo/（原始 EVTX）+ parsed/
```

`scripts/dump_all.py` 可用環境變數 `EVTX_DUMP` 指定解碼器；`common.py` 接受 `EVTX_REPO_DIR` / `EVTX_PARSED_DIR` 覆寫預設的 `repo/`、`parsed/`。

## 方法備註與限制

- `evtx_dump` 使用 `-o jsonl --separate-json-attributes`，保留 `System.Provider_attributes.Name/Guid`、`EventData`/`UserData` 等屬性；`channel_eid_stats.json` 的 raw ETW 節點統一命名為 `ETW-RAW (System.Channel missing)`。
- `analysis/channel_eid_stats.json` 的 `all_files` 來自實際掃到的每個檔案；同一 channel 的獨立檔案數是 `all_files` 的聯集，不是把各 EventID 的 `files` 數字相加。
- 278 檔均成功解碼；圖 1 與文章的數字都是這個 pinned 語料的描述統計，**不是**企業環境的事件量基準或誤報率。
- 文章原始研究亦包含手寫的事件節點筆記與 XPath 抽驗；此 repo 只帶再現所需的程式與小型輸入資料，完整長篇報告不是此文章 repo 的必要輸出。
- 本 repo 自製程式碼與文章以 MIT 授權（見 `LICENSE`）；上游語料為其作者以 GPLv3 釋出，使用時請遵循上游授權。
