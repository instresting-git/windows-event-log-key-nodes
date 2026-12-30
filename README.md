# Windows Event Log 關鍵節點：Medium 文章一的資料處理程式

對應 Medium 文章 **《Windows Event Log 的關鍵節點在哪裡？──從 278 份攻擊樣本反推可操作的偵測節點》** 的獨立程式碼與重現用資料。

![文章一預覽封面：Windows Event Log Key Nodes](medium/assets/preview.png)

**語言：** 繁體中文（本頁） · [English](README_EN.md)

> 授權：[MIT + No Capture License (MITNC-1.1)](https://github.com/the-shop/mitnc)（SPDX：`LicenseRef-MITNC-1.1`；source-available，非 OSI 開源授權）。全文見 [`LICENSE`](LICENSE)。

- 文章圖 1：[`medium/assets/fig1_named_channel_volume.png`](medium/assets/fig1_named_channel_volume.png)
- §4.1 高價值節點速查表圖（English）：[`medium/assets/fig_quick_reference_en.png`](medium/assets/fig_quick_reference_en.png)
- §4.1 高價值節點速查表圖（繁體中文）：[`medium/assets/fig_quick_reference_zh.png`](medium/assets/fig_quick_reference_zh.png)
- Repo 預覽封面：[`medium/assets/preview.png`](medium/assets/preview.png)

本 repo 只包含**自行撰寫的程式碼、彙整統計、圖表與重現文件**；Medium 文章原文不隨 repo 散布。上游 `sbousseaden/evtx-attack-samples` 語料（278 份 `.evtx`，GPLv3）**不隨 repo 散布**；`scripts/fetch_corpus.sh` 會在需要時把固定 commit 抓進已忽略的 `repo/`。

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
        │
        ▼
scripts/validate_article_claims.py ──▶ analysis/article1_claim_checks.json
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
| `medium/assets/preview.png` | Repo／社群預覽封面（1200×630，圖內英文） |
| `medium/assets/fig1_named_channel_volume.png` | 文章圖 1（1440×880） |
| `medium/assets/fig_quick_reference_en.png` | §4.1 高價值節點速查表（English，1800×2223；由表格資料渲染） |
| `medium/assets/fig_quick_reference_zh.png` | §4.1 高價值節點速查表（繁體中文，1800×2043；由表格資料渲染） |
| `scripts/fetch_corpus.sh` | 抓取上游語料並切到 pinned commit `4ceed2f4706daf601c212a8f91c113dd85349a2c` |
| `scripts/dump_all.py` | 平行呼叫 `evtx_dump` 解碼所有 EVTX，產生 `parsed/manifest.json` 與 JSONL |
| `scripts/analyze_parsed.py` | 從 `parsed/` 重建聚合統計 `analysis/channel_eid_stats.json`、`analysis/article1_metrics.json` |
| `scripts/make_fig1.py` | 由聚合統計重畫文章圖 1（Pillow） |
| `scripts/make_preview.py` | 由 `analysis/article1_metrics.json` 重畫 repo 預覽封面（Pillow） |
| `scripts/make_quick_reference_figure.py` | 由 `analysis/quick_reference_table.json` 重畫中英文 §4.1 速查表圖片（HTML/CSS + headless Chrome） |
| `scripts/validate_article_claims.py` | 逐項重驗文章一的事實宣稱（BITS 欄位、1102、WMI、PsExec、7036、時間範圍等；純標準庫） |
| `scripts/build_master_dictionary.py` | 深入報告用：建立跨檔 Provider/EventID/欄位字典 |
| `scripts/build_auto_cards.py` | 深入報告用：產生每檔自動節點卡 |
| `scripts/build_node_reference.py` | 深入報告用：產生節點總表（Markdown/JSON/CSV） |
| `scripts/common.py`、`scripts/dossier.py` | 深入報告用：共用欄位抽取與逐批 dossier |
| `scripts/validate_notes.py` | 深入報告用：驗證研究筆記中的 XPath 語法與欄位存在性 |
| `scripts/verify_xpath_hits.py` | 深入報告用：用 `lxml` 實跑 XPath 命中數（需 `lxml`） |
| `analysis/channel_eid_stats.json` | 已提交的聚合統計（150 rows，來自 `parsed/`，不含原始事件） |
| `analysis/article1_metrics.json` | 已提交的文章指標摘要（圖表與表格引用值） |
| `analysis/quick_reference_table.json` | 中英文 §4.1 速查表內容（15 類節點的節點名、關鍵欄位、偵測備註） |
| `analysis/article1_claim_checks.json` | 文章一宣稱驗證報告（34 項 checks，全部 PASS） |
| `analysis/eid_lookup_index.json`、`analysis/1102_positions.json`、`analysis/notes/` | XPath/1102 深入驗證所需的小型研究輸入資料 |

## 重現方式

需求：Python 3.10+、`git`、可用的 Rust [`evtx`](https://github.com/omerbenamram/evtx) 命令列工具 `evtx_dump`（放在 `PATH`，或用 `--evtx-dump /path/to/evtx_dump` 指定）。核心腳本無第三方 Python 套件；畫圖需要 Pillow，重畫 §4.1 速查表圖片另需安裝 Google Chrome／Chromium（或設 `CHROME_BIN`），深入 XPath 驗證需要 lxml。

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

# 5) 由 analysis/quick_reference_table.json 重畫 §4.1 中英文速查表圖片
python3 scripts/make_quick_reference_figure.py
# 生成 medium/assets/fig_quick_reference_en.png、
# medium/assets/fig_quick_reference_zh.png

# 6) 重驗文章一比對語料的主張（BITS、1102、WMI、PsExec、7036、時間範圍等）
python3 scripts/validate_article_claims.py --parsed parsed \
  --out analysis/article1_claim_checks.json
# 預期輸出：34/34 checks passed

# 7) 可選：重畫 repo 預覽封面圖（Pillow）
python3 scripts/make_preview.py
# 會產生 medium/assets/preview.png（1200×630）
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

## 文章勘誤與驗證（2026-12-30）

文章一（中／英文同步）已依 `parsed/` 全部 278 檔、37,364 筆事件重新核對並修正下列主張；`scripts/validate_article_claims.py` 以 34 項自動檢查固定住這些事實，報告見 `analysis/article1_claim_checks.json`：

- **Security Level**：不是全部 Level 0；本集 1,553 筆 Security 為 Level 0，唯一例外是 24 筆 `1102`（Level 4）。
- **BITS**：EID 3/4 沒有 `url`；3 是 job 屬性（255 筆 `jobId/jobOwner/jobTitle/processId/processPath`，2 筆 `string/string2/string3`），4 是流量統計；59/60 的 `url` 是 SetNotifyCmdLine 目標，EID 61 的 `NotifyCmdLine` 不存在。`persist_bitsadmin` 只有 BITS 事件（`backdoor`/`hola` → 本地 `cmd.exe`）；真正的 `/setnotifycmdline AtomicBITS ...` 在 `AutomatedTestingTools/PanacheSysmon_vs_AtomicRedTeam01.evtx` 的 Sysmon EID 1。
- **不存在的事件**：4103、4726、4728、4756 在本語料皆 0 筆，不再列為已觀察事件。
- **PsExec**：4 筆 `PSEXESVC.exe` Sysmon EID 1 的 `CommandLine` 都沒有 `-service`；只有 1 筆 ParentImage 為 `services.exe`。
- **WMI EID 20 與命名空間**：EID 20 欄位是 `Operation/User/Name/Type/Destination`，沒有 `CommandLine`/`Script`；`Type` 為 `Command Line`（4）或 `Script`（1）。Sysmon EID 19 的 4 筆 `EventNamespace` 全為 `root\CimV2`／`root\cimv2`（樣本 `AtomicRedTeam-WMIPersistence-Example`、`BotFilter82`）；`root\subscription` 只出現在 Sysmon EID 1 的 WMIC 命令列（6 筆）與 Sysmon EID 21 的 `Filter`/`Consumer`（3 筆事件），不在 Security。Security 4662（33 筆，`ObjectServer='DS'`、`ObjectName='%{GUID}'`）與 5136（42 筆 AD DS `ObjectDN`）都是目錄服務物件，不是 WMI 審計事件。
- **`0x147a`**：本集只有 1 筆，是 Frida helper `frida-winjector-helper-32.exe` 存取 `TeamViewer.exe`，屬攻擊工具而不是正常工具；另外 `samba` 在 Sysmon 為 0 筆，已從 `RuleName` 誤標示例移除。
- **1102**：24 筆都在檔首；Security 的 `System.Security@UserID` 全數為空；20 筆接續記錄 RID+1，其餘 4 筆跳號但下一筆仍為攻擊事件，不能只看 RID 連續性。
- **7036 Binary**：原始 XML 的 Base64（`VwBlAHIAUwB2AGMALwA0AAAA`）解出 UTF-16LE `WerSvc/4`（running）；parsed JSONL 則已是 hex（`5700650072005300760063002F0034000000`）。
- **XPath 與時間範圍**：`band()` 不在本語料的事件檢視器逐條回放；lsass 範例的 `TargetImage` 改為小寫 `C:\Windows\system32\lsass.exe`（本集 25 筆；另 3 筆為小寫 `windows\system32`，沒有大寫 `System32`），並註明 XPath `=` 大小寫敏感；時間範圍為 2017-06-09（Security 4794）至 2023-01-24（Security 4799）。
- **帳號與認證措辭**：4741 是電腦帳號建立（本集 1 筆 `DC012$`）、4742 才是變更（8 筆）；4776 是 NTLM 憑證驗證，本集 12 筆 `Status` 全為 `0x0`（成功），不是驗證失敗事件。

## 方法備註與限制

- `evtx_dump` 使用 `-o jsonl --separate-json-attributes`，保留 `System.Provider_attributes.Name/Guid`、`EventData`/`UserData` 等屬性；`channel_eid_stats.json` 的 raw ETW 節點統一命名為 `ETW-RAW (System.Channel missing)`。
- `analysis/channel_eid_stats.json` 的 `all_files` 來自實際掃到的每個檔案；同一 channel 的獨立檔案數是 `all_files` 的聯集，不是把各 EventID 的 `files` 數字相加。
- 278 檔均成功解碼；圖 1 與文章的數字都是這個 pinned 語料的描述統計，**不是**企業環境的事件量基準或誤報率。
- 文章原始研究亦包含手寫的事件節點筆記與 XPath 抽驗；此 repo 只帶再現所需的程式與小型輸入資料，完整長篇報告不是此程式碼 repo 的必要輸出。
- `analysis/notes/` 是封存的原始研究筆記，可能保留研究過程中未採用的初步讀值；對外文章主張以 Medium 上的中／英文文章與 `scripts/validate_article_claims.py` 的 34 項檢查為準。
- 本 repo 自製程式碼、圖表與文件以 [MIT + No Capture License (MITNC-1.1)](https://github.com/the-shop/mitnc) 授權（SPDX：`LicenseRef-MITNC-1.1`；source-available，非 OSI 開源授權；`LICENSE` 全文為未修改的 MITNC-1.1 條款，僅依官方指示替換著作權人以標示本 repo）。上游 `sbousseaden/evtx-attack-samples` 語料為其作者以 GPLv3 釋出、不包含在本 repo，使用時請遵循上游授權。
