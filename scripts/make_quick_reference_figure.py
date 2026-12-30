#!/usr/bin/env python3
"""Render Article 1 section 4.1 (High-Value Node Quick Reference) to PNG.

Reads the bilingual table data from analysis/quick_reference_table.json and
renders two high-resolution infographic tables (English and Traditional Chinese)
with headless Google Chrome.

Outputs:
  medium/assets/fig_quick_reference_en.png
  medium/assets/fig_quick_reference_zh.png

Requires: Python 3.10+, Google Chrome (or Chromium/Edge), and Pillow (only for
checking the rendered image dimensions; the HTML/CSS is self-contained).
"""
from __future__ import annotations

import html
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "analysis" / "quick_reference_table.json"
_MEDIUM = ROOT / "medium" if (ROOT / "medium").is_dir() else ROOT
OUT_DIR = _MEDIUM / "assets"
OUT_DIR.mkdir(parents=True, exist_ok=True)

WIDTH = 1800
ACCENTS = [
    "#45B8FF", "#45B8FF", "#45B8FF",             # Sysmon
    "#FFB547", "#FFB547", "#FFB547", "#FFB547", "#FFB547",  # Security
    "#3DDC97", "#3DDC97",                         # System
    "#B58CFF",                                     # PowerShell
    "#FF6B9D",                                     # BITS
    "#FF9F5A",                                     # MSSQL
    "#2DD4BF",                                     # RDP
    "#8FA8FF",                                     # ETW-RPC
]

CHROME_CANDIDATES = [
    os.environ.get("CHROME_BIN", ""),
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    shutil.which("google-chrome") or "",
    shutil.which("chromium") or "",
    shutil.which("chromium-browser") or "",
]


def find_chrome() -> str:
    for candidate in CHROME_CANDIDATES:
        if candidate and Path(candidate).exists():
            return candidate
    raise FileNotFoundError("Google Chrome/Chromium/Edge not found; set CHROME_BIN=/path/to/chrome")


def inline_code(text: str) -> str:
    """Escape HTML and wrap Markdown `inline code` spans in styled <code> tags."""
    parts = text.split("`")
    out = []
    for i, part in enumerate(parts):
        escaped = html.escape(part, quote=False)
        out.append(f"<code>{escaped}</code>" if i % 2 == 1 else escaped)
    return "".join(out)


def render_html(lang: str, block: dict) -> str:
    zh = lang == "zh"
    font_stack = (
        '"PingFang TC", "PingFang SC", "Hiragino Sans GB", "Heiti TC", "Microsoft JhengHei", sans-serif'
        if zh else
        '"Helvetica Neue", Helvetica, Arial, "PingFang TC", sans-serif'
    )
    mono_stack = '"SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace'
    values = (
        [("278", "EVTX files"), ("37,364", "events"), ("15", "node families")]
        if not zh else
        [("278", "EVTX 檔"), ("37,364", "筆事件"), ("15", "類節點")]
    )
    chips = "".join(
        f'<div class="chip{" pink" if i == 1 else ""}"><div class="val">{v}</div><div class="lab">{html.escape(l)}</div></div>'
        for i, (v, l) in enumerate(values)
    )
    headers = "".join(f"<th>{html.escape(h)}</th>" for h in block["headers"])
    rows = []
    for i, row in enumerate(block["rows"]):
        accent = ACCENTS[i % len(ACCENTS)]
        rows.append(
            f'<tr style="--accent:{accent}">'
            f'<td class="node"><span class="node-text">{html.escape(row["node"])}</span></td>'
            f'<td>{inline_code(row["fields"])}</td>'
            f'<td>{inline_code(row["notes"])}</td>'
            f'</tr>'
        )
    rows_html = "\n".join(rows)
    if zh:
        footer_left = "資料來源：parsed/*.jsonl · 278 個 EVTX 檔 · 37,364 筆事件。欄位名依實際 JSONL 觀察。"
        footer_right = "15 類節點 · 偵測備註是提示，不是完整規則。"
        card_label = "高價值節點速查"
    else:
        footer_left = "Source: parsed/*.jsonl · 278 EVTX files · 37,364 events. Field names reflect observed JSONL keys."
        footer_right = "15 node families · Detection notes are guidance, not complete rules."
        card_label = "High-Value Node Quick Reference"

    return f"""<!doctype html>
<html lang="{'zh-Hant' if zh else 'en'}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="height" content="0">
<title>{html.escape(block['title'])}</title>
<style>
  :root {{
    --bg:#060b18; --panel:#0b152d; --panel2:#0f1d3b; --line:#1d3154; --grid:#172947;
    --text:#eaf2ff; --muted:#8fa7c9; --dim:#6f89ad; --cyan:#45b8ff; --amber:#ffb547;
    --green:#3ddc97; --purple:#b58cff; --pink:#ff6b9d;
  }}
  * {{ box-sizing: border-box; }}
  html, body {{ margin:0; padding:0; background:#040813; }}
  body {{ width:{WIDTH}px; font-family:{font_stack}; color:var(--text); -webkit-font-smoothing:antialiased; }}
  .canvas {{
    width:{WIDTH}px; padding:64px 56px 42px;
    background:
      radial-gradient(circle at 82% 7%, rgba(28,104,190,.22), transparent 34%),
      radial-gradient(circle at 7% 96%, rgba(88,66,180,.15), transparent 30%),
      linear-gradient(180deg,#070d1f 0%,#040813 100%);
  }}
  .header {{ display:flex; align-items:flex-start; justify-content:space-between; gap:28px; margin-bottom:30px; }}
  .kicker {{ font-size:16px; line-height:1.2; font-weight:700; letter-spacing:.15em; color:var(--cyan); text-transform:uppercase; margin-bottom:13px; }}
  h1 {{ margin:0 0 12px; font-size:{52 if not zh else 54}px; line-height:1.12; font-weight:700; letter-spacing:{-0.02 if not zh else 0.01}em; color:#f4f9ff; }}
  .subtitle {{ margin:0; font-size:22px; line-height:1.4; color:var(--muted); max-width:1120px; }}
  .chips {{ display:flex; gap:12px; flex-shrink:0; padding-top:3px; }}
  .chip {{ min-width:122px; padding:12px 15px 11px; border:1px solid #213b66; border-radius:12px; background:rgba(14,27,56,.82); text-align:center; }}
  .chip .val {{ font-size:23px; line-height:1.1; font-weight:700; color:var(--cyan); letter-spacing:.01em; }}
  .chip.pink .val {{ color:var(--pink); }}
  .chip .lab {{ margin-top:5px; font-size:13px; line-height:1.2; color:var(--muted); white-space:nowrap; }}
  .table-card {{ border:1px solid var(--line); border-radius:18px; overflow:hidden; background:rgba(11,21,45,.94); box-shadow:0 24px 60px rgba(0,0,0,.28); }}
  table {{ width:100%; border-collapse:collapse; table-layout:fixed; }}
  col.c-node {{ width:17.5%; }}
  col.c-fields {{ width:44%; }}
  col.c-notes {{ width:38.5%; }}
  thead th {{ background:var(--panel2); color:#a9bfdf; padding:18px 24px; text-align:left; font-size:17px; line-height:1.3; font-weight:700; letter-spacing:.075em; text-transform:uppercase; border-bottom:1px solid #223a62; }}
  thead th:first-child {{ padding-left:30px; }}
  tbody td {{ padding:21px 24px; vertical-align:top; border-bottom:1px solid var(--grid); font-size:25px; line-height:1.46; color:#dde9fb; overflow-wrap:anywhere; }}
  tbody tr:nth-child(even) td {{ background:rgba(13,27,55,.52); }}
  tbody tr:last-child td {{ border-bottom:none; }}
  tbody td.node {{ position:relative; padding-left:30px; font-size:24px; line-height:1.35; font-weight:700; color:#f4f9ff; border-left:5px solid var(--accent); }}
  tbody td.node:first-child {{ padding-left:25px; }}
  tbody tr:nth-child(even) td.node {{ background:rgba(16,33,66,.72); }}
  code {{ font-family:{mono_stack}; font-size:.84em; line-height:1.35; color:#9cdcff; background:rgba(69,184,255,.085); border:1px solid rgba(69,184,255,.18); border-radius:6px; padding:1px 6px; overflow-wrap:anywhere; word-break:break-word; }}
  .footer {{ display:flex; justify-content:space-between; gap:24px; margin-top:20px; color:var(--dim); font-size:16px; line-height:1.5; }}
  .footer .right {{ white-space:nowrap; color:#8fa7c9; }}
</style>
</head>
<body>
<div class="canvas" aria-label="{html.escape(card_label)}">
  <div class="header">
    <div class="header-text">
      <div class="kicker">{html.escape(block['kicker'])}</div>
      <h1>{html.escape(block['title'])}</h1>
      <p class="subtitle">{html.escape(block['subtitle'])}</p>
    </div>
    <div class="chips">{chips}</div>
  </div>
  <div class="table-card">
    <table>
      <colgroup><col class="c-node"><col class="c-fields"><col class="c-notes"></colgroup>
      <thead><tr>{headers}</tr></thead>
      <tbody>
{rows_html}
      </tbody>
    </table>
  </div>
  <div class="footer">
    <div class="left">{html.escape(footer_left)}</div>
    <div class="right">{html.escape(footer_right)}</div>
  </div>
</div>
<script>
  window.addEventListener('load', () => {{
    const h = Math.ceil(document.querySelector('.canvas').getBoundingClientRect().height);
    document.querySelector('meta[name="height"]').setAttribute('content', String(h));
    document.title = String(h);
  }});
</script>
</body>
</html>
"""


def screenshot(chrome: str, html_path: Path, out_path: Path) -> tuple[int, int]:
    with tempfile.TemporaryDirectory(prefix="qr_chrome_") as profile:
        base = [
            chrome, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--no-first-run", "--no-default-browser-check", f"--user-data-dir={profile}",
            "--allow-file-access-from-files", "--virtual-time-budget=1500",
        ]
        dom = subprocess.run(base + ["--dump-dom", html_path.as_uri()], check=True,
                             capture_output=True, text=True).stdout
        marker = 'name="height" content="'
        start = dom.find(marker)
        if start < 0:
            raise RuntimeError("Chrome did not report page height")
        height = int(dom[start + len(marker):].split('"', 1)[0])
        if not 1200 <= height <= 8000:
            raise RuntimeError(f"Unexpected measured height: {height}")
        subprocess.run(
            base + [f"--window-size={WIDTH},{height}", f"--screenshot={out_path}", html_path.as_uri()],
            check=True, capture_output=True, text=True,
        )
    with Image.open(out_path) as img:
        return img.size


def main() -> None:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    chrome = find_chrome()
    for lang, out_name in [("en", "fig_quick_reference_en.png"), ("zh", "fig_quick_reference_zh.png")]:
        html_text = render_html(lang, data[lang])
        with tempfile.TemporaryDirectory(prefix="qr_html_") as td:
            html_path = Path(td) / f"quick_reference_{lang}.html"
            html_path.write_text(html_text, encoding="utf-8")
            out_path = OUT_DIR / out_name
            size = screenshot(chrome, html_path, out_path)
        print("wrote", out_path, size, out_path.stat().st_size, "bytes")


if __name__ == "__main__":
    main()
