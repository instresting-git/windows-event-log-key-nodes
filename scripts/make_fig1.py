#!/usr/bin/env python3
"""Regenerate Article 1's Figure 1 from aggregated statistics (Pillow only).

Inputs:
  - analysis/channel_eid_stats.json
  - analysis/article1_metrics.json
Output:
  - medium/assets/fig1_named_channel_volume.png
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "medium" / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)


def _pick_font(env_name: str, candidates: list[str], fallback_env: str | None = None) -> str:
    override = os.environ.get(env_name)
    if override:
        return override
    for candidate in candidates:
        if os.path.exists(candidate):
            return candidate
    if fallback_env and os.environ.get(fallback_env):
        return os.environ[fallback_env]
    raise FileNotFoundError(
        f"No usable font found for {env_name}. Set {env_name}=/path/to/font.ttf "
        "(or FIG_FONT_REGULAR for all text roles)."
    )


_DEJAVU = "/usr/share/fonts/truetype/dejavu"
FONT_EN = _pick_font("FIG_FONT_REGULAR", [
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/Library/Fonts/Arial.ttf",
    f"{_DEJAVU}/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "C:/Windows/Fonts/arial.ttf",
])
FONT_EN_BOLD = _pick_font("FIG_FONT_BOLD", [
    "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    "/Library/Fonts/Arial Bold.ttf",
    f"{_DEJAVU}/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
    "C:/Windows/Fonts/arialbd.ttf",
], fallback_env="FIG_FONT_REGULAR")
FONT_MONO = _pick_font("FIG_FONT_MONO", [
    "/System/Library/Fonts/Supplemental/Courier New.ttf",
    "/Library/Fonts/Courier New.ttf",
    f"{_DEJAVU}/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf",
    "C:/Windows/Fonts/cour.ttf",
], fallback_env="FIG_FONT_REGULAR")
# Figure 1's in-image text is English; use the Latin sans fonts for every role.
FONT_ZH = FONT_EN
FONT_ZH_LIGHT = _pick_font("FIG_FONT_LIGHT", [
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/Library/Fonts/Arial.ttf",
    f"{_DEJAVU}/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "C:/Windows/Fonts/arial.ttf",
], fallback_env="FIG_FONT_REGULAR")

BG = "#060B18"
PANEL = "#0B152D"
PANEL2 = "#0E1B38"
GRID = "#1B2E50"
TEXT = "#EAF2FF"
MUTED = "#8FA7C9"
DIM = "#5E779C"
CYAN = "#45B8FF"
AMBER = "#FFB547"
GREEN = "#3DDC97"
PURPLE = "#B58CFF"
PINK = "#FF6B9D"


def font(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def text(draw: ImageDraw.ImageDraw, xy, s: str, f, fill=TEXT, anchor="la") -> None:
    draw.text(xy, s, font=f, fill=fill, anchor=anchor)


def rr(draw: ImageDraw.ImageDraw, box, radius: int, fill=None, outline=None, width: int = 1) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def gradient_bg(w: int, h: int, top="#070D1F", bottom="#040813") -> Image.Image:
    img = Image.new("RGB", (w, h), BG)
    d = ImageDraw.Draw(img)
    a, b = tuple(int(top[i:i + 2], 16) for i in (1, 3, 5)), tuple(int(bottom[i:i + 2], 16) for i in (1, 3, 5))
    for y in range(h):
        t = y / max(1, h - 1)
        col = tuple(int(a[k] + (b[k] - a[k]) * t) for k in range(3))
        d.line([(0, y), (w, y)], fill=col)
    for (cx, cy, rad, color, alpha) in [
        (w * 0.82, h * 0.12, 330, (28, 104, 190), 38),
        (w * 0.08, h * 0.9, 300, (88, 66, 180), 24),
    ]:
        layer = Image.new("RGBA", (w, h), (0, 0, 0, 0))
        ld = ImageDraw.Draw(layer)
        for i in range(8, 0, -1):
            rr_ = rad * i / 8
            ld.ellipse([cx - rr_, cy - rr_, cx + rr_, cy + rr_], fill=color + (int(alpha / 8),))
        img = Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB")
    return img


def header(draw: ImageDraw.ImageDraw, w: int, kicker: str, title: str, subtitle: str) -> None:
    text(draw, (54, 34), kicker.upper(), font(FONT_EN_BOLD, 15), CYAN)
    text(draw, (54, 58), title, font(FONT_ZH, 38), TEXT)
    text(draw, (56, 112), subtitle, font(FONT_ZH_LIGHT, 17), MUTED)


def build_fig1() -> Path:
    stats = json.loads((ROOT / "analysis" / "channel_eid_stats.json").read_text(encoding="utf-8"))
    metrics = json.loads((ROOT / "analysis" / "article1_metrics.json").read_text(encoding="utf-8"))

    channel_files: dict[str, set[str]] = {}
    recs: dict[str, int] = {}
    for row in stats:
        ch = row["channel"]
        recs[ch] = recs.get(ch, 0) + int(row["records"])
        channel_files.setdefault(ch, set()).update(row.get("all_files", []))
    # Only label/color mapping is presentation; every number below comes from stats/metrics.
    pretty = {
        "Microsoft-Windows-Sysmon/Operational": "Sysmon / Operational",
        "Security": "Security",
        "Microsoft-Windows-Bits-Client/Operational": "BITS-Client / Operational",
        "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational": "RdpCoreTS / Operational",
        "Application": "Application",
        "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational": "TS-RemoteConnectionManager",
        "System": "System",
        "Microsoft-Windows-Windows Defender/Operational": "Windows Defender / Operational",
        "Microsoft-Windows-PowerShell/Operational": "PowerShell / Operational",
        "Microsoft-Windows-WinRM/Operational": "WinRM / Operational",
        "Microsoft-Windows-Application-Experience/Program-Telemetry": "Program-Telemetry",
        "Windows PowerShell": "Windows PowerShell (classic)",
    }
    raw_channel = metrics["raw_etw_channel"]
    raw_files = len(channel_files.get(raw_channel, set()))
    named = [(ch, recs[ch], len(channel_files[ch])) for ch in recs if ch != raw_channel]
    # Article 1's figure shows the 12 canonical named channels; on the 4-record
    # tie prefer the labelled channel (Windows PowerShell) over the long-tail
    # Program-Compatibility-Assistant channel, as in the published figure.
    named.sort(key=lambda t: (-t[1], 0 if t[0] in pretty else 1, t[0]))
    top = named[:12]

    colors = [CYAN, AMBER, GREEN, PURPLE, PINK, CYAN, AMBER, GREEN, PURPLE, PINK, CYAN, "#6C8FC0"]
    data = [
        (pretty.get(ch, ch.replace("Microsoft-Windows-", "").replace("/Operational", " / Operational")), count, files, colors[i % len(colors)])
        for i, (ch, count, files) in enumerate(top)
    ]

    w, h = 1440, 880
    img = gradient_bg(w, h)
    d = ImageDraw.Draw(img)
    total = metrics["total_records"]
    raw_pct = f"{metrics['raw_etw_share_pct']:.1f}%"
    header(
        d, w, "Figure 1 · Dataset anatomy",
        "Named-channel event volume",
        f"Named channels only (raw ETW-RPC excluded) · {metrics['evtx_files']} EVTX · {total:,} events · {metrics['log_node_combinations']} log-node combinations",
    )
    chips = [(f"{total:,}", "events"), (f"{metrics['evtx_files']}", "EVTX files"), (f"{metrics['log_node_combinations']}", "log nodes"), (raw_pct, "raw ETW-RPC")]
    x = 996
    for val, lab in chips:
        rr(d, (x, 34, x + 100, 92), 10, fill=PANEL2, outline="#213B66", width=1)
        text(d, (x + 50, 50), val, font(FONT_EN_BOLD, 20), AMBER if lab == "raw ETW-RPC" else CYAN, anchor="ma")
        text(d, (x + 50, 74), lab, font(FONT_ZH_LIGHT, 12), MUTED, anchor="ma")
        x += 108

    px0, py0, px1, py1 = 54, 164, w - 54, h - 96
    rr(d, (px0, py0, px1, py1), 16, fill=PANEL, outline="#1D3154", width=1)
    text(d, (px0 + 26, py0 + 18), "Records per named channel", font(FONT_ZH, 20), TEXT)
    text(d, (px0 + 26, py0 + 46), "Top named channels; bar length = event count (linear axis), label shows files contributing",
         font(FONT_ZH_LIGHT, 14), MUTED)
    text(d, (px1 - 26, py0 + 24), "records  /  files", font(FONT_EN_BOLD, 14), MUTED, anchor="ra")

    chart_x0, chart_x1 = px0 + 300, px1 - 210
    top_y, bottom_y = py0 + 112, py1 - 40
    max_v = max(v for _, v, _, _ in data)
    row_h = (bottom_y - top_y) / len(data)
    for frac in (0, 0.25, 0.5, 0.75, 1.0):
        gx = chart_x0 + (chart_x1 - chart_x0) * frac
        d.line([(gx, top_y - 8), (gx, bottom_y - 4)], fill=GRID, width=1)
        text(d, (gx, bottom_y + 10), f"{int(max_v * frac):,}", font(FONT_EN, 13), DIM, anchor="ma")
    for i, (label, count, files, color) in enumerate(data):
        cy = top_y + i * row_h + row_h / 2
        text(d, (px0 + 26, cy), label, font(FONT_ZH, 16), TEXT, anchor="lm")
        bx0 = chart_x0
        bx1 = chart_x0 + int((chart_x1 - chart_x0) * count / max_v)
        bh = 24
        rr(d, (bx0, int(cy - bh / 2), bx1, int(cy + bh / 2)), 6, fill=color)
        text(d, (bx1 + 12, cy), f"{count:,}", font(FONT_EN_BOLD, 16), TEXT, anchor="lm")
        text(d, (px1 - 28, cy), f"{files} file{'s' if files != 1 else ''}", font(FONT_ZH_LIGHT, 13), MUTED, anchor="rm")

    raw_records = metrics["raw_etw_records"]
    text(d, (54, h - 56),
         f"Raw ETW-RPC tracing: {raw_records:,} events ({metrics['raw_etw_share_pct']:.1f}% of all records) across {raw_files} files with no System.Channel.",
         font(FONT_ZH_LIGHT, 15), AMBER)
    text(d, (54, h - 32),
         f"Data: parsed/*.jsonl, parsed with Rust evtx_dump --separate-json-attributes ({metrics['evtx_files']} files, {metrics['parse_failures']} parse failures).",
         font(FONT_ZH_LIGHT, 13), DIM)
    out = ASSETS / "fig1_named_channel_volume.png"
    img.save(out, optimize=True)
    return out


if __name__ == "__main__":
    p = build_fig1()
    print("wrote", p, p.stat().st_size, "bytes")
