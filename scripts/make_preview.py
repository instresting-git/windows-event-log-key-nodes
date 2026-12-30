#!/usr/bin/env python3
"""Render the repository / social preview cover for Article 1 (Pillow only).

Reads the core counts from analysis/article1_metrics.json and writes
medium/assets/preview.png (1200 x 630, English in-image text).

Usage:
    python3 scripts/make_preview.py
"""
from __future__ import annotations

import json
import math
import os
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "medium" / "assets"
ASSETS.mkdir(parents=True, exist_ok=True)
OUT = ASSETS / "preview.png"

W, H = 1200, 630

# Palette shared with Figure 1.
BG_TOP = (5, 10, 24)
BG_BOTTOM = (10, 20, 48)
TEXT = (234, 242, 255)
MUTED = (154, 178, 214)
DIM = (98, 126, 166)
CYAN = (69, 184, 255)
AMBER = (255, 181, 71)
GREEN = (61, 220, 151)
PURPLE = (181, 140, 255)
PINK = (255, 107, 157)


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
FONT_REGULAR = _pick_font("FIG_FONT_REGULAR", [
    "/System/Library/Fonts/Supplemental/Arial.ttf",
    "/Library/Fonts/Arial.ttf",
    f"{_DEJAVU}/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    "C:/Windows/Fonts/arial.ttf",
])
FONT_BOLD = _pick_font("FIG_FONT_BOLD", [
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


def F(path: str, size: int) -> ImageFont.FreeTypeFont:
    return ImageFont.truetype(path, size)


def background() -> Image.Image:
    img = Image.new("RGB", (W, H), BG_TOP)
    px = img.load()
    for y in range(H):
        t = y / (H - 1)
        # Slight horizontal drift keeps the card from looking flat.
        for x in range(W):
            u = x / (W - 1)
            tt = min(1.0, max(0.0, 0.82 * t + 0.18 * u))
            px[x, y] = (
                int(BG_TOP[0] + (BG_BOTTOM[0] - BG_TOP[0]) * tt),
                int(BG_TOP[1] + (BG_BOTTOM[1] - BG_TOP[1]) * tt),
                int(BG_TOP[2] + (BG_BOTTOM[2] - BG_TOP[2]) * tt),
            )
    img = img.convert("RGBA")

    # Soft colour glows.
    glow = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([760, -160, 1240, 330], fill=(30, 110, 210, 70))
    gd.ellipse([650, 350, 1080, 760], fill=(90, 66, 190, 52))
    gd.ellipse([840, 180, 1070, 450], fill=(255, 160, 70, 28))
    glow = glow.filter(ImageFilter.GaussianBlur(95))
    img = Image.alpha_composite(img, glow)

    # Subtle dot grid concentrated behind the network visual.
    dots = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    dd = ImageDraw.Draw(dots)
    for y in range(28, H, 26):
        for x in range(28, W, 26):
            alpha = 38 if x > 640 else 16
            dd.ellipse([x - 1, y - 1, x + 1, y + 1], fill=(100, 150, 210, alpha))
    # A few softer stars.
    rng = random.Random(4624)
    for _ in range(46):
        x = rng.randint(660, W - 20)
        y = rng.randint(20, H - 20)
        r = rng.choice([1, 1, 1, 2])
        a = rng.randint(40, 105)
        dd.ellipse([x - r, y - r, x + r, y + r], fill=(150, 200, 255, a))
    img = Image.alpha_composite(img, dots)
    return img


def gradient_text(img: Image.Image, xy: tuple[int, int], s: str, font: ImageFont.FreeTypeFont,
                  c1: tuple[int, int, int], c2: tuple[int, int, int]) -> None:
    """Paste text filled with a horizontal two-colour gradient."""
    tmp = ImageDraw.Draw(Image.new("RGB", (10, 10)))
    width = int(tmp.textlength(s, font=font)) + 12
    height = font.size + 28
    mask = Image.new("L", (width, height), 0)
    md = ImageDraw.Draw(mask)
    md.text((0, 0), s, font=font, fill=255)
    grad = Image.new("RGB", (width, height))
    gp = grad.load()
    for x in range(width):
        t = x / max(1, width - 1)
        col = tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))
        for y in range(height):
            gp[x, y] = col
    img.paste(grad, xy, mask)


def rounded_pill(draw: ImageDraw.ImageDraw, box: tuple[int, int, int, int], radius: int,
                 fill: tuple[int, int, int, int], outline: tuple[int, int, int, int],
                 width: int = 1) -> None:
    draw.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def draw_network(img: Image.Image) -> Image.Image:
    cx, cy = 930, 315
    orbits = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(orbits)
    for radius, alpha, width in [(90, 46, 1), (150, 66, 2), (208, 38, 1)]:
        od.ellipse([cx - radius, cy - radius, cx + radius, cy + radius],
                   outline=(82, 142, 214, alpha), width=width)
    # Dashed-feel outer ring ticks.
    for k in range(24):
        a = math.radians(k * 15 + 7.5)
        r0, r1 = 202, 214
        od.line([(cx + r0 * math.cos(a), cy + r0 * math.sin(a)),
                 (cx + r1 * math.cos(a), cy + r1 * math.sin(a))],
                fill=(96, 160, 230, 72), width=1)
    # Tiny unlabeled peripheral nodes add depth.
    for k in range(12):
        a = math.radians(k * 30 + 15)
        x = cx + 208 * math.cos(a)
        y = cy + 208 * math.sin(a)
        od.ellipse([x - 2.5, y - 2.5, x + 2.5, y + 2.5], fill=(120, 180, 250, 110))
    img = Image.alpha_composite(img, orbits)

    satellites = [
        (-90, "PowerShell 4104", CYAN, "above"),
        (-30, "Security 4624", AMBER, "right"),
        (30, "BITS 59/60", GREEN, "right"),
        (90, "WMI 19/20", PURPLE, "below"),
        (150, "RDP 1149", CYAN, "left"),
        (210, "Sysmon 1/10", PINK, "left"),
    ]
    geo = []
    for angle, label, color, place in satellites:
        a = math.radians(angle)
        nx = cx + 150 * math.cos(a)
        ny = cy + 150 * math.sin(a)
        geo.append((nx, ny, label, color, place))

    # Connection lines behind nodes.
    links = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ld = ImageDraw.Draw(links)
    for nx, ny, _label, color, _place in geo:
        ld.line([(cx, cy), (nx, ny)], fill=(84, 144, 216, 105), width=2)
        # Small pulse bead along each link.
        t = 0.55
        px_, py_ = cx + (nx - cx) * t, cy + (ny - cy) * t
        ld.ellipse([px_ - 3, py_ - 3, px_ + 3, py_ + 3], fill=color + (220,))
    img = Image.alpha_composite(img, links)

    # Glows behind central node and satellites.
    glows = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glows)
    for nx, ny, _label, color, _place in geo:
        gd.ellipse([nx - 28, ny - 28, nx + 28, ny + 28], fill=color + (85,))
    gd.ellipse([cx - 78, cy - 78, cx + 78, cy + 78], fill=(255, 181, 71, 80))
    glows = glows.filter(ImageFilter.GaussianBlur(18))
    img = Image.alpha_composite(img, glows)

    # Satellite nodes and label pills.
    nodes = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    nd = ImageDraw.Draw(nodes)
    label_font = F(FONT_BOLD, 12)
    for nx, ny, label, color, place in geo:
        nd.ellipse([nx - 11, ny - 11, nx + 11, ny + 11], fill=(8, 18, 38, 255),
                   outline=color + (235,), width=2)
        nd.ellipse([nx - 5, ny - 5, nx + 5, ny + 5], fill=color + (255,))
        tw = nd.textlength(label, font=label_font)
        pw = int(tw) + 22
        ph = 27
        if place == "above":
            left, top = nx - pw / 2, ny - 16 - ph
        elif place == "below":
            left, top = nx - pw / 2, ny + 16
        elif place == "right":
            left, top = nx + 16, ny - ph / 2
        else:  # left
            left, top = nx - 16 - pw, ny - ph / 2
        box = (int(round(left)), int(round(top)), int(round(left + pw)), int(round(top + ph)))
        rounded_pill(nd, box, 13, (11, 24, 48, 238), (42, 76, 120, 255), width=1)
        nd.text((box[0] + 10, box[1] + ph / 2 - 0.5), label, font=label_font, fill=(224, 236, 252, 255), anchor="lm")
    img = Image.alpha_composite(img, nodes)

    # Central key-node medallion.
    core = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    cd = ImageDraw.Draw(core)
    cd.ellipse([cx - 58, cy - 58, cx + 58, cy + 58], outline=(255, 181, 71, 92), width=1)
    cd.ellipse([cx - 47, cy - 47, cx + 47, cy + 47], fill=(10, 24, 48, 250),
               outline=AMBER + (255,), width=3)
    cd.ellipse([cx - 38, cy - 38, cx + 38, cy + 38], outline=(69, 184, 255, 88), width=1)
    shield = [
        (cx, cy - 23), (cx + 17, cy - 13), (cx + 16, cy + 5),
        (cx, cy + 23), (cx - 16, cy + 5), (cx - 17, cy - 13),
    ]
    cd.polygon(shield, fill=(15, 38, 72, 255))
    cd.line(shield + [shield[0]], fill=(91, 180, 255, 255), width=2)
    # Keyhole.
    cd.ellipse([cx - 4, cy - 6, cx + 4, cy + 2], fill=AMBER + (255,))
    cd.polygon([(cx - 2.5, cy + 1), (cx + 2.5, cy + 1), (cx + 5, cy + 12), (cx - 5, cy + 12)],
               fill=AMBER + (255,))
    img = Image.alpha_composite(img, core)
    return img


def draw_text_columns(img: Image.Image, metrics: dict) -> None:
    draw = ImageDraw.Draw(img)
    left = 64

    # Kicker icon: small node glyph in a rounded tile.
    icon_box = (left, 62, left + 30, 92)
    rounded_pill(draw, icon_box, 8, (15, 37, 72, 255), (60, 110, 170, 255), width=1)
    ix, iy = left + 15, 77
    for dx, dy, r, c in [(-5, 4, 3, CYAN), (2, -5, 3, PURPLE), (6, 5, 2.5, AMBER)]:
        draw.line((ix, iy, ix + dx, iy + dy), fill=(130, 190, 245, 230), width=1)
    for dx, dy, r, c, a in [(-5, 4, 2.6, CYAN, 255), (2, -5, 2.6, PURPLE, 255), (6, 5, 2.2, AMBER, 255)]:
        draw.ellipse([ix + dx - r, iy + dy - r, ix + dx + r, iy + dy + r], fill=c + (a,))
    draw.text((left + 44, 77), "WINDOWS EVENT LOG  /  ATTACK FORENSICS",
              font=F(FONT_BOLD, 14), fill=CYAN + (255,), anchor="lm")

    # Title.
    draw.text((left, 114), "Windows Event Log", font=F(FONT_BOLD, 60), fill=TEXT + (255,))
    gradient_text(img, (left, 184), "Key Nodes", F(FONT_BOLD, 84), (69, 184, 255), (181, 140, 255))
    draw = ImageDraw.Draw(img)

    # Subtitle.
    draw.text((left + 2, 316), "Actionable detection nodes reverse-engineered",
              font=F(FONT_REGULAR, 21), fill=(175, 194, 222, 255))
    draw.text((left + 2, 346), "from 278 real-world attack samples",
              font=F(FONT_REGULAR, 21), fill=(175, 194, 222, 255))

    # Metric tiles.
    values = [
        (f"{metrics['evtx_files']}", "EVTX FILES", CYAN),
        (f"{metrics['total_records']:,}", "TOTAL EVENTS", TEXT),
        (f"{metrics['log_node_combinations']}", "LOG-NODE COMBOS", AMBER),
    ]
    tile_w, tile_h, gap, top = 152, 92, 11, 400
    for i, (value, label, color) in enumerate(values):
        x = left + i * (tile_w + gap)
        rounded_pill(draw, (x, top, x + tile_w, top + tile_h), 14,
                     (13, 27, 54, 238), (38, 72, 116, 255), width=1)
        # small accent bar
        draw.rounded_rectangle((x + 16, top + 14, x + 42, top + 17), radius=1.5, fill=color + (255,))
        draw.text((x + 16, top + 26), value, font=F(FONT_BOLD, 31), fill=color + (255,))
        draw.text((x + 16, top + 67), label, font=F(FONT_BOLD, 10), fill=(148, 172, 206, 255))

    # Footer: rule, label, repo URL.
    draw.line([(left, 520), (560, 520)], fill=(34, 62, 102, 255), width=1)
    draw.text((left, 536), "CODE  ·  DATA  ·  REPRODUCIBLE CHECKS",
              font=F(FONT_BOLD, 12), fill=CYAN + (255,))
    draw.text((left, 560), "github.com/instresting-git/windows-event-log-key-nodes",
              font=F(FONT_MONO, 12), fill=(117, 144, 183, 255))


def main() -> Path:
    metrics = json.loads((ROOT / "analysis" / "article1_metrics.json").read_text(encoding="utf-8"))
    img = background()
    img = draw_network(img)
    draw_text_columns(img, metrics)
    final = img.convert("RGB")
    final.save(OUT, "PNG", optimize=True)
    return OUT


if __name__ == "__main__":
    out = main()
    print(f"Wrote {out} ({out.stat().st_size:,} bytes, {W}x{H})")
