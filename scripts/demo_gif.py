#!/usr/bin/env python3
"""Regenerate docs/assets/demo.gif from a captured lbm-cli transcript.

The transcript below was captured from the real `lbm` binary (arithmetic
example). No output is fabricated: hashes, verdicts, fuel and proof digest are
copied verbatim from a live run. This script only animates a terminal window.

Usage:
    python3 scripts/demo_gif.py

Requires Pillow. No other dependency.
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "assets" / "demo.gif"

W, H = 960, 600
WIN = (24, 22, 936, 578)  # window bounds (x0, y0, x1, y1)
TITLE_H = 40
STAGE_H = 42
BODY_TOP = WIN[1] + TITLE_H + STAGE_H
BODY_BOTTOM = WIN[3] - 44
TEXT_X = 48
LINE_H = 22
FONT_SIZE = 16
TOTAL_MS = 30_000

# Palette (GitHub-dark inspired).
C_BG = (9, 13, 20)
C_WINDOW = (13, 17, 23)
C_TITLE = (22, 27, 34)
C_BORDER = (48, 54, 61)
C_FG = (230, 237, 243)
C_MUTED = (139, 148, 158)
C_GREEN = (63, 185, 80)
C_CYAN = (121, 192, 255)
C_AMBER = (210, 153, 34)
C_PURPLE = (163, 113, 247)
C_RED = (255, 95, 86)
C_YELLOW = (255, 189, 46)
C_GREEN_DOT = (39, 201, 63)

FONT_PATH = "/System/Library/Fonts/Menlo.ttc"


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(FONT_PATH, size, index=1 if bold else 0)
    except Exception:
        return ImageFont.load_default(size=size)


F_REG = font(FONT_SIZE)
F_BOLD = font(FONT_SIZE, bold=True)
F_TITLE = font(15, bold=True)
F_HERO = font(44, bold=True)
F_SUB = font(19)


# Verbatim output captured from `lbm build arithmetic -o /tmp/lbm-demo.lbm`.
HASH = "5fbdceb9734dd2d4131295f0b46efccd1d17555efd356da9ee813f1de9ae8e5e"
POLICY_HASH = "0f149fe55137947f6cd2ad98cff580153b5ce87be36a6046de388c9abd8da495"
EVIDENCE = "220e299077e8150194a3bcdbccc4300defc7c66ebccc17f286cd9b7eab6c62df"
PROOF_DIGEST = "2829409b7a1b0499b7b454ba9eda0ca997d27dcd9241f3afc786eeab90d3bb03"

STAGES = [
    {
        "name": "BUILD",
        "cmd": "lbm build arithmetic -o /tmp/lbm-demo.lbm",
        "type_ms": 30,
        "lines": [
            ("built /tmp/lbm-demo.lbm", C_FG),
            (f"module_hash : {HASH}", C_MUTED),
            ("size        : 844 bytes", C_MUTED),
            ("sections    : [Intent, Type, Graph, Effect, Cap]", C_MUTED),
        ],
        "line_ms": 160,
        "hold_ms": 3600,
    },
    {
        "name": "VERIFY",
        "cmd": "lbm verify /tmp/lbm-demo.lbm",
        "type_ms": 30,
        "lines": [
            (f"module_hash: {HASH}", C_MUTED),
            (f"policy_hash: {POLICY_HASH}", C_MUTED),
            ("performed: syntax", C_MUTED),
            ("performed: types", C_MUTED),
            ("performed: control_flow_ssa", C_MUTED),
            ("performed: effects", C_MUTED),
            ("performed: capabilities", C_MUTED),
            ("performed: resources", C_MUTED),
            ("syntax:      PASS", C_GREEN),
            ("types:       PASS", C_GREEN),
            ("controlflow: PASS", C_GREEN),
            ("effects:     PASS", C_GREEN),
            ("capabilities:PASS", C_GREEN),
            ("resources:   PASS", C_GREEN),
            ("diagnostics: none", C_MUTED),
            ("verdict     : ACCEPTED", C_GREEN),
        ],
        "line_ms": 100,
        "hold_ms": 3600,
    },
    {
        "name": "RUN",
        "cmd": "lbm run /tmp/lbm-demo.lbm",
        "type_ms": 30,
        "lines": [
            ("status      : RETURNED", C_GREEN),
            ("fuel_used   : 4", C_MUTED),
            ("memory_peak : 0", C_MUTED),
            ("output[0]   : u64(2097152)", C_CYAN),
            ("emitted     : 0", C_MUTED),
            (f"evidence_digest : {EVIDENCE}", C_MUTED),
            ('evidence    : {"module_hash": "5fbdce…", "status": "RETURNED", …}', C_MUTED),
        ],
        "line_ms": 150,
        "hold_ms": 4000,
    },
    {
        "name": "PROVE",
        "cmd": "lbm prove /tmp/lbm-demo.lbm --function 0 --property returns:2097152",
        "type_ms": 30,
        "lines": [
            ("function      : 0", C_MUTED),
            ("property      : RETURNS_CONSTANT(2097152)", C_MUTED),
            ("verdict       : PROVED", C_GREEN),
            ("method        : static-interval(blocks=1)", C_MUTED),
            (f"digest        : {PROOF_DIGEST}", C_MUTED),
        ],
        "line_ms": 160,
        "hold_ms": 4200,
    },
]


def base_canvas() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    im = Image.new("RGB", (W, H), C_BG)
    d = ImageDraw.Draw(im)
    d.rounded_rectangle(WIN, radius=12, fill=C_WINDOW, outline=C_BORDER, width=1)
    d.rounded_rectangle(
        (WIN[0] + 1, WIN[1] + 1, WIN[2] - 1, WIN[1] + TITLE_H),
        radius=11,
        fill=C_TITLE,
    )
    d.rectangle((WIN[0] + 1, WIN[1] + TITLE_H - 2, WIN[2] - 1, WIN[1] + TITLE_H), fill=C_TITLE)
    # Traffic lights.
    for x, color in zip((WIN[0] + 20, WIN[0] + 42, WIN[0] + 64), (C_RED, C_YELLOW, C_GREEN_DOT)):
        d.ellipse((x, WIN[1] + 15, x + 12, WIN[1] + 27), fill=color)
    title = "lbm — verifiable execution protocol"
    tw = d.textlength(title, font=F_TITLE)
    d.text(((W - tw) / 2, WIN[1] + 12), title, font=F_TITLE, fill=C_MUTED)
    # Stage bar.
    y0 = WIN[1] + TITLE_H
    d.line((WIN[0] + 1, y0 + STAGE_H, WIN[2] - 1, y0 + STAGE_H), fill=C_BORDER, width=1)
    d.line((WIN[0] + 1, BODY_BOTTOM, WIN[2] - 1, BODY_BOTTOM), fill=C_BORDER, width=1)
    caption = "AI writes the program. The host keeps the keys."
    cw = d.textlength(caption, font=F_REG)
    d.text(((W - cw) / 2, BODY_BOTTOM + 12), caption, font=F_REG, fill=C_MUTED)
    return im, d


def draw_stage_bar(d: ImageDraw.ImageDraw, active: int) -> None:
    y = WIN[1] + TITLE_H + 11
    for i, stage in enumerate(STAGES):
        x = TEXT_X + i * 218
        color = C_GREEN if i == active else C_MUTED
        label = f"0{i + 1}  {stage['name']}"
        d.text((x, y), label, font=F_BOLD if i == active else F_REG, fill=color)
        if i == active:
            d.line((x, y + 22, x + 150, y + 22), fill=C_GREEN, width=2)


def draw_terminal(
    d: ImageDraw.ImageDraw,
    active: int,
    typed: int,
    visible_lines: int,
    cursor: bool = True,
) -> None:
    draw_stage_bar(d, active)
    stage = STAGES[active]
    prompt = "$ "
    d.text((TEXT_X, BODY_TOP + 8), prompt, font=F_BOLD, fill=C_GREEN)
    cmd_x = TEXT_X + d.textlength(prompt, font=F_BOLD)
    shown = stage["cmd"][:typed]
    d.text((cmd_x, BODY_TOP + 8), shown, font=F_REG, fill=C_FG)
    if cursor and typed == len(stage["cmd"]):
        cx = cmd_x + d.textlength(shown, font=F_REG)
        d.rectangle((cx + 2, BODY_TOP + 9, cx + 9, BODY_TOP + 25), fill=C_FG)
    for i, (text, color) in enumerate(stage["lines"][:visible_lines]):
        d.text((TEXT_X + 12, BODY_TOP + 8 + (i + 1) * LINE_H), text, font=F_REG, fill=color)


def draw_card(title: str, subtitle: str, accent: str) -> Image.Image:
    im, d = base_canvas()
    d.rounded_rectangle((WIN[0] + 1, WIN[1] + 41, WIN[2] - 1, WIN[3] - 1), radius=11, fill=C_WINDOW)
    tw = d.textlength(title, font=F_HERO)
    d.text(((W - tw) / 2, BODY_TOP + 92), title, font=F_HERO, fill=accent)
    sw = d.textlength(subtitle, font=F_SUB)
    d.text(((W - sw) / 2, BODY_TOP + 168), subtitle, font=F_SUB, fill=C_FG)
    flow = "plan  ──►  build  ──►  verify  ──►  run  ──►  prove"
    fw = d.textlength(flow, font=F_REG)
    d.text(((W - fw) / 2, BODY_TOP + 232), flow, font=F_REG, fill=C_MUTED)
    return im


def build_frames() -> list[tuple[Image.Image, int]]:
    frames: list[tuple[Image.Image, int]] = []

    intro = draw_card("LBM 0.1", "verifiable execution for AI-generated code", C_CYAN)
    frames.append((intro, 2200))

    for idx, stage in enumerate(STAGES):
        # Typing effect, two characters per frame.
        cmd_len = len(stage["cmd"])
        for typed in range(2, cmd_len + 1, 2):
            im, d = base_canvas()
            draw_terminal(d, idx, typed, 0)
            frames.append((im, stage["type_ms"] * 2))
        if cmd_len % 2:
            im, d = base_canvas()
            draw_terminal(d, idx, cmd_len, 0)
            frames.append((im, stage["type_ms"]))

        # Output appears line by line.
        for n in range(1, len(stage["lines"]) + 1):
            im, d = base_canvas()
            draw_terminal(d, idx, cmd_len, n)
            frames.append((im, stage["line_ms"]))

        # Final held frame with blinking cursor removed.
        im, d = base_canvas()
        draw_terminal(d, idx, cmd_len, len(stage["lines"]), cursor=False)
        frames.append((im, stage["hold_ms"]))

    outro = draw_card("ACCEPTED · RETURNED · PROVED", "github.com/chy3xyz/lbm", C_GREEN)
    frames.append((outro, 2400))

    elapsed = sum(ms for _, ms in frames)
    if elapsed > TOTAL_MS:
        raise SystemExit(f"timeline too long: {elapsed}ms > {TOTAL_MS}ms")
    frames[-1] = (frames[-1][0], frames[-1][1] + (TOTAL_MS - elapsed))
    return frames


def main() -> None:
    frames = build_frames()
    OUT.parent.mkdir(parents=True, exist_ok=True)

    # Fixed palette so colors stay stable across frames.
    colors = {
        C_BG, C_WINDOW, C_TITLE, C_BORDER, C_FG, C_MUTED, C_GREEN, C_CYAN,
        C_AMBER, C_PURPLE, C_RED, C_YELLOW, C_GREEN_DOT, (0, 0, 0), (255, 255, 255),
    }
    palette_src = Image.new("RGB", (len(colors), 1))
    for i, color in enumerate(sorted(colors)):
        palette_src.putpixel((i, 0), color)
    palette = palette_src.quantize(colors=128, method=Image.Quantize.MEDIANCUT)

    quant = [im.quantize(palette=palette, dither=Image.Dither.NONE) for im, _ in frames]
    durations = [ms for _, ms in frames]
    quant[0].save(
        OUT,
        save_all=True,
        append_images=quant[1:],
        duration=durations,
        loop=0,
        optimize=True,
        disposal=2,
    )
    size_kb = OUT.stat().st_size / 1024
    print(f"wrote {OUT.relative_to(ROOT)}: {len(frames)} frames, {TOTAL_MS / 1000:.0f}s, {size_kb:.0f} KiB")


if __name__ == "__main__":
    main()
