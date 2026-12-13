#!/usr/bin/env python3
"""Render the social card of a GTP-Guard site page.

The card goes where the image: key of the page front matter points, a path
under the site root such as images/foo-card.png, and hooks/social_meta.py
links it from the page. It shows the cover: picture of the front matter when
the page names one, and the page title and subtitle otherwise.
Needs Pillow, PyYAML and the DejaVu Sans fonts.

    python3 tools/social_card.py docs/articles/5g-upf-mape-border-relay.md
"""

import os
import sys

import yaml
from PIL import Image, ImageDraw, ImageFont

HERE = os.path.dirname(os.path.abspath(__file__))
DOCS = os.path.normpath(os.path.join(HERE, "..", "docs"))
LOGO = os.path.join(DOCS, "assets", "logo.png")
BOLD = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
REG = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"

W, H = 1200, 630
MARGIN = 60
WHITE = (255, 255, 255)
ORANGE = (247, 147, 30)
HEAD = (63, 64, 66)
SUB = (122, 123, 125)


def site_path(path):
    return os.path.join(DOCS, path.lstrip("/"))


def front_matter(page):
    """The YAML block between the first two --- lines of a page."""
    with open(page) as f:
        head, sep, _ = f.read().partition("\n---\n")
    if not head.startswith("---\n") or not sep:
        sys.exit(f"{page}: no front matter")
    return yaml.safe_load(head[4:]) or {}


def fit_font(draw, path, text, size, maxw):
    """Largest font no wider than maxw, shrinking from size in 2px steps."""
    while size > 10:
        font = ImageFont.truetype(path, size)
        if draw.textlength(text, font=font) <= maxw:
            return font
        size -= 2
    return ImageFont.truetype(path, size)


def cover_card(cover):
    # Shrink only, since enlarging would blur the picture.
    base = Image.new("RGB", (W, H), WHITE)
    pic = Image.open(site_path(cover)).convert("RGBA")
    pic.thumbnail((W - 2 * MARGIN, H - 2 * MARGIN), Image.LANCZOS)
    base.paste(pic, ((W - pic.width) // 2, (H - pic.height) // 2), pic)
    return base


def text_card(head_text, sub_text):
    base = Image.new("RGB", (W, H), WHITE)
    draw = ImageDraw.Draw(base)

    # The shield is taller than wide, so its height sets the scale.
    logo = Image.open(LOGO).convert("RGBA")
    lh = 300
    lw = round(logo.width * lh / logo.height)
    logo = logo.resize((lw, lh), Image.LANCZOS)
    ly = 60
    base.paste(logo, ((W - lw) // 2, ly), logo)

    rule_w, rule_h = 120, 6
    ry = ly + lh + 36
    draw.rounded_rectangle(
        [(W - rule_w) // 2, ry, (W + rule_w) // 2, ry + rule_h], radius=3, fill=ORANGE
    )

    maxw = W - 160
    head_font = fit_font(draw, BOLD, head_text, 62, maxw)
    sub_font = fit_font(draw, REG, sub_text, 36, maxw)
    head_y = ry + rule_h + 60
    draw.text((W / 2, head_y), head_text, font=head_font, fill=HEAD, anchor="mm")
    draw.text((W / 2, head_y + 70), sub_text, font=sub_font, fill=SUB, anchor="mm")
    return base


def main():
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} PAGE.md")
    meta = front_matter(sys.argv[1])
    if "cover" in meta:
        card = cover_card(meta["cover"])
    else:
        card = text_card(meta["title"], meta.get("subtitle", ""))
    out = site_path(meta["image"])
    card.save(out, "PNG", optimize=True)
    print(f"wrote {out} ({W}x{H})")


if __name__ == "__main__":
    main()
