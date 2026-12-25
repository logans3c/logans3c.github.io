"""Create smaller WebP copies of post cover images for responsive loading.

For every post with an `image:` in its front matter this writes
<name>-480.webp, -720.webp and -960.webp next to the original (skipping sizes that
would be larger than the original). The original JPEG stays for link previews.

    python tools/make-covers.py
"""
import re
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
WIDTHS = (480, 720, 960)

for post in sorted((ROOT / "_posts").glob("*.md")):
    front = post.read_text(encoding="utf-8").split("---", 2)[1]
    m = re.search(r"^image:\s*\n\s+path:\s*(\S+)|^image:\s*(\S+)", front, re.M)
    if not m:
        continue
    src = ROOT / (m.group(1) or m.group(2)).lstrip("/")
    im = Image.open(src).convert("RGB")
    for w in WIDTHS:
        if w >= im.width:
            continue
        out = src.with_name(f"{src.stem}-{w}.webp")
        im.resize((w, round(im.height * w / im.width)), Image.LANCZOS).save(out, "WEBP", quality=80, method=6)
        print(f"{out.relative_to(ROOT)}: {out.stat().st_size // 1024} KB")
