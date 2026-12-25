"""Make the self-hosted fonts smaller by keeping only what the blog uses.

Run once after updating a font:
    python tools/subset-fonts.py <folder with the original fontsource .woff2 files>

Needs fontTools and brotli (pip install fonttools brotli).
- Big Shoulders Display: headlines only, so basic Latin and common punctuation.
- IBM Plex Sans: weight axis limited to 400-700, the weights the CSS uses.
"""
import sys
from pathlib import Path
from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer

SRC = Path(sys.argv[1])
OUT = Path(__file__).resolve().parent.parent / "assets" / "fonts"

PUNCT = [0xA0, 0xD7, 0x2013, 0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2026]
BASIC = list(range(0x20, 0x7F)) + PUNCT
LATIN1 = BASIC + list(range(0xA1, 0x100)) + [0x131, 0x152, 0x153, 0x2032, 0x2033, 0x20AC, 0x2122, 0x2212]

JOBS = [
    ("big-shoulders-display-latin-wght-normal.woff2", "big-shoulders-display-wght.woff2", BASIC, None),
    ("ibm-plex-sans-latin-wght-normal.woff2", "ibm-plex-sans-wght-normal.woff2", LATIN1, (400, 700)),
    ("ibm-plex-sans-latin-wght-italic.woff2", "ibm-plex-sans-wght-italic.woff2", LATIN1, (400, 700)),
]

for src_name, out_name, codepoints, weights in JOBS:
    font = TTFont(SRC / src_name)
    options = subset.Options()
    options.flavor = "woff2"
    options.layout_features = ["kern", "liga", "calt", "ccmp", "locl", "mark", "mkmk", "tnum", "lnum"]
    options.name_IDs = ["*"]  # keep copyright and license names
    options.notdef_outline = True
    sub = subset.Subsetter(options)
    sub.populate(unicodes=codepoints)
    sub.subset(font)
    if weights:  # limit the weight axis after subsetting (the other order fails)
        font = instancer.instantiateVariableFont(font, {"wght": weights})
    font.flavor = "woff2"
    before = (SRC / src_name).stat().st_size
    font.save(OUT / out_name)
    print(f"{out_name}: {before // 1024} KB -> {(OUT / out_name).stat().st_size // 1024} KB")
