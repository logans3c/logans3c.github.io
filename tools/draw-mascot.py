"""Draws the first sketch of the mascot as three SVG poses.

    python tools/draw-mascot.py

The mascot is a wolverine (the animal, Gulo gulo) in a hoodie, with a laptop
and chrome claws that crackle with electricity. Real wolverines have dark brown
fur and a pale band across the forehead, which this design uses. Every part
has an id (eyes, pupils, head, claws...) so it can be animated later.
"""
import math
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "assets" / "img" / "mascot"

FUR = "#3A2A22"
FUR_LIGHT = "#5C4434"
MUZZLE = "#6E5240"
BAND = "#D2AE72"      # the pale band real wolverines have
HOOD = "#2A242E"
HOOD_LIGHT = "#3A3240"
INK = "#120E0A"
EYE = "#F4EBDD"
OCHRE = "#DE9A3C"
STEEL = "#A9B0B5"
STEEL_DARK = "#7D858B"
BOLT = "#9BD8FF"
BOLT_HOT = "#FFE27A"

DEFS = f"""<defs>
  <linearGradient id="chrome" x1="0" y1="0" x2="1" y2="1">
    <stop offset="0" stop-color="#FFFFFF"/><stop offset=".45" stop-color="#CBD2D7"/><stop offset="1" stop-color="{STEEL_DARK}"/>
  </linearGradient>
  <radialGradient id="glow" cx=".5" cy=".5" r=".5">
    <stop offset="0" stop-color="{BOLT}" stop-opacity=".55"/><stop offset="1" stop-color="{BOLT}" stop-opacity="0"/>
  </radialGradient>
</defs>"""


def blade(x1, y1, x2, y2, w, bend=0.18, steps=18):
    """A curved, tapered claw from (x1, y1) to its tip (x2, y2)."""
    dx, dy = x2 - x1, y2 - y1
    length = math.hypot(dx, dy)
    nx, ny = -dy / length, dx / length
    left, right = [], []
    for i in range(steps + 1):
        t = i / steps
        curve = math.sin(math.pi * t) * bend * length
        cx, cy = x1 + dx * t + nx * curve, y1 + dy * t + ny * curve
        half = w * (1 - t) ** 0.9 / 2
        left.append((cx + nx * half, cy + ny * half))
        right.append((cx - nx * half, cy - ny * half))
    pts = left + right[::-1]
    return "M" + " L".join(f"{x:.1f} {y:.1f}" for x, y in pts) + "Z"


def bolt(points, hot=False):
    d = "M" + " L".join(f"{x:.1f} {y:.1f}" for x, y in points)
    color = BOLT_HOT if hot else BOLT
    return (f'<path d="{d}" fill="none" stroke="{color}" stroke-opacity=".35" stroke-width="7" stroke-linecap="round" stroke-linejoin="round"/>'
            f'<path d="{d}" fill="none" stroke="{color}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>')


def head(cx=160, cy=122, eyes="open", look=(0, 0)):
    lx, ly = look
    if eyes == "open":
        eye_svg = f"""<g id="eyes">
      <ellipse cx="{cx-22}" cy="{cy-6}" rx="9.5" ry="10.5" fill="{EYE}"/>
      <ellipse cx="{cx+22}" cy="{cy-6}" rx="9.5" ry="10.5" fill="{EYE}"/>
      <g id="pupils">
        <circle cx="{cx-22+lx}" cy="{cy-5+ly}" r="5.2" fill="{INK}"/><circle cx="{cx-20.4+lx}" cy="{cy-7+ly}" r="1.7" fill="#fff"/>
        <circle cx="{cx+22+lx}" cy="{cy-5+ly}" r="5.2" fill="{INK}"/><circle cx="{cx+23.6+lx}" cy="{cy-7+ly}" r="1.7" fill="#fff"/>
      </g>
      <path id="brows" d="M{cx-35} {cy-22} L{cx-11} {cy-14} M{cx+35} {cy-22} L{cx+11} {cy-14}" stroke="{INK}" stroke-width="4.5" stroke-linecap="round"/>
    </g>"""
    else:
        eye_svg = f"""<g id="eyes">
      <path d="M{cx-32} {cy-4} Q{cx-22} {cy+3} {cx-12} {cy-4} M{cx+12} {cy-4} Q{cx+22} {cy+3} {cx+32} {cy-4}" fill="none" stroke="{INK}" stroke-width="3.5" stroke-linecap="round"/>
    </g>"""
    mouth = (f'<path d="M{cx-13} {cy+25} Q{cx} {cy+33} {cx+13} {cy+24}" fill="none" stroke="{INK}" stroke-width="3" stroke-linecap="round"/>'
             f'<path d="M{cx+6} {cy+27.5} L{cx+9} {cy+34} L{cx+11.5} {cy+26.5}Z" fill="{EYE}"/>') if eyes == "open" else \
            f'<path d="M{cx-8} {cy+27} Q{cx} {cy+31} {cx+8} {cy+27}" fill="none" stroke="{INK}" stroke-width="3" stroke-linecap="round"/>'
    return f"""<g id="head">
    <circle cx="{cx-48}" cy="{cy-44}" r="17" fill="{FUR}"/><circle cx="{cx-48}" cy="{cy-44}" r="8" fill="{FUR_LIGHT}"/>
    <circle cx="{cx+48}" cy="{cy-44}" r="17" fill="{FUR}"/><circle cx="{cx+48}" cy="{cy-44}" r="8" fill="{FUR_LIGHT}"/>
    <ellipse cx="{cx}" cy="{cy}" rx="64" ry="56" fill="{FUR}"/>
    <path id="band" d="M{cx-62} {cy-8} Q{cx-50} {cy-50} {cx} {cy-52} Q{cx+50} {cy-50} {cx+62} {cy-8} Q{cx+40} {cy-34} {cx} {cy-34} Q{cx-40} {cy-34} {cx-62} {cy-8}Z" fill="{BAND}"/>
    <ellipse cx="{cx}" cy="{cy+20}" rx="36" ry="26" fill="{MUZZLE}"/>
    <ellipse cx="{cx}" cy="{cy+9}" rx="11" ry="7.5" fill="{INK}"/><ellipse cx="{cx-3}" cy="{cy+6.5}" rx="3.5" ry="2" fill="#fff" fill-opacity=".5"/>
    {mouth}
    {eye_svg}
  </g>"""


def hood_back(cx=160, cy=150):
    return f'<path id="hood" d="M{cx-70} {cy} Q{cx-72} {cy-62} {cx} {cy-66} Q{cx+72} {cy-62} {cx+70} {cy} Q{cx+70} {cy+40} {cx} {cy+42} Q{cx-70} {cy+40} {cx-70} {cy}Z" fill="{HOOD_LIGHT}"/>'


def torso():
    return f"""<g id="body">
    <path d="M232 292 Q284 284 296 244 Q276 252 252 256 Q238 270 232 292Z" fill="{FUR}"/>
    <path d="M246 280 Q276 274 288 254" fill="none" stroke="{BAND}" stroke-width="5" stroke-linecap="round"/>
    <path d="M94 208 Q98 172 160 170 Q222 172 226 208 L238 298 Q160 314 82 298Z" fill="{HOOD}"/>
    <path d="M150 178 L147 218 M170 178 L173 218" stroke="{OCHRE}" stroke-width="3" stroke-linecap="round"/>
    <rect x="143" y="216" width="8" height="10" rx="2" fill="{STEEL}"/><rect x="169" y="216" width="8" height="10" rx="2" fill="{STEEL}"/>
  </g>"""


def laptop_open():
    return f"""<g id="laptop">
    <path d="M106 206 L214 206 L224 262 L96 262Z" fill="{STEEL_DARK}"/>
    <path d="M110 210 L210 210 L219 258 L101 258Z" fill="{STEEL}"/>
    <g transform="translate(132 222) scale(.75)" fill="{OCHRE}">
      <path d="{blade(14, 2, 4, 30, 4.4, 0)}"/><path d="{blade(20, 2, 10, 30, 4.4, 0)}"/><path d="{blade(26, 2, 16, 30, 4.4, 0)}"/>
    </g>
    <circle cx="186" cy="234" r="11" fill="{INK}"/><text x="186" y="238.5" font-family="monospace" font-size="11" font-weight="700" fill="{BOLT}" text-anchor="middle">0x</text>
    <rect x="156" y="242" width="20" height="9" rx="2" fill="#E0645A" transform="rotate(-8 166 246)"/>
    <path d="M88 262 L232 262 L244 282 L76 282Z" fill="#C9CFD3"/>
    <path d="M76 282 L244 282 L244 286 L76 286Z" fill="{STEEL_DARK}"/>
    <ellipse cx="92" cy="258" rx="15" ry="11" fill="{FUR}"/><ellipse cx="228" cy="258" rx="15" ry="11" fill="{FUR}"/>
    <path d="M84 262 l-2 5 M91 264 l-1 5 M98 263 l0 5 M222 263 l0 5 M229 264 l1 5 M236 262 l2 5" stroke="{EYE}" stroke-width="2" stroke-linecap="round"/>
  </g>
  <ellipse cx="160" cy="168" rx="46" ry="16" fill="url(#glow)" opacity=".35"/>"""


def svg(title, desc, body):
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 320 320" role="img" aria-labelledby="t d">
<title id="t">{title}</title><desc id="d">{desc}</desc>
{DEFS}
{body}
</svg>
"""


idle = svg("Mascot sketch: idle",
           "A wolverine in a dark hoodie sits behind an open laptop covered in stickers, looking at the reader.",
           hood_back() + torso() + head(look=(2, 1)) + laptop_open())

claws_arm = f"""<g id="claw-arm">
    <path d="M212 196 Q244 176 252 136" fill="none" stroke="{HOOD}" stroke-width="28" stroke-linecap="round"/>
    <circle cx="254" cy="128" r="17" fill="{FUR}"/>
    <g id="claws" fill="url(#chrome)" stroke="{STEEL_DARK}" stroke-width="1">
      <path d="{blade(243, 118, 262, 22, 14, -0.10)}"/>
      <path d="{blade(255, 119, 287, 26, 14, -0.10)}"/>
      <path d="{blade(266, 125, 310, 44, 14, -0.10)}"/>
    </g>
    <g id="sparks">
      {bolt([(262, 92), (270, 78), (262, 70), (274, 54)])}
      {bolt([(282, 84), (292, 74), (286, 64), (298, 52)], hot=True)}
      {bolt([(300, 92), (312, 86), (306, 76), (318, 70)])}
      {bolt([(244, 70), (236, 58), (246, 50)], hot=True)}
    </g>
  </g>"""
closed_laptop = f"""<g id="laptop">
    <path d="M70 236 L150 222 L156 236 L76 250Z" fill="{STEEL}"/>
    <path d="M76 250 L156 236 L157 241 L77 255Z" fill="{STEEL_DARK}"/>
    <g transform="translate(98 226) rotate(-10) scale(.55)" fill="{OCHRE}">
      <path d="{blade(14, 2, 4, 30, 4.4, 0)}"/><path d="{blade(20, 2, 10, 30, 4.4, 0)}"/><path d="{blade(26, 2, 16, 30, 4.4, 0)}"/>
    </g>
    <path d="M108 206 Q96 230 112 246" fill="none" stroke="{HOOD}" stroke-width="24" stroke-linecap="round"/>
    <ellipse cx="116" cy="246" rx="13" ry="10" fill="{FUR}"/>
  </g>"""
claws = svg("Mascot sketch: claws out",
            "The wolverine raises one fist and three chrome claws snap out, crackling with blue and yellow sparks. A closed laptop is tucked under the other arm.",
            hood_back() + torso() + closed_laptop + head(look=(4, -3)) + claws_arm)

zzz = "".join(
    f'<path d="M{x} {y} h{s} l{-s} {s} h{s}" fill="none" stroke="{STEEL}" stroke-width="{max(2, s / 6):.1f}" stroke-linecap="round" stroke-linejoin="round"/>'
    for x, y, s in [(226, 70, 16), (252, 46, 12), (272, 28, 9)])
sleep_body = f"""{hood_back(160, 184)}
  <g id="body">
    <path d="M86 238 Q96 204 160 202 Q224 204 234 238 L242 300 Q160 314 78 300Z" fill="{HOOD}"/>
  </g>
  <g id="laptop">
    <path d="M70 268 L250 268 L262 290 L58 290Z" fill="#C9CFD3"/>
    <path d="M58 290 L262 290 L262 295 L58 295Z" fill="{STEEL_DARK}"/>
    <path d="M78 258 L242 258 L250 268 L70 268Z" fill="{STEEL}"/>
  </g>
  <g transform="rotate(-6 160 200)">{head(160, 204, eyes="closed")}</g>
  <ellipse cx="96" cy="262" rx="16" ry="11" fill="{FUR}"/><ellipse cx="226" cy="262" rx="16" ry="11" fill="{FUR}"/>
  <g id="zzz">{zzz}</g>"""
sleep = svg("Mascot sketch: asleep",
            "The wolverine has fallen asleep with its head resting on a closed laptop. Small Z letters float above it.",
            sleep_body)

for name, content in [("sketch-idle", idle), ("sketch-claws", claws), ("sketch-sleep", sleep)]:
    (OUT / f"{name}.svg").write_text(content, encoding="utf-8")
    print(f"assets/img/mascot/{name}.svg: {len(content.encode()) // 1024 + 1} KB")
