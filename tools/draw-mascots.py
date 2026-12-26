"""Draws the four rigged mascots as layered SVG for the theme.

    python tools/draw-mascots.py

Writes _includes/mascots/<name>.svg, included inline so assets/js/mascot.js
can pose and animate them.

The character is our own: a rough, stubborn loner with slicked-back hair, a
full beard and claws, inspired by Logan's attitude. He does not wear the
suit, does not copy the twin-horn hair, and is never called Wolverine. Two
fan-art exceptions the user chose: the hacker's cowl, and the friends' tiny
army in a black and yellow suit with the cowl.

How the rig works
- Joints are nested <g data-joint="..."> groups. Each one carries its pivot
  as a CSS transform-origin in user units, so rotating the upper arm also
  moves the forearm, the hand and whatever the hand holds.
- The character is drawn around x = 0 with the floor at y = 400. The stage
  (the SVG viewBox) is wider than him so he can walk, turn and sit.
- Hands have several shapes (data-hand="open|fist|point|hold"); the script
  shows one at a time.
- Faces have brows, lids and several mouths (data-face="..."), so the script
  can change his expression.
- Every hand has a prop slot. Props (data-prop="...") start hidden and are
  drawn upright for the pose they are shown in.
"""
import math
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "_includes" / "mascots"

INK = "#16100E"
SKIN = "#CC9773"      # warm Middle Eastern skin
SKIN_SH = "#AD7856"
LIP = "#B47566"
HAIR = "#15110F"
HAIR_HI = "#4A3D38"
FADE = "#7A5E4E"      # skin showing through the faded sides
BEARD = "#2A201B"
GOLD = "#D9B45A"
EYE = "#F6EEE2"
IRIS = "#3B2416"
OCHRE = "#DE9A3C"
STEEL = "#A9B0B5"
STEEL_SH = "#7D858B"
BOLT = "#9BD8FF"
BOLT_HOT = "#FFE27A"
EMBER = "#FF6A3D"
SCAR = "#D77F70"
BLOOD = "#E0645A"

SW = 2.5
FLOOR = 400
HEADROOM = 110  # space above him for the things he holds up over his head

# Rest pose joint positions (character space, x = 0 is his middle).
P = {
    "neck": (0, 124), "hips": (0, 238),
    "shoulder_l": (-50, 146), "elbow_l": (-57, 200), "wrist_l": (-59, 250),
    "shoulder_r": (50, 146), "elbow_r": (57, 200), "wrist_r": (59, 250),
    "hip_l": (-21, 242), "knee_l": (-23, 320), "ankle_l": (-24, 390),
    "hip_r": (21, 242), "knee_r": (23, 320), "ankle_r": (24, 390),
}

# The pose in which pocket items are shown. mascot.js reads it from the
# SVG's data-show attribute, so this is the only place it is defined.
SHOW = {"upper-r": -120, "fore-r": -35, "hand-r": -5}
SHOW_ANGLE = sum(SHOW.values())

# Resting pose and hand shapes of the mascot being drawn. They are written
# into the SVG, so a reader without JavaScript (or with reduce motion) sees
# him holding his things properly, and mascot.js starts from the same angles.
POSE = {}
HANDS = {"l": "open", "r": "open"}


def arm_total(side):
    return sum(POSE.get(f"{j}-{side}", 0) for j in ("upper", "fore", "hand"))


def f(v):
    return f"{v:.1f}".rstrip("0").rstrip(".")


def path(d, fill, sw=SW, extra=""):
    stroke = f' stroke="{INK}" stroke-width="{sw}" stroke-linejoin="round" stroke-linecap="round"' if sw else ""
    return f'<path d="{d}" fill="{fill}"{stroke}{extra}/>'


def line(d, color, width, extra=""):
    return f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{width}" stroke-linecap="round" stroke-linejoin="round"{extra}/>'


def joint(name, pivot, inner, extra=""):
    turn = f";transform:rotate({f(POSE[name])}deg)" if POSE.get(name) else ""
    return f'<g data-joint="{name}" style="transform-origin:{f(pivot[0])}px {f(pivot[1])}px{turn}"{extra}>{inner}</g>'


def g(attrs, inner):
    return f"<g {attrs}>{inner}</g>"


def limb(a, b, wa, wb, fill, sw=SW, extra="", open_start=True):
    """A tapered capsule from point a (width wa) to point b (width wb).

    With open_start the ink line skips the round end at a, the joint end, so
    a limb flows out of the one before it instead of showing a dark ring."""
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    length = math.hypot(dx, dy)
    nx, ny = -dy / length, dx / length
    ra, rb = wa / 2, wb / 2
    sides = (f"M{f(ax + nx * ra)} {f(ay + ny * ra)} L{f(bx + nx * rb)} {f(by + ny * rb)}"
             f" A{f(rb)} {f(rb)} 0 0 0 {f(bx - nx * rb)} {f(by - ny * rb)} L{f(ax - nx * ra)} {f(ay - ny * ra)}")
    # Sweep flag 0: with this side order the round ends bulge outward.
    closed = sides + f" A{f(ra)} {f(ra)} 0 0 0 {f(ax + nx * ra)} {f(ay + ny * ra)}Z"
    if not sw or not open_start:
        return path(closed, fill, sw, extra)
    return path(closed, fill, 0, extra) + line(sides, INK, sw)


def muscle(a, b, wa, wb, fill, out=0.0, inn=0.0, t=0.4, sw=SW, open_start=True):
    """A limb with muscle. 'out' and 'inn' push the two sides outward at t along
    its length (biceps, calves, quads). For a limb hanging down on the left,
    'out' is the outer side."""
    (ax, ay), (bx, by) = a, b
    dx, dy = bx - ax, by - ay
    length = math.hypot(dx, dy)
    nx, ny = -dy / length, dx / length
    ra, rb = wa / 2, wb / 2
    mx, my = ax + dx * t, ay + dy * t
    rm = ra + (rb - ra) * t
    # A quadratic curve peaks halfway to its control point, so push it twice as far.
    co, ci = 2 * (rm + out) - (ra + rb) / 2, 2 * (rm + inn) - (ra + rb) / 2
    sides = (f"M{f(ax + nx * ra)} {f(ay + ny * ra)} Q{f(mx + nx * co)} {f(my + ny * co)} {f(bx + nx * rb)} {f(by + ny * rb)}"
             f" A{f(rb)} {f(rb)} 0 0 0 {f(bx - nx * rb)} {f(by - ny * rb)}"
             f" Q{f(mx - nx * ci)} {f(my - ny * ci)} {f(ax - nx * ra)} {f(ay - ny * ra)}")
    closed = sides + f" A{f(ra)} {f(ra)} 0 0 0 {f(ax + nx * ra)} {f(ay + ny * ra)}Z"
    if not sw or not open_start:
        return path(closed, fill, sw)
    return path(closed, fill, 0) + line(sides, INK, sw)


# ------------------------------------------------------------------ hands --
# Drawn for the left hand with the wrist at (0, 0), pointing down (+y).
# The right hand is the same drawing mirrored.

def hand_shapes(slot, shape="open"):
    palm = path("M-8 -2 Q-9 8 -8 15 Q0 19 8 15 Q9 8 8 -2 Q0 -4 -8 -2Z", SKIN, 2)
    fingers = "".join(limb((x, 13), (x + dx, 27 + l), 5.2, 4.6, SKIN, 2) for x, dx, l in ((-5.5, -1, 0), (-1.8, -0.4, 2), (1.9, 0.4, 1.5), (5.4, 1, -2)))
    open_hand = palm + fingers + limb((7, 4), (14, 15), 5.4, 4.6, SKIN, 2)
    knuckles = line("M-6 15 Q-4 18 -2 15 M-1 15 Q1 18 3 15 M4 15 Q6 18 7.5 14", SKIN_SH, 1.4)
    fist_core = path("M-9 -2 Q-10 8 -9 17 Q0 22 9 17 Q10 8 9 -2 Q0 -4 -9 -2Z", SKIN, 2) + knuckles
    thumb_in = limb((8, 6), (3, 12), 5, 4.5, SKIN, 2)
    fist = fist_core + thumb_in
    point = fist_core + limb((4.5, 15), (5.5, 32), 5, 4.4, SKIN, 2) + thumb_in   # index finger, next to the thumb
    hold = (palm + "".join(path(f"M{x - 2.4} 14 Q{x - 3} 22 {x + 2} 24 Q{x + 3.5} 20 {x + 2.4} 14Z", SKIN, 2) for x in (-5.5, -1.8, 1.9, 5.4))
            + limb((7, 4), (10, 16), 5, 4.5, SKIN, 2))
    shapes = {"open": open_hand, "fist": fist, "point": point, "hold": hold}
    return "".join(g(f'data-hand="{n}"' + ("" if n == shape else ' style="opacity:0"'), d) for n, d in shapes.items()) + g('data-slot=""', slot)


def unflip(inner):
    """Text he holds or wears: mascot.js mirrors it back when he faces left,
    so it always reads the right way round."""
    return g('data-unflip=""', inner)


def prop(name, inner, angle, at=(0, 20), visible=False, side="r"):
    """A prop in a hand slot, drawn upright and turned by -angle (the total arm
    rotation of the pose it is shown in), so it is upright in that pose. The
    right hand is a mirrored drawing, so its props are mirrored back first."""
    style = "" if visible else ' style="opacity:0;transform:scale(0)"'
    unmirror = ' scale(-1 1)' if side == "r" else ""
    return (f'<g data-prop="{name}"{style}><g transform="translate({f(at[0])} {f(at[1])}){unmirror}">'
            f'<g transform="rotate({f(-angle)})">{inner}</g></g></g>')


def hidden(name, inner, origin, gone="scale(0)"):
    """A hidden extra (reset() puts it away again), growing from origin."""
    return (f'<g data-part="{name}" data-extra="{gone}" style="opacity:0;transform:{gone};'
            f'transform-origin:{f(origin[0])}px {f(origin[1])}px">{inner}</g>')


def spot(name, inner, origin, gone="scale(0)"):
    """A hidden thing on the stage, drawn around x = 0, inside a holder
    (data-part name-at) that the script moves to where it is needed."""
    return g(f'data-part="{name}-at"', hidden(name, inner, origin, gone))


# Props, drawn upright with their grip point at (0, 0).
def p_katana():
    return (path("M-3 0 L-3 -26 L3 -26 L3 0Z", "#2A2420", 2)
            + "".join(line(f"M-3 {-y} L3 {-y - 4}", OCHRE, 1.5) for y in (4, 11, 18))
            + path("M-11 -26 L11 -26 L11 -31 L-11 -31Z", OCHRE, 2)
            + path("M-3 -31 L-3 -128 Q0 -140 5 -150 L3 -31Z", "#E9EDF0", 2)
            + g('data-part="gleam" opacity="0"', line("M0 -60 L1 -120", "#fff", 3)))


def p_computer():
    return (path("M-58 -110 L58 -110 L58 -24 L-58 -24Z", "#D9D2C5", 3)
            + path("M-48 -100 L48 -100 L48 -36 L-48 -36Z", "#121A22", 2.5)
            + g('data-part="screen"', unflip('<text x="-40" y="-78" font-family="monospace" font-size="13" font-weight="700" fill="#8FD18A">root@logan:~#</text>'
                '<text x="-40" y="-60" font-family="monospace" font-size="13" font-weight="700" fill="#8FD18A">pwned_</text>'))
            + path("M-14 -24 L14 -24 L20 -8 L-20 -8Z", "#C2BAAD", 3)
            + path("M-36 -8 L36 -8 L36 0 L-36 0Z", "#D9D2C5", 3))


def p_skeleton():
    """A little skeleton standing on his palm. It wobbles and chatters."""
    bone = lambda d, w=4: line(d, EYE, w + 2.4) + line(d, EYE, w)
    outline = lambda d, w=4: line(d, INK, w + 2.4)
    legs = "M-3 -42 L-9 -20 L-8 0 M3 -42 L9 -20 L8 0"
    arms = "M-12 -78 L-22 -60 L-26 -44 M12 -78 L22 -60 L26 -44"
    spine = "M0 -82 L0 -42"
    ribs = "".join(f"M-12 {y} Q0 {y + 5} 12 {y}" for y in (-76, -68, -60))
    body = (outline(legs) + outline(arms) + outline(spine) + outline(ribs, 3)
            + bone(legs) + bone(arms) + bone(spine) + bone(ribs, 3)
            + path("M-9 -44 Q0 -36 9 -44 L7 -38 Q0 -34 -7 -38Z", EYE, 2))
    skull = (f'<circle cx="0" cy="-98" r="15" fill="{EYE}" stroke="{INK}" stroke-width="2.5"/>'
             f'<circle cx="-5.5" cy="-99" r="4" fill="{INK}"/><circle cx="5.5" cy="-99" r="4" fill="{INK}"/>'
             + path("M-1.5 -92 L0 -89 L1.5 -92Z", INK, 0)
             + g('data-part="jaw" style="transform-origin:0px -86px"', path("M-8 -86 L8 -86 L7 -79 L-7 -79Z", EYE, 2)
                 + line("M-4 -86 L-4 -80 M0 -86 L0 -80 M4 -86 L4 -80", INK, 1)))
    return g('data-part="dangle" style="transform-origin:0px 0px"', body + skull)


def p_check():
    """A giant check: a bug bounty of a million dollars, made out to LOGAN0X."""
    t = 'font-family="monospace" font-weight="700" fill="#16100E"'
    body = (path("M-80 -80 L80 -80 L80 -6 L-80 -6Z", "#EAF2E3", 3)
            + path("M-80 -80 L80 -80 L80 -66 L-80 -66Z", "#3E7A58", 0)
            + '<text x="-72" y="-70" font-family="monospace" font-size="8" font-weight="700" fill="#EAF2E3">BUG BOUNTY BANK</text>'
            + f'<text x="-72" y="-52" {t} font-size="7">PAY TO THE ORDER OF</text>'
            + f'<text x="-72" y="-39" {t} font-size="12">LOGAN0X</text>'
            + path("M12 -50 L74 -50 L74 -35 L12 -35Z", "#fff", 1.6)
            + f'<text x="43" y="-39" {t} font-size="10" text-anchor="middle">$1,000,000</text>'
            + f'<text x="-72" y="-24" {t} font-size="5.6">ONE MILLION DOLLARS FOR ONE CRITICAL BUG</text>'
            + line("M26 -14 Q34 -22 40 -14 Q46 -6 52 -16 Q56 -20 68 -14", "#1F3F99", 1.6)
            + claw_mark(64, -73, 0.5, "#EAF2E3"))
    return g('data-part="flutter" style="transform-origin:0px -6px"', unflip(body))


def p_paper():
    lines = "".join(line(f"M-16 {-y} L16 {-y}", "#9B9187", 1.5) for y in (36, 28, 20, 12))
    return (path("M-22 -64 L22 -64 L22 -4 L-22 -4Z", "#F6F1E7", 2.5)
            + '<text x="0" y="-48" font-family="monospace" font-size="10" font-weight="700" fill="#16100E" text-anchor="middle">FLAG{}</text>'
            + lines + path("M-24 -68 Q-28 -64 -24 -60 L24 -60 Q28 -64 24 -68Z", "#E6DED0", 2))


def p_heart():
    return g('data-part="beat" style="transform-origin:0px -26px"',
             path("M0 -8 C-30 -26 -22 -52 0 -40 C22 -52 30 -26 0 -8Z", BLOOD, 3)
             + line("M-12 -40 Q-16 -34 -12 -28", "#fff", 3, ' stroke-opacity=".6"'))


def p_duck():
    """A rubber duck, the classic debugging partner. It squeaks when squeezed."""
    duck = (path("M-22 -22 Q-25 -3 0 -3 Q27 -3 25 -25 Q17 -36 3 -31 Q3 -55 -11 -55 Q-28 -55 -25 -36 Q-33 -33 -22 -22Z", "#F4C430", 2.5)
            + path("M-25 -44 L-39 -41 L-25 -37Z", "#F08A24", 2) + f'<circle cx="-15" cy="-44" r="2.6" fill="{INK}"/>'
            + path("M3 -22 Q12 -18 18 -24", "none", 0, ' stroke="#D9A21E" stroke-width="2"'))
    squeak = g('data-part="squeak" opacity="0"', line("M-44 -58 L-52 -66 M-40 -64 L-42 -75 M-48 -50 L-58 -52", BOLT_HOT, 2.4))
    return g('data-part="squeeze" style="transform-origin:0px -3px"', duck) + squeak


def p_axe():
    """A huge double-bladed axe on a long wooden handle."""
    handle = (path("M-4.5 22 L-4.5 -150 Q0 -156 4.5 -150 L4.5 22 Q0 26 -4.5 22Z", "#8B5A2B", 2.2)
              + line("M-1.5 16 L-1.5 -140", "#A9743F", 1.4)
              + "".join(path(f"M-5.5 {y} L5.5 {y - 3} L5.5 {y + 3} L-5.5 {y + 6}Z", "#3B2A1E", 1.2) for y in (-12, -2, 8)))
    blade = "M-5 -146 Q-18 -152 -40 -166 Q-52 -138 -40 -98 Q-18 -112 -5 -116Z"
    edge = "M-40 -166 Q-52 -138 -40 -98"
    mirror = lambda d: g('transform="scale(-1 1)"', d)
    head = (path(blade, "#C9D0D5", 2.4) + mirror(path(blade, "#B5BDC3", 2.4))
            + line(edge, "#fff", 2) + mirror(line(edge, "#fff", 2))
            + path("M-7 -152 L7 -152 L7 -110 L-7 -110Z", "#5A6066", 2.2)
            + claw_mark(-22, -132, 0.7, "#7D858B", angle=-10))
    return handle + head + g('data-part="gleam" opacity="0"', line("M-36 -158 Q-46 -136 -37 -106", "#fff", 3.5) + mirror(line("M-36 -158 Q-46 -136 -37 -106", "#fff", 3.5)))


def p_nunchaku():
    """Nunchaku: he holds one stick, the other hangs from the chain and twirls."""
    stick = lambda y0, y1: (path(f"M-4.5 {y0} L-4.5 {y1} Q0 {y1 - 4} 4.5 {y1} L4.5 {y0} Q0 {y0 + 4} -4.5 {y0}Z", "#1F1A18", 2)
                            + line(f"M-4.5 {y1 + 6} L4.5 {y1 + 6} M-4.5 {y0 - 6} L4.5 {y0 - 6}", OCHRE, 2))
    chain = "".join(f'<ellipse cx="0" cy="{y}" rx="2" ry="3" fill="none" stroke="{STEEL}" stroke-width="1.4"/>' for y in (-50, -55, -60))
    free = g('data-part="twirl" style="transform-origin:0px -62px"', stick(-64, -116))
    return stick(10, -46) + chain + free


def p_basketball(r=15, cy=-16):
    """A basketball sitting on his palm (cy moves its middle above the grip)."""
    seams = (f"M{-r} {cy} L{r} {cy} M0 {cy - r} L0 {cy + r}"
             f" M{-r * .62} {cy - r * .78} Q{-r * .2} {cy} {-r * .62} {cy + r * .78}"
             f" M{r * .62} {cy - r * .78} Q{r * .2} {cy} {r * .62} {cy + r * .78}")
    return (f'<circle cx="0" cy="{cy}" r="{r}" fill="#E07B39" stroke="{INK}" stroke-width="2.4"/>'
            + line(seams, INK, 1.5) + line(f"M{-r * .5} {cy - r * .55} Q{-r * .3} {cy - r * .75} 0 {cy - r * .8}", "#fff", 1.6, ' opacity=".45"'))


def p_dumbbell():
    """A heavy dumbbell gripped in his fist: the bar goes across the fist, a
    stack of big plates on each side."""
    side = (f'<rect x="-15" y="-6" width="5" height="12" rx="1.5" fill="{STEEL}" stroke="{INK}" stroke-width="1.6"/>'
            f'<rect x="-23" y="-16" width="8" height="32" rx="2.5" fill="#46434A" stroke="{INK}" stroke-width="2"/>'
            f'<rect x="-34" y="-21" width="11" height="42" rx="3" fill="#2E2C30" stroke="{INK}" stroke-width="2.2"/>'
            + line("M-31 -15 L-31 15", "#5A5660", 1.4))
    return line("M-12 0 L-9 0 M9 0 L12 0", STEEL, 5) + side + g('transform="scale(-1 1)"', side)


def p_lighter():
    """A chrome flip-top lighter with its lid open. The flame (data-part="flame")
    is off until he strikes it."""
    flame = g('data-part="flame" style="opacity:0;transform-origin:-1px -31px"',
              path("M-1 -31 Q-9 -40 -2 -54 Q0 -46 3 -44 Q7 -38 -1 -31Z", "#F28C28", 1.2)
              + path("M-1 -33 Q-5 -39 -1.5 -46 Q2 -40 -1 -33Z", "#FFE27A", 0))
    return (path("M-7 -24 L7 -24 L7 -1 Q7 1 5 1 L-5 1 Q-7 1 -7 -1Z", "#D6DBDF", 1.8)
            + line("M-7 -17 L7 -17", STEEL_SH, 1.2)
            + path("M-5 -31 L3 -31 L3 -24 L-5 -24Z", "#C9D0D5", 1.4)
            + "".join(f'<circle cx="{x}" cy="-27.5" r=".9" fill="{INK}"/>' for x in (-3, -1, 1))
            + path("M7 -24 L15 -27 L16 -40 L8 -37Z", "#C9D0D5", 1.6)                 # the open lid
            + claw_mark(0, -9, 0.45, STEEL_SH)
            + flame)


def p_stick():
    """The long wooden stick (nabboot) of the Upper Egyptian farmer, held in
    the fist along the arm; the bottom reaches the floor when his arm hangs."""
    return (path("M-3 -84 Q0 -88 3 -84 L3.4 132 Q0 136 -3.4 132Z", "#8A5A32", 1.8)
            + line("M-1 -80 L-1 128", "#B07A48", 1, ' opacity=".7"')
            + "".join(line(f"M-3.2 {y} L3.2 {y + 2}", "#5E3B1E", 1.2) for y in (-60, -30, 60, 100)))


def p_coffee():
    """A cappuccino: a cream cup with an ochre band, coffee and a foam heart on
    top. He holds it by the handle: the grip point (0, 0) is in the handle, the
    cup stands beside his fingers. The coffee surface (brew) and the steam can
    be faded while he drinks, when the open top faces his lips."""
    cx, top, bot = -16, -18, 16
    steam = g('data-part="vapor" data-shown=""', g('data-part="steam"', "".join(
        line(f"M{cx + x} {top - 4} Q{cx + x - 4} {top - 12} {cx + x} {top - 20} Q{cx + x + 4} {top - 28} {cx + x} {top - 36}", "#E4DDD3", 2.5, ' opacity=".7"')
        for x in (-6, 4))))
    brew = g('data-part="brew" data-shown=""',
             f'<ellipse cx="{cx}" cy="{top}" rx="10.4" ry="2.6" fill="#6F4A2F"/>'
             + path(f"M{cx} {top + 1.6} Q{cx - 5} {top - 1} {cx - 3} {top - 2.2} Q{cx - 1} {top - 3} {cx} {top - 1.6} "
                    f"Q{cx + 1} {top - 3} {cx + 3} {top - 2.2} Q{cx + 5} {top - 1} {cx} {top + 1.6}Z", "#EADBC0", 0))
    return (path("M-5 -10 Q7 -11 7 0 Q7 11 -5 10", "none", 3.2)       # the handle, around the grip
            + path(f"M{cx - 12} {top} L{cx + 12} {top} L{cx + 10} {bot - 2} Q{cx} {bot + 2} {cx - 10} {bot - 2}Z", "#EDE6D6", 2.5)
            + line(f"M{cx - 11.4} {top + 14} L{cx + 11} {top + 14}", OCHRE, 3.5)
            + f'<ellipse cx="{cx}" cy="{top}" rx="12" ry="3.4" fill="#EDE6D6" stroke="{INK}" stroke-width="1.6"/>'
            + brew + steam)


# Famous hacking books, drawn after their real covers (simplified).
BOOKS = ("aoe", "wahh", "shellcoder", "tangled", "bhp")


def terminal_rows(x0, x1, y0, y1, color, step=3.4, seed=3):
    """Rows of tiny amber 'text' like the gdb session on the cover of
    Hacking: The Art of Exploitation, as one path of short dashes."""
    d, y, k = "", y0, seed
    while y < y1:
        x = x0
        while x < x1 - 2:
            k = (k * 37 + 11) % 97
            w = min(2 + k % 9, x1 - x)
            d += f"M{f(x)} {f(y)}h{f(w)}"
            x += w + 1.2
        y += step
    return f'<path d="{d}" stroke="{color}" stroke-width="1.6" fill="none"/>'


def cover(key, x0=-26, y0=-82, w=54, h=78):
    """A book's front cover in the box (x0, y0, w, h)."""
    x1, y1, cx = x0 + w, y0 + h, x0 + w / 2
    k = w / 54                                           # text scale with the cover size
    t = lambda x, y, size, color, text, extra="": (f'<text x="{f(x)}" y="{f(y)}" font-size="{f(size * k)}" fill="{color}" text-anchor="middle"{extra}>{text}</text>')
    sans = ' font-family="sans-serif" font-weight="700"'
    serif = ' font-family="serif"'
    if key == "aoe":
        return (path(f"M{x0} {y0} L{x1} {y0} L{x1} {y1} L{x0} {y1}Z", "#0C0B0B", 2.2)
                + terminal_rows(x0 + 2, x1 - 2, y0 + 3, y1 - 3, "#C97A22")
                + path(f"M{f(x1 - 27 * k)} {f(y0 + 17 * k)} L{f(x1 - 3 * k)} {f(y0 + 17 * k)} L{f(x1 - 3 * k)} {f(y0 + 22 * k)} L{f(x1 - 27 * k)} {f(y0 + 22 * k)}Z", "#fff", 0)
                + t(x1 - 15 * k, y0 + 21 * k, 3.6, "#000", "2ND EDITION", sans)
                + t(cx, y0 + 44 * k, 10.5, "#fff", "HACKING", sans + ' stroke="#0C0B0B" stroke-width=".6" paint-order="stroke"')
                + t(cx, y0 + 51 * k, 3.9, "#fff", "THE ART OF EXPLOITATION", sans)
                + t(cx + 8 * k, y0 + 66 * k, 4.4, "#fff", "JON ERICKSON", sans))
    if key == "wahh":
        return (path(f"M{x0} {y0} L{x1} {y0} L{x1} {y1} L{x0} {y1}Z", "#101216", 2.2)
                + t(cx - 19 * k, y0 + 10 * k, 5.4, "#C9CDD2", "The", serif)
                + t(cx + 5 * k, y0 + 10 * k, 4.8, "#7FC4F0", "Web Application", serif)
                + t(cx, y0 + 21 * k, 10, "#C9CDD2", "Hacker&#8217;s", serif)
                + t(cx + 4 * k, y0 + 30 * k, 8, "#C9CDD2", "Handbook", serif)
                + f'<rect x="{f(cx - 16 * k)}" y="{f(y0 + 38 * k)}" width="{f(30 * k)}" height="{f(20 * k)}" fill="#5FB4F0" opacity=".35"/>'
                + f'<rect x="{f(cx - 12 * k)}" y="{f(y0 + 41 * k)}" width="{f(22 * k)}" height="{f(14 * k)}" fill="#BFE6FF" stroke="#5FB4F0" stroke-width="1"/>'
                + f'<ellipse cx="{f(cx - 1 * k)}" cy="{f(y0 + 48 * k)}" rx="{f(7 * k)}" ry="{f(4 * k)}" fill="#fff" opacity=".8"/>'
                + t(x1 - 8 * k, y0 + 36 * k, 9, "#C9CDD2", "2", serif))
    if key == "shellcoder":
        return (path(f"M{x0} {y0} L{x1} {y0} L{x1} {y1} L{x0} {y1}Z", "#0B0A0D", 2.2)
                + t(cx - 10 * k, y0 + 10 * k, 7, "#fff", "The", serif)
                + t(cx, y0 + 20 * k, 7.8, "#fff", "Shellcoder&#8217;s", serif)
                + t(cx + 6 * k, y0 + 29 * k, 8, "#fff", "Handbook", serif)
                + f'<rect x="{f(x0 + 4 * k)}" y="{f(y0 + 23.5 * k)}" width="{f(14 * k)}" height="{f(3.4 * k)}" fill="#8A3FB0"/>'
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 54 * k)}" rx="{f(15 * k)}" ry="{f(15 * k)}" fill="#8A3FB0" opacity=".45"/>'
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 54 * k)}" rx="{f(8 * k)}" ry="{f(11 * k)}" fill="#E9E1EE" stroke="#B57AD6" stroke-width="1"/>'
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 55 * k)}" rx="{f(4 * k)}" ry="{f(6 * k)}" fill="#7A2E9E" opacity=".7"/>')
    if key == "tangled":
        hand = lambda sx: path(f"M{f(cx + sx * 4 * k)} {f(y1)} L{f(cx + sx * 6 * k)} {f(y0 + 56 * k)} L{f(cx + sx * 4 * k)} {f(y0 + 44 * k)} M{f(cx + sx * 7 * k)} {f(y0 + 56 * k)} L{f(cx + sx * 9 * k)} {f(y0 + 43 * k)} M{f(cx + sx * 9 * k)} {f(y0 + 58 * k)} L{f(cx + sx * 13 * k)} {f(y0 + 46 * k)} M{f(cx + sx * 10 * k)} {f(y0 + 62 * k)} L{f(cx + sx * 16 * k)} {f(y0 + 54 * k)}", "none", 0, f' stroke="#7A4022" stroke-width="{f(2.4 * k)}" stroke-linecap="round"')
        return (path(f"M{x0} {y0} L{x1} {y0} L{x1} {y1} L{x0} {y1}Z", "#D9A43C", 2.2)
                + t(cx - 8 * k, y0 + 13 * k, 7, "#fff", "the", serif + ' font-style="italic"')
                + t(cx, y0 + 23 * k, 11, "#fff", "Tangled", serif + ' font-style="italic"')
                + t(cx + 8 * k, y0 + 32 * k, 9, "#fff", "Web", serif + ' font-style="italic"')
                + hand(-1) + hand(1)
                + line(f"M{f(cx - 8 * k)} {f(y0 + 45 * k)} L{f(cx + 13 * k)} {f(y0 + 47 * k)} M{f(cx - 12 * k)} {f(y0 + 48 * k)} L{f(cx + 8 * k)} {f(y0 + 45 * k)} M{f(cx - 14 * k)} {f(y0 + 54 * k)} L{f(cx + 16 * k)} {f(y0 + 53 * k)}", "#FFF4D6", 0.7))
    if key == "bhp":
        return (path(f"M{x0} {y0} L{x1} {y0} L{x1} {y1} L{x0} {y1}Z", "#B5562B", 2.2)
                + t(cx, y0 + 13 * k, 6.2, "#141010", "Black Hat Python", sans)
                + t(cx, y0 + 21 * k, 3.6, "#141010", "Python Programming for", ' font-family="sans-serif" font-style="italic"')
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 50 * k)}" rx="{f(14 * k)}" ry="{f(12 * k)}" fill="#3F6B2A" stroke="#141010" stroke-width="1"/>'
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 50 * k)}" rx="{f(9 * k)}" ry="{f(9 * k)}" fill="#E7B12E"/>'
                + f'<ellipse cx="{f(cx)}" cy="{f(y0 + 50 * k)}" rx="{f(1.6 * k)}" ry="{f(8 * k)}" fill="#141010"/>')
    raise ValueError(key)


def p_hackbook(key):
    """A closed book from his pocket, its front cover to the viewer, held by
    its bottom edge."""
    return (unflip(cover(key))
            + path("M28 -80 L31 -78 L31 -2 L28 -4Z", "#F2EAD8", 1.4)
            + path("M-26 -82 L-22 -82 L-22 -4 L-26 -4Z", "#000", 0, ' opacity=".35"'))


def p_mug():
    steam = g('data-part="steam"', "".join(line(f"M{x} -40 Q{x - 4} -48 {x} -56 Q{x + 4} -64 {x} -72", "#E4DDD3", 2.5, ' opacity=".7"') for x in (-6, 4)))
    return (path("M-12 -36 L12 -36 L10 -2 Q0 2 -10 -2Z", "#E9E1D3", 2.5)
            + path("M12 -28 Q22 -28 21 -18 Q20 -10 11 -12", "none", 2.5)
            + line("M-11 -30 L11 -30", OCHRE, 4) + steam)


def p_book():
    """The book he reads: open with its pages toward him, so we see its
    outside, the back cover on the left and the front cover of Hacking: The
    Art of Exploitation on the right, with the spine between them."""
    back = (path("M-34 -6 Q-17 -10 -1 -6 L-1 34 Q-17 30 -34 34Z", "#0C0B0B", 2.2)
            + terminal_rows(-31, -4, -2, 18, "#C97A22", seed=7)
            + f'<rect x="-28" y="21" width="14" height="8" fill="#fff"/>'
            + line("M-26 22 L-26 28 M-24 22 L-24 28 M-21 22 L-21 28 M-19 22 L-19 28 M-17 22 L-17 28", "#000", 0.8))
    front = unflip(g('transform="translate(17.5 14)"', g('transform="scale(.6)"', cover("aoe", -27, -33, 54, 70))))
    spine = path("M-1 -7 L1 -7 L1 35 L-1 35Z", "#2A2522", 1.4)
    return back + path("M1 -6 Q17 -10 34 -6 L34 34 Q17 30 1 34Z", "#0C0B0B", 2.2) + front + spine


def p_can():
    """An energy drink can, held around its middle; its opening at (-3, -30)."""
    return (path("M-11 -26 L11 -26 L11 14 Q11 17 8 17 L-8 17 Q-11 17 -11 14Z", "#1D2128", 2.2)
            + path("M-10 -30 L10 -30 L11 -26 L-11 -26Z", STEEL, 1.6) + line("M-5 -31 L1 -31", STEEL_SH, 1.6)
            + path("M-11 -12 L11 -12 L11 2 L-11 2Z", "#8BE04E", 0) + claw_mark(0, -5, 0.6, "#1D2128")
            + line("M-7 -22 L-7 10", "#fff", 1.4, ' opacity=".35"'))


def p_magnifier():
    """A magnifying glass held by its handle; the middle of the lens at (0, -44)."""
    return (path("M-3.5 18 L-3.5 -20 L3.5 -20 L3.5 18 Q0 21 -3.5 18Z", "#3A2A20", 2)
            + path("M-5 -26 L5 -26 L5 -20 L-5 -20Z", STEEL, 1.6)
            + f'<circle cx="0" cy="-44" r="19" fill="{BOLT}" fill-opacity=".22" stroke="{STEEL}" stroke-width="4"/>'
            + f'<circle cx="0" cy="-44" r="21.5" fill="none" stroke="{INK}" stroke-width="1.6"/><circle cx="0" cy="-44" r="16.5" fill="none" stroke="{INK}" stroke-width="1.2"/>'
            + line("M-10 -51 Q-7 -57 -1 -58", "#fff", 2.2, ' opacity=".8"'))


def bug_art():
    """A cartoon beetle facing right, its feet on y 0. Its legs (data-part
    bug-legs) wiggle while it runs."""
    legs = "".join(line(f"M{x} -7 L{x + dx} 0", INK, 2.2) for x, dx in ((-9, -5), (-1, -3), (7, 3)))
    return (g('data-part="bug-legs" style="transform-origin:0px -7px"', legs)
            + f'<ellipse cx="-1" cy="-11" rx="15" ry="9" fill="#3E9B4F" stroke="{INK}" stroke-width="2"/>'
            + line("M-1 -20 L-1 -3", "#245E30", 1.6) + f'<circle cx="-7" cy="-13" r="2" fill="#245E30"/><circle cx="5" cy="-9" r="2" fill="#245E30"/>'
            + f'<circle cx="15" cy="-11" r="6.5" fill="#2B6B37" stroke="{INK}" stroke-width="2"/>'
            + f'<circle cx="17.5" cy="-13" r="2.6" fill="#fff"/><circle cx="18.4" cy="-13" r="1.3" fill="{INK}"/>'
            + line("M17 -17 Q20 -25 26 -26 M13 -17 Q13 -26 18 -29", INK, 1.6))


def p_jar():
    """A glass jar held around its middle; its opening at (0, -34). The lid and
    the bug inside (data-part lid, jar-bug) show once the bug is caught."""
    return (g('data-part="jar-bug" data-extra="" style="opacity:0"', g('transform="translate(0 16) scale(.7)"', bug_art()))
            + path("M-15 -28 L-13 -34 L13 -34 L15 -28 L16 12 Q16 20 8 20 L-8 20 Q-16 20 -16 12Z", "#DDF1F7", 2.2, ' fill-opacity=".3"')
            + line("M-14 -29 L14 -29", INK, 1.2) + line("M-10 -22 L-10 10", "#fff", 2, ' opacity=".7"')
            + g('data-part="jar-lid" data-extra="" style="opacity:0"', path("M-15 -41 L15 -41 L15 -33 L-15 -33Z", "#C8432F", 2)))


def p_rod():
    """A fishing rod held at its cork handle, tip at (0, -172). The line
    (data-part rod-line, turned by the script so it hangs down or points at
    the water) has a length part (rod-len, 100 long, scaled) and the hook
    (rod-hook, moved down by the length) with the catch on it."""
    note = g('data-part="catch" data-extra="" style="opacity:0"',
             path("M-15 -158 L15 -158 L15 -130 L-15 -130Z", "#F7E36B", 1.8)
             + unflip(f'<text x="0" y="-147" font-family="monospace" font-size="7.4" font-weight="700" fill="{INK}" text-anchor="middle">P@ss</text>'
             + f'<text x="0" y="-137" font-family="monospace" font-size="7.4" font-weight="700" fill="{INK}" text-anchor="middle">w0rd!</text>'))
    hook = g('data-part="rod-hook"', line("M0 -172 L0 -162 Q0 -157 -4 -158 Q-6 -160 -5 -162", STEEL, 1.8) + note)
    fishing = g('data-part="rod-line" style="transform-origin:0px -172px"',
                g('data-part="rod-len" style="transform-origin:0px -172px;transform:scaleY(0)"', '<path d="M0 -172 L0 -72" stroke="#F4EFE4" stroke-width="1.3"/>') + hook)
    return (path("M-2.6 16 L-1.1 -172 L1.1 -172 L2.6 16Z", "#2B2F38", 1.6)
            + path("M-4 -4 L4 -4 L4.4 18 L-4.4 18Z", "#C9A26B", 1.6)
            + "".join(f'<circle cx="2.6" cy="{y}" r="2.2" fill="none" stroke="{STEEL}" stroke-width="1.4"/>' for y in (-60, -110, -150))
            + f'<circle cx="9" cy="-14" r="7" fill="{STEEL}" stroke="{INK}" stroke-width="1.8"/>'
            + g('data-part="crank" style="transform-origin:9px -14px"', line("M9 -14 L18 -20", INK, 2.2) + f'<circle cx="18" cy="-20" r="2.4" fill="{OCHRE}" stroke="{INK}" stroke-width="1.2"/>')
            + '<circle data-part="rod-tip" cx="0" cy="-172" r=".1" fill="none"/><circle data-part="reel" cx="9" cy="-14" r=".1" fill="none"/>'
            + fishing)


def p_pick():
    """A lockpick and a tension wrench, held together; the pick's tip at (3, -45)."""
    return (line("M-5 12 L-5 -26 L-1 -30", STEEL, 2.4) + line("M3 4 L3 -40 Q3 -45 6 -46", STEEL, 2)
            + path("M-1 -2 L7 -2 L7 16 L-1 16Z", "#3A3239", 1.6))


def bug():
    """The bug that crawls across his stage (moved by the script)."""
    return g(f'data-part="bug" data-extra="" style="opacity:0;transform-origin:0px {FLOOR}px"', g(f'transform="translate(0 {FLOOR})"', bug_art()))


def pond():
    """A puddle on the floor to fish in."""
    return spot("pond", f'<ellipse cx="0" cy="{FLOOR + 3}" rx="52" ry="10" fill="#2F6F9E" stroke="{INK}" stroke-width="2.2"/>'
                f'<ellipse cx="-6" cy="{FLOOR + 2}" rx="38" ry="5.5" fill="#4FA8E8"/>'
                + g(f'data-part="ripple" style="transform-box:fill-box;transform-origin:center"', f'<ellipse cx="0" cy="{FLOOR + 3}" rx="12" ry="3" fill="none" stroke="#CFEFFF" stroke-width="1.6"/>'),
                (0, FLOOR + 3), "scaleX(0)")


def firewall():
    """A burning brick wall, the firewall, in three chunks that fly apart
    (data-part chunk), with two claw slashes (slash-a, slash-b) and flames."""
    brick, brick_dk, mortar = "#B5482F", "#8A3220", "#D9C3A5"
    chunks = ""
    for k, (x0, x1) in enumerate(((-48, -16), (-16, 16), (16, 48))):
        d = "".join(f"M{x} {250 + r * 15}v15" for r in range(10) for x in range(x0 + (0 if r % 2 else 8), x1, 16) if x0 < x < x1)
        d += "".join(f"M{x0} {250 + r * 15}H{x1}" for r in range(1, 10))
        body = path(f"M{x0} 250 L{x1} 250 L{x1} 400 L{x0} 400Z", brick, 0) + line(d, mortar, 1.4)
        body += line(f"M{x0} 250 L{x0} 400 M{x1} 250 L{x1} 400 M{x0} 250 L{x1} 250", INK, 2.4)
        chunks += g(f'data-part="chunk" style="transform-box:fill-box;transform-origin:center"', body)
    sign = g('data-part="chunk" style="transform-box:fill-box;transform-origin:center"',
             path("M-34 296 L34 296 L34 312 L-34 312Z", "#F4EFE4", 2)
             + f'<text x="0" y="307.6" font-family="monospace" font-size="9" font-weight="700" fill="{INK}" text-anchor="middle">FIREWALL</text>')
    flames = g('data-part="fire" style="transform-origin:0px 250px"', "".join(
        path(f"M{x - 12} 250 Q{x - 14} 236 {x - 4} 226 Q{x - 4} 236 {x} 238 Q{x + 2} 224 {x + 8} 216 Q{x + 6} 232 {x + 13} 240 Q{x + 14} 246 {x + 12} 250Z", "#F28C28", 1.6)
        + path(f"M{x - 5} 250 Q{x - 6} 242 {x + 1} 236 Q{x + 4} 244 {x + 7} 250Z", BOLT_HOT, 0) for x in (-34, -3, 28)))
    gash = lambda x, y: path(f"M{x} {y} L{x + 4} {y - 2} L{x + 62} {y + 92} L{x + 58} {y + 96}Z", "#2A1410", 0)
    slash_a = hidden("slash-a", gash(-40, 262) + gash(-28, 260) + gash(-16, 258), (-40, 262))
    slash_b = hidden("slash-b", g('transform="translate(0 660) scale(1 -1)"', gash(-40, 262) + gash(-28, 260) + gash(-16, 258)), (-40, 398))
    return spot("wall", flames + chunks + sign + slash_a + slash_b, (0, FLOOR), "scaleY(0)")


def padlock():
    """A giant brass padlock standing on the floor. Its shackle (data-part
    shackle) pops up when it is picked; data-part keyhole marks the hole."""
    brass, brass_sh = "#D9A93C", "#B0832A"
    shackle = g('data-part="shackle"', line("M-36 300 L-36 252 A36 36 0 0 1 36 252 L36 300", INK, 18) + line("M-36 300 L-36 252 A36 36 0 0 1 36 252 L36 300", STEEL, 12)
                + line("M-40 296 L-40 254 A40 40 0 0 1 -20 219", "#fff", 2, ' opacity=".6"'))
    body = (path("M-56 296 Q-56 286 -46 286 L46 286 Q56 286 56 296 L56 392 Q56 400 46 400 L-46 400 Q-56 400 -56 392Z", brass, 3)
            + path("M30 286 L46 286 Q56 286 56 296 L56 392 Q56 400 46 400 L30 400Z", brass_sh, 0)
            + line("M-56 304 L56 304 M-56 384 L56 384", brass_sh, 2)
            + f'<circle cx="0" cy="330" r="9" fill="{INK}"/>' + path("M-4.5 334 L4.5 334 L7 356 L-7 356Z", INK, 0)
            + claw_mark(-30, 360, 1, brass_sh) + '<circle data-part="keyhole" cx="0" cy="334" r=".1" fill="none"/>')
    return spot("padlock", shackle + body, (0, FLOOR))


def p_laptop():
    clip = '<clipPath id="hacker-screen"><rect x="-36" y="-58" width="72" height="44" rx="3"/></clipPath>'
    rows = "".join(f'<rect x="{-31 + (i % 3) * 5}" y="{-53 + i * 7}" width="{16 + (i * 13) % 30}" height="3" rx="1.5" fill="{c}"/>'
                   for i, c in enumerate([BOLT, OCHRE, BOLT, "#B8C98A", BOLT, OCHRE, BOLT, "#B8C98A", BOLT, OCHRE, BOLT, "#B8C98A"]))
    return (clip + path("M-42 -64 L42 -64 L42 -8 L-42 -8Z", STEEL_SH, 2.5)
            + '<rect x="-36" y="-58" width="72" height="44" rx="3" fill="#121A22"/>'
            + '<g clip-path="url(#hacker-screen)">' + g('data-part="code"', rows + f'<g transform="translate(0 84)">{rows}</g>') + "</g>"
            + g('data-part="rooted" data-extra="" style="opacity:0"', '<rect x="-36" y="-58" width="72" height="44" rx="3" fill="#0E2A12"/>'
                + unflip('<text x="0" y="-43" font-family="monospace" font-size="7" font-weight="700" fill="#8FD18A" text-anchor="middle">root@logan:~#</text>'
                '<text x="0" y="-23" font-family="monospace" font-size="14" font-weight="700" fill="#B6F2B0" text-anchor="middle">ROOT!</text>'))
            + path("M-48 -8 L48 -8 L54 4 L-54 4Z", "#C9CFD3", 2.5)
            + f'<circle cx="28" cy="-48" r="5" fill="{OCHRE}"/>')


def chrome_defs(uid):
    return (f'<linearGradient id="{uid}-chrome" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#fff"/>'
            f'<stop offset=".5" stop-color="#C9D0D5"/><stop offset="1" stop-color="{STEEL_SH}"/></linearGradient>')


def claws(uid, rest=0, style="bolt"):
    """Three long chrome claws from the knuckles, fanned out a little. They
    point the way the hand points (down in the drawing). 'rest' is how far
    they are out when put away (mascot.js reads it). Styles: "bolt" (the
    hacker's: sharp, with lightning) and "blood" (the brawler's: longer,
    blunt-tipped, blood running down them and a drop that falls)."""
    if style == "blood":
        return blood_claws(uid, rest)
    if style == "strap":
        return strap_claws(uid, rest)
    if style == "circuit":
        return circuit_claws(rest)
    blades = ""
    for i, x in enumerate((-7.5, 0, 7.5)):
        tx = x * 2.1
        blades += path(f"M{x - 4.2} 14 Q{x - 6.5} 58 {f(tx)} 100 Q{x + 4.5} 58 {x + 4.2} 14Z", f"url(#{uid}-chrome)", 2)
        blades += line(f"M{x - 1} 20 Q{x - 2.5} 58 {f(tx - 0.4)} 92", "#fff", 1.2, ' opacity=".8"')   # shine along the edge
    bolts = [("M-18 42 L-30 58 L-19 66 L-34 86", BOLT), ("M20 36 L33 52 L22 62 L38 78", BOLT_HOT),
             ("M2 104 L-6 116 L8 124", BOLT_HOT), ("M-26 96 L-36 104 L-28 110", BOLT)]
    sparks = g('data-part="sparks" opacity="0"',
               "".join(line(d, c, 8, ' stroke-opacity=".3"') for d, c in bolts) + "".join(line(d, c, 3) for d, c in bolts))
    return g(f'data-part="claws" style="transform-origin:0px 14px;transform:scaleY({rest})"', blades + sparks)


def strap_claws(uid, rest):
    """The scholar's claws: the same chrome blades, but the very tip of each
    one is covered by its own small leather cap, tied on with its own strap
    and buckle. He never uses them."""
    leather, leather_dk, thread, steel = "#7A5132", "#4E321E", "#D2B183", "#C9CFD3"
    out = ""
    for x in (-7.5, 0, 7.5):
        tx = x * 2.1
        out += path(f"M{x - 4.2} 14 Q{x - 6.5} 58 {f(tx)} 100 Q{x + 4.5} 58 {x + 4.2} 14Z", f"url(#{uid}-chrome)", 2)
        out += line(f"M{x - 1} 20 Q{x - 2.5} 50 {f(x + (tx - x) * 0.6)} 72", "#fff", 1.2, ' opacity=".8"')
        cx = x + (tx - x) * 0.78                       # the blade's middle where the cap starts
        out += path(f"M{f(cx - 4.4)} 82 Q{f(tx - 5.4)} 96 {f(tx)} 106 Q{f(tx + 5.4)} 96 {f(cx + 4.4)} 82Z", leather, 1.5)
        out += line(f"M{f(cx - 2.6)} 86 Q{f(tx - 3.2)} 96 {f(tx)} 102", thread, 0.8, ' stroke-dasharray="1.6 1.4"')
        sx = x + (tx - x) * 0.7                        # the strap, just above the cap
        out += path(f"M{f(sx - 4.6)} 76.5 L{f(sx + 4.6)} 75.5 L{f(sx + 4.9)} 80.5 L{f(sx - 4.9)} 81.5Z", leather_dk, 1.1)
        out += f'<rect x="{f(sx + 0.6)}" y="75" width="2.8" height="6.4" rx=".6" fill="none" stroke="{steel}" stroke-width="1"/>'
    return g(f'data-part="claws" style="transform-origin:0px 14px;transform:scaleY({rest})"', out)


def circuit_claws(rest):
    """The AI guy's claws: dark graphite blades with glowing cyan circuit
    traces, solder points and bright tips. The glow flares (data-part
    sparks) when they come out."""
    graphite, trace, hot = "#2B3340", "#5FE3F0", "#D8FBFF"
    out = glow = ""
    for x in (-7.5, 0, 7.5):
        tx = x * 2.1
        blade = f"M{x - 4.2} 14 Q{x - 6.5} 58 {f(tx)} 100 Q{x + 4.5} 58 {x + 4.2} 14Z"
        out += path(blade, graphite, 2)
        # A trace down the blade with two branches, ending in solder points.
        mx = x + (tx - x) * 0.45
        out += line(f"M{x} 20 L{x} 34 L{f(mx - 1.6)} 46 L{f(mx - 1.6)} 62 L{f(tx * 0.9)} 84", trace, 1.3)
        out += line(f"M{x} 34 L{x + 2} 40 M{f(mx - 1.6)} 54 L{f(mx + 1.4)} 58", trace, 1)
        out += "".join(f'<circle cx="{f(cx)}" cy="{f(cy)}" r="1.5" fill="{hot}"/>' for cx, cy in ((x, 20), (x + 2, 40), (mx + 1.4, 58), (tx * 0.9, 84)))
        out += path(f"M{f(tx - 1.8)} 90 L{f(tx)} 100 L{f(tx + 1.8)} 90Z", hot, 0)            # the bright tip
        glow += path(blade, "none", 0, f' stroke="{trace}" stroke-width="5" stroke-opacity=".45"')
    return g(f'data-part="claws" style="transform-origin:0px 14px;transform:scaleY({rest})"', out + g('data-part="sparks" opacity="0"', glow))


def blood_claws(uid, rest):
    blood, blood_dk = "#B3242A", "#7E1519"
    blades = drips = ""
    for x in (-7.5, 0, 7.5):
        tx, ty = x * 1.6, 128
        blades += path(f"M{x - 4.4} 14 Q{x - 6} 70 {f(tx - 2.8)} {ty - 2} A2.8 2.8 0 0 0 {f(tx + 2.8)} {ty - 2} Q{x + 5} 70 {x + 4.4} 14Z", f"url(#{uid}-chrome)", 2)
        blades += line(f"M{x - 1.2} 22 Q{x - 2.2} 70 {f(tx - 0.8)} 116", "#fff", 1.1, ' opacity=".55"')
        # Blood running down from the middle of the blade to the tip, thicker at the tip.
        drips += path(f"M{f(x + 3.2)} 58 Q{f(x + 4.6)} 92 {f(tx + 2.9)} {ty - 4} A2.9 2.9 0 0 1 {f(tx - 2.6)} {ty - 3}"
                      f" Q{f(tx - 1.2)} 104 {f(x + 1)} 84 Q{f(x + 2.2)} 70 {f(x + 3.2)} 58Z", blood, 0, ' opacity=".92"')
        drips += path(f"M{f(x + 3.6)} 72 Q{f(x + 2)} 80 {f(x + 3.2)} 88", "none", 0, f' stroke="{blood_dk}" stroke-width="1.2"')
        # A drop hanging from the tip.
        drips += path(f"M{f(tx)} {ty} Q{f(tx + 3.4)} {ty + 5} {f(tx)} {ty + 7.5} Q{f(tx - 3.4)} {ty + 5} {f(tx)} {ty}Z", blood, 1)
    fall = g('data-part="drip" style="opacity:0"', path(f"M0 {128} Q3.6 133 0 136 Q-3.6 133 0 128Z", blood, 1))
    return g(f'data-part="claws" style="transform-origin:0px 14px;transform:scaleY({rest})"', blades + drips + fall)


# ------------------------------------------------------------------- head --

def claw_mark(x, y, size=1.0, color=INK, angle=-20, width=None):
    """Our own mark: three claw slashes. Used on his clothes and shoes where a
    brand logo would be."""
    out = ""
    for i in (-1, 0, 1):
        bx = x + i * 3.4 * size
        out += path(f"M{f(bx + 1.6 * size)} {f(y - 7 * size)} Q{f(bx + 0.4 * size)} {f(y)} {f(bx - 1.6 * size)} {f(y + 7 * size)}"
                    f" Q{f(bx - 0.1 * size)} {f(y)} {f(bx + 1.6 * size)} {f(y - 7 * size)}Z", color, 0)
    return f'<g transform="rotate({angle} {f(x)} {f(y)})">{out}</g>'


def scars(x, y, length=16, gap=4.2, angle=62, color=SCAR, width=1.6):
    """Three healed claw scars."""
    rad = math.radians(angle)
    dx, dy = math.cos(rad) * length / 2, math.sin(rad) * length / 2
    nx, ny = -math.sin(rad) * gap, math.cos(rad) * gap
    d = " ".join(f"M{f(x + nx * i - dx)} {f(y + ny * i - dy)} L{f(x + nx * i + dx)} {f(y + ny * i + dy)}" for i in (-1, 0, 1))
    return line(d, color, width) + line(d, "#F3D2C2", width * 0.35, ' opacity=".7"')


def cowl():
    """A full cowl in the classic style, fitted to his head: covers the head and
    the nose bridge, two swept-back fins at the temples, black wing patches
    around the eyes and white angular lenses. Mouth and beard stay visible."""
    shape = ("M-27 95 L-30 72 L-33 54 L-50 12 L-27 33 Q-15 17 0 17 Q15 17 27 33 L50 12 L33 54 L30 72 L27 95"
             " Q14 89.5 5 93 L0 95.5 L-5 93 Q-14 89.5 -27 95Z")
    shade_r = "M27 33 L50 12 L33 54 L30 72 L27 95 Q20 91.5 14 91 Q24 80 24 60 Q24 44 15 30 Q22 30 27 33Z"
    wing = "M-29 64 L-38 34 L-46 18 L-29 39 Q-21 53 -5 64 L-3.5 81 L-19 84.5 Q-27 77 -29 64Z"
    lens = "M-19.5 71.5 L-4 76.6 L-6 80.4 L-17.5 79Z"
    mirror = lambda d: g('transform="scale(-1 1)"', d)
    return (path(shape, COWL, 2.4) + path(shade_r, COWL_SH, 0)
            + path(wing, COWL_BLK, 1.8) + mirror(path(wing, COWL_BLK, 1.8))
            + path(lens, "#F5F1E6", 1.6) + mirror(path(lens, "#F5F1E6", 1.6))
            + line("M0 19 L0 58", COWL_SH, 1.2) + line("M-46 18 L-31 40 M46 18 L31 40", "#3A2A0E", 1, ' opacity=".5"'))


COWL, COWL_SH, COWL_BLK = "#E2A82F", "#B98320", "#15161C"


def head(uid, glasses=False, cig=False, mask=False, sweat=False, ghutra=False, foam=False, buds=False):
    """Him: a handsome Middle Eastern man in his thirties with hunter eyes, a
    short groomed beard, slicked-back hair, and three claw scars on his cheek."""
    neck = (path("M-14 100 L-15 134 Q0 140 15 134 L14 100Z", SKIN, 2)
            + path("M4 102 L14 100 L15 134 Q10 137 4 138Z", SKIN_SH, 0)
            + scars(8, 120, 12, 3.2, 70, width=1.4))
    # A masculine skull: wide, heavy jaw with sharp corners, a broad flat chin,
    # a strong brow ridge and defined cheekbones.
    jaw = ("M-24.5 60 Q-25.5 42 0 40 Q25.5 42 24.5 60 L25 82 L24.6 96 Q24 101.5 20.5 105 L12 112.6 Q7.5 115 0 115"
           " Q-7.5 115 -12 112.6 L-20.5 105 Q-24 101.5 -24.6 96 L-25 82Z")
    face = path(jaw, SKIN)
    shade = path("M12 43 Q25.5 48 24.5 60 L25 82 L24.6 96 Q24 101.5 20.5 105 L12 112.6 L7.5 114.4 L16 105.5 Q19.8 101.6 20.2 96 L20 62 Q19.5 51 12 43Z", SKIN_SH, 0)
    bone = (line("M-20 66.4 Q-11 63.6 -3 65.6 M20 66.4 Q11 63.6 3 65.6", SKIN_SH, 1.1, ' opacity=".5"')        # brow ridge
            + line("M-23 83 Q-18.5 87 -13.5 88 M23 83 Q18.5 87 13.5 88", SKIN_SH, 1.3, ' opacity=".8"'))                          # cheekbones
    ears = path("M-24 68 Q-31 66 -30.5 76.5 Q-30 87 -23 85Z", SKIN, 2) + path("M24 68 Q31 66 30.5 76.5 Q30 87 23 85Z", SKIN, 2)
    # Classic swept-back cut: volume rising off the forehead and combed back,
    # a subtle side part, short neat sides and a soft sheen.
    fade = (path("M-24.5 58 L-25.5 76 L-22.5 76 L-21.5 60Z", HAIR, 0)
            + path("M24.5 58 L25.5 76 L22.5 76 L21.5 60Z", HAIR, 0))
    # A classic side part: about two thirds of the hair combed over to his
    # left (the viewer's left), one third to the right. Close to the head, with
    # a normal hairline so the forehead is not too big.
    PART = 9                                  # x of the part line
    hair_d = ("M-25 62 Q-27.5 43 -17 33 Q-8 26.5 2 27.5 Q6 28 8.5 30 Q17 28.8 23 34.5 Q27.5 41.5 26 58"
              " L24 55 Q22.5 51 18 50.5 L10 50.5 Q4 51.5 0 52.5 Q-10 52.5 -18 55 Q-22 57.5 -23 61Z")
    strands = ""
    for k in range(10):                       # the big side: from the part, arcing over to the left
        y0 = 31 + k * 2
        x1, y1 = -23.5 + k * 0.3, 44 + k * 1.8
        cx, cy = (PART + x1) / 2 - 1, min(y0, y1) - 6 + k * 0.4
        dark = k % 3 != 1
        strands += line(f"M{PART} {f(y0)} Q{f(cx)} {f(cy)} {f(x1)} {f(y1)}", "#000" if dark else "#6E5F58", 1.1 if dark else 0.9,
                        ' opacity=".45"' if dark else ' opacity=".6"')
    for k in range(5):                        # the small side: from the part, down to the right
        y0 = 32 + k * 3.2
        x1, y1 = 25.5, 40 + k * 3.4
        cx, cy = (PART + x1) / 2 + 1, y0 - 1.5
        strands += line(f"M{PART + 0.5} {f(y0)} Q{f(cx)} {f(cy)} {f(x1)} {f(y1)}", "#000", 1, ' opacity=".42"')
    highlights = line(f"M{PART - 2} 32 Q-2 27.5 -13 33", "#8A7A72", 1, ' opacity=".6"') + line(f"M{PART + 3} 32.5 Q17 31 21 35", "#8A7A72", 0.9, ' opacity=".5"')
    part_line = line(f"M{PART - 0.5} 29.5 Q{PART + 0.5} 40 {PART + 1} 50.5", "#000", 1.2, ' opacity=".7"')
    hair = (f'<clipPath id="{uid}-hair"><path d="{hair_d}"/></clipPath>'
            + path(hair_d, HAIR)
            + f'<g clip-path="url(#{uid}-hair)">' + strands + highlights + part_line + "</g>"
            + path(hair_d, "none", 2))
    # A short, groomed beard: light, with a clean edge on the cheek.
    # A full, dark, short beard on the jaw and chin, high on the cheeks with a
    # crisp line, and a thick mustache joined to it at the corners of the mouth.
    beard_d = ("M-25 72 L-25 82 L-24.6 96 Q-24 101.5 -20.5 105 L-12 112.6 Q-7.5 115 0 115 Q7.5 115 12 112.6 L20.5 105"
               " Q24 101.5 24.6 96 L25 82 L25 72 L22 77.5 Q20.6 88 15.5 95.5 L11.5 103.5 Q6 102.2 0 102.6"
               " Q-6 102.2 -11.5 103.5 L-15.5 95.5 Q-20.6 88 -22 77.5Z")
    beard = (path(beard_d, BEARD, 0, ' opacity=".9"')
             + line("M-22 77.5 Q-20.6 88 -15.5 95.5 M22 77.5 Q20.6 88 15.5 95.5", BEARD, 1.1)
             + line("M-23.5 90 L-22.5 95 M-21 99 L-19.5 103 M-15 106 L-13.5 110 M-6 110 L-5.5 114 M6 110 L5.5 114 M15 106 L13.5 110"
                    " M21 99 L19.5 103 M23.5 90 L22.5 95", "#4A3A33", 1, ' opacity=".8"')
             + path("M-11.5 95 Q-5.5 91.6 0 93.6 Q5.5 91.6 11.5 95 L11.2 100.2 Q5.5 98 0 98.8 Q-5.5 98 -11.2 100.2Z", BEARD, 0)
             + line("M-11.2 100.2 L-11.5 103.5 M11.2 100.2 L11.5 103.5", BEARD, 2.6))
    lips = path("M-7.5 100.2 Q0 103.6 7.5 100.2 Q4 105.6 0 105.4 Q-4 105.6 -7.5 100.2Z", LIP, 0, ' opacity=".75"')
    mouths = (g('data-face="mouth-smirk"', line("M-7.5 100.4 Q1 102.4 8 99.4", INK, 1.9))
              + g('data-face="mouth-grin" style="opacity:0"', path("M-8.5 99.6 Q0 107.6 8.5 99.6Z", EYE, 1.8) + line("M-7.5 101.4 L7.5 101.4", INK, 0.8))
              + g('data-face="mouth-open" style="opacity:0"', f'<ellipse cx="0" cy="102" rx="3.6" ry="4.6" fill="#4A1814" stroke="{INK}" stroke-width="1.8"/>')
              + g('data-face="mouth-frown" style="opacity:0"', line("M-6.5 103 Q0 99.4 6.5 103", INK, 1.9))
              + g('data-face="mouth-laugh" style="opacity:0"', path("M-9.5 99 Q0 112 9.5 99Z", "#4A1814", 1.8) + path("M-4.5 105.6 Q0 108.4 4.5 105.6 Q0 103.4 -4.5 105.6Z", BLOOD, 0)))

    def eye(x, side):
        k = -1 if side == "l" else 1
        clip = f"{uid}-eye-{side}"
        outer, inner = x + 7.5 * k, x - 7 * k
        almond = f"M{f(outer)} 75.6 Q{f(x)} 71.6 {f(inner)} 76.6 Q{f(x + 0.5 * k)} 80.4 {f(outer)} 75.6Z"
        return (f'<clipPath id="{clip}"><path d="{almond}"/></clipPath>' + path(almond, EYE, 0)
                + f'<g clip-path="url(#{clip})">'
                + g('data-part="pupil"', f'<circle cx="{x}" cy="76.4" r="3.1" fill="{IRIS}"/><circle cx="{x}" cy="76.4" r="1.5" fill="{INK}"/>'
                    f'<circle cx="{x + 1}" cy="75.2" r=".8" fill="#fff"/>')
                + joint(f"lid-{side}", (x, 71), f'<rect x="{x - 9}" y="71" width="18" height="11" fill="{SKIN}"/>' + line(f"M{x - 9} 80.4 Q{x} 78.2 {x + 9} 80.4", INK, 1.4),
                        ' data-part="lid" transform="scale(1 0)"')
                + "</g>" + line(f"M{f(outer)} 75.6 Q{f(x)} 71.6 {f(inner)} 76.6", INK, 2)     # lash line
                + path(almond, "none", 1)
                + line(f"M{f(outer + 0.8 * k)} 73.6 Q{f(x)} 69.6 {f(inner - 0.6 * k)} 74.6", "#8A5E46", 1.1))   # light hood

    eyes = g('data-part="eyes"', eye(-10.5, "l") + eye(10.5, "r"))
    brows = (joint("brow-l", (-11, 69), path("M-20 69.6 Q-12 66.6 -3.5 68.4 L-3.5 70.8 Q-12 69.4 -19 72Z", HAIR, 1.2))
             + joint("brow-r", (11, 69), path("M20 69.6 Q12 66.6 3.5 68.4 L3.5 70.8 Q12 69.4 19 72Z", HAIR, 1.2)))
    nose = line("M1.5 71 Q3.4 81 3.8 87.6", "#9A6A4C", 1.5) + line("M-5 90.6 Q-0.5 93.4 5 91.2 Q6.8 89.6 5 87.8", INK, 1.7)
    cheek_scars = scars(-15, 88, 15, 3.6, 64)
    extra = ""
    if glasses:  # small rectangular frames
        extra += g('data-part="glasses"',
                   f'<rect x="-19" y="71" width="16" height="10" rx="2" fill="{INK}" fill-opacity=".22" stroke="{INK}" stroke-width="1.8"/>'
                   f'<rect x="3" y="71" width="16" height="10" rx="2" fill="{INK}" fill-opacity=".22" stroke="{INK}" stroke-width="1.8"/>'
                   + line("M-3 75 Q0 73.6 3 75 M-19 74.5 L-25 73.5 M19 74.5 L25 73.5", INK, 1.8)
                   + g('data-part="glint" opacity="0"', line("M-15 79 L-9 72.5 M7 79 L13 72.5", "#fff", 1.6)))
    if mask:
        # A full cowl in the classic style: covers the head and the nose bridge,
        # two swept-back fins at the temples, black wing patches around the
        # eyes and white angular lenses. Mouth and beard stay visible.
        extra += g('data-part="mask" data-extra="" style="opacity:0;transform-box:fill-box;transform-origin:center"', cowl())
    if cig:
        extra += g('data-part="cig"',
                   g('transform="rotate(-10 8 101)"',
                     f'<rect x="7" y="98.6" width="20" height="4.6" rx="1.2" fill="#F3EEE6" stroke="{INK}" stroke-width="1.4"/>'
                     f'<rect x="7" y="98.6" width="6" height="4.6" fill="{OCHRE}" stroke="{INK}" stroke-width="1.4"/>'
                     + g('data-part="ember" style="transform-box:fill-box;transform-origin:center"', f'<rect x="25" y="99" width="3" height="3.8" fill="{EMBER}"/>')
                     + '<circle data-part="tip" cx="29" cy="101" r="0.1" fill="none"/>'))
    if sweat:  # drops on his forehead, shown while he works out
        drop = lambda x, y, k: path(f"M{x} {y} Q{x + 3.6 * k} {y + 6 * k} {x + 3.2 * k} {y + 8.4 * k} Q{x} {y + 11 * k} {x - 3.2 * k} {y + 8.4 * k} Q{x - 3.6 * k} {y + 6 * k} {x} {y}Z", "#BFE6FF", 1.2)
        extra += g('data-part="sweat" data-extra="" style="opacity:0"', drop(29, 52, 1) + drop(-31, 62, 0.8) + drop(33, 70, 0.7))
    if buds:  # earbuds, for listening to music
        bud = lambda x: f'<circle cx="{x}" cy="77" r="4.2" fill="#F4F4F2" stroke="{INK}" stroke-width="1.6"/><circle cx="{x}" cy="77" r="1.6" fill="#9AA1A9"/>'
        extra += g('data-part="buds" data-extra="" style="opacity:0"', bud(-28) + bud(28))
    headwear = ""
    if ghutra:
        # The white turban (imma) of Upper Egypt, wound wide and fairly low on
        # the head, the ears left free. Hidden until he wears it.
        wrap = "M-31 60 Q-37 46 -32 34 Q-18 19 0 18.5 Q18 19 32 34 Q37 46 31 60 Q16 52 0 53 Q-16 52 -31 60Z"
        turns = line("M-34 50 Q-6 36 32 34 M-31 39 Q-4 26 28 25 M-30 57 Q0 46 33 45", "#CFC8BB", 1.4)
        tail = path("M25 28 Q35 23 36 36 Q30 32 27 36Z", "#F2EEE6", 1.4)
        headwear = g('data-part="ghutra" data-extra="" style="opacity:0"', path(wrap, "#F2EEE6", 2.2) + turns + tail)
    if foam:  # a cappuccino foam mustache after a sip
        extra += g('data-part="foam" data-extra="" style="opacity:0"',
                   path("M-12.5 96.5 Q-6 92.5 0 95.5 Q6 92.5 12.5 96.5 Q13 99.5 10 100 Q6 98 3 99.5 Q0 98 -3 99.5 Q-6 98 -10 100 Q-13 99.5 -12.5 96.5Z", "#F1E6CF", 0.9))
    face_parts = ears + face + shade + bone + fade + hair + headwear + beard + cheek_scars + nose + lips + eyes + brows + mouths + extra
    # The face sits 4 units lower than the drawing coordinates, for a shorter, stronger neck.
    return joint("head", P["neck"], neck + f'<g transform="translate(0 4)">{face_parts}</g>')


# ------------------------------------------------------------------- body --

def shoe(kind, ax, ay, sx):
    """Shoes, drawn around the ankle, pointing outward (sx = -1 left, 1 right)."""
    if kind == "sneaker":   # low-profile, cream with navy toe, heel and sole, our claw mark on the side
        sole = path(f"M{f(ax - 13 * sx)} {ay + 6} L{f(ax + 22 * sx)} {ay + 6} Q{f(ax + 26 * sx)} {ay + 9} {f(ax + 22 * sx)} {ay + 12}"
                    f" L{f(ax - 13 * sx)} {ay + 12} Q{f(ax - 16 * sx)} {ay + 9} {f(ax - 13 * sx)} {ay + 6}Z", "#2C3E5C", 2)
        upper = path(f"M{f(ax - 12 * sx)} {ay - 3} Q{f(ax - 14 * sx)} {ay + 6} {f(ax - 12 * sx)} {ay + 7} L{f(ax + 21 * sx)} {ay + 7}"
                     f" Q{f(ax + 22 * sx)} {ay + 1} {f(ax + 10 * sx)} {ay - 3}Z", "#EDE6D8", 2)
        toe = path(f"M{f(ax + 12 * sx)} {ay - 2} Q{f(ax + 22 * sx)} {ay + 1} {f(ax + 21 * sx)} {ay + 7} L{f(ax + 13 * sx)} {ay + 7}Z", "#2C3E5C", 1.6)
        return sole + upper + toe + claw_mark(ax + 2 * sx, ay + 2.5, 0.55, "#2C3E5C", angle=-60 * sx)
    if kind == "boot":       # tan suede boots
        return (path(f"M{f(ax - 12 * sx)} {ay - 8} L{f(ax - 13 * sx)} {ay + 8} L{f(ax + 22 * sx)} {ay + 8} Q{f(ax + 25 * sx)} {ay}"
                     f" {f(ax + 12 * sx)} {ay - 4} L{f(ax + 10 * sx)} {ay - 8}Z", "#C49058", 2)
                + path(f"M{f(ax - 14 * sx)} {ay + 8} L{f(ax + 23 * sx)} {ay + 8} L{f(ax + 23 * sx)} {ay + 12} L{f(ax - 14 * sx)} {ay + 12}Z", "#6B4A2A", 2))
    if kind == "loafer":     # black leather loafer with a white sock
        return (path(f"M{f(ax - 9 * sx)} {ay - 8} L{f(ax + 9 * sx)} {ay - 8} L{f(ax + 9 * sx)} {ay - 2} L{f(ax - 9 * sx)} {ay - 2}Z", "#F1ECE3", 1.6)
                + path(f"M{f(ax - 11 * sx)} {ay - 3} Q{f(ax - 13 * sx)} {ay + 9} {f(ax)} {ay + 9} L{f(ax + 20 * sx)} {ay + 9}"
                       f" Q{f(ax + 24 * sx)} {ay + 2} {f(ax + 10 * sx)} {ay - 3}Z", "#151214", 2)
                + line(f"M{f(ax + 4 * sx)} {ay + 1} L{f(ax + 14 * sx)} {ay + 2}", "#5A5458", 1.2))
    raise ValueError(kind)


def legs(cloth, cloth_sh, kind, robe=None):
    between = ""
    if robe:
        # Robe cloth between the legs, behind them: when he steps, the robe
        # stays one long garment instead of splitting like trousers.
        hy, ay = P["hip_l"][1], P["ankle_l"][1]
        between = g('data-part="thobe" data-extra="" style="opacity:0"',
                    path(f"M-22 {hy - 4} L22 {hy - 4} L40 {ay - 4} L-40 {ay - 4}Z", robe[0], 0)
                    + line(f"M-40 {ay - 4} L40 {ay - 4}", INK, SW) + line(f"M-6 {hy + 40} Q-10 {ay - 60} -14 {ay - 8} M8 {hy + 50} Q12 {ay - 60} 16 {ay - 8}", robe[1], 1.3))
    return between + leg("l", cloth, cloth_sh, kind, robe=robe) + leg("r", cloth, cloth_sh, kind, robe=robe)


def leg(side, cloth, cloth_sh, kind, baggy=True, robe=None):
    """Baggy, straight jeans or sweatpants that stack over the shoe."""
    hip, knee, ankle = P[f"hip_{side}"], P[f"knee_{side}"], P[f"ankle_{side}"]
    sx = -1 if side == "l" else 1
    ax, ay = ankle
    w_top, w_knee, w_hem = (39, 36, 36) if baggy else (32, 26, 20)
    # A straight leg with a flat hem that ends just above the shoe.
    kx, ky = knee
    top, hem = ky - 12, ay - 1
    l_top, r_top = kx - w_knee / 2, kx + w_knee / 2
    l_hem, r_hem = ax - w_hem / 2 - 1.5, ax + w_hem / 2 + 1.5
    shin = path(f"M{f(l_top)} {top} L{f(l_hem)} {hem} L{f(r_hem)} {hem} L{f(r_top)} {top}Z", cloth, 0)
    shin += line(f"M{f(l_top)} {top} L{f(l_hem)} {hem} L{f(r_hem)} {hem} L{f(r_top)} {top}", INK, SW)
    shin += path(f"M{f(knee[0] + 4 * sx)} {knee[1] + 8} Q{f(knee[0] + 12 * sx)} {knee[1] + 34} {f(ax + 13 * sx)} {ay - 10}"
                 f" L{f(ax + 17 * sx)} {ay - 10} Q{f(knee[0] + 17 * sx)} {knee[1] + 34} {f(knee[0] + 10 * sx)} {knee[1] + 8}Z", cloth_sh, 0)
    shin += line(f"M{f(ax - 14 * sx)} {ay - 14} Q{f(ax)} {ay - 9} {f(ax + 15 * sx)} {ay - 15} M{f(ax - 13 * sx)} {ay - 24} Q{f(ax - 2 * sx)} {ay - 20} {f(ax + 9 * sx)} {ay - 25}",
                 cloth_sh, 1.4)   # fabric stacking at the hem
    big = f'<g transform="translate({ax} {ay}) scale(1.3) translate({-ax} {-ay})">{shoe(kind, ax, ay, sx)}</g>'
    shin = joint(f"foot-{side}", ankle, big) + shin    # the trouser hem covers the top of the shoe
    # Each trouser leg runs all the way up to the waistband and meets the other
    # leg in the middle, so the whole leg moves as one piece; the legs part at
    # the crotch.
    hx, hy = hip
    outer_top = hx * 2                       # -42 or 42: the outer edge at the waist
    pocket = (path(f"M{f(hx + 2 * sx)} {hy - 4} Q{f(hx + 12 * sx)} {hy + 16} {f(outer_top - 1.5 * sx)} {hy + 24}"
                   f" L{f(outer_top - 1.5 * sx)} {hy - 4}Z", cloth_sh, 0, ' opacity=".55"')
              + line(f"M{f(hx + 2 * sx)} {hy - 4} Q{f(hx + 12 * sx)} {hy + 16} {f(outer_top - 1.5 * sx)} {hy + 24}", INK, 1.6))
    crotch_x, crotch_y = 1.2 * sx, hy + 40
    o_knee, i_knee = (l_top, r_top) if side == "l" else (r_top, l_top)
    waist = hy - 6
    thigh = path(f"M{f(outer_top)} {waist} L{f(o_knee)} {ky + 8} L{f(i_knee)} {ky + 8} L{f(crotch_x)} {crotch_y} L0 {waist}Z", cloth, 0)
    thigh += line(f"M{f(outer_top)} {waist} L{f(o_knee)} {ky + 8} M{f(i_knee)} {ky + 8} L{f(crotch_x)} {crotch_y}", INK, SW)
    thigh += pocket
    thigh += line(f"M{f(hip[0] - 6 * sx)} {hip[1] + 30} Q{f(hip[0] + 2 * sx)} {hip[1] + 46} {f(hip[0] - 4 * sx)} {hip[1] + 62}", cloth_sh, 1.4)
    if robe:
        # A long robe (thobe) in two halves, one riding on each leg; standing,
        # the halves meet in the middle and hang to the ankles. Hidden until
        # he wears it.
        white, white_sh = robe
        o_top, o_knee_r = outer_top + 3 * sx, (o_knee + 5 * sx)
        upper_robe = path(f"M{f(o_top)} {waist} L{f(o_knee_r)} {ky + 10} L0 {ky + 10} L0 {waist}Z", white, 0)
        upper_robe += line(f"M{f(o_top)} {waist} L{f(o_knee_r)} {ky + 10}", INK, SW)
        upper_robe += line(f"M{f(hx + 2 * sx)} {waist + 20} Q{f(hx + 6 * sx)} {ky - 20} {f(hx + 4 * sx)} {ky + 8}", white_sh, 1.3)
        flare = ax + (w_hem / 2 + 16) * sx                 # the galabiya is wide at the hem
        lower_robe = path(f"M0 {top - 4} L{f(o_knee_r)} {top - 4} L{f(flare)} {ay - 4} L0 {ay - 4}Z", white, 0)
        lower_robe += line(f"M{f(o_knee_r)} {top - 4} L{f(flare)} {ay - 4} L0 {ay - 4}", INK, SW)
        lower_robe += line(f"M{f(ax + 4 * sx)} {top + 10} Q{f(ax + 9 * sx)} {ay - 40} {f(ax + 12 * sx)} {ay - 6}", white_sh, 1.3)
        thigh += g('data-part="thobe" data-extra="" style="opacity:0"', upper_robe)
        shin += g('data-part="thobe" data-extra="" style="opacity:0"', lower_robe)
    return joint(f"thigh-{side}", hip, thigh + joint(f"shin-{side}", knee, shin))


def pump_parts(side, shoulder, elbow, wrist):
    """Hidden muscle that grows while he poses. Which side of the upper arm
    faces where depends on the pose, so there are three parts:
      biceps     a tall peak on the outer side, for poses with the arm raised
                 and the elbow bent (the outer side faces up)
      biceps-in  a rounder biceps on the inner side, for poses with the arms
                 down (the inner side faces the front)
      triceps    a long horseshoe bulge on the outer side, also for arms down
    and veins along the forearm."""
    out = -1 if side == "l" else 1
    vein, light = "#8A5440", "#E3B48F"

    def at(a, b, t, off, wa, wb, toward=1):
        """A point at t along the limb, off units beyond its edge; toward 1 is
        the outer side, -1 the inner side."""
        dx, dy = b[0] - a[0], b[1] - a[1]
        length = math.hypot(dx, dy)
        k = out * toward
        nx, ny = dy / length, -dx / length
        if nx * k < 0:
            nx, ny = -nx, -ny
        half = (wa + (wb - wa) * t) / 2
        return a[0] + dx * t + nx * (half + off), a[1] + dy * t + ny * (half + off)

    up = lambda t, o, toward=1: at(shoulder, elbow, t, o, 28.5, 20.5, toward)
    xy = lambda p: f"{f(p[0])} {f(p[1])}"

    def bulge(name, toward, ends, peaks, details):
        (t1, t2), (c1, c2) = ends, peaks
        e1, e2 = up(t1, -2, toward), up(t2, -2, toward)
        k1, k2 = up(c1[0], c1[1], toward), up(c2[0], c2[1], toward)
        mid = up((t1 + t2) / 2, -1, toward)
        outline = f"M{xy(e1)} C{xy(k1)} {xy(k2)} {xy(e2)}"
        shape = path(outline + "Z", SKIN, 0) + line(outline, INK, SW) + details
        return g(f'data-part="{name}" data-extra="scale(0.3)" style="opacity:0;transform:scale(0.3);transform-origin:{f(mid[0])}px {f(mid[1])}px"', shape)

    # The peak for flexing with the arm up.
    peak = (line(f"M{xy(up(0.36, 9))} Q{xy(up(0.55, 15))} {xy(up(0.74, 10))}", light, 2.6, ' opacity=".8"')
            + line(f"M{xy(up(0.3, 3))} Q{xy(up(0.5, 6))} {xy(up(0.68, 2))} T{xy(up(0.86, 4))} M{xy(up(0.5, 6))} Q{xy(up(0.55, 12))} {xy(up(0.62, 16))}", vein, 1.5))
    biceps = bulge("biceps", 1, (0.16, 0.96), ((0.34, 30), (0.8, 27)), peak)
    # A rounder biceps on the inner side, for arms down.
    inner = (line(f"M{xy(up(0.42, 6, -1))} Q{xy(up(0.6, 10, -1))} {xy(up(0.78, 6, -1))}", light, 2.4, ' opacity=".8"')
             + line(f"M{xy(up(0.36, 2, -1))} Q{xy(up(0.58, 5, -1))} {xy(up(0.84, 2, -1))}", vein, 1.4))
    biceps_in = bulge("biceps-in", -1, (0.3, 0.97), ((0.45, 20), (0.85, 17)), inner)
    # The triceps sits on the back of the upper arm, which faces outward when
    # the arms hang. Unlike the biceps' round peak it bulges high up (the
    # lateral head, just under the shoulder) and then runs flat into the
    # tendon above the elbow. On its surface the two heads make an upside-
    # down U (the horseshoe) around the flat tendon plate.
    dx, dy = elbow[0] - shoulder[0], elbow[1] - shoulder[1]
    length = math.hypot(dx, dy)
    nx, ny = dy / length, -dx / length
    if nx * out < 0:
        nx, ny = -nx, -ny
    inside = lambda t, n: (shoulder[0] + dx * t + nx * n, shoulder[1] + dy * t + ny * n)   # n > 0 toward the outer edge
    e1, k1, k2, e2 = up(0.05, -2), up(0.16, 21), up(0.42, 15), up(0.7, -1.5)
    contour = f"M{xy(e1)} C{xy(k1)} {xy(k2)} {xy(e2)}"
    plate = path(f"M{xy(inside(0.62, 4))} Q{xy(inside(0.7, 0))} {xy(inside(0.62, -4))} L{xy(inside(0.86, -4.5))} Q{xy(inside(0.9, 0))} {xy(inside(0.86, 4.5))}Z", light, 0, ' opacity=".45"')
    horseshoe = (f"M{xy(inside(0.14, 10))} Q{xy(inside(0.46, 10.5))} {xy(inside(0.6, 4))}"
                 f" Q{xy(inside(0.68, 0))} {xy(inside(0.6, -4))} Q{xy(inside(0.42, -8))} {xy(inside(0.18, -9))}")
    long_head = path(f"M{xy(inside(0.18, -9))} Q{xy(inside(0.42, -8))} {xy(inside(0.6, -4))} L{xy(inside(0.6, -11))} Q{xy(inside(0.4, -12.5))} {xy(inside(0.16, -13))}Z", SKIN_SH, 0, ' opacity=".5"')
    tri_detail = (long_head + plate + line(horseshoe, INK, 1.5, ' opacity=".65"')
                  + line(f"M{xy(up(0.12, 6))} Q{xy(up(0.22, 12))} {xy(up(0.36, 9))}", light, 2.4, ' opacity=".85"'))   # light on the lateral head
    tri_mid = up(0.3, -1)
    triceps = g(f'data-part="triceps" data-extra="scale(0.3)" style="opacity:0;transform:scale(0.3);transform-origin:{f(tri_mid[0])}px {f(tri_mid[1])}px"',
                path(contour + "Z", SKIN, 0) + line(contour, INK, SW) + tri_detail)
    f1, f2, f3, f4 = (at(elbow, wrist, t, o, 23.5, 15.5) for t, o in ((0.12, -6), (0.4, -4), (0.62, -7), (0.85, -5)))
    veins = g('data-part="veins" data-extra="" style="opacity:0"',
              line(f"M{xy(f1)} Q{xy(f2)} {xy(f3)} T{xy(f4)} M{xy(f2)} L{f(f2[0] - 4 * out)} {f(f2[1] + 10)}"
                   f" M{xy(f3)} Q{f(f3[0] + 5 * out)} {f(f3[1] + 6)} {f(f4[0] + 6 * out)} {f(f4[1] + 4)}", vein, 1.5))
    return biceps + biceps_in + triceps, veins


def arm(side, sleeve_upper, sleeve_fore, slot="", watch=False, cuff=None, stripes=None, rings=False, pump=False, robe=None):
    """An athletic arm: round shoulder, a little biceps, a firm forearm."""
    shoulder, elbow, wrist = P[f"shoulder_{side}"], P[f"elbow_{side}"], P[f"wrist_{side}"]
    mirror = "" if side == "l" else ' transform="scale(-1 1)"'
    ring = ""
    if rings:
        ring = "".join(f'<rect x="{x - 2.6}" y="18.5" width="5.2" height="2.4" rx="1" fill="#C9CFD3" stroke="{INK}" stroke-width=".8"/>' for x in (-1.8, 5.4))
    hand = joint(f"hand-{side}", wrist, f'<g transform="translate({wrist[0]} {wrist[1]}) scale(1.06)"><g{mirror}>{hand_shapes(slot, HANDS[side])}{ring}</g></g>')
    fore = muscle(elbow, wrist, 23.5, 15.5, sleeve_fore, out=1.8, inn=1.2, t=0.28)
    upper = muscle(shoulder, elbow, 28.5, 20.5, sleeve_upper, out=1.2, inn=2.6, t=0.45, open_start=False)
    if stripes:  # two stripes down the sleeve
        for off in (-2.6, 2.6):
            for (a, b) in ((shoulder, elbow), (elbow, wrist)):
                dx, dy = b[0] - a[0], b[1] - a[1]
                length = math.hypot(dx, dy)
                nx, ny = -dy / length * (8 + off), dx / length * (8 + off)
                seg = line(f"M{f(a[0] + nx)} {f(a[1] + ny + 4)} L{f(b[0] + nx)} {f(b[1] + ny - 4)}", stripes, 1.8)
                if a is shoulder:
                    upper += seg
                else:
                    fore += seg
    if cuff:  # a rolled sleeve: a flat band just below the elbow
        dx, dy = wrist[0] - elbow[0], wrist[1] - elbow[1]
        length = math.hypot(dx, dy)
        nx, ny = -dy / length, dx / length
        (a1, a2), (b1, b2) = [((elbow[0] + dx * t + nx * r, elbow[1] + dy * t + ny * r), (elbow[0] + dx * t - nx * r, elbow[1] + dy * t - ny * r))
                              for t, r in ((0.02, 12.5), (0.2, 12))]
        fore += path(f"M{f(a1[0])} {f(a1[1])} L{f(b1[0])} {f(b1[1])} L{f(b2[0])} {f(b2[1])} L{f(a2[0])} {f(a2[1])}Z", cuff, 1.8)
    if watch:
        wx, wy = elbow[0] + (wrist[0] - elbow[0]) * 0.86, elbow[1] + (wrist[1] - elbow[1]) * 0.86
        fore += f'<rect x="{f(wx - 8.5)}" y="{f(wy - 3)}" width="17" height="6" rx="2" fill="#C9CFD3" stroke="{INK}" stroke-width="1.5"/>'
    if robe:  # wide white thobe sleeves, hidden until he wears it
        white, white_sh = robe
        upper += g('data-part="thobe" data-extra="" style="opacity:0"', muscle(shoulder, elbow, 31, 25, white, out=1, inn=1, t=0.45, open_start=False))
        fore += g('data-part="thobe" data-extra="" style="opacity:0"', limb(elbow, wrist, 27, 34, white) + line(
            f"M{f(wrist[0] - 15)} {f(wrist[1] - 8)} L{f(wrist[0] + 15)} {f(wrist[1] - 8)}", white_sh, 1.4))
    if pump:
        biceps, veins = pump_parts(side, shoulder, elbow, wrist)
        upper += biceps
        fore += veins
    return joint(f"upper-{side}", shoulder, upper + joint(f"fore-{side}", elbow, fore + hand))


def torso_shape(fill, shade, bottom=246):
    """An athletic torso, a little wider at the shoulders than the waist."""
    b, m = bottom, bottom - 28
    return (path(f"M-52 150 Q-53 137 -40 133 L-15 126 Q0 131 15 126 L40 133 Q53 137 52 150 L49 190 Q45 {m} 41 {b} L-41 {b}"
                 f" Q-45 {m} -49 190Z", fill)
            + path(f"M15 126 L40 133 Q53 137 52 150 L49 190 Q45 {m} 41 {b} L22 {b} Q36 200 28 150Z", shade, 0))


def hem(fill, stitch):
    """The bottom band of a top, the full width of the body, worn over the
    top of the trousers."""
    return path("M-43 234 L43 234 L42 248 L-42 248Z", fill, 2) + line("M-41 243 L41 243", stitch, 1, ' opacity=".7"')


def figure(torso_svg, legs_svg, arm_l, arm_r, head_svg, under="", ride_pivot=(0, FLOOR), front=""):
    """Legs behind, then torso, head and arms. 'body' moves him up and down
    and spins him; 'flip' turns him around; 'root' (added by place) walks.
    'under' is drawn behind him on a 'ride' joint that carries him too, so
    tilting it (a wheelie) tilts the motorbike and the rider together.
    'front' is drawn in front of his arms and moves with his upper body."""
    torso = joint("torso", P["hips"], torso_svg + head_svg + arm_l + arm_r + front)
    body = joint("body", (0, 300), legs_svg + torso)
    if under:
        body = joint("ride", ride_pivot, under + body)
    shadow = f'<ellipse data-part="shadow" cx="0" cy="{FLOOR + 3}" rx="46" ry="6" fill="#000" opacity=".35"/>'
    return shadow + joint("flip", (0, FLOOR), body)


def place(body, home):
    return f'<g data-joint="root" style="transform:translateX({home}px)">{body}</g>'


def svg(uid, title, desc, body, defs="", width=560, height=430):
    show = str(SHOW).replace("'", '"')
    return (f'<svg class="mascot mascot--{uid}" data-mascot="{uid}" data-show=\'{show}\' viewBox="0 {-HEADROOM} {width} {height + HEADROOM}" '
            f'role="img" aria-labelledby="{uid}-t {uid}-d" xmlns="http://www.w3.org/2000/svg">'
            f'<title id="{uid}-t">{title}</title><desc id="{uid}-d">{desc}</desc><defs>{defs}</defs>'
            f'<path d="M0 {FLOOR + 3} L{width} {FLOOR + 3}" stroke="#3A3239" stroke-width="2" stroke-dasharray="10 8"/>'
            f'{body}</svg>\n')


POCKET = {"katana": p_katana, "computer": p_computer, "skeleton": p_skeleton, "paper": p_paper,
          "heart": p_heart, "duck": p_duck, "check": p_check, "axe": p_axe, "nunchaku": p_nunchaku,
          "basketball": p_basketball, "lighter": p_lighter,
          **{k: (lambda k=k: p_hackbook(k)) for k in BOOKS}, "stick": p_stick}


def pocket_props(names=("katana", "computer", "skeleton", "paper", "heart", "duck")):
    """The items he pulls out of his pocket, all in the right hand. The list
    must match ITEMS for this mascot in mascot.js."""
    return "".join(prop(n, POCKET[n](), SHOW_ANGLE) for n in names)


# ------------------------------------------------------------- the hacker --

def hacker():
    """Washed black denim jacket over a grey hoodie, baggy washed jeans, low sneakers."""
    uid = "hacker"
    POSE.clear()
    POSE.update({"upper-l": -6, "fore-l": -70, "upper-r": 10, "fore-r": 64, "hand-r": 6, "head": 6})
    HANDS.update({"l": "hold", "r": "open"})
    denim, denim_sh, hood = "#3A3F4A", "#2B2F38", "#B9BCC2"
    torso = (torso_shape(denim, denim_sh)
             + path("M-16 134 L16 134 L10 236 L-10 236Z", hood, 2)                                  # hoodie front, jacket open
             + path("M-24 120 Q0 104 24 120 Q20 134 0 138 Q-20 134 -24 120Z", hood, 2)              # hood around the neck
             + line("M-5 140 L-6 170 M5 140 L6 170", "#E9E4DA", 1.6)                                 # drawstrings
             + path("M-16 128 L-10 236 L-18 236 L-24 132Z", denim, 2) + path("M16 128 L10 236 L18 236 L24 132Z", denim_sh, 2)
             + path("M-40 160 L-22 160 L-22 176 L-40 176Z", denim_sh, 1.6) + path("M22 160 L40 160 L40 176 L22 176Z", denim_sh, 1.6)
             + f'<circle cx="-31" cy="164" r="1.6" fill="#C9CFD3"/><circle cx="31" cy="164" r="1.6" fill="#C9CFD3"/>'
             + claw_mark(-31, 170, 0.5, "#9097A3")
             + hem(denim, "#C9CFD3"))
    legs_svg = legs("#5D6470", "#4B515C", "sneaker")
    laptop = prop("laptop", p_laptop(), arm_total("l"), at=(4, 22), visible=True, side="l")
    items = (pocket_props(("duck", "computer", "check")) + prop("can", p_can(), SHOW_ANGLE) + prop("magnifier", p_magnifier(), SHOW_ANGLE)
             + prop("jar", p_jar(), SHOW_ANGLE) + prop("rod", p_rod(), SHOW_ANGLE) + prop("pick", p_pick(), SHOW_ANGLE))
    body = figure(torso, legs_svg, arm("l", denim, denim, slot=claws(uid) + laptop), arm("r", denim, denim, slot=claws(uid) + items), head(uid, mask=True))
    defs = chrome_defs(uid)
    return svg(uid, "The hacker",
               "The mascot in a washed black denim jacket over a grey hoodie, baggy jeans and low sneakers holds an open laptop and types. His claws snap out with lightning.",
               bug() + pond() + firewall() + padlock() + place(body, 150) + '<g data-part="smoke"></g>', defs)


# ------------------------------------------------------------ the brawler --

def tube(d, color, width):
    """A frame tube or pipe: a colored line with an ink outline."""
    return line(d, INK, width + 3) + line(d, color, width)


def motorbike():
    """A big black cruiser facing right, at nearly real size, in his own
    coordinates (he sits on the seat at x = 0): fat tires on chrome laced
    wheels, deep valanced fenders, a fat tank, a chrome and black V-twin with
    a round air cleaner, shotgun pipes, pull-back bars, forward floorboards
    and leather saddlebags. Hidden until he rides; the wheels spin, and puffs
    come out of the pipes (data-part="pipe")."""
    body, sheen, leather, tire, rubber = "#151316", "#4A4652", "#1D1819", "#0D0B0C", "#2B2729"
    chrome, chrome_sh = "#D6DBDF", STEEL_SH
    cy, r = 342, 58

    def wheel(cx, disc=False):
        spokes = "".join(line(f"M{cx} {cy} L{f(cx + math.cos(i * math.pi / 10) * 39)} {f(cy + math.sin(i * math.pi / 10) * 39)}", chrome_sh, 1) for i in range(20))
        rotor = ""
        if disc:
            holes = "".join(f'<circle cx="{f(cx + math.cos(i * math.pi / 4) * 17)}" cy="{f(cy + math.sin(i * math.pi / 4) * 17)}" r="1.6" fill="{body}"/>' for i in range(8))
            rotor = f'<circle cx="{cx}" cy="{cy}" r="22" fill="{chrome_sh}" stroke="{INK}" stroke-width="1.6"/>' + holes
        return g('data-part="wheel" style="transform-box:fill-box;transform-origin:center"',
                 f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="{tire}" stroke="{INK}" stroke-width="2.5"/>'
                 + f'<circle cx="{cx}" cy="{cy}" r="{r - 7}" fill="none" stroke="{rubber}" stroke-width="3"/>'
                 + line(f"M{cx - r + 3} {cy} L{cx - r + 10} {cy} M{cx + r - 3} {cy} L{cx + r - 10} {cy}", "#3A3538", 2.4)   # tread marks show the spin
                 + f'<circle cx="{cx}" cy="{cy}" r="41" fill="{body}" stroke="{chrome}" stroke-width="3.4"/>' + spokes + rotor
                 + f'<circle cx="{cx}" cy="{cy}" r="9" fill="{chrome}" stroke="{INK}" stroke-width="1.8"/>')

    def cylinder(base, top, w=34):
        (bx, by), (tx, ty) = base, top
        dx, dy = tx - bx, ty - by
        length = math.hypot(dx, dy)
        nx, ny = -dy / length * w / 2, dx / length * w / 2
        barrel = path(f"M{f(bx + nx)} {f(by + ny)} L{f(tx + nx)} {f(ty + ny)} L{f(tx - nx)} {f(ty - ny)} L{f(bx - nx)} {f(by - ny)}Z", body, 2)
        fins = "".join(line(f"M{f(bx + dx * t + nx * 1.15)} {f(by + dy * t + ny * 1.15)} L{f(bx + dx * t - nx * 1.15)} {f(by + dy * t - ny * 1.15)}", sheen, 1.6) for t in (0.2, 0.32, 0.44, 0.56, 0.68))
        hx, hy = tx + dx / length * 6, ty + dy / length * 6
        head_ = path(f"M{f(hx + nx * 1.2)} {f(hy + ny * 1.2)} L{f(tx + nx * 1.2 - dx * .25)} {f(ty + ny * 1.2 - dy * .25)}"
                     f" L{f(tx - nx * 1.2 - dx * .25)} {f(ty - ny * 1.2 - dy * .25)} L{f(hx - nx * 1.2)} {f(hy - ny * 1.2)}Z", chrome, 2)
        return barrel + fins + head_

    rear, front = wheel(-120), wheel(228, disc=True)
    caliper = path("M206 318 L222 312 L226 330 L210 334Z", body, 1.8)
    fender_r = (path("M-194 352 A74 74 0 0 1 -66 290 L-78 304 Q-132 296 -184 354Z", body, 2.4)
                + line("M-186 338 A66 66 0 0 1 -80 294", sheen, 1.6, ' opacity=".8"')
                + path("M-200 296 L-190 292 L-188 306 L-198 308Z", "#C8322E", 1.6))                            # tail light
    fender_f = path("M164 354 A66 66 0 0 1 290 322 L281 328 Q232 294 174 354Z", body, 2.4) + line("M172 340 A58 58 0 0 1 278 318", sheen, 1.4, ' opacity=".8"')
    frame = tube("M164 236 L126 352 L-30 360 L-120 342", body, 7) + tube("M-36 282 L-120 342", body, 6)
    engine = (path("M28 300 Q30 352 78 352 Q122 352 124 318 Q112 296 70 296 Q40 296 28 300Z", chrome, 2.2)                     # crankcase
              + line("M40 330 Q78 342 116 326", chrome_sh, 1.4)
              + f'<circle cx="10" cy="334" r="20" fill="{chrome}" stroke="{INK}" stroke-width="2.2"/><circle cx="10" cy="334" r="11" fill="none" stroke="{chrome_sh}" stroke-width="1.6"/>'
              + cylinder((60, 312), (30, 250)) + cylinder((92, 312), (126, 250))
              + tube("M66 306 L46 262 M86 306 L106 262", chrome, 2.4)                                                  # pushrod tubes
              + f'<circle cx="76" cy="278" r="21" fill="{chrome}" stroke="{INK}" stroke-width="2.4"/><circle cx="76" cy="278" r="13" fill="none" stroke="{chrome_sh}" stroke-width="2"/>'
              + claw_mark(76, 278, 0.55, chrome_sh, angle=-15))
    pipes = (tube("M122 288 Q150 318 128 360 Q118 370 90 370 L-198 370", chrome, 6) + tube("M34 290 Q6 318 18 350 Q24 360 0 360 L-194 358", chrome, 6)
             + line("M-60 366 L40 366 M-60 354 L20 354", "#fff", 1.2, ' opacity=".6"')
             + path("M-198 364 L-212 362 L-206 376 L-198 376Z", INK, 0) + path("M-194 352 L-208 350 L-202 364 L-194 364Z", INK, 0)
             + '<circle data-part="pipe" cx="-210" cy="364" r="0.1" fill="none"/>')
    bag = (path("M-190 270 L-98 270 Q-94 270 -94 276 L-96 322 Q-98 336 -112 336 L-176 336 Q-190 336 -192 322 L-194 276 Q-194 270 -190 270Z", leather, 2.4)
           + path("M-192 270 L-96 270 L-95 292 Q-144 298 -193 292Z", "#141012", 2)
           + line("M-186 316 Q-144 322 -102 316", "#4A3F3A", 1.2, ' stroke-dasharray="3 2"')
           + "".join(f'<rect x="{x}" y="286" width="8" height="12" rx="1.5" fill="none" stroke="{chrome}" stroke-width="2"/>'
                     + line(f"M{x + 4} 276 L{x + 4} 287", "#2E2628", 3) for x in (-172, -124)))
    seat = (path("M-112 252 Q-104 240 -86 244 Q-60 250 -40 262 Q-12 270 18 262 Q34 257 44 262 L42 278 Q0 288 -50 282 Q-92 278 -112 268Z", leather, 2.4)
            + line("M-104 256 Q-70 256 -42 270 Q-10 278 36 268", "#4A3F3A", 1.2, ' stroke-dasharray="3 2"'))
    tank = (path("M32 266 Q34 228 82 214 Q134 202 168 222 L164 246 Q124 260 32 272Z", body, 2.6)
            + line("M46 248 Q60 226 92 218 Q130 210 158 224", sheen, 2.2)
            + line("M62 232 Q100 216 150 220", chrome, 3)                                                            # chrome dash
            + claw_mark(104, 244, 0.8, chrome, angle=-12))
    fork = (tube("M160 212 L216 338", chrome, 7) + tube("M172 208 L228 334", chrome, 7)
            + tube("M190 268 L216 338 M202 264 L228 334", "#2E2A30", 8))                                             # lower legs
    clamp = path("M154 206 L178 198 L182 212 L158 220Z", body, 2)
    bars = (tube("M166 204 L164 188 Q160 182 140 188 L120 194", chrome, 3.4) + tube("M126 193 L104 196", rubber, 6)
            + tube("M152 190 L146 162", chrome, 2) + f'<ellipse cx="145" cy="156" rx="7" ry="5" fill="{chrome}" stroke="{INK}" stroke-width="1.8"/>')
    light = (f'<circle cx="192" cy="222" r="21" fill="{chrome}" stroke="{INK}" stroke-width="2.6"/>'
             + f'<circle cx="196" cy="222" r="14" fill="#F6EEC9" stroke="{INK}" stroke-width="2"/>'
             + f'<circle cx="198" cy="220" r="6" fill="#FFF8DC"/>'
             + f'<circle cx="204" cy="254" r="8" fill="{chrome}" stroke="{INK}" stroke-width="2"/><circle cx="206" cy="254" r="5" fill="#F6EEC9"/>')
    board = tube("M118 322 L168 322", rubber, 7) + tube("M132 326 L124 346", chrome, 3)
    inner = (rear + front + caliper + fender_r + fender_f + frame + pipes + engine + bag + seat + tank
             + fork + clamp + bars + light + board)
    return f'<g data-part="bike" data-extra="scale(0)" style="opacity:0;transform:scale(0);transform-origin:40px {FLOOR}px">{inner}</g>'


def hoop(layer, width):
    """A basketball hoop at the right edge of the stage, in two layers: the
    pole, board and back of the rim behind everything, the net and the front
    of the rim in front of the ball. mascot.js mirrors both to the left edge
    when that side has more room. It rises from the floor when needed."""
    x = width - 24                       # the pole
    rim_l, rim_r, rim_y = x - 72, x - 28, 30   # the rim hangs well above his head
    if layer == "back":
        top = rim_y - 44
        inner = (f'<rect x="{x - 4}" y="{top}" width="8" height="{FLOOR + 3 - top}" fill="#4B4F56" stroke="{INK}" stroke-width="2.2"/>'
                 + f'<rect x="{x - 14}" y="{FLOOR - 3}" width="28" height="6" rx="2" fill="#3A3E44" stroke="{INK}" stroke-width="2"/>'
                 + tube(f"M{x - 4} {rim_y - 20} L{rim_r + 6} {rim_y - 20} M{x - 4} {rim_y - 36} L{rim_r + 6} {rim_y - 24}", "#4B4F56", 3)
                 + f'<rect x="{rim_r}" y="{rim_y - 64}" width="8" height="82" fill="#F2EFE8" stroke="{INK}" stroke-width="2.4"/>'
                 + line(f"M{rim_r + 4} {rim_y - 24} L{rim_r + 4} {rim_y + 6}", OCHRE, 2)
                 + line(f"M{rim_l} {rim_y} A22 5 0 0 1 {rim_r} {rim_y}", "#E0641E", 3.2))
    else:
        tops = [rim_l + i * 11 for i in range(5)]
        bottoms = [rim_l + 8 + i * 7 for i in range(5)]
        strands = "".join(f"M{a} {rim_y} L{b} {rim_y + 34}" for a, b in zip(tops, bottoms))
        mesh = "".join(f"M{tops[i]} {rim_y + 2} L{bottoms[i + 1]} {rim_y + 34} M{tops[i + 1]} {rim_y + 2} L{bottoms[i]} {rim_y + 34}" for i in range(4))
        inner = (g(f'data-part="net" style="transform-origin:{(rim_l + rim_r) / 2}px {rim_y}px"', line(strands, "#F2EFE8", 1.4) + line(mesh, "#F2EFE8", 1, ' opacity=".7"'))
                 + line(f"M{rim_l} {rim_y} A22 5 0 0 0 {rim_r} {rim_y}", "#E0641E", 3.2)
                 + f'<circle data-part="rim" cx="{(rim_l + rim_r) / 2}" cy="{rim_y}" r="0.1" fill="none"/>')
    return (f'<g data-part="hoop-side"><g data-part="hoop" data-extra="scaleY(0)" '
            f'style="opacity:0;transform:scaleY(0);transform-origin:{x}px {FLOOR + 3}px">{inner}</g></g>')


def ball():
    """The basketball once it leaves his hand: mascot.js moves it around the stage."""
    return ('<g data-part="ball" data-extra="" style="opacity:0">'
            + g('data-part="spin" style="transform-box:fill-box;transform-origin:center"', p_basketball(13, 0)) + "</g>"
            + f'<text data-part="swish" data-extra="" x="0" y="0" style="opacity:0" font-family="monospace" font-size="15" '
              f'font-weight="700" fill="{OCHRE}" stroke="{INK}" stroke-width="3" paint-order="stroke" text-anchor="middle">SWISH!</text>')


def pecs():
    """Chest muscles that swell while he poses (hidden until then): two pecs
    a little fuller than the drawn chest, with a shadow under each."""
    def one(sx):
        d = (f"M{-3 * sx} 140 Q{-22 * sx} 132 {-41 * sx} 141 Q{-47 * sx} 154 {-41 * sx} 165 Q{-22 * sx} 181 {-3 * sx} 170Z")
        fill = SKIN if sx > 0 else SKIN_SH
        return (g(f'style="transform-origin:{-20 * sx}px 156px"',
                  path(d, fill, 0)
                  + path(f"M{-40 * sx} 166 Q{-22 * sx} 186 {-3 * sx} 172 L{-3 * sx} 177 Q{-22 * sx} 192 {-40 * sx} 170Z", "#8A5440", 0, ' opacity=".35"')
                  + line(f"M{-41 * sx} 165 Q{-22 * sx} 181 {-3 * sx} 170", INK, 2)
                  + line(f"M{-34 * sx} 146 Q{-20 * sx} 141 {-8 * sx} 147", "#E3B48F", 2.4, ' opacity=".7"')))   # highlight
    return g('data-part="pecs" data-extra="scale(1)" style="opacity:0;transform-origin:0px 156px"',
             one(1) + one(-1) + line("M0 142 L0 172", INK, 1.6, ' opacity=".7"'))


def heavy_bag():
    """A heavy punching bag on a chain from the top of the stage. It drops in
    (data-part hbag) and swings from the top of the chain (hbag-swing)."""
    leather, leather_sh = "#7A1F1F", "#5A1414"
    inner = (line("M0 -110 L0 120", INK, 5) + line("M0 -110 L0 120", STEEL, 2.6, ' stroke-dasharray="5 3"')
             + line("M0 118 L-22 130 M0 118 L22 130", INK, 2)
             + path("M-28 136 Q-28 128 -20 128 L20 128 Q28 128 28 136 L28 284 Q28 296 16 296 L-16 296 Q-28 296 -28 284Z", leather, 2.6)
             + path("M12 128 L20 128 Q28 128 28 136 L28 284 Q28 296 16 296 L12 296Z", leather_sh, 0)
             + path("M-28 146 L28 146 L28 154 L-28 154Z M-28 272 L28 272 L28 280 L-28 280Z", "#1F1A18", 1.6)
             + claw_mark(-2, 212, 1.4, "#E9E1CF"))
    return spot("hbag", g('data-part="hbag-swing" style="transform-origin:0px -110px"', inner), (0, -110), "translateY(-420px)")


def speed_bag():
    """A speed bag under a wooden board hung from the top of the stage. The
    little bag (sbag-ball) rattles back and forth from its swivel."""
    ball = g('data-part="sbag-ball" style="transform-origin:0px 46px"',
             path("M0 46 Q-15 56 -14 76 Q-12 98 0 100 Q12 98 14 76 Q15 56 0 46Z", "#C8432F", 2.2) + line("M-6 60 Q-9 74 -6 88", "#fff", 1.6, ' opacity=".5"'))
    inner = (line("M0 -110 L0 32", INK, 8) + line("M0 -110 L0 32", "#4B4F56", 5)
             + path("M-48 30 L48 30 L48 42 L-48 42Z", "#8A5A32", 2.2) + f'<circle cx="0" cy="45" r="3" fill="{STEEL}" stroke="{INK}" stroke-width="1.2"/>' + ball)
    return spot("sbag", inner, (0, -110), "translateY(-240px)")


def p_stone():
    """A sharpening stone held at its left end, lying level; its top face is at y -7."""
    return (path("M-8 -7 L62 -7 L62 7 L-8 7Z", "#5E6B78", 2.2) + path("M-7 -6 L61 -6 L61 -2 L-7 -2Z", "#8C9AA8", 0)
            + line("M6 2 L20 2 M30 3 L46 3", "#4A5560", 1.2))


def p_handle():
    """A wooden skipping-rope handle, along the hand."""
    return path("M-4.5 -12 L4.5 -12 L5 14 Q0 16 -5 14Z", "#8A5A32", 1.8) + line("M-3.5 -5 L3.5 -5 M-3.5 7 L3.5 7", "#5E3B1E", 1.2)


def rope():
    """The skipping rope between his hands: the arc over his head and the arc
    under his feet. The script draws them from the hands and swings them."""
    arc = lambda name: f'<path data-part="{name}" d="" fill="none" stroke="#E0645A" stroke-width="3" stroke-linecap="round"/>'
    return g('data-part="rope" data-extra="" style="opacity:0"', arc("rope-top") + arc("rope-low"))


def brawler():
    """Shirtless and athletic, claw scars on his chest, baggy cream jeans, tan boots."""
    uid = "brawler"
    POSE.clear()
    POSE.update({"upper-l": 10, "fore-l": -6, "upper-r": -10, "fore-r": 6})
    HANDS.update({"l": "fist", "r": "fist"})
    jeans, jeans_sh = "#D8CBB0", "#BFB194"
    # His legs are a little longer than his upper body, like a real body: the
    # waist and hips sit 12 units higher than the shared skeleton, and the
    # thighs are longer. Restored at the end of this function.
    saved = dict(P)
    P.update({"hips": (0, 226), "hip_l": (-21, 230), "hip_r": (21, 230), "knee_l": (-23, 314), "knee_r": (23, 314)})
    torso = (torso_shape(SKIN, SKIN_SH, bottom=234)
             + line("M-40 162 Q-22 176 -3 167 M3 167 Q22 176 40 162", INK, 1.6, ' opacity=".7"')
             + line("M0 174 L0 228 M-11 192 Q-6 194 -2 192 M2 192 Q6 194 11 192 M-10 207 Q-6 209 -2 207 M2 207 Q6 209 10 207", INK, 1.3, ' opacity=".4"')
             + scars(-24, 182, 26, 6, 58, width=2.2)
             + line("M-12 126 Q0 146 12 126", GOLD, 1.6)
             + line("M26 236 Q34 252 30 268", "#C9CFD3", 1.6, ' stroke-dasharray="2.4 2"')                        # wallet chain
             + pecs())
    legs_svg = legs(jeans, jeans_sh, "boot")
    left = (claws(uid, rest=0.24, style="blood") + prop("dumbbell-l", p_dumbbell(), 0, at=(0, 8), side="l")
            + prop("stone", p_stone(), -90, side="l") + prop("handle-l", p_handle(), 0, side="l"))
    right = (claws(uid, rest=0.24, style="blood") + pocket_props(("axe", "katana", "nunchaku", "basketball", "lighter"))
             + prop("dumbbell-r", p_dumbbell(), 0, at=(0, 8)) + prop("handle-r", p_handle(), 0))
    body = figure(torso, legs_svg, arm("l", SKIN, SKIN, slot=left, rings=True, pump=True), arm("r", SKIN, SKIN, slot=right, rings=True, pump=True),
                  head(uid, cig=True, sweat=True, buds=True), under=motorbike(), ride_pivot=(-120, FLOOR), front=rope())
    P.clear()
    P.update(saved)
    width = 560
    return svg(uid, "The brawler",
               "The mascot without a shirt, three claw scars on his chest and his cheek, in baggy cream jeans and tan suede boots, smoking a cigarette.",
               hoop("back", width) + heavy_bag() + speed_bag() + place(body, 150) + ball() + hoop("front", width) + '<g data-part="smoke"></g>', chrome_defs(uid), width=width)


# ------------------------------------------------------------ the scholar --

HORSE_SCALE = 1.15


def horse():
    """A muscular bay Arabian stallion facing right, in his own coordinates
    (he sits on the saddle at x = 0): dished face, big dark eye, arched neck,
    high-set flagged tail, deep chest and powerful hindquarters, black mane,
    tail and lower legs, a white star. Red and gold Arabian tack. Each leg
    has a hip and a knee joint so it can walk; the tail sways. Drawn a little
    small and scaled up around the hooves; hidden until he rides."""
    coat, light, dark, points, hoof = "#8A4B2A", "#B06A3E", "#663619", "#1D1514", "#2B2220"
    red, gold, tack = "#A3262B", GOLD, "#3A2316"

    def one_leg(name, x, y, hind, far):
        fill = dark if far else coat
        if hind:
            bend, foot = (x - 10, 330), (x - 5, 384)
            upper = muscle((x, y), bend, 36, 13, fill, out=4, inn=2, t=0.35, sw=2.2)
        else:
            bend, foot = (x + 2, 324), (x + 1, 384)
            upper = muscle((x, y), bend, 25, 12, fill, out=2, inn=2.5, t=0.3, sw=2.2)
        sock = limb(bend, foot, 11, 9, points, 2.2) + path(f"M{f(foot[0] - 6)} {foot[1] - 4} Q{f(foot[0])} {foot[1] - 9} {f(foot[0] + 6)} {foot[1] - 4} L{f(foot[0] + 7)} {foot[1] + 2} L{f(foot[0] - 7)} {foot[1] + 2}Z", points, 1.6)
        hoof_d = f"M{f(foot[0] - 7)} {foot[1] + 2} L{f(foot[0] + 8)} {foot[1] + 2} L{f(foot[0] + 10)} 400 L{f(foot[0] - 9)} 400Z"
        return joint(f"leg-{name}", (x, y), upper + joint(f"knee-{name}", bend, sock + path(hoof_d, hoof, 2)))

    tail = joint("tail", (-120, 186), path("M-120 186 Q-148 160 -164 188 Q-176 222 -168 262 Q-162 300 -172 334 Q-152 310 -150 270"
                                          " Q-146 226 -146 204 Q-138 188 -122 194Z", points, 2.2)
                 + line("M-150 190 Q-160 230 -158 280 M-140 196 Q-152 240 -160 300", "#3A2E2C", 1.2))
    body_d = ("M-120 186 Q-100 176 -60 184 Q-24 192 0 190 Q30 188 46 176 Q70 150 92 112 Q108 84 140 72"
              " Q152 70 158 80 Q166 98 174 112 Q186 128 191 138 Q192 148 182 150 Q172 150 164 140"
              " Q150 132 142 126 Q122 162 116 214 Q120 258 98 276 Q70 292 30 294 Q-20 300 -70 286"
              " Q-92 278 -100 264 Q-136 256 -140 220 Q-140 196 -120 186Z")
    shading = (path("M-90 282 Q-20 300 40 292 Q80 288 98 276 Q70 296 20 300 Q-40 302 -90 282Z", dark, 0)
               + path("M98 120 Q122 92 140 76 Q130 96 118 120 Q108 150 104 190 Q100 150 98 120Z", light, 0, ' opacity=".7"')
               + path("M-118 194 Q-98 182 -64 190 Q-90 196 -112 210Z", light, 0, ' opacity=".7"'))
    muscles = line("M48 182 Q70 206 96 240 M62 258 Q74 250 84 254 M76 196 Q104 160 132 120 M-56 192 Q-78 226 -98 262"
                   " M-124 208 Q-118 240 -104 262 M-20 288 Q10 292 40 286 M-30 214 Q-20 240 -26 270", dark, 1.6, ' opacity=".75"')
    head_bits = (path("M140 76 L136 54 Q144 60 148 72Z", coat, 2) + path("M148 74 L150 54 Q156 62 154 76Z", dark, 1.6)
                 + path("M140 72 Q112 86 96 108 Q80 136 46 176 L58 182 Q88 150 104 122 Q120 96 148 80Z", points, 1.8)       # mane on the crest
                 + path("M146 74 Q160 74 164 92 Q154 84 148 82Z", points, 1.4)                                          # forelock
                 + path("M154 86 L157 90 L154 95 L151 90Z", "#F2EEE6", 0)                                               # the white star
                 + line("M150 104 Q146 118 152 128 Q160 134 166 130", dark, 1.4, ' opacity=".8"')                       # the round cheek
                 + f'<ellipse cx="156" cy="100" rx="4.4" ry="3.6" fill="{INK}"/><circle cx="157.4" cy="98.8" r="1.2" fill="#fff"/>'
                 + path("M182 130 Q188 128 189 135 Q185 134 182 130Z", INK, 0) + line("M176 146 Q182 148 189 144", INK, 1.2))
    bridle = (line("M142 78 L160 140 M160 116 L186 128 M150 96 L160 96", red, 2.4)
              + "".join(f'<circle cx="{x}" cy="{y}" r="2" fill="{gold}"/>' for x, y in ((150, 100), (156, 118), (172, 122), (160, 140)))
              + path("M158 140 L156 152 L162 152Z", gold, 0.8))
    breast = line("M112 208 Q106 238 92 262", red, 3.4) + "".join(f'<circle cx="{f(x)}" cy="{f(y)}" r="2" fill="{gold}"/>' for x, y in ((110, 220), (104, 240), (96, 256)))
    reins = line("M160 142 Q100 190 36 178", tack, 1.8)
    blanket = (path("M-46 184 Q0 194 46 179 L50 234 Q0 245 -50 234Z", red, 2)
               + line("M-42 191 Q0 200 42 187 M46 228 Q0 238 -46 228", gold, 1.4)
               + "".join(line(f"M{x} {236 + abs(x) * 0.02} L{x} {244 + abs(x) * 0.02}", gold, 1.4) for x in range(-44, 48, 6)))
    saddle = path("M-34 174 Q-30 188 0 188 Q26 188 32 170 L41 165 L39 180 Q30 198 0 198 Q-36 198 -41 181 L-40 170Z", "#5B341C", 2)
    stirrup = line("M10 196 L30 316", tack, 3) + path("M21 316 L41 316 L39 329 L23 329Z", "none", 0, ' stroke="#C9CFD3" stroke-width="2.6"')
    pommel = '<circle data-part="pommel" cx="36" cy="176" r="0.1" fill="none"/>'
    inner = (tail + one_leg("hl", -86, 250, True, True) + one_leg("fl", 70, 262, False, True)
             + path(body_d, coat, 2.4) + shading + muscles + head_bits + bridle + breast + blanket + saddle
             + one_leg("hr", -100, 250, True, False) + one_leg("fr", 84, 262, False, False) + stirrup + reins + pommel)
    big = f'<g transform="translate(0 {FLOOR}) scale({HORSE_SCALE}) translate(0 {-FLOOR})">{inner}</g>'
    return f'<g data-part="horse" data-extra="scale(0)" style="opacity:0;transform:scale(0);transform-origin:20px {FLOOR}px">{big}</g>'


def aristotle():
    """A marble bust of Aristotle on a fluted column, in front of him. Its
    head can nod and tilt (bust-head). Hidden until he brings it out."""
    marble, marble_sh, chisel = "#ECE8E0", "#CBC4B8", "#8A847B"
    column = (path("M116 386 L204 386 L204 400 L116 400Z", marble_sh, 2)
              + path("M124 376 L196 376 L198 386 L122 386Z", marble, 2)
              + path("M132 232 L188 232 L186 376 L134 376Z", marble, 2)
              + "".join(line(f"M{x} 238 L{x} 370", chisel, 1.2, ' opacity=".6"') for x in (142, 151, 160, 169, 178))
              + path("M122 216 L198 216 L192 232 L128 232Z", marble, 2)
              + unflip(f'<text x="160" y="396" font-family="serif" font-size="7" fill="{chisel}" text-anchor="middle">ΑΡΙΣΤΟΤΕΛΗΣ</text>'))
    chest = (path("M116 216 Q118 186 146 178 L174 178 Q202 186 204 216Z", marble, 2)
             + line("M124 214 Q140 190 170 182 M150 214 Q160 196 186 188 M180 214 Q188 200 198 196", chisel, 1.2, ' opacity=".7"'))
    neck = path("M149 148 L171 148 L173 182 L147 182Z", marble_sh, 2)
    curls = "".join(f'<circle cx="{x}" cy="{y}" r="4.2" fill="{marble_sh}" stroke="{chisel}" stroke-width="1"/>'
                    for x, y in ((141, 112), (142, 102), (147, 95), (155, 91), (165, 91), (173, 95), (178, 102), (179, 112)))
    skull = path("M140 120 Q140 92 160 90 Q180 92 180 120 L180 140 Q178 156 160 158 Q142 156 140 140Z", marble, 2)
    beard = (path("M140 124 Q138 150 148 166 Q160 176 172 166 Q182 150 180 124 Q176 138 170 140 Q160 134 150 140 Q144 138 140 124Z", marble_sh, 1.8)
             + "".join(f'<path d="M{x} {y} q3 4 0 8" fill="none" stroke="{chisel}" stroke-width="1"/>' for x, y in ((148, 146), (156, 152), (164, 152), (172, 146), (152, 160), (166, 160))))
    face = (line("M149 117 Q153 114 157 117 M163 117 Q167 114 171 117", chisel, 1.4) + line("M148 111 Q153 108 157 110 M163 110 Q167 108 172 111", chisel, 1.4)
            + line("M160 117 L158 131 Q160 133 163 131", chisel, 1.3) + line("M153 139 Q160 136 167 139", chisel, 1.4))
    head_ = joint("bust-head", (160, 168), curls + skull + beard + face)
    inner = column + chest + neck + head_
    return f'<g data-part="bust" data-extra="scale(0)" style="opacity:0;transform:scale(0);transform-origin:160px {FLOOR}px">{inner}</g>'


CHALK = "#F2EEE6"


def chalkboard():
    """A green chalkboard on an easel. What he writes on it (data-part
    chalk-1 to chalk-4) shows one piece at a time."""
    t = lambda x, y, text, size=11: (f'<text x="{x}" y="{y}" font-family="monospace" font-size="{size}" font-weight="700" fill="{CHALK}">{text}</text>')
    legs = line("M-40 250 L-52 400 M40 250 L52 400 M0 250 L0 396", "#8A5A32", 5) + line("M-40 250 L-52 400 M40 250 L52 400", INK, 1.2, ' opacity=".5"')
    board = (path("M-62 160 L62 160 L62 256 L-62 256Z", "#6B4626", 2.6) + path("M-56 166 L56 166 L56 250 L-56 250Z", "#2F5141", 0)
             + line("M-50 236 Q-40 230 -30 238 M22 176 Q34 172 44 178", "#4C6D5D", 1.4))
    words = (hidden("chalk-1", t(-48, 190, "&#39; OR"), (0, 0), "none") + hidden("chalk-2", t(-4, 190, "1=1 --"), (0, 0), "none")
             + hidden("chalk-3", t(-48, 216, "&#8756; admin"), (0, 0), "none")
             + hidden("chalk-4", line("M-48 224 L30 224", CHALK, 1.8) + line("M36 216 L41 222 L52 206", "#9BE08A", 2.4), (0, 0), "none"))
    return spot("board", legs + board + words + path("M-60 252 L60 252 L60 258 L-60 258Z", "#8A5A32", 1.6), (0, FLOOR), "scaleY(0)")


def p_chalk():
    """A stick of chalk held at its middle, its tip at (0, -14)."""
    return path("M-2.6 10 L-2.6 -12 L2.6 -12 L2.6 10Z", CHALK, 1.4) + path("M-2.6 -12 L2.6 -12 L1 -15 L-1 -15Z", "#fff", 1)


def chess():
    """A little chess table between him and the bust, in his own coordinates.
    Its pieces (data-part pc-pawn, pc-king for him, pc-queen, pc-rook for
    Aristotle) slide; his king tips over at the end."""
    wood, dark = "#8A5A32", "#5E3B1E"
    table = (path("M40 282 L132 282 L132 290 L40 290Z", wood, 2) + line("M50 290 L46 400 M122 290 L126 400", wood, 5) + line("M50 290 L46 400 M122 290 L126 400", INK, 1.2, ' opacity=".5"'))
    squares = "".join(f'<rect x="{48 + i * 9.5}" y="{276 - 2 * (i % 2)}" width="9.5" height="6" fill="{"#EDE6D6" if i % 2 else "#3A3239"}"/>' for i in range(8))
    board = path("M46 272 L126 272 L128 282 L44 282Z", "#EDE6D6", 1.8) + squares
    def piece(name, x, color, top):
        base = path(f"M{x - 5} 275 L{x + 5} 275 L{x + 4} 271 L{x - 4} 271Z", color, 1.2)
        return f'<g data-part="{name}" style="transform-origin:{x}px 275px">{base}{top(x)}</g>'
    pawn = lambda x: f'<circle cx="{x}" cy="263" r="3.6" fill="#F4EFE4" stroke="{INK}" stroke-width="1.2"/>' + path(f"M{x - 3} 271 L{x - 1.6} 266 L{x + 1.6} 266 L{x + 3} 271Z", "#F4EFE4", 1.2)
    king = lambda x: path(f"M{x - 3.6} 271 L{x - 2.6} 256 L{x + 2.6} 256 L{x + 3.6} 271Z", "#F4EFE4", 1.2) + line(f"M{x} 249 L{x} 256 M{x - 3} 252 L{x + 3} 252", INK, 1.6)
    queen = lambda x: path(f"M{x - 3.6} 271 L{x - 3} 258 L{x - 4.6} 253 L{x - 1.5} 256 L{x} 251 L{x + 1.5} 256 L{x + 4.6} 253 L{x + 3} 258 L{x + 3.6} 271Z", "#2B2523", 1.2)
    rook = lambda x: path(f"M{x - 3.6} 271 L{x - 3} 259 L{x - 4.4} 259 L{x - 4.4} 253 L{x + 4.4} 253 L{x + 4.4} 259 L{x + 3} 259 L{x + 3.6} 271Z", "#2B2523", 1.2)
    pieces = piece("pc-king", 54, "#F4EFE4", king) + piece("pc-pawn", 66, "#F4EFE4", pawn) + piece("pc-queen", 108, "#2B2523", queen) + piece("pc-rook", 120, "#2B2523", rook)
    return f'<g data-part="chess" data-extra="scale(0)" style="opacity:0;transform:scale(0);transform-origin:86px {FLOOR}px">{table + board + pieces}</g>'


def glyph(kind, x, y, color):
    """A simple hieroglyph about 14 units tall, centered on x, y."""
    if kind == "ankh":
        return f'<ellipse cx="{x}" cy="{y - 4}" rx="3" ry="4" fill="none" stroke="{color}" stroke-width="1.6"/>' + line(f"M{x} {y} L{x} {y + 8} M{x - 5} {y + 1} L{x + 5} {y + 1}", color, 1.6)
    if kind == "eye":
        return line(f"M{x - 7} {y} Q{x} {y - 6} {x + 7} {y} Q{x} {y + 4} {x - 7} {y} M{x - 2} {y + 2} L{x - 4} {y + 8} M{x + 2} {y + 2} Q{x + 6} {y + 7} {x + 8} {y + 4}", color, 1.4) + f'<circle cx="{x}" cy="{y - 1}" r="1.6" fill="{color}"/>'
    if kind == "water":
        return line(f"M{x - 7} {y - 3} l2.3 -2 l2.3 2 l2.3 -2 l2.3 2 l2.3 -2 l2.3 2 M{x - 7} {y + 3} l2.3 -2 l2.3 2 l2.3 -2 l2.3 2 l2.3 -2 l2.3 2", color, 1.3)
    if kind == "bird":
        return line(f"M{x - 5} {y + 7} L{x - 3} {y} Q{x - 1} {y - 7} {x + 4} {y - 6} L{x + 7} {y - 4} L{x + 3} {y - 3} Q{x + 3} {y + 4} {x - 3} {y + 6} M{x - 1} {y + 6} L{x - 1} {y + 8}", color, 1.4)
    if kind == "sun":
        return f'<circle cx="{x}" cy="{y}" r="5" fill="none" stroke="{color}" stroke-width="1.5"/><circle cx="{x}" cy="{y}" r="1.4" fill="{color}"/>'
    return line(f"M{x - 1} {y - 7} Q{x + 4} {y - 2} {x} {y + 7} M{x} {y - 4} L{x - 3} {y - 1} M{x + 1} {y} L{x - 2} {y + 3}", color, 1.3)    # feather


def p_scroll():
    """An old papyrus scroll held by the left end of its top roller (the grip,
    0 0), drawn level. The sheet (data-part papyrus) unrolls downward and the
    bottom roller (roll-low) goes down with it. Among the hieroglyphs is his
    own three-claw mark (data-part mark)."""
    ink = "#5B3A1E"
    kinds = ["ankh", "eye", "water", "bird", "sun", "feather", "bird", "ankh", "water", "eye", "sun", "feather"]
    glyphs = "".join(glyph(kinds[i], 20 + (i % 4) * 20, 22 + (i // 4) * 24, ink) for i in range(12) if i != 10)
    sheet = (path("M6 2 L94 2 L94 104 L6 104Z", "#E8D4A2", 2) + line("M12 12 L88 12 M12 96 L88 96", "#C9AE76", 1.2) + glyphs
             + claw_mark(60, 70, 1.15, "#B3242A") + '<circle data-part="mark" cx="60" cy="70" r=".1" fill="none"/>')
    roller = lambda y: path(f"M-4 {y - 4} L102 {y - 4} L102 {y + 4} L-4 {y + 4}Z", "#8A5A32", 1.8) + f'<circle cx="104" cy="{y}" r="4.2" fill="{GOLD}" stroke="{INK}" stroke-width="1.4"/>'
    return (g('data-part="papyrus" style="transform-origin:0px 2px;transform:scaleY(.04)"', sheet)
            + g('data-part="roll-low" style="transform:translateY(-100px)"', roller(104)) + roller(0))


def lectern():
    """A wooden writing desk with a slanted top, a sheet of paper, an inkwell
    and what he writes (data-part ink-1 to ink-3, then a blot)."""
    wood, wood_dk = "#8A5A32", "#5E3B1E"
    stand = path("M-6 262 L6 262 L8 392 L-8 392Z", wood, 2) + path("M-30 392 L30 392 L32 400 L-32 400Z", wood_dk, 2)
    top = path("M-46 258 L46 240 L48 248 L-44 266Z", wood, 2.2) + path("M-34 252 L34 239 L36 246 L-33 259Z", "#F4EFE4", 1.4)
    well = path("M38 236 L52 236 L53 246 L37 246Z", "#2B2523", 1.8) + line("M41 236 L45 222", "#F4EFE4", 1.4)
    stroke = lambda i: line(f"M{-28 + i * 0} {250.5 - i * 2.2} q6 -3 12 -1 t12 -2 t12 -1 t12 -3", "#1B1A2E", 1.1)
    ink = "".join(hidden(f"ink-{i + 1}", g(f'transform="translate(0 {i * 0.2})"', stroke(i)), (-28, 250), "none") for i in range(3))
    blot = hidden("blot", f'<ellipse cx="6" cy="248.5" rx="5" ry="2.4" fill="#1B1A2E" transform="rotate(-11 6 248.5)"/>', (6, 248))
    return spot("lectern", stand + top + ink + blot + well + '<circle data-part="well" cx="45" cy="234" r=".1" fill="none"/>', (0, FLOOR), "scaleY(0)")


def p_quill():
    """A goose quill held near its nib, which points down at (0, 12)."""
    return (path("M-1.4 4 L0 12 L1.4 4Z", "#2B2523", 1)
            + path("M0 6 Q-4 -20 -14 -58 Q-2 -34 4 -8 Z", "#F4EFE4", 1.6) + line("M0 6 Q-6 -24 -14 -58", "#C9C1B3", 1))


def book_stack():
    """Real books lying on the floor next to him, spines to the viewer."""
    books = [("RTFM", "#0C0B0B", "#D23A2E", 76), ("BLACK HAT PYTHON", "#B5562B", "#141010", 70),
             ("THE TANGLED WEB", "#D9A43C", "#FFFFFF", 74), ("SHELLCODER'S HANDBOOK", "#0B0A0D", "#C79BE0", 80),
             ("WEB APP HACKER'S HANDBOOK", "#101216", "#7FC4F0", 84), ("HACKING  ERICKSON", "#0C0B0B", "#E09A3C", 72)]
    out, y = "", FLOOR
    for i, (title, color, ink, w) in enumerate(books):
        x0 = 26 + (84 - w) / 2 + (2 if i % 2 else -2)
        y -= 12
        out += path(f"M{f(x0)} {y} L{f(x0 + w)} {y} L{f(x0 + w)} {y + 12} L{f(x0)} {y + 12}Z", color, 2)
        out += f'<text x="{f(x0 + w / 2)}" y="{y + 8.4}" font-family="sans-serif" font-size="5.6" font-weight="700" fill="{ink}" text-anchor="middle">{title}</text>'
    return out


def scholar():
    """Raglan sweatshirt, wide sweatpants, black loafers with white socks,
    small glasses. A cappuccino in his left hand, Hacking: The Art of
    Exploitation in his right. The galabiya of an Upper Egyptian farmer (with
    a white turban, a wool shawl and a stick) is drawn on him, hidden until
    he wears it."""
    uid = "scholar"
    POSE.clear()
    POSE.update({"upper-l": 6, "fore-l": -20, "upper-r": -16, "fore-r": 100, "head": 10})
    HANDS.update({"l": "hold", "r": "hold"})
    body_c, sleeve, pants, pants_sh = "#CFCCC6", "#8A2432", "#3B3D44", "#2E3036"
    robe = ("#7D8794", "#646E7A")                     # a grey-blue farmer's galabiya
    shawl, shawl_lt = "#8A6B4E", "#A88968"
    galabiya = g('data-part="thobe" data-extra="" style="opacity:0"',
                 torso_shape(*robe)
                 + path("M-40 236 L40 236 L42 252 L-42 252Z", robe[0], 0)                                     # no seam at the waist
                 + line("M-41 236 L-42 252 M41 236 L42 252", INK, SW)
                 + path("M-12 127 L0 162 L12 127 Q0 133 -12 127Z", "#EDE8DE", 1.8)                             # the deep neck slit, white undershirt
                 + line("M-13 126 L0 164 L13 126", "#4E5660", 2.2)
                 # the brown wool shawl around his neck, its ends hanging down the front
                 + path("M-24 122 Q0 136 24 122 L30 132 Q0 150 -30 132Z", shawl, 1.8)
                 + path("M-30 130 L-20 136 L-16 226 L-30 226Z", shawl, 1.8) + path("M30 130 L20 136 L16 226 L30 226Z", shawl, 1.8)
                 + line("M-27 150 L-18 150 M-27 196 L-17 196 M27 150 L18 150 M27 196 L17 196", shawl_lt, 2)
                 + "".join(line(f"M{x} 226 L{x} 233", shawl, 1.2) for x in (-29, -25, -21, -17, 17, 21, 25, 29)))
    torso = (torso_shape(body_c, "#B9B5AE")
             + path("M-15 126 Q0 136 15 126 L13 132 Q0 140 -13 132Z", sleeve, 1.6)                          # red collar rib
             + unflip('<text x="0" y="172" font-family="monospace" font-size="9" font-weight="700" fill="#2E3036" text-anchor="middle">TRY HARDER</text>')
             + claw_mark(0, 190, 0.9, "#2E3036", angle=-15)
             + line("M-11 126 Q0 144 11 126", GOLD, 1.4)
             + hem(body_c, "#B9B5AE")
             + galabiya)
    legs_svg = legs(pants, pants_sh, "loafer", robe=robe)
    coffee = prop("coffee", p_coffee(), arm_total("l"), at=(0, 20), visible=True, side="l")
    book = prop("book", p_book(), arm_total("r"), at=(0, 18), visible=True)
    stick = prop("stick", p_stick(), 0, at=(0, 8))
    scroll = prop("scroll", p_scroll(), -90, side="l")
    arm_l = arm("l", sleeve, sleeve, slot=claws(uid, style="strap") + coffee + scroll, watch=True, robe=robe)
    arm_r = arm("r", sleeve, sleeve, slot=claws(uid, style="strap") + book + stick + pocket_props(BOOKS)
                + prop("chalk", p_chalk(), SHOW_ANGLE) + prop("magnifier", p_magnifier(), SHOW_ANGLE) + prop("quill", p_quill(), SHOW_ANGLE), robe=robe)
    body = figure(torso, legs_svg, arm_l, arm_r, head(uid, glasses=True, ghutra=True, foam=True),
                  under=horse() + aristotle() + chess(), ride_pivot=(-92, FLOOR))
    return svg(uid, "The scholar",
               "The mascot in a raglan sweatshirt, wide sweatpants, black loafers and small glasses reads Hacking: The Art of Exploitation with a cappuccino in his other hand, next to a stack of hacking books.",
               book_stack() + chalkboard() + lectern() + place(body, 250) + '<g data-part="smoke"></g>', chrome_defs(uid))


# ------------------------------------------------------------ the friends --

WATER, WATER_LT = "#4FA8E8", "#CFEFFF"


def p_blaster():
    """A chunky retro ray gun, level and pointing right, its grip at the
    robot's hand when the arm is raised (54, -82). A BANG! flag on a stick
    pops out of the muzzle (data-part bang)."""
    red, red_dk = "#C8432F", "#8E2A1E"
    bang = hidden("bang", line("M104 -90 L136 -90", INK, 2.2)
                  + path("M134 -106 L178 -102 L176 -84 L134 -88Z", "#F4EFE4", 2)
                  + g('data-part="word" style="transform-box:fill-box;transform-origin:center"',
                    '<text x="155.5" y="-90.5" font-family="sans-serif" font-size="11" font-weight="900" fill="#C8432F" text-anchor="middle" transform="rotate(3 155 -95)">BANG!</text>'),
                  (104, -90), "scaleX(0)")
    gun = (path("M48 -84 L60 -84 L58 -66 Q53 -63 48 -66Z", "#3A3239", 2)                                   # the grip
           + path("M56 -82 Q60 -76 66 -82", "none", 1.8)                                                     # trigger guard
           + path("M38 -96 Q38 -104 46 -104 L88 -102 L88 -78 L46 -80 Q38 -80 38 -88Z", red, 2.2)
           + path("M44 -82 L88 -80 L88 -78 L46 -80Z", red_dk, 0)
           + path("M56 -104 L64 -114 L74 -114 L72 -103Z", OCHRE, 2)                                           # the fin
           + f'<circle cx="48" cy="-92" r="6" fill="{BOLT}" stroke="{INK}" stroke-width="2"/><circle cx="46.5" cy="-93.5" r="1.8" fill="#fff"/>'
           + "".join(f'<ellipse cx="{x}" cy="-90" rx="3" ry="{r}" fill="{STEEL}" stroke="{INK}" stroke-width="1.8"/>' for x, r in ((90, 11), (96, 12.5)))
           + path("M98 -98 L106 -104 L106 -76 L98 -82Z", OCHRE, 2))                                         # the bell muzzle
    return gun + bang


def gpu_symbol(uid):
    """A graphics card seen from the side: black shroud with two fans, green
    board, gold connector and a steel bracket, about 44 by 18, centered."""
    fan = lambda x: (f'<circle cx="{x}" cy="1" r="6.4" fill="#4A4F57" stroke="{INK}" stroke-width="1.2"/>'
                     + line(f"M{x - 4} {1 - 3} L{x + 4} {1 + 3} M{x - 4} {1 + 3} L{x + 4} {1 - 3}", "#9AA1A9", 1.2)
                     + f'<circle cx="{x}" cy="1" r="1.8" fill="{BOLT}"/>')
    inner = (path("M-20 -9 L22 -9 L22 -6 L-20 -6Z", "#2E7D4F", 1.2)
             + path("M-20 -6 L22 -6 L22 8 L-20 8Z", "#1F2328", 1.6) + fan(-8) + fan(10)
             + line("M-19 -2 L-15 -2 M17 4 L21 4", "#5FE3F0", 1.2)
             + path("M-12 8 L8 8 L8 11 L-12 11Z", GOLD, 1)
             + path("M-24 -10 L-20 -10 L-20 12 L-24 12Z", STEEL, 1.2))
    return f'<symbol id="{uid}-gpu" overflow="visible">{inner}</symbol>'


def p_hose():
    """A ribbed hose the robot pulls out of its belly pocket (0, -59): out
    level toward him, then down into his glass, its nozzle tip at (116, -14).
    Drops of water (data-part flow) run back along it into the robot."""
    run = "M8 -59 L100 -59 Q116 -59 116 -43 L116 -22"
    ribs = "".join(f"M{x} -63 L{x} -55 " for x in range(18, 100, 10))
    flow = g('data-part="flow"', "".join(f'<circle cx="104" cy="-59" r="2.3" fill="{WATER_LT}" opacity="0"/>' for _ in range(4)))
    return (line(run, INK, 11) + line(run, "#5D6670", 7.5) + line(ribs, "#3C444D", 1.4) + flow
            + path("M112 -24 L120 -24 L119 -14 L113 -14Z", STEEL, 1.6))


def p_glass():
    """A tall glass of water, held at its right edge (the grip, 0 0). The water
    (data-part glass-water) shrinks to the bottom as it is drunk."""
    water = g('data-part="glass-water" style="transform-origin:-13px 20px"',
              path("M-27.6 -16 L1.6 -16 L1 19 Q-13 22 -27 19Z", WATER, 0, ' opacity=".85"') + line("M-25 -14 L-1 -14", WATER_LT, 2.4))
    return (water + path("M-29 -28 L3 -28 L1 20 Q-13 23 -27 20Z", "#E8F6FF", 2.2, ' fill-opacity=".25"')
            + line("M-23 -23 L-22 14", "#fff", 2.2, ' opacity=".7"'))


FIELDS = (("math", "#2E3A52", "#F2C230"), ("code", "#101216", "#5FE3F0"), ("med", "#E9E1CF", "#C8432F"), ("music", "#5B3A8C", "#E9E1CF"),
          ("law", "#7A2E2E", "#D9B45A"), ("chem", "#2E7D4F", "#F4EFE4"), ("atom", "#1F5E9C", "#CFEFFF"), ("lang", "#B5562B", "#141010"))


def field_icon(kind, color):
    """The sign of a field of knowledge, about 16 units, centered on 0 0."""
    text = lambda t, size=16, y=5.5: (f'<text x="0" y="{y}" font-family="sans-serif" font-weight="900" font-size="{size}" '
                                      f'fill="{color}" text-anchor="middle">{t}</text>')
    if kind == "math":
        return text("&#8721;")
    if kind == "code":
        return text("&lt;/&gt;", 10, 3.5)
    if kind == "med":
        return path("M-2.6 -7 L2.6 -7 L2.6 -2.6 L7 -2.6 L7 2.6 L2.6 2.6 L2.6 7 L-2.6 7 L-2.6 2.6 L-7 2.6 L-7 -2.6 L-2.6 -2.6Z", color, 0)
    if kind == "music":
        return (f'<ellipse cx="-2.6" cy="5" rx="3.6" ry="2.7" fill="{color}" transform="rotate(-20 -2.6 5)"/>'
                + line("M0.6 4.4 L0.6 -7.5 Q5.5 -5.5 5.6 -0.5", color, 2))
    if kind == "law":
        return text("&#167;")
    if kind == "chem":
        return (path("M-4.2 3 L4.2 3 L6 6 Q6.5 7.5 5 7.5 L-5 7.5 Q-6.5 7.5 -6 6Z", color, 0, ' opacity=".7"')
                + line("M-3 -7 L3 -7 M-1.6 -7 L-1.6 -2 L-6 6 Q-6.5 7.5 -5 7.5 L5 7.5 Q6.5 7.5 6 6 L1.6 -2 L1.6 -7", color, 1.8))
    if kind == "atom":
        return ("".join(f'<ellipse cx="0" cy="0" rx="8" ry="3" fill="none" stroke="{color}" stroke-width="1.4" transform="rotate({a})"/>' for a in (0, 60, -60))
                + f'<circle cx="0" cy="0" r="1.9" fill="{color}"/>')
    return text("Aa", 11, 4)


def p_field_book(kind, color, band):
    """A small book seen from the front, its field's sign on the cover."""
    return (path("M-11 -14 L11 -14 L11 14 L-11 14Z", color, 1.8) + path("M-11 -14 L-7 -14 L-7 14 L-11 14Z", "#000", 0, ' opacity=".3"')
            + line("M-5 -10 L9 -10 M-5 10 L9 10", band, 1.4) + g('transform="translate(2 0) scale(.8)"', field_icon(kind, band)))


HOT = "#FF5A3C"


def robot_extras():
    """A scanner beam from the robot's screen, and a power cable out of its
    belly pocket; sparks of power (data-part volts) run along it into the
    robot."""
    beam = hidden("beam", path("M18 -101 L210 -160 L210 -30Z", BOLT, 0, ' opacity=".22"') + line("M18 -101 L210 -95", BOLT, 1.4, ' opacity=".7"'), (18, -101), "scaleX(0)")
    volts = g('data-part="volts"', "".join(f'<circle cx="150" cy="-59" r="3.2" fill="{BOLT_HOT}" stroke="{OCHRE}" stroke-width="1" opacity="0"/>' for _ in range(5)))
    cable = hidden("cable", line("M8 -59 L150 -59", INK, 7) + line("M8 -59 L150 -59", "#3A3239", 4) + volts
                   + path("M150 -65 L162 -65 L162 -53 L150 -53Z", STEEL, 1.6) + line("M162 -62 L168 -62 M162 -56 L168 -56", STEEL_SH, 2), (0, -59), "scaleX(0)")
    return beam + cable


def robot(uid):
    shell = "M-30 -96 Q-30 -128 0 -128 Q30 -128 30 -96 L30 -60 Q30 -42 0 -42 Q-30 -42 -30 -60Z"
    screen = '<rect x="-21" y="-116" width="42" height="30" rx="8" fill="#121A22" stroke="#16100E" stroke-width="2.5"/>'
    soot = g('data-part="soot" data-extra="translateY(0px)" style="opacity:0"',
             path(shell + " M-21 -108 L-21 -94 Q-21 -86 -13 -86 L13 -86 Q21 -86 21 -94 L21 -108 Q21 -116 13 -116 L-13 -116 Q-21 -116 -21 -108Z",
                  "#2B2523", 0, ' fill-rule="evenodd" opacity=".92"')
             + line("M-24 -70 Q-14 -66 -6 -72 M8 -66 Q16 -62 24 -70 M-26 -120 Q-18 -126 -10 -122", "#5A504C", 2))
    bar = hidden("robot-bar", f'<rect x="-13" y="-102" width="26" height="4" fill="{BOLT}"/>', (-13, -100), "scaleX(0)")
    faces = (g('data-face="robot-happy"', line("M-12 -102 Q-8 -108 -4 -102 M4 -102 Q8 -108 12 -102", BOLT, 3) + line("M-6 -96 Q0 -91 6 -96", BOLT, 2.6))
             + g('data-face="robot-wow" opacity="0"', f'<circle cx="-8" cy="-102" r="3" fill="{BOLT}"/><circle cx="8" cy="-102" r="3" fill="{BOLT}"/>'
                 f'<circle cx="0" cy="-93" r="3" fill="none" stroke="{BOLT}" stroke-width="2.4"/>')
             + g('data-face="robot-dizzy" opacity="0"', line("M-12 -106 L-5 -99 M-5 -106 L-12 -99 M5 -106 L12 -99 M12 -106 L5 -99", BOLT, 2.6)
                 + line("M-8 -92 Q-4 -95 0 -92 Q4 -89 8 -92", BOLT, 2.2))
             + g('data-face="robot-glitch" opacity="0"', line("M-18 -110 L-6 -110 M2 -110 L10 -110 M-14 -104 L16 -104 M-18 -98 L2 -98 M8 -92 L18 -92 M-12 -92 L-2 -92", "#E85DCB", 2.2)
                 + line("M-10 -107 L4 -107 M-4 -95 L14 -95", BOLT, 2.2))
             + g('data-face="robot-munch" opacity="0"', line("M-12 -105 Q-8 -110 -4 -105 M4 -105 Q8 -110 12 -105", BOLT, 2.6)
                 + path("M-10 -100 L10 -100 Q10 -89 0 -89 Q-10 -89 -10 -100Z", "#E85DCB", 0) + line("M-10 -100 L10 -100", BOLT, 2.2))
             + g('data-face="robot-hot" opacity="0"', line("M-13 -107 L-6 -103 L-13 -99 M13 -107 L6 -103 L13 -99", HOT, 2.6)
                 + line("M-8 -93 Q-6 -96 -4 -93 Q-2 -90 0 -93 Q2 -96 4 -93 Q6 -90 8 -93", HOT, 2.2))
             # Reading: the sign of the field it is swallowing shows on the screen.
             + g('data-face="robot-read" opacity="0"', "".join(g('data-part="readout" opacity="0" style="transform-origin:0px -101px"', g('transform="translate(0 -101)"', field_icon(k, BOLT)))
                                                              for k, _, _ in FIELDS))
             + g('data-face="robot-say" opacity="0"', f'<text data-part="say" x="0" y="-97" font-family="monospace" font-size="10" font-weight="700" fill="{BOLT}" text-anchor="middle" style="transform-origin:0px -100px">2+2=5</text>')
             + g('data-face="robot-sleep" opacity="0"', line("M-12 -102 Q-8 -98 -4 -102 M4 -102 Q8 -98 12 -102", BOLT, 2.4) + f'<circle cx="0" cy="-93" r="2" fill="none" stroke="{BOLT}" stroke-width="1.8"/>')
             + g('data-face="robot-wink" opacity="0"', line("M-12 -102 Q-8 -108 -4 -102 M4 -103 L12 -103", BOLT, 3) + line("M-6 -96 Q0 -91 6 -96", BOLT, 2.6))
             + g('data-face="robot-charge" opacity="0"', path("M-13 -107 L11 -107 L11 -95 L-13 -95Z", "none", 0, f' stroke="{BOLT}" stroke-width="1.8"') + f'<rect x="11.5" y="-103.5" width="3" height="5" fill="{BOLT}"/>'
                 + g('data-part="batt" style="transform-origin:-11px -101px;transform:scaleX(0)"', f'<rect x="-11" y="-105" width="20" height="8" fill="{BOLT_HOT}"/>'))
             + g('data-face="robot-load" opacity="0"', f'<rect x="-14.5" y="-103.5" width="29" height="7" rx="1.5" fill="none" stroke="{BOLT}" stroke-width="1.4"/>' + bar))
    # Work clothes for helping him: a yellow hard hat and an orange safety
    # vest with reflective stripes, open at the front so the pocket shows.
    vest = hidden("vest", path("M-30 -86 L-12 -86 L-12 -46 Q-24 -44 -30 -54Z", "#F26A1B", 2) + path("M30 -86 L12 -86 L12 -46 Q24 -44 30 -54Z", "#F26A1B", 2)
                  + line("M-29 -74 L-13 -74 M-29 -62 L-13 -62 M29 -74 L13 -74 M29 -62 L13 -62", "#E9EEF2", 2.6), (0, -66))
    hardhat = hidden("hardhat", path("M-24 -124 Q-24 -150 0 -150 Q24 -150 24 -124Z", "#F2C230", 2.2) + path("M-34 -126 L34 -126 L32 -120 L-32 -120Z", "#E0AE1C", 2)
                     + line("M0 -150 L0 -127 M-12 -146 L-10 -127 M12 -146 L10 -127", "#C99A12", 1.6), (0, -126))
    brush = (path("M52 -84 L84 -84 L84 -80 L52 -80Z", "#C9A26B", 1.6) + path("M84 -86 L90 -86 L90 -78 L84 -78Z", STEEL, 1.4)
             + path("M90 -87 Q100 -86 104 -82 Q100 -78 90 -77Z", "#E85DCB", 1.6))
    rhammer = (path("M52 -84.5 L86 -84.5 L86 -79.5 L52 -79.5Z", "#8A5A32", 1.8)
               + path("M83 -97 L97 -97 L97 -67 L83 -67Z", "url(#friends-chrome)", 2) + line("M85 -70 L95 -70", STEEL_SH, 2))
    arm = lambda s: joint(f"robot-arm-{'l' if s < 0 else 'r'}", (30 * s, -82), limb((30 * s, -82), (44 * s, -62), 7, 6, "#C9C1B3", 2)
                          + f'<circle cx="{46 * s}" cy="-58" r="5" fill="{STEEL}" stroke="{INK}" stroke-width="2"/>'
                          + (g('transform="rotate(55 30 -82)"', hidden("blaster", p_blaster(), (54, -82)) + hidden("rhammer", rhammer, (54, -82)) + hidden("brush", brush, (54, -82))) if s > 0 else ""))
    body = (hidden("charge", f'<circle cx="0" cy="-86" r="78" fill="url(#{uid}-glow)"/>', (0, -86))
            + path(shell, "#E6DED0")
            + path("M0 -128 Q30 -128 30 -96 L30 -60 Q30 -42 0 -42 Q22 -58 20 -96 Q18 -120 0 -128Z", "#C9C1B3", 0)
            + g('data-part="heat" data-extra="" style="opacity:0"', path(shell, HOT, 0, ' opacity=".4"'))
            + soot + vest + screen + faces
            + path("M-18 -64 L18 -64 L18 -54 L-18 -54Z", OCHRE, 2) + line("M-13 -59 L13 -59", INK, 2.6)      # the belly pocket
            + '<circle data-part="robot-pocket" cx="0" cy="-59" r=".1" fill="none"/>'
            + joint("antenna", (0, -128), line("M0 -128 L0 -144", INK, 2.6) + f'<circle cx="0" cy="-148" r="5" fill="{BOLT_HOT}" stroke="{INK}" stroke-width="2.4"/>')
            + hardhat + arm(-1) + arm(1)
            + joint("jet", (0, -42), path("M-12 -42 Q-6 -20 0 -16 Q6 -20 12 -42Z", OCHRE, 0, ' opacity=".9"') + path("M-6 -42 Q-3 -28 0 -26 Q3 -28 6 -42Z", BOLT_HOT, 0))
            + hidden("hose", p_hose(), (0, -59), "scaleX(0)") + robot_extras())
    floating = f'<g transform="translate(0 {FLOOR - 12})">{body}</g>'
    return (f'<ellipse data-part="robot-shadow" cx="0" cy="{FLOOR + 3}" rx="26" ry="4" fill="#000" opacity=".3"/>'
            + joint("robot-flip", (0, FLOOR - 97), joint("robot-body", (0, FLOOR - 97), g('data-part="hover"', floating))))


def p_toolbox():
    """A red tool tote hanging from his hand by its bar (the grip, 0 0), a
    screwdriver, a hammer and pliers sticking out of the top."""
    red, red_dk = "#B8322A", "#86231D"
    tools = (g('data-part="tb-driver" data-shown=""', line("M-18 10 L-24 -14", "#F2C230", 5) + line("M-24 -14 L-27 -24", STEEL, 2))
             + line("M12 12 L16 -12", "#8A5A32", 3.4) + path("M8 -18 L24 -14 L23 -9 L8 -12Z", STEEL, 1.6)
             + line("M-4 10 L-8 -6 M2 10 L4 -6", "#3A3239", 2.6))
    return (tools + path("M-24 8 L-24 -1 L24 -1 L24 8", "none", 3) + line("M-6 0 L6 0", INK, 5)
            + path("M-30 8 L30 8 L28 42 L-28 42Z", red, 2.2) + path("M-29 14 L29 14 L29 18 L-29 18Z", red_dk, 0)
            + f'<rect x="-6" y="22" width="12" height="7" rx="1.5" fill="{STEEL}" stroke="{INK}" stroke-width="1.4"/>'
            + claw_mark(19, 31, 0.5, "#F4EFE4"))


def p_hammer():
    """A claw hammer, upright; its striking face is the right end of the head (16, -56)."""
    return (path("M-3.5 6 L-3 -50 L3 -50 L3.5 6 Q0 9 -3.5 6Z", "#8A5A32", 2) + line("M-1 0 L-1 -44", "#B07A48", 1)
            + path("M-14 -62 L12 -62 L16 -60 L16 -52 L12 -50 L-6 -50 Q-14 -46 -20 -40 Q-14 -50 -14 -62Z", "url(#friends-chrome)", 2))


def p_driver():
    """A screwdriver from the toolbox, upright, its tip at (0, -52)."""
    return (path("M-4.5 4 L-4.5 -20 Q0 -24 4.5 -20 L4.5 4 Q0 7 -4.5 4Z", "#F2C230", 2) + line("M-1.5 0 L-1.5 -18", "#FFF1A8", 1.2)
            + path("M-1.6 -21 L1.6 -21 L1.6 -48 L0 -52 L-1.6 -48Z", STEEL, 1.4)
            + g('data-part="gleam" opacity="0"', path("M0 -62 L2.6 -55 L9 -53 L2.6 -51 L0 -44 L-2.6 -51 L-9 -53 L-2.6 -55Z", BOLT_HOT, 1)))


def p_phone(uid):
    """His phone, held upright; the feed on its screen (data-part feed) scrolls."""
    rows = "".join(f'<rect x="-11" y="{-58 + i * 10}" width="{22 if i % 2 else 14}" height="{7 if i % 2 else 4}" rx="1.4" fill="{c}"/>'
                   for i, c in enumerate(["#E9E1CF", "#5FE3F0", "#E9E1CF", "#E85DCB", "#E9E1CF", "#F2C230", "#E9E1CF", "#5FE3F0", "#E9E1CF", "#E85DCB"]))
    return (f'<clipPath id="{uid}-phone"><rect x="-13" y="-60" width="26" height="46"/></clipPath>'
            + path("M-16 -66 Q-16 -69 -13 -69 L13 -69 Q16 -69 16 -66 L16 -8 Q16 -5 13 -5 L-13 -5 Q-16 -5 -16 -8Z", "#1F2328", 2.2)
            + '<rect x="-13" y="-60" width="26" height="46" fill="#121A22"/>'
            + f'<g clip-path="url(#{uid}-phone)">' + g('data-part="feed"', rows) + "</g>" + line("M-4 -10 L4 -10", "#4A4F57", 1.6))


def p_bill():
    """The electricity bill the power plant sends him, held at its bottom edge."""
    t = lambda y, text, size, color=INK: f'<text x="0" y="{y}" font-family="monospace" font-size="{size}" font-weight="700" fill="{color}" text-anchor="middle">{text}</text>'
    return unflip(path("M-26 -66 L26 -66 L26 -2 L-26 -2Z", "#F6F1E7", 2) + path("M-26 -66 L26 -66 L26 -56 L-26 -56Z", "#F2C230", 0)
                  + t(-59, "ELECTRICITY BILL", 5.4) + line("M-20 -48 L20 -48 M-20 -42 L14 -42 M-20 -36 L18 -36", "#9B9187", 1.3)
                  + t(-25, "TOTAL", 6) + t(-13, "$9,999,999", 9, "#C8432F"))


def easel():
    """An easel with the robot's portrait of him: the background, then him,
    then his waving hand with six fingers (data-part paint-1 to paint-3)."""
    legs = line("M-30 268 L-40 400 M30 268 L40 400 M0 268 L4 400", "#8A5A32", 5)
    canvas = path("M-38 178 L38 178 L38 270 L-38 270Z", "#F6F1E7", 2.4)
    bg = path("M-34 182 L34 182 L34 266 L-34 266Z", "#9FD3F0", 0) + path("M-34 248 L34 248 L34 266 L-34 266Z", "#9CC47A", 0)
    him = (path("M-22 266 Q-22 238 -4 236 L8 236 Q24 238 24 266Z", "#2E3A52", 1.4) + path("M-11 236 L13 236 L12 228 L-10 228Z", SKIN, 0)
           + f'<ellipse cx="1" cy="214" rx="12" ry="15" fill="{SKIN}" stroke="{INK}" stroke-width="1.4"/>')
    face = (path("M-11 216 Q-12 230 1 231 Q14 230 13 216 Q9 224 1 223 Q-7 224 -11 216Z", BEARD, 0)
            + path("M-12 210 Q-14 196 1 196 Q15 196 14 208 Q6 202 -2 203 Q-8 204 -12 210Z", HAIR, 0)
            + f'<circle cx="-4" cy="211" r="1.4" fill="{INK}"/><circle cx="6" cy="211" r="1.4" fill="{INK}"/>')
    fingers = "".join(line(f"M24 214 L{24 + 13 * math.cos(math.radians(a))} {214 - 13 * math.sin(math.radians(a))}", SKIN, 3.6) for a in (40, 62, 84, 106, 128, 150))
    hand = line("M18 244 L24 218", "#2E3A52", 5) + fingers + f'<circle cx="24" cy="216" r="5.5" fill="{SKIN}"/>'
    return spot("easel", legs + canvas + hidden("paint-1", bg, (0, 0), "none") + hidden("paint-2", him + face, (0, 0), "none")
                + hidden("paint-3", hand, (0, 0), "none"), (0, FLOOR), "scaleY(0)")


def desk():
    """His standing desk with a laptop whose screen faces us: code
    (dk-code), then a red ERROR with a bug (dk-error), then FIXED
    (dk-fixed). A nameplate on the front says LOGAN, or AI v2.0 once the
    robot takes over (dk-ai). The keyboard is at (0, 250)."""
    t = lambda y, text, size, color, extra="": f'<text x="0" y="{y}" font-family="monospace" font-size="{size}" font-weight="700" fill="{color}" text-anchor="middle"{extra}>{text}</text>'
    legs = line("M-40 268 L-40 400 M40 268 L40 400", "#4B4F56", 6) + line("M-48 400 L-32 400 M32 400 L48 400", INK, 4)
    top = path("M-56 256 L56 256 L56 268 L-56 268Z", "#8A5A32", 2.2)
    rows = "".join(f'<rect x="{-26 + (k % 3) * 4}" y="{196 + k * 6}" width="{12 + (k * 11) % 26}" height="3" rx="1" fill="{c}"/>'
                   for k, c in enumerate([BOLT, OCHRE, BOLT, "#B8C98A", BOLT, OCHRE, BOLT, "#B8C98A", BOLT, OCHRE, BOLT, "#B8C98A"]))
    screen = (f'<clipPath id="friends-desk"><rect x="-30" y="192" width="60" height="44"/></clipPath>'
              + path("M-35 187 L35 187 L35 241 L-35 241Z", STEEL_SH, 2.4) + '<rect x="-30" y="192" width="60" height="44" fill="#121A22"/>'
              + '<g clip-path="url(#friends-desk)">' + g('data-part="dk-code"', rows + g('transform="translate(0 72)"', rows)) + "</g>"
              + hidden("dk-error", '<rect x="-30" y="192" width="60" height="44" fill="#7A1F1F"/>' + t(208, "ERROR", 11, "#FFD9D2")
                       + g('transform="translate(0 232) scale(.55)"', bug_art()), (0, 0), "none")
              + hidden("dk-fixed", '<rect x="-30" y="192" width="60" height="44" fill="#0E2A12"/>' + t(212, "FIXED", 11, "#B6F2B0")
                       + line("M-8 222 L-2 228 L9 216", "#B6F2B0", 2.6), (0, 0), "none"))
    base = path("M-40 241 L40 241 L46 256 L-46 256Z", "#C9CFD3", 2.2) + line("M-30 248 L30 248", "#9AA1A9", 2)
    plate = (path("M-26 270 L26 270 L26 286 L-26 286Z", "#F4EFE4", 1.8) + t(282, "LOGAN", 10, INK)
             + hidden("dk-ai", path("M-26 270 L26 270 L26 286 L-26 286Z", "#DDF6FA", 1.8) + t(282, "AI v2.0", 10, "#1F5E9C"), (0, 278), "scaleY(0)"))
    mug = path("M44 240 L54 240 L53 256 L45 256Z", "#C8432F", 1.6) + path("M54 244 Q59 244 58 249 Q57 252 53 252", "none", 1.6)
    return spot("desk", legs + top + screen + base + plate + mug, (0, FLOOR), "scaleY(0)")


def captcha():
    """A captcha box floating on the stage: unchecked, a red X (cap-x) or a
    green tick (cap-ok). data-part cap-box marks the middle of the box."""
    panel = (path("M-62 172 L62 172 L62 222 L-62 222Z", "#F9F9F9", 2.2) + '<rect x="-52" y="188" width="17" height="17" rx="2" fill="#fff" stroke="#8A8F96" stroke-width="2"/>'
             + f'<text x="-26" y="200.5" font-family="sans-serif" font-size="9" font-weight="700" fill="#2B2F38">I&#8217;m not a robot</text>'
             + path("M46 186 L54 189 L54 197 Q54 203 46 207 Q38 203 38 197 L38 189Z", "#3D7BD9", 1.2)
             + '<circle data-part="cap-box" cx="-43.5" cy="196.5" r=".1" fill="none"/>')
    no = hidden("cap-x", line("M-49 191 L-38 202 M-38 191 L-49 202", "#D93A2B", 3)
                + f'<text x="0" y="165" font-family="sans-serif" font-size="10" font-weight="900" fill="#D93A2B" stroke="{INK}" stroke-width="2.4" paint-order="stroke" text-anchor="middle">Try again</text>', (0, 0), "none")
    ok = hidden("cap-ok", line("M-50 196 L-45 202 L-35 186", "#2E9E4F", 3.4), (0, 0), "none")
    return spot("captcha", panel + no + ok, (0, 197))


def plant():
    """A small power plant: a building with a lightning sign and lit windows
    (data-part plant-lit), and two cooling towers. Its socket (where the
    robot plugs in) is on the left wall at (-44, 330)."""
    tower = lambda x: path(f"M{x - 24} 400 Q{x - 12} 330 {x - 18} 262 L{x + 18} 262 Q{x + 12} 330 {x + 24} 400Z", "#C9C4BA", 2.4) + line(f"M{x - 17} 270 L{x + 17} 270", "#9A958C", 2)
    building = (path("M-44 300 L4 300 L4 400 L-44 400Z", "#8C939B", 2.4) + path("M-30 286 L-18 286 L-18 300 L-30 300Z", "#6E757D", 2)
                + path("M-24 312 L-30 326 L-22 326 L-28 342 L-14 322 L-22 322 L-16 312Z", "#F2C230", 1.2))
    lit = hidden("plant-lit", "".join(f'<rect x="{x}" y="{y}" width="8" height="8" fill="#FFE27A"/>' for x in (-38, -12) for y in (352, 372)), (0, 0), "none")
    socket = path("M-48 324 L-44 324 L-44 336 L-48 336Z", "#3A3239", 1.4)
    return spot("plant", tower(30) + tower(78) + building + lit + socket, (0, FLOOR))


def flying_bill():
    """The bill on its way from the power plant to him."""
    return g('data-part="billfly" data-extra="" style="opacity:0"', path("M-11 -14 L11 -14 L11 14 L-11 14Z", "#F6F1E7", 1.8) + path("M-11 -14 L11 -14 L11 -9 L-11 -9Z", "#F2C230", 0)
             + line("M-7 -3 L7 -3 M-7 2 L5 2 M-7 7 L7 7", "#C8432F", 1.2))


def crate():
    """A tall wooden crate with three nails sticking up from the top (each
    can be shown bent, and driven in by moving it down 12). It stands on
    its own crate-root joint so the script can put it anywhere."""
    wood, wood_dk, wood_lt = "#B9874F", "#8E6234", "#D2A56C"
    nails = ""
    for x in (-30, 0, 30):
        straight = line(f"M{x} 260 L{x} 250", "#9AA1A9", 2.4) + path(f"M{x - 4} 248 L{x + 4} 248 L{x + 4} 250.5 L{x - 4} 250.5Z", "#C9CFD3", 1.2)
        bent = g('data-part="bent" data-extra="" style="opacity:0"', line(f"M{x} 260 L{x} 255 L{x + 9} 251", "#9AA1A9", 2.4)
                 + path(f"M{x + 8} 247 L{x + 12} 253 L{x + 10} 254 L{x + 6} 248Z", "#C9CFD3", 1.2))
        nails += g('data-part="nail"', g('data-part="straight" data-shown=""', straight) + bent)
    front = (path("M-55 260 L55 260 L55 400 L-55 400Z", wood, 2.4)
             + line("M-55 295 L55 295 M-55 330 L55 330 M-55 365 L55 365", wood_dk, 1.6)
             + path("M-55 260 L-43 260 L-43 400 L-55 400Z", wood_dk, 2) + path("M43 260 L55 260 L55 400 L43 400Z", wood_dk, 2)
             + path("M-43 380 L35 268 L43 280 L-35 392Z", wood_lt, 1.8)
             + claw_mark(0, 330, 1.6, "#5B3A1E"))
    return (f'<g data-joint="crate-root" style="transform:translateX(320px)">'
            + hidden("crate", nails + front, (0, FLOOR)) + '</g>')


def cub(uid):
    """One soldier of his tiny army, kept in <defs> as a model the script
    copies: short and stocky, in a black and yellow suit and the cowl, claws
    out of both black gloves. Drawn facing right, 230 units tall with the
    feet at y 230, then scaled to about 70 and moved so the feet are at 0.
    Its moving parts carry data-m (not data-part, so the engine leaves the
    model alone): leg-l, leg-r, arm-l, arm-r, head and claws."""
    yel, yel_sh, blk = COWL, COWL_SH, COWL_BLK
    m = lambda name, origin, inner: f'<g data-m="{name}" style="transform-origin:{f(origin[0])}px {f(origin[1])}px">{inner}</g>'
    legs = ""
    for s_, n in ((-1, "l"), (1, "r")):
        x = 17 * s_
        legs += m(f"leg-{n}", (16 * s_, 170), limb((16 * s_, 166), (x, 206), 16, 15, yel)
                  + path(f"M{x - 10} 202 L{x + 9} 202 L{x + 10} 218 Q{x + 24} 218 {x + 24} 230 L{x - 11} 230Z", blk, 2.2))
    trunks = path("M-33 166 L33 166 L32.5 179 L5 179 L0 175 L-5 179 L-32.5 179Z", blk, 2.2)
    torso = (path("M-40 114 Q-42 102 -28 101 L28 101 Q42 102 40 114 L33 170 L-33 170Z", yel, 2.4)
             + path("M-40.5 112 Q-38 103 -28 102 L-21 103 L-10 142 L-16 168 L-33 168Z", blk, 0)
             + path("M40.5 112 Q38 103 28 102 L21 103 L10 142 L16 168 L33 168Z", blk, 0)
             + path("M-34 156 L34 156 L33.4 168 L-33.4 168Z", blk, 2)
             + f'<circle cx="0" cy="162" r="7.5" fill="{yel}" stroke="{INK}" stroke-width="2"/>' + claw_mark(0, 162, 0.28, INK))

    def arm_(s_, n):
        x = 45 * s_
        blades = "".join(path(f"M{x + d - 2.2} 158 L{x + d + 2.2} 158 L{x + d * 1.3 + 0.6} 194 L{x + d * 1.3} 199Z", "#DDE2E6", 1.4) for d in (-5, 0, 5))
        return m(f"arm-{n}", (36 * s_, 112), limb((36 * s_, 108), (44 * s_, 140), 15, 13, yel)
                 + m("claws", (x, 156), blades)
                 + limb((44 * s_, 136), (x, 150), 14, 12, blk) + f'<circle cx="{x}" cy="153" r="10" fill="{blk}" stroke="{INK}" stroke-width="2.2"/>')

    face = (path("M-25 62 Q-27 100 0 106 Q27 100 25 62 Q24 30 0 28 Q-24 30 -25 62Z", SKIN, 2.2)
            + path("M-27 80 Q-27 104 0 109 Q27 104 27 80 Q22 96 12 98 Q6 93 0 94 Q-6 93 -12 98 Q-22 96 -27 80Z", BEARD, 2)
            + line("M-6 99.5 Q0 97.5 6 99.5", INK, 2.2))
    head_ = m("head", (0, 102), face + cowl())
    body = legs + trunks + arm_(-1, "l") + torso + arm_(1, "r") + head_
    return f'<g id="{uid}-cub"><g transform="scale(.3) translate(0 -230)">{body}</g></g>'


def friends_extras(uid):
    """What the friends' gags need on the stage: books of every field that
    fly into the robot, his own book when the robot snatches it (part yank),
    the GPUs and the six places for his tiny army (filled by the script with
    copies of the model cub only while the army is out)."""
    books = g('data-part="flood"', "".join(g('data-extra="" style="opacity:0"', p_field_book(*FIELDS[i % len(FIELDS)])) for i in range(16)))
    yank = g('data-part="yank" data-extra="" style="opacity:0"', f'<use href="#{uid}-book" transform="scale(1.06)"/>')
    minis = "".join(g('data-part="mini" data-extra="" style="opacity:0"', "") for _ in range(6))
    gpus = g('data-part="gpus"', "".join(g('data-extra="" style="opacity:0"', f'<use href="#{uid}-gpu"/>') for _ in range(27)))
    return crate() + gpus + books + yank + minis


def friends():
    """Navy suede track jacket with frog buttons and two stripes, baggy cream jeans, tan boots."""
    uid = "friends"
    POSE.clear()
    POSE.update({"upper-l": 8, "upper-r": -8})
    HANDS.update({"l": "open", "r": "open"})
    suede, suede_sh, jeans, jeans_sh = "#2E3A52", "#243045", "#D8CBB0", "#BFB194"
    toggles = "".join(f'<rect x="-7" y="{y}" width="14" height="3.2" rx="1.6" fill="#E9E1CF" stroke="{INK}" stroke-width="1"/>' for y in (150, 170, 190, 210))
    torso = (torso_shape(suede, suede_sh)
             + path("M-15 126 Q0 120 15 126 L13 136 Q0 132 -13 136Z", suede_sh, 2)        # stand collar
             + line("M0 136 L0 236", INK, 1.4, ' opacity=".6"') + toggles
             + claw_mark(28, 158, 0.6, "#E9E1CF")
             + hem(suede_sh, "#1B2436"))
    legs_svg = legs(jeans, jeans_sh, "boot")
    left = claws(uid, style="circuit") + prop("toolbox", p_toolbox(), 8, at=(0, 20), side="l")
    right = (claws(uid, style="circuit") + prop("hammer", p_hammer(), SHOW_ANGLE) + prop("driver", p_driver(), SHOW_ANGLE)
             + prop("glass", p_glass(), SHOW_ANGLE) + prop("book", unflip(f'<use href="#{uid}-book"/>'), SHOW_ANGLE)
             + prop("phone", p_phone(uid), SHOW_ANGLE) + prop("bill", p_bill(), SHOW_ANGLE))
    arms = (arm("l", suede, suede, stripes="#E9E1CF", slot=left, rings=True), arm("r", suede, suede, stripes="#E9E1CF", slot=right, rings=True))
    man = place(figure(torso, legs_svg, arms[0], arms[1], head(uid)), 170)
    man = man.replace('data-joint="body"', f'data-joint="body" id="{uid}-me"', 1)
    bot = f'<g data-joint="robot-root" style="transform:translateX(430px)">{robot(uid)}</g>'
    glow = (f'<radialGradient id="{uid}-glow"><stop offset=".35" stop-color="#7FF0E0" stop-opacity=".7"/>'
            f'<stop offset="1" stop-color="#7FF0E0" stop-opacity="0"/></radialGradient>')
    return svg(uid, "The friends",
               "The mascot in a navy suede track jacket with frog buttons, baggy cream jeans and tan boots plays with his friend, a small hovering AI robot.",
               easel() + plant() + desk() + man + bot + friends_extras(uid) + captcha() + flying_bill() + '<g data-part="smoke"></g>', chrome_defs(uid) + glow + gpu_symbol(uid) + cub(uid)
               + f'<symbol id="{uid}-book" overflow="visible">{p_hackbook("aoe")}</symbol>', width=640)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for name, make in [("hacker", hacker), ("brawler", brawler), ("scholar", scholar), ("friends", friends)]:
        text = make()
        (OUT / f"{name}.svg").write_text(text, encoding="utf-8")
        print(f"_includes/mascots/{name}.svg: {len(text.encode()) / 1024:.1f} KB")
