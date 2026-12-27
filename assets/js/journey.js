// The pixel map on the About page: my road from high school to today, one
// place per stop of _data/journey.yml, and me walking along it. Pick a place
// (click it, a dot under the map, the arrow buttons or the arrow keys) and I
// walk there while its card opens under the map.
//
// How it stays light: the world is drawn once into an off-screen canvas at
// pixel size (about 2,100 x 144 pixels), and each frame only copies the part
// in view into a small canvas that CSS scales up by a whole number, so every
// pixel stays sharp. Frames are drawn only while I walk; otherwise a slow
// 8 frames per second timer moves the flags and clouds, and it stops when the
// map is off screen, the tab is hidden or the reader prefers less motion.
// Colors come from _data/tokens.yml (pixel), day in Comic Paper, night in
// Ink Night.

const H = 144; // world height
const BASE = 110; // buildings stand here
const FEET = 121; // the walker's feet, on the road
const GAP = 104; // between two places
const EDGE = 92; // road before the first place and after the last
const calm = matchMedia("(prefers-reduced-motion: reduce)");

// A 3 x 5 pixel font, enough for the signs (M, N and W are 5 wide).
const FONT = {};
"A010101111101101 B110101110101110 C011100100100011 D110101101101110 E111100110100111 F111100110100100 G011100101101011 H101101111101101 I111010010010111 J001001001101010 K101101110101101 L100100100100111 M1000111011101011000110001 N1000111001101011001110001 O010101101101010 P110101110100100 Q010101101110011 R110101110101101 S011100010001110 T111010010010010 U101101101101111 V101101101101010 W1000110001101011101110001 X101101010101101 Y101101010010010 Z111001010100111 0111101101101111 1010110010010111 2110001010100111 3110001010001110 4101101111001001 5111100110001110 6011100111101111 7111001010010010 8111101111101111 9111101111001110 !010010010000010 >100010001010100 ,000000000010100 .000000000000010 (010100100100010 )010001001001010 '010010000000000 -000000111000000 :000010000010000 &010101010101011 /001001010100100"
  .split(" ")
  .forEach((g) => (FONT[g[0]] = g.slice(1)));

// Me, 16 pixels wide, facing right, in four looks that change as I walk
// into a new part of my life: school (younger, no beard, a backpack),
// university (taller, the beard, a laptop under my arm), formal for the
// graduation, and today. Always the slicked-back hair and the claw scar.
const HEAD = [
  "......oooo......",
  ".....ohhhhoo....",
  "....ohhHHhhho...",
  "....ohhhhhhsso..",
  "....ohhhhshhso..",
  "....ohhSsssesso.",
  "....oSSSsscssso.",
  "....osssscsbbo..",
  "....oosbbbbbo...",
  ".....oobbbbo....",
  "......osso......",
];
const YOUNG = HEAD.map((r, i) => (i > 6 ? r.replace(/b/g, "s") : r));
const DENIM = [
  "....ojjkkkjjo...",
  "...ojjjkkkjjjo..",
  "...ojJjkkkjjJo..",
  "...oJjjkykjjJo..",
  "...oJjjkkkjjJo..",
  "...osjjKKKjjso..",
  "....ojjJJJjjo...",
];
const HOODIE = DENIM.filter((_, i) => i !== 4).map((r) => r.replace(/j/g, "k").replace(/J/g, "K"));
const SUIT = [
  "....ouuwtwuuo...",
  "...ouuuwtwuuuo..",
  "...ouUuwtwuuUo..",
  "...oUuuutuuuUo..",
  "...oUuuutuuuUo..",
  "...osuuuUuuuso..",
  "....ouuUUUuuo...",
];
const LEGS = {
  stand: ["....oppppppPo...", "....opppoPPPo...", "....opppoPPPo...", "....opppoPPPo...", "....opppoPPPo...", "....onnnonnnno..", "....oNNNoNNNNo.."],
  stride: ["....oppppppPo...", "....opppoPPPo...", "...opppo.oPPPo..", "..opppo...oPPPo.", ".opppo.....oPPo.", "onnno......onnno", "oNNo.......oNNNo"],
  kidStand: ["....oppppppPo...", "....opppoPPPo...", "....opppoPPPo...", "....onnnonnnno..", "....oNNNoNNNNo.."],
  kidStride: ["....oppppppPo...", "...opppo.oPPPo..", "..opppo...oPPo..", ".onnno....onnno.", ".oNNo.....oNNNo."],
};
const BACKPACK = [0, 11, [".ooo", "oggg", "oGgg", "oGgg", "oGGg", ".ooo"], [5, 12, ["G", "G", "G", "G"]]];
const LAPTOP = [11, 14, ["ooooo", "oLLLo", "oLyLo", "ooooo"]];
const suitLegs = (rows) => rows.map((r) => r.replace(/p/g, "u").replace(/P/g, "U").replace(/n/g, "k").replace(/N/g, "K"));
const LOOKS = {
  school: { body: [...YOUNG, ...HOODIE], legs: [LEGS.kidStand, LEGS.kidStride], patches: [BACKPACK.slice(0, 3), BACKPACK[3]] },
  university: { body: [...HEAD, ...DENIM], legs: [LEGS.stand, LEGS.stride], patches: [LAPTOP] },
  formal: { body: [...HEAD, ...SUIT], legs: [suitLegs(LEGS.stand), suitLegs(LEGS.stride)], patches: [] },
  today: { body: [...HEAD, ...DENIM], legs: [LEGS.stand, LEGS.stride], patches: [] },
};
const ARROW = ["ooooooo", "oyyyyyo", ".oyyyo.", "..oyo..", "...o..."];
const INK = { o: "outline", e: "outline", h: "hair", H: "hairLight", s: "skin", S: "skinShade", c: "scar", b: "beard", k: "hoodie", K: "hoodieShade", y: "mark", j: "denim", J: "denimShade", p: "jeans", P: "jeansShade", n: "shoe", N: "sole", g: "bag", G: "bagShade", L: "laptop", u: "suit", U: "suitShade", w: "shirt", t: "tie" };
const BUBBLE = "CLICK ME!";

const box = document.querySelector("[data-journey]");
if (box) start(box);

function start(box) {
  const data = JSON.parse(box.querySelector("script[type='application/json']").textContent);
  const stops = data.stops;
  const frame = box.querySelector(".journey__frame");
  const canvas = box.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  const card = box.querySelector(".journey__card");
  const dots = [...box.querySelectorAll("[data-go]")];
  const where = box.querySelector(".journey__where");
  const items = [...document.querySelectorAll(".journey-stop")];
  const W = EDGE * 2 + GAP * (stops.length - 1);
  let lookNow = "today";
  const looks = stops.map((s) => (lookNow = s.look || lookNow));
  const lookAt = (px) => looks[Math.max(0, Math.min(stops.length - 1, Math.round((px - EDGE) / GAP)))];
  let hint = true;
  const X = (i) => EDGE + i * GAP;

  let P = {}; // colors
  let world, far, sky, walker, clouds, anims, tops;
  let viewW = 240;
  let cur = 0;
  let x = X(0);
  let dir = 1;
  let walked = 0;
  let speed = 90;
  let walking = false;
  let cam = 0;
  let raf = 0;
  let last = 0;
  let timer = 0;
  let seen = true;
  const t0 = performance.now();

  box.hidden = false;
  box.parentElement.querySelector(".journey__all").open = false;

  // ---- drawing helpers (g is the canvas being drawn) ----
  let g;
  let seed = 1;
  const rnd = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
  const R = (x, y, w, h, c) => {
    g.fillStyle = c;
    g.fillRect(x, y, w, h);
  };
  const glyphW = (ch) => (FONT[ch] ? FONT[ch].length / 5 : 3);
  const textW = (s, z = 1) => [...s].reduce((w, ch) => w + (glyphW(ch) + 1) * z, 0) - z;
  const text = (s, x, y, c, z = 1) => {
    g.fillStyle = c;
    for (const ch of s) {
      const bits = FONT[ch];
      const gw = glyphW(ch);
      if (bits) for (let i = 0; i < bits.length; i += 1) if (bits[i] === "1") g.fillRect(x + (i % gw) * z, y + Math.floor(i / gw) * z, z, z);
      x += (gw + 1) * z;
    }
  };
  // A filled box with an outline, a shaded right side and a lit top row.
  const wall = (x, y, w, h, fill, shade) => {
    R(x, y, w, h, P.outline);
    R(x + 1, y + 1, w - 2, h - 1, fill);
    R(x + w - 3, y + 1, 2, h - 1, shade);
  };
  // A round shape: outline, shade, then the lit part up and to the left.
  const blob = (cx, cy, r, fill, shade, line = P.outline) => {
    const disc = (ox, oy, rr, c) => {
      for (let dy = -rr; dy <= rr; dy += 1) {
        const half = Math.round(Math.sqrt(rr * rr - dy * dy));
        R(cx + ox - half, cy + oy + dy, half * 2 + 1, 1, c);
      }
    };
    disc(0, 0, r + 1, line);
    disc(0, 0, r, shade);
    disc(-1, -1, r - 1, fill);
  };
  const win = (x, y, w = 5, h = 6) => {
    R(x, y, w, h, P.outline);
    if (P.night) R(x + 1, y + 1, w - 2, h - 2, rnd() < 0.72 ? P.light : P.glassDark);
    else {
      R(x + 1, y + 1, w - 2, h - 2, P.glass);
      R(x + 1, y + 1, 1, Math.min(2, h - 2), P.glassLight);
    }
  };
  const door = (x, y, w, h, fill = P.wood, shade = P.woodDark) => {
    R(x, y, w, h, P.outline);
    R(x + 1, y + 1, w - 2, h - 1, fill);
    R(x + w - 2, y + 1, 1, h - 1, shade);
    R(x + w - 3, y + Math.floor(h / 2), 1, 1, P.gold);
  };
  // A dark plate with yellow letters, centered on cx.
  const sign = (cx, y, s, fg = P.flag) => {
    const w = textW(s) + 6;
    const x = Math.round(cx - w / 2);
    R(x, y, w, 9, P.outline);
    R(x + 1, y + 1, w - 2, 7, P.roadEdge);
    text(s, x + 3, y + 2, fg);
    return x;
  };
  // The sign standing on a roof, on two short legs.
  const roofSign = (cx, roofY, s, fg) => {
    if (!s) return roofY;
    const x = sign(cx, roofY - 12, s, fg);
    const w = textW(s) + 6;
    R(x + 3, roofY - 3, 1, 3, P.outline);
    R(x + w - 4, roofY - 3, 1, 3, P.outline);
    return roofY - 12;
  };
  // A stepped triangle roof.
  const gable = (cx, baseY, w, h, fill, shade) => {
    for (let i = 0; i < h; i += 1) {
      const half = Math.round(((i + 1) / h) * (w / 2));
      R(cx - half, baseY - h + i, half * 2, 1, P.outline);
      if (half > 1) {
        R(cx - half + 1, baseY - h + i, half * 2 - 2, 1, i % 4 === 3 ? shade : fill);
      }
    }
  };
  // A pole with a waving flag (drawn each frame).
  const flag = (x, top, color = P.flag, word = "") => {
    R(x, top, 1, 18, P.metalDark);
    R(x, top - 1, 1, 1, P.gold);
    const fw = word ? textW(word) + 7 : 8;
    anims.push({
      x,
      draw(off, t) {
        const wave = Math.floor(t * 2.4 + x) % 2;
        const fx = x + 1 + off;
        R(fx, top, fw, 7, P.outline);
        R(fx, top + 1, fw - 1, 5, color);
        R(fx + fw - 3, top + 1 + wave, 2, 4 - wave, P.flagDark);
        if (word) text(word, fx + 2, top + 1, P.outline);
      },
    });
  };
  const trophy = (cx, y, c) => {
    R(cx - 4, y, 9, 1, P.outline);
    R(cx - 4, y + 1, 9, 4, P.outline);
    R(cx - 3, y + 1, 7, 3, c);
    R(cx - 5, y + 1, 1, 2, P.outline);
    R(cx + 5, y + 1, 1, 2, P.outline);
    R(cx - 1, y + 5, 3, 2, P.outline);
    R(cx - 2, y + 7, 5, 2, P.outline);
    R(cx - 1, y + 1, 1, 2, P.glassLight);
  };
  const blink = (x, y, c, rate = 1.2) =>
    anims.push({
      x,
      draw(off, t) {
        if (Math.floor(t * rate + x) % 2) R(x + off, y, 1, 1, c);
      },
    });

  // ---- the places ----
  const ART = {
    school(cx, s) {
      const x = cx - 33;
      wall(x, BASE - 38, 66, 38, P.brick, P.brickDark);
      for (let yy = BASE - 34; yy < BASE; yy += 4) R(x + 1, yy, 63, 1, P.brickDark);
      R(x, BASE - 40, 66, 3, P.outline);
      R(x + 1, BASE - 39, 64, 1, P.brickDark);
      for (const c of [0, 1, 3, 4]) for (const r of [0, 1]) win(x + 5 + c * 12, BASE - 32 + r * 14, 7, 9);
      wall(cx - 10, BASE - 50, 20, 50, P.stone, P.stoneDark);
      gable(cx, BASE - 49, 24, 6, P.stone, P.stoneDark);
      blob(cx, BASE - 40, 4, P.stone, P.stoneDark);
      R(cx - 2, BASE - 43, 4, 6, P.glassLight);
      R(cx, BASE - 43, 1, 3, P.outline);
      R(cx, BASE - 40, 2, 1, P.outline);
      door(cx - 5, BASE - 14, 10, 14);
      R(cx, BASE - 13, 1, 13, P.outline);
      sign(cx, BASE - 27, s.sign);
      flag(cx + 7, BASE - 72);
      return BASE - 72;
    },
    training(cx, s) {
      const x = cx - 21;
      wall(x, BASE - 26, 42, 26, P.plaster, P.plasterDark);
      R(x + 30, BASE - 46, 6, 14, P.outline);
      R(x + 31, BASE - 45, 4, 13, P.brick);
      gable(cx, BASE - 25, 52, 16, P.roof, P.outline);
      door(x + 5, BASE - 13, 9, 13);
      R(x + 19, BASE - 14, 17, 10, P.outline);
      R(x + 20, BASE - 13, 15, 8, P.night ? P.light : P.glass);
      R(x + 23, BASE - 9, 9, 4, P.outline); // a laptop in the window
      R(x + 24, BASE - 8, 7, 2, P.screen);
      R(x + 21, BASE - 5, 13, 1, P.outline);
      sign(cx, BASE - 24, s.sign);
      R(x + 9, BASE - 50, 1, 10, P.metalDark); // the dish
      blob(x + 6, BASE - 50, 3, P.metal, P.metalDark);
      return BASE - 52;
    },
    // A CTF: a dark hacker den full of servers, the rank on a big terminal
    // screen, the event in neon green, and the flag to capture on the roof.
    arena(cx, s) {
      const x = cx - 36;
      const led = P[camel(s.roof)] || P.roof;
      wall(x, BASE - 42, 72, 42, P.road, P.roadEdge);
      R(x - 1, BASE - 44, 74, 3, P.outline);
      R(x, BASE - 43, 72, 1, led);
      // the terminal screen with the rank and a blinking cursor
      const rank = s.banner || "CTF";
      const color = s.medal ? P[s.medal] : P.screen;
      const sw = Math.max(36, textW(rank, 2) + 16);
      R(cx - sw / 2, BASE - 39, sw, 19, P.outline);
      R(cx - sw / 2 + 1, BASE - 38, sw - 2, 17, P.roadEdge);
      R(cx - sw / 2 + 2, BASE - 37, sw - 4, 15, P.outline);
      text(">", cx - sw / 2 + 4, BASE - 34, P.screen);
      const tx = cx - sw / 2 + 9;
      text(rank, tx, BASE - 34, color, 2);
      const cursorX = tx + textW(rank, 2) + 2;
      anims.push({
        x: cx,
        draw(off, tm) {
          if (Math.floor(tm * 2) % 2 === 0) R(cursorX + off, BASE - 26, 3, 2, P.screen);
        },
      });
      for (let i = 0; i < sw - 6; i += 3) R(cx - sw / 2 + 3 + i, BASE - 23, 2, 1, P.screenDim);
      // server racks with blinking lights on both sides of the door
      for (const rx of [x + 4, x + 18, x + 46, x + 60]) {
        R(rx, BASE - 17, 9, 17, P.outline);
        R(rx + 1, BASE - 16, 7, 16, P.roadEdge);
        for (let r = 0; r < 5; r += 1) {
          R(rx + 2, BASE - 15 + r * 3, 5, 1, P.outline);
          blink(rx + 6, BASE - 15 + r * 3, r % 2 ? P.neon : P.screen, 0.7 + ((rx + r * 7) % 9) / 6);
        }
      }
      door(cx - 6, BASE - 15, 12, 15, P.night ? P.screen : P.outline, P.outline);
      R(cx - 5, BASE - 14, 10, 1, P.outline);
      // cables, a dish, and the flag
      R(x + 2, BASE - 46, 1, 2, P.outline);
      blob(x + 6, BASE - 50, 3, P.metal, P.metalDark);
      R(x + 6, BASE - 47, 1, 3, P.outline);
      flag(x + 64, BASE - 66, P.curtain, "CTF");
      const top = roofSign(cx - 4, BASE - 44, s.sign, P.screen);
      if (s.medal) trophy(cx + textW(s.sign) / 2 + 6, BASE - 54, P[s.medal]);
      return top;
    },
    university(cx, s) {
      const x = cx - 42;
      for (let i = 0; i < 3; i += 1) R(x - 4 + i * 2, BASE - 3 + i, 92 - i * 4, 1, i % 2 ? P.stoneDark : P.stone);
      R(x - 4, BASE - 4, 92, 1, P.outline);
      wall(x, BASE - 40, 84, 37, P.stone, P.stoneDark);
      R(x - 3, BASE - 44, 90, 5, P.outline);
      R(x - 2, BASE - 43, 88, 3, P.stone);
      gable(cx, BASE - 44, 92, 14, P.stone, P.stoneDark);
      if (s.sign) text(s.sign, cx - Math.floor(textW(s.sign) / 2), BASE - 53, P.outline);
      for (let i = 0; i < 7; i += 1) {
        const cxl = x + 6 + i * 12;
        R(cxl, BASE - 39, 6, 35, P.outline);
        R(cxl + 1, BASE - 39, 4, 35, P.stone);
        R(cxl + 4, BASE - 39, 1, 35, P.stoneDark);
        R(cxl - 1, BASE - 39, 8, 2, P.outline);
      }
      door(cx - 6, BASE - 20, 12, 16, P.roadEdge, P.outline);
      for (const c of [-30, -18, 18, 30]) win(cx + c - 3, BASE - 30, 6, 10);
      return BASE - 58;
    },
    club(cx, s) {
      const x = cx - 27;
      wall(x, BASE - 34, 54, 34, P.plaster, P.plasterDark);
      R(x + 8, BASE - 30, 20, 12, P.outline); // the claw banner
      R(x + 9, BASE - 29, 18, 10, P.flag);
      for (let i = 0; i < 3; i += 1) for (let r = 0; r < 8; r += 1) R(x + 12 + i * 5 + Math.floor(r / 2), BASE - 28 + r, 2, 1, P.outline);
      win(x + 34, BASE - 29, 12, 9);
      R(x - 1, BASE - 17, 56, 2, P.outline);
      for (let i = 0; i < 54; i += 1) R(x + i, BASE - 15, 1, 4 - ((i % 6) > 2 ? 1 : 0), Math.floor(i / 6) % 2 ? P.flag : P.curtain);
      door(cx - 5, BASE - 11, 10, 11);
      win(x + 6, BASE - 9, 8, 6);
      win(x + 40, BASE - 9, 8, 6);
      return roofSign(cx, BASE - 34, s.sign);
    },
    office(cx, s) {
      const x = cx - 28;
      wall(x, BASE - 60, 56, 60, P.glassDark, P.outline);
      for (let c = 0; c < 8; c += 1) {
        for (let r = 0; r < 7; r += 1) {
          const lit = P.night ? (rnd() < 0.45 ? P.light : P.glassDark) : (c + r) % 5 === 0 ? P.glassLight : P.glass;
          R(x + 2 + c * 7, BASE - 57 + r * 7, 5, 5, lit);
        }
      }
      R(x + 1, BASE - 58, 2, 40, P.night ? P.glassDark : P.glassLight);
      R(x - 2, BASE - 14, 60, 3, P.outline);
      R(x - 1, BASE - 13, 58, 1, P.concrete);
      door(cx - 7, BASE - 11, 14, 11, P.glassLight, P.glass);
      R(cx, BASE - 10, 1, 10, P.outline);
      R(x + 40, BASE - 65, 10, 5, P.outline);
      R(x + 41, BASE - 64, 8, 4, P.metal);
      return roofSign(cx - 6, BASE - 60, s.sign);
    },
    hideout(cx, s) {
      const x = cx - 29;
      wall(x, BASE - 38, 58, 38, P.concreteDark, P.outline);
      for (let i = 0; i < 4; i += 1) {
        for (let r = 0; r < 7; r += 1) R(x + i * 14 + r * 2, BASE - 45 + r, 2, 7 - r, r === 0 ? P.outline : P.brickDark);
      }
      R(cx - 12, BASE - 20, 24, 20, P.outline);
      for (let r = 0; r < 12; r += 2) R(cx - 11, BASE - 19 + r, 22, 1, P.metal), R(cx - 11, BASE - 18 + r, 22, 1, P.metalDark);
      R(cx - 11, BASE - 7, 22, 7, P.night ? P.neon : P.roadEdge);
      sign(cx, BASE - 32, s.sign, P.neon);
      R(x + 4, BASE - 20, 8, 12, P.outline);
      for (let i = 0; i < 4; i += 1) blink(x + 6 + (i % 2) * 3, BASE - 18 + i * 3, i % 2 ? P.screen : P.neon, 1.5 + i * 0.4);
      flag(x + 50, BASE - 66, P.flag, s.banner);
      return BASE - 66;
    },
    trip(cx, s) {
      // a temple behind, a palm tree, and the plane with its stairs
      const tx = cx - 30;
      for (let i = 0; i < 4; i += 1) {
        const w = 30 - i * 6;
        R(tx - w / 2, BASE - 14 - i * 11, w, 11, P.outline);
        R(tx - w / 2 + 1, BASE - 13 - i * 11, w - 2, 7, P.curtain);
        R(tx - w / 2 - 2, BASE - 15 - i * 11, w + 4, 3, P.outline);
        R(tx - w / 2 - 1, BASE - 14 - i * 11, w + 2, 1, P.gold);
      }
      R(tx - 1, BASE - 64, 2, 8, P.gold);
      for (let i = 0; i < 16; i += 1) R(cx + 38 + Math.round(Math.sin(i / 5) * 2), BASE - 16 - i * 2, 3, 2, i % 2 ? P.wood : P.woodDark);
      for (const [dx, dy] of [[-9, 2], [8, 2], [-6, -2], [6, -2], [0, -4]]) {
        for (let i = 0; i < 8; i += 1) R(cx + 39 + Math.round((dx * i) / 8), BASE - 48 + dy + Math.round((i * i) / 10), 3, 1, i > 5 ? P.leafDark : P.leaf);
      }
      const px = cx - 22;
      R(px + 4, BASE - 26, 56, 12, P.outline);
      R(px + 5, BASE - 25, 54, 10, P.cloud);
      R(px + 5, BASE - 18, 54, 3, P.cloudShade);
      R(px + 59, BASE - 23, 3, 7, P.outline);
      R(px + 58, BASE - 22, 3, 5, P.cloud);
      R(px, BASE - 38, 12, 12, P.outline);
      R(px + 1, BASE - 37, 9, 11, P.roof2);
      for (let i = 0; i < 9; i += 1) R(px + 14 + i * 5, BASE - 23, 3, 3, P.night ? P.light : P.glassDark);
      R(px + 20, BASE - 17, 24, 4, P.outline);
      R(px + 21, BASE - 16, 22, 2, P.metalDark);
      R(px + 26, BASE - 14, 8, 6, P.outline);
      R(px + 27, BASE - 13, 6, 4, P.metal);
      R(px + 6, BASE - 14, 2, 14, P.outline);
      R(px + 54, BASE - 14, 2, 14, P.outline);
      R(px + 47, BASE - 25, 5, 9, P.outline);
      R(px + 48, BASE - 24, 3, 8, P.glassDark);
      for (let i = 0; i < 8; i += 1) R(px + 47 - i * 2 + 6, BASE - 16 + i * 2, 5, 1, i % 2 ? P.metal : P.metalDark);
      return roofSign(tx, BASE - 60, s.sign) - 2;
    },
    tower(cx, s) {
      const x = cx - 25;
      wall(x, BASE - 82, 50, 82, P.glassDark, P.outline);
      wall(x + 8, BASE - 94, 34, 13, P.glassDark, P.outline);
      for (let c = 0; c < 7; c += 1) {
        for (let r = 0; r < 10; r += 1) {
          const lit = P.night ? (rnd() < 0.55 ? P.light : P.glassDark) : (r + c * 2) % 5 === 0 ? P.glassLight : P.glass;
          R(x + 3 + c * 6, BASE - 78 + r * 6, 4, 4, lit);
        }
      }
      R(cx, BASE - 106, 1, 12, P.metalDark);
      blink(cx, BASE - 107, P.neon, 1);
      R(x - 2, BASE - 14, 54, 3, P.outline);
      door(cx - 7, BASE - 11, 14, 11, P.glassLight, P.glass);
      R(cx, BASE - 10, 1, 10, P.outline);
      sign(cx, BASE - 24, s.sign);
      return BASE - 108;
    },
    castle(cx, s) {
      const x = cx - 38;
      const towerTop = (tx, y, w) => {
        for (let i = 0; i < w; i += 4) R(tx + i, y - 4, 3, 4, P.outline), R(tx + i + 1, y - 3, 1, 3, P.stone);
      };
      wall(x + 8, BASE - 30, 60, 30, P.stone, P.stoneDark);
      towerTop(x + 8, BASE - 30, 60);
      for (const tx of [x, x + 62]) {
        wall(tx, BASE - 46, 14, 46, P.stone, P.stoneDark);
        towerTop(tx, BASE - 46, 14);
        R(tx + 6, BASE - 38, 2, 6, P.outline);
        R(tx + 6, BASE - 24, 2, 6, P.outline);
      }
      wall(cx - 12, BASE - 42, 24, 42, P.stone, P.stoneDark);
      towerTop(cx - 12, BASE - 42, 24);
      R(cx - 7, BASE - 16, 14, 16, P.outline);
      R(cx - 6, BASE - 15, 12, 15, P.night ? P.light : P.roadEdge);
      for (let i = 0; i < 12; i += 3) R(cx - 6 + i, BASE - 15, 1, 15, P.metalDark);
      for (let i = 0; i < 15; i += 3) R(cx - 6, BASE - 15 + i, 12, 1, P.metalDark);
      R(cx - 5, BASE - 36, 10, 11, P.outline); // the shield
      R(cx - 4, BASE - 35, 8, 8, P.roof2);
      R(cx - 3, BASE - 27, 6, 1, P.roof2);
      R(cx - 1, BASE - 34, 2, 6, P.flag);
      R(cx - 3, BASE - 32, 6, 2, P.flag);
      flag(x + 6, BASE - 68, P.roof2);
      flag(x + 68, BASE - 68, P.roof2);
      sign(cx, BASE - 24 - 1, s.sign);
      return BASE - 68;
    },
    lab(cx, s) {
      const x = cx - 29;
      blob(cx - 8, BASE - 38, 10, P.metal, P.metalDark);
      R(cx - 9, BASE - 48, 2, 8, P.outline);
      wall(x, BASE - 38, 58, 38, P.stone, P.stoneDark);
      for (const c of [0, 1, 2, 4]) {
        R(x + 4 + c * 11, BASE - 32, 9, 8, P.outline);
        R(x + 5 + c * 11, BASE - 31, 7, 6, P.roadEdge);
        for (let r = 0; r < 3; r += 1) R(x + 6 + c * 11, BASE - 30 + r * 2, 2 + ((c + r) * 3) % 5, 1, P.screen);
      }
      door(cx - 5, BASE - 13, 10, 13, P.glassLight, P.glass);
      // the robot, my AI friend
      const rx = cx + 14;
      R(rx, BASE - 14, 9, 9, P.outline);
      R(rx + 1, BASE - 13, 7, 7, P.metal);
      R(rx + 2, BASE - 11, 5, 3, P.outline);
      blink(rx + 3, BASE - 10, P.screen, 0.6);
      blink(rx + 5, BASE - 10, P.screen, 0.6);
      R(rx + 4, BASE - 17, 1, 3, P.outline);
      R(rx + 3, BASE - 18, 3, 1, P.neon);
      R(rx + 1, BASE - 5, 7, 4, P.outline);
      R(rx + 2, BASE - 4, 5, 2, P.metalDark);
      R(rx + 1, BASE - 1, 2, 1, P.outline);
      R(rx + 6, BASE - 1, 2, 1, P.outline);
      return roofSign(cx + 12, BASE - 38, s.sign);
    },
    stage(cx) {
      const x = cx - 37;
      R(x, BASE - 46, 74, 38, P.outline);
      for (let i = 1; i < 73; i += 1) R(x + i, BASE - 45, 1, 37, i % 5 === 0 ? P.curtainDark : P.curtain);
      R(x + 1, BASE - 45, 72, 4, P.curtainDark);
      for (let i = 1; i < 73; i += 6) R(x + i, BASE - 41, 5, 2, P.curtainDark);
      sign(cx, BASE - 40, "CLASS OF 2026");
      R(x - 2, BASE - 9, 78, 9, P.outline);
      R(x - 1, BASE - 8, 76, 7, P.wood);
      R(x - 1, BASE - 8, 76, 1, P.plaster);
      for (let i = 4; i < 76; i += 12) R(x + i, BASE - 7, 1, 6, P.woodDark);
      R(cx + 18, BASE - 22, 10, 13, P.outline);
      R(cx + 19, BASE - 21, 8, 12, P.woodDark);
      // caps in the air
      for (let i = 0; i < 4; i += 1) {
        const capX = cx - 26 + i * 14;
        anims.push({
          x: capX,
          draw(off, t) {
            const y = BASE - 54 - Math.round(Math.abs(Math.sin(t * 1.6 + i * 1.3)) * 9);
            R(capX + off - 3, y, 7, 2, P.outline);
            R(capX + off - 1, y + 2, 3, 2, P.outline);
            R(capX + off + 3, y + 1, 1, 3, P.flag);
          },
        });
      }
      return BASE - 66;
    },
    home(cx, s) {
      const x = cx - 24;
      wall(x, BASE - 30, 48, 30, P.flag, P.flagDark);
      for (let i = 0; i < 3; i += 1) for (let r = 0; r < 12; r += 1) R(x + 26 + i * 5 + Math.floor(r / 3), BASE - 27 + r, 2, 1, P.outline);
      gable(cx, BASE - 29, 58, 18, P.roadEdge, P.outline);
      door(x + 6, BASE - 15, 10, 15);
      win(x + 20, BASE - 14, 8, 8);
      R(x + 54, BASE - 10, 5, 4, P.outline); // the mailbox
      R(x + 55, BASE - 9, 3, 2, P.curtain);
      R(x + 56, BASE - 6, 1, 6, P.woodDark);
      return roofSign(cx, BASE - 47, s.sign);
    },
  };

  // ---- the layers ----
  function build() {
    seed = 7;
    anims = [];
    tops = [];

    // the sky (a fixed backdrop) and its clouds
    const skyW = 900;
    [sky, g] = layer(skyW);
    const bands = [[0, P.skyTop], [34, P.skyMid], [70, P.skyLow]];
    R(0, 0, skyW, H, P.skyLow);
    bands.forEach(([y, c], i) => {
      R(0, y, skyW, (bands[i + 1]?.[0] ?? H) - y, c);
      // soften the edge between two bands with a few rows of checkered pixels
      if (i) {
        for (let xx = 0; xx < skyW; xx += 2) {
          R(xx, y - 1, 1, 1, c);
          if (xx % 4 === 0) R(xx + 1, y - 2, 1, 1, c);
        }
      }
    });
    if (P.night) {
      for (let i = 0; i < 90; i += 1) {
        const sx = Math.floor(rnd() * skyW);
        const sy = Math.floor(rnd() * 76);
        R(sx, sy, 1, 1, P.star);
        if (i % 9 === 0) R(sx - 1, sy, 3, 1, P.star), R(sx, sy - 1, 1, 3, P.star);
      }
    }
    clouds = [];
    for (let i = 0; i < 6; i += 1) {
      const [c, cg] = layer(40, 16);
      g = cg;
      const w = 20 + Math.floor(rnd() * 16);
      for (let b = 0; b < 3; b += 1) blob(8 + b * ((w - 12) / 2), 9 - (b === 1 ? 2 : 0), 4 + (b === 1 ? 2 : 0), P.cloud, P.cloudShade, P.cloudShade);
      clouds.push({ c, x: rnd() * 600, y: 6 + Math.floor(rnd() * 40), v: 1 + rnd() * 2 });
    }

    // far away: hills and a city skyline, moving slower than the road
    const farW = Math.ceil(W * 0.45) + skyW;
    [far, g] = layer(farW);
    for (let xx = 0; xx < farW; xx += 1) {
      const h1 = 28 + Math.round(Math.sin(xx / 37) * 9 + Math.sin(xx / 13) * 3);
      R(xx, BASE - h1, 1, h1, P.far2);
    }
    for (let xx = 0; xx < farW; ) {
      const w = 8 + Math.floor(rnd() * 14);
      const h = 10 + Math.floor(rnd() * 30);
      R(xx, BASE - h, w, h, P.city);
      if (P.night) for (let i = 0; i < 4; i += 1) R(xx + 2 + Math.floor(rnd() * (w - 4)), BASE - h + 3 + Math.floor(rnd() * (h - 6)), 1, 1, P.light);
      xx += w + Math.floor(rnd() * 10);
    }
    for (let xx = 0; xx < farW; xx += 1) {
      const h2 = 14 + Math.round(Math.sin(xx / 23 + 1) * 5 + Math.sin(xx / 7) * 2);
      R(xx, BASE - h2, 1, h2, P.far);
    }

    // the road, the grass in front, trees and lamps between the places
    [world, g] = layer(W);
    R(0, BASE, W, 3, P.walk);
    R(0, BASE + 2, W, 1, P.walkDark);
    R(0, BASE + 3, W, 12, P.road);
    R(0, BASE + 3, W, 1, P.roadEdge);
    R(0, BASE + 14, W, 1, P.roadEdge);
    for (let xx = 4; xx < W; xx += 16) R(xx, BASE + 8, 8, 1, P.roadLine);
    R(0, BASE + 15, W, H - BASE - 15, P.grass);
    R(0, BASE + 15, W, 1, P.grassDark);
    for (let i = 0; i < W / 5; i += 1) {
      const gx = Math.floor(rnd() * W);
      const gy = BASE + 18 + Math.floor(rnd() * (H - BASE - 20));
      if (rnd() < 0.15) R(gx, gy, 1, 1, P.flower);
      else R(gx, gy, 1, 2, P.grassDark), R(gx + 1, gy - 1, 1, 1, P.grassDark);
    }
    for (let i = -1; i < stops.length; i += 1) {
      const gx = i < 0 ? EDGE - GAP / 2 : X(i) + GAP / 2;
      if (gx > W - 10) continue;
      if (i % 2) {
        R(gx, BASE - 26, 1, 26, P.metalDark);
        R(gx - 2, BASE - 28, 5, 2, P.outline);
        R(gx - 1, BASE - 26, 3, 1, P.night ? P.light : P.metal);
        if (P.night) for (let r = 1; r < 6; r += 1) for (let c = -r; c <= r; c += 1) if ((c + r) % 4 === 0) R(gx + c, BASE - 25 + r * 3, 1, 1, P.light);
      } else {
        R(gx - 1, BASE - 10, 3, 10, P.woodDark);
        blob(gx, BASE - 17, 7, P.leaf, P.leafDark);
      }
    }
    // the year signs in the grass
    stops.forEach((s, i) => {
      if (i && stops[i - 1].year === s.year) return;
      const label = String(s.year).toUpperCase();
      const gx = i ? X(i) - GAP / 2 : X(0) - 58;
      const w = textW(label, 2) + 8;
      R(gx - w / 2, BASE + 17, w, 14, P.outline);
      R(gx - w / 2 + 1, BASE + 18, w - 2, 12, P.wood);
      R(gx - w / 2 + 1, BASE + 29, w - 2, 1, P.woodDark);
      text(label, gx - w / 2 + 4, BASE + 20, P.light, 2);
      R(gx - 1, BASE + 31, 2, H - BASE - 31, P.outline);
    });
    // the places, then their pointers
    stops.forEach((s, i) => {
      const fn = ART[s.art] || ART.home;
      tops[i] = fn(X(i), s);
    });
  }

  function layer(w, h = H) {
    const c = document.createElement("canvas");
    c.width = w;
    c.height = h;
    return [c, c.getContext("2d")];
  }

  // Every look, in four frames (standing, two strides, a blink), each
  // drawn facing right and mirrored for walking left.
  function makeWalker() {
    const out = {};
    const sprite = (rows, patches) => {
      const grid = rows.map((r) => [...r.padEnd(16, ".").slice(0, 16)]);
      for (const [px, py, patch] of patches) {
        patch.forEach((row, y) => [...row].forEach((ch, x) => {
          if (ch !== "." && grid[py + y]) grid[py + y][px + x] = ch;
        }));
      }
      const h = grid.length;
      const [c, cg] = layer(16, h);
      grid.forEach((row, y) => row.forEach((ch, x) => {
        if (ch === ".") return;
        cg.fillStyle = P[INK[ch]];
        cg.fillRect(x, y, 1, 1);
      }));
      const [m, mg] = layer(16, h);
      mg.translate(16, 0);
      mg.scale(-1, 1);
      mg.drawImage(c, 0, 0);
      return [c, m];
    };
    const swap = (rows) => rows.map((r) => r.replace(/[pPuU]/g, (ch) => ({ p: "P", P: "p", u: "U", U: "u" })[ch]));
    for (const [name, look] of Object.entries(LOOKS)) {
      const [stand, stride] = look.legs;
      out[name] = [
        sprite([...look.body, ...stand], look.patches),
        sprite([...look.body, ...stride], look.patches),
        sprite([...look.body, ...swap(stride)], look.patches),
        sprite([...look.body.map((r) => r.replace("e", "S")), ...stand], look.patches),
      ];
    }
    return out;
  }

  // ---- one frame ----
  function draw(now = performance.now()) {
    const t = calm.matches ? 0 : (now - t0) / 1000;
    const c = Math.round(cam);
    g = ctx;
    ctx.drawImage(sky, Math.round(c * 0.08) % 300, 0, viewW, H, 0, 0, viewW, H);
    blobSun(viewW - 34, 20);
    for (const cl of clouds) {
      const span = viewW + 50;
      const cx = (((cl.x - c * 0.2 + t * cl.v) % span) + span) % span - 45;
      ctx.drawImage(cl.c, Math.round(cx), cl.y);
    }
    ctx.drawImage(far, Math.round(c * 0.45), 0, viewW, H, 0, 0, viewW, H);
    ctx.drawImage(world, c, 0, viewW, H, 0, 0, viewW, H);
    for (const a of anims) if (a.x > c - 40 && a.x < c + viewW + 40) a.draw(-c, t);

    // the pointer over the place I am at
    if (!walking) {
      const bob = Math.round(Math.sin(t * 4) * 1.5);
      const px = X(cur) - c - 3;
      const py = tops[cur] - 9 + bob;
      ARROW.forEach((row, y) => [...row].forEach((ch, xx) => ch !== "." && R(px + xx, py + y, 1, 1, ch === "o" ? P.outline : P.flag)));
    }

    // me
    const blinkNow = !walking && t % 4 > 3.85;
    const f = walking ? [1, 0, 2, 0][Math.floor(Math.abs(walked) / 5) % 4] : blinkNow ? 3 : 0;
    const wx = Math.round(x) - c - 8;
    R(wx + 3, FEET + 1, 11, 1, P.roadEdge);
    const img = walker[lookAt(x)][f][dir > 0 ? 0 : 1];
    const top = FEET - img.height + 1;
    ctx.drawImage(img, wx, top);

    // the speech bubble: the name of the place I am at, and "click me"
    // under it until the first click
    if (!walking) {
      const lines = wrap(stops[cur].title.toUpperCase(), Math.min(26, Math.floor((viewW - 12) / 4)));
      if (hint) lines.push(BUBBLE);
      const bw = Math.max(...lines.map((l) => textW(l))) + 8;
      const bh = lines.length * 7 + 4;
      const head = wx + 8;
      const bx = Math.max(2, Math.min(viewW - bw - 2, head - Math.round(bw / 2)));
      const by = top - bh - 6 + (calm.matches ? 0 : Math.round(Math.sin(t * 3)));
      R(bx + 1, by, bw - 2, bh, P.outline);
      R(bx, by + 1, bw, bh - 2, P.outline);
      R(bx + 1, by + 1, bw - 2, bh - 2, P.shoe);
      R(head - 2, by + bh - 1, 4, 1, P.shoe);
      R(head - 3, by + bh - 1, 1, 2, P.outline);
      R(head + 2, by + bh - 1, 1, 1, P.outline);
      R(head - 2, by + bh, 3, 1, P.shoe);
      R(head + 1, by + bh, 1, 1, P.outline);
      R(head - 2, by + bh + 1, 3, 1, P.outline);
      lines.forEach((l, n) => text(l, bx + 4, by + 3 + n * 7, hint && n === lines.length - 1 ? P.curtain : P.outline));
    }
  }

  // Splits a title into lines of at most max letters, at spaces.
  function wrap(s, max) {
    const out = [""];
    for (const word of s.split(" ")) {
      const line = out[out.length - 1];
      if (line && (line + " " + word).length > max) out.push(word);
      else out[out.length - 1] = line ? `${line} ${word}` : word;
    }
    return out;
  }

  function blobSun(sx, sy) {
    if (P.night) {
      blob(sx, sy, 6, P.sun, P.sun, P.skyMid);
      blob(sx + 3, sy - 2, 5, P.skyTop, P.skyTop, P.skyTop);
    } else {
      blob(sx, sy, 7, P.sun, P.sun, P.flag);
    }
  }

  // ---- moving ----
  const camFor = (px) => Math.max(0, Math.min(W - viewW, px - viewW / 2));

  function tick(now) {
    // The first frame's timestamp can be a little earlier than the moment the
    // walk started, so the time step is never allowed to go below zero.
    const dt = Math.max(0, Math.min(0.05, (now - last) / 1000));
    last = now;
    if (walking) {
      const d = X(cur) - x;
      const move = speed * dt;
      if (Math.abs(d) <= move) {
        x = X(cur);
        walking = false;
        arrived();
      } else {
        x += Math.sign(d) * move;
        walked += move;
      }
    }
    const want = camFor(x);
    cam += (want - cam) * Math.min(1, dt * 7);
    if (Math.abs(want - cam) < 0.4) cam = want;
    draw(now);
    if (walking || cam !== want) raf = requestAnimationFrame(tick);
    else {
      raf = 0;
      idle();
    }
  }

  function run() {
    clearTimeout(timer);
    if (!raf) {
      last = performance.now();
      raf = requestAnimationFrame(tick);
    }
  }

  function idle() {
    clearTimeout(timer);
    if (calm.matches || !seen || document.hidden || raf) return;
    timer = setTimeout(() => {
      draw();
      idle();
    }, 125);
  }

  function go(i) {
    hint = false;
    i = Math.max(0, Math.min(stops.length - 1, i));
    cur = i;
    show(i);
    if (calm.matches) {
      x = X(i);
      cam = camFor(x);
      draw();
      arrived();
      return;
    }
    const d = X(i) - x;
    if (!d) {
      draw();
      arrived();
      return;
    }
    dir = Math.sign(d);
    speed = Math.max(95, Math.abs(d) / 1.5);
    walking = true;
    run();
  }

  function show(i) {
    card.innerHTML = `<p class="journey__count">${i + 1} of ${stops.length}</p>${items[i].innerHTML}`;
    dots.forEach((d, n) => d.setAttribute("aria-current", n === i ? "step" : "false"));
    where.textContent = `${i + 1} of ${stops.length} · ${stops[i].year === "now" ? "Now" : stops[i].year}`;
  }

  // ---- sound (off until the reader turns it on; remembered) ----
  const soundBtn = box.querySelector("[data-sound]");
  let sound = null;
  let soundOn = false;
  try {
    soundOn = localStorage.getItem("sound") === "on";
  } catch {}

  async function getSound() {
    if (!sound) {
      const { create } = await import("./journey-sound.js");
      sound = create(JSON.parse(box.dataset.sounds));
      sound.hide(!seen || document.hidden);
    }
    return sound;
  }

  function setSound(on) {
    soundOn = on;
    soundBtn.setAttribute("aria-pressed", String(on));
    try {
      localStorage.setItem("sound", on ? "on" : "off");
    } catch {}
    if (on) getSound().then((s) => s.on());
    else if (sound) sound.off();
  }

  function arrived() {
    // the fanfare: CTFs, joining PwnSec and the graduation (fanfare in journey.yml)
    if (soundOn && sound && stops[cur].fanfare) sound.milestone();
  }

  soundBtn.setAttribute("aria-pressed", String(soundOn));
  soundBtn.addEventListener("click", () => setSound(!soundOn));
  // Sound saved as on: browsers only allow it after the reader's first
  // click or key on the map.
  if (soundOn) {
    const unlock = (e) => {
      if (e.target.closest("[data-sound]")) return;
      box.removeEventListener("pointerdown", unlock);
      box.removeEventListener("keydown", unlock);
      getSound().then((s) => s.on());
    };
    box.addEventListener("pointerdown", unlock);
    box.addEventListener("keydown", unlock);
  }
  const hideSound = () => sound && sound.hide(!seen || document.hidden);

  // ---- size, colors and events ----
  function resize() {
    const dpr = window.devicePixelRatio || 1;
    const cssW = frame.clientWidth;
    const zoom = cssW >= 620 ? 3 : 2;
    const k = Math.max(1, Math.round(zoom * dpr));
    viewW = Math.min(W, Math.floor((cssW * dpr) / k));
    canvas.width = viewW;
    canvas.height = H;
    canvas.style.width = `${(viewW * k) / dpr}px`;
    canvas.style.height = `${(H * k) / dpr}px`;
    ctx.imageSmoothingEnabled = false;
    cam = camFor(x);
    draw();
  }

  function paint() {
    const dark = getComputedStyle(document.documentElement).colorScheme.includes("dark");
    P = {};
    for (const [k, v] of Object.entries({ ...data.palette.sprite, ...data.palette[dark ? "night" : "day"] })) P[camel(k)] = v;
    P.night = dark;
    walker = makeWalker();
    build();
    draw();
  }

  paint();
  resize();
  show(0);
  idle();

  new ResizeObserver(resize).observe(frame);
  new MutationObserver(paint).observe(document.documentElement, { attributes: true, attributeFilter: ["data-mode"] });
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", paint);
  new IntersectionObserver(([e]) => {
    seen = e.isIntersecting;
    idle();
    hideSound();
  }).observe(frame);
  document.addEventListener("visibilitychange", () => {
    idle();
    hideSound();
  });
  calm.addEventListener("change", () => {
    draw();
    idle();
  });

  box.querySelectorAll("[data-step]").forEach((b) => b.addEventListener("click", () => go(cur + Number(b.dataset.step))));
  dots.forEach((b) => b.addEventListener("click", () => go(Number(b.dataset.go))));
  frame.addEventListener("keydown", (e) => {
    const to = { ArrowRight: cur + 1, ArrowLeft: cur - 1, Home: 0, End: stops.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    go(to);
  });
  canvas.addEventListener("click", (e) => {
    const r = canvas.getBoundingClientRect();
    const wx = Math.round(cam) + ((e.clientX - r.left) / r.width) * viewW;
    const wy = ((e.clientY - r.top) / r.height) * H;
    // a click on me (or my speech bubble) walks to the next place
    if (!walking && Math.abs(wx - x) <= 12 && wy > FEET - 44 && wy < FEET + 3) {
      go(cur < stops.length - 1 ? cur + 1 : 0);
      return;
    }
    let best = 0;
    stops.forEach((_, i) => {
      if (Math.abs(X(i) - wx) < Math.abs(X(best) - wx)) best = i;
    });
    if (Math.abs(X(best) - wx) < GAP / 2) go(best);
  });
}

function camel(k) {
  return k.replace(/-(\w)/g, (_, c) => c.toUpperCase());
}
