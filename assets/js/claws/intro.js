// The opening of a visit: the first page starts under black ink (the
// .claw-veil, shown from the first paint by the little script in the page
// head), and the claws cut the site out of it. Three swipes hit one after
// another, each with a jolt of the screen; through every cut the page shows,
// with the shadow of the torn edge on it and a lit steel rim along the cut.
// Then the shredded ink flies off towards the reader. About two seconds,
// once per visit, never with reduced motion, and it never takes clicks. If
// this script does not run, the ink fades away on its own
// (_sass/logan/_slash.scss), so the page can never stay hidden.

import { swipe } from "./slash.js";

const SVG = "http://www.w3.org/2000/svg";
const root = document.documentElement;
const veil = document.querySelector(".claw-veil");

const make = (name, attrs = {}, parent) => {
  const e = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  parent?.append(e);
  return e;
};

if (veil && root.classList.contains("intro")) {
  try {
    sessionStorage.setItem("clawed", "1");
  } catch {
    // No storage: it simply plays again on the next page.
  }
  const W = innerWidth;
  const H = innerHeight;
  const unit = Math.max(0.55, Math.min(1.5, Math.min(W, H) / 800));
  const diag = Math.hypot(W, H);
  const r = (a, b) => a + Math.random() * (b - a);
  const swipes = [
    { at: 150, cx: W * r(0.38, 0.46), cy: H * r(0.36, 0.44), angle: r(110, 120), length: diag * 0.78, gap: 66 * unit, width: 26 * unit },
    { at: 560, cx: W * r(0.56, 0.64), cy: H * r(0.5, 0.58), angle: r(55, 65), length: diag * 0.66, gap: 58 * unit, width: 22 * unit },
    { at: 930, cx: W * r(0.4, 0.5), cy: H * r(0.7, 0.78), angle: r(160, 170), length: diag * 0.52, gap: 50 * unit, width: 18 * unit },
  ];

  // Layers, bottom to top: the shadow of the torn edges, the ink with the
  // cuts punched out, the steel rims. The cuts are the same shapes in every
  // layer, growing together.
  const svg = make("svg", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none" });
  const defs = make("defs", {}, svg);
  // The ink is printed: halftone dots, so every cut reads clearly against it.
  const dots = make("pattern", { id: "claw-veil-dots", width: 9, height: 9, patternUnits: "userSpaceOnUse" }, defs);
  make("rect", { class: "claw-veil__paper", width: 9, height: 9 }, dots);
  make("circle", { class: "claw-veil__dot", cx: 4.5, cy: 4.5, r: 1.4 }, dots);
  const hole = (id, shift) => {
    const mask = make("mask", { id, maskUnits: "userSpaceOnUse", x: 0, y: 0, width: W, height: H }, defs);
    make("rect", { width: W, height: H, fill: "white" }, mask);
    const g = make("g", { class: "claw-veil__holes", transform: `translate(${shift} ${shift * 1.2})` }, mask);
    return g;
  };
  const shadowHoles = hole("claw-veil-shadow", 7 * unit);
  const inkHoles = hole("claw-veil-ink", 0);
  make("rect", { class: "claw-veil__shadow", width: W, height: H, mask: "url(#claw-veil-shadow)" }, svg);
  make("rect", { class: "claw-veil__ink", width: W, height: H, fill: "url(#claw-veil-dots)", mask: "url(#claw-veil-ink)" }, svg);
  const rims = make("g", { class: "claw-veil__rims" }, svg);
  for (const s of swipes) {
    const opts = { ...s, delay: s.at };
    for (const layer of [shadowHoles, inkHoles, rims]) swipe(layer, opts);
  }
  veil.append(svg);
  veil.classList.add("is-cutting");

  // A jolt at each impact, then the ink flies off towards the reader.
  for (const s of swipes) {
    veil.animate(
      [{ transform: "none" }, { transform: `translate(${-7 * unit}px, ${5 * unit}px)` }, { transform: `translate(${5 * unit}px, ${-4 * unit}px)` }, { transform: "none" }],
      { duration: 170, delay: s.at + 60, easing: "ease-out" },
    );
  }
  const away = veil.animate([{ opacity: 1, transform: "scale(1)" }, { opacity: 0, transform: "scale(1.14)" }], {
    duration: 620,
    delay: 1350,
    easing: "cubic-bezier(0.5, 0, 0.75, 0)",
    fill: "forwards",
  });
  const done = () => {
    veil.remove();
    root.classList.remove("intro");
  };
  away.finished.then(done, done);
}
