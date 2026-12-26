// Brings the mascots to life. Each mascot is an inline SVG (data-mascot) with
// a skeleton of nested joints (data-joint) drawn by tools/draw-mascots.py.
//
//   mascot/rig.js      the engine: poses, faces, props, and the director
//                      that plays routines (the format is described there)
//   mascot/moves.js    moves every mascot can do
//   mascot/<name>.js   one file per character: his own moves and routines
//
// This file only starts them: it loads the character files for the mascots
// on the page, starts each one while it is on screen, and makes the eyes
// follow the pointer. Everything uses the Web Animations API on transform
// and opacity only, and nothing runs with "reduce motion".

import { Mascot, rand } from "./mascot/rig.js";
import { moves } from "./mascot/moves.js";

Object.assign(Mascot.prototype, moves);

const reduced = matchMedia("(prefers-reduced-motion: reduce)");
const svgs = [...document.querySelectorAll("svg[data-mascot]")];
const casts = await Promise.all(svgs.map((svg) => import(`./mascot/${svg.dataset.mascot}.js`)));
const mascots = svgs.map((svg, i) => {
  const m = new Mascot(svg, casts[i].default);
  svg.mascot = m; // lets tools/check-mascots.mjs play moves and routines on demand
  return m;
});

if (mascots.length) {
  const visible = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      const m = entry.target.mascot;
      m.visible = entry.isIntersecting;
      if (m.visible && !reduced.matches) m.start();
      else m.stop();
    }
  }, { threshold: 0.15 });
  for (const m of mascots) {
    visible.observe(m.svg);
    m.svg.addEventListener("click", () => m.poke());
  }

  // Eyes follow the pointer. On touch screens they look around now and then.
  let frame = 0;
  addEventListener("pointermove", (e) => {
    if (e.pointerType === "touch") return;
    cancelAnimationFrame(frame);
    frame = requestAnimationFrame(() => mascots.forEach((m) => m.alive && m.look(e.clientX, e.clientY)));
  }, { passive: true });
  if (matchMedia("(hover: none)").matches) {
    setInterval(() => mascots.forEach((m) => m.alive && m.look(rand(0, innerWidth), rand(0, innerHeight))), 2600);
  }

  reduced.addEventListener("change", () => mascots.forEach((m) => (reduced.matches ? m.stop() : m.visible && m.start())));
}
