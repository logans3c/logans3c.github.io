// The living hero panel (_sass/logan/_snow.scss and _slash.scss):
//   - the breath of cold air drifts in all year;
//   - snow falls only in the cold winter months, December to February, by
//     the reader's own calendar;
//   - every few seconds a claw swipe slashes the yellow cover and heals.
// Everything starts after the page has loaded (so it never slows the first
// paint) and stops while the panel is off screen or the tab is hidden.
// With reduced motion none of it runs.

import { canvas, swipe } from "./slash.js";

const hero = document.querySelector(".hero");
const panel = hero?.querySelector(".hero__panel");
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

if (hero && panel && !calm) {
  if ([11, 0, 1].includes(new Date().getMonth())) hero.classList.add("is-winter");

  const r = (a, b) => a + Math.random() * (b - a);
  let seen = true;
  let timer = 0;
  let svg = null;
  const still = () => !seen || document.hidden;

  // A thrown claw: it flies across the whole cover from one edge to the
  // opposite one (top to bottom, side to side or corner to corner, either
  // way round), cutting as it goes, then the cut heals.
  const slash = () => {
    if (!svg) svg = canvas(panel, "hero__swipes");
    const W = panel.clientWidth;
    const H = panel.clientHeight;
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
    const s = Math.min(W, H);
    const kind = Math.random();
    let a;
    let b;
    if (kind < 0.4) {
      a = [W * r(0.05, 0.95), 0];                    // top to bottom
      b = [W * r(0.05, 0.95), H];
    } else if (kind < 0.75) {
      a = [0, H * r(0.1, 0.9)];                      // side to side
      b = [W, H * r(0.1, 0.9)];
    } else {
      a = [W * r(0, 0.2), H * r(0, 0.2)];            // corner to corner
      b = [W * r(0.8, 1), H * r(0.8, 1)];
      if (Math.random() < 0.5) [a[1], b[1]] = [H - a[1], H - b[1]];
    }
    if (Math.random() < 0.5) [a, b] = [b, a];       // and either way round
    const g = swipe(svg, {
      cx: (a[0] + b[0]) / 2,
      cy: (a[1] + b[1]) / 2,
      angle: (Math.atan2(b[1] - a[1], b[0] - a[0]) * 180) / Math.PI,
      length: Math.hypot(b[0] - a[0], b[1] - a[1]) + 120,   // past both edges
      gap: s * 0.05,
      width: s * 0.019,
      outer: 0.97,
    });
    setTimeout(() => g.classList.add("is-healing"), 1700);
    setTimeout(() => g.remove(), 2600);
  };
  const plan = (ms) => {
    clearTimeout(timer);
    if (!still()) timer = setTimeout(() => {
      slash();
      plan(r(7000, 12000));
    }, ms);
  };

  const update = () => {
    hero.classList.toggle("is-still", still());
    if (still()) clearTimeout(timer);
    else if (hero.classList.contains("is-live")) plan(r(2500, 5000));
  };
  const start = () =>
    setTimeout(() => {
      hero.classList.add("is-live");
      update();
    }, 150);
  if (document.readyState === "complete") start();
  else addEventListener("load", start, { once: true });

  new IntersectionObserver(([entry]) => {
    seen = entry.isIntersecting;
    update();
  }).observe(hero);
  document.addEventListener("visibilitychange", update);
}
