// Scratch and heal on the post cards: swipe the mouse across a card and
// three thin claw scratches cut into it, pointing the way the mouse went,
// a little uneven like real scratches, each with a small shadow under it.
// They heal a moment later. A few small SVG shapes animated by the browser
// (_sass/logan/_scratch.scss), nothing drawn frame by frame. Only with a
// mouse, never with reduced motion.

const calm = matchMedia("(prefers-reduced-motion: reduce)");
const mouse = matchMedia("(hover: hover) and (pointer: fine)");
const SVG = "http://www.w3.org/2000/svg";
const SPEED = 0.55;    // px per ms: slower moves do not scratch
const PAUSE = 280;     // ms between two scratches on one card
const MAX = 3;         // scratches on a card at once
const rnd = (a, b) => a + Math.random() * (b - a);

// One claw: a thin shape, pointed at both ends, wavering a little.
const claw = (x0, y0, dir, side, length, width) => {
  const left = [];
  const right = [];
  const steps = 6;
  for (let i = 0; i <= steps; i += 1) {
    const t = i / steps;
    const w = (width / 2) * Math.pow(Math.sin(Math.PI * t), 0.7);
    const j = i === 0 || i === steps ? 0 : rnd(-1.1, 1.1);
    const x = x0 + dir[0] * length * t + side[0] * j;
    const y = y0 + dir[1] * length * t + side[1] * j;
    left.push(`${(x + side[0] * w).toFixed(1)} ${(y + side[1] * w).toFixed(1)}`);
    right.unshift(`${(x - side[0] * w).toFixed(1)} ${(y - side[1] * w).toFixed(1)}`);
  }
  return `M${left.join("L")}L${right.join("L")}Z`;
};

for (const card of document.querySelectorAll(".card")) {
  let svg = null;
  let last = null;
  let stamp = 0;

  const scratch = (x, y, dir) => {
    const box = card.getBoundingClientRect();
    if (!svg) {
      svg = document.createElementNS(SVG, "svg");
      svg.setAttribute("class", "scratches");
      svg.setAttribute("aria-hidden", "true");
      card.append(svg);
    }
    svg.setAttribute("viewBox", `0 0 ${box.width} ${box.height}`);
    const side = [-dir[1], dir[0]];
    const length = rnd(80, 115);
    // The scratch ends just behind the cursor, where the claws are.
    const sx = x - dir[0] * length * 0.85;
    const sy = y - dir[1] * length * 0.85;
    const g = document.createElementNS(SVG, "g");
    g.setAttribute("class", "scratch");
    const origin = `${dir[0] >= 0 ? "left" : "right"} ${dir[1] >= 0 ? "top" : "bottom"}`;
    [-1, 0, 1].forEach((i, n) => {
      const len = length * (i ? 0.84 : 1);
      const x0 = sx + side[0] * i * 9 + dir[0] * (length - len) * 0.5;
      const y0 = sy + side[1] * i * 9 + dir[1] * (length - len) * 0.5;
      const d = claw(x0, y0, dir, side, len, i ? 3 : 3.8);
      for (const kind of ["scratch__shadow", "scratch__cut"]) {
        const p = document.createElementNS(SVG, "path");
        p.setAttribute("class", kind);
        p.setAttribute("d", d);
        p.style.transformOrigin = origin;
        p.style.animationDelay = `${n * 22}ms`;
        g.append(p);
      }
    });
    svg.append(g);
    const marks = svg.querySelectorAll(".scratch");
    if (marks.length > MAX) marks[0].remove();
    setTimeout(() => g.classList.add("is-healing"), 750);
    setTimeout(() => g.remove(), 1500);
  };

  card.addEventListener("pointermove", (e) => {
    if (e.pointerType !== "mouse" || !mouse.matches || calm.matches) return;
    const box = card.getBoundingClientRect();
    const now = { x: e.clientX - box.left, y: e.clientY - box.top, t: e.timeStamp };
    if (last && now.t > last.t) {
      const dx = now.x - last.x;
      const dy = now.y - last.y;
      const dist = Math.hypot(dx, dy);
      if (dist / (now.t - last.t) > SPEED && now.t - stamp > PAUSE && dist > 4) {
        stamp = now.t;
        scratch(now.x, now.y, [dx / dist, dy / dist]);
      }
    }
    last = now;
  });
  card.addEventListener("pointerleave", () => (last = null));
}
