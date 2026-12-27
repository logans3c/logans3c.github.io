// Draws one claw swipe into an SVG: three curved blades side by side, each a
// thin shape pointed at both ends. Used by the opening scratches (intro.js)
// and the swipes on the hero panel (hero.js); the look and the motion are in
// _sass/logan/_slash.scss (each blade grows from where the claw went in).

const SVG = "http://www.w3.org/2000/svg";

// cx, cy: middle of the swipe; angle: the direction the claw moves, in
// degrees (90 is straight down); length of the blades; gap between them;
// width of a blade at its middle; delay before it starts, in ms; outer:
// length of the outer blades against the middle one.
export function swipe(svg, { cx, cy, angle, length, gap, width, delay = 0, blades = 3, outer = 0.86 }) {
  const a = (angle * Math.PI) / 180;
  const dir = [Math.cos(a), Math.sin(a)];
  const side = [-dir[1], dir[0]];
  const bend = length * 0.06;                  // blades curve a little, like a real swipe
  const g = document.createElementNS(SVG, "g");
  g.setAttribute("class", "slash");
  for (let i = 0; i < blades; i += 1) {
    const off = (i - (blades - 1) / 2) * gap;
    const len = length * (i === (blades - 1) / 2 ? 1 : outer);  // the middle claw is the longest
    const mx = cx + side[0] * off;
    const my = cy + side[1] * off;
    const p0 = [mx - (dir[0] * len) / 2, my - (dir[1] * len) / 2];
    const p1 = [mx + (dir[0] * len) / 2, my + (dir[1] * len) / 2];
    const c1 = [mx + side[0] * (bend + width), my + side[1] * (bend + width)];
    const c2 = [mx + side[0] * (bend - width), my + side[1] * (bend - width)];
    const f = (p) => `${p[0].toFixed(1)} ${p[1].toFixed(1)}`;
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", `M${f(p0)}Q${f(c1)} ${f(p1)}Q${f(c2)} ${f(p0)}Z`);
    // Grow from the end where the claw went in (the corner of the box it starts in).
    path.style.transformOrigin = `${dir[0] >= 0 ? "left" : "right"} ${dir[1] >= 0 ? "top" : "bottom"}`;
    path.style.animationDelay = `${delay + i * 35}ms`;
    g.append(path);
  }
  svg.append(g);
  return g;
}

export function canvas(parent, className) {
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("class", className);
  svg.setAttribute("aria-hidden", "true");
  parent.append(svg);
  return svg;
}
