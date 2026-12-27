// The graph on the Topics page and on every category, tag and kind page:
// posts are big dots in the color of their kind, joined by lines to their
// categories and tags (one shared dot each, so posts that share a tag gather
// around it).
//
// It is a live physics simulation, like Obsidian's graph view: dots push
// each other away, lines are springs, and everything is drawn gently to the
// middle. The first layout is worked out before anything is drawn (so the
// graph is at rest when it appears); after that it only moves when the
// reader moves something.
//
// Pointer: hovering a dot lights up its lines and neighbours and fades the
// rest; clicking opens it; dragging a dot pulls its neighbours along, and the
// dot stays where it is dropped (the reset button puts every dot back).
// With reduced motion only the dragged dot moves. Dragging the background
// moves the view; the wheel zooms in full screen (or with Ctrl anywhere,
// which is also what a touchpad pinch sends). Touch: the first tap lights a
// dot up, a second tap opens it, one finger drags a dot, two fingers zoom.

const SVG = "http://www.w3.org/2000/svg";
const el = (name, attrs = {}) => {
  const e = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  return e;
};
const calm = matchMedia("(prefers-reduced-motion: reduce)");

// Nodes and links from the posts' data.
function build(posts) {
  const nodes = new Map();
  const links = [];
  const add = (id, kind, label, url, extra = {}) => {
    if (!nodes.has(id)) nodes.set(id, { id, kind, label, url, links: new Set(), ...extra });
    return nodes.get(id);
  };
  posts.forEach((p, i) => {
    const post = add(`p${i}`, "post", p.t, p.u, { color: p.k, title: p.f });
    for (const [name, url] of p.c) links.push([post, add(`c:${name}`, "category", name, url)]);
    for (const [name, url] of p.g) links.push([post, add(`t:${name}`, "tag", name, url)]);
  });
  for (const [a, b] of links) {
    a.links.add(b);
    b.links.add(a);
  }
  return { nodes: [...nodes.values()], links };
}

// The physics, in the manner of d3-force: every force changes the dots'
// speed (scaled by alpha, the "temperature"), speed fades by a fixed share
// each tick, and alpha cools towards its target. A dot with fx/fy set is
// held there (being dragged, or dropped by the reader).
const PHYS = {
  charge: -420,           // how hard dots push each other away
  reach: 560,             // dots further apart than this do not push
  post: 110,              // spring length from a post to a category
  tag: 72,                // spring length from a post to a tag
  gravity: 0.06,          // pull to the middle (keeps loose groups near)
  gap: 9,                 // screen pixels kept free between two labels
  friction: 0.4,          // share of speed lost each tick
  cool: 1 - Math.pow(0.001, 1 / 300),
  rest: 0.002,            // below this alpha the simulation stops
};

function simulation(nodes, links) {
  const springs = links.map(([s, t]) => {
    const bias = s.links.size / (s.links.size + t.links.size);
    return { s, t, len: t.kind === "category" ? PHYS.post : PHYS.tag, str: 1 / Math.min(s.links.size, t.links.size), bias };
  });
  const sim = { alpha: 1, target: 0 };
  sim.tick = () => {
    sim.alpha += (sim.target - sim.alpha) * PHYS.cool;
    const a = sim.alpha;
    for (const { s, t, len, str, bias } of springs) {
      let x = t.x + t.vx - s.x - s.vx;
      let y = t.y + t.vy - s.y - s.vy;
      let l = Math.hypot(x, y) || 1e-6;
      l = ((l - len) / l) * a * str;
      x *= l;
      y *= l;
      t.vx -= x * bias;
      t.vy -= y * bias;
      s.vx += x * (1 - bias);
      s.vy += y * (1 - bias);
    }
    const n = nodes.length;
    const reach2 = PHYS.reach * PHYS.reach;
    for (let i = 0; i < n; i += 1) {
      const p = nodes[i];
      for (let j = i + 1; j < n; j += 1) {
        const q = nodes[j];
        const x = q.x - p.x;
        const y = q.y - p.y;
        let d2 = x * x + y * y;
        if (d2 > reach2) continue;
        if (d2 < 25) d2 = 25;
        const w = (PHYS.charge * a) / d2;
        p.vx += x * w;
        p.vy += y * w;
        q.vx -= x * w;
        q.vy -= y * w;
      }
    }
    // Room for labels: once the labels are measured (d.hw, d.hh: half the
    // size of the box around a dot and its label, d.oy: the box's middle
    // below the dot), boxes that overlap are pushed apart, up and down
    // when that is the shorter way (labels are wide), whatever the
    // temperature, so labels never sit on each other, even while dragging.
    if (sim.boxes) {
      for (let i = 0; i < n; i += 1) {
        const p = nodes[i];
        for (let j = i + 1; j < n; j += 1) {
          const q = nodes[j];
          const dx = q.x + q.vx - p.x - p.vx;
          const dy = q.y + q.vy + q.oy - p.y - p.vy - p.oy;
          const ox = p.hw + q.hw - Math.abs(dx);
          const oy = p.hh + q.hh - Math.abs(dy);
          if (ox <= 0 || oy <= 0) continue;
          const pf = p.fx != null ? 0 : q.fx != null ? 1 : 0.5;   // a held dot does not give way
          if (oy * 1.5 < ox) {
            const m = (dy < 0 ? -oy : oy) * 0.5;
            p.vy -= m * pf;
            q.vy += m * (1 - pf);
          } else {
            const m = (dx < 0 ? -ox : ox) * 0.5;
            p.vx -= m * pf;
            q.vx += m * (1 - pf);
          }
        }
      }
    }
    for (const d of nodes) {
      d.vx -= d.x * PHYS.gravity * a;
      d.vy -= d.y * PHYS.gravity * a;
      if (d.fx != null) {
        d.x = d.fx;
        d.y = d.fy;
        d.vx = d.vy = 0;
      } else {
        d.vx *= 1 - PHYS.friction;
        d.vy *= 1 - PHYS.friction;
        d.x += d.vx;
        d.y += d.vy;
      }
    }
  };
  // The first layout: dots start on a spiral (the same every time) and the
  // simulation runs until it is at rest, without drawing.
  nodes.forEach((d, i) => {
    const r = 12 * Math.sqrt(i + 0.5);
    const t = i * Math.PI * (3 - Math.sqrt(5));
    d.x = r * Math.cos(t);
    d.y = r * Math.sin(t);
    d.vx = d.vy = 0;
    d.fx = d.fy = null;
  });
  sim.settle = (alpha) => {
    sim.alpha = alpha;
    while (sim.alpha > PHYS.rest) sim.tick();
    for (const d of nodes) d.vx = d.vy = 0;
  };
  sim.settle(1);
  return sim;
}

function draw(figure) {
  const posts = JSON.parse(figure.querySelector('script[type="application/json"]').textContent);
  if (!posts.length) return;
  const current = figure.dataset.current;
  const { nodes, links } = build(posts);
  const sim = simulation(nodes, links);
  const stage = figure.querySelector(".graph__stage");
  figure.hidden = false;

  // The layout is stretched to the shape of the box (tall on phones, wide on
  // computers), so the dots use the space and labels overlap less. Dots keep
  // their layout position (x, y); on screen y is drawn sy times taller, and
  // dragging works in layout space so the stretch is kept.
  let sy;
  {
    const xs = nodes.map((d) => d.x);
    const ys = nodes.map((d) => d.y);
    const W = stage.clientWidth;
    const want = (stage.clientHeight - 70) / Math.max(W - 2 * Math.min(90, W * 0.22), 1);
    const have = (Math.max(...ys) - Math.min(...ys)) / Math.max(Math.max(...xs) - Math.min(...xs), 1);
    sy = Math.min(3, Math.max(0.6, want / Math.max(have, 0.1)));
  }
  const size = (d) => (d.kind === "post" ? 9 : d.kind === "category" ? 7 + d.links.size * 0.8 : 4 + d.links.size * 0.8) + (d.label === current ? 3 : 0);

  const svg = el("svg", { class: "graph__svg" });
  const world = el("g");
  const lines = el("g", { class: "graph__links" });
  const dots = el("g", { class: "graph__nodes" });
  world.append(lines, dots);
  svg.append(world);

  const lineEls = links.map(([a, b]) => {
    const l = el("line");
    l.dataset.a = a.id;
    l.dataset.b = b.id;
    lines.append(l);
    return l;
  });
  for (const d of nodes) {
    const a = el("a", { href: d.url, class: `graph__node graph__node--${d.kind}${d.label === current ? " is-current" : ""}`, tabindex: "-1", draggable: "false" });
    a.dataset.id = d.id;
    const r = size(d);
    const c = el("circle", { r });
    if (d.kind === "post") c.style.fill = `var(--c-${d.color})`;
    const label = el("text", { y: r, dy: "1.1em", "text-anchor": "middle" });
    label.textContent = d.label;
    const tip = el("title");
    tip.textContent = d.title || d.label;
    a.append(tip, c, label);
    dots.append(a);
    d.el = a;
  }
  stage.append(svg);

  // Put every dot and line where its node is.
  const render = () => {
    for (const d of nodes) d.el.setAttribute("transform", `translate(${d.x.toFixed(1)} ${(d.y * sy).toFixed(1)})`);
    links.forEach(([a, b], i) => {
      const l = lineEls[i];
      l.setAttribute("x1", a.x.toFixed(1));
      l.setAttribute("y1", (a.y * sy).toFixed(1));
      l.setAttribute("x2", b.x.toFixed(1));
      l.setAttribute("y2", (b.y * sy).toFixed(1));
    });
  };
  render();

  // The simulation runs frame by frame only while something moves.
  let frame = 0;
  const loop = () => {
    frame = 0;
    sim.tick();
    render();
    if (sim.alpha > PHYS.rest || sim.target > 0) frame = requestAnimationFrame(loop);
  };
  const wake = () => {
    if (!frame) frame = requestAnimationFrame(loop);
  };

  // Fit everything in view (with room for the labels), then zoom and pan.
  // Labels keep the same size on screen at any zoom (--u is the size of one
  // screen pixel in graph units), so they stay readable on phones.
  // On small screens tag labels wait until a dot is lit or the graph is
  // zoomed in, like Obsidian, so the labels of posts stay readable.
  let view;
  let fitU = 1;
  const show = () => {
    // Keep the view the same shape as the box (it changes with the window,
    // full screen and the page's scroll bar), so nothing is squeezed and
    // pointer positions map exactly.
    const ratio = (svg.clientHeight || 600) / (svg.clientWidth || 800);
    const cy = view.y + view.h / 2;
    view.h = view.w * ratio;
    view.y = cy - view.h / 2;
    const u = view.w / (svg.clientWidth || 800);
    svg.setAttribute("viewBox", `${view.x} ${view.y} ${view.w} ${view.h}`);
    svg.style.setProperty("--u", u);
    figure.classList.toggle("graph--compact", svg.clientWidth < 560 && u > fitU * 0.7);
  };
  // The box around everything, with room for labels measured in screen
  // pixels (side room for the label text, top and bottom for one line).
  const fit = () => {
    const xs = nodes.map((d) => d.x);
    const ys = nodes.map((d) => d.y * sy);
    const W = svg.clientWidth || 800;
    const H = svg.clientHeight || 600;
    const bw = Math.max(...xs) - Math.min(...xs);
    const bh = Math.max(...ys) - Math.min(...ys);
    const side = Math.min(90, W * 0.22);
    let w = bw / Math.max(0.2, 1 - (2 * side) / W);
    let h = bh / Math.max(0.2, 1 - 70 / H);
    if (w / h > W / H) h = (w * H) / W;
    else w = (h * W) / H;
    // Small graphs (a tag with two posts) are not blown up: dots stay
    // close to their normal size.
    if (w < W * 0.8) {
      h *= (W * 0.8) / w;
      w = W * 0.8;
    }
    view = { x: (Math.min(...xs) + Math.max(...xs)) / 2 - w / 2, y: (Math.min(...ys) + Math.max(...ys)) / 2 - h / 2, w, h };
    fitU = w / W;
    show();
  };
  const zoom = (f, cx = view.x + view.w / 2, cy = view.y + view.h / 2) => {
    view = { x: cx - (cx - view.x) / f, y: cy - (cy - view.y) / f, w: view.w / f, h: view.h / f };
    show();
  };
  fit();

  // Measure the labels at the fitted zoom and settle again with room for
  // them (twice, because making room changes the zoom a little).
  const measure = () => {
    const u = view.w / (svg.clientWidth || 800);
    for (const d of nodes) {
      const text = d.el.querySelector("text");
      const r = +d.el.querySelector("circle").getAttribute("r");
      // On small screens tag names only show when zoomed in (graph--compact),
      // so there a tag only needs room for its dot.
      const named = !(d.kind === "tag" && figure.classList.contains("graph--compact"));
      const w = named ? Math.max(text.getComputedTextLength(), 2 * r) : 2 * r;
      const fs = parseFloat(getComputedStyle(text).fontSize) || 12 * u;
      const top = -r - (PHYS.gap * u) / 2;
      const bottom = (named ? r + fs * 1.4 : r) + (PHYS.gap * u) / 2;
      d.hw = w / 2 + PHYS.gap * u;
      d.hh = (bottom - top) / 2 / sy;
      d.oy = (top + bottom) / 2 / sy;
    }
    sim.boxes = true;
  };
  // The labels are measured once the blog's fonts are in (before that the
  // browser measures a stand-in font). Until then the dots already show.
  // Making room spreads the dots, which zooms the view out a little, so it
  // is done twice. (Not more: on a narrow screen it would keep spreading.)
  const room = () => {
    for (const a of [0.5, 0.25]) {
      measure();
      sim.settle(a);
      render();
      fit();
    }
    for (const d of nodes) d.home = [d.x, d.y];
  };
  for (const d of nodes) d.home = [d.x, d.y];
  (document.fonts ? document.fonts.ready : Promise.resolve()).then(() => {
    if (!nodes.some((d) => d.fx != null)) room();    // not if the reader already moved a dot
  });
  figure.querySelectorAll("[data-zoom]").forEach((b) => b.addEventListener("click", () => (+b.dataset.zoom ? zoom(+b.dataset.zoom) : fit())));
  // Reset: every dot goes back to where it started, and nothing is held.
  figure.querySelector("[data-reset]").addEventListener("click", () => {
    cancelAnimationFrame(frame);
    frame = 0;
    sim.target = 0;
    sim.alpha = 0;
    for (const d of nodes) {
      [d.x, d.y] = d.home;
      d.vx = d.vy = 0;
      d.fx = d.fy = null;
      d.el.classList.remove("is-pinned");
    }
    render();
    fit();
  });

  // Light up a dot and its neighbours; everything else fades.
  let lit = null;
  let drag = null;
  const light = (d) => {
    lit = d;
    figure.classList.toggle("is-lit", !!d);
    for (const n of nodes) n.el.classList.toggle("is-on", !!d && (n === d || d.links.has(n)));
    for (const l of lineEls) l.classList.toggle("is-on", !!d && (l.dataset.a === d.id || l.dataset.b === d.id));
  };
  let swallow = false;                         // a drag just ended: its click must not open the dot
  for (const d of nodes) {
    d.el.addEventListener("pointerenter", (e) => e.pointerType === "mouse" && !drag && light(d));
    d.el.addEventListener("pointerleave", (e) => e.pointerType === "mouse" && !drag && light(null));
    d.el.addEventListener("click", (e) => {
      if (swallow) {
        e.preventDefault();
        swallow = false;
        return;
      }
      // On touch screens the first tap only lights the dot up.
      if (matchMedia("(hover: none)").matches && lit !== d) {
        e.preventDefault();
        light(d);
      }
    });
  }
  svg.addEventListener("click", (e) => {
    if (!e.target.closest("a")) light(null);
  });

  const toView = (e) => new DOMPoint(e.clientX, e.clientY).matrixTransform(svg.getScreenCTM().inverse());

  // Dragging a dot: it follows the pointer (keeping the spot where it was
  // grabbed under the finger), the simulation warms up so its neighbours
  // swing along, and when it is let go it stays there.
  const dragMove = (e) => {
    if (!drag || e.pointerId !== drag.id) return;
    if (!drag.moved && Math.hypot(e.clientX - drag.sx, e.clientY - drag.sy) < 4) return;
    const at = toView(e);
    const { d } = drag;
    if (!drag.moved) {
      drag.moved = true;
      drag.ox = d.x - drag.at.x;
      drag.oy = d.y * sy - drag.at.y;
      figure.classList.add("is-dragging");
      d.el.classList.add("is-pinned");
      light(d);
    }
    d.fx = at.x + drag.ox;
    d.fy = (at.y + drag.oy) / sy;
    if (calm.matches) {
      d.x = d.fx;
      d.y = d.fy;
      render();
    } else {
      sim.target = 0.3;
      sim.alpha = Math.max(sim.alpha, 0.3);
      wake();
    }
  };
  const dragEnd = (e) => {
    if (!drag || (e && e.pointerId !== drag.id)) return;
    const { d, moved, touch } = drag;
    drag = null;
    removeEventListener("pointermove", dragMove);
    removeEventListener("pointerup", dragEnd);
    removeEventListener("pointercancel", dragEnd);
    if (!moved) return;
    sim.target = 0;                            // cool down; the dot stays held where it was dropped
    figure.classList.remove("is-dragging");
    swallow = true;
    setTimeout(() => (swallow = false), 0);    // only the click that ends this drag
    if (touch || !d.el.matches(":hover")) light(null);
  };

  // Mouse: drag the background to move around. Touch: two fingers pinch to
  // zoom and move (one finger moves around in full screen; outside it, it
  // scrolls the page as usual).
  const pts = new Map();
  let last = null;
  svg.addEventListener("pointerdown", (e) => {
    if (e.pointerType === "mouse" && e.button !== 0) return;
    const node = e.target.closest(".graph__node");
    if (node && !drag && !pts.size) {
      drag = { d: nodes.find((n) => n.id === node.dataset.id), id: e.pointerId, sx: e.clientX, sy: e.clientY, moved: false, touch: e.pointerType !== "mouse", last: e, at: toView(e) };
      addEventListener("pointermove", dragMove);
      addEventListener("pointerup", dragEnd);
      addEventListener("pointercancel", dragEnd);
      return;
    }
    // A second finger while dragging a dot: stop the drag and pinch instead.
    if (drag && e.pointerType !== "mouse") {
      pts.set(drag.id, drag.last);
      dragEnd();
    }
    pts.set(e.pointerId, e);
    last = null;
  });
  svg.addEventListener("pointermove", (e) => {
    if (drag && e.pointerId === drag.id) drag.last = e;
    if (!pts.has(e.pointerId)) return;
    pts.set(e.pointerId, e);
    const list = [...pts.values()];
    if (e.pointerType === "mouse" || list.length === 2 || (list.length === 1 && isFull())) {
      const mid = { clientX: list.reduce((s, p) => s + p.clientX, 0) / list.length, clientY: list.reduce((s, p) => s + p.clientY, 0) / list.length };
      const spread = list.length === 2 ? Math.hypot(list[0].clientX - list[1].clientX, list[0].clientY - list[1].clientY) : 0;
      const at = toView(mid);
      if (last) {
        view.x -= at.x - last.at.x;
        view.y -= at.y - last.at.y;
        show();
        if (spread && last.spread) zoom(spread / last.spread, at.x, at.y);
      }
      last = { at: toView(mid), spread };
    }
  });
  const up = (e) => {
    pts.delete(e.pointerId);
    last = null;
  };
  svg.addEventListener("pointerup", up);
  svg.addEventListener("pointercancel", up);
  svg.addEventListener("pointerleave", (e) => e.pointerType === "mouse" && up(e));
  svg.addEventListener("dragstart", (e) => e.preventDefault());
  // A finger holding a dot (or moving around in full screen) must not scroll
  // the page; the CSS touch-action is not honoured on parts of an SVG
  // everywhere. Only touchmove is cancelled, so a tap still clicks.
  svg.addEventListener("touchmove", (e) => (drag || isFull()) && e.cancelable && e.preventDefault(), { passive: false });
  svg.addEventListener("wheel", (e) => {
    if (!isFull() && !e.ctrlKey) return;
    e.preventDefault();
    const at = toView(e);
    zoom(Math.exp(-Math.max(-60, Math.min(60, e.deltaY)) * 0.004), at.x, at.y);
  }, { passive: false });
  addEventListener("resize", show);

  // Full screen: the browser's own full screen where it exists, otherwise
  // (iPhone) the graph simply covers the page. Esc leaves both.
  const full = figure.querySelector("[data-full]");
  const isFull = () => document.fullscreenElement === figure || figure.classList.contains("is-full");
  const changed = () => {
    const on = isFull();
    figure.classList.toggle("graph--full", on);
    full.title = on ? "Leave full screen" : "Full screen";
    requestAnimationFrame(fit);
  };
  const cover = (on) => {
    figure.classList.toggle("is-full", on);
    document.documentElement.classList.toggle("graph-open", on);
    changed();
  };
  full.addEventListener("click", async () => {
    if (document.fullscreenElement === figure) return document.exitFullscreen();
    if (figure.classList.contains("is-full")) return cover(false);
    try {
      await figure.requestFullscreen({ navigationUI: "hide" });
    } catch {
      cover(true);
    }
  });
  document.addEventListener("fullscreenchange", changed);
  addEventListener("keydown", (e) => e.key === "Escape" && figure.classList.contains("is-full") && cover(false));
}

document.querySelectorAll("[data-graph]").forEach(draw);
