// The engine behind the mascots: the skeleton (rig), poses, faces, hands and
// props, the life cycle, and the director that plays routines.
//
// Words used here:
//   move     an async method that animates one thing he does, such as wave,
//            claws or pocket. Shared moves live in moves.js, a character's own
//            moves in his file (hacker.js, brawler.js, ...).
//   routine  a scripted list of steps (moves, poses, faces, waits) that the
//            director plays as one unit. Every character file has a table of
//            routines with a weight; the director picks one at random and
//            plays it. A click interrupts the routine and starts a different
//            one.
//   activity a calm little thing he does between routines (typing, a sip of
//            coffee, a look at the visitor). Same format as a routine, in the
//            character's table of activities. Between two routines he does
//            activities for CALM milliseconds, so a big routine only comes
//            every half a minute or so and he is never frozen.
//
// A routine step is one of:
//   "wave"                          a move
//   ["walkTo", 300]                 a move with arguments
//   { face: "grin" }                set the expression
//   { pose: {...}, ms, ease }       move joints straight to a pose
//   { wait: 800 } or { wait: [600, 1200] }   pause for a fixed or random time
//   { together: [step, step] }      play steps at the same time, wait for all
//   { chance: 0.5, steps: [...] }   sometimes play these steps
//   { repeat: 3, steps: [...] }     play these steps several times
//   { routine: "name" }             play another routine of his
//   (m) => ...                      free code, gets the mascot
// The keys face, pose and wait can share one step; they run in that order.

export const rand = (min, max) => min + Math.random() * (max - min);
export const pick = (list) => list[Math.floor(Math.random() * list.length)];
export const clamp = (v, min, max) => Math.min(max, Math.max(min, v));
export const SMOOTH = "cubic-bezier(.45, 0, .2, 1)";
export const SNAP = "cubic-bezier(.2, 1.4, .4, 1)";
export const SVGNS = "http://www.w3.org/2000/svg";
export const ignore = () => {};
// Thrown inside a move when the mascot was stopped or interrupted, so the old
// routine stops at its next step instead of running next to a new one.
export const STOPPED = new Error("stopped");
// How long he does calm activities between two routines, and before the
// first one.
const CALM = [14000, 26000];
const CALM_FIRST = [5000, 9000];

// Expressions: which mouth, brow [lift, tilt] per side, and how closed the lids are.
const FACES = {
  neutral: { mouth: "smirk" },
  smirk: { mouth: "smirk", r: [-3, -8] },
  grin: { mouth: "grin", l: [-2, 0], r: [-2, 0] },
  surprised: { mouth: "open", l: [-5, 0], r: [-5, 0] },
  angry: { mouth: "frown", l: [2, 14], r: [2, -14] },
  wink: { mouth: "grin", r: [-3, -6], lidL: 1 },
  laugh: { mouth: "laugh", l: [-3, 0], r: [-3, 0], lids: 0.5 },
  sleepy: { mouth: "smirk", lids: 0.65 },
  doubt: { mouth: "frown", l: [-4, -6], r: [1, 6] },
};

const commit = (a) => a.finished.then(() => {
  try {
    a.commitStyles();
    a.cancel();
  } catch {}
}, ignore);

export class Mascot {
  // cast: the character file's default export (see hacker.js for its shape).
  constructor(svg, cast) {
    this.svg = svg;
    this.kind = svg.dataset.mascot;
    this.cast = cast;
    this.held = cast.held || {};          // what each hand always holds, e.g. { l: "laptop" }
    this.items = cast.items || [];        // what he pulls out of his pocket
    this.routines = cast.routines;
    this.activities = cast.activities || {};
    Object.assign(this, cast.moves);      // his own moves, and overrides of shared ones
    this.show = JSON.parse(svg.dataset.show || "{}");
    this.joints = {};
    for (const el of svg.querySelectorAll("[data-joint]")) this.joints[el.dataset.joint] = el;
    this.home = {};
    for (const [name, el] of Object.entries(this.joints)) this.home[name] = this.read(name, el);
    this.hands = {};
    for (const side of ["l", "r"]) {
      const shown = this.joints[`hand-${side}`]?.querySelector('[data-hand]:not([style*="opacity"])');
      this.hands[side] = shown?.dataset.hand ?? "open";
    }
    // How far the claws are out at rest: hidden (0) for most, a little out
    // for the brawler. The drawing sets it.
    const claws = svg.querySelector('[data-part="claws"]');
    this.clawRest = +(/scaleY\(([\d.]+)\)/.exec(claws?.style.transform || "")?.[1] ?? 0);
    this.state = { ...this.home };
    this.alive = false;
    this.epoch = 0;
    this.queue = [];
    this.loops = [];
    this.timers = [];
  }

  // Resolves like the promise, but throws STOPPED if the mascot was stopped
  // or interrupted in the meantime.
  guard(promise) {
    const epoch = this.epoch;
    return promise.then((v) => {
      if (epoch !== this.epoch || !this.alive) throw STOPPED;
      return v;
    });
  }

  // Mistakes in the character file, for tools/check-mascots.mjs: routines
  // that name a move he does not have, and props the drawing lacks.
  problems() {
    const out = [];
    const check = (name, steps) => {
      for (const s of steps) {
        const move = typeof s === "string" ? s : Array.isArray(s) ? s[0] : null;
        if (move !== null && typeof this[move] !== "function") out.push(`routine ${name}: no move "${move}"`);
        if (s?.routine && !this.routines[s.routine]) out.push(`routine ${name}: no routine "${s.routine}"`);
        for (const key of ["steps", "together"]) if (Array.isArray(s?.[key])) check(name, s[key]);
      }
    };
    for (const [name, r] of [...Object.entries(this.routines), ...Object.entries(this.activities)]) {
      if (!r.steps?.length) out.push(`routine ${name} has no steps`);
      else check(name, r.steps);
    }
    for (const p of [...this.items, ...Object.values(this.held)]) if (!this.propEl(p)) out.push(`the drawing has no prop "${p}"`);
    return out;
  }

  // ------------------------------------------------------------- the rig --

  read(name, el) {
    const t = el.style.transform || "";
    if (name.endsWith("body")) return {};
    const x = /translateX\((-?[\d.]+)px\)/.exec(t);
    if (x) return +x[1];
    if (name.endsWith("flip")) return 1;
    const r = /rotate\((-?[\d.]+)deg\)/.exec(t);
    return r ? +r[1] : 0;
  }

  css(name, v) {
    if (name.endsWith("root")) return `translateX(${v}px)`;
    if (name.endsWith("flip")) return `scaleX(${v})`;
    if (name.endsWith("body")) {
      const { x = 0, y = 0, r = 0 } = v || {};
      return `translate(${x}px, ${y}px) rotate(${r}deg)`;
    }
    return `rotate(${v}deg)`;
  }

  // Moves joints to a pose. Joints that are not named keep their angle.
  to(pose, ms = 420, easing = SMOOTH) {
    if (!this.alive) return Promise.reject(STOPPED);
    const runs = [];
    // When he turns around, text he holds or wears is mirrored back halfway
    // through the turn, so it always reads the right way round.
    if ("flip" in pose) setTimeout(() => this.unflip(), ms / 2);
    for (const [name, value] of Object.entries(pose)) {
      const el = this.joints[name];
      if (!el) continue;
      const a = el.animate([{ transform: this.css(name, this.state[name]) }, { transform: this.css(name, value) }], { duration: ms, easing, fill: "forwards" });
      this.state[name] = value;
      runs.push(commit(a));
    }
    return this.guard(Promise.all(runs));
  }

  unflip() {
    const back = (this.state.flip ?? 1) < 0 ? "scaleX(-1)" : "";
    for (const el of this.svg.querySelectorAll("[data-unflip]")) el.style.transform = back;
  }

  // Back to the resting pose (keeping where he stands and which way he faces).
  idle(changes = {}, ms = 500) {
    const pose = {};
    for (const [name, value] of Object.entries(this.home)) {
      if (name.endsWith("root") || name.endsWith("flip") || name.startsWith("lid") || name.startsWith("brow")) continue;
      pose[name] = value;
    }
    for (const side of ["l", "r"]) this.hand(side, this.hands[side]);
    return this.to({ ...pose, ...changes }, ms);
  }

  wait(ms) {
    return this.guard(new Promise((resolve) => {
      const t = setTimeout(resolve, ms);
      this.wake = () => {
        clearTimeout(t);
        resolve();
      };
    }));
  }

  // Calls fn every ms while he is alive (cleared when he stops).
  every(ms, fn) {
    this.timers.push(setInterval(fn, ms));
  }

  loop(el, frames, options) {
    if (!el) return null;
    const a = el.animate(frames, { iterations: Infinity, ...options });
    this.loops.push(a);
    return a;
  }

  once(el, frames, options) {
    return this.guard(el ? el.animate(frames, options).finished.catch(ignore) : Promise.resolve());
  }

  // Plays frames and keeps the last one (as inline style) when done.
  set(el, frames, options) {
    if (!el) return this.guard(Promise.resolve());
    return this.guard(commit(el.animate(frames, { fill: "forwards", ...options })));
  }

  part(name, within = this.svg) {
    return within.querySelector(`[data-part="${name}"]`);
  }

  partsAll(name) {
    return [...this.svg.querySelectorAll(`[data-part="${name}"]`)];
  }

  stageWidth() {
    return this.svg.viewBox.baseVal.width;
  }

  // A point given in el's own coordinates, in the coordinates of the joint
  // named frame (its children's space: where its child joints pivot).
  local(frame, el, x, y) {
    const m = this.joints[frame].getScreenCTM().inverse().multiply(el.getScreenCTM());
    return new DOMPoint(x, y).matrixTransform(m);
  }

  // The pivot of a joint, read from its transform-origin.
  pivot(name) {
    const [x, y] = this.joints[name].style.transformOrigin.split(" ").map(parseFloat);
    return { x, y };
  }

  // Arm angles that put the grip of a hand (where it holds things) on a
  // target point given in torso coordinates. turn is the total turn of the
  // hand (upper + fore + hand); props drawn for the "show" pose are upright
  // at the sum of the show angles. bend 1 or -1 picks which way the elbow
  // bends. Returns a pose for to().
  reachPose(side, target, turn, bend = 1) {
    const deg = (r) => (r * 180) / Math.PI;
    const norm = (a) => ((((a + 180) % 360) + 360) % 360) - 180;
    const s = this.pivot(`upper-${side}`);
    const e0 = this.pivot(`fore-${side}`);
    const w0 = this.pivot(`hand-${side}`);
    const l1 = Math.hypot(e0.x - s.x, e0.y - s.y);
    const l2 = Math.hypot(w0.x - e0.x, w0.y - e0.y);
    const rest1 = Math.atan2(e0.y - s.y, e0.x - s.x);
    const rest2 = Math.atan2(w0.y - e0.y, w0.x - e0.x);
    // The grip is 20 units down the hand from the wrist (scaled 1.06).
    const t = (turn * Math.PI) / 180;
    const w = { x: target.x - 21.2 * -Math.sin(t), y: target.y - 21.2 * Math.cos(t) };
    const d = clamp(Math.hypot(w.x - s.x, w.y - s.y), Math.abs(l1 - l2) + 0.01, l1 + l2 - 0.01);
    const a1 = Math.atan2(w.y - s.y, w.x - s.x) + bend * Math.acos((l1 * l1 + d * d - l2 * l2) / (2 * l1 * d));
    const elbow = { x: s.x + l1 * Math.cos(a1), y: s.y + l1 * Math.sin(a1) };
    const a2 = Math.atan2(w.y - elbow.y, w.x - elbow.x);
    const upper = norm(deg(a1 - rest1));
    const fore = norm(deg(a2 - rest2) - upper);
    // The hand takes the rest of the turn exactly (not wrapped into ±180), so
    // the sum of the three angles is turn and a tween to this pose turns a
    // held prop the short way, never spinning it upside down on the way.
    return { [`upper-${side}`]: upper, [`fore-${side}`]: fore, [`hand-${side}`]: turn - upper - fore };
  }

  // A point given in an element's own coordinates, in stage coordinates.
  at(el, x, y) {
    const m = this.svg.getScreenCTM().inverse().multiply(el.getScreenCTM());
    return new DOMPoint(x, y).matrixTransform(m);
  }

  // The middle of an element as drawn on screen, in stage coordinates.
  centerOf(el) {
    const box = el.getBoundingClientRect();
    return new DOMPoint(box.left + box.width / 2, box.top + box.height / 2).matrixTransform(this.svg.getScreenCTM().inverse());
  }

  // -------------------------------------------------- faces, hands, props --

  face(name) {
    const f = FACES[name] || FACES.neutral;
    for (const m of this.svg.querySelectorAll('[data-face^="mouth-"]')) m.style.opacity = m.dataset.face === `mouth-${f.mouth}` ? 1 : 0;
    for (const side of ["l", "r"]) {
      const [y, r] = f[side] || [0, 0];
      const brow = this.joints[`brow-${side}`];
      if (brow) brow.style.transform = `translateY(${y}px) rotate(${r}deg)`;
      const lid = this.joints[`lid-${side}`];
      if (lid) lid.style.transform = `scale(1, ${side === "l" ? f.lidL ?? f.lids ?? 0 : f.lids ?? 0})`;
    }
  }

  eyes(x, y) {
    for (const p of this.svg.querySelectorAll('[data-part="pupil"]')) p.style.transform = `translate(${x}px, ${y}px)`;
  }

  hand(side, shape) {
    const el = this.joints[`hand-${side}`];
    if (el) for (const h of el.querySelectorAll("[data-hand]")) h.style.opacity = h.dataset.hand === shape ? 1 : 0;
  }

  // Is this hand free, or does it always hold something?
  free(side) {
    return !this.held[side];
  }

  propEl(name) {
    return this.svg.querySelector(`[data-prop="${name}"]`);
  }

  prop(name, on) {
    const el = this.propEl(name);
    if (!el) return Promise.resolve();
    const shown = { opacity: 1, transform: "scale(1)" };
    const hidden = { opacity: 0, transform: "scale(0)" };
    return commit(el.animate(on ? [hidden, { opacity: 1, transform: "scale(1.18)" }, shown] : [shown, hidden], { duration: on ? 420 : 260, easing: on ? SNAP : "ease-in", fill: "forwards" }));
  }

  // Puts away what a hand always holds (the scholar's book or matcha) while
  // that hand does something else, and gives it back.
  stow(away, side = "r") {
    if (this.held[side]) return this.prop(this.held[side], !away);
    return Promise.resolve();
  }

  blink() {
    for (const lid of this.svg.querySelectorAll('[data-part="lid"]')) lid.animate([{ transform: "scale(1, 0)" }, { transform: "scale(1, 1)" }, { transform: "scale(1, 0)" }], { duration: 170, easing: "ease-in-out" });
  }

  look(x, y) {
    const head = this.joints.head;
    if (!head || this.eyesBusy) return;
    const box = head.getBoundingClientRect();
    const dx = clamp((x - (box.left + box.width / 2)) / 240, -1, 1) * (this.state.flip ?? 1);
    const dy = clamp((y - (box.top + box.height * 0.35)) / 240, -1, 1);
    this.eyes(dx * 2.8, dy * 1.8);
  }

  // A puff of smoke that rises and fades (cigarette, exhaust).
  puff(pt, size, drift) {
    const smoke = this.part("smoke");
    if (!smoke || !this.alive) return;
    const c = document.createElementNS(SVGNS, "circle");
    c.setAttribute("cx", pt.x);
    c.setAttribute("cy", pt.y);
    c.setAttribute("r", 4 * size);
    c.setAttribute("fill", "#E4DDD3");
    c.style.transformBox = "fill-box";
    c.style.transformOrigin = "center";
    smoke.append(c);
    const a = c.animate([
      { transform: "translate(0, 0) scale(1)", opacity: 0.55 },
      { transform: `translate(${rand(8, 24) * drift}px, ${-rand(50, 80)}px) scale(${rand(2.4, 3.4)})`, opacity: 0 },
    ], { duration: rand(2200, 3000), easing: "ease-out" });
    a.onfinish = a.oncancel = () => c.remove();
  }

  // Sparks that fly up from a point and fade (claws on a whetstone, a lock
  // that pops open).
  spark(pt, n = 5, color = "#FFE27A") {
    const layer = this.part("smoke");
    if (!layer || !this.alive) return;
    for (let i = 0; i < n; i += 1) {
      const a = (rand(-165, -15) * Math.PI) / 180;
      const [ux, uy] = [Math.cos(a), Math.sin(a)];
      const dist = rand(16, 38);
      const s = document.createElementNS(SVGNS, "path");
      s.setAttribute("d", `M${pt.x} ${pt.y}l${ux * rand(5, 9)} ${uy * rand(5, 9)}`);
      s.setAttribute("stroke", color);
      s.setAttribute("stroke-width", 2.2);
      s.setAttribute("stroke-linecap", "round");
      layer.append(s);
      const run = s.animate([{ transform: "translate(0, 0)", opacity: 1 }, { transform: `translate(${ux * dist}px, ${uy * dist + 12}px)`, opacity: 0 }], { duration: rand(320, 520), easing: "ease-out" });
      run.onfinish = run.oncancel = () => s.remove();
    }
  }

  // A sign that floats up from a point and fades: music notes, zzz, a
  // question mark.
  float(pt, text, color = "#E9E1CF", size = 15, drift = 1) {
    const layer = this.part("smoke");
    if (!layer || !this.alive) return;
    const t = document.createElementNS(SVGNS, "text");
    for (const [k, v] of Object.entries({ x: pt.x, y: pt.y, fill: color, "font-size": size, "font-family": "sans-serif", "font-weight": 900, "text-anchor": "middle", stroke: "#16100E", "stroke-width": 3, "paint-order": "stroke" })) t.setAttribute(k, v);
    t.textContent = text;
    layer.append(t);
    const run = t.animate([
      { transform: "translate(0, 0)", opacity: 0 },
      { transform: `translate(${4 * drift}px, -10px)`, opacity: 1, offset: 0.2 },
      { transform: `translate(${rand(14, 26) * drift}px, ${-rand(46, 64)}px)`, opacity: 0 },
    ], { duration: rand(1500, 2100), easing: "ease-out" });
    run.onfinish = run.oncancel = () => t.remove();
  }

  // ---------------------------------------------------------- lifecycle --

  start() {
    if (this.alive) return;
    this.alive = true;
    this.epoch += 1;
    this.face("neutral");
    this.ambient();
    this.run();
  }

  stop() {
    this.alive = false;
    this.epoch += 1;
    this.wake?.();
    this.loops.forEach((a) => a.cancel());
    this.loops = [];
    clearInterval(this.blinker);
    this.timers.forEach(clearInterval);
    this.timers = [];
    for (const a of this.svg.getAnimations({ subtree: true })) a.cancel();
    for (const [name, el] of Object.entries(this.joints)) {
      if (!name.startsWith("lid") && !name.startsWith("brow")) el.style.transform = this.css(name, this.home[name]);
    }
    this.state = { ...this.home };
    this.unflip();
    this.part("smoke")?.replaceChildren();
    this.reset();
  }

  // Puts every extra part back the way the drawing has it: pocket items and
  // claws away, held items in hand, hands visible, mask and other extras
  // hidden. Called when he stops and when a click interrupts a routine.
  reset() {
    const held = Object.values(this.held);
    for (const p of this.svg.querySelectorAll("[data-prop]")) {
      p.getAnimations().forEach((a) => a.cancel());
      const on = held.includes(p.dataset.prop);
      p.style.opacity = on ? 1 : 0;
      p.style.transform = on ? "scale(1)" : "scale(0)";
    }
    for (const claws of this.partsAll("claws")) {
      claws.getAnimations().forEach((a) => a.cancel());
      claws.style.transform = `scaleY(${this.clawRest})`;
    }
    // Extras that are hidden in the drawing (data-extra), such as the mask,
    // the lap, the motorbike or the basketball hoop.
    for (const el of this.svg.querySelectorAll("[data-extra]")) {
      el.getAnimations().forEach((a) => a.cancel());
      el.style.opacity = 0;
      if (el.dataset.extra) el.style.transform = el.dataset.extra;
    }
    // Parts that are shown in the drawing but a move may fade (data-shown),
    // such as the coffee surface while he drinks.
    for (const el of this.svg.querySelectorAll("[data-shown]")) {
      el.getAnimations().forEach((a) => a.cancel());
      el.style.opacity = 1;
    }
    this.part("shadow")?.getAnimations().forEach((a) => a.cancel());
    for (const side of ["l", "r"]) {
      const h = this.joints[`hand-${side}`];
      if (h) {
        h.getAnimations().forEach((a) => a.cancel());
        h.style.opacity = 1;
      }
      this.hand(side, this.hands[side]);
    }
    this.eyesBusy = false;
    this.face("neutral");
    this.cast.reset?.call(this);           // the character's own extras
  }

  // Breathing, blinking, a slow weight shift, and the character's own
  // never-ending things (cast.ambient).
  ambient() {
    this.loop(this.joints.torso, [{ transform: "scale(1, 1)" }, { transform: "scale(1.01, 1.015)" }], { duration: 3000, direction: "alternate", easing: "ease-in-out", composite: "add" });
    this.loop(this.joints.torso, [{ transform: "rotate(-1.2deg)" }, { transform: "rotate(1.2deg)" }], { duration: 4200, direction: "alternate", easing: "ease-in-out", composite: "add" });
    this.loop(this.joints.head, [{ transform: "rotate(1deg)" }, { transform: "rotate(-1.5deg)" }], { duration: 3600, direction: "alternate", easing: "ease-in-out", composite: "add" });
    this.blinker = setInterval(() => Math.random() < 0.45 && this.blink(), 1700);
    this.cast.ambient?.call(this);
  }

  // ----------------------------------------------------------- director --

  // Picks an entry of a table (routines or activities) by weight, never the
  // one named last.
  pickFrom(table, last) {
    const names = Object.keys(table).filter((n) => n !== last);
    let roll = Math.random() * names.reduce((sum, n) => sum + (table[n].weight ?? 1), 0);
    for (const n of names) {
      roll -= table[n].weight ?? 1;
      if (roll < 0) return n;
    }
    return names[0];
  }

  pickRoutine() {
    return this.pickFrom(this.routines, this.routine);
  }

  // Plays routines one after another, with calm activities in between.
  async run(now = false) {
    const epoch = this.epoch;
    try {
      // After a click he first gets back on his feet (an interrupted routine
      // can leave him crouching or on the motorbike).
      if (now) await this.idle({}, 260);
      else await this.calm(rand(...CALM_FIRST));
      while (this.alive && epoch === this.epoch) {
        await this.play(this.queue.shift() || this.pickRoutine());
        this.reset(); // anything a routine left out goes away
        await this.calm(rand(...CALM));
      }
    } catch (e) {
      if (e !== STOPPED) throw e;
    }
  }

  // Calm activities, one after another, for about ms milliseconds.
  async calm(ms) {
    const until = performance.now() + ms;
    if (!Object.keys(this.activities).length) return this.wait(ms);
    while (this.alive && performance.now() < until) {
      const name = this.pickFrom(this.activities, this.activity);
      this.activity = name;
      this.trace?.(`activity ${name}`);
      await this.steps(this.activities[name].steps);
      await this.wait(rand(300, 900));
    }
    return undefined;
  }

  async play(name) {
    this.routine = name;
    this.trace?.(`routine ${name}`);
    await this.steps(this.routines[name].steps);
  }

  async steps(list) {
    for (const s of list) await this.step(s);
  }

  async step(s) {
    if (typeof s === "function") return s(this);
    if (typeof s === "string" || Array.isArray(s)) {
      const [move, ...args] = [].concat(s);
      this.trace?.(`move ${move}`);
      return this[move](...args);
    }
    if (s.together) return Promise.all(s.together.map((t) => this.step(t)));
    if (s.chance !== undefined) return Math.random() < s.chance ? this.steps(s.steps) : undefined;
    if (s.repeat) {
      for (let i = 0; i < s.repeat; i += 1) await this.steps(s.steps);
      return undefined;
    }
    if (s.routine) return this.steps(this.routines[s.routine].steps);
    if (s.face) this.face(s.face);
    if (s.pose) await this.to(s.pose, s.ms, s.ease);
    if (s.wait !== undefined) await this.wait(Array.isArray(s.wait) ? rand(...s.wait) : s.wait);
    return undefined;
  }

  // A click interrupts what he is doing and starts a routine right away.
  // Without clicks, run() keeps picking routines and activities by itself.
  poke() {
    if (!this.alive) return;
    this.queue = [this.pickRoutine()];
    this.epoch += 1; // the interrupted routine stops at its next step
    this.wake?.();
    this.reset();
    this.run(true);
  }
}
