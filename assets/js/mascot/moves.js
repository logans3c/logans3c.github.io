// Moves every mascot can do. A character file can override any of them by
// giving a move with the same name (for example claws: the scholar's stay in
// their leather caps).

import { ignore, pick, rand, SMOOTH, SNAP } from "./rig.js";

// The arm pose of a hand going into the pocket on each thigh.
const AT_POCKET = {
  r: { "upper-r": -4, "fore-r": 14, "hand-r": 6 },
  l: { "upper-l": 4, "fore-l": -14, "hand-l": -6 },
};
const IN_POCKET = { r: { "fore-r": 20 }, l: { "fore-l": -20 } };

// Little loops that bring pocket items to life while he shows them, keyed by
// the data-part names the drawings use.
const FX = {
  beat: [[{ transform: "scale(1)" }, { transform: "scale(1.22)" }, { transform: "scale(1)" }, { transform: "scale(1.12)" }, { transform: "scale(1)" }], { duration: 800 }],
  dangle: [[{ transform: "rotate(-10deg)" }, { transform: "rotate(10deg)" }], { duration: 520, direction: "alternate", easing: "ease-in-out" }],
  jaw: [[{ transform: "translateY(0)" }, { transform: "translateY(4px)" }], { duration: 140, direction: "alternate" }],
  gleam: [[{ opacity: 0 }, { opacity: 1 }, { opacity: 0 }], { duration: 900 }],
  screen: [[{ opacity: 1 }, { opacity: 0.55 }, { opacity: 1 }], { duration: 700 }],
  flutter: [[{ transform: "rotate(-4deg)" }, { transform: "rotate(3deg)" }], { duration: 420, direction: "alternate", easing: "ease-in-out" }],
  squeeze: [[{ transform: "scale(1, 1)" }, { transform: "scale(1.12, .72)" }, { transform: "scale(1, 1)" }], { duration: 600, easing: "ease-in-out" }],
  squeak: [[{ opacity: 0 }, { opacity: 0 }, { opacity: 1 }, { opacity: 0 }], { duration: 600 }],
  twirl: [[{ transform: "rotate(0deg)" }, { transform: "rotate(-360deg)" }], { duration: 340 }],
};

export const moves = {
  // ----------------------------------------------------- in between --

  // Looks at something: his eyes stop following the pointer until he looks
  // away again (gaze() with no arguments).
  gaze(x, y) {
    this.eyesBusy = x !== undefined;
    if (this.eyesBusy) this.eyes(x, y);
  },

  // Looks out at the visitor for a moment: a smirk and a nod, sometimes a
  // wink or a small wave.
  async glance(wave = true) {
    this.gaze(0, 0.4);
    this.face("smirk");
    await this.to({ head: this.home.head - 4 }, 300);
    const r = Math.random();
    if (r < 0.3) {
      this.face("wink");
      await this.wait(600);
    } else if (r < 0.55 && wave && this.free("r")) {
      this.face("grin");
      this.hand("r", "open");
      await this.to({ "upper-r": -28, "fore-r": -128, "hand-r": 0 }, 320);
      for (let i = 0; i < 3; i += 1) await this.to({ "hand-r": i % 2 ? -14 : 14 }, 150, "ease-in-out");
      await this.idle({ head: this.home.head - 4 }, 320);
    } else {
      await this.to({ head: this.home.head + 4 }, 260);
      await this.to({ head: this.home.head - 4 }, 260);
    }
    await this.wait(rand(500, 1000));
    this.gaze();
    this.face("neutral");
    await this.to({ head: this.home.head }, 300);
  },

  // Moves his mouth as if he talks, without changing the rest of his face.
  async talk(ms) {
    const mouths = [...this.svg.querySelectorAll('[data-face^="mouth-"]')];
    const show = (name) => mouths.forEach((m) => (m.style.opacity = m.dataset.face === `mouth-${name}` ? 1 : 0));
    const t0 = performance.now();
    let open = false;
    while (this.alive && performance.now() - t0 < ms) {
      open = !open;
      show(open ? "open" : "smirk");
      await this.wait(rand(110, 200));
    }
    show("smirk");
  },

  // A point near his wrist, in stage coordinates (dy moves it down the hand).
  wrist(side = "r", dy = 0) {
    return this.at(this.joints[`hand-${side}`], side === "r" ? 59 : -59, 250 + dy);
  },

  // Shows a hidden part growing (with a little overshoot) or shrinks it
  // away. s is the scale function: scale, scaleX or scaleY.
  pop(el, on, ms = 500, s = "scale") {
    if (on) return this.set(el, [{ opacity: 1, transform: `${s}(.05)` }, { opacity: 1, transform: `${s}(1.12)`, offset: 0.75 }, { opacity: 1, transform: `${s}(1)` }], { duration: ms, easing: "ease-out" });
    return this.set(el, [{ opacity: 1, transform: `${s}(1)` }, { opacity: 0, transform: `${s}(.05)` }], { duration: ms, easing: "ease-in" });
  },

  // Sits low on his heels, to work on something on the floor.
  crouch(more = {}, ms = 500) {
    return this.to({ body: { y: 62 }, "thigh-l": 62, "shin-l": -124, "foot-l": 62, "thigh-r": -62, "shin-r": 124, "foot-r": -62, torso: 6, head: 6, ...more }, ms);
  },

  // ------------------------------------------------------- getting around --

  async walkTo(x) {
    const from = this.state.root;
    const dir = x > from ? 1 : -1;
    if ((this.state.flip ?? 1) !== dir) await this.to({ flip: dir }, 220);
    const ms = Math.max(400, Math.abs(x - from) * 7);
    const travel = this.to({ root: x }, ms, "linear");
    travel.catch(ignore); // awaited below; this only avoids an unhandled rejection
    const t0 = performance.now();
    let step = 0;
    // Free arms swing against the legs; a hand that holds something keeps
    // holding it and only sways a little.
    const swing = (side, s) => {
      if (!this.free(side)) return { [`upper-${side}`]: this.home[`upper-${side}`] - 4 * s };
      return {
        [`upper-${side}`]: this.home[`upper-${side}`] - 18 * s,
        [`fore-${side}`]: this.home[`fore-${side}`] + (side === "l" ? (s > 0 ? -16 : -4) : (s > 0 ? 4 : 16)),
      };
    };
    while (this.alive && performance.now() - t0 < ms - 150) {
      const s = step++ % 2 ? 1 : -1;
      await this.to({
        "thigh-l": 20 * s, "shin-l": s > 0 ? 4 : 22, "thigh-r": -20 * s, "shin-r": s > 0 ? -22 : -4,
        torso: 3 * s, head: this.home.head - 2.5 * s, body: { y: -5, r: 1.2 * s },
        ...swing("l", s), ...swing("r", s),
      }, 240, "ease-in-out");
      await this.to({ body: { y: 0, r: 0 } }, 70);
    }
    await travel;
    await this.to({
      "thigh-l": 0, "shin-l": 0, "thigh-r": 0, "shin-r": 0, torso: 0, head: this.home.head,
      "upper-l": this.home["upper-l"], "fore-l": this.home["fore-l"], "upper-r": this.home["upper-r"], "fore-r": this.home["fore-r"],
    }, 200);
  },

  // The side of his stage with more room: 1 for right, -1 for left.
  roomySide() {
    return this.state.root < this.stageWidth() / 2 ? 1 : -1;
  },

  // ------------------------------------------------------------- gestures --

  async shrug() {
    this.face("doubt");
    this.hand("l", "open");
    this.hand("r", "open");
    await this.to({ "upper-l": 28, "fore-l": 82, "hand-l": 0, "upper-r": -28, "fore-r": -82, "hand-r": 0, head: 10, body: { y: -3 } }, 320);
    await this.wait(900);
    await this.idle();
  },

  async facepalm() {
    this.face("sleepy");
    // With the left hand, unless it holds something.
    if (this.free("l")) {
      this.hand("l", "open");
      await this.to({ "upper-l": -30, "fore-l": -138, "hand-l": 0, head: 12 }, 450);
    } else {
      this.hand("r", "open");
      await this.to({ "upper-r": 30, "fore-r": 138, "hand-r": 0, head: 12 }, 450);
    }
    await this.wait(1100);
    this.face("angry");
    await this.wait(400);
    await this.idle();
  },

  // -------------------------------------------------------------- pocket --
  // Pocket scenes are built from four pieces, so other moves can reuse them:
  // reach (hands into the pockets), pullOut (hands come out with items that
  // stretch from tiny to full size), showOff, and putBack.

  // Looks down, leans over, and slides the hands on the given sides into
  // the pockets, then rummages.
  async reach(sides = ["r"]) {
    this.face("doubt");
    this.eyesBusy = true;
    this.eyes(1.5, 2.4);
    const pose = { head: 14, torso: 4 };
    for (const s of sides) {
      this.hand(s, "open");
      Object.assign(pose, AT_POCKET[s]);
    }
    await this.to(pose, 420);
    for (const s of sides) this.joints[`hand-${s}`].animate([{ opacity: 1 }, { opacity: 0 }], { duration: 160, fill: "forwards" });
    await this.to({ ...Object.assign({}, ...sides.map((s) => IN_POCKET[s])), body: { y: 3 } }, 180);
    for (let i = 0; i < 3; i += 1) {
      const pose = { torso: i % 2 ? 5 : 3 };
      if (sides.includes("r")) Object.assign(pose, { "upper-r": i % 2 ? -2 : -7, "fore-r": i % 2 ? 24 : 16 });
      if (sides.includes("l")) Object.assign(pose, { "upper-l": i % 2 ? 7 : 2, "fore-l": i % 2 ? -16 : -24 });
      await this.to(pose, 170, "ease-in-out");
    }
  },

  // Shows hands again that went into the pocket.
  handsOut(sides) {
    for (const s of sides) {
      const h = this.joints[`hand-${s}`];
      h.getAnimations().forEach((a) => a.cancel());
      h.style.opacity = 1;
    }
  },

  // The hands come out of the pockets, each holding its item ({ r: "axe" })
  // still tiny, and lift into the pose while the items stretch to full size.
  async pullOut(items, pose = this.show, grip = "hold", ms = 720) {
    const sides = Object.keys(items);
    this.face("surprised");
    for (const [side, name] of Object.entries(items)) {
      this.hand(side, grip);
      const p = this.propEl(name);
      p.getAnimations().forEach((a) => a.cancel());
      p.style.opacity = 1;
      p.style.transform = "scale(0.12)";
    }
    this.handsOut(sides);
    this.eyesBusy = false;
    const lift = this.to({ head: -4, torso: 0, body: { y: -4 }, ...pose }, ms, SMOOTH);
    lift.catch(ignore);
    await Promise.all(Object.values(items).map((name) => this.set(this.propEl(name), [
      { opacity: 1, transform: "scale(0.12)" },
      { opacity: 1, transform: "scale(0.35)", offset: 0.35 },
      { opacity: 1, transform: "scale(1.18)", offset: 0.85 },
      { opacity: 1, transform: "scale(1)" },
    ], { duration: ms + 40, easing: "ease-out" })));
    await lift;
  },

  // Brings the little animations of an item (a prop name or an element) to
  // life while he holds it. Returns a function that stops them.
  liven(name) {
    const prop = name.dataset ? name : this.propEl(name);
    const runs = Object.entries(FX).map(([part, [frames, opts]]) => this.part(part, prop)?.animate(frames, { iterations: Infinity, ...opts })).filter(Boolean);
    return () => runs.forEach((a) => a.cancel());
  },

  // Holds the item up and shakes it a little, proud of it.
  async showOff(name) {
    this.face(name === "heart" || name === "duck" ? "grin" : name === "skeleton" ? "surprised" : name === "check" ? "wink" : "laugh");
    const still = this.liven(name);
    try {
      for (let i = 0; i < 3; i += 1) await this.to({ "hand-r": this.show["hand-r"] + (i % 2 ? -12 : 4) }, 260, "ease-in-out");
      await this.wait(700);
    } finally {
      still();
    }
  },

  // Lowers the hands to the pockets while the items shrink, and puts them away.
  async putBack(items) {
    const sides = Object.keys(items);
    this.face("smirk");
    const down = this.to({ head: 10, torso: 3, ...Object.assign({}, ...sides.map((s) => AT_POCKET[s])) }, 600, SMOOTH);
    down.catch(ignore);
    await Promise.all(Object.values(items).map((name) => this.set(this.propEl(name), [{ opacity: 1, transform: "scale(1)" }, { opacity: 1, transform: "scale(0.12)" }], { duration: 600, easing: "ease-in" })));
    await down;
    for (const s of sides) this.joints[`hand-${s}`].animate([{ opacity: 1 }, { opacity: 0 }], { duration: 140, fill: "forwards" });
    await this.wait(160);
    for (const name of Object.values(items)) {
      const p = this.propEl(name);
      p.style.opacity = 0;
      p.style.transform = "scale(0)";
    }
    await this.wait(200);
    this.handsOut(sides);
  },

  // Reaches into his pocket and pulls out something far too big for it.
  async pocket(item = pick(this.items)) {
    this.stow(true);
    await this.reach(["r"]);
    await this.pullOut({ r: item });
    await (this.flourish?.(item) ?? this.showOff(item));
    await this.putBack({ r: item });
    this.stow(false);
    await this.idle();
  },

  // --------------------------------------------------------------- claws --

  // Claws come out of both fists. A hand that holds something keeps holding
  // it (the item covers those claws); free hands go up and slash.
  async claws() {
    this.stow(true);
    const leftFree = this.free("l");
    this.face("angry");
    this.hand("r", "fist");
    if (leftFree) this.hand("l", "fist");
    await this.to({
      "upper-r": -72, "fore-r": -48, "hand-r": -10, head: -4, body: { y: 4 },
      ...(leftFree ? { "upper-l": 72, "fore-l": 48, "hand-l": 10 } : {}),
    }, 380);
    await Promise.all(this.partsAll("claws").map((c) => this.set(c, [{ transform: `scaleY(${this.clawRest})` }, { transform: "scaleY(1.15)" }, { transform: "scaleY(1)" }], { duration: 230, easing: "ease-out" })));
    this.face("smirk");
    // A drop of blood falls from claws that have one (the brawler's).
    for (const drop of this.partsAll("drip")) {
      drop.animate([{ opacity: 1, transform: "translateY(0)" }, { opacity: 1, transform: "translateY(30px)", offset: 0.8 }, { opacity: 0, transform: "translateY(38px)" }], { duration: 700, delay: 200, easing: "ease-in" });
    }
    const flash = () => this.partsAll("sparks").forEach((sp) => sp.animate([{ opacity: 0 }, { opacity: 1 }, { opacity: 0.2 }, { opacity: 1 }, { opacity: 0 }], { duration: 800 }));
    flash();
    await this.to({ "upper-r": -96, "fore-r": -30, ...(leftFree ? { "upper-l": 96, "fore-l": 30 } : {}) }, 260, SNAP);
    // Slashes through the air, one arm after the other.
    for (let i = 0; i < 2; i += 1) {
      await this.to({ "upper-r": -70, "fore-r": -10, "hand-r": 6, ...(leftFree ? { "upper-l": 100, "fore-l": 36, "hand-l": 12 } : {}) }, 160, "ease-in");
      await this.to({ "upper-r": -100, "fore-r": -36, "hand-r": -12, ...(leftFree ? { "upper-l": 70, "fore-l": 10, "hand-l": -6 } : {}) }, 220, SNAP);
    }
    flash();
    await this.wait(700);
    await Promise.all(this.partsAll("claws").map((c) => this.set(c, [{ transform: "scaleY(1)" }, { transform: `scaleY(${this.clawRest})` }], { duration: 200, easing: "ease-in" })));
    this.stow(false);
    await this.idle();
  },
};
