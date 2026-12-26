// The chill guy: shirtless, cigarette, both hands free. Weapons in his
// pocket, a motorbike, dumbbells and a basketball. (The file layout is
// explained in hacker.js.)

import { clamp, ignore, rand, SNAP } from "./rig.js";

const FLOOR_BALL = 390; // where the ball's middle is when it touches the floor
const move = (p) => ({ transform: `translate(${p.x}px, ${p.y}px)` });

// Frames of a ball flying from a to b along a parabola that peaks lift
// units above the higher of the two (keyframes are evenly spaced in time,
// so with linear easing this is a real throw).
const arc = (a, b, lift, n = 16) => {
  const c = Math.min(a.y, b.y) - 2 * lift;
  return Array.from({ length: n + 1 }, (_, i) => {
    const t = i / n;
    return move({ x: a.x + (b.x - a.x) * t, y: (1 - t) ** 2 * a.y + 2 * (1 - t) * t * c + t ** 2 * b.y });
  });
};

// Fists up by his chin, ready to punch toward his front (local +x).
const GUARD = { "upper-l": -22, "fore-l": -122, "hand-l": 0, "upper-r": 18, "fore-r": 128, "hand-r": 0, torso: 0, head: 6, body: { y: 4 }, "thigh-l": 6, "thigh-r": -6 };
const JAB = { "upper-r": -88, "fore-r": -4, "hand-r": -4, torso: 4, head: 4 };
const CROSS = { "upper-l": -84, "fore-l": -10, "hand-l": 0, torso: 12, head: 8, body: { x: 26, y: 4 } };
const HOOK = { "upper-r": -78, "fore-r": -64, "hand-r": -10, torso: -4 };
// Hands low and out to the sides, turning the skipping rope.
const SKIP = { "upper-l": 18, "fore-l": -34, "hand-l": 10, "upper-r": -18, "fore-r": 34, "hand-r": -10 };

// Riding the cruiser: sitting low and leaning back, feet forward on the
// floorboards, right hand on the pull-back bar, left hand resting on his
// thigh. The angles come from the drawing: seat top at y 266, floorboards at
// y 318, grip at (116, 194).
const SEAT = 25; // how far he drops (body y) to sit on the seat
const RIDING = {
  body: { y: SEAT }, torso: -6, head: -2,
  "thigh-l": -103, "shin-l": 74, "foot-l": 29, "thigh-r": -103, "shin-r": 74, "foot-r": 29,
  "upper-r": -13, "fore-r": -95, "hand-r": 6, "upper-l": -35, "fore-l": -35, "hand-l": 0,
};

export default {
  held: {},
  items: ["axe", "katana", "nunchaku"],

  ambient() {
    this.every(650, () => this.puff(this.tipPoint(), 1, 1));
  },

  // A click during the skipping rope stops his hops and the turning hands.
  reset() {
    for (const n of ["body", "hand-l", "hand-r"]) this.joints[n].getAnimations().forEach((a) => a.effect.composite === "add" && a.cancel());
  },

  moves: {
    tipPoint() {
      const tip = this.part("tip");
      return tip ? this.at(tip, +tip.getAttribute("cx"), +tip.getAttribute("cy")) : { x: 0, y: 0 };
    },

    mouthPoint() {
      return this.at(this.joints.head, 0, 103);
    },

    sweat(on) {
      const el = this.part("sweat");
      return this.set(el, on
        ? [{ opacity: 0, transform: "translateY(-3px)" }, { opacity: 1, transform: "translateY(0)" }]
        : [{ opacity: 1, transform: "translateY(0)" }, { opacity: 0, transform: "translateY(5px)" }], { duration: on ? 400 : 600 }).catch(ignore);
    },

    // Lights his cigarette: a lighter from his pocket, held right under the
    // cigarette tip (the arm is solved to reach it), a strike, the flame,
    // the tip catches and glows, a big exhale. Then a proper drag with his
    // fingers on the cigarette.
    async smoke() {
      const tip = this.part("tip");
      const ember = this.part("ember");
      const tipAt = (dx = 0) => this.local("torso", tip, +tip.getAttribute("cx") + dx, +tip.getAttribute("cy"));
      const exhale = (n) => {
        for (let i = 0; i < n; i += 1) setTimeout(() => this.alive && this.puff(this.mouthPoint(), rand(1.3, 1.9), 1.4), i * 120);
      };
      // The lighter is drawn upright for the "show" turn of the hand.
      const turn = this.show["upper-r"] + this.show["fore-r"] + this.show["hand-r"];
      this.face("neutral");
      await this.to({ head: 6, torso: 0 }, 300);
      // The top of the flame sits about 46 units above the grip.
      const end = tipAt();
      const light = this.reachPose("r", { x: end.x + 1, y: end.y + 46 }, turn, -1);
      await this.reach(["r"]);
      await this.pullOut({ r: "lighter" }, { ...light, head: 6, torso: 0, body: {} }, "hold", 760);
      const flame = this.part("flame", this.propEl("lighter"));
      this.eyesBusy = true;
      this.eyes(-1.4, 2.2); // looking at the flame
      await this.to({ "hand-r": light["hand-r"] - 8 }, 90); // the thumb strikes
      await this.to({ "hand-r": light["hand-r"] }, 90);
      await this.set(flame, [{ opacity: 0, transform: "scale(.2)" }, { opacity: 1, transform: "scale(1.35)", offset: 0.6 }, { opacity: 1, transform: "scale(1)" }], { duration: 260 });
      const flicker = flame.animate([{ transform: "scale(1, 1)" }, { transform: "scale(.88, 1.14)" }, { transform: "scale(1.06, .92)" }], { duration: 220, iterations: Infinity, direction: "alternate" });
      try {
        this.face("sleepy");
        // The tip catches: it glows with each pull, and smoke rises from it.
        ember.animate([{ transform: "scale(1)" }, { transform: "scale(1.9, 1.4)" }], { duration: 300, iterations: 4, direction: "alternate" });
        for (let i = 0; i < 3; i += 1) setTimeout(() => this.alive && this.puff(this.tipPoint(), 0.7, 1), 250 + i * 280);
        await this.wait(1200);
      } finally {
        flicker.cancel();
      }
      await this.set(flame, [{ opacity: 1 }, { opacity: 0 }], { duration: 120 }); // the lid snaps shut
      this.eyesBusy = false;
      this.face("smirk");
      await this.to({ head: -8 }, 300);
      exhale(6);
      await this.wait(800);
      await this.putBack({ r: "lighter" });
      await this.drag();
    },

    // A drag: he pulls the claws of that hand in (so he doesn't stab
    // himself), fingers on the cigarette from below, the tip glows, out.
    async drag() {
      const tip = this.part("tip");
      const ember = this.part("ember");
      const tipAt = (dx = 0) => this.local("torso", tip, +tip.getAttribute("cx") + dx, +tip.getAttribute("cy"));
      const exhale = (n) => {
        for (let i = 0; i < n; i += 1) setTimeout(() => this.alive && this.puff(this.mouthPoint(), rand(1.3, 1.9), 1.4), i * 120);
      };
      const sheath = this.joints["hand-r"].querySelector('[data-part="claws"]');
      const rest = `scaleY(${this.clawRest})`;
      await this.to({ head: 0, torso: 0 }, 250);
      await this.set(sheath, [{ transform: rest }, { transform: "scaleY(0)" }], { duration: 160 });
      this.hand("r", "hold");
      await this.to(this.reachPose("r", tipAt(-10), -140, -1), 420);
      this.face("sleepy");
      ember.animate([{ transform: "scale(1)" }, { transform: "scale(1.8, 1.3)" }, { transform: "scale(1)" }], { duration: 1000 });
      await this.wait(1000);
      await this.idle({ head: -10 }, 380);
      this.face("smirk");
      exhale(5);
      await this.set(sheath, [{ transform: "scaleY(0)" }, { transform: rest }], { duration: 200 });
      await this.wait(700);
      await this.idle({}, 300);
    },

    // ---------------------------------------------------------- weapons --
    // What he does with each weapon after pulling it out of his pocket.

    flourish(item) {
      if (item === "axe") return this.chop();
      if (item === "katana") return this.slash();
      if (item === "nunchaku") return this.twirl();
      return this.showOff(item);
    },

    // Two big overhead chops with the axe.
    async chop() {
      this.face("angry");
      const still = this.liven("axe");
      try {
        for (let i = 0; i < 2; i += 1) {
          await this.to({ "upper-r": -178, "fore-r": -4, "hand-r": -28, torso: -5, head: -8, body: { y: -4 } }, 320, "ease-out");
          await this.to({ "upper-r": -62, "fore-r": -26, "hand-r": 4, torso: 6, head: 8, body: { y: 10 } }, 150, "ease-in");
          await this.to({ body: { y: 6 } }, 70);
          await this.to({ body: { y: 10 } }, 90);
        }
        this.face("laugh");
        await this.to({ ...this.show, torso: 0, head: -4, body: { y: -4 } }, 300, SNAP);
        await this.wait(500);
      } finally {
        still();
      }
    },

    // Two fast diagonal slashes with the katana.
    async slash() {
      this.face("angry");
      const still = this.liven("katana");
      try {
        for (let i = 0; i < 2; i += 1) {
          await this.to({ "upper-r": -165, "fore-r": -30, "hand-r": -10, torso: -3, head: -6 }, 240, "ease-out");
          await this.to({ "upper-r": -50, "fore-r": 20, "hand-r": 20, torso: 5, head: 6 }, 140, "ease-in");
        }
        this.face("smirk");
        await this.to({ ...this.show, torso: 0, head: -4 }, 280, SNAP);
        await this.wait(600);
      } finally {
        still();
      }
    },

    // Twirls the nunchaku around while his arm circles.
    async twirl() {
      this.face("smirk");
      const still = this.liven("nunchaku");
      try {
        for (const [u, fo] of [[-90, -30], [-140, -20], [-170, 10], [-120, -50], [-80, -20], [-140, -20]]) {
          await this.to({ "upper-r": u, "fore-r": fo, "hand-r": 0 }, 200, "ease-in-out");
        }
        this.face("wink");
        await this.to({ ...this.show }, 260);
        await this.wait(500);
      } finally {
        still();
      }
    },

    // ------------------------------------------------------- motorbike --

    // Fishes in his pocket and tosses something tiny on the floor that
    // grows into a big black cruiser. He settles in, fires it up, cruises
    // off the roomy side of the stage, comes back in from the other side
    // with a low biker wave, stops in the middle, and the bike shrinks back
    // into his pocket.
    async ride() {
      const w = this.stageWidth();
      const dir = this.roomySide();
      const bike = this.part("bike");
      const shadow = this.part("shadow");
      const pipe = this.part("pipe");
      const wide = `translateX(${45 * dir}px) scaleX(5.4)`;
      const exhaust = (n) => {
        for (let i = 0; i < n; i += 1) setTimeout(() => this.alive && this.puff(this.at(pipe, -210, 364), rand(1, 1.6), -dir), i * 90);
      };
      // The bike is long: first walk to where it fits on the stage.
      const start = dir > 0 ? 225 : w - 225;
      if (Math.abs(this.state.root - start) > 20) await this.walkTo(start);
      if ((this.state.flip ?? 1) !== dir) await this.to({ flip: dir }, 220);
      await this.reach(["r"]);
      this.handsOut(["r"]);
      this.eyesBusy = false;
      this.hand("r", "open");
      this.face("grin");
      await this.to({ "upper-r": -60, "fore-r": -30, "hand-r": -20, head: 0, torso: 0, body: {} }, 240, SNAP);
      await this.set(bike, [{ opacity: 1, transform: "scale(0.05)" }, { opacity: 1, transform: "scale(1.08)", offset: 0.7 }, { opacity: 1, transform: "scale(1)" }], { duration: 620, easing: "ease-out" });
      shadow.animate([{ transform: "none" }, { transform: wide }], { duration: 300, fill: "forwards" });
      // Swing a leg over and settle into the seat.
      this.face("smirk");
      this.hand("r", "fist");
      this.hand("l", "open");
      await this.to({ body: { y: -24 }, "thigh-l": -70, "shin-l": 70, "thigh-r": -20, "shin-r": 20, "upper-r": -40, "fore-r": -60, torso: 0 }, 300, "ease-out");
      await this.to(RIDING, 380, "ease-in");
      const runs = [];
      let fumes = 0;
      try {
        // Fire it up: a few throttle blips, the heavy bike rocks, smoke.
        for (let i = 0; i < 3; i += 1) {
          exhaust(2);
          await this.to({ ride: -0.8, "hand-r": -10, body: { y: SEAT - 1.5 } }, 120);
          await this.to({ ride: 0, "hand-r": 6, body: { y: SEAT } }, 200);
        }
        // Cruise. The wheels spin forward (the drawing faces right and flip
        // mirrors it, so a positive turn is always forward), and the
        // suspension bobs a little.
        for (const wl of this.partsAll("wheel")) runs.push(wl.animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], { duration: 520, iterations: Infinity }));
        runs.push(this.joints.ride.animate([{ transform: "translateY(0)" }, { transform: "translateY(-1.6px)" }], { duration: 340, iterations: Infinity, direction: "alternate", easing: "ease-in-out", composite: "add" }));
        fumes = setInterval(() => exhaust(1), 200);
        const away = dir > 0 ? w + 220 : -220;
        await this.to({ root: away }, Math.abs(away - this.state.root) * 3.6 + 400, "ease-in");
        clearInterval(fumes);
        await this.wait(800);
        await this.to({ root: dir > 0 ? -300 : w + 300 }, 1);
        fumes = setInterval(() => exhaust(1), 200);
        const go = this.to({ root: w / 2 - 20 * dir }, 2600, "ease-out");
        go.catch(ignore);
        // The biker wave, once he is back in view: left hand low and out.
        await this.wait(1250);
        this.hand("l", "point");
        this.face("smirk");
        await this.to({ "upper-l": 14, "fore-l": -4, "hand-l": -6, head: 6 }, 320);
        await this.to({ "hand-l": 12, head: -2 }, 220);
        await this.to({ "hand-l": -6 }, 220);
        await this.wait(500);
        this.hand("l", "open");
        await this.to({ "upper-l": RIDING["upper-l"], "fore-l": RIDING["fore-l"], "hand-l": 0, head: RIDING.head }, 360);
        await go;
      } finally {
        runs.forEach((a) => a.cancel());
        clearInterval(fumes);
      }
      // Brake: the front dips, and settles.
      await this.to({ ride: 1.2 }, 160);
      await this.to({ ride: 0 }, 240);
      this.face("grin");
      // Off the bike, a snap of the fingers, and it shrinks into his pocket.
      await this.to({ body: { y: -24 }, "thigh-l": -30, "thigh-r": -60, "shin-l": 30, "shin-r": 60, torso: 0 }, 300, "ease-out");
      await this.idle({}, 280);
      this.hand("r", "point");
      await this.to({ "upper-r": -40, "fore-r": -20, "hand-r": -10 }, 220);
      shadow.animate([{ transform: wide }, { transform: "none" }], { duration: 300, fill: "forwards" });
      await this.set(bike, [{ opacity: 1, transform: "scale(1)" }, { opacity: 1, transform: "scale(0.05)" }], { duration: 420, easing: "ease-in" });
      bike.style.opacity = 0;
      bike.style.transform = "scale(0)";
      this.hand("r", "open");
      await this.to({ "upper-r": -4, "fore-r": 14, "hand-r": 6, head: 10 }, 300);
      await this.idle();
    },

    // ---------------------------------------------- calm activities --

    // Rolls his shoulders, twice, loosening up.
    async shoulders() {
      this.face("sleepy");
      for (let i = 0; i < 2; i += 1) {
        await this.to({ "upper-l": 16, "upper-r": -16, body: { y: -5 }, head: -4 }, 320, "ease-in-out");
        await this.to({ "upper-l": 4, "upper-r": -4, body: { y: 2 }, head: 4 }, 320, "ease-in-out");
      }
      this.face("smirk");
      await this.idle({}, 300);
    },

    // Cracks his neck: one side, crack, the other side, crack.
    async neckCrack() {
      this.face("neutral");
      for (const a of [16, -16]) {
        await this.to({ head: a }, 420);
        await this.to({ head: a * 1.25 }, 90);
        const n = this.at(this.joints.head, a > 0 ? 24 : -24, 128);
        this.float(n, "crack", "#E9E1CF", 8, a > 0 ? 1 : -1);
        await this.wait(250);
      }
      this.face("smirk");
      await this.to({ head: 0 }, 300);
      await this.wait(300);
    },

    // Holds up a fist and lets the claws slide all the way out to look at them.
    async checkClaws() {
      const sheath = this.joints["hand-r"].querySelector('[data-part="claws"]');
      this.face("neutral");
      await this.to({ "upper-r": -24, "fore-r": -122, "hand-r": 4, head: -6 }, 420);
      this.gaze(2.4, -1.8);
      await this.set(sheath, [{ transform: `scaleY(${this.clawRest})` }, { transform: "scaleY(1)" }], { duration: 500, easing: "ease-out" });
      this.spark(this.wrist("r", -110), 3, "#fff");
      this.face("smirk");
      for (let i = 0; i < 2; i += 1) await this.to({ "hand-r": i % 2 ? 4 : -14 }, 300, "ease-in-out");
      await this.wait(500);
      await this.set(sheath, [{ transform: "scaleY(1)" }, { transform: `scaleY(${this.clawRest})` }], { duration: 300, easing: "ease-in" });
      this.gaze();
      await this.idle({}, 400);
    },

    // Earbuds in: he nods along to the music and taps his foot.
    async music() {
      const buds = this.part("buds");
      await this.set(buds, [{ opacity: 0 }, { opacity: 1 }], { duration: 200 });
      this.face("sleepy");
      const beat = 330;
      for (let i = 0; i < 12; i += 1) {
        await this.to({ head: 7, "foot-r": -12, body: { y: 3 } }, beat / 2, "ease-out");
        await this.to({ head: -1, "foot-r": 0, body: { y: 0 } }, beat / 2, "ease-in");
        if (i % 3 === 0) this.float(this.at(this.joints.head, rand(-20, 30), 50), i % 2 ? "\u266A" : "\u266B", "#E9E1CF", 15, rand(-1, 1));
        if (i === 6) this.face("smirk");
      }
      await this.set(buds, [{ opacity: 1 }, { opacity: 0 }], { duration: 200 });
      await this.idle({}, 300);
    },

    // ------------------------------------------------------- heavy bag --

    // A heavy bag drops in from above. He puts his fists up and works it:
    // jabs, a cross, a hook, and a big haymaker that sends it swinging.
    async heavyBag() {
      const dir = this.roomySide();
      const bag = this.part("hbag");
      const swing = this.part("hbag-swing");
      await this.to({ flip: dir }, 200);
      this.part("hbag-at").style.transform = `translateX(${this.state.root + dir * 160}px)`;
      this.face("grin");
      const sway = (deg, ms = 700) => swing.animate([{ transform: "rotate(0deg)" }, { transform: `rotate(${-deg * dir}deg)` }, { transform: `rotate(${deg * dir * 0.4}deg)` }, { transform: "rotate(0deg)" }], { duration: ms, easing: "ease-out", composite: "add" });
      await this.set(bag, [{ opacity: 1, transform: "translateY(-420px)" }, { opacity: 1, transform: "translateY(0)" }], { duration: 650, easing: "ease-in" });
      sway(3, 600);
      this.hand("l", "fist");
      this.hand("r", "fist");
      this.face("angry");
      await this.to(GUARD, 320);
      const hit = async (pose, side, deg) => {
        await this.to(pose, 110, "ease-out");
        sway(deg);
        this.spark(this.wrist(side, 30), 4, "#fff");
        await this.to(GUARD, 190);
      };
      for (const [pose, side, deg] of [[JAB, "r", 5], [JAB, "r", 5], [CROSS, "l", 9], [HOOK, "r", 7], [JAB, "r", 5], [CROSS, "l", 9]]) await hit(pose, side, deg);
      // The haymaker: wind up, step in, and swing.
      await this.to({ "upper-r": 30, "fore-r": 70, "hand-r": 0, torso: -10, head: 2 }, 260);
      this.face("laugh");
      await this.to({ ...JAB, torso: 10, body: { x: 22, y: 4 } }, 140, "ease-in");
      sway(22, 1500);
      this.spark(this.wrist("r", 30), 8, "#fff");
      await this.to(GUARD, 300);
      this.sweat(true);
      this.face("smirk");
      await this.idle({}, 400);
      await this.wait(900);
      await this.set(bag, [{ opacity: 1, transform: "translateY(0)" }, { opacity: 1, transform: "translateY(-420px)" }], { duration: 600, easing: "ease-in" });
      bag.style.opacity = 0;
      this.sweat(false);
    },

    // ------------------------------------------------------ shadowbox --

    // Boxes his own shadow: bobs, weaves, steps in and out, throws
    // combinations into the air, turns around and goes again.
    async shadowbox() {
      this.hand("l", "fist");
      this.hand("r", "fist");
      this.face("angry");
      await this.to(GUARD, 300);
      const bob = { ...GUARD, body: { y: 22 }, torso: 8, head: 10, "thigh-l": 24, "shin-l": -40, "thigh-r": -24, "shin-r": 40 };
      const weave = { ...GUARD, body: { x: -10, y: 8 }, torso: -10, head: -4 };
      const step = (x) => ({ ...GUARD, body: { x, y: 4 } });
      const plan = [JAB, GUARD, JAB, GUARD, CROSS, GUARD, bob, GUARD, weave, GUARD, step(16), HOOK, step(0), "turn", JAB, GUARD, CROSS, GUARD, bob, GUARD, HOOK, GUARD];
      for (const s of plan) {
        if (s === "turn") {
          await this.to({ flip: -(this.state.flip ?? 1) }, 200);
          continue;
        }
        const fast = s === JAB || s === CROSS || s === HOOK;
        await this.to({ ...GUARD, ...s }, fast ? 120 : 220, fast ? "ease-out" : "ease-in-out");
      }
      this.face("smirk");
      await this.idle({}, 400);
      for (let i = 0; i < 4; i += 1) setTimeout(() => this.puff(this.mouthPoint(), rand(1.2, 1.6), 1.2), i * 120);
      await this.wait(700);
    },

    // ----------------------------------------------------- skipping rope --

    // Skips rope: the rope goes over his head and under his feet while he
    // hops, then faster, then he stops and puts it away.
    async rope() {
      const ropeEl = this.part("rope");
      const top = this.part("rope-top");
      const low = this.part("rope-low");
      this.face("grin");
      await this.reach(["l", "r"]);
      await this.pullOut({ l: "handle-l", r: "handle-r" }, { ...SKIP, head: 0 }, "fist");
      // The rope's ends are at the bottom of the handles.
      const end = (side) => this.local("torso", this.joints[`hand-${side}`], side === "r" ? 59 : -59, 286);
      const a = end("l");
      const b = end("r");
      const y = (a.y + b.y) / 2;
      const arc = (t) => {
        const c = (4 * t - y) / 3;              // a cubic whose middle reaches height t
        return `M${a.x} ${a.y} C${a.x - 20} ${c} ${b.x + 20} ${c} ${b.x} ${b.y}`;
      };
      top.setAttribute("d", arc(8));
      low.setAttribute("d", arc(412));
      for (const el of [top, low]) {
        el.setAttribute("vector-effect", "non-scaling-stroke");
        el.style.transformOrigin = `0px ${y}px`;
      }
      ropeEl.style.opacity = 1;
      const runs = [];
      const go = (el, frames, opts) => {
        const a = el.animate(frames, opts);
        runs.push(a);
        return this.guard(a.finished.catch(ignore));
      };
      const spin = (ms, n) => Promise.all([
        go(top, [
          { transform: "scaleY(1)", offset: 0, easing: "ease-in" }, { transform: "scaleY(0)", offset: 0.25 },
          { transform: "scaleY(0)", offset: 0.75, easing: "ease-out" }, { transform: "scaleY(1)", offset: 1 },
        ], { duration: ms, iterations: n }),
        go(low, [
          { transform: "scaleY(0)", offset: 0 }, { transform: "scaleY(0)", offset: 0.25, easing: "ease-out" },
          { transform: "scaleY(1)", offset: 0.5, easing: "ease-in" }, { transform: "scaleY(0)", offset: 0.75 }, { transform: "scaleY(0)", offset: 1 },
        ], { duration: ms, iterations: n }),
        // He is in the air while the rope passes under his feet.
        go(this.joints.body, [
          { transform: "translateY(0)", offset: 0 }, { transform: "translateY(0)", offset: 0.3, easing: "ease-out" },
          { transform: "translateY(-16px)", offset: 0.5, easing: "ease-in" }, { transform: "translateY(0)", offset: 0.7 }, { transform: "translateY(0)", offset: 1 },
        ], { duration: ms, iterations: n, composite: "add" }),
        go(this.joints["hand-l"], [{ transform: "rotate(0deg)" }, { transform: "rotate(-14deg)" }, { transform: "rotate(0deg)" }], { duration: ms, iterations: n, composite: "add" }),
        go(this.joints["hand-r"], [{ transform: "rotate(0deg)" }, { transform: "rotate(14deg)" }, { transform: "rotate(0deg)" }], { duration: ms, iterations: n, composite: "add" }),
      ]);
      try {
        top.style.transform = "scaleY(1)";
        low.style.transform = "scaleY(0)";
        await spin(620, 6);
        this.face("laugh");
        this.sweat(true);
        await spin(420, 8);
      } finally {
        ropeEl.style.opacity = 0;
        runs.forEach((a) => a.cancel());   // stops the hopping if a click cut it short
      }
      this.face("smirk");
      await this.putBack({ l: "handle-l", r: "handle-r" });
      this.sweat(false);
      await this.idle();
    },

    // -------------------------------------------------------- speed bag --

    // A speed bag comes down next to his head. He drums it with both fists
    // in little circles, faster and faster, and ends with a big one.
    async speedBag() {
      const dir = this.roomySide();
      const rig = this.part("sbag");
      const ball = this.part("sbag-ball");
      await this.to({ flip: dir }, 200);
      this.part("sbag-at").style.transform = `translateX(${this.state.root + dir * 66}px)`;
      await this.set(rig, [{ opacity: 1, transform: "translateY(-240px)" }, { opacity: 1, transform: "translateY(0)" }], { duration: 500, easing: "ease-in" });
      this.hand("l", "fist");
      this.hand("r", "fist");
      this.face("angry");
      this.gaze(2.4, -0.6);
      await this.to(GUARD, 300);
      const near = this.local("torso", ball, -16 * dir, 74);
      const fist = (side, k) => {
        const a = (k * Math.PI) / 2;
        return this.reachPose(side, { x: near.x - 6 + 8 * Math.cos(a), y: near.y + 8 * Math.sin(a) }, -90, side === "r" ? -1 : 1);
      };
      const rattle = ball.animate([{ transform: "rotate(-40deg)" }, { transform: `rotate(40deg)` }], { duration: 130, iterations: Infinity, direction: "alternate", easing: "ease-in-out" });
      try {
        for (let k = 0; k < 20; k += 1) {
          const side = k % 2 ? "l" : "r";
          await this.to({ ...fist(side, k), ...(side === "r" ? { "upper-l": GUARD["upper-l"], "fore-l": GUARD["fore-l"] } : { "upper-r": GUARD["upper-r"], "fore-r": GUARD["fore-r"] }) }, k < 10 ? 150 : 100, "ease-in-out");
          if (k === 10) rattle.updatePlaybackRate(1.6);
        }
        this.face("laugh");
        await this.to({ ...fist("r", 0), torso: 8 }, 120, "ease-out");
        rattle.updatePlaybackRate(3);
        await this.to(GUARD, 300);
        await this.wait(700);
      } finally {
        rattle.cancel();
      }
      this.gaze();
      this.face("smirk");
      await this.idle({}, 400);
      await this.set(rig, [{ opacity: 1, transform: "translateY(0)" }, { opacity: 1, transform: "translateY(-240px)" }], { duration: 500, easing: "ease-in" });
      rig.style.opacity = 0;
    },

    // ----------------------------------------------------------- sharpen --

    // Takes a whetstone from his pocket and sharpens his claws on it,
    // sparks flying, then holds them up to the light and blows on them.
    async sharpen() {
      const sheath = this.joints["hand-r"].querySelector('[data-part="claws"]');
      this.face("neutral");
      await this.reach(["l"]);
      await this.pullOut({ l: "stone" }, this.reachPose("l", { x: -10, y: 214 }, -90, 1), "fist");
      const face = this.propEl("stone").querySelector("g g g");
      const on = (x) => this.local("torso", face, x, -7);
      // The claws touch the stone 50 units past the grip.
      const T = 62;
      const grip = (x) => {
        const c = on(x);
        const r = (T * Math.PI) / 180;
        return this.reachPose("r", { x: c.x + 53 * Math.sin(r), y: c.y - 53 * Math.cos(r) }, T, -1);
      };
      this.hand("r", "fist");
      await this.to(grip(56), 420);
      await this.set(sheath, [{ transform: `scaleY(${this.clawRest})` }, { transform: "scaleY(1)" }], { duration: 300 });
      this.gaze(1.6, 2.6);
      this.face("doubt");
      for (let k = 0; k < 5; k += 1) {
        await this.to(grip(56), 200, "ease-in-out");
        const stroke = this.to(grip(6), 300, "ease-in");
        stroke.catch(ignore);
        for (const x of [40, 20]) setTimeout(() => this.spark(this.at(face, x, -7), 4), x === 40 ? 100 : 200);
        await stroke;
      }
      // A look at the edge, and a blow.
      this.face("smirk");
      this.gaze(2.4, -2);
      await this.to({ "upper-r": -24, "fore-r": -122, "hand-r": 4, head: -6 }, 400);
      this.spark(this.wrist("r", -110), 3, "#fff");
      await this.wait(500);
      for (let i = 0; i < 3; i += 1) setTimeout(() => this.puff(this.mouthPoint(), 0.8, 1.6), i * 90);
      await this.wait(600);
      this.gaze();
      await this.set(sheath, [{ transform: "scaleY(1)" }, { transform: `scaleY(${this.clawRest})` }], { duration: 300 });
      await this.putBack({ l: "stone" });
      await this.idle();
    },

    // --------------------------------------------------------- workout --

    // Pulls a dumbbell out of each pocket: curls, overhead presses, squats.
    async dumbbells() {
      const items = { l: "dumbbell-l", r: "dumbbell-r" };
      const down = { "upper-l": 10, "fore-l": -6, "hand-l": 0, "upper-r": -10, "fore-r": 6, "hand-r": 0 };
      await this.reach(["l", "r"]);
      await this.pullOut(items, { ...down, head: 0 }, "fist");
      this.face("angry");
      for (let i = 0; i < 4; i += 1) {
        const r = i % 2 === 0;
        await this.to(r ? { "fore-r": 142, "hand-r": -12, head: 3 } : { "fore-l": -142, "hand-l": 12, head: -3 }, 340, "ease-out");
        await this.to(r ? { "fore-r": 6, "hand-r": 0 } : { "fore-l": -6, "hand-l": 0 }, 320, "ease-in");
      }
      const goal = { "upper-l": 95, "fore-l": 100, "upper-r": -95, "fore-r": -100, "hand-l": 0, "hand-r": 0, head: 0 };
      await this.to(goal, 380);
      for (let i = 0; i < 2; i += 1) {
        await this.to({ "upper-l": 166, "fore-l": 14, "upper-r": -166, "fore-r": -14, body: { y: -3 } }, 380, "ease-out");
        await this.to({ ...goal, body: {} }, 340, "ease-in");
      }
      this.sweat(true);
      await this.to(down, 320);
      for (let i = 0; i < 2; i += 1) {
        await this.to({ body: { y: 37 }, "thigh-l": 40, "shin-l": -80, "foot-l": 40, "thigh-r": -40, "shin-r": 80, "foot-r": -40, torso: 3, head: 4 }, 520, "ease-in-out");
        await this.to({ body: {}, "thigh-l": 0, "shin-l": 0, "foot-l": 0, "thigh-r": 0, "shin-r": 0, "foot-r": 0, torso: 0, head: 0 }, 440, "ease-in-out");
      }
      this.face("laugh");
      await this.wait(300);
      await this.putBack(items);
      this.sweat(false);
      await this.idle();
    },

    // Bodybuilding poses after the workout: double biceps, most muscular,
    // front lat spread, and a kiss for his right biceps.
    // Bodybuilding poses after the workout: double biceps, most muscular,
    // front lat spread, and a kiss for his right biceps. The muscles pump up
    // as he poses. Which muscle shows depends on where the arm points: with
    // the arm raised and bent the biceps peak is on the outer side; with the
    // arms down the biceps is on the inner side and the triceps outside.
    async posing() {
      const [peakL, peakR] = this.partsAll("biceps");
      const [innerL, innerR] = this.partsAll("biceps-in");
      const [triL, triR] = this.partsAll("triceps");
      const veins = this.partsAll("veins");
      const pecs = this.partsAll("pecs");
      const now = (el) => ({ opacity: +getComputedStyle(el).opacity, transform: getComputedStyle(el).transform === "none" ? "scale(1)" : getComputedStyle(el).transform });
      const grow = (els, size = 1, ms = 600) => Promise.all(els.map((el) => this.set(el, [
        now(el), { opacity: 1, transform: `scale(${size * 1.18})`, offset: 0.65 }, { opacity: 1, transform: `scale(${size})` },
      ], { duration: ms, easing: "ease-out" })));
      const shrink = (els, ms = 300) => Promise.all(els.map((el) => this.set(el, [now(el), { opacity: 0, transform: el.dataset.extra }], { duration: ms, easing: "ease-in" })));
      // A pump: the muscle swells a little more for a moment (on top of its size).
      const pump = (els, k = 1.14, ms = 260) => els.forEach((el) => el.animate([{ transform: "scale(1)" }, { transform: `scale(${k})` }, { transform: "scale(1)" }], { duration: ms, easing: "ease-in-out", composite: "add" }));
      const shake = async (pose, els, n = 3) => {
        for (let i = 0; i < n; i += 1) {
          if (i % 2 === 0) pump(els);
          await this.to({ ...pose, body: { y: (pose.body?.y ?? 0) - (i % 2 ? 0 : 2) } }, 130, "ease-in-out");
        }
      };
      this.hand("l", "fist");
      this.hand("r", "fist");
      this.face("grin");
      // Double biceps: arms up, the peaks swell and the veins show.
      const front = { "upper-l": 95, "fore-l": 112, "hand-l": 0, "upper-r": -95, "fore-r": -112, "hand-r": 0, head: 0, torso: 0, body: { y: -2 } };
      await this.to(front, 380, SNAP);
      this.face("angry");
      veins.forEach((v) => this.set(v, [{ opacity: 0 }, { opacity: 1 }], { duration: 500 }).catch(ignore));
      await grow([peakL, peakR], 1, 700);
      this.face("grin");
      await shake(front, [peakL, peakR], 4);
      await this.wait(400);
      // Most muscular: arms come down and in, so the peaks give way to the
      // inner biceps and the triceps, and the chest swells.
      this.face("angry");
      const crab = { "upper-l": -16, "fore-l": -56, "hand-l": -22, "upper-r": 16, "fore-r": 56, "hand-r": 22, head: 8, torso: 0, body: { y: 6 } };
      shrink([peakL, peakR], 260).catch(ignore);
      await this.to(crab, 360);
      await Promise.all([grow([innerL, innerR, triL, triR], 1, 500), grow(pecs, 1.2, 600)]);
      await shake(crab, [...pecs, innerL, innerR, triL, triR], 5);
      await this.wait(300);
      // Front lat spread: fists on the hips, elbows out.
      this.face("smirk");
      const lats = { "upper-l": 40, "fore-l": -92, "hand-l": -10, "upper-r": -40, "fore-r": 92, "hand-r": 10, head: -3, torso: 0, body: { y: -3 } };
      await this.to(lats, 380);
      pump([...pecs, triL, triR], 1.1, 500);
      await this.wait(700);
      // A kiss for the right biceps: that arm goes up again, so it shows the peak.
      this.face("wink");
      shrink([innerR, triR], 240).catch(ignore);
      await this.to({ "upper-r": -95, "fore-r": -118, "hand-r": 0, head: 12, body: { y: -2 } }, 360, SNAP);
      await grow([peakR], 1.1, 420);
      pump([peakR], 1.25, 420);
      await this.to({ head: 16 }, 200);
      await this.wait(600);
      await this.to({ head: 4 }, 200);
      this.face("laugh");
      // The pump fades.
      await shrink([peakL, peakR, innerL, innerR, triL, triR, ...pecs], 500);
      veins.forEach((v) => this.set(v, [{ opacity: 1 }, { opacity: 0 }], { duration: 400 }).catch(ignore));
      await this.idle();
    },

    // ------------------------------------------------------- basketball --

    // A hoop rises at the roomy side. He pulls a ball out of his pocket,
    // dribbles, jumps and shoots. Most shots go in.
    async basketball() {
      const w = this.stageWidth();
      const side = this.roomySide();
      for (const el of this.partsAll("hoop-side")) el.style.transform = side > 0 ? "" : `translateX(${w}px) scaleX(-1)`;
      const hoops = this.partsAll("hoop");
      const ball = this.part("ball");
      const spinner = this.part("spin");
      const held = this.propEl("basketball");
      const slot = this.joints["hand-r"].querySelector("[data-slot]");
      this.face("grin");
      await Promise.all(hoops.map((h) => this.set(h, [{ opacity: 1, transform: "scaleY(0)" }, { opacity: 1, transform: "scaleY(1.06)", offset: 0.8 }, { opacity: 1, transform: "scaleY(1)" }], { duration: 520, easing: "ease-out" })));
      const rimEl = this.part("rim");
      const rim = this.at(rimEl, +rimEl.getAttribute("cx"), +rimEl.getAttribute("cy"));
      const spot = clamp(rim.x - side * 250, 90, w - 90);
      if (Math.abs(spot - this.state.root) > 30) await this.walkTo(spot);
      await this.to({ flip: side }, 200);
      await this.reach(["r"]);
      await this.pullOut({ r: "basketball" });
      await this.wait(250);

      // Dribble: the ball leaves his hand and bounces on the floor.
      this.hand("r", "open");
      await this.to({ "upper-r": -28, "fore-r": -12, "hand-r": -8, head: 6, torso: 3, body: { y: 4 } }, 300);
      const top = this.at(slot, 0, 40);
      held.style.opacity = 0;
      held.style.transform = "scale(0)";
      ball.style.transform = move(top).transform;
      ball.style.opacity = 1;
      const floor = { x: top.x, y: FLOOR_BALL };
      for (let i = 0; i < 3; i += 1) {
        const fall = this.set(ball, [move(top), move(floor)], { duration: 230, easing: "ease-in" });
        await this.to({ "fore-r": -4, "hand-r": 4 }, 230);
        await fall;
        const rise = this.set(ball, [move(floor), move(top)], { duration: 230, easing: "ease-out" });
        await this.to({ "fore-r": -12, "hand-r": -8 }, 230);
        await rise;
      }

      // Catch, crouch, jump and shoot.
      ball.style.opacity = 0;
      held.style.opacity = 1;
      held.style.transform = "scale(1)";
      this.hand("r", "hold");
      this.face("smirk");
      await this.to({ ...this.show, body: { y: 14 }, "thigh-l": 24, "shin-l": -48, "foot-l": 24, "thigh-r": -24, "shin-r": 48, "foot-r": -24, head: -6, torso: 0 }, 320);
      await this.to({ "upper-r": -168, "fore-r": -14, "hand-r": -22, body: { y: -34 }, "thigh-l": 0, "shin-l": 0, "foot-l": 0, "thigh-r": 0, "shin-r": 0, "foot-r": 0, head: -10 }, 240, "ease-out");
      const from = this.centerOf(held.querySelector("circle"));
      held.style.opacity = 0;
      held.style.transform = "scale(0)";
      ball.style.transform = move(from).transform;
      ball.style.opacity = 1;
      const spin = spinner.animate([{ transform: "rotate(0deg)" }, { transform: `rotate(${-360 * side}deg)` }], { duration: 500, iterations: Infinity });
      try {
        const makes = Math.random() < 0.7;
        const flight = makes
          ? this.set(ball, arc(from, { x: rim.x, y: rim.y - 10 }, 55), { duration: 900, easing: "linear" })
          : this.set(ball, arc(from, { x: rim.x - side * 20, y: rim.y - 12 }, 55), { duration: 880, easing: "linear" });
        await this.to({ "hand-r": 30 }, 120);
        await this.to({ body: {}, head: -6 }, 260, "ease-in");
        await flight;
        const at = (x, y) => ({ x: rim.x + x * side, y });
        if (makes) {
          // Swish: through the net, onto the floor, a few bounces back.
          this.face("laugh");
          const net = this.part("net");
          net.animate([{ transform: "scaleY(1)" }, { transform: "scaleY(1.35)" }, { transform: "scaleY(1)" }], { duration: 420, easing: "ease-out" });
          const swish = this.part("swish");
          swish.textContent = "SWISH!";
          swish.setAttribute("x", rim.x - side * 30);
          swish.setAttribute("y", rim.y - 40);
          swish.animate([{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform: "translateY(0)", offset: 0.2 }, { opacity: 1, transform: "translateY(-6px)", offset: 0.8 }, { opacity: 0, transform: "translateY(-10px)" }], { duration: 1300 });
          await this.set(ball, [move(at(0, rim.y - 10)), move(at(0, rim.y + 30))], { duration: 200, easing: "ease-in" });
          await this.set(ball, [move(at(0, rim.y + 30)), move(at(-6, FLOOR_BALL))], { duration: 360, easing: "ease-in" });
        } else {
          // Off the front of the rim, and away.
          this.face("surprised");
          await this.set(ball, arc(at(-20, rim.y - 12), at(-60, FLOOR_BALL - 120), 30, 8), { duration: 360, easing: "linear" });
          await this.set(ball, [move(at(-60, FLOOR_BALL - 120)), move(at(-80, FLOOR_BALL))], { duration: 360, easing: "ease-in" });
          this.face("doubt");
        }
        const end = makes ? -6 : -80;
        await this.set(ball, arc(at(end, FLOOR_BALL), at(end - 40, FLOOR_BALL), 30, 8), { duration: 420, easing: "linear" });
        await this.set(ball, arc(at(end - 40, FLOOR_BALL), at(end - 65, FLOOR_BALL), 12, 6), { duration: 260, easing: "linear" });
        await this.set(ball, [{ opacity: 1 }, { opacity: 0 }], { duration: 300 });
        if (makes) {
          this.face("wink");
          this.hand("r", "point");
          await this.to({ "upper-r": -130, "fore-r": -10, "hand-r": 0, head: -4 }, 300, SNAP);
          await this.wait(500);
        } else {
          await this.shrug();
        }
      } finally {
        spin.cancel();
      }
      ball.style.opacity = 0;
      await Promise.all(hoops.map((h) => this.set(h, [{ opacity: 1, transform: "scaleY(1)" }, { opacity: 0, transform: "scaleY(0)" }], { duration: 380, easing: "ease-in" })));
      await this.idle();
    },
  },

  activities: {
    drag: { weight: 4, steps: ["drag"] },
    shoulders: { weight: 2, steps: ["shoulders"] },
    neckCrack: { weight: 2, steps: ["neckCrack"] },
    checkClaws: { weight: 2, steps: ["checkClaws"] },
    music: { weight: 2, steps: ["music"] },
    glance: { weight: 2, steps: ["glance"] },
  },

  routines: {
    heavyBag: { weight: 3, steps: ["heavyBag"] },
    rope: { weight: 3, steps: ["rope"] },
    sharpen: { weight: 3, steps: ["sharpen"] },
    speedBag: { weight: 2, steps: ["speedBag"] },
    shadowbox: { weight: 2, steps: ["shadowbox"] },
    smoke: { weight: 2, steps: ["smoke"] },
    pocket: { weight: 2, steps: ["pocket"] },
    ride: { weight: 2, steps: ["ride"] },
    dumbbells: { weight: 2, steps: ["dumbbells", "posing"] },
    basketball: { weight: 2, steps: ["basketball"] },
    claws: { steps: ["claws"] },
  },
};
