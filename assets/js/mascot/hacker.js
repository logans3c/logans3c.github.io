// The hacker: denim jacket over a hoodie, laptop in his left hand.
//
// Every character file exports the same shape:
//   held        what each hand always holds (prop names in the drawing)
//   items       what he pulls out of his pocket (must match the drawing)
//   ambient     things that never stop while he is on screen (optional)
//   reset       puts his own extras back after a click (optional)
//   moves       his own moves; a move with a shared name replaces the shared one
//   activities  the calm things he does between routines: { name: { weight, steps } }
//   routines    what the director plays: { name: { weight, steps } }, steps as
//               described at the top of rig.js

import { ignore, rand, SMOOTH, SNAP } from "./rig.js";

// Where his eyes go to look at the laptop screen (low, on his left).
const SCREEN = [-1.6, 2.2];
const GREEN = "#8FD18A";

export default {
  held: { l: "laptop" },
  items: ["duck", "computer", "check"],

  ambient() {
    this.loop(this.part("code"), [{ transform: "translateY(0)" }, { transform: "translateY(-84px)" }], { duration: 7000 });
  },

  // The fishing line rolls back up.
  reset() {
    this.part("rod-line").style.transform = "";
    this.part("rod-len").style.transform = "scaleY(0)";
    this.part("rod-hook").style.transform = "";
  },

  moves: {
    // The total turn of the right hand in the show pose: props are drawn
    // upright at this turn.
    showTurn() {
      return Object.values(this.show).reduce((a, v) => a + v, 0);
    },

    // ------------------------------------------------- calm activities --

    async typing(ms = rand(3000, 6000)) {
      const fast = Math.random() < 0.3;
      this.gaze(...SCREEN);
      this.face(fast ? "angry" : "neutral");
      this.hand("r", "open");
      const t0 = performance.now();
      while (this.alive && performance.now() - t0 < ms) {
        await this.to({ "hand-r": this.home["hand-r"] + rand(-6, 14), "fore-r": this.home["fore-r"] + rand(-4, 4) }, fast ? rand(60, 100) : rand(90, 160), "ease-in-out");
      }
      await this.to({ "hand-r": this.home["hand-r"], "fore-r": this.home["fore-r"] }, 120);
      this.gaze();
    },

    // Stops typing, finger on his chin, eyes up: thinking. Then it clicks,
    // and he types fast.
    async think() {
      this.face("doubt");
      this.gaze(1.8, -2.2);
      this.hand("r", "point");
      const chin = this.local("torso", this.joints.head, 0, 118);
      const at = this.reachPose("r", { x: chin.x + 7, y: chin.y + 14 }, 165, -1);
      await this.to({ ...at, head: -2 }, 480);
      for (let i = 0; i < 4; i += 1) {
        await this.to({ "hand-r": at["hand-r"] + (i % 2 ? 0 : -8) }, 200, "ease-in-out");
        if (i === 1) this.gaze(-1.8, -2.2);
      }
      await this.wait(500);
      this.face("surprised");
      this.gaze(0, -1);
      await this.wait(400);
      this.face("grin");
      await this.idle({}, 300);
      await this.typing(rand(1500, 2500));
    },

    // Reads what is on the screen, line by line, and nods along.
    async readNod() {
      this.face("neutral");
      for (let i = 0; i < 3; i += 1) {
        this.gaze(-2.6, 2.2);
        await this.wait(rand(400, 600));
        this.gaze(-0.6, 2.4);
        await this.wait(rand(500, 700));
        await this.to({ head: this.home.head + 6 }, 220);
        await this.to({ head: this.home.head }, 260);
      }
      this.face("smirk");
      await this.wait(500);
      this.gaze();
    },

    // A big stretch with his free arm and a yawn.
    async stretch() {
      this.hand("r", "open");
      this.face("laugh");
      await this.to({ "upper-r": -168, "fore-r": -14, "hand-r": -10, head: -12, torso: -4, body: { y: -5 } }, 700, SMOOTH);
      await this.wait(900);
      this.face("sleepy");
      await this.idle({}, 600);
      await this.wait(300);
      this.face("neutral");
    },

    // Stretches his neck: head over to one side, the other, and back.
    async neck() {
      this.face("sleepy");
      await this.to({ head: this.home.head + 18 }, 500);
      await this.wait(300);
      await this.to({ head: this.home.head - 16 }, 700);
      await this.wait(300);
      await this.to({ head: this.home.head }, 400);
      this.face("smirk");
      await this.wait(400);
    },

    // An energy drink from his pocket: a long sip, ahh, back in the pocket.
    async drink() {
      const turn = this.showTurn();
      const lip = () => this.local("torso", this.joints.head, 1, 108);
      // The grip that puts the can's opening (-3, -30), tilted by a, on his
      // lower lip, gap units to the side.
      const gripFor = (a, gap) => {
        const r = (a * Math.PI) / 180;
        const top = { x: 1.06 * (-3 * Math.cos(r) + 30 * Math.sin(r)), y: 1.06 * (-3 * Math.sin(r) - 30 * Math.cos(r)) };
        const l = lip();
        return { x: l.x - top.x + gap, y: l.y - top.y + gap * 0.4 };
      };
      await this.reach(["r"]);
      await this.pullOut({ r: "can" }, this.reachPose("r", { x: 44, y: 196 }, turn, -1));
      this.face("neutral");
      await this.to({ head: this.home.head - 6 }, 240);
      await this.to(this.reachPose("r", gripFor(-30, 16), turn - 30, -1), 460);
      await this.to({ ...this.reachPose("r", gripFor(-105, 0), turn - 105, -1), head: this.home.head - 12 }, 400);
      this.face("sleepy");
      await this.wait(1100);
      await this.to(this.reachPose("r", gripFor(-30, 16), turn - 30, -1), 360);
      this.face("grin");
      await this.to({ head: this.home.head }, 300);
      await this.wait(500);
      await this.putBack({ r: "can" });
      await this.idle();
    },

    // --------------------------------------------------------- bug hunt --

    // A bug crawls in. He takes out a magnifying glass and crouches to have
    // a look; under the glass it is huge, and it bolts. He swaps the glass
    // for a jar, slams it down over the bug, puts the lid on, and holds up
    // his catch: a bounty.
    async bugHunt() {
      const w = this.stageWidth();
      const dir = this.roomySide();
      const turn = this.showTurn();
      const bug = this.part("bug");
      const x0 = this.state.root;
      const spot = x0 + dir * 120;
      const pos = (x, face, size = 1) => ({ opacity: 1, transform: `translate(${x}px, 0px) scale(${face * size}, ${size})` });
      let at = dir > 0 ? w + 30 : -30;
      const crawl = this.part("bug-legs").animate([{ transform: "rotate(-14deg)" }, { transform: "rotate(14deg)" }], { duration: 130, iterations: Infinity, direction: "alternate" });
      const run = async (x, ms, size = 1) => {
        await this.set(bug, [pos(at, x > at ? 1 : -1, size), pos(x, x > at ? 1 : -1, size)], { duration: ms, easing: "ease-in-out" });
        at = x;
      };
      try {
        await this.to({ flip: dir }, 200);
        const coming = run(spot, 2200);
        coming.catch(ignore);
        await this.wait(900);
        this.face("surprised");
        this.gaze(2.4, 2.6);
        await this.to({ head: this.home.head + 8 }, 300);
        await coming;
        crawl.pause();
        // The magnifying glass, lens down over the bug.
        this.face("doubt");
        await this.reach(["r"]);
        await this.pullOut({ r: "magnifier" }, this.reachPose("r", { x: 70, y: 220 }, turn + 40, -1));
        await this.crouch({}, 500);
        const lens = (d) => {
          const r = (d * Math.PI) / 180;
          const c = this.local("torso", bug, 0, 388);
          return this.reachPose("r", { x: c.x - 1.06 * 44 * Math.sin(r), y: c.y + 1.06 * 44 * Math.cos(r) }, turn + d, -1);
        };
        this.gaze(2.4, 2.8);
        await this.to(lens(150), 500);
        // Under the glass the bug is enormous, and it turns to look back.
        await this.set(bug, [pos(at, -dir), pos(at, -dir, 2.2)], { duration: 260, easing: SNAP });
        this.face("surprised");
        await this.to({ torso: 0, head: 0 }, 160, SNAP);
        await this.wait(700);
        await this.set(bug, [pos(at, -dir, 2.2), pos(at, -dir)], { duration: 200 });
        // It bolts away and back while he swaps the glass for a jar.
        crawl.play();
        const flee = (async () => {
          await run(spot + dir * 70, 600);
          await this.wait(500);
          await run(spot, 900);
        })();
        flee.catch(ignore);
        this.face("angry");
        await this.putBack({ r: "magnifier" });
        await this.reach(["r"]);
        await this.pullOut({ r: "jar" }, this.reachPose("r", { x: 80, y: 250 }, turn + 180, -1));
        await flee;
        crawl.pause();
        // Slam: the jar comes down mouth first over the bug.
        const over = (lift) => {
          const f = this.local("torso", bug, 0, 400);
          return this.reachPose("r", { x: f.x, y: f.y - 36 - lift }, turn + 180, -1);
        };
        await this.to(over(50), 360);
        await this.wait(250);
        await this.to(over(0), 110, "ease-in");
        bug.style.opacity = 0;
        this.part("jar-bug").style.opacity = 1;
        await this.to({ body: { y: 66 } }, 60);
        await this.to({ body: { y: 62 } }, 120);
        // Turned upright with the bug inside, the lid goes on.
        this.face("grin");
        await this.to(this.reachPose("r", { x: 60, y: 200 }, turn, -1), 400, SMOOTH);
        await this.set(this.part("jar-lid"), [{ opacity: 0, transform: "translateY(-8px)" }, { opacity: 1, transform: "translateY(0)" }], { duration: 200, easing: SNAP });
        await this.idle({ ...this.show, head: -4 }, 500);
        this.face("laugh");
        this.gaze(0, 0.4);
        const top = this.wrist("r", -40);
        for (let i = 0; i < 3; i += 1) setTimeout(() => this.float({ x: top.x + rand(-20, 20), y: top.y - 30 }, "$", GREEN, 18, rand(-1, 1)), i * 220);
        for (let i = 0; i < 3; i += 1) await this.to({ "hand-r": this.show["hand-r"] + (i % 2 ? -10 : 6) }, 240, "ease-in-out");
        await this.wait(600);
        this.gaze();
        await this.putBack({ r: "jar" });
        await this.idle();
      } finally {
        crawl.cancel();
      }
    },

    // ---------------------------------------------------------- phishing --

    // A puddle appears in front of him. He takes out a fishing rod, casts,
    // waits for a bite, reels it in, and has caught a sticky note with a
    // password on it. People still fall for it.
    async phishing() {
      const dir = this.roomySide();
      const turn = this.showTurn();
      const pondAt = this.part("pond-at");
      const water = this.part("pond");
      const lineEl = this.part("rod-line");
      const len = this.part("rod-len");
      const hook = this.part("rod-hook");
      await this.to({ flip: dir }, 200);
      pondAt.style.transform = `translateX(${this.state.root + dir * 175}px)`;
      this.face("smirk");
      await this.pop(water, true, 500, "scaleX");
      this.stow(true, "l");
      await this.reach(["r"]);
      await this.pullOut({ r: "rod" }, { "upper-r": -60, "fore-r": -60, "hand-r": 0 });
      this.gaze(2.6, 1.6);
      // The cast: back over the shoulder, then forward.
      this.face("doubt");
      await this.to({ "upper-r": -165, "fore-r": -20, "hand-r": -50, torso: -6, head: -4 }, 500);
      await this.to({ "upper-r": -88, "fore-r": -10, "hand-r": 18, torso: 4, head: 4 }, 220, "ease-in");
      // The line runs from the tip into the middle of the puddle.
      const d = this.state["upper-r"] + this.state["fore-r"] + this.state["hand-r"] - turn;
      const tip = this.local("torso", this.part("rod-tip"), 0, -172);
      const mid = this.local("torso", water, 0, 404);
      const dist = Math.hypot(mid.x - tip.x, mid.y - tip.y) / 1.06;
      const aim = (Math.atan2(-(mid.x - tip.x), mid.y - tip.y) * 180) / Math.PI;
      lineEl.style.transform = `rotate(${aim - d}deg)`;
      await Promise.all([
        this.set(len, [{ transform: "scaleY(0)" }, { transform: `scaleY(${dist / 100})` }], { duration: 500, easing: "ease-in" }),
        this.set(hook, [{ transform: "translateY(0)" }, { transform: `translateY(${dist}px)` }], { duration: 500, easing: "ease-in" }),
      ]);
      const ripple = () => this.part("ripple").animate([{ transform: "scale(.4)", opacity: 1 }, { transform: "scale(3.2)", opacity: 0 }], { duration: 700 });
      ripple();
      // Waiting. Nibbles. A bite!
      this.face("neutral");
      await this.wait(1200);
      for (let i = 0; i < 2; i += 1) {
        ripple();
        await this.to({ "hand-r": 22 }, 90);
        await this.to({ "hand-r": 18 }, 140);
        await this.wait(500);
      }
      this.face("surprised");
      ripple();
      await this.to({ "hand-r": 30, torso: 6 }, 120);
      // Reel it in with the left hand on the crank.
      this.face("angry");
      this.hand("l", "fist");
      const reel = this.local("torso", this.part("reel"), 9, -14);
      const crankAt = (a) => this.reachPose("l", { x: reel.x + 10 * Math.cos(a), y: reel.y + 10 * Math.sin(a) + 6 }, 60, -1);
      await this.to({ ...crankAt(0), "hand-r": 18, torso: 2 }, 300);
      const spin = this.part("crank").animate([{ transform: "rotate(0deg)" }, { transform: "rotate(360deg)" }], { duration: 400, iterations: Infinity });
      const short = 26;
      try {
        const pull = Promise.all([
          this.set(len, [{ transform: `scaleY(${dist / 100})` }, { transform: `scaleY(${short / 100})` }], { duration: 2000, easing: "ease-in" }),
          this.set(hook, [{ transform: `translateY(${dist}px)` }, { transform: `translateY(${short}px)` }], { duration: 2000, easing: "ease-in" }),
        ]);
        pull.catch(ignore);
        this.part("catch").style.opacity = 1;
        for (let k = 0; k < 10; k += 1) await this.to(crankAt((k * Math.PI) / 2), 100, "linear");
        await pull;
      } finally {
        spin.cancel();
      }
      // Rod up: the catch hangs from the tip, right in front of his face.
      this.hand("l", "open");
      const up = this.reachPose("r", { x: 40, y: 190 }, turn + 35, -1);
      const lift = this.to({ ...up, "upper-l": this.home["upper-l"], "fore-l": this.home["fore-l"], "hand-l": 0, torso: 0, head: -6 }, 500);
      lift.catch(ignore);
      const d2 = up["upper-r"] + up["fore-r"] + up["hand-r"] - turn;
      await this.set(lineEl, [{ transform: lineEl.style.transform }, { transform: `rotate(${-d2}deg)` }], { duration: 420, easing: SMOOTH });
      await lift;
      this.gaze(2.6, -0.6);
      this.face("doubt");
      await this.wait(900);
      this.face("laugh");
      await this.glance(false);
      await this.pop(water, false, 400, "scaleX");
      await this.putBack({ r: "rod" });
      this.cast.reset.call(this);
      this.stow(false, "l");
      await this.idle();
    },

    // ---------------------------------------------------------- firewall --

    // A burning brick wall, the firewall, rises in front of him. He stretches
    // his neck, pops his claws, slashes it twice, and it falls apart.
    async firewall() {
      const dir = this.roomySide();
      const wall = this.part("wall");
      const fire = this.part("fire");
      await this.to({ flip: dir }, 200);
      this.part("wall-at").style.transform = `translateX(${this.state.root + dir * 140}px)`;
      this.face("surprised");
      await this.pop(wall, true, 700, "scaleY");
      const flicker = fire.animate([{ transform: "scaleY(1)" }, { transform: "scaleY(.82)" }, { transform: "scaleY(1.08)" }], { duration: 300, iterations: Infinity, direction: "alternate" });
      try {
        this.face("smirk");
        this.gaze(2.6, 0);
        await this.to({ head: this.home.head + 14 }, 300);
        await this.to({ head: this.home.head - 12 }, 360);
        await this.to({ head: this.home.head }, 260);
        this.stow(true, "l");
        this.face("angry");
        this.hand("r", "fist");
        this.hand("l", "fist");
        await this.to({ "upper-r": -60, "fore-r": -60, "hand-r": -10, "upper-l": -40, "fore-l": -80, "hand-l": 0, head: -2, body: { y: 4 } }, 360);
        const claws = this.partsAll("claws");
        await Promise.all(claws.map((c) => this.set(c, [{ transform: "scaleY(0)" }, { transform: "scaleY(1.15)" }, { transform: "scaleY(1)" }], { duration: 230, easing: "ease-out" })));
        this.partsAll("sparks").forEach((sp) => sp.animate([{ opacity: 0 }, { opacity: 1 }, { opacity: 0 }], { duration: 600 }));
        const hit = () => this.spark(this.at(this.part("wall-at"), 0, 320), 6);
        // Down from the upper left, then back up from the lower left.
        await this.to({ "upper-r": -170, "fore-r": -10, "hand-r": -30, torso: -8 }, 300);
        const a = this.pop(this.part("slash-a"), true, 160);
        await this.to({ "upper-r": -60, "fore-r": -10, "hand-r": 20, torso: 8, body: { y: 10 } }, 150, "ease-in");
        await a;
        hit();
        await this.wait(250);
        await this.to({ "upper-r": -40, "fore-r": 10, "hand-r": 30, torso: 4 }, 220);
        const b = this.pop(this.part("slash-b"), true, 160);
        await this.to({ "upper-r": -160, "fore-r": -20, "hand-r": -30, torso: -6, body: { y: 0 } }, 150, "ease-in");
        await b;
        hit();
        await this.wait(400);
        // It falls apart.
        flicker.cancel();
        this.set(fire, [{ opacity: 1 }, { opacity: 0 }], { duration: 200 }).catch(ignore);
        const c = this.at(this.part("wall-at"), 0, 300);
        for (let i = 0; i < 6; i += 1) this.puff({ x: c.x + rand(-40, 40), y: c.y + rand(-40, 80) }, rand(1.6, 2.6), rand(-1, 1));
        await Promise.all(this.partsAll("chunk").map((k, i) => this.set(k, [
          { transform: "translate(0px, 0px) rotate(0deg)", opacity: 1 },
          { transform: `translate(${(i - 1.2) * 46 + rand(-10, 10)}px, ${rand(30, 70)}px) rotate(${(i - 1.2) * 40}deg)`, opacity: 0 },
        ], { duration: 700, easing: "ease-in" })));
        wall.style.opacity = 0;
        this.face("laugh");
        await Promise.all(claws.map((c2) => this.set(c2, [{ transform: "scaleY(1)" }, { transform: "scaleY(0)" }], { duration: 200, easing: "ease-in" })));
        this.stow(false, "l");
        await this.idle({}, 300);
        await this.wait(500);
      } finally {
        flicker.cancel();
        this.partsAll("chunk").forEach((k) => (k.style.transform = k.style.opacity = ""));
        fire.style.opacity = "";
      }
    },

    // --------------------------------------------------------- lockpick --

    // A giant padlock stands in his way. He crouches with his lockpicks,
    // works the pins (click, click), and the shackle pops open.
    async lockpick() {
      const dir = this.roomySide();
      const turn = this.showTurn();
      const lock = this.part("padlock");
      await this.to({ flip: dir }, 200);
      this.part("padlock-at").style.transform = `translateX(${this.state.root + dir * 150}px)`;
      this.face("surprised");
      await this.pop(lock, true, 600);
      this.face("smirk");
      await this.reach(["r"]);
      await this.pullOut({ r: "pick" });
      await this.crouch({ torso: 2 }, 500);
      // The pick goes level into the keyhole; its tip is 45 up the prop.
      const hole = this.local("torso", this.part("keyhole"), 0, 334);
      const work = (dx, a) => this.reachPose("r", { x: hole.x - 47.7 + dx, y: hole.y - 3 }, turn + 90 + a, -1);
      await this.to(work(-10, 0), 400);
      await this.to(work(0, 0), 200);
      this.face("doubt");
      this.gaze(2.6, 1.4);
      const keyAt = this.at(this.part("keyhole"), 0, 300);
      for (let k = 0; k < 8; k += 1) {
        await this.to(work(rand(-2, 2), k % 2 ? -6 : 5), 180, "ease-in-out");
        if (k % 3 === 2) {
          this.float({ x: keyAt.x + 20, y: keyAt.y - 10 }, "click", "#E9E1CF", 9);
          lock.animate([{ transform: "translateX(0)" }, { transform: "translateX(1.5px)" }, { transform: "translateX(0)" }], { duration: 120, composite: "add" });
        }
      }
      // Open.
      await this.set(this.part("shackle"), [{ transform: "translateY(0)" }, { transform: "translateY(-30px)" }], { duration: 220, easing: SNAP });
      this.spark(this.at(this.part("keyhole"), 0, 252), 7);
      this.face("laugh");
      this.gaze();
      await this.to(work(-14, 0), 200);
      await this.idle({ ...this.show, head: -4 }, 500);
      await this.wait(700);
      await this.pop(lock, false, 400);
      this.part("shackle").style.transform = "";
      await this.putBack({ r: "pick" });
      await this.idle();
    },

    // ---------------------------------------------------------- got root --

    // He types like mad; the screen goes green: ROOT! He pumps his fist.
    async gotRoot() {
      const rooted = this.part("rooted");
      await this.typing(2600);
      this.gaze(...SCREEN);
      // Two slow blinks of the green screen (never more than three a second).
      await this.set(rooted, [{ opacity: 0 }, { opacity: 1 }, { opacity: 0.3 }, { opacity: 1 }, { opacity: 0.3 }, { opacity: 1 }], { duration: 1600 });
      this.face("surprised");
      await this.wait(400);
      this.gaze();
      this.face("laugh");
      this.hand("r", "fist");
      const screen = this.at(rooted, 0, -36);
      for (let i = 0; i < 3; i += 1) {
        await this.to({ "upper-r": -160, "fore-r": -30, "hand-r": 0, head: -8, body: { y: -10 } }, 180, "ease-out");
        if (i === 0) this.float({ x: screen.x, y: screen.y - 30 }, "#", GREEN, 22);
        await this.to({ "upper-r": -90, "fore-r": -100, body: { y: 2 } }, 200, "ease-in");
      }
      this.face("grin");
      await this.idle({}, 400);
      await this.wait(800);
      await this.set(rooted, [{ opacity: 1 }, { opacity: 0 }], { duration: 500 });
    },

    // ------------------------------------------------------------- mask --

    // Pulls his claw mask from his pocket, wears it for a moment, takes it off.
    async mask() {
      const mask = this.part("mask");
      this.face("smirk");
      this.hand("r", "hold");
      await this.to({ "upper-r": -2, "fore-r": 18, "hand-r": 8, head: 8 }, 360);
      await this.wait(300);
      await this.to({ "upper-r": 30, "fore-r": 134, "hand-r": 0, head: 0 }, 420);
      await this.set(mask, [{ opacity: 0, transform: "scale(1.3)" }, { opacity: 1, transform: "scale(1)" }], { duration: 260 });
      await this.idle({}, 380);
      this.face("angry");
      await this.wait(500);
      this.face("smirk");
      await this.to({ head: -10 }, 300);
      await this.to({ head: 10 }, 420);
      await this.to({ head: this.home.head }, 300);
      await this.wait(1400);
      this.hand("r", "hold");
      await this.to({ "upper-r": 30, "fore-r": 134, "hand-r": 0 }, 400);
      await this.set(mask, [{ opacity: 1, transform: "scale(1)" }, { opacity: 0, transform: "scale(1.2)" }], { duration: 220 });
      await this.idle();
    },
  },

  activities: {
    typing: { weight: 5, steps: ["typing"] },
    think: { weight: 2, steps: ["think"] },
    readNod: { weight: 2, steps: ["readNod"] },
    stretch: { steps: ["stretch"] },
    neck: { steps: ["neck"] },
    drink: { weight: 2, steps: ["drink"] },
    glance: { weight: 2, steps: ["glance"] },
  },

  routines: {
    bugHunt: { weight: 3, steps: ["bugHunt"] },
    phishing: { weight: 3, steps: ["phishing"] },
    firewall: { weight: 3, steps: ["firewall"] },
    lockpick: { weight: 3, steps: ["lockpick"] },
    gotRoot: { weight: 2, steps: ["gotRoot"] },
    pocket: { weight: 2, steps: ["pocket"] },
    mask: { steps: ["mask"] },
    claws: { steps: ["claws"] },
  },
};
