// The scholar: raglan sweatshirt and glasses, a cappuccino in his left hand
// and Hacking: The Art of Exploitation in his right. His claws are covered by a leather guard: he never uses
// them. (The file layout is explained in hacker.js.)

import { clamp, ignore, rand, SNAP } from "./rig.js";

// Sitting on the horse: hips on the saddle, legs down to the stirrups, the
// right hand keeps reading, the left takes the reins (solved in horse()).
const HORSE_SEAT = -84;
const MOUNTED = { body: { y: HORSE_SEAT }, torso: 0, head: 10, "thigh-l": -12, "shin-l": 12, "foot-l": 0, "thigh-r": -12, "shin-r": 12, "foot-r": 0 };

export default {
  held: { l: "coffee", r: "book" },
  items: ["aoe", "wahh", "shellcoder", "tangled", "bhp"],

  ambient() {
    this.loop(this.part("steam"), [{ opacity: 0.2, transform: "translateY(4px)" }, { opacity: 0.85, transform: "translateY(-4px)" }], { duration: 1600, direction: "alternate", easing: "ease-in-out" });
  },

  // The scroll rolls up again and the chess pieces go back.
  reset() {
    this.part("papyrus").style.transform = "scaleY(.04)";
    this.part("roll-low").style.transform = "translateY(-100px)";
    for (const n of ["pc-pawn", "pc-king", "pc-queen", "pc-rook"]) this.part(n).style.transform = "";
  },

  moves: {
    // ------------------------------------------------- calm activities --

    showTurn() {
      return Object.values(this.show).reduce((a, v) => a + v, 0);
    },

    // We see the outside of his book, so reading shows in his eyes: they
    // run along a line, jump back, run along the next.
    async reading(ms = rand(4000, 7000)) {
      const t0 = performance.now();
      this.eyesBusy = true;
      try {
        while (this.alive && performance.now() - t0 < ms) {
          this.eyes(-2.2, 1.8);
          await this.wait(rand(420, 620));
          this.eyes(2.2, 1.8);
          await this.wait(rand(520, 760));
          if (Math.random() < 0.2) await this.to({ head: this.state.head + rand(-3, 3) }, 400);
        }
      } finally {
        this.eyesBusy = false;
      }
    },

    // --------------------------------------------------------- helpers --

    pushGlasses() {
      this.part("glint")?.animate([{ opacity: 0 }, { opacity: 1 }, { opacity: 0 }], { duration: 600 });
      return this.once(this.part("glasses"), [{ transform: "translateY(0)" }, { transform: "translateY(-4px)" }, { transform: "translateY(0)" }], { duration: 400, easing: "ease-out" });
    },

    // Big soft puffs all around him, for magic costume changes.
    poof() {
      const torso = this.joints.torso;
      for (let i = 0; i < 10; i += 1) {
        const pt = this.at(torso, rand(-60, 60), rand(60, 300));
        setTimeout(() => this.alive && this.puff(pt, rand(2.2, 3.4), rand(-1, 1)), i * 30);
      }
    },

    // Reaches into his pocket and tosses something tiny on the floor (the
    // bust, the horse): the right hand puts the book away for it.
    async toss() {
      this.stow(true);
      await this.reach(["r"]);
      this.handsOut(["r"]);
      this.eyesBusy = false;
      this.hand("r", "open");
      this.face("grin");
      await this.to({ "upper-r": -60, "fore-r": -30, "hand-r": -20, head: 0, torso: 0, body: {} }, 240, SNAP);
    },

    grow(el, ms = 600) {
      return this.set(el, [{ opacity: 1, transform: "scale(0.05)" }, { opacity: 1, transform: "scale(1.06)", offset: 0.7 }, { opacity: 1, transform: "scale(1)" }], { duration: ms, easing: "ease-out" });
    },

    async vanish(el, ms = 420) {
      await this.set(el, [{ opacity: 1, transform: "scale(1)" }, { opacity: 1, transform: "scale(0.05)" }], { duration: ms, easing: "ease-in" });
      el.style.opacity = 0;
      el.style.transform = "scale(0)";
    },

    // ---------------------------------------------------------- claws --

    // His claws come out, still in their leather guard. He looks at them,
    // shakes his head, pushes his glasses up and puts them away.
    async claws() {
      this.stow(true);
      this.face("neutral");
      this.hand("r", "fist");
      await this.to({ "upper-r": -70, "fore-r": -50, "hand-r": -10, head: -2 }, 380);
      await Promise.all(this.partsAll("claws").map((c) => this.set(c, [{ transform: `scaleY(${this.clawRest})` }, { transform: "scaleY(1.1)" }, { transform: "scaleY(1)" }], { duration: 260, easing: "ease-out" })));
      this.face("doubt");
      this.eyesBusy = true;
      this.eyes(2.6, -1.2);
      await this.to({ head: -10 }, 300);
      await this.wait(500);
      for (let i = 0; i < 3; i += 1) await this.to({ head: i % 2 ? -10 : -2 }, 160, "ease-in-out");
      this.eyesBusy = false;
      this.face("smirk");
      await this.pushGlasses();
      await Promise.all(this.partsAll("claws").map((c) => this.set(c, [{ transform: "scaleY(1)" }, { transform: `scaleY(${this.clawRest})` }], { duration: 220, easing: "ease-in" })));
      this.stow(false);
      await this.idle();
    },

    // ----------------------------------------------------------- books --

    // What he does with a hacking book from his pocket: holds it up proudly,
    // looks closer, pushes his glasses up, nods, winks.
    async flourish() {
      this.face("grin");
      for (let i = 0; i < 2; i += 1) await this.to({ "hand-r": this.show["hand-r"] + (i % 2 ? -10 : 6) }, 240, "ease-in-out");
      this.face("doubt");
      await this.to({ head: -12 }, 300);
      await this.pushGlasses();
      this.face("surprised");
      for (let i = 0; i < 2; i += 1) {
        await this.to({ head: -4 }, 200);
        await this.to({ head: -12 }, 200);
      }
      this.face("wink");
      await this.wait(600);
    },

    // ---------------------------------------------------------- coffee --

    // Brings the cup to his lips, held by the handle. First the cup comes up
    // in front of his chin still upright, then it tips past level so its
    // bottom is higher than the rim (or nothing would reach his mouth), and
    // the arm is solved so the near rim rests on his lower lip.
    async sip() {
      const fade = (on) => ["brew", "vapor"].map((n) => this.set(this.part(n), [{ opacity: on ? 0 : 1 }, { opacity: on ? 1 : 0 }], { duration: 200 }));
      this.face("neutral");
      await this.to({ head: -4 }, 240);
      const lip = this.local("torso", this.joints.head, 1, 109);
      const upright = this.home["upper-l"] + this.home["fore-l"] + this.home["hand-l"]; // the cup is drawn upright at this turn
      const gripFor = (tilt, gap) => {
        const a = (tilt * Math.PI) / 180;
        // The middle of the cup's opening (-16, -18), tilted, at the hand's scale.
        const rim = { x: 1.06 * (-16 * Math.cos(a) + 18 * Math.sin(a)), y: 1.06 * (-16 * Math.sin(a) - 18 * Math.cos(a)) };
        return { x: lip.x - rim.x - gap, y: lip.y - rim.y + gap * 0.4 };
      };
      await this.to(this.reachPose("l", gripFor(30, 16), upright + 30, 1), 460);
      await Promise.all(fade(false));
      await this.to(this.reachPose("l", gripFor(100, 0), upright + 100, 1), 380);
      this.face("sleepy");
      await this.wait(1000);
      await this.to(this.reachPose("l", gripFor(30, 16), upright + 30, 1), 340);
      fade(true).forEach((p) => p.catch(ignore));
      await this.idle({}, 460);
    },

    // A sip of cappuccino leaves a foam mustache; he notices, and wipes it
    // off with the back of his hand.
    async coffee() {
      const foam = this.part("foam");
      await this.sip();
      await this.set(foam, [{ opacity: 0 }, { opacity: 1 }], { duration: 160 });
      this.face("grin");
      await this.wait(900);
      this.eyesBusy = true;
      this.eyes(0, 2.6);
      this.face("surprised");
      await this.wait(700);
      this.stow(true);
      this.hand("r", "open");
      await this.to({ head: 0 }, 200);
      const mouth = this.local("torso", this.joints.head, 0, 103);
      await this.to(this.reachPose("r", { x: mouth.x - 10, y: mouth.y + 4 }, 70, -1), 380);
      const wipe = this.to(this.reachPose("r", { x: mouth.x + 26, y: mouth.y + 2 }, 70, -1), 260, "ease-in");
      wipe.catch(ignore);
      await this.set(foam, [{ opacity: 1 }, { opacity: 0 }], { duration: 220 });
      await wipe;
      this.eyesBusy = false;
      this.face("laugh");
      await this.idle({}, 400);
      this.stow(false);
      await this.wait(300);
    },

    // ------------------------------------------------------- Aristotle --

    // Brings out a marble bust of Aristotle and reads him a line. The bust
    // nods, then tilts its head, then shakes it: it disagrees. He strokes
    // his beard, laughs, and the bust shrinks back into his pocket.
    async aristotle() {
      const bust = this.part("bust");
      await this.toss();
      await this.grow(bust);
      this.stow(false);
      await this.idle({ head: 2 }, 400);
      this.face("smirk");
      await this.talk(1400);
      for (let i = 0; i < 2; i += 1) {
        await this.to({ "bust-head": 7 }, 260, "ease-in-out");
        await this.to({ "bust-head": 0 }, 260, "ease-in-out");
      }
      this.face("grin");
      await this.talk(1000);
      // He thinks: strokes his beard. The bust tilts its head.
      this.stow(true);
      this.hand("r", "point");
      this.face("doubt");
      const think = this.to({ "upper-r": 30, "fore-r": 134, "hand-r": 0, head: -6 }, 420);
      think.catch(ignore);
      await this.to({ "bust-head": -10 }, 500);
      await think;
      for (let i = 0; i < 4; i += 1) await this.to({ "hand-r": i % 2 ? -10 : 10 }, 170, "ease-in-out");
      // The bust shakes its head.
      for (let i = 0; i < 3; i += 1) await this.to({ "bust-head": i % 2 ? 7 : -7 }, 180, "ease-in-out");
      await this.to({ "bust-head": 0 }, 200);
      this.face("surprised");
      await this.wait(400);
      this.face("laugh");
      this.hand("r", "open");
      await this.to({ "upper-r": -28, "fore-r": -82, "hand-r": 0, head: 10 }, 320);
      await this.wait(500);
      await this.vanish(bust);
      this.stow(false);
      await this.idle();
      await this.pushGlasses();
    },

    // He turns a page: the book dips and comes back, his eyes go back to
    // the top of the page.
    async turnPage() {
      const h = this.home["hand-r"];
      this.gaze(-2.2, 0.6);
      await this.to({ "hand-r": h - 10, "fore-r": this.home["fore-r"] - 6 }, 200);
      await this.to({ "hand-r": h + 6, "fore-r": this.home["fore-r"] }, 220);
      await this.to({ "hand-r": h }, 160);
      await this.reading(rand(2000, 3000));
    },

    // Looks up from the book, thinking it over; then it makes sense.
    async think() {
      this.face("doubt");
      this.gaze(1.8, -2.4);
      await this.to({ head: -6 }, 500);
      await this.wait(1200);
      this.gaze(-1.8, -2.4);
      await this.wait(800);
      this.face("grin");
      this.gaze();
      await this.to({ head: 2 }, 220);
      await this.to({ head: -4 }, 220);
      await this.to({ head: this.home.head }, 300);
      await this.pushGlasses();
    },

    // Nods off over the book: the head sinks, the book drops a little, and
    // he jerks awake.
    async nodOff() {
      this.face("sleepy");
      await this.reading(1500);
      await this.to({ head: 26, "fore-r": this.home["fore-r"] - 30, "fore-l": this.home["fore-l"] + 10 }, 2200, "ease-in");
      this.face("sleepy");
      for (const el of this.partsAll("lid")) el.style.transform = "scale(1, 1)";
      await this.wait(900);
      this.float(this.at(this.joints.head, 24, 40), "z", "#E9E1CF", 13);
      await this.wait(700);
      this.face("surprised");
      await this.idle({}, 180);
      await this.wait(500);
      this.face("neutral");
      await this.pushGlasses();
    },

    // -------------------------------------------------------- chalkboard --

    // A chalkboard rises. He writes a classic on it, ' OR 1=1 -- therefore
    // admin, underlines it, ticks it, taps it with the chalk, and is very
    // pleased with himself.
    async chalkboard() {
      const dir = this.roomySide();
      const board = this.part("board");
      await this.to({ flip: dir }, 200);
      this.part("board-at").style.transform = `translateX(${this.state.root + dir * 150}px)`;
      this.face("grin");
      await this.pop(board, true, 600, "scaleY");
      this.stow(true);
      await this.reach(["r"]);
      await this.pullOut({ r: "chalk" });
      const turn = this.showTurn() + 90;          // the chalk points at the board
      const lean = { body: { x: 20 }, torso: 6, head: 4 };
      const tip = (x, y) => {
        const p = this.local("torso", board, x, y);
        return { ...this.reachPose("r", { x: p.x - 15, y: p.y }, turn, -1), ...lean };
      };
      this.face("neutral");
      this.gaze(2.6, -0.4);
      for (const [name, x0, x1, y] of [["chalk-1", -48, -12, 186], ["chalk-2", -4, 40, 186], ["chalk-3", -48, 30, 212], ["chalk-4", -48, 52, 220]]) {
        await this.to(tip(x0, y), 260);
        const show = this.set(this.part(name), [{ opacity: 0 }, { opacity: 1 }], { duration: 600 });
        show.catch(ignore);
        for (let k = 1; k <= 4; k += 1) await this.to(tip(x0 + ((x1 - x0) * k) / 4, y + (k % 2 ? -2 : 1)), 150, "linear");
        await show;
      }
      // Tap, tap: chalk dust.
      for (let i = 0; i < 2; i += 1) {
        await this.to(tip(10, 210), 120);
        const p = this.at(board, 0, 210);
        this.puff({ x: p.x + rand(-10, 10), y: p.y }, 0.6, rand(-1, 1));
        await this.to(tip(0, 212), 120);
      }
      this.face("smirk");
      this.gaze();
      await this.idle({ head: -2 }, 400);
      await this.glance(false);
      await this.pushGlasses();
      await this.putBack({ r: "chalk" });
      this.stow(false);
      await this.pop(board, false, 400, "scaleY");
      await this.idle();
    },

    // ------------------------------------------------------------- chess --

    // A chess game against the bust of Aristotle. He moves his pawn; the
    // bust's pieces move by themselves. Checkmate: his king falls over. He
    // laughs and bows to the old master.
    async chess() {
      const bust = this.part("bust");
      const board = this.part("chess");
      const pc = (n) => this.part(`pc-${n}`);
      await this.toss();
      await Promise.all([this.grow(bust), this.grow(board)]);
      this.face("neutral");
      this.gaze(2.4, 2.6);
      await this.idle({ head: 14 }, 400);
      // His move: the pawn, one square forward.
      this.hand("r", "hold");
      const take = (x, lift = 0) => this.reachPose("r", { x, y: 254 - lift }, 4, -1);
      await this.to(take(66, 10), 450);
      await this.to(take(66), 150);
      const slide = this.set(pc("pawn"), [{ transform: "translate(0px, 0px)" }, { transform: "translate(5px, -6px)" }, { transform: "translate(10px, 0px)" }], { duration: 400 });
      slide.catch(ignore);
      await this.to(take(71, 6), 200);
      await this.to(take(76), 200);
      await slide;
      this.face("smirk");
      await this.to({ "upper-r": 30, "fore-r": 134, "hand-r": 0, head: 6 }, 420);
      this.hand("r", "point");
      // Aristotle thinks, and his queen glides in by itself.
      await this.to({ "bust-head": 10 }, 500);
      await this.set(pc("queen"), [{ transform: "translate(0px, 0px)" }, { transform: "translate(-14px, -8px)" }, { transform: "translate(-28px, 0px)" }], { duration: 600 });
      await this.to({ "bust-head": 0 }, 300);
      this.face("doubt");
      for (let i = 0; i < 4; i += 1) await this.to({ "hand-r": i % 2 ? -10 : 10 }, 170, "ease-in-out");
      // The rook: checkmate. His king wobbles and falls.
      await this.set(pc("rook"), [{ transform: "translate(0px, 0px)" }, { transform: "translate(-27px, -10px)" }, { transform: "translate(-54px, 0px)" }], { duration: 700 });
      this.face("surprised");
      await this.once(pc("king"), [{ transform: "rotate(0deg)" }, { transform: "rotate(-8deg)" }, { transform: "rotate(6deg)" }, { transform: "rotate(0deg)" }], { duration: 400 });
      await this.set(pc("king"), [{ transform: "rotate(0deg)" }, { transform: "rotate(-90deg)" }], { duration: 300, easing: "ease-in" });
      for (let i = 0; i < 2; i += 1) {
        await this.to({ "bust-head": 7 }, 200, "ease-in-out");
        await this.to({ "bust-head": 0 }, 200, "ease-in-out");
      }
      // He laughs, and bows to the master: hand on his heart.
      this.face("laugh");
      this.gaze();
      this.hand("r", "open");
      await this.to({ ...this.reachPose("r", { x: -14, y: 172 }, 90, -1), head: 4 }, 460);
      this.face("sleepy");
      await this.to({ torso: 7, head: 12 }, 420);
      await this.wait(700);
      await this.to({ torso: 0, head: 4 }, 380);
      this.face("grin");
      await Promise.all([this.vanish(bust), this.vanish(board)]);
      this.cast.reset.call(this);
      this.stow(false);
      await this.idle();
      await this.pushGlasses();
    },

    // ------------------------------------------------------------ scroll --

    // He unrolls an old papyrus and goes over the hieroglyphs with a
    // magnifying glass. Among them: his own three-claw mark. Surprised, then
    // proud: his ancestors knew.
    async scroll() {
      const sheet = this.part("papyrus");
      const low = this.part("roll-low");
      const turn = this.showTurn();
      this.stow(true);
      this.stow(true, "l");
      await this.reach(["l"]);
      await this.pullOut({ l: "scroll" }, this.reachPose("l", { x: -50, y: 136 }, -90, 1), "fist");
      this.face("neutral");
      await Promise.all([
        this.set(sheet, [{ transform: "scaleY(.04)" }, { transform: "scaleY(1)" }], { duration: 800, easing: "ease-out" }),
        this.set(low, [{ transform: "translateY(-100px)" }, { transform: "translateY(0px)" }], { duration: 800, easing: "ease-out" }),
      ]);
      await this.reach(["r"]);
      const d = -35;
      const lens = (x, y) => {
        const c = this.local("torso", sheet, x, y);
        const r = (d * Math.PI) / 180;
        return this.reachPose("r", { x: c.x - 46.6 * Math.sin(r), y: c.y + 46.6 * Math.cos(r) }, turn + d, -1);
      };
      await this.pullOut({ r: "magnifier" }, lens(20, 22));
      this.face("doubt");
      for (const [x, y, ex, ey] of [[20, 22, -2.4, 1], [60, 22, -1, 1], [40, 46, -1.6, 1.6], [80, 46, -0.4, 1.6], [60, 70, -1, 2.2]]) {
        this.gaze(ex, ey);
        await this.to(lens(x, y), 600);
        await this.wait(300);
      }
      // His own mark.
      this.face("surprised");
      const mark = this.at(this.part("mark"), 60, 70);
      this.float({ x: mark.x, y: mark.y - 40 }, "!", "#F2C230", 22);
      await this.to({ head: this.home.head + 6 }, 200);
      await this.wait(700);
      this.face("grin");
      this.gaze();
      await this.wait(500);
      this.face("wink");
      await this.wait(700);
      await Promise.all([
        this.set(sheet, [{ transform: "scaleY(1)" }, { transform: "scaleY(.04)" }], { duration: 600, easing: "ease-in" }),
        this.set(low, [{ transform: "translateY(0px)" }, { transform: "translateY(-100px)" }], { duration: 600, easing: "ease-in" }),
        this.putBack({ r: "magnifier" }),
      ]);
      await this.putBack({ l: "scroll" });
      this.stow(false);
      this.stow(false, "l");
      await this.idle();
    },

    // ------------------------------------------------------------- quill --

    // At a writing desk with a goose quill: he dips it, writes a line, dips
    // again; a drop of ink falls and makes a blot. He blows on it, shrugs,
    // and finishes his notes.
    async quill() {
      const dir = this.roomySide();
      const desk = this.part("lectern");
      await this.to({ flip: dir }, 200);
      this.part("lectern-at").style.transform = `translateX(${this.state.root + dir * 112}px)`;
      await this.pop(desk, true, 600, "scaleY");
      this.stow(true);
      await this.reach(["r"]);
      await this.pullOut({ r: "quill" });
      const turn = this.showTurn();
      const nib = (x, y) => {
        const p = this.local("torso", desk, x, y);
        return { ...this.reachPose("r", { x: p.x, y: p.y - 12.7 }, turn, -1), torso: 4, head: 10 };
      };
      this.face("neutral");
      this.gaze(2.2, 2.4);
      const dip = async () => {
        await this.to(nib(45, 226), 300);
        await this.to(nib(45, 238), 200);
        await this.to(nib(45, 226), 200);
      };
      for (let i = 0; i < 3; i += 1) {
        await dip();
        const y = 250.5 - i * 2.2;
        await this.to(nib(-28, y), 300);
        const show = this.set(this.part(`ink-${i + 1}`), [{ opacity: 0 }, { opacity: 1 }], { duration: 750 });
        show.catch(ignore);
        for (let k = 1; k <= 5; k += 1) await this.to(nib(-28 + k * 9.6, y - (k * 7) / 5 + (k % 2 ? -1.5 : 0)), 150, "linear");
        await show;
        if (i === 1) {
          // A drop falls from the nib: a blot.
          await this.to(nib(6, 236), 300);
          await this.pop(this.part("blot"), true, 200);
          this.face("surprised");
          await this.wait(500);
          this.face("doubt");
          await this.to({ ...nib(30, 220), head: 14 }, 300);
          const m = this.at(this.joints.head, 0, 107);
          for (let k = 0; k < 3; k += 1) setTimeout(() => this.puff({ x: m.x, y: m.y }, 0.6, this.state.flip ?? 1), k * 100);
          await this.wait(600);
          this.face("smirk");
        }
      }
      this.gaze();
      this.face("grin");
      await this.idle({ head: 2 }, 400);
      await this.pushGlasses();
      await this.putBack({ r: "quill" });
      this.stow(false);
      await this.pop(desk, false, 400, "scaleY");
      await this.idle();
    },

    // ----------------------------------------------------------- horse --

    // A white Arabian horse grows from something tiny he tosses on the
    // floor. He climbs on, takes the reins in his left hand and keeps
    // reading with the right while the horse walks off one side of the
    // stage and back in from the other.
    async horse() {
      const w = this.stageWidth();
      const dir = this.roomySide();
      const horse = this.part("horse");
      const shadow = this.part("shadow");
      const start = dir > 0 ? 200 : w - 200;
      if (Math.abs(this.state.root - start) > 20) await this.walkTo(start);
      if ((this.state.flip ?? 1) !== dir) await this.to({ flip: dir }, 220);
      await this.toss();
      await this.grow(horse, 650);
      shadow.animate([{ transform: "none" }, { transform: `translateX(${20 * dir}px) scaleX(4.2)` }], { duration: 300, fill: "forwards" });
      // Up into the saddle; the coffee goes away, the reins go into the left hand.
      this.stow(true, "l");
      this.hand("l", "fist");
      await this.to({ body: { y: -128 }, "thigh-l": -40, "shin-l": 50, "thigh-r": -60, "shin-r": 60, "upper-r": -40, "fore-r": -40 }, 380, "ease-out");
      await this.to(MOUNTED, 320, "ease-in");
      const mark = this.part("pommel");
      const pommel = this.local("torso", mark, 36, 176);
      await this.to(this.reachPose("l", pommel, -40, 1), 300);
      this.hand("r", "hold");
      this.stow(false);
      await this.to({ "upper-r": this.home["upper-r"], "fore-r": this.home["fore-r"], "hand-r": this.home["hand-r"] }, 300);
      this.face("neutral");
      // The walk: diagonal pairs of legs swing together, knees fold on the
      // way forward, the rider rocks and the tail sways.
      const runs = [];
      const step = 420;
      const swing = (name, flip, knee) => {
        runs.push(this.joints[`leg-${name}`].animate([{ transform: `rotate(${14 * flip}deg)` }, { transform: `rotate(${-14 * flip}deg)` }], { duration: step, iterations: Infinity, direction: "alternate", easing: "ease-in-out" }));
        runs.push(this.joints[`knee-${name}`].animate([{ transform: "rotate(0deg)" }, { transform: `rotate(${knee}deg)` }, { transform: "rotate(0deg)" }, { transform: "rotate(0deg)" }], { duration: step * 2, iterations: Infinity, delay: flip > 0 ? 0 : -step }));
      };
      swing("fr", 1, 30);
      swing("hl", 1, -22);
      swing("fl", -1, 30);
      swing("hr", -1, -22);
      runs.push(this.joints.ride.animate([{ transform: "translateY(0)" }, { transform: "translateY(-3px)" }], { duration: step, iterations: Infinity, direction: "alternate", easing: "ease-in-out", composite: "add" }));
      runs.push(this.joints.tail.animate([{ transform: "rotate(-5deg)" }, { transform: "rotate(6deg)" }], { duration: 900, iterations: Infinity, direction: "alternate", easing: "ease-in-out" }));
      try {
        const reads = this.reading(9000);
        reads.catch(ignore);
        const away = dir > 0 ? w + 200 : -200;
        await this.to({ root: away }, Math.abs(away - this.state.root) * 7, "linear");
        await this.wait(600);
        await this.to({ root: dir > 0 ? -230 : w + 230 }, 1);
        await this.to({ root: clamp(w / 2 - 10 * dir, 200, w - 200) }, 3600, "ease-out");
      } finally {
        runs.forEach((a) => a.cancel());
      }
      this.face("smirk");
      // Down from the saddle, and the horse shrinks back into his pocket.
      await this.to({ body: { y: -128 }, "thigh-l": -40, "shin-l": 50, "thigh-r": -60, "shin-r": 60 }, 340, "ease-out");
      await this.idle({}, 320);
      shadow.animate([{ transform: `translateX(${20 * dir}px) scaleX(4.2)` }, { transform: "none" }], { duration: 300, fill: "forwards" });
      await this.vanish(horse);
      this.hand("l", "hold");
      this.stow(false, "l");
      await this.idle();
    },

    // ---------------------------------------------------- Upper Egypt --

    // A puff of smoke, and he stands in the galabiya of an Upper Egyptian
    // farmer: grey-blue, wide at the hem, a white turban, a brown wool shawl,
    // and his long stick. He dances a little tahtib with the stick (over his
    // head, stepping, twirling it), plants it, greets with his hand on his
    // heart, has a sip of coffee, and another puff takes it all away.
    async saidi() {
      const clothes = [...this.partsAll("thobe"), this.part("ghutra")];
      const stick = this.propEl("stick");
      const dress = (on) => clothes.forEach((el) => this.set(el, [{ opacity: on ? 0 : 1 }, { opacity: on ? 1 : 0 }], { duration: 180 }).catch(ignore));
      this.face("surprised");
      this.poof();
      await this.wait(160);
      dress(true);
      // The stick: the book goes away, the stick is in his fist, planted on the floor.
      this.stow(true);
      this.hand("r", "fist");
      await this.to({ "upper-r": -6, "fore-r": 2, "hand-r": 0, head: 0 }, 300);
      await this.prop("stick", true);
      this.face("grin");
      await this.wait(500);
      // Tahtib: the stick goes up and across over his head; he steps from side
      // to side, bobbing it, then twirls it twice.
      this.face("laugh");
      await this.to({ "upper-r": -158, "fore-r": -22, "hand-r": 128, head: -4 }, 380, SNAP);
      for (let i = 0; i < 4; i += 1) {
        const s = i % 2 ? 1 : -1;
        await this.to({ body: { x: 8 * s, y: 4 }, "thigh-l": s < 0 ? 14 : 0, "shin-l": s < 0 ? -28 : 0, "thigh-r": s > 0 ? -14 : 0, "shin-r": s > 0 ? 28 : 0, "hand-r": 128 + 8 * s, torso: 3 * s }, 260, "ease-in-out");
      }
      await this.to({ body: {}, "thigh-l": 0, "shin-l": 0, "thigh-r": 0, "shin-r": 0, torso: 0, "hand-r": 128 }, 200);
      await this.to({ "hand-r": 128 + 720 }, 760, "linear");
      this.joints["hand-r"].style.transform = "rotate(128deg)"; // two full turns: the same as where it started
      this.state["hand-r"] = 128;
      this.face("grin");
      // Plant it, and greet: hand on the heart, a small bow.
      await this.to({ "upper-r": -6, "fore-r": 2, "hand-r": 0, head: 2 }, 380);
      await this.wait(300);
      await this.prop("stick", false);
      this.hand("r", "open");
      await this.to({ ...this.reachPose("r", { x: -14, y: 172 }, 90, -1), head: 4 }, 460);
      this.face("sleepy");
      await this.to({ torso: 7, head: 12 }, 420);
      await this.wait(700);
      await this.to({ torso: 0, head: 4 }, 380);
      this.face("grin");
      await this.idle({}, 380);
      await this.sip();
      this.face("wink");
      await this.wait(400);
      this.poof();
      await this.wait(160);
      dress(false);
      this.stow(false);
      await this.wait(500);
      this.face("neutral");
      stick.style.opacity = 0;
    },
  },

  activities: {
    reading: { weight: 5, steps: ["reading"] },
    turnPage: { weight: 3, steps: ["turnPage"] },
    think: { weight: 2, steps: ["think"] },
    sip: { weight: 2, steps: ["sip"] },
    glasses: { steps: ["pushGlasses", { wait: 600 }] },
    nodOff: { steps: ["nodOff"] },
    glance: { weight: 2, steps: ["glance"] },
  },

  routines: {
    chalkboard: { weight: 3, steps: ["chalkboard"] },
    chess: { weight: 3, steps: ["chess"] },
    scroll: { weight: 3, steps: ["scroll"] },
    quill: { weight: 3, steps: ["quill"] },
    books: { weight: 2, steps: ["pocket"] },
    coffee: { weight: 2, steps: ["coffee"] },
    aristotle: { weight: 2, steps: ["aristotle"] },
    horse: { weight: 2, steps: ["horse"] },
    saidi: { weight: 2, steps: ["saidi"] },
    claws: { steps: ["claws"] },
  },
};
