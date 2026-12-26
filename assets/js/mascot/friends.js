// The AI guy and his robot: navy suede track jacket, both hands free, and a
// small hovering robot on the same stage with a pocket in its belly. (The
// file layout is explained in hacker.js.)

import { clamp, ignore, pick, rand, SNAP } from "./rig.js";

const FLOOR = 400;

// Keyframes along a parabola from a to b, h high, for things that fly. more(t)
// adds to the transform (a turn, a size) at each point.
const arc = (a, b, h, more = () => "") => Array.from({ length: 7 }, (_, i) => {
  const t = i / 6;
  return { opacity: 1, transform: `translate(${a.x + (b.x - a.x) * t}px, ${a.y + (b.y - a.y) * t - 4 * h * t * (1 - t)}px) ${more(t)}` };
});

export default {
  held: {},
  items: [],

  ambient() {
    // The robot's own loops, kept so it can lie still when it breaks down.
    this.robotLoops = [
      this.loop(this.part("hover"), [{ transform: "translateY(0)" }, { transform: "translateY(-8px)" }], { duration: 800, direction: "alternate", easing: "ease-in-out" }),
      this.loop(this.joints.antenna, [{ transform: "rotate(-10deg)" }, { transform: "rotate(10deg)" }], { duration: 520, direction: "alternate", easing: "ease-in-out" }),
      this.loop(this.joints.jet, [{ transform: "scaleY(1)" }, { transform: "scaleY(.7)" }, { transform: "scaleY(1.15)" }], { duration: 260 }),
    ];
  },

  // After a click: the robot works and looks happy again, the tiny army
  // goes, the crate's nails stand up again and his glass is full.
  reset() {
    this.robotFace("happy");
    this.power(true);
    this.partsAll("mini").forEach((m) => m.replaceChildren());
    this.partsAll("nail").forEach((n) => (n.style.transform = ""));
    this.part("glass-water").style.transform = "";
    for (const d of [...this.part("flow").children, ...this.part("volts").children]) d.getAnimations().forEach((a) => a.cancel());
    this.part("batt").style.transform = "scaleX(0)";
    this.part("dk-code").getAnimations().forEach((a) => a.cancel());
    this.robotBehind(false);
  },

  moves: {
    robotFace(name) {
      for (const el of this.svg.querySelectorAll('[data-face^="robot-"]')) el.style.opacity = el.dataset.face === `robot-${name}` ? 1 : 0;
    },

    // Shows a few characters on the robot's screen (written the right way
    // round whichever way it faces).
    robotSay(text) {
      const say = this.part("say");
      say.textContent = text;
      say.style.transform = `scaleX(${this.state["robot-flip"] ?? 1})`;
      this.robotFace("say");
    },

    showTurn() {
      return Object.values(this.show).reduce((a, v) => a + v, 0);
    },

    // Draws the robot behind him (so it can peek over his shoulder) or in
    // front of him again. Only switch while they do not overlap.
    // The robot's joints as they are now, so idle() leaves the robot where it is.
    stay() {
      return { "robot-body": this.state["robot-body"], "robot-arm-l": this.state["robot-arm-l"], "robot-arm-r": this.state["robot-arm-r"] };
    },

    robotBehind(on) {
      const bot = this.joints["robot-root"];
      const me = this.joints.root;
      if (on) me.before(bot);
      else me.after(bot);
    },

    // The loading bar on the robot's screen fills once: it is thinking.
    async robotThink(ms = 900) {
      this.robotFace("load");
      const bar = this.part("robot-bar");
      await this.set(bar, [{ opacity: 1, transform: "scaleX(0)" }, { opacity: 1, transform: "scaleX(1)" }], { duration: ms });
      bar.style.opacity = 0;
    },

    // His right hand comes down on top of the robot's head: a pat or a tap.
    async pat(n = 2) {
      const top = () => this.local("torso", this.part("robot-pocket"), 0, -130);
      this.hand("r", "open");
      const t = top();
      for (let i = 0; i < n; i += 1) {
        await this.to(this.reachPose("r", { x: t.x, y: t.y - 26 }, 0, -1), 220);
        await this.to(this.reachPose("r", { x: t.x, y: t.y - 14 }, 0, -1), 140);
      }
    },

    // Puts the robot dist away from him, on the side with room, and turns
    // them to each other. Returns the side the robot is on (1 = right).
    async faceOff(dist) {
      const w = this.stageWidth();
      let side = this.state["robot-root"] >= this.state.root ? 1 : -1;
      const fits = () => Math.abs(this.state.root + side * dist - w / 2) < w / 2 - 60;
      if (!fits()) side = -side;
      if (!fits()) await this.walkTo(w / 2 - (side * dist) / 2);
      const x = this.state.root + side * dist;
      await this.to({ "robot-root": x, "robot-flip": -side, "robot-body": {} }, Math.abs(x - this.state["robot-root"]) * 3 + 300, "ease-in-out");
      await this.to({ flip: side }, 200);
      return side;
    },

    // The robot's power: its jet, and its hover and antenna loops. Off when
    // it breaks down.
    power(on) {
      this.joints.jet.style.opacity = on ? 1 : 0;
      for (const a of this.robotLoops || []) {
        if (!on) a.pause();
        else if (this.alive && this.loops.includes(a)) a.play();
      }
    },

    // Puffs of smoke all around the robot, for its costume changes.
    robotPoof() {
      const c = this.at(this.part("robot-pocket"), 0, -90);
      for (let i = 0; i < 9; i += 1) this.puff({ x: c.x + rand(-40, 40), y: c.y + rand(-50, 40) }, rand(1.8, 2.6), rand(-1, 1));
    },

    pocketPoint() {
      return this.at(this.part("robot-pocket"), 0, -59);
    },

    // ---------------------------------------------- calm activities --

    // The robot drifts somewhere near him and turns to him; he watches it.
    async drift() {
      const w = this.stageWidth();
      const x = clamp(this.state.root + pick([-1, 1]) * rand(140, 230), 50, w - 50);
      const side = x > this.state.root ? 1 : -1;
      this.robotFace(pick(["happy", "happy", "wow"]));
      await this.to({ "robot-root": x, "robot-flip": -side, "robot-body": { y: rand(-90, 0) } }, Math.abs(x - this.state["robot-root"]) * 4 + 700, "ease-in-out");
      this.gaze(side * (this.state.flip ?? 1) * 2.4, -1);
      this.face("smirk");
      await this.wait(rand(700, 1300));
      this.gaze();
      this.face("neutral");
    },

    // The robot scans him with a beam from its screen, head to toe.
    async scan() {
      const side = await this.faceOff(220);
      const beam = this.part("beam");
      await this.to({ "robot-body": { y: -40 } }, 300);
      this.robotFace("wow");
      await this.pop(beam, true, 300, "scaleX");
      this.face("doubt");
      this.gaze(2.4, -0.4);
      let was = 0;
      for (const a of [-26, 22, 0]) {
        await this.set(beam, [{ transform: `scaleX(1) rotate(${was}deg)` }, { transform: `scaleX(1) rotate(${a}deg)` }], { duration: 900, easing: "ease-in-out" });
        was = a;
      }
      await this.pop(beam, false, 250, "scaleX");
      await this.robotThink(700);
      this.robotSay("HUMAN");
      await this.wait(900);
      this.face("smirk");
      this.robotFace("happy");
      this.gaze();
      await this.to({ "robot-body": {} }, 400);
    },

    // He scrolls on his phone, held up by his face. The robot sneaks round
    // behind him and peeks over his shoulder at the screen. He notices,
    // hides the phone and glares; the robot ducks and whistles innocently.
    async phone() {
      const f = this.state.flip ?? 1;
      const feed = this.part("feed");
      const me = () => this.state.root;
      await this.reach(["r"]);
      await this.pullOut({ r: "phone" }, this.reachPose("r", { x: 44, y: 182 }, this.showTurn(), -1));
      this.face("smirk");
      this.gaze(2.2, 2);
      await this.to({ head: 8 }, 300);
      const flick = async () => {
        const h = this.state["hand-r"];
        await this.to({ "hand-r": h - 5 }, 110);
        await this.set(feed, [{ transform: "translateY(0px)" }, { transform: "translateY(-30px)" }], { duration: 300, easing: "ease-out" });
        feed.style.transform = "";
        await this.to({ "hand-r": h }, 110);
        await this.wait(rand(500, 900));
      };
      // The robot goes round to his side, out of the way...
      const round = this.to({ "robot-root": me() + f * 165, "robot-flip": -f, "robot-body": { y: -40 } }, 1100, "ease-in-out");
      round.catch(ignore);
      await flick();
      await round;
      // ...slips behind him and creeps up to his shoulder.
      this.robotBehind(true);
      await Promise.all([flick(), this.to({ "robot-root": me() + f * 112, "robot-body": { y: -110, r: -6 * f } }, 900, "ease-in-out")]);
      await this.to({ "robot-root": me() + f * 74, "robot-body": { y: -168, r: -14 * f } }, 900, "ease-in-out");
      this.robotFace("wow");
      this.face("laugh");
      await flick();
      await this.to({ "robot-root": me() + f * 66, "robot-body": { y: -172, r: -20 * f } }, 400);
      await flick();
      // He notices.
      this.face("surprised");
      this.gaze(2.6, -1.6);
      await this.to({ head: -6 }, 160, SNAP);
      await this.wait(600);
      this.face("angry");
      await this.putBack({ r: "phone" });
      this.gaze(2.6, -1.6);
      // It ducks down behind him...
      this.robotFace("happy");
      await this.to({ "robot-body": { y: -60, r: 0 } }, 220, "ease-in");
      await this.wait(500);
      // ...and drifts out to the side, all innocent.
      await this.to({ "robot-root": me() + f * 165, "robot-body": { y: -40 } }, 700, "ease-in-out");
      this.robotBehind(false);
      this.robotSay("?");
      for (let i = 0; i < 2; i += 1) setTimeout(() => this.float(this.at(this.part("robot-pocket"), 0, -140), "\u266A", "#5FE3F0", 14, f), i * 450);
      this.gaze(2.4, -0.4);
      await this.wait(900);
      for (let i = 0; i < 4; i += 1) await this.to({ head: this.home.head + (i % 2 ? -6 : 6) }, 150, "ease-in-out");
      this.face("smirk");
      this.robotFace("happy");
      this.gaze();
      await this.idle();
    },

    // The robot dozes off and sinks to the floor, zzz. He walks over and
    // taps it on the head; it jumps awake.
    async doze() {
      const side = await this.faceOff(170);
      this.robotFace("sleep");
      this.power(false);
      await this.to({ "robot-body": { y: 24, r: 8 * side } }, 1400, "ease-in");
      const zz = setInterval(() => this.float(this.at(this.part("robot-pocket"), 14, -134), "z", "#5FE3F0", 12, 0.6), 600);
      try {
        this.face("smirk");
        this.gaze(2.4, 1);
        await this.wait(2200);
        await this.walkTo(this.state["robot-root"] - side * 74);
        await this.to({ flip: side }, 200);
        await this.pat(2);
      } finally {
        clearInterval(zz);
      }
      this.power(true);
      this.robotFace("wow");
      await this.to({ "robot-body": { y: -60 } }, 220, SNAP);
      this.face("laugh");
      this.robotFace("happy");
      this.gaze();
      await Promise.all([this.idle(), this.to({ "robot-body": {} }, 500)]);
    },

    // ----------------------------------------------------- hallucination --

    // He asks it something. It thinks, and proudly answers 2+2=5. He shakes
    // his head; it answers again, 100% sure. Facepalm.
    async hallucination() {
      await this.faceOff(220);
      await this.to({ "robot-body": { y: -60 } }, 400);
      this.face("neutral");
      this.hand("r", "open");
      await this.to({ "upper-r": -36, "fore-r": -74, "hand-r": -24, head: 2 }, 320);
      this.float(this.at(this.joints.head, 0, 20), "?", "#F2C230", 22);
      await this.talk(1300);
      await this.robotThink();
      this.robotSay("2+2=5");
      for (let i = 0; i < 2; i += 1) await this.to({ "robot-body": { y: i % 2 ? -60 : -72 } }, 160);
      this.face("doubt");
      await this.wait(900);
      for (let i = 0; i < 4; i += 1) await this.to({ head: i % 2 ? -8 : 8 }, 160, "ease-in-out");
      await this.to({ head: 0 }, 160);
      await this.talk(1000);
      await this.robotThink(500);
      this.robotSay("2+2=5");
      await this.wait(700);
      this.robotSay("100%");
      await this.to({ "robot-arm-l": 50, "robot-arm-r": -50, "robot-body": { y: -70 } }, 260, SNAP);
      this.face("surprised");
      await this.wait(700);
      this.robotFace("happy");
      await this.to({ "robot-arm-l": 0, "robot-arm-r": 0, "robot-body": {} }, 400);
      await this.facepalm();
    },

    // ------------------------------------------------------------ AI art --

    // He poses for a portrait. The robot paints him in no time and shows it
    // off: a fine likeness, except his hand has six fingers. He counts his
    // own: five. The robot just adds +1. He laughs.
    async aiArt() {
      const side = await this.faceOff(270);
      const easel = this.part("easel");
      const ex = this.state.root + side * 130;
      this.part("easel-at").style.transform = `translateX(${ex}px)`;
      await this.pop(easel, true, 600, "scaleY");
      // He poses: hand on his hip, chin up.
      this.face("smirk");
      this.hand("l", "fist");
      await this.to({ "upper-l": 40, "fore-l": -92, "hand-l": -10, head: -6, torso: -2 }, 400);
      const brush = this.part("brush");
      await this.to({ "robot-root": ex + side * 62, "robot-flip": -side, "robot-body": { y: -110 } }, 700, "ease-in-out");
      await Promise.all([this.pop(brush, true, 300), this.to({ "robot-arm-r": -90 }, 300)]);
      this.robotFace("happy");
      for (const layer of ["paint-1", "paint-2", "paint-3"]) {
        for (let i = 0; i < 4; i += 1) {
          await this.to({ "robot-arm-r": -110, "robot-body": { x: rand(-4, 4), y: -110 + rand(-14, 14) } }, 90);
          await this.to({ "robot-arm-r": -70 }, 90);
        }
        await this.set(this.part(layer), [{ opacity: 0 }, { opacity: 1 }], { duration: 250 });
      }
      // Done: it moves aside and presents its work.
      this.robotFace("wow");
      await this.to({ "robot-root": ex + side * 92, "robot-arm-r": -40, "robot-body": { y: -60 } }, 500);
      this.face("neutral");
      this.gaze(2.4, -0.2);
      await this.idle({ head: 4 }, 400);
      await this.wait(700);
      this.face("surprised");
      const pic = this.at(this.part("easel-at"), 24, 196);
      this.float(pic, "6?", "#F2C230", 15);
      await this.wait(800);
      // He counts his own fingers.
      this.face("doubt");
      this.hand("r", "open");
      await this.to({ "upper-r": -28, "fore-r": -128, "hand-r": 0, head: -4 }, 360);
      this.gaze(1.6, -1.6);
      this.float(this.wrist("r", -40), "5", "#F2C230", 15);
      await this.wait(1000);
      this.robotSay("+1");
      await this.to({ "robot-arm-r": -120, "robot-body": { y: -72 } }, 200, SNAP);
      this.face("laugh");
      this.gaze();
      await this.wait(1000);
      this.robotFace("happy");
      await Promise.all([this.pop(brush, false, 300), this.idle(), this.to({ "robot-arm-r": 0, "robot-body": {} }, 400)]);
      await this.pop(easel, false, 400, "scaleY");
    },

    // ----------------------------------------------------------- captcha --

    // A captcha box: "I'm not a robot". The robot ticks it: red X, try
    // again. Again: red X. It overheats with rage. He strolls over, ticks
    // it, green tick. He smirks; the robot sulks.
    async captcha() {
      const side = await this.faceOff(260);
      const box = this.part("captcha");
      const cx = (this.state.root + this.state["robot-root"]) / 2;
      this.part("captcha-at").style.transform = `translateX(${cx}px)`;
      await this.pop(box, true, 500);
      const target = () => this.at(this.part("cap-box"), -43.5, 196.5);
      const tip = () => this.at(this.joints["robot-arm-r"], 46, -58);
      this.robotFace("happy");
      await this.to({ "robot-arm-r": -80, "robot-flip": side < 0 ? 1 : -1 }, 300);
      const reachBox = async (dx) => {
        const want = target();
        const now = tip();
        await this.to({ "robot-root": this.state["robot-root"] + want.x - now.x + dx, "robot-body": { y: (this.state["robot-body"]?.y ?? 0) + want.y - now.y } }, 700, "ease-in-out");
      };
      const shake = () => box.animate([{ transform: "translateX(0)" }, { transform: "translateX(-5px)" }, { transform: "translateX(5px)" }, { transform: "translateX(0)" }], { duration: 300, composite: "add" });
      const no = this.part("cap-x");
      for (let i = 0; i < 2; i += 1) {
        await reachBox(-14 * Math.sign(this.state["robot-flip"] ?? 1));
        await reachBox(0);
        no.style.opacity = 1;
        shake();
        this.robotFace(i ? "hot" : "glitch");
        await this.to({ "robot-root": this.state["robot-root"] + 30 * Math.sign(this.state["robot-flip"] ?? 1) * -1 }, 300);
        if (i === 0) this.face("smirk");
        await this.wait(900);
        no.style.opacity = 0;
      }
      // Rage: steam.
      const head = this.at(this.part("robot-pocket"), 0, -132);
      for (let i = 0; i < 6; i += 1) this.puff({ x: head.x + rand(-14, 14), y: head.y }, rand(0.8, 1.2), rand(-0.6, 0.6));
      for (let i = 0; i < 6; i += 1) await this.to({ "robot-body": { x: i % 2 ? 3 : -3, y: this.state["robot-body"].y } }, 70);
      this.face("laugh");
      await this.wait(500);
      // He does it himself.
      await this.to({ "robot-root": this.state["robot-root"] + side * 70, "robot-body": { y: -40 } }, 500);
      const b = target();
      const stand = clamp(b.x - side * 120, 60, this.stageWidth() - 60);
      if (Math.abs(stand - this.state.root) > 10) await this.walkTo(stand);
      const face = b.x > this.state.root ? 1 : -1;
      await this.to({ flip: face }, 200);
      this.hand("r", "point");
      this.face("smirk");
      const p = this.local("torso", this.part("cap-box"), -43.5, 196.5);
      await this.to(this.reachPose("r", { x: p.x - 14, y: p.y }, -90, -1), 420);
      this.part("cap-ok").style.opacity = 1;
      await this.wait(300);
      await this.idle({}, 300);
      this.gaze(2.4 * face * Math.sign(this.state["robot-root"] - this.state.root), -1);
      await this.wait(600);
      this.robotSay(">:(");
      await this.to({ "robot-body": { y: -10, r: 14 * side } }, 500);
      await this.wait(1100);
      this.gaze();
      this.robotFace("happy");
      await Promise.all([this.pop(box, false, 400), this.to({ "robot-body": {} }, 400)]);
    },

    // --------------------------------------------------------- his job --

    // He works at his desk (nameplate: LOGAN). The robot shoves him aside,
    // swaps the nameplate for AI v2.0 and types like mad, until the screen
    // goes red: ERROR, and a bug. He laughs, takes his place back, types:
    // FIXED, and his nameplate comes back. He pats the robot's head.
    async takeJob() {
      const side = this.roomySide();
      const desk = this.part("desk");
      // Room on both sides: for the desk, and for him to be shoved aside.
      const home = this.stageWidth() / 2 - side * 80;
      if (Math.abs(this.state.root - home) > 10) await this.walkTo(home);
      const dx = home + side * 112;
      this.part("desk-at").style.transform = `translateX(${dx}px)`;
      await Promise.all([this.to({ flip: side }, 200), this.to({ "robot-root": dx + side * 110, "robot-flip": -side, "robot-body": { y: -60 } }, 900, "ease-in-out")]);
      await this.pop(desk, true, 600, "scaleY");
      const code = this.part("dk-code").animate([{ transform: "translateY(0px)" }, { transform: "translateY(-72px)" }], { duration: 5000, iterations: Infinity });
      try {
        // He works.
        const key = (x, lift) => {
          const p = this.local("torso", desk, x, 246 - lift);
          return this.reachPose("r", p, -40, -1);
        };
        const type = async (n) => {
          for (let k = 0; k < n; k += 1) await this.to(key(rand(-10, 10), k % 2 ? 0 : 6), 130, "ease-in-out");
        };
        this.hand("r", "open");
        this.face("neutral");
        this.gaze(2.4, 1.4);
        await this.to(key(0, 8), 400);
        await type(10);
        // The robot flies in over the desk and shoves him aside.
        this.robotFace("happy");
        await this.to({ "robot-root": home + side * 64, "robot-body": { y: -120 } }, 800, "ease-in-out");
        this.robotSay("MOVE");
        await this.wait(500);
        this.face("surprised");
        await Promise.all([
          this.to({ "robot-root": home + side * 26, "robot-body": { y: -110, r: -10 * side } }, 220, "ease-in"),
          this.wait(120).then(() => this.to({ root: home - side * 80, torso: -10, head: -6, "thigh-l": 18, "shin-l": 14, "thigh-r": -14, "upper-r": -30, "fore-r": -30, "hand-r": 0, "upper-l": 40, "fore-l": 20 }, 380, "ease-out")),
        ]);
        await this.idle(this.stay(), 260);
        // It takes his place, and his name.
        await this.to({ "robot-root": dx - side * 64, "robot-flip": side, "robot-body": { y: -78 } }, 500, "ease-in-out");
        this.robotFace("wink");
        await this.to({ "robot-arm-r": 40 }, 200);
        await this.pop(this.part("dk-ai"), true, 400, "scaleY");
        await this.to({ "robot-arm-r": 0 }, 200);
        // And types like mad.
        this.robotFace("happy");
        code.updatePlaybackRate(8);
        const fast = [
          this.joints["robot-arm-l"].animate([{ transform: "rotate(0deg)" }, { transform: "rotate(30deg)" }], { duration: 80, iterations: Infinity, direction: "alternate", composite: "add" }),
          this.joints["robot-arm-r"].animate([{ transform: "rotate(-30deg)" }, { transform: "rotate(0deg)" }], { duration: 95, iterations: Infinity, direction: "alternate", composite: "add" }),
        ];
        try {
          this.face("doubt");
          this.gaze(2.4, 0.6);
          await this.wait(700);
          this.face("angry");
          this.hand("l", "fist");
          this.hand("r", "fist");
          await this.to({ "upper-l": -20, "fore-l": -104, "upper-r": 20, "fore-r": 104, head: 4 }, 400);
          await this.wait(1600);
        } finally {
          fast.forEach((a) => a.cancel());
        }
        // ERROR.
        code.pause();
        await this.set(this.part("dk-error"), [{ opacity: 0 }, { opacity: 1 }], { duration: 150 });
        this.robotFace("glitch");
        const smoke = this.at(this.part("desk-at"), 0, 190);
        for (let i = 0; i < 5; i += 1) this.puff({ x: smoke.x + rand(-20, 20), y: smoke.y }, rand(1, 1.6), rand(-0.5, 0.5));
        this.face("surprised");
        await this.wait(700);
        this.face("laugh");
        await this.idle(this.stay(), 300);
        await this.wait(500);
        // He takes his place back; the robot floats up out of the way.
        this.robotSay("...");
        const up = this.to({ "robot-root": dx + side * 40, "robot-flip": -side, "robot-body": { y: -190, r: 10 * side } }, 700, "ease-in-out");
        up.catch(ignore);
        await this.walkTo(home);
        await this.to({ flip: side }, 200);
        await up;
        this.hand("r", "open");
        this.face("smirk");
        this.gaze(2.4, 1.4);
        await this.to(key(0, 8), 300);
        code.play();
        code.updatePlaybackRate(1);
        await type(8);
        this.part("dk-error").style.opacity = 0;
        await this.set(this.part("dk-fixed"), [{ opacity: 0 }, { opacity: 1 }], { duration: 200 });
        code.pause();
        await this.pop(this.part("dk-ai"), false, 300, "scaleY");
        this.face("grin");
        this.gaze();
        await this.idle(this.stay(), 300);
        // No hard feelings.
        await this.to({ "robot-root": home + side * 74, "robot-body": { y: -20, r: 0 } }, 600, "ease-in-out");
        this.robotFace("happy");
        await this.pat(3);
        this.face("laugh");
        await this.idle({}, 300);
        await this.pop(desk, false, 400, "scaleY");
      } finally {
        code.cancel();
      }
    },

    // ----------------------------------------------------------- copycat --

    // The robot copies everything he does, a beat later: an arm up, a
    // crouch, a jump, turning around, hands on hips. He gets annoyed and
    // points at it; it points back. He shrugs, it shrugs. He winks, it
    // winks. They both laugh.
    async copycat() {
      const side = await this.faceOff(200);
      const air = { "robot-body": { y: -70 } };
      await this.to(air, 400);
      const echo = async (mine, bot, ms = 320) => {
        await this.to(mine, ms);
        await this.wait(380);
        await this.to(bot, ms);
        await this.wait(420);
      };
      const rest = { "robot-arm-l": 0, "robot-arm-r": 0, "robot-body": { y: -70 } };
      this.face("smirk");
      this.hand("r", "open");
      await echo({ "upper-r": -150, "fore-r": -20, "hand-r": 0 }, { "robot-arm-r": -140 });
      await echo(this.homePose(), rest);
      this.face("doubt");
      await echo({ body: { y: 62 }, "thigh-l": 62, "shin-l": -124, "foot-l": 62, "thigh-r": -62, "shin-r": 124, "foot-r": -62, torso: 6, head: 6 }, { "robot-body": { y: 16 } }, 400);
      await echo(this.homePose(), rest, 400);
      await this.to({ body: { y: -36 } }, 200, "ease-out");
      await this.to({ body: {} }, 220, "ease-in");
      await this.wait(300);
      await this.to({ "robot-body": { y: -150 } }, 200, "ease-out");
      await this.to({ "robot-body": { y: -70 } }, 260, "ease-in");
      await this.wait(400);
      await echo({ flip: -(this.state.flip ?? 1) }, { "robot-flip": -(this.state["robot-flip"] ?? 1) }, 220);
      await echo({ flip: -(this.state.flip ?? 1) }, { "robot-flip": -(this.state["robot-flip"] ?? 1) }, 220);
      this.hand("l", "fist");
      this.hand("r", "fist");
      await echo({ "upper-l": 40, "fore-l": -92, "hand-l": -10, "upper-r": -40, "fore-r": 92, "hand-r": 10 }, { "robot-arm-l": 70, "robot-arm-r": -70 });
      // Annoyed: he points at it. It points back.
      this.face("angry");
      this.hand("r", "point");
      await echo({ ...this.homePose(), "upper-r": -88, "fore-r": -4, "hand-r": 0, head: -2 }, { "robot-arm-l": 0, "robot-arm-r": -88 }, 260);
      this.hand("l", "open");
      this.hand("r", "open");
      await echo({ "upper-l": 28, "fore-l": 82, "hand-l": 0, "upper-r": -28, "fore-r": -82, "hand-r": 0, head: 10 }, { "robot-arm-l": 60, "robot-arm-r": -60, "robot-body": { y: -66 } });
      this.face("wink");
      await this.idle({}, 300);
      await this.wait(380);
      this.robotFace("wink");
      await this.wait(700);
      this.face("laugh");
      this.robotFace("happy");
      for (let i = 0; i < 3; i += 1) await this.to({ body: { y: i % 2 ? 0 : -6 }, "robot-body": { y: i % 2 ? -70 : -84 }, "robot-arm-l": 0, "robot-arm-r": 0 }, 160);
      await this.to({ "robot-body": {} }, 400);
    },

    // His resting arms and legs (for copycat).
    homePose() {
      const out = {};
      for (const n of ["upper-l", "fore-l", "hand-l", "upper-r", "fore-r", "hand-r", "thigh-l", "shin-l", "foot-l", "thigh-r", "shin-r", "foot-r", "torso", "head"]) out[n] = this.home[n] ?? 0;
      return { ...out, body: {} };
    },

    // ------------------------------------------------------- power plant --

    // A power plant appears; the robot plugs itself in and charges and
    // charges: the cooling towers steam, the lights dim, it glows. Then the
    // electricity bill flies over to him. He reads it, horrified. The robot
    // looks innocent. Facepalm.
    async powerPlant() {
      const w = this.stageWidth();
      const side = this.state.root < w / 2 ? 1 : -1;
      const x0 = side > 0 ? 90 : w - 90;
      if (Math.abs(this.state.root - x0) > 10) await this.walkTo(x0);
      await this.to({ flip: side }, 200);
      const rx = x0 + side * 160;
      await this.to({ "robot-root": rx, "robot-flip": -side, "robot-body": {} }, Math.abs(rx - this.state["robot-root"]) * 3 + 400, "ease-in-out");
      const plantAt = this.part("plant-at");
      const plant = this.part("plant");
      plantAt.style.transform = `translateX(${rx + side * 216}px) scaleX(${side})`;
      this.robotFace("wow");
      await this.pop(plant, true, 600);
      this.part("plant-lit").style.opacity = 1;
      await this.to({ "robot-flip": side }, 220);
      await this.pop(this.part("cable"), true, 500, "scaleX");
      this.spark(this.at(plantAt, -46, 330), 6);
      // Charging.
      const glow = this.part("charge");
      this.pop(glow, true, 500).catch(ignore);
      const stacks = [this.at(plantAt, 30, 262), this.at(plantAt, 78, 262)];
      const steam = setInterval(() => stacks.forEach((s) => this.puff({ x: s.x + rand(-10, 10), y: s.y }, rand(1.6, 2.4), rand(-0.4, 0.4))), 220);
      // Power runs along the cable from the plant into the robot, and the
      // battery on its screen fills up while the plant's lights dim.
      const volts = [...this.part("volts").children].map((d, i) => d.animate([
        { opacity: 1, transform: "translateX(0px)" }, { opacity: 1, transform: "translateX(-136px)", offset: 0.92 }, { opacity: 0, transform: "translateX(-142px)" },
      ], { duration: 650, delay: i * 130, iterations: Infinity }));
      try {
        this.face("surprised");
        this.gaze(2.4, -0.2);
        this.robotFace("charge");
        const fill = this.set(this.part("batt"), [{ transform: "scaleX(0)" }, { transform: "scaleX(1)" }], { duration: 2800 });
        fill.catch(ignore);
        this.set(this.part("plant-lit"), [{ opacity: 1 }, { opacity: 0.1 }], { duration: 2800 }).catch(ignore);
        for (let i = 0; i < 4; i += 1) await this.once(glow, [{ transform: "scale(1)" }, { transform: `scale(${1.15 + i * 0.1})` }, { transform: "scale(1)" }], { duration: 700 });
        await fill;
        this.robotFace("happy");
        await this.to({ "robot-body": { y: -30, r: 360 * side } }, 700);
        await this.to({ "robot-body": { y: -30 } }, 1);
      } finally {
        clearInterval(steam);
        volts.forEach((a) => a.cancel());
      }
      // The bill.
      const fly = this.part("billfly");
      const from = this.at(plantAt, -20, 300);
      const to = this.wrist("r", 10);
      await this.set(fly, arc(from, to, 90, (t) => `rotate(${t * 720}deg)`), { duration: 900 });
      fly.style.opacity = 0;
      const bill = this.propEl("bill");
      this.hand("r", "hold");
      bill.style.opacity = 1;
      bill.style.transform = "scale(1)";
      this.face("neutral");
      await this.to(this.reachPose("r", { x: 36, y: 170 }, this.showTurn(), -1), 400);
      this.gaze(1.6, 1);
      await this.wait(1100);
      this.face("surprised");
      await this.to({ head: -8, body: { y: -6 } }, 160, SNAP);
      await this.wait(700);
      // He looks at the robot. It unplugs and looks innocent.
      this.face("angry");
      this.gaze(2.4, -0.4);
      await Promise.all([this.pop(this.part("cable"), false, 300, "scaleX"), this.pop(glow, false, 400), this.to({ "robot-flip": -side, "robot-body": {} }, 400)]);
      this.robotSay("?");
      for (let i = 0; i < 2; i += 1) setTimeout(() => this.float(this.at(this.part("robot-pocket"), 0, -140), "\u266A", "#5FE3F0", 14, -side), i * 500);
      await this.wait(1200);
      this.robotFace("happy");
      this.gaze();
      await this.facepalm();
      await Promise.all([this.putBack({ r: "bill" }), this.pop(plant, false, 500)]);
      await this.idle();
    },

    // ---------------------------------------------------------- blaster --

    // The robot pulls a ray gun out of its pocket and aims at him. He puts
    // his hands up; it fires, and a BANG! flag pops out. He laughs and points.
    // The robot shakes the gun, and it backfires right in its face.
    async blaster() {
      const side = await this.faceOff(210);
      const gun = this.part("blaster");
      const bang = this.part("bang");
      const soot = this.part("soot");
      // The flag's word, mirrored back when the robot faces left.
      this.part("word").style.transform = `scaleX(${-side})`;
      this.robotFace("happy");
      await this.to({ "robot-arm-r": 50, "robot-body": { y: -80 } }, 400);
      await Promise.all([this.pop(gun, true), this.to({ "robot-arm-r": -55 }, 500, SNAP)]);
      this.face("surprised");
      this.hand("l", "open");
      this.hand("r", "open");
      await this.to({ "upper-l": 150, "fore-l": 20, "upper-r": -150, "fore-r": -20, head: -4, body: { y: -3 } }, 300);
      await this.wait(800);
      this.robotFace("wow");
      await Promise.all([this.to({ "robot-body": { x: -6, y: -80 } }, 80), this.pop(bang, true, 320, "scaleX")]);
      await this.to({ "robot-body": { y: -80 } }, 160);
      await this.wait(400);
      this.face("laugh");
      this.hand("r", "point");
      await this.to({ "upper-l": 8, "fore-l": 0, "upper-r": -84, "fore-r": -4, head: 0, body: {} }, 300);
      for (let i = 0; i < 4; i += 1) await this.to({ body: { y: i % 2 ? 0 : -5 }, head: i % 2 ? 0 : -6 }, 140);
      for (let i = 0; i < 4; i += 1) await this.to({ "robot-arm-r": i % 2 ? -55 : -38 }, 110);
      const boom = this.at(this.part("robot-pocket"), 40, -94);
      for (let i = 0; i < 9; i += 1) this.puff({ x: boom.x + rand(-34, 34), y: boom.y + rand(-34, 20) }, rand(1.8, 3), rand(-1, 1));
      soot.style.opacity = 1;
      bang.style.opacity = 0;
      this.robotFace("dizzy");
      await this.to({ "robot-body": { x: -28, y: -80, r: -18 }, "robot-arm-r": 25 }, 160, "ease-out");
      await this.to({ "robot-body": { x: -12, y: -80, r: 6 } }, 280, SNAP);
      this.face("laugh");
      await this.wait(1100);
      for (let i = 0; i < 6; i += 1) await this.to({ "robot-body": { x: i % 2 ? -14 : -6, y: -80, r: i % 2 ? -6 : 6 } }, 80);
      this.set(soot, [{ opacity: 1, transform: "translateY(0)" }, { opacity: 0, transform: "translateY(16px)" }], { duration: 500 }).catch(ignore);
      this.robotFace("happy");
      this.face("grin");
      await this.to({ "robot-body": {}, "robot-arm-r": 50 }, 300);
      await this.pop(gun, false, 360);
      await this.idle();
    },

    // -------------------------------------------------------------- fix --

    // The robot breaks down: its arm falls off and it drops to the floor,
    // lifeless. He walks over, takes his toolbox out of his pocket and a
    // screwdriver out of the toolbox, crouches, puts the arm back and
    // screws it in. The robot reboots and flies up to him, happy.
    async fix() {
      const side = await this.faceOff(210);
      const arm = this.joints["robot-arm-r"];                 // the arm on his side
      const fallen = "translate(18px, 37px) rotate(-55deg)";
      this.robotFace("glitch");
      for (let i = 0; i < 5; i += 1) await this.to({ "robot-body": { x: i % 2 ? 3 : -3, r: i % 2 ? 4 : -4 } }, 70);
      const socket = this.at(this.part("robot-pocket"), 30, -82);
      for (let i = 0; i < 5; i += 1) this.puff({ x: socket.x + rand(-10, 10), y: socket.y + rand(-10, 10) }, 1.4, rand(-1, 1));
      this.robotFace("dizzy");
      this.power(false);
      this.face("surprised");
      await Promise.all([this.to({ "robot-body": { y: 54, r: 10 } }, 420, "ease-in"), this.set(arm, [{ transform: "rotate(0deg)" }, { transform: fallen }], { duration: 420, easing: "ease-in" })]);
      await this.to({ "robot-body": { y: 50, r: 12 } }, 160, SNAP);
      await this.wait(600);
      await this.walkTo(this.state["robot-root"] - side * 150);
      // The toolbox, held up in front of him, and the screwdriver out of it.
      await this.reach(["l"]);
      await this.pullOut({ l: "toolbox" }, { "upper-l": 8, "fore-l": 0, "hand-l": 0 });
      await this.to(this.reachPose("l", { x: 14, y: 222 }, 8, -1), 400);
      const box = this.propEl("toolbox").querySelector("g g");
      const show = Object.values(this.show).reduce((s, v) => s + v, 0);
      this.hand("r", "hold");
      await this.to(this.reachPose("r", this.local("torso", box, -19, 8), show - 14, 1), 420);
      this.part("tb-driver").style.opacity = 0;
      const driver = this.propEl("driver");
      driver.style.opacity = 1;
      driver.style.transform = "scale(1)";
      this.face("grin");
      await this.to({ ...this.show, "upper-l": 8, "fore-l": 0, "hand-l": 0 }, 400);
      // Down to the robot. The arm jumps back on, and he screws it in.
      this.face("doubt");
      await this.to({ body: { y: 62 }, "thigh-l": 62, "shin-l": -124, "foot-l": 62, "thigh-r": -62, "shin-r": 124, "foot-r": -62, torso: 6, head: 6 }, 500);
      await this.set(arm, [{ transform: fallen }, { transform: "rotate(0deg)" }], { duration: 360, easing: SNAP });
      const at = (d) => {
        const r = (d * Math.PI) / 180;
        const tip = this.local("torso", this.part("robot-pocket"), 30, -82);
        return this.reachPose("r", { x: tip.x - 55 * Math.sin(r), y: tip.y + 55 * Math.cos(r) }, show + d, -1);
      };
      await this.to(at(90), 400);
      const still = this.liven("driver");
      try {
        for (let i = 0; i < 6; i += 1) await this.to(at(i % 2 ? 90 : 78), 200, "ease-in-out");
      } finally {
        still();
      }
      // It reboots.
      this.robotFace("load");
      this.face("smirk");
      const bar = this.part("robot-bar");
      await this.set(bar, [{ opacity: 1, transform: "scaleX(0)" }, { opacity: 1, transform: "scaleX(1)" }], { duration: 900 });
      bar.style.opacity = 0;
      this.power(true);
      this.robotFace("happy");
      this.face("laugh");
      await Promise.all([this.to({ "robot-body": { y: -60, r: -360 } }, 700), this.idle({ "upper-r": this.show["upper-r"], "fore-r": this.show["fore-r"], "hand-r": this.show["hand-r"] }, 500)]);
      await this.to({ "robot-body": { y: -60 } }, 1);
      await this.pop(driver, false, 260);
      this.part("tb-driver").style.opacity = 1;
      const away = this.putBack({ l: "toolbox" });
      away.catch(ignore);
      // Happy to see him: it flies up to his chest and snuggles.
      await this.to({ "robot-root": this.state.root + side * 70, "robot-body": { y: -110, r: -12 } }, 600, "ease-in-out");
      await away;
      for (let i = 0; i < 4; i += 1) await this.to({ "robot-body": { y: -110, r: i % 2 ? -12 : -4 } }, 140);
      await this.wait(500);
      await this.to({ "robot-root": this.state.root + side * 180 }, 500, "ease-in-out");
      await this.idle();
    },

    // ------------------------------------------------------------- help --

    // He tries to nail down a crate and fails: the nail bends and he hurts
    // his hand. The robot puts on a hard hat and a safety vest, takes out
    // its own hammer and nails the crate down in no time.
    async help() {
      const w = this.stageWidth();
      const d = this.roomySide();
      const x0 = w / 2 - d * 150;
      const bot = this.to({ "robot-root": x0 - d * 130, "robot-flip": d, "robot-body": {} }, 900, "ease-in-out");
      bot.catch(ignore);
      if (Math.abs(this.state.root - x0) > 10) await this.walkTo(x0);
      await this.to({ flip: d }, 200);
      await bot;
      const cx = x0 + d * 140;
      const crate = this.part("crate");
      const nails = this.partsAll("nail");
      nails.forEach((n) => {
        n.style.transform = "";
        this.part("straight", n).style.opacity = 1;
        this.part("bent", n).style.opacity = 0;
      });
      await this.to({ "crate-root": cx }, 1);
      // He tosses something tiny on the floor: the crate.
      await this.reach(["r"]);
      this.handsOut(["r"]);
      this.eyesBusy = false;
      this.hand("r", "open");
      await this.to({ "upper-r": -60, "fore-r": -30, "hand-r": -20, head: 0, torso: 0, body: {} }, 240, SNAP);
      await this.pop(crate, true, 600);
      await this.reach(["r"]);
      await this.pullOut({ r: "hammer" });
      // Three blows on the nail nearest to him.
      const near = d > 0 ? 0 : 2;
      const top = this.local("torso", nails[near], d > 0 ? -30 : 30, 248);
      const show = Object.values(this.show).reduce((s, v) => s + v, 0);
      const blow = (a, lift = 0) => {
        const r = (a * Math.PI) / 180;
        return this.reachPose("r", { x: top.x - 1.06 * (16 * Math.cos(r) + 56 * Math.sin(r)), y: top.y - lift - 1.06 * (16 * Math.sin(r) - 56 * Math.cos(r)) }, show + a, -1);
      };
      this.face("doubt");
      for (let i = 0; i < 3; i += 1) {
        await this.to(blow(30, 50), 280);
        await this.to(blow(90), 110, "ease-in");
        if (i === 0) nails[near].style.transform = "translateY(3px)";
        if (i === 1) {
          this.part("straight", nails[near]).style.opacity = 0;
          this.part("bent", nails[near]).style.opacity = 1;
          this.face("surprised");
          await this.wait(400);
          this.face("angry");
        }
      }
      // The last one glances off: it hurts.
      await this.to(blow(10, 80), 160, SNAP);
      const h = this.state["hand-r"];
      for (let i = 0; i < 5; i += 1) await this.to({ "hand-r": h + (i % 2 ? 16 : -16), head: i % 2 ? 4 : -4 }, 80);
      this.face("sleepy");
      await this.to({ "upper-r": -8, "fore-r": 0, "hand-r": 0, head: 10 }, 400);
      // The robot dresses for the job and nails it down.
      this.robotFace("wow");
      await this.wait(500);
      this.robotPoof();
      await Promise.all(["vest", "hardhat"].map((n) => this.pop(this.part(n), true, 400)));
      this.robotFace("happy");
      this.face("surprised");
      await this.to({ head: 0 }, 200);
      const ham = this.part("rhammer");
      await this.to({ "robot-body": { y: -160 }, "robot-arm-r": -100 }, 400);
      await this.to({ "robot-flip": -d }, 200);
      await Promise.all([this.pop(ham, true, 400), this.to({ "robot-root": cx + d * 150 }, 900, "ease-in-out")]);
      for (const k of d > 0 ? [2, 1, 0] : [0, 1, 2]) {
        await this.to({ "robot-root": cx + [-30, 0, 30][k] + d * 90, "robot-body": { y: -72 } }, 260);
        if (k === near) {
          this.part("bent", nails[k]).style.opacity = 0;
          this.part("straight", nails[k]).style.opacity = 1;
        }
        for (let i = 1; i <= 3; i += 1) {
          await this.to({ "robot-arm-r": -100 }, 70);
          await this.to({ "robot-arm-r": -55 }, 60, "ease-in");
          nails[k].style.transform = `translateY(${4 * i}px)`;
        }
      }
      this.face("laugh");
      await this.to({ "robot-arm-r": -150, "robot-body": { y: -110 } }, 300, SNAP);
      await this.wait(800);
      this.robotPoof();
      for (const n of ["vest", "hardhat"]) this.pop(this.part(n), false, 300).catch(ignore);
      await this.pop(ham, false, 300);
      const away = this.putBack({ r: "hammer" });
      away.catch(ignore);
      await this.pop(crate, false, 500);
      await away;
      await this.idle();
    },

    // ------------------------------------------------------------- gpus --

    // The robot pulls a huge pile of graphics cards out of its pocket and
    // eats them all, one after another. It glows with power, spins, and
    // burps right at him; he facepalms.
    async gpus() {
      const side = await this.faceOff(240);
      const cards = [...this.part("gpus").children];
      const from = this.pocketPoint();
      const x0 = this.state["robot-root"] - side * 100;
      const spot = cards.map((_, i) => ({ x: x0 + ((i % 3) - 1) * 46, y: FLOOR - 12 - 17 * Math.floor(i / 3) }));
      this.robotFace("wow");
      this.face("surprised");
      await Promise.all(cards.map((c, i) => this.set(c, arc(from, spot[i], rand(60, 120), (t) => `rotate(${360 * t}deg) scale(${0.3 + 0.7 * Math.min(1, t * 3)})`),
        { duration: 600, delay: i * 90 })));
      this.face("doubt");
      await this.wait(500);
      const mouth = this.at(this.part("robot-pocket"), 0, -96);
      const eat = Promise.all(cards.map((_, k) => {
        const i = cards.length - 1 - k;
        return this.set(cards[i], arc(spot[i], mouth, 30, (t) => `scale(${1 - 0.85 * t})`), { duration: 320, delay: k * 130 });
      }));
      eat.catch(ignore);
      for (let k = 0; k < cards.length + 2; k += 1) {
        this.robotFace(k % 2 ? "munch" : "happy");
        await this.wait(130);
      }
      await eat;
      cards.forEach((c) => (c.style.opacity = 0));
      // Full of power.
      this.robotFace("happy");
      const glow = this.part("charge");
      await this.pop(glow, true, 300);
      await this.to({ "robot-body": { y: -40, r: 360 } }, 700);
      await this.once(glow, [{ transform: "scale(1)" }, { transform: "scale(1.25)" }, { transform: "scale(1)" }], { duration: 500, iterations: 2 });
      await this.to({ "robot-body": {} }, 1);
      this.robotFace("wow");
      const burp = this.at(this.part("robot-pocket"), 30, -96);
      for (let i = 0; i < 5; i += 1) this.puff({ x: burp.x + rand(-6, 6), y: burp.y + rand(-6, 6) }, 1.6, -side);
      await this.pop(glow, false, 300);
      this.robotFace("happy");
      await this.facepalm();
    },

    // ------------------------------------------------------------ books --

    // He reads his own hacking book. Books of every field (math, code,
    // medicine, music, law, chemistry, physics, languages) come flying in
    // from both sides and the robot swallows them all: each field's sign
    // flashes on its screen and it glows brighter and brighter. He watches,
    // shocked, and in the end it snatches the book out of his hands too.
    async books() {
      const side = await this.faceOff(230);
      const w = this.stageWidth();
      const books = [...this.part("flood").children];
      const signs = this.partsAll("readout");
      signs.forEach((sign) => (sign.style.transform = `scaleX(${-side})`));   // the robot faces left: unmirror
      const glow = this.part("charge");
      // He reads, the book held in front of him.
      const show = Object.values(this.show).reduce((a, v) => a + v, 0);
      await this.reach(["r"]);
      await this.pullOut({ r: "book" }, this.reachPose("r", { x: 58, y: 204 }, show, -1));
      this.face("neutral");
      this.eyesBusy = true;
      this.eyes(1.6, 2.2);
      await this.to({ head: 8 }, 300);
      await this.wait(1000);
      // The robot opens up, and the books come.
      this.robotFace("wow");
      await this.to({ "robot-body": { y: -40 } }, 300);
      const mouth = this.pocketPoint();
      const flights = Promise.all(books.map((b, i) => {
        const left = i % 2 === 0;
        const start = { x: left ? -30 : w + 30, y: rand(30, 300) };
        return this.set(b, arc(start, mouth, rand(30, 110), (t) => `rotate(${(left ? 1 : -1) * 540 * t}deg) scale(${1.9 - 1.7 * t})`),
          { duration: 1200, delay: 300 + i * 150, easing: "ease-in" });
      }));
      flights.catch(ignore);
      await this.wait(200);
      this.face("surprised");
      this.to({ head: -4 }, 250).catch(ignore);
      await this.wait(1300);
      this.robotFace("read");
      for (let i = 0; i < books.length; i += 1) {
        signs.forEach((sign, k) => (sign.style.opacity = k === i % signs.length ? 1 : 0));
        this.eyes(i % 2 ? 2.4 : -2.4, -1);
        if (i === 3) this.pop(glow, true, 500).catch(ignore);
        if (i === 9) this.face("angry");
        await this.wait(150);
      }
      await flights;
      books.forEach((b) => (b.style.opacity = 0));
      // And his own book too.
      this.face("surprised");
      this.robotFace("wow");
      const book = this.propEl("book");
      const from = this.at(book.querySelector("g g"), 0, 0);
      book.style.opacity = 0;
      book.style.transform = "scale(0)";
      this.hand("r", "open");
      this.eyes(-2.4 * side * (this.state.flip ?? 1), -1);
      const yank = this.part("yank");
      await this.set(yank, arc(from, mouth, 50, (t) => `rotate(${-200 * t * side}deg) scale(${1 - 0.9 * t})`), { duration: 500, easing: "ease-in" });
      yank.style.opacity = 0;
      this.robotFace("read");
      await this.once(glow, [{ transform: "scale(1)" }, { transform: "scale(1.45)" }, { transform: "scale(1)" }], { duration: 700 });
      this.robotFace("happy");
      // What?!
      this.eyesBusy = false;
      this.face("angry");
      this.hand("l", "open");
      await this.to({ "upper-l": 30, "fore-l": 80, "hand-l": 0, "upper-r": -30, "fore-r": -80, "hand-r": 0, head: 8, body: { y: -3 } }, 300);
      await this.wait(1000);
      await Promise.all([this.pop(glow, false, 400), this.to({ "robot-body": {} }, 400)]);
      await this.facepalm();
    },

    // ------------------------------------------------------------ water --

    // The robot overheats. He pulls out a cool glass of water and is about
    // to enjoy it; the robot pulls a hose out of its pocket, dips it in his
    // glass and drinks it dry to cool itself down (AI is thirsty). He is
    // left with an empty glass and turns it upside down: not a drop.
    async water() {
      const side = await this.faceOff(240);
      const heat = this.part("heat");
      const hose = this.part("hose");
      const water = this.part("glass-water");
      water.style.transform = "";
      const top = () => this.at(this.part("robot-pocket"), 0, -132);
      const steam = setInterval(() => {
        const c = top();
        this.puff({ x: c.x + rand(-14, 14), y: c.y }, rand(0.7, 1.1), rand(-0.5, 0.5));
      }, 260);
      try {
        this.robotFace("hot");
        await this.set(heat, [{ opacity: 0 }, { opacity: 1 }], { duration: 600 });
        for (let i = 0; i < 6; i += 1) await this.to({ "robot-body": { x: i % 2 ? 2 : -2, r: i % 2 ? 3 : -3 } }, 90);
        await this.to({ "robot-body": {} }, 120);
        // A cool glass of water for him.
        // Held upright in front of his chest, about to drink.
        const show = Object.values(this.show).reduce((a, v) => a + v, 0);
        const hold = this.reachPose("r", { x: 46, y: 172 }, show, -1);
        await this.reach(["r"]);
        await this.pullOut({ r: "glass" }, hold);
        this.face("sleepy");
        await this.to({ head: -6 }, 400);
        // The robot moves in so its hose dips into his glass.
        this.robotFace("wow");
        const want = this.at(this.propEl("glass").querySelector("g g"), -13, -8);
        const tip = this.at(this.part("robot-pocket"), 116, -14);
        const y = this.state["robot-body"]?.y ?? 0;
        await this.to({ "robot-root": this.state["robot-root"] + want.x - tip.x, "robot-body": { y: y + want.y - tip.y } }, 700, "ease-in-out");
        await this.pop(hose, true, 500, "scaleX");
        // Slurp: drops run up the hose, the water goes down, the robot cools.
        const runs = [...this.part("flow").children].map((d, i) => d.animate([
          { opacity: 1, transform: "translateX(0)" }, { opacity: 1, transform: "translateX(-92px)", offset: 0.9 }, { opacity: 0, transform: "translateX(-96px)" },
        ], { duration: 600, delay: i * 150, iterations: Infinity }));
        try {
          const drink = this.set(water, [{ transform: "scaleY(1)" }, { transform: "scaleY(0)" }], { duration: 2000 });
          drink.catch(ignore);
          this.set(heat, [{ opacity: 1 }, { opacity: 0 }], { duration: 2000 }).catch(ignore);
          for (let k = 0; k < 8; k += 1) {
            this.robotFace(k % 2 ? "munch" : "happy");
            await this.wait(250);
          }
          await drink;
        } finally {
          runs.forEach((a) => a.cancel());
        }
        clearInterval(steam);
        // Cooled down, in one big puff of steam.
        const c = top();
        for (let i = 0; i < 8; i += 1) this.puff({ x: c.x + rand(-24, 24), y: c.y + rand(-10, 24) }, rand(1.6, 2.4), rand(-1, 1));
        this.robotFace("happy");
        await this.pop(hose, false, 300, "scaleX");
        // He opens his eyes: the glass is empty.
        this.face("surprised");
        this.eyesBusy = true;
        this.eyes(2, 1.5);
        await this.to({ head: 8, "robot-root": this.state.root + side * 240, "robot-body": {} }, 500);
        await this.wait(500);
        // Upside down: not a drop left.
        this.face("angry");
        const h = hold["hand-r"];
        await this.to({ "hand-r": h - 150 }, 320);
        for (let i = 0; i < 4; i += 1) await this.to({ "hand-r": h - 150 + (i % 2 ? 10 : -10), body: { y: i % 2 ? -4 : -2 } }, 100);
        await this.to({ "hand-r": h }, 260);
        this.eyesBusy = false;
        for (let i = 0; i < 4; i += 1) await this.to({ "robot-body": { y: i % 2 ? 0 : -12 } }, 140);
        await this.putBack({ r: "glass" });
        water.style.transform = "";
        this.face("doubt");
        await this.idle();
      } finally {
        clearInterval(steam);
      }
    },

    // ------------------------------------------------------------- army --

    // His tiny army: short, stocky copies of him in a black and yellow suit
    // and the cowl jump out of his pocket and line up. He pops his claws and
    // so do they. They march out and back while he marches on the spot,
    // salute him, claws up, and jump back into his pocket. (Each soldier is
    // a copy of the model cub in the drawing; its parts carry data-m.)
    async army() {
      const dir = this.roomySide();
      const minis = this.partsAll("mini");
      const x0 = this.state.root;
      const line = minis.map((_, i) => ({ x: x0 + dir * (70 + i * 38), y: FLOOR }));
      const high = { "robot-body": { y: -170 } };   // the robot watches from above
      this.robotFace("wow");
      this.to(high, 700).catch(ignore);
      await this.to({ flip: dir }, 200);
      const model = this.svg.querySelector(`#${this.svg.dataset.mascot}-cub`);
      const cubs = minis.map((m) => {
        const c = model.cloneNode(true);
        c.removeAttribute("id");
        m.replaceChildren(c);
        return c;
      });
      const bit = (c, name) => c.querySelector(`[data-m="${name}"]`);
      const turn = (d) => cubs.forEach((c) => (c.style.transform = `scaleX(${d})`));
      const arms = (a, ms, delay = 60) => Promise.all(cubs.flatMap((c, i) => ["arm-l", "arm-r"].map((n) => this.set(bit(c, n), [{ transform: `rotate(${a}deg)` }], { duration: ms, delay: i * delay, easing: SNAP }))));
      turn(dir);
      cubs.forEach((c) => c.querySelectorAll('[data-m="claws"]').forEach((k) => (k.style.transform = "scaleY(0)")));
      await this.reach(["r"]);
      const from = this.at(this.joints["hand-r"], 59, 262);
      await Promise.all(minis.map((m, i) => this.set(m, arc(from, line[i], 70, (t) => `scale(${0.15 + 0.85 * t})`), { duration: 520, delay: i * 240 })));
      this.handsOut(["r"]);
      this.face("grin");
      this.robotFace("happy");
      await this.idle(high, 300);
      // Snikt: he pops his claws, and so do they, one after another.
      this.face("angry");
      this.hand("l", "fist");
      this.hand("r", "fist");
      await this.to({ "upper-r": -72, "fore-r": -48, "hand-r": -10, "upper-l": 72, "fore-l": 48, "hand-l": 10, head: -4, body: { y: 4 } }, 320);
      const mine = this.partsAll("claws");
      await Promise.all(mine.map((c) => this.set(c, [{ transform: `scaleY(${this.clawRest})` }, { transform: "scaleY(1.15)" }, { transform: "scaleY(1)" }], { duration: 230, easing: "ease-out" })));
      this.face("smirk");
      await Promise.all([arms(-70, 200), ...cubs.flatMap((c, i) => [...c.querySelectorAll('[data-m="claws"]')].map((k) => this.set(k, [
        { transform: "scaleY(0)" }, { transform: "scaleY(1.25)" }, { transform: "scaleY(1)" },
      ], { duration: 240, delay: 80 + i * 60, easing: "ease-out" })))]);
      await this.wait(600);
      await Promise.all([arms(0, 260, 30), ...mine.map((c) => this.set(c, [{ transform: "scaleY(1)" }, { transform: `scaleY(${this.clawRest})` }], { duration: 200, easing: "ease-in" }))]);
      this.face("grin");
      await this.idle(high, 300);
      // Off they march, and back, while he marches on the spot.
      const stepMs = 250;
      const half = 7;
      const far = line.map((p) => ({ x: p.x + dir * 110 }));
      const swing = () => Promise.all(cubs.flatMap((c) => ["leg-l", "leg-r", "arm-l", "arm-r"].map((n) => {
        const a = (n.startsWith("leg") ? 22 : 28) * (n === "leg-l" || n === "arm-r" ? 1 : -1);
        return this.once(bit(c, n), [{ transform: `rotate(${a}deg)` }, { transform: `rotate(${-a}deg)` }, { transform: `rotate(${a}deg)` }], { duration: 2 * stepMs, iterations: half / 2 });
      })));
      const go = (a, b) => Promise.all(minis.map((m, i) => this.set(m, Array.from({ length: half + 1 }, (_, k) => ({
        opacity: 1, transform: `translate(${a[i].x + ((b[i].x - a[i].x) * k) / half}px, ${FLOOR - (k % 2) * 5}px)`,
      })), { duration: half * stepMs })));
      const his = (async () => {
        for (let k = 0; k < half * 2; k += 1) {
          const s = k % 2 ? 1 : -1;
          await this.to({ "thigh-l": 14 * s, "shin-l": s > 0 ? 2 : 16, "thigh-r": -14 * s, "shin-r": s > 0 ? -16 : -2, "upper-l": 8 - 14 * s, "upper-r": -8 - 14 * s, body: { y: -3 } }, stepMs, "ease-in-out");
        }
      })();
      his.catch(ignore);
      await Promise.all([go(line, far), swing()]);
      turn(-dir);
      await Promise.all([go(far, line), swing()]);
      await his;
      await this.idle(high, 250);
      // He salutes; they salute back, claws up.
      this.face("smirk");
      this.hand("r", "open");
      await Promise.all([
        this.to({ "upper-r": -64, "fore-r": -118, "hand-r": -16, head: -2 }, 300, SNAP),
        ...cubs.map((c, i) => this.set(bit(c, "arm-r"), [{ transform: "rotate(-160deg)" }], { duration: 260, delay: 100 + i * 70, easing: SNAP })),
      ]);
      await this.wait(1100);
      await Promise.all([this.idle(high, 250), ...cubs.map((c) => this.set(bit(c, "arm-r"), [{ transform: "rotate(0deg)" }], { duration: 250 }))]);
      await this.reach(["r"]);
      await Promise.all(minis.map((m, i) => this.set(m, arc(line[i], from, 70, (t) => `scale(${1 - 0.85 * t})`), { duration: 460, delay: (minis.length - 1 - i) * 200 })));
      minis.forEach((m) => {
        m.style.opacity = 0;
        m.replaceChildren();
      });
      this.handsOut(["r"]);
      this.face("laugh");
      await this.idle();
    },
  },

  activities: {
    drift: { weight: 4, steps: ["drift"] },
    scan: { weight: 2, steps: ["scan"] },
    phone: { weight: 3, steps: ["phone"] },
    doze: { weight: 2, steps: ["doze"] },
    glance: { weight: 2, steps: ["glance"] },
  },

  routines: {
    hallucination: { weight: 3, steps: ["hallucination"] },
    aiArt: { weight: 3, steps: ["aiArt"] },
    captcha: { weight: 3, steps: ["captcha"] },
    takeJob: { weight: 3, steps: ["takeJob"] },
    copycat: { weight: 3, steps: ["copycat"] },
    powerPlant: { weight: 3, steps: ["powerPlant"] },
    blaster: { weight: 2, steps: ["blaster"] },
    fix: { weight: 3, steps: ["fix"] },
    gpus: { weight: 2, steps: ["gpus"] },
    help: { weight: 3, steps: ["help"] },
    books: { weight: 2, steps: ["books"] },
    water: { weight: 2, steps: ["water"] },
    army: { weight: 2, steps: ["army"] },
    claws: { steps: ["claws"] },
  },
};
