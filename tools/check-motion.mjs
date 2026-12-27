// The motion check (Task 23). For the claw effects of Part 4 (the opening
// scratches, the snow in winter only, the breath and the cover swipes, the
// card scratches, the reading claws, the ink and the page transition):
//   - every animation only moves or fades (transform and opacity)
//   - nothing repeats faster than three times per second while fading or
//     moving (the WCAG flash rule; the claw effects never flash)
//   - with "reduce motion" nothing runs on its own: no snow, no ink, no
//     scratches, no page transition (the reading claws follow the scroll, so
//     they are allowed)
//   - the snow pauses when the hero is off screen
//   - smoothness: frames per second on the home page and while scrolling a
//     long post, with the CPU slowed down four times like a normal phone
//   - no JavaScript errors
// The mascots have their own check (check:mascots).

import puppeteer from "puppeteer-core";
import { chromePath, report, serve, siteDir } from "./lib.mjs";

const root = siteDir(process.argv[2]);
const server = await serve(root);
const base = `http://127.0.0.1:${server.address().port}`;
const browser = await puppeteer.launch({ executablePath: chromePath(), headless: true, args: ["--no-sandbox", "--disable-gpu"] });
const failures = [];
const notes = [];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
// Runs in the page before its scripts: "today" becomes the given day.
const fakeDate = (iso) => {
  const Real = Date;
  const fixed = new Real(iso).getTime();
  const start = Real.now();
  globalThis.Date = class extends Real {
    constructor(...a) {
      super(...(a.length ? a : [fixed + (Real.now() - start)]));
    }
    static now() {
      return fixed + (Real.now() - start);
    }
  };
};
const POST = "/posts/ASCWG-2025-QUALS-CTF-WEB-WRITEUP/";
const REVEAL = "/posts/BlackHat-MEA-Web-Challenges-Writeup-2024/";

// Animations driven by time (not by the scroll position), with what they change.
const running = (tab) =>
  tab.evaluate(() =>
    document
      .getAnimations()
      .filter((a) => a.playState === "running" && a.timeline instanceof DocumentTimeline)
      .map((a) => {
        const props = new Set();
        for (const k of a.effect.getKeyframes()) for (const p of Object.keys(k)) if (!["offset", "computedOffset", "easing", "composite"].includes(p)) props.add(p);
        const t = a.effect.getTiming();
        const el = a.effect.target;
        return {
          name: a.animationName || a.id || "animation",
          where: el ? `${el.tagName.toLowerCase()}.${String(el.className.baseVal ?? el.className).split(" ")[0]}` : "?",
          props: [...props],
          duration: +t.duration || 0,
          infinite: t.iterations === Infinity,
        };
      }),
  );

const judge = (list, page) => {
  for (const a of list) {
    const bad = a.props.filter((p) => !["transform", "opacity"].includes(p));
    if (bad.length) failures.push(`${page}: ${a.name} on ${a.where} animates ${bad.join(", ")} (only transform and opacity are allowed)`);
    if (a.infinite && a.duration > 0 && a.duration < 1000 / 3) failures.push(`${page}: ${a.name} on ${a.where} repeats every ${a.duration} ms (more than three times per second)`);
  }
};

const fps = (tab, ms, scroll) =>
  tab.evaluate(
    async (ms, scroll) => {
      const times = [];
      const end = performance.now() + ms;
      const step = scroll ? (document.documentElement.scrollHeight - innerHeight) / (ms / 16.7) : 0;
      while (performance.now() < end) {
        await new Promise((r) => requestAnimationFrame(r));
        times.push(performance.now());
        if (scroll) scrollBy(0, step);
      }
      const gaps = times.slice(1).map((t, i) => t - times[i]);
      return { fps: Math.round((gaps.length / (times.at(-1) - times[0])) * 1000), long: gaps.filter((g) => g > 50).length };
    },
    ms,
    scroll,
  );

try {
  const tab = await browser.newPage();
  const errors = [];
  tab.on("pageerror", (e) => errors.push(e.message));
  tab.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  await tab.setViewport({ width: 1440, height: 900 });
  // The reader's calendar says January, so it is winter on the hero.
  await tab.evaluateOnNewDocument(fakeDate, "2027-01-15T12:00:00");
  // The card scratches only run with a mouse. Servers without one (GitHub's)
  // make headless Chrome report no mouse, so say there is one, as on a desktop.
  await tab.evaluateOnNewDocument(() => {
    const real = window.matchMedia.bind(window);
    const yes = (q) => ({ matches: true, media: q, onchange: null, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {} });
    window.matchMedia = (q) => (q.includes("hover: hover") ? yes(q) : real(q));
  });

  // The first page of a visit: the opening scratches, then gone.
  await tab.goto(`${base}/`, { waitUntil: "domcontentloaded" });
  await wait(150);
  if (!(await tab.evaluate(() => document.documentElement.classList.contains("intro") && document.querySelectorAll(".claw-veil .claw-veil__rims .slash").length >= 3))) failures.push("home: the first page of a visit does not open with the claws");
  judge(await running(tab), "opening scratches");
  await wait(2600);
  if (await tab.evaluate(() => !!document.querySelector(".claw-veil") || document.documentElement.classList.contains("intro"))) failures.push("home: the ink of the opening stays on the page");

  // Home in winter: the snow, the breath and the claw swipes on the cover.
  await tab.goto(`${base}/`, { waitUntil: "networkidle0" });
  if (await tab.evaluate(() => document.documentElement.classList.contains("intro"))) failures.push("home: the opening comes again on the second page of a visit");
  await wait(600);
  const home = await running(tab);
  judge(home, "home");
  if (!home.some((a) => a.name === "snow-fall")) failures.push("home: no snow in January");
  if (!home.some((a) => a.name === "breath")) failures.push("home: no breath in the cold air");
  let swiped = false;
  for (let i = 0; i < 60 && !swiped; i += 1) {
    await wait(100);
    swiped = await tab.evaluate(() => !!document.querySelector(".hero__swipes .slash"));
  }
  if (!swiped) failures.push("home: no claw swipe on the cover within 6 seconds");
  else judge(await running(tab), "cover swipe");
  await tab.evaluate(() => scrollTo(0, document.documentElement.scrollHeight));
  await wait(400);
  if (!(await tab.evaluate(() => document.querySelector(".hero").classList.contains("is-still")))) failures.push("home: the snow keeps running when the hero is off screen");
  await tab.evaluate(() => scrollTo(0, 0));
  await wait(300);

  // Scratch and heal on a card.
  const card = await tab.evaluate(() => {
    const c = document.querySelector(".panel-grid .card");
    c.scrollIntoView({ block: "center" });
    const r = c.getBoundingClientRect();
    return { x: r.x, y: r.y, w: r.width, h: r.height };
  });
  // A fast swipe: few, far apart moves, so even a slow machine (GitHub's) reports a fast mouse.
  // Tried a few times, in both directions, because a busy machine can delay one move.
  let scratched = 0;
  for (let i = 0; i < 4 && !scratched; i++) {
    const [a, b] = i % 2 ? [card.w - 60, 60] : [60, card.w - 60];
    await tab.mouse.move(card.x + a, card.y + card.h / 2);
    await tab.mouse.move(card.x + b, card.y + card.h / 2, { steps: 2 });
    scratched = await tab.evaluate(() => document.querySelectorAll(".scratches .scratch").length);
    if (!scratched) await wait(320);
  }
  if (!scratched) failures.push("home: no scratch when the mouse swipes across a card");
  judge(await running(tab), "card scratch");
  await tab.mouse.move(card.x + card.w / 2, card.y - 40, { steps: 2 });
  await wait(1700);
  if (await tab.evaluate(() => document.querySelectorAll(".scratches .scratch").length)) failures.push("home: the scratch does not heal");

  // Smoothness on a slowed CPU.
  const cdp = await tab.createCDPSession();
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 4 });
  await tab.evaluate(() => scrollTo(0, 0));
  const homeFps = await fps(tab, 3000, false);
  notes.push(`home in winter, CPU 4x slower: ${homeFps.fps} frames per second, ${homeFps.long} frames over 50 ms`);

  // A long post: the reading claws, and scrolling.
  await tab.goto(`${base}${POST}`, { waitUntil: "networkidle0" });
  const postFps = await fps(tab, 3000, true);
  notes.push(`scrolling a long post, CPU 4x slower: ${postFps.fps} frames per second, ${postFps.long} frames over 50 ms`);
  await cdp.send("Emulation.setCPUThrottlingRate", { rate: 1 });
  const claws = await tab.evaluate(() => [...document.querySelectorAll(".read-claws i")].map((i) => new DOMMatrix(getComputedStyle(i).transform).m41));
  if (!claws.length || claws.some((x) => x < -1440 * 0.2)) failures.push(`post: the reading claws do not grow at the end of the post (${claws.join(", ")})`);
  if (homeFps.fps < 45 || postFps.fps < 45) failures.push("smoothness: under 45 frames per second on a slowed CPU");

  // The ink reveal.
  await tab.goto(`${base}${REVEAL}`, { waitUntil: "networkidle0" });
  await tab.evaluate(() => document.querySelector(".reveal").scrollIntoView({ block: "center" }));
  await tab.click(".reveal > summary");
  await wait(60);
  if (!(await tab.evaluate(() => document.querySelectorAll(".ink").length))) failures.push("post: no ink when a hidden block opens");
  judge(await running(tab), "ink reveal");
  await wait(1300);
  if (await tab.evaluate(() => document.querySelectorAll(".ink").length)) failures.push("post: the ink stays after the reveal");

  // The page transition: present, under 400 ms, and switched off for reduced motion.
  const vt = await tab.evaluate(() => {
    const rules = [...document.styleSheets].flatMap((s) => [...s.cssRules]);
    const css = rules.map((r) => r.cssText).join("\n");
    const sweep = rules.find((r) => r.selectorText?.includes("view-transition-new(claw-cut)"));
    return { media: /prefers-reduced-motion: no-preference[^]*@view-transition/.test(css), sweep: sweep?.style.animationName === "claw-sweep" && sweep.style.animationDuration === "360ms" };
  });
  if (!vt.media) failures.push("page transition: not limited to readers without reduced motion");
  if (!vt.sweep) failures.push("page transition: the claw sweep is missing or not 360 ms");

  // Summer: no snow, but the breath.
  const summer = await browser.newPage();
  await summer.evaluateOnNewDocument(fakeDate, "2027-07-15T12:00:00");
  await summer.setViewport({ width: 1440, height: 900 });
  await summer.goto(`${base}/`, { waitUntil: "networkidle0" });
  await wait(600);
  const hot = await running(summer);
  if (hot.some((a) => a.name === "snow-fall")) failures.push("home: snow in July");
  if (!hot.some((a) => a.name === "breath")) failures.push("home: no breath in July");
  await summer.close();

  // Reduced motion: nothing runs on its own (a fresh visit, so the opening
  // scratches would be due).
  await tab.evaluate(() => sessionStorage.clear());
  await tab.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  await tab.goto(`${base}/`, { waitUntil: "networkidle0" });
  await wait(400);
  const calmHome = await running(tab);
  if (calmHome.length) failures.push(`reduce motion, home: still running ${calmHome.map((a) => a.name).join(", ")}`);
  await wait(5000);
  if (await tab.evaluate(() => document.documentElement.classList.contains("intro") || !!document.querySelector(".hero__swipes"))) failures.push("reduce motion: claw scratches still appear");
  await tab.mouse.move(card.x + card.w / 2, card.y - 20);
  await tab.evaluate(() => document.querySelector(".panel-grid .card").scrollIntoView({ block: "center" }));
  const c2 = await tab.evaluate(() => { const r = document.querySelector(".panel-grid .card").getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y }; });
  await tab.mouse.move(c2.x, c2.y - 20);
  await tab.mouse.move(c2.x, c2.y + 60, { steps: 3 });
  if (await tab.evaluate(() => document.querySelectorAll(".scratches .scratch").length)) failures.push("reduce motion: cards still get scratched");
  await tab.goto(`${base}${REVEAL}`, { waitUntil: "networkidle0" });
  await tab.evaluate(() => document.querySelector(".reveal").scrollIntoView({ block: "center" }));
  await tab.click(".reveal > summary");
  await wait(60);
  if (await tab.evaluate(() => document.querySelectorAll(".ink").length)) failures.push("reduce motion: the ink still tears");
  if (!(await tab.evaluate(() => document.querySelector(".reveal").open))) failures.push("reduce motion: the hidden block does not open");

  for (const e of errors) failures.push(`JavaScript error: ${e}`);
} finally {
  await browser.close();
  server.close();
}

for (const n of notes) console.log(`  ${n}`);
report(failures, "Motion: every effect only moves or fades, nothing flashes, reduce motion stops them all, and they stay smooth.");
