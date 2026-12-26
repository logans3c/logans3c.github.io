// Checks that the mascots really move, and that they stay still when they
// should. Uses /lab/mascot/, which shows all four.
//   - each mascot runs animations while on screen
//   - the eyes follow the pointer
//   - every routine names moves the mascot has, and every item is drawn
//   - the claws come out on all four, and pocket items appear
//   - the brawler's cigarette smokes
//   - with "reduce motion" nothing animates
//   - no JavaScript errors
// Set MASCOT_FRAMES=<folder> to also save frames of many actions for review.

import { mkdirSync } from "node:fs";
import { join } from "node:path";
import puppeteer from "puppeteer-core";
import { chromePath, report, serve, siteDir } from "./lib.mjs";

const root = siteDir(process.argv[2]);
const server = await serve(root);
const url = `http://127.0.0.1:${server.address().port}/lab/mascot/`;
const browser = await puppeteer.launch({ executablePath: chromePath(), headless: true, args: ["--no-sandbox"] });
const failures = [];
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// Stops the random routines of one mascot and plays a move by hand.
const play = (tab, name, action, ...args) =>
  tab.evaluate((name, action, args) => {
    const m = document.querySelector(`[data-mascot="${name}"]`).mascot;
    m.stop();
    m.alive = true;
    m.epoch += 1;
    m.ambient();
    window.__done = false;
    m[action](...args).catch(() => {}).then(() => (window.__done = true));
  }, name, action, args);

try {
  const tab = await browser.newPage();
  const errors = [];
  tab.on("pageerror", (e) => errors.push(e.message));
  tab.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  await tab.setViewport({ width: 1100, height: 5200 });
  await tab.goto(url, { waitUntil: "networkidle0" });
  await wait(800);

  const counts = await tab.evaluate(() =>
    Object.fromEntries([...document.querySelectorAll("svg[data-mascot]")].map((s) => [s.dataset.mascot, s.getAnimations({ subtree: true }).length])),
  );
  for (const name of ["hacker", "brawler", "scholar", "friends"]) if (!counts[name]) failures.push(`${name}: no animations running`);

  const problems = await tab.evaluate(() => [...document.querySelectorAll("svg[data-mascot]")].flatMap((s) => s.mascot.problems().map((p) => `${s.dataset.mascot}: ${p}`)));
  failures.push(...problems);

  const pupil = () => tab.evaluate(() => document.querySelector('[data-mascot="brawler"] [data-part="pupil"]').style.transform);
  // Pause his routine first: while he looks into his pocket his eyes stay on it.
  await tab.evaluate(() => {
    const m = document.querySelector('[data-mascot="brawler"]').mascot;
    m.stop();
    m.alive = true;
  });
  await tab.mouse.move(0, 0);
  await wait(200);
  const before = await pupil();
  await tab.mouse.move(1090, 5100);
  await wait(200);
  if (before === (await pupil())) failures.push("eyes do not follow the pointer");

  for (const name of ["hacker", "brawler", "scholar", "friends"]) {
    await play(tab, name, "claws");
    await wait(750);
    const claws = await tab.evaluate((n) => getComputedStyle(document.querySelector(`[data-mascot="${n}"] [data-part="claws"]`)).transform, name);
    if (+(/matrix\([^,]+, [^,]+, [^,]+, ([^,]+)/.exec(claws)?.[1] ?? 0) < 0.9) failures.push(`the ${name}'s claws do not come out (${claws})`);
  }

  await play(tab, "brawler", "pocket", "axe");
  await wait(1700);
  const axe = await tab.evaluate(() => getComputedStyle(document.querySelector('[data-mascot="brawler"] [data-prop="axe"]')).opacity);
  if (+axe < 0.9) failures.push(`pocket items do not appear (axe opacity ${axe})`);

  const smoke = await tab.evaluate(() => document.querySelectorAll('[data-mascot="brawler"] [data-part="smoke"] circle').length);
  if (!smoke) failures.push("the brawler's cigarette makes no smoke");

  const frames = process.env.MASCOT_FRAMES;
  if (frames) {
    mkdirSync(frames, { recursive: true });
    const shot = async (name, file) => (await tab.$(`[data-mascot="${name}"]`)).screenshot({ path: join(frames, `${file}.png`) });
    const scenes = [
      ["hacker", "typing", [3000], [400], "hacker-typing"],
      ["hacker", "think", [], [2600], "hacker-think"],
      ["hacker", "drink", [], [3300], "hacker-drink"],
      ["hacker", "claws", [], [900], "hacker-claws"],
      ["hacker", "pocket", ["computer"], [1700], "hacker-computer"],
      ["hacker", "pocket", ["check"], [1700], "hacker-check"],
      ["hacker", "pocket", ["duck"], [1700], "hacker-duck"],
      ["hacker", "mask", [], [1900], "hacker-mask"],
      ["hacker", "bugHunt", [], [5300], "hacker-bughunt"],
      ["hacker", "phishing", [], [11000], "hacker-phishing"],
      ["hacker", "firewall", [], [3800], "hacker-firewall"],
      ["hacker", "lockpick", [], [5600], "hacker-lockpick"],
      ["hacker", "gotRoot", [], [4900], "hacker-gotroot"],
      ["brawler", "pocket", ["axe"], [2300], "brawler-axe"],
      ["brawler", "pocket", ["katana"], [1700], "brawler-katana"],
      ["brawler", "pocket", ["nunchaku"], [2000], "brawler-nunchaku"],
      ["brawler", "ride", [], [3000], "brawler-ride"],
      ["brawler", "dumbbells", [], [4300], "brawler-dumbbells"],
      ["brawler", "basketball", [], [4200], "brawler-basketball"],
      ["brawler", "smoke", [], [2600], "brawler-smoke"],
      ["brawler", "posing", [], [1500], "brawler-posing"],
      ["brawler", "heavyBag", [], [2000], "brawler-heavybag"],
      ["brawler", "rope", [], [3200], "brawler-rope"],
      ["brawler", "speedBag", [], [2400], "brawler-speedbag"],
      ["brawler", "sharpen", [], [2900], "brawler-sharpen"],
      ["brawler", "shadowbox", [], [1500], "brawler-shadowbox"],
      ["brawler", "music", [], [1500], "brawler-music"],
      ["scholar", "reading", [3000], [300], "scholar-reading"],
      ["scholar", "nodOff", [], [3600], "scholar-nodoff"],
      ["scholar", "pocket", ["aoe"], [1900], "scholar-book"],
      ["scholar", "coffee", [], [1300], "scholar-coffee"],
      ["scholar", "aristotle", [], [2600], "scholar-aristotle"],
      ["scholar", "horse", [], [4200], "scholar-horse"],
      ["scholar", "saidi", [], [1800], "scholar-saidi"],
      ["scholar", "claws", [], [1000], "scholar-claws"],
      ["scholar", "chalkboard", [], [5600], "scholar-chalkboard"],
      ["scholar", "chess", [], [4300], "scholar-chess"],
      ["scholar", "scroll", [], [6200], "scholar-scroll"],
      ["scholar", "quill", [], [6300], "scholar-quill"],
      ["friends", "scan", [], [2400], "friends-scan"],
      ["friends", "phone", [], [4800], "friends-phone"],
      ["friends", "doze", [], [3000], "friends-doze"],
      ["friends", "blaster", [], [3000, 5200], "friends-blaster"],
      ["friends", "fix", [], [2600, 9000], "friends-fix"],
      ["friends", "help", [], [6500, 11000], "friends-help"],
      ["friends", "gpus", [], [3200, 6500], "friends-gpus"],
      ["friends", "books", [], [3600], "friends-books"],
      ["friends", "water", [], [5200, 8000], "friends-water"],
      ["friends", "army", [], [5500, 7600], "friends-army"],
      ["friends", "hallucination", [], [5600], "friends-hallucination"],
      ["friends", "aiArt", [], [6000], "friends-aiart"],
      ["friends", "captcha", [], [7000], "friends-captcha"],
      ["friends", "takeJob", [], [7600], "friends-takejob"],
      ["friends", "copycat", [], [5200], "friends-copycat"],
      ["friends", "powerPlant", [], [8600], "friends-powerplant"],
    ];
    for (const [name, action, args, [at], file] of scenes) {
      await play(tab, name, action, ...args);
      await wait(at);
      await shot(name, file);
      await tab.waitForFunction(() => window.__done, { timeout: 15000 }).catch(() => {});
    }
  }

  for (const e of errors) failures.push(`console error: ${e}`);
  await tab.close();

  const still = await browser.newPage();
  await still.emulateMediaFeatures([{ name: "prefers-reduced-motion", value: "reduce" }]);
  await still.setViewport({ width: 1100, height: 5200 });
  await still.goto(url, { waitUntil: "networkidle0" });
  await wait(800);
  const moving = await still.evaluate(() => document.querySelector(".page").getAnimations({ subtree: true }).filter((a) => a.playState === "running").length);
  if (moving) failures.push(`with reduce motion, ${moving} animations still run`);
  await still.close();
} finally {
  await browser.close();
  server.close();
}
report(failures, "Mascots: all four animate, their routines are sound, they follow the pointer, pop claws, pull items from the pocket, smoke, and stay still with reduce motion.");
