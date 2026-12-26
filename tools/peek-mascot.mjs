// Saves frames of one mascot action at given moments, for reviewing animation.
//   node tools/peek-mascot.mjs <mascot> <action> <ms,ms,...> <out-dir> [args...]
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import puppeteer from "puppeteer-core";
import { chromePath, serve, siteDir } from "./lib.mjs";

const [name, action, times, out, ...args] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const server = await serve(siteDir("_site"));
const browser = await puppeteer.launch({ executablePath: chromePath() });
const tab = await browser.newPage();
await tab.setViewport({ width: 1100, height: 5200, deviceScaleFactor: 1.5 });
await tab.goto(`http://127.0.0.1:${server.address().port}/lab/mascot/`, { waitUntil: "networkidle0" });
await tab.evaluate((name, action, args) => {
  const m = document.querySelector(`[data-mascot="${name}"]`).mascot;
  m.stop();
  m.alive = true;
  m.epoch += 1;
  m.ambient();
  m[action](...args).catch(() => {});
}, name, action, args);
let last = 0;
for (const t of times.split(",").map(Number)) {
  await new Promise((r) => setTimeout(r, t - last));
  last = t;
  await (await tab.$(`[data-mascot="${name}"]`)).screenshot({ path: join(out, `${name}-${action}-${t}.png`) });
}
await browser.close();
server.close();
