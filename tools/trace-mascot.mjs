// Watches one mascot for a while and prints every routine and move it
// starts, plus any JavaScript errors.
//   node tools/trace-mascot.mjs <mascot> [seconds] [clicks]
// With clicks, it clicks the mascot that many times, two seconds apart.
import puppeteer from "puppeteer-core";
import { chromePath, serve, siteDir } from "./lib.mjs";

const [name, seconds = "40", clicks = "0"] = process.argv.slice(2);
const server = await serve(siteDir("_site"));
const browser = await puppeteer.launch({ executablePath: chromePath() });
const tab = await browser.newPage();
const t0 = Date.now();
tab.on("console", (m) => m.text().startsWith("trace:") && console.log(((Date.now() - t0) / 1000).toFixed(1) + "s", m.text().slice(7)));
tab.on("pageerror", (e) => console.log("PAGE ERROR", e.message));
await tab.evaluateOnNewDocument((name) => {
  addEventListener("DOMContentLoaded", () => {
    const wait = setInterval(() => {
      const m = document.querySelector(`[data-mascot="${name}"]`)?.mascot;
      if (!m) return;
      clearInterval(wait);
      m.trace = (text) => console.log("trace: " + text); // the director reports every routine and move
    }, 10);
  });
}, name);
await tab.setViewport({ width: 1100, height: 900 });
await tab.goto(`http://127.0.0.1:${server.address().port}/lab/mascot/`, { waitUntil: "domcontentloaded" });
await tab.evaluate((name) => document.querySelector(`[data-mascot="${name}"]`).scrollIntoView({ block: "center" }), name);
await new Promise((r) => setTimeout(r, 1500));
for (let i = 0; i < +clicks; i += 1) {
  console.log(((Date.now() - t0) / 1000).toFixed(1) + "s", "CLICK");
  await tab.click(`[data-mascot="${name}"]`);
  await new Promise((r) => setTimeout(r, 2000));
}
await new Promise((r) => setTimeout(r, Math.max(0, +seconds * 1000 - 1500 - +clicks * 2000)));
await browser.close();
server.close();
