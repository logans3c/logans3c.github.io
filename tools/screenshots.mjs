// Saves full-page screenshots of the main pages on a phone and a desktop, for
// reviewing design changes. Output goes to .screenshots/ (ignored by git) or
// the folder given as the second argument.

import { mkdirSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";
import puppeteer from "puppeteer-core";
import { PAGES, VIEWPORTS, chromePath, serve, siteDir } from "./lib.mjs";

const root = siteDir(process.argv[2]);
const out = resolve(process.argv[3] ?? ".screenshots");
const only = process.argv[4] ? process.argv[4].split(",") : null;
mkdirSync(out, { recursive: true });

const server = await serve(root);
const origin = `http://127.0.0.1:${server.address().port}`;
const browser = await puppeteer.launch({ executablePath: chromePath(), headless: true, args: ["--no-sandbox"] });
const pages = PAGES.filter((p) => existsSync(join(root, p.endsWith("/") ? p + "index.html" : p)))
  .filter((p) => !only || only.some((o) => p.includes(o)));

try {
  for (const [device, viewport] of Object.entries(VIEWPORTS)) {
    const tab = await browser.newPage();
    await tab.setViewport({ ...viewport, deviceScaleFactor: 1 });
    for (const path of pages) {
      await tab.goto(origin + path, { waitUntil: "networkidle0" });
      await tab.evaluate(async () => {
        for (const img of document.querySelectorAll("img[loading=lazy]")) img.loading = "eager";
        await Promise.all([...document.images].map((i) => (i.complete ? null : new Promise((r) => (i.onload = i.onerror = r)))));
      });
      const name = (path.replace(/[^\w]+/g, "-").replace(/^-|-$/g, "") || "home") + `.${device}.png`;
      await tab.screenshot({ path: join(out, name), fullPage: true });
      console.log(join(out, name));
    }
    await tab.close();
  }
} finally {
  await browser.close();
  server.close();
}
