// Opens the main page types on a phone and a desktop in real Chrome and checks:
//   - accessibility with axe-core (WCAG 2.2 A and AA rules, plus best practices)
//   - nothing sticks out sideways on a phone (no horizontal scrolling)
//   - no JavaScript errors in the console

import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import puppeteer from "puppeteer-core";
import { PAGES, VIEWPORTS, chromePath, report, serve, siteDir } from "./lib.mjs";

const root = siteDir(process.argv[2]);
const axeSource = readFileSync(createRequire(import.meta.url).resolve("axe-core/axe.min.js"), "utf8");
const server = await serve(root);
const origin = `http://127.0.0.1:${server.address().port}`;
const browser = await puppeteer.launch({ executablePath: chromePath(), headless: true, args: ["--no-sandbox"] });
const failures = [];
const warnings = [];
let checked = 0;

const pages = PAGES.filter((p) => existsSync(join(root, p.endsWith("/") ? p + "index.html" : p)));

try {
  for (const [device, viewport] of Object.entries(VIEWPORTS)) {
    const tab = await browser.newPage();
    await tab.setViewport(viewport);
    const errors = [];
    tab.on("pageerror", (e) => errors.push(e.message));
    tab.on("console", (m) => m.type() === "error" && errors.push(m.text()));
    for (const path of pages) {
      errors.length = 0;
      await tab.goto(origin + path, { waitUntil: "networkidle0" });
      const where = `${path} (${device})`;
      checked += 1;

      const overflow = await tab.evaluate(() => {
        const width = document.documentElement.clientWidth;
        const wide = [...document.querySelectorAll("body *")]
          .filter((el) => {
            const r = el.getBoundingClientRect();
            return r.right > width + 1 && getComputedStyle(el).position !== "fixed" && !el.closest("pre, .table-wrap, .toc--side");
          })
          .slice(0, 3)
          .map((el) => `${el.tagName.toLowerCase()}.${[...el.classList].join(".")}`);
        return { scroll: document.documentElement.scrollWidth > width + 1, wide };
      });
      if (overflow.scroll) failures.push(`${where}: page scrolls sideways (${overflow.wide.join(", ") || "unknown element"})`);

      await tab.evaluate(axeSource);
      const result = await tab.evaluate(() =>
        window.axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa", "best-practice"] } }),
      );
      for (const v of result.violations) {
        const targets = v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" | ");
        const line = `${where}: ${v.id} (${v.impact}) ${v.help} -> ${targets}`;
        // Best-practice rules that are not WCAG failures only warn, unless serious.
        const wcag = v.tags.some((t) => /^wcag2/.test(t));
        if (!wcag && !["serious", "critical"].includes(v.impact)) warnings.push(line);
        else failures.push(line);
      }
      for (const e of errors) failures.push(`${where}: console error: ${e}`);
    }
    await tab.close();
  }
} finally {
  await browser.close();
  server.close();
}
for (const w of warnings) console.warn(`  WARN ${w}`);
report(failures, `Accessibility: ${checked} page views pass axe, sideways scrolling and console checks.`);
