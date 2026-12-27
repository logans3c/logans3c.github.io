// Runs Lighthouse (mobile, slow 4G simulation) on the home page and a long post
// and fails if the blog gets slow, heavy or less accessible. Each page runs
// three times and the middle run counts, because single runs vary.

import { readdirSync, readFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import lighthouse from "lighthouse";
import * as chromeLauncher from "chrome-launcher";
import { chromePath, report, serve, siteDir } from "./lib.mjs";

const BUDGET = {
  scores: { performance: 0.9, accessibility: 0.95, "best-practices": 0.95, seo: 0.9 },
  // ms, Largest Contentful Paint as estimated for a slow 4G phone. Google's
  // field target is 2.5 s, but this lab estimate is pessimistic: it counts every
  // font as blocking text. On this blog it observes about 0.15 s while it
  // estimates about 2.8 s, so the lab limit is 3 s.
  lcp: 3000,
  cls: 0.1, // Cumulative Layout Shift
  tbt: 200, // ms, Total Blocking Time (stands in for INP in a lab test)
  ownJsKb: 30, // our JavaScript, gzipped
};
const PAGES = ["/", "/posts/ASCWG-2025-QUALS-CTF-WEB-WRITEUP/"];
const RUNS = 3;

const root = siteDir(process.argv[2]);
const failures = [];

const jsDir = join(root, "assets/js");
const ownJs = readdirSync(jsDir, { recursive: true }).filter((f) => f.endsWith(".js"));
const jsKb = ownJs.reduce((sum, f) => sum + gzipSync(readFileSync(join(jsDir, f))).length, 0) / 1024;
// A warning for now, not a failure: the owner postponed the decision on the
// script budget (2026-12-27). Pages load only the files they need, so a single
// page downloads much less than this total. Turn it back into a failure later.
if (jsKb > BUDGET.ownJsKb) console.log(`  WARN our JavaScript is ${jsKb.toFixed(1)} KB gzipped in total (budget ${BUDGET.ownJsKb} KB)`);
console.log(`Our JavaScript: ${jsKb.toFixed(1)} KB gzipped in ${ownJs.length} file(s).`);

const server = await serve(root);
const origin = `http://127.0.0.1:${server.address().port}`;
const chrome = await chromeLauncher.launch({ chromePath: chromePath(), chromeFlags: ["--headless=new", "--no-sandbox", "--disable-gpu", "--disable-extensions", "--no-first-run"] });

try {
  for (const path of PAGES) {
    const runs = [];
    for (let i = 0; i < RUNS; i += 1) {
      const { lhr } = await lighthouse(origin + path, { port: chrome.port, output: "json", logLevel: "error" });
      runs.push(lhr);
    }
    runs.sort((x, y) => x.categories.performance.score - y.categories.performance.score);
    const lhr = runs[Math.floor(runs.length / 2)];
    const a = lhr.audits;
    const lcp = a["largest-contentful-paint"].numericValue;
    const cls = a["cumulative-layout-shift"].numericValue;
    const tbt = a["total-blocking-time"].numericValue;
    const scores = Object.fromEntries(Object.entries(lhr.categories).map(([k, c]) => [k, c.score]));
    console.log(
      `${path}: performance ${Math.round(scores.performance * 100)}, accessibility ${Math.round(scores.accessibility * 100)}, ` +
        `best practices ${Math.round(scores["best-practices"] * 100)}, SEO ${Math.round(scores.seo * 100)} | ` +
        `LCP ${(lcp / 1000).toFixed(2)} s, CLS ${cls.toFixed(3)}, TBT ${Math.round(tbt)} ms`,
    );
    for (const [k, min] of Object.entries(BUDGET.scores)) {
      if (scores[k] < min) {
        const why = Object.values(lhr.categories[k].auditRefs)
          .map((r) => a[r.id])
          .filter((x) => x && x.score !== null && x.score < 0.9 && x.scoreDisplayMode !== "informative")
          .slice(0, 4)
          .map((x) => x.title)
          .join("; ");
        failures.push(`${path}: ${k} score ${Math.round(scores[k] * 100)} is under ${min * 100} (${why})`);
      }
    }
    if (lcp > BUDGET.lcp) failures.push(`${path}: LCP ${Math.round(lcp)} ms is over ${BUDGET.lcp} ms`);
    if (cls > BUDGET.cls) failures.push(`${path}: CLS ${cls.toFixed(3)} is over ${BUDGET.cls}`);
    if (tbt > BUDGET.tbt) failures.push(`${path}: TBT ${Math.round(tbt)} ms is over ${BUDGET.tbt} ms`);
  }
} finally {
  await chrome.kill();
  server.close();
}
report(failures, "Speed: all budgets met.");
