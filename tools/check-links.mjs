// Checks every internal link, image, script and stylesheet in the built site
// points to a real file, and that every <img> has an alt attribute.
// GitHub Actions also runs html-proofer; this check runs anywhere Node runs.

import { readFileSync, readdirSync, existsSync, statSync } from "node:fs";
import { join, relative, posix } from "node:path";
import { siteDir, report } from "./lib.mjs";

const root = siteDir(process.argv[2]);
const failures = [];
let checked = 0;

const walk = (dir) =>
  readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory() ? walk(join(dir, e.name)) : e.name.endsWith(".html") ? [join(dir, e.name)] : [],
  );

const decode = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#39;/g, "'");

for (const file of walk(root)) {
  const html = readFileSync(file, "utf8");
  const page = "/" + relative(root, file).split("\\").join("/");
  const base = page.endsWith("index.html") ? page.slice(0, -10) : page;
  for (const [, tag, attr, raw] of html.matchAll(/<(a|img|script|link|source)\b[^>]*?\b(href|src)="([^"]*)"/g)) {
    let url = decode(raw).split("#")[0].split("?")[0];
    if (!url || /^(mailto:|tel:|javascript:|data:)/.test(url) || /^(https?:)?\/\//.test(url)) continue;
    let path = posix.normalize(url.startsWith("/") ? url : posix.join(posix.dirname(base + "x"), url));
    while (path.startsWith("/../")) path = path.slice(3);
    let target = join(root, decodeURIComponent(path));
    if (existsSync(target) && statSync(target).isDirectory()) target = join(target, "index.html");
    checked += 1;
    if (!existsSync(target)) failures.push(`${page}: <${tag} ${attr}="${raw}"> points to a missing file`);
  }
  for (const [img] of html.matchAll(/<img\b[^>]*>/g)) {
    if (!/\balt="/.test(img)) failures.push(`${page}: image without alt: ${img.slice(0, 90)}`);
  }
}
report(failures, `Links: ${checked} internal links and files resolve.`);
