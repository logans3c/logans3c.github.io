// Shared helpers for the check scripts: a tiny static server for the built
// site and a way to find Chrome on Windows, macOS, Linux and GitHub Actions.

import { createServer } from "node:http";
import { existsSync, readFileSync, statSync } from "node:fs";
import { extname, join, normalize, resolve, sep } from "node:path";
import { gzipSync } from "node:zlib";

const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".json": "application/json",
  ".xml": "application/xml",
  ".txt": "text/plain; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".gif": "image/gif",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".webmanifest": "application/manifest+json",
};

// Pages every browser check visits. Add new page types here.
export const PAGES = [
  "/",
  "/posts/ASCWG-2025-QUALS-CTF-WEB-WRITEUP/",
  "/posts/BlackHat-MEA-Web-Challenges-Writeup-2024/",
  "/posts/THM-Crypto101/",
  "/about/",
  "/categories/",
  "/categories/web/",
  "/tags/",
  "/archives/",
  "/404.html",
  "/lab/styleguide/",
  "/lab/mascot/",
];

export function siteDir(arg = "_site") {
  const dir = resolve(arg);
  if (!existsSync(join(dir, "index.html"))) {
    console.error(`No built site in ${dir}. Run "bundle exec jekyll build" first.`);
    process.exit(2);
  }
  return dir;
}

const COMPRESS = /^(text\/|application\/(json|xml|manifest)|image\/svg)/;

/** Serves a built Jekyll site the way GitHub Pages does: clean URLs, the 404
 *  page, gzip for text files and a 10 minute cache. */
export function serve(root, port = 0) {
  const server = createServer((req, res) => {
    let path = decodeURIComponent(new URL(req.url, "http://x").pathname);
    let file = normalize(join(root, path));
    if (!file.startsWith(root + sep) && file !== root) {
      res.writeHead(403).end();
      return;
    }
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, "index.html");
    else if (!existsSync(file) && existsSync(file + ".html")) file += ".html";
    let status = 200;
    if (!existsSync(file)) {
      status = 404;
      file = join(root, "404.html");
    }
    const type = TYPES[extname(file)] ?? "application/octet-stream";
    let body = readFileSync(file);
    const headers = { "content-type": type, "cache-control": "max-age=600" };
    if (COMPRESS.test(type) && /\bgzip\b/.test(req.headers["accept-encoding"] ?? "")) {
      body = gzipSync(body);
      headers["content-encoding"] = "gzip";
      headers.vary = "Accept-Encoding";
    }
    res.writeHead(status, headers);
    res.end(body);
  });
  return new Promise((ok) => server.listen(port, "127.0.0.1", () => ok(server)));
}

export function chromePath() {
  const candidates = [
    process.env.CHROME_PATH,
    "C:/Program Files/Google/Chrome/Application/chrome.exe",
    "C:/Program Files (x86)/Google/Chrome/Application/chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ];
  const found = candidates.find((p) => p && existsSync(p));
  if (!found) {
    console.error("Chrome was not found. Set CHROME_PATH to the Chrome executable.");
    process.exit(2);
  }
  return found;
}

export const VIEWPORTS = {
  phone: { width: 390, height: 844, deviceScaleFactor: 2, isMobile: true, hasTouch: true },
  desktop: { width: 1440, height: 900, deviceScaleFactor: 1 },
};

export function report(failures, okMessage) {
  if (failures.length) {
    for (const f of failures) console.error(`  FAIL ${f}`);
    console.error(`\n${failures.length} problem(s) found.`);
    process.exit(1);
  }
  console.log(okMessage);
}
