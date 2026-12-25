// Fails if any text color pair in _data/tokens.yml is below its required
// contrast ratio (WCAG 2.2: 4.5 for normal text, 3 for large text and icons).

import { readFileSync } from "node:fs";
import yaml from "js-yaml";
import { report } from "./lib.mjs";

const tokens = yaml.load(readFileSync("_data/tokens.yml", "utf8"));

const luminance = (hex) => {
  const [r, g, b] = hex.match(/[0-9a-f]{2}/gi).map((h) => {
    const c = parseInt(h, 16) / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};

export const ratio = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

const failures = [];
let checked = 0;
for (const [name, theme] of Object.entries(tokens.themes)) {
  const pick = (key) => {
    const [group, token] = key.includes(".") ? key.split(".") : ["color", key];
    const value = theme[group]?.[token];
    if (!value) failures.push(`${name}: unknown token "${key}"`);
    return value;
  };
  for (const [fg, bg, min] of tokens.contrast) {
    const a = pick(fg);
    const b = pick(bg);
    if (!a || !b) continue;
    checked += 1;
    const r = ratio(a, b);
    const line = `${name}: ${fg} on ${bg} is ${r.toFixed(2)}:1 (needs ${min}:1)`;
    if (r < min) failures.push(line);
    else if (process.argv.includes("--verbose")) console.log(`  ok   ${line}`);
  }
}
report(failures, `Contrast: ${checked} color pairs pass.`);
