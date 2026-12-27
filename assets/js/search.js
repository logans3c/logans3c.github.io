// Search. The search button in the header opens a box that searches every
// post in the browser: titles, kinds, categories, tags, headings and text.
// The index (/search.json) is made when the site builds and is only loaded
// the first time someone opens search; nothing is sent anywhere. Without
// JavaScript the button stays a link to the list of posts.
//
// Keys: "/" or Ctrl+K opens it, arrows move through the results, Enter
// opens one, Escape closes.

const toggle = document.querySelector("[data-search]");
let index = null;
let dialog;
let input;
let list;
let status;

const esc = (s) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
const fold = (s) => (s || "").toLowerCase();

// Wraps every search word found in text with <mark>.
function mark(text, terms) {
  let html = esc(text);
  for (const t of terms) html = html.replace(new RegExp(`(${t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")})`, "gi"), "<mark>$1</mark>");
  return html;
}

// A short piece of the text around the first search word.
function snippet(text, terms) {
  const low = fold(text);
  const at = Math.min(...terms.map((t) => low.indexOf(t)).filter((i) => i >= 0));
  if (!Number.isFinite(at)) return "";
  const start = Math.max(0, low.lastIndexOf(" ", Math.max(0, at - 60)));
  const end = Math.min(text.length, at + 120);
  return (start > 0 ? "… " : "") + text.slice(start, end).trim() + (end < text.length ? " …" : "");
}

function search(query) {
  const terms = fold(query).split(/\s+/).filter(Boolean);
  if (!terms.length) return [];
  const hits = [];
  for (const p of index) {
    const labels = [p.k, ...p.c, ...p.g].map(fold);
    const heads = p.h.map(([text, id]) => [fold(text), text, id]);
    const all = [fold(p.t), ...labels, ...heads.map((h) => h[0]), fold(p.s), fold(p.b)].join(" ");
    if (!terms.every((t) => all.includes(t))) continue;
    // The whole query as a tag, category or kind, or in the title, counts most.
    const phrase = terms.join(" ");
    let score = labels.includes(phrase) ? 40 : labels.some((l) => l.includes(phrase)) ? 20 : 0;
    if (fold(p.t).includes(phrase)) score += 20;
    let head = null;
    for (const t of terms) {
      if (fold(p.t).includes(t)) score += 12;
      if (labels.some((l) => l === t)) score += 10;
      else if (labels.some((l) => l.includes(t))) score += 6;
      const h = heads.find((x) => x[0].includes(t));
      if (h) {
        score += 4;
        head ??= h;
      }
      if (fold(p.s).includes(t)) score += 3;
      if (fold(p.b).includes(t)) score += 1;
    }
    const text = fold(p.s) && terms.some((t) => fold(p.s).includes(t)) ? p.s : snippet(p.b, terms) || p.s;
    const tags = p.g.filter((g) => terms.some((t) => fold(g).includes(t)));
    hits.push({ p, score, head, text, tags });
  }
  return hits.sort((a, b) => b.score - a.score).slice(0, 20);
}

function show(query) {
  const terms = fold(query).split(/\s+/).filter(Boolean);
  if (!index) return;
  if (!terms.length) {
    list.replaceChildren();
    status.textContent = "Type a word: a technique, a CTF, a tool, a platform.";
    return;
  }
  const hits = search(query);
  status.textContent = hits.length ? `${hits.length} ${hits.length === 1 ? "post" : "posts"} found` : "No posts found.";
  list.innerHTML = hits.map(({ p, head, text, tags }) => `<li><a href="${esc(p.u)}${head ? `#${esc(head[2])}` : ""}">
    <span class="search__meta">${esc([p.k, ...p.c].join(" · "))} · ${esc(p.d)}</span>
    <span class="search__title">${mark(p.t, terms)}</span>
    ${tags.length ? `<span class="search__section">Tags: ${mark(tags.join(", "), terms)}</span>` : ""}
    ${head ? `<span class="search__section">Section: ${mark(head[1], terms)}</span>` : ""}
    ${text ? `<span class="search__text">${mark(text, terms)}</span>` : ""}
  </a></li>`).join("");
}

function build() {
  dialog = document.createElement("dialog");
  dialog.className = "search";
  dialog.setAttribute("aria-label", "Search posts");
  dialog.innerHTML = `<form method="dialog" class="search__bar" role="search">
      <svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.5" cy="10.5" r="6.5" fill="none" stroke="currentColor" stroke-width="2.2"/><path d="M15.5 15.5 21 21" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"/></svg>
      <input type="search" placeholder="Search posts" aria-label="Search posts" autocomplete="off" spellcheck="false">
      <button class="search__close" value="close" aria-label="Close search">Esc</button>
    </form>
    <p class="search__status" role="status" aria-live="polite"></p>
    <ol class="search__results"></ol>`;
  document.body.append(dialog);
  input = dialog.querySelector("input");
  list = dialog.querySelector("ol");
  status = dialog.querySelector(".search__status");
  input.addEventListener("input", () => show(input.value));
  // Enter in the box opens the first result.
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      list.querySelector("a")?.click();
    }
  });
  // Arrow keys move between the box and the results.
  dialog.addEventListener("keydown", (e) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const items = [input, ...list.querySelectorAll("a")];
    const i = items.indexOf(document.activeElement);
    const next = items[Math.max(0, Math.min(items.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) {
      e.preventDefault();
      next.focus();
    }
  });
  // A click on the dark area around the box closes it.
  dialog.addEventListener("click", (e) => {
    if (e.target === dialog) dialog.close();
  });
}

async function open() {
  if (!dialog) build();
  dialog.showModal();
  input.select();
  if (!index) {
    status.textContent = "Loading…";
    try {
      index = await (await fetch(toggle.dataset.search)).json();
    } catch {
      status.textContent = "Search could not load. The list of posts is on the Posts page.";
      return;
    }
  }
  show(input.value);
}

if (toggle) {
  toggle.addEventListener("click", (e) => {
    e.preventDefault();
    open();
  });
  addEventListener("keydown", (e) => {
    const typing = e.target.closest?.("input, textarea, select, [contenteditable]");
    if ((e.key === "/" && !typing && !e.metaKey && !e.ctrlKey) || (e.key.toLowerCase() === "k" && (e.ctrlKey || e.metaKey))) {
      e.preventDefault();
      open();
    }
  });
}
