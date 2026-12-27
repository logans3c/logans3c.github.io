// Code block tools for posts: language label, copy button, and folding of
// long blocks. Without JavaScript the code is simply shown in full.

const FOLD_AFTER = 30; // fold blocks longer than this many lines
const FOLD_TO = 18; // and show this many lines while folded

const status = document.createElement("p");
status.className = "visually-hidden";
status.setAttribute("role", "status");
document.body.append(status);

const say = (message) => {
  status.textContent = "";
  requestAnimationFrame(() => (status.textContent = message));
};

const languageOf = (block) => {
  const match = /(?:^|\s)language-([\w+#-]+)/.exec(block.className);
  const lang = match ? match[1] : "";
  return lang && lang !== "plaintext" ? lang : "text";
};

let count = 0;

for (const block of document.querySelectorAll(".prose .highlighter-rouge, .prose > pre")) {
  const pre = block.matches("pre") ? block : block.querySelector("pre");
  const code = pre?.querySelector("code") ?? pre;
  if (!code) continue;

  count += 1;
  const text = code.textContent.replace(/\n$/, "");
  const lines = text.split("\n").length;
  pre.id ||= `code-${count}`;

  const bar = document.createElement("div");
  bar.className = "code-bar";
  const label = document.createElement("span");
  label.textContent = languageOf(block);
  const copy = document.createElement("button");
  copy.type = "button";
  copy.className = "code-btn";
  copy.textContent = "Copy";
  copy.setAttribute("aria-label", `Copy ${lines} lines of ${label.textContent} code`);
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      copy.textContent = "Copied";
      say("Code copied to the clipboard");
    } catch {
      copy.textContent = "Copy failed";
      say("Could not copy the code");
    }
    setTimeout(() => (copy.textContent = "Copy"), 1800);
  });
  bar.append(label, copy);
  block.prepend(bar);

  if (lines > FOLD_AFTER) {
    block.classList.add("is-folded");
    block.style.setProperty("--fold-lines", FOLD_TO);
    const fold = document.createElement("div");
    fold.className = "code-fold";
    const toggle = document.createElement("button");
    toggle.type = "button";
    toggle.className = "code-btn";
    toggle.setAttribute("aria-controls", pre.id);
    toggle.setAttribute("aria-expanded", "false");
    const update = () => {
      const open = toggle.getAttribute("aria-expanded") === "true";
      toggle.textContent = open ? "Fold the code" : `Show all ${lines} lines`;
    };
    toggle.addEventListener("click", () => {
      const open = toggle.getAttribute("aria-expanded") !== "true";
      toggle.setAttribute("aria-expanded", String(open));
      block.classList.toggle("is-folded", !open);
      update();
      if (!open) block.scrollIntoView({ block: "nearest" });
    });
    update();
    fold.append(toggle);
    block.append(fold);
  }
}

// Videos: the play box (made by _plugins/logan.rb) loads YouTube's player
// only when the reader clicks it, from youtube-nocookie.com. Until then the
// page asks YouTube for nothing.
for (const box of document.querySelectorAll(".video[data-video]")) {
  box.querySelector("a").addEventListener("click", (e) => {
    e.preventDefault();
    const frame = document.createElement("iframe");
    frame.src = `https://www.youtube-nocookie.com/embed/${box.dataset.video}?autoplay=1`;
    frame.title = box.querySelector(".video__title").textContent;
    frame.allow = "autoplay; encrypted-media; picture-in-picture";
    frame.allowFullscreen = true;
    box.replaceChildren(frame);
    frame.focus();
  });
}
