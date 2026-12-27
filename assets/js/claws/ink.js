// The ink reveal for hidden blocks (<details class="reveal">): just before a
// block opens, its content is covered in ink, which three claw cuts slash
// through and which then falls away (_sass/logan/_ink.scss). The block opens
// at once as usual, so screen readers and the keyboard get the content
// straight away; the ink is only a picture on top. Closing is plain. With
// reduced motion, nothing is added.

const calm = matchMedia("(prefers-reduced-motion: reduce)");
const SVG = "http://www.w3.org/2000/svg";

const tear = (block) => {
  const content = block.querySelector(":scope > .reveal__content");
  if (!content || content.querySelector(":scope > .ink")) return;
  const ink = document.createElement("div");
  ink.className = "ink";
  ink.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 4; i += 1) ink.append(Object.assign(document.createElement("i"), { className: "ink__piece" }));
  // The cuts follow the edges between the pieces (the clip-paths in the CSS).
  const cuts = document.createElementNS(SVG, "svg");
  cuts.setAttribute("class", "ink__cuts");
  cuts.setAttribute("viewBox", "0 0 100 100");
  cuts.setAttribute("preserveAspectRatio", "none");
  for (const [top, bottom] of [[31, 19], [56, 44], [81, 69]]) {
    const path = document.createElementNS(SVG, "path");
    path.setAttribute("d", `M${top} -2L${bottom} 102`);
    cuts.append(path);
  }
  ink.append(cuts);
  content.append(ink);
  const done = () => ink.remove();
  ink.lastElementChild.previousElementSibling.addEventListener("animationend", done, { once: true });
  setTimeout(done, 1200);
};

for (const block of document.querySelectorAll(".reveal")) {
  block.querySelector(":scope > summary")?.addEventListener("click", () => {
    // The click comes before the browser opens the block, so the ink is
    // already there in the first frame that shows the content.
    if (!block.open && !calm.matches) tear(block);
  });
}
