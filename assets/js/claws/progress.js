// The claw reading progress, for browsers without scroll-driven animations
// (the others run it from CSS alone, see _sass/logan/_progress.scss).
// Same rule as the CSS: empty while the top of the post is below the top of
// the screen, full when its end reaches the bottom of the screen.

const claws = document.querySelector(".read-claws");
const body = document.querySelector(".post__body");

if (claws && body && !CSS.supports("animation-timeline: view()")) {
  const bars = [...claws.children].map((i) => [i, parseFloat(getComputedStyle(i).getPropertyValue("--lag")) || 0]);
  let queued = false;
  const update = () => {
    queued = false;
    const r = body.getBoundingClientRect();
    const p = Math.min(1, Math.max(0, -r.top / Math.max(r.height - innerHeight, 1)));
    for (const [i, lag] of bars) i.style.transform = `translateX(${-100 + p * (100 + lag)}%)`;
  };
  const queue = () => {
    if (!queued) {
      queued = true;
      requestAnimationFrame(update);
    }
  };
  addEventListener("scroll", queue, { passive: true });
  addEventListener("resize", queue);
  update();
}
