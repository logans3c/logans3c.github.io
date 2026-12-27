// How the blog looks to this reader: the reading mode and the background.
//
// Reading mode: the button in the header switches between the dark mode
// (Ink Night) and the light mode (Comic Paper). The choice is saved in this
// browser; until a reader chooses, the blog follows the system setting. A
// tiny script in the page head applies the saved choice before the page is
// painted, so it never flashes the wrong colors.
//
// Background: with mode: images in _data/background.yml, each visit shows
// one of the pictures at random (the page itself starts with the first one).

const root = document.documentElement;
const button = document.querySelector("[data-mode-toggle]");
const system = matchMedia("(prefers-color-scheme: light)");
const current = () => root.dataset.mode || (system.matches ? "light" : "dark");

function label() {
  const light = current() === "light";
  button.setAttribute("aria-label", light ? "Switch to dark mode" : "Switch to light mode");
  button.title = light ? "Dark mode" : "Light mode";
  button.classList.toggle("is-light", light);
}

if (button) {
  button.hidden = false;
  label();
  button.addEventListener("click", () => {
    root.dataset.mode = current() === "light" ? "dark" : "light";
    try {
      localStorage.setItem("mode", root.dataset.mode);
    } catch {
      // private browsing: the choice lasts for this page only
    }
    label();
  });
  system.addEventListener("change", label);
}

const pictures = document.body.dataset.backgrounds?.split(" ").filter(Boolean);
if (pictures?.length > 1) {
  const pick = pictures[Math.floor(Math.random() * pictures.length)];
  document.body.style.setProperty("--bg", `url("${pick}")`);
}
