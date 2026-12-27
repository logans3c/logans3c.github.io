// The sound of the pixel map on the About page (assets/js/journey.js loads
// this file only when the reader turns sound on, so nobody downloads the
// sounds otherwise). Mixed and mastered live with the Web Audio API:
//
//   music:     high-pass 35 Hz, high shelf -3 dB at 6 kHz (a soft bed under
//              everything), set low; only its first 18 s,
//              looped with a 1.2 s crossfade so the loop does not click
//   milestone: high-pass 80 Hz and -4 dB at 160 Hz (it is very bass heavy,
//              so it sits over the music instead of covering it), only its
//              first 6 s, faded out; played for CTFs, joining PwnSec and the
//              graduation (journey.js decides); the music dips only 2 dB
//              under it, so both are heard together
//   master:    a light glue compressor (-12 dB, 2:1, so the music does not
//              pump), then a limiter at -2 dBFS
//
// The levels come from rendering the mix offline and measuring it: the music
// alone about -27 dBFS RMS over its main part (-32 in its quiet intro), the
// fanfare about 3 dB over that, the music under the fanfare only 2 dB lower,
// peaks of both together about -9 dBFS, no click at the loop point.

const BED = 0.11; // the track
const HIT = 0.7; // the milestone, about 3 dB over the music
const MASTER = 0.7; // -3 dB: Chrome's compressor adds its own make-up gain
const DUCK = 0.8; // the music under a milestone: only -2 dB, both stay heard
const XFADE = 1.2; // seconds of crossfade at the loop point
const TRACK_END = 18; // only the first 18 s of the track are looped
const HIT_END = 6; // only the first 6 s of the milestone are played
const HIT_FADE = 0.6;

export function create(urls) {
  const ac = new AudioContext();

  // master: glue, limiter, out
  const glue = ac.createDynamicsCompressor();
  glue.threshold.value = -12;
  glue.knee.value = 6;
  glue.ratio.value = 2;
  glue.attack.value = 0.005;
  glue.release.value = 0.25;
  const limiter = ac.createDynamicsCompressor();
  limiter.threshold.value = -2;
  limiter.knee.value = 0;
  limiter.ratio.value = 20;
  limiter.attack.value = 0.001;
  limiter.release.value = 0.1;
  const master = ac.createGain();
  master.gain.value = MASTER;
  glue.connect(limiter).connect(master).connect(ac.destination);

  const filter = (type, freq, gain = 0, q = 0.7) => {
    const f = ac.createBiquadFilter();
    f.type = type;
    f.frequency.value = freq;
    f.gain.value = gain;
    f.Q.value = q;
    return f;
  };
  const gain = (v) => {
    const g = ac.createGain();
    g.gain.value = v;
    return g;
  };

  // the music bus: filters, level, duck, fade (on, off, hidden)
  const musicIn = filter("highpass", 35);
  const duck = gain(1);
  const fade = gain(0);
  musicIn.connect(filter("highshelf", 6000, -3)).connect(gain(BED)).connect(duck).connect(fade).connect(glue);

  // the effects bus
  const sfxIn = filter("highpass", 40);
  // the milestone is very bass heavy: its lowest end is cut (80 Hz) and its low
  // mids softened, so it sits over the music instead of covering it
  sfxIn.connect(filter("highpass", 80)).connect(filter("peaking", 160, -4, 0.9)).connect(gain(HIT)).connect(glue);

  const load = (url) =>
    fetch(url)
      .then((r) => r.arrayBuffer())
      .then((b) => ac.decodeAudioData(b))
      .catch(() => null);
  const track = load(urls.track);
  const milestone = load(urls.milestone);

  let loops = [];
  let timer = 0;
  let hit = null;
  let wanted = false;
  let hidden = false;

  // one pass of the track, fading in and out over the crossfade, and the
  // next pass scheduled to start before this one ends
  async function loop(at) {
    const buf = await track;
    if (!buf || !wanted || hidden) return;
    const src = ac.createBufferSource();
    src.buffer = buf;
    const g = gain(0);
    src.connect(g).connect(musicIn);
    const len = Math.min(TRACK_END, buf.duration);
    const end = at + len;
    g.gain.setValueAtTime(0, at);
    g.gain.linearRampToValueAtTime(1, at + XFADE);
    g.gain.setValueAtTime(1, end - XFADE);
    g.gain.linearRampToValueAtTime(0, end);
    src.start(at, 0, len);
    loops.push(src);
    src.onended = () => (loops = loops.filter((s) => s !== src));
    timer = setTimeout(() => loop(end - XFADE), Math.max(0, (end - XFADE - ac.currentTime - 1) * 1000));
  }

  function stopMusic() {
    clearTimeout(timer);
    for (const s of loops) {
      try {
        s.stop();
      } catch {}
    }
    loops = [];
  }

  function startMusic() {
    stopMusic();
    const now = ac.currentTime;
    fade.gain.cancelScheduledValues(now);
    fade.gain.setValueAtTime(fade.gain.value, now);
    fade.gain.linearRampToValueAtTime(1, now + 1.5);
    loop(now + 0.05);
  }

  function fadeOut(then) {
    const now = ac.currentTime;
    fade.gain.cancelScheduledValues(now);
    fade.gain.setValueAtTime(fade.gain.value, now);
    fade.gain.linearRampToValueAtTime(0, now + 0.4);
    setTimeout(then, 450);
  }

  return {
    // sound on: unlock, then the music fades in
    async on() {
      wanted = true;
      await ac.resume();
      if (!hidden) startMusic();
    },
    off() {
      wanted = false;
      if (hit) hit.stop();
      fadeOut(() => {
        if (wanted) return;
        stopMusic();
        ac.suspend();
      });
    },
    // the map went off screen or the tab was hidden (or came back)
    hide(isHidden) {
      if (isHidden === hidden) return;
      hidden = isHidden;
      if (!wanted) return;
      if (hidden) {
        fadeOut(() => {
          if (!hidden) return;
          stopMusic();
          ac.suspend();
        });
      } else {
        ac.resume().then(startMusic);
      }
    },
    // I arrived at a place: the milestone sound, the music ducking under it
    async milestone() {
      if (!wanted || hidden) return;
      const buf = await milestone;
      if (!buf) return;
      const now = ac.currentTime;
      if (hit) {
        const old = hit;
        old.level.gain.setTargetAtTime(0, now, 0.04);
        setTimeout(() => {
          try {
            old.src.stop();
          } catch {}
        }, 200);
      }
      const src = ac.createBufferSource();
      src.buffer = buf;
      const level = gain(1);
      src.connect(level).connect(sfxIn);
      const end = Math.min(HIT_END, buf.duration);
      level.gain.setValueAtTime(1, now + end - HIT_FADE);
      level.gain.linearRampToValueAtTime(0, now + end);
      src.start(now, 0, end);
      hit = { src, level, stop: () => level.gain.setTargetAtTime(0, ac.currentTime, 0.05) };
      duck.gain.cancelScheduledValues(now);
      duck.gain.setTargetAtTime(DUCK, now, 0.03);
      duck.gain.setTargetAtTime(1, now + end - HIT_FADE, 0.4);
    },
  };
}
