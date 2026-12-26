---
layout: page
title: The mascots
description: Four versions of the logan0x mascot, each with its own mood, clothes and animations. This page is for reviewing them and is hidden from search engines.
permalink: /lab/mascot/
sitemap: false
noindex: true
scripts:
  - /assets/js/mascot.js
---

Each mascot lives on his own little stage. Leave them alone and they do calm things that fit them, and about every half a minute one of them plays a bigger scene. Move your mouse and their eyes follow it. Click one and he stops what he is doing and plays a scene right away. If your device is set to reduce motion, they stay still on purpose.

<figure class="mascot-stage">
  {% include mascots/hacker.svg %}
  <figcaption><strong>The hacker.</strong> Types on his laptop, thinks, stretches and sips an energy drink. Hunts a bug with a magnifying glass and a jar, fishes a password out of a puddle, claws through a burning firewall, picks a giant padlock and gets root. Wears his claw mask, and pulls a rubber duck, a giant old computer or a million-dollar bug bounty check out of his pocket.</figcaption>
</figure>

<figure class="mascot-stage">
  {% include mascots/brawler.svg %}
  <figcaption><strong>The brawler.</strong> Smokes, cracks his neck, checks his claws and nods along to music. Works a heavy bag, shadowboxes, skips rope, drums a speed bag and sharpens his claws on a whetstone. Swings a huge axe, slashes a katana, twirls nunchaku, rides a big black cruiser, works out and poses, and shoots hoops. His bloody claws always stick out a little.</figcaption>
</figure>

<figure class="mascot-stage">
  {% include mascots/scholar.svg %}
  <figcaption><strong>The scholar.</strong> Reads Hacking: The Art of Exploitation with a cappuccino, turns pages, thinks, and nods off. Writes a SQL injection on a chalkboard, loses at chess to a bust of Aristotle, finds his own claw mark on an old papyrus, and writes notes with a quill. Pulls famous hacking books out of his pocket, rides an Arabian stallion while reading, and now and then wears the galabiya of an Upper Egyptian farmer and dances with his stick. Each of his claws wears a little leather cap.</figcaption>
</figure>

<figure class="mascot-stage">
  {% include mascots/friends.svg %}
  <figcaption><strong>The friends.</strong> He and his AI robot, who drifts around him, scans him, peeks at his phone and dozes off. The robot answers 2+2=5, paints him with six fingers, fails a captcha, shoves him away from his desk to take his job (and crashes it), copies everything he does, and plugs into a power plant until the electricity bill arrives. It swallows books from every field, drinks his water dry, eats graphics cards and has a ray gun that backfires. They help each other: he fixes it with his toolbox, and it nails down the crate he could not. He also pulls out his tiny army in black and yellow suits.</figcaption>
</figure>

## Who he is

He is our own character, inspired by Logan's attitude: a rough, stubborn loner with slicked-back hair, a full beard and claws, who still has a soft side. Anyone who knows Logan gets the joke, but he never wears the yellow and blue suit or the mask, he does not copy the famous twin-horn hair, and he is never called Wolverine, so the design stays ours.

## How he is built

Each mascot is a vector drawing with a real skeleton: shoulders, elbows, wrists, hips, knees, ankles, spine and neck are joints, so moving the upper arm also moves the forearm, the hand and whatever the hand holds. His hands have open, fist, pointing and holding shapes, and his face has eyebrows, eyelids and several mouths for his expressions. A small script of our own (`assets/js/mascot.js` and the files in `assets/js/mascot/`) plays routines, scripts of moves made of poses, with the browser's built-in animation engine, using only movements the graphics card handles well. The animations stop when a mascot scrolls off screen, and they never start for readers who turned on "reduce motion".

The drawings come from `tools/draw-mascots.py`, so changing a color, the beard or the clothes means changing a few lines and running the script again.
