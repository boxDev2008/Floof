(() => {
  const root = document.getElementById("mascot");
  if (!root) return;

  const INK = "#2B1F4A";
  const TEAR = "#8fd0ff";
  const EAR_OUTER = "M136,236 C80,184 52,114 64,44 C72,22 102,18 114,36 C130,16 168,22 174,46 C206,44 228,72 216,100 C244,118 270,140 288,168 Z";
  const EAR_INNER = "M142,196 C112,156 92,110 94,66 C144,92 196,124 232,160 Z";
  const BODY = "M256,126 C260,88 328,102 317,138 C335,105 393,143 369,173 C399,149 437,207 404,225 C440,214 454,282 416,286 C454,290 440,358 404,347 C437,365 399,423 369,399 C393,429 335,467 317,434 C328,470 260,484 256,446 C252,484 184,470 195,434 C177,467 119,429 143,399 C113,423 75,365 108,347 C72,358 58,290 96,286 C58,282 72,214 108,225 C75,207 113,149 143,173 C119,143 177,105 195,138 C184,102 252,88 256,126 Z";
  const line = `fill="none" stroke="${INK}" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"`;
  const heart = (x, y, s) => `<path transform="translate(${x},${y}) scale(${s})" d="M0,9 C-15,-3 -12,-19 0,-11 C12,-19 15,-3 0,9 Z" fill="#ff6fa8"/>`;
  const both = (f) => f(170, 1) + f(342, -1);
  const brows = (outer, inner) => both((x, s) => `<path d="M${x - 24 * s},${outer} L${x + 22 * s},${inner}" ${line} stroke-width="10"/>`);
  const halfEye = (x) => `<path d="M${x - 21},296 A21,21 0 0 0 ${x + 21},296 Z" fill="${INK}"/><path d="M${x - 24},296 L${x + 24},296" ${line} stroke-width="9"/>`;
  const dot = (x, y, r, glint) => `<circle cx="${x}" cy="${y}" r="${r}" fill="${INK}"/>` + (glint ? `<circle cx="${x - r * .3}" cy="${y - r * .33}" r="${r * .3}" fill="#fff"/>` : "");
  const spiral = (cx, cy) => {
    let d = "";
    for (let i = 0; i <= 48; i++) {
      const t = (i / 48) * Math.PI * 2.6, r = 3 + t * 3;
      d += (i ? "L" : "M") + (cx + r * Math.cos(t)).toFixed(1) + "," + (cy + r * Math.sin(t)).toFixed(1);
    }
    return `<path class="m-spin" d="${d}" ${line} stroke-width="7"/>`;
  };

  // Face sprites: one entry per emotion, drawn in the logo's 512x512 space.
  const EYES = {
    normal:    both((x) => dot(x, 300, 21)),
    closed:    both((x) => `<path d="M${x - 20},298 Q${x},314 ${x + 20},298" ${line}/>`),
    happy:     both((x) => `<path d="M${x - 22},308 Q${x},280 ${x + 22},308" ${line}/>`),
    surprised: both((x) => dot(x, 298, 27, true)),
    love:      `<g class="m-pulse">${heart(170, 300, 2.3)}</g><g class="m-pulse">${heart(342, 300, 2.3)}</g>`,
    dizzy:     spiral(170, 300) + spiral(342, 300),
    sleepy:    both((x) => `<path d="M${x - 20},304 L${x + 20},304" ${line}/>`),
    half:      both(halfEye),
    annoyed:   both(halfEye) + brows(268, 282),
    sad:       both((x) => dot(x, 304, 19, true)) + brows(276, 262) + `<ellipse class="m-tear" cx="186" cy="328" rx="6" ry="8" fill="${TEAR}"/>`,
    shy:       both((x, s) => `<path d="M${x - 16 * s},288 L${x + 14 * s},302 L${x - 16 * s},316" ${line} stroke-width="11"/>` +
                 [-1, 0, 1].map((i) => `<path d="M${x - 24 * s + i * 14 - 5},352 L${x - 24 * s + i * 14 + 5},332" fill="none" stroke="#ff6fa8" stroke-width="6" stroke-linecap="round"/>`).join("")),
    squeeze:   both((x, s) => `<path d="M${x - 18 * s},284 L${x + 18 * s},300 L${x - 18 * s},316" ${line}/>`),
  };
  const MOUTHS = {
    w:      `<path d="M220,288 Q238,322 256,294 Q274,322 292,288" ${line} stroke-width="12"/>`,
    open:   `<path d="M226,292 Q256,346 286,292 Z" fill="${INK}" stroke="${INK}" stroke-width="8" stroke-linejoin="round"/><ellipse cx="256" cy="318" rx="12" ry="7" fill="#ff8fb8"/>`,
    o:      `<ellipse cx="256" cy="312" rx="11" ry="14" fill="${INK}"/>`,
    flat:   `<path d="M242,304 Q256,311 270,304" ${line} stroke-width="10"/>`,
    wobbly: `<path d="M222,306 Q234,294 246,306 Q258,318 270,306 Q282,294 292,304" ${line} stroke-width="10"/>`,
    pout:   `<path d="M238,314 Q256,298 274,314" ${line} stroke-width="10"/>`,
    yawn:   `<ellipse class="m-yawn" cx="256" cy="316" rx="20" ry="28" fill="${INK}"/><ellipse cx="256" cy="334" rx="12" ry="7" fill="#ff8fb8"/>`,
    snore:  `<path d="M242,304 Q256,311 270,304" ${line} stroke-width="10"/><g class="m-bubble"><circle cx="294" cy="318" r="18" fill="#bfe6ff" fill-opacity=".6" stroke="${TEAR}" stroke-width="4"/><circle cx="288" cy="311" r="4" fill="#fff"/></g>`,
    tiny:   `<path d="M244,306 Q250,313 256,306 Q262,313 268,306" ${line} stroke-width="8"/>`,
  };

  const sprite = (set, cls) => Object.entries(set).map(([k, v]) => `<g class="${cls}" data-k="${k}" style="display:none">${v}</g>`).join("");

  root.innerHTML = `
    <svg class="m-svg" viewBox="0 0 512 512" role="img" aria-label="Floof mascot. Pet it!">
      <g class="m-body">
        <g class="m-ear"><path d="${EAR_OUTER}" fill="#B48CFF"/><path d="${EAR_INNER}" fill="#9A6EF0"/></g>
        <g transform="translate(512,0) scale(-1,1)"><g class="m-ear"><path d="${EAR_OUTER}" fill="#B48CFF"/><path d="${EAR_INNER}" fill="#9A6EF0"/></g></g>
        <path d="${BODY}" fill="#B48CFF"/>
        <g class="m-blush"><ellipse cx="146" cy="342" rx="24" ry="13" fill="#ff8fb8"/><ellipse cx="366" cy="342" rx="24" ry="13" fill="#ff8fb8"/></g>
        <g class="m-eyes">${sprite(EYES, "m-eye")}</g>
        <g class="m-mouth">${sprite(MOUTHS, "m-mo")}</g>
      </g>
    </svg>
    <div class="m-fx" aria-hidden="true"></div>`;

  const svg = root.querySelector(".m-svg");
  const eyesG = root.querySelector(".m-eyes");
  const fx = root.querySelector(".m-fx");

  const MOODS = {
    idle:      { eyes: "normal",    mouth: "w" },
    blink:     { eyes: "closed",    mouth: "w" },
    content:   { eyes: "happy",     mouth: "w",      blush: true },
    petting:   { eyes: "happy",     mouth: "open",   blush: true },
    love:      { eyes: "love",      mouth: "open",   blush: true },
    bliss:     { eyes: "closed",    mouth: "open",   blush: true },
    giggle:    { eyes: "squeeze",   mouth: "open",   blush: true },
    poke:      { eyes: "surprised", mouth: "o" },
    annoyed:   { eyes: "annoyed",   mouth: "pout" },
    dizzy:     { eyes: "dizzy",     mouth: "wobbly" },
    drowsy:    { eyes: "half",      mouth: "flat" },
    sleepy:    { eyes: "sleepy",    mouth: "flat" },
    deepsleep: { eyes: "closed",    mouth: "snore" },
    yawn:      { eyes: "sleepy",    mouth: "yawn" },
    shy:       { eyes: "shy",       mouth: "tiny",   blush: true },
    sad:       { eyes: "sad",       mouth: "pout" },
  };
  const SLEEPING = new Set(["drowsy", "sleepy", "deepsleep"]);
  const PETTED = new Set(["petting", "love", "bliss"]);

  let mood = null, moodUntil = 0, queue = [], lastActive = performance.now();
  function show(group, key) {
    root.querySelectorAll(group).forEach((g) => g.style.display = g.dataset.k === key ? "" : "none");
  }
  function apply(name, ms) {
    moodUntil = ms ? performance.now() + ms : 0;
    if (mood === name && name !== "poke") return;
    mood = name;
    const m = MOODS[name];
    show(".m-eye", m.eyes);
    show(".m-mo", m.mouth);
    root.classList.toggle("blushing", !!m.blush);
    svg.setAttribute("class", "m-svg");
    void svg.getBoundingClientRect();
    svg.setAttribute("class", "m-svg is-" + name);
  }
  // play(["poke", 500], ["yawn", 1300]) runs moods in order, then returns to idle; 0 ms means "until changed"
  function play(...steps) { queue = steps; next(); }
  function next() { const [n, ms = 0] = queue.shift() || ["idle"]; apply(n, ms); }
  const setMood = (name, ms = 0) => play([name, ms]);
  setMood("idle");
  window.floofMascot = { setMood, play, moods: Object.keys(MOODS) };

  const calm = matchMedia("(prefers-reduced-motion: reduce)");
  function particle(html, cls, x, y) {
    if (calm.matches) return;
    const el = document.createElement("span");
    el.className = "m-particle " + cls;
    el.innerHTML = html;
    el.style.left = (x ?? 25 + Math.random() * 50) + "%";
    if (y != null) el.style.top = y + "%";
    el.style.setProperty("--dx", (Math.random() * 60 - 30).toFixed(0) + "px");
    el.style.setProperty("--rot", (Math.random() * 40 - 20).toFixed(0) + "deg");
    fx.appendChild(el);
    el.addEventListener("animationend", () => el.remove());
  }
  const HEART = '<svg viewBox="-16 -20 32 32" width="22" height="22"><path d="M0,9 C-15,-3 -12,-19 0,-11 C12,-19 15,-3 0,9 Z" fill="#ff8fb8"/></svg>';
  const sparkSvg = (c, s) => `<svg viewBox="0 0 20 20" width="${s}" height="${s}"><path d="M10 0 L12 8 L20 10 L12 12 L10 20 L8 12 L0 10 L8 8 Z" fill="${c}"/></svg>`;
  const SPARK = sparkSvg("#b48cff", 16);
  const DROP = `<svg viewBox="0 0 12 18" width="10" height="15"><path d="M6 0 C6 0 12 8 12 12 A6 6 0 0 1 0 12 C0 8 6 0 6 0Z" fill="${TEAR}"/></svg>`;
  const PUFF = '<svg viewBox="0 0 34 20" width="30" height="18"><circle cx="9" cy="12" r="7" fill="#d6cfe8"/><circle cx="18" cy="8" r="8" fill="#d6cfe8"/><circle cx="26" cy="12" r="6" fill="#d6cfe8"/></svg>';
  const word = (w) => `<span class="z">${w}</span>`;

  function wake() {
    const was = mood;
    lastActive = performance.now();
    if (was === "drowsy") play(["blink", 180]);
    else if (was === "sleepy") play(["poke", 500], ["yawn", 1300]);
    else if (was === "deepsleep") { play(["poke", 700], ["yawn", 1600], ["blink", 180]); particle(word("!"), "zz"); }
  }

  // petting: stroking sideways; tickling: scribbling up and down
  let petScore = 0, petTotal = 0, lastDir = 0, lastPetMove = 0, lastHeart = 0, downX = 0, downY = 0;
  let flips = [], segV = 0, segH = 0, lastVDir = 0, lastTickle = 0, lastHa = 0, hovering = false, lastSvgMove = 0;
  svg.addEventListener("pointermove", (e) => {
    const now = performance.now();
    lastActive = lastSvgMove = now;
    if (mood === "deepsleep" || mood === "sleepy") { wake(); return; }
    if (mood === "dizzy" || mood === "yawn" || mood === "poke") return;
    const dx = e.movementX || 0, dy = e.movementY || 0;
    // a stroke flips direction after travelling a bit; mostly-vertical flips in quick succession = tickling
    const vd = Math.sign(dy);
    if (vd && vd !== lastVDir) {
      if (segV > 8 && segV > segH) flips = flips.filter((t) => now - t < 1000).concat(now);
      lastVDir = vd; segV = segH = 0;
    }
    segV += Math.abs(dy); segH += Math.abs(dx);
    if (flips.length >= 4 && now - flips[flips.length - 1] < 600) {
      lastTickle = now;
      setMood("giggle");
      if (now - lastHa > 450) { particle(word(Math.random() < .5 ? "ha" : "hehe"), "ha"); lastHa = now; }
      return;
    }
    if (Math.abs(dy) > Math.abs(dx) * 1.5) return;
    const dir = Math.sign(dx);
    if (dir && dir !== lastDir) { petScore += 12; lastDir = dir; }
    petScore = Math.min(petScore + Math.abs(dx) * 0.6, 200);
    lastPetMove = now;
    if (petScore > 50) {
      petTotal += Math.abs(dx);
      setMood(petTotal > 7000 ? "bliss" : petTotal > 2500 ? "love" : "petting");
      const gap = mood === "bliss" ? 120 : mood === "love" ? 180 : 420;
      if (now - lastHeart > gap) {
        particle(mood === "bliss" && Math.random() < .35 ? SPARK : HEART, "heart");
        lastHeart = now;
      }
    }
  });
  svg.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") { hovering = true; lastSvgMove = performance.now(); } });
  svg.addEventListener("pointerleave", () => { hovering = false; if (mood === "shy") setMood("idle"); });

  // poking: clicks without much movement; keep going and it gets cranky
  let pokes = [];
  svg.addEventListener("pointerdown", (e) => { downX = e.clientX; downY = e.clientY; });
  svg.addEventListener("pointerup", (e) => {
    if (Math.hypot(e.clientX - downX, e.clientY - downY) > 8) return;
    const now = performance.now();
    if (SLEEPING.has(mood)) { wake(); return; }
    lastActive = now;
    if (mood === "dizzy") return;
    pokes = pokes.filter((t) => now - t < 2000).concat(now);
    if (pokes.length >= 5) {
      pokes = []; petTotal = 0;
      play(["dizzy", 2600], ["annoyed", 1800]);
      for (let i = 0; i < 4; i++) particle(SPARK, "spark");
      return;
    }
    if (pokes.length >= 3) {
      play(["poke", 350], ["annoyed", 1500]);
      particle(PUFF, "puff", Math.random() < .5 ? 10 : 72, 50);
      return;
    }
    setMood("poke", 650);
    particle(SPARK, "spark");
  });

  // eyes follow the cursor (except when shy)
  document.addEventListener("pointermove", (e) => {
    const r = svg.getBoundingClientRect();
    const cx = r.left + r.width / 2, cy = r.top + r.height * 0.58;
    const dx = e.clientX - cx, dy = e.clientY - cy;
    const d = Math.hypot(dx, dy) || 1;
    const k = Math.min(d / 300, 1) * 9;
    eyesG.setAttribute("transform", mood === "shy" ? "translate(0,2)" : `translate(${(dx / d * k).toFixed(1)},${(dy / d * k).toFixed(1)})`);
    if ((mood === "drowsy" && d < 220) || (mood === "sleepy" && d < 140)) wake();
  });

  // leaving the page makes it sad, and if you stay away it falls asleep
  let awayAt = 0;
  const leave = () => { if (!awayAt) awayAt = performance.now(); };
  function back() {
    if (!awayAt) return;
    awayAt = 0;
    if (mood === "sad") { lastActive = performance.now(); setMood("idle"); }
  }
  document.addEventListener("pointerout", (e) => { if (!e.relatedTarget) leave(); });
  document.addEventListener("pointerover", back);
  document.addEventListener("visibilitychange", () => document.hidden ? leave() : back());

  // mood loop: blinking, calming down, missing you, falling asleep
  let nextBlink = performance.now() + 2500, lastZ = 0, lastTear = 0;
  function tick(now) {
    petScore *= 0.94;
    if (moodUntil && now > moodUntil) { moodUntil = 0; next(); }
    if (PETTED.has(mood) && now - lastPetMove > 500) setMood("content", mood === "bliss" ? 2800 : 1600);
    if (mood === "giggle" && now - lastTickle > 600) setMood("content", 1400);
    if (mood === "idle" && hovering && now - lastSvgMove > 1400) setMood("shy");
    if (mood === "idle" && now > nextBlink) {
      play(["blink", 140]);
      nextBlink = now + 2200 + Math.random() * 3800;
    }
    if (awayAt) {
      if (now - awayAt > 2500 && (mood === "idle" || mood === "content")) setMood("sad");
      if (mood === "sad" && now - awayAt > 9000) { lastActive = now - 12000; setMood("drowsy"); }
    }
    if (mood === "sad" && now - lastTear > 2600) { particle(DROP, "tear", 31, 62); lastTear = now; }
    const idleFor = now - lastActive;
    if (mood === "idle" && idleFor > 12000) setMood("drowsy");
    if (mood === "drowsy" && idleFor > 22000) setMood("sleepy");
    if (mood === "sleepy" && idleFor > 45000) setMood("deepsleep");
    if ((mood === "sleepy" || mood === "deepsleep") && now - lastZ > (mood === "deepsleep" ? 900 : 1300)) {
      particle(word(mood === "deepsleep" && Math.random() < .5 ? "Z" : "z"), mood === "deepsleep" ? "zz big" : "zz");
      lastZ = now;
    }
    if (idleFor > 4000) petTotal = 0;
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
})();
