(() => {
  const root = document.getElementById("mascot");
  if (!root) return;

  const INK = "#2B1F4A";
  const EAR_OUTER = "M136,236 C80,184 52,114 64,44 C72,22 102,18 114,36 C130,16 168,22 174,46 C206,44 228,72 216,100 C244,118 270,140 288,168 Z";
  const EAR_INNER = "M142,196 C112,156 92,110 94,66 C144,92 196,124 232,160 Z";
  const BODY = "M256,126 C260,88 328,102 317,138 C335,105 393,143 369,173 C399,149 437,207 404,225 C440,214 454,282 416,286 C454,290 440,358 404,347 C437,365 399,423 369,399 C393,429 335,467 317,434 C328,470 260,484 256,446 C252,484 184,470 195,434 C177,467 119,429 143,399 C113,423 75,365 108,347 C72,358 58,290 96,286 C58,282 72,214 108,225 C75,207 113,149 143,173 C119,143 177,105 195,138 C184,102 252,88 256,126 Z";
  const line = `fill="none" stroke="${INK}" stroke-width="13" stroke-linecap="round" stroke-linejoin="round"`;
  const heart = (x, y, s) => `<path transform="translate(${x},${y}) scale(${s})" d="M0,9 C-15,-3 -12,-19 0,-11 C12,-19 15,-3 0,9 Z" fill="#ff6fa8"/>`;

  // Face sprites: one entry per emotion, drawn in the logo's 512x512 space.
  const EYES = {
    normal:    `<circle cx="170" cy="300" r="21" fill="${INK}"/><circle cx="342" cy="300" r="21" fill="${INK}"/>`,
    closed:    `<path d="M150,298 Q170,314 190,298" ${line}/><path d="M322,298 Q342,314 362,298" ${line}/>`,
    happy:     `<path d="M148,308 Q170,280 192,308" ${line}/><path d="M320,308 Q342,280 364,308" ${line}/>`,
    surprised: `<circle cx="170" cy="298" r="27" fill="${INK}"/><circle cx="342" cy="298" r="27" fill="${INK}"/><circle cx="162" cy="289" r="8" fill="#fff"/><circle cx="334" cy="289" r="8" fill="#fff"/>`,
    love:      heart(170, 300, 2.3) + heart(342, 300, 2.3),
    dizzy:     `<path d="M152,284 L188,300 L152,316" ${line}/><path d="M360,284 L324,300 L360,316" ${line}/>`,
    sleepy:    `<path d="M150,304 L190,304" ${line}/><path d="M322,304 L362,304" ${line}/>`,
  };
  const MOUTHS = {
    w:      `<path d="M220,288 Q238,322 256,294 Q274,322 292,288" ${line} stroke-width="12"/>`,
    open:   `<path d="M226,292 Q256,346 286,292 Z" fill="${INK}" stroke="${INK}" stroke-width="8" stroke-linejoin="round"/><ellipse cx="256" cy="318" rx="12" ry="7" fill="#ff8fb8"/>`,
    o:      `<ellipse cx="256" cy="312" rx="11" ry="14" fill="${INK}"/>`,
    flat:   `<path d="M242,304 Q256,311 270,304" ${line} stroke-width="10"/>`,
    wobbly: `<path d="M222,306 Q234,294 246,306 Q258,318 270,306 Q282,294 292,304" ${line} stroke-width="10"/>`,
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
    idle:     { eyes: "normal",    mouth: "w" },
    blink:    { eyes: "closed",    mouth: "w" },
    content:  { eyes: "happy",     mouth: "w",      blush: true },
    petting:  { eyes: "happy",     mouth: "open",   blush: true },
    love:     { eyes: "love",      mouth: "open",   blush: true },
    poke:     { eyes: "surprised", mouth: "o" },
    dizzy:    { eyes: "dizzy",     mouth: "wobbly" },
    sleepy:   { eyes: "sleepy",    mouth: "flat" },
  };

  let mood = null, moodUntil = 0, lastActive = performance.now();
  function show(group, key) {
    root.querySelectorAll(group).forEach((g) => g.style.display = g.dataset.k === key ? "" : "none");
  }
  function setMood(name, ms = 0) {
    moodUntil = ms ? performance.now() + ms : 0;
    if (mood === name) return;
    mood = name;
    const m = MOODS[name];
    show(".m-eye", m.eyes);
    show(".m-mo", m.mouth);
    root.classList.toggle("blushing", !!m.blush);
    svg.setAttribute("class", "m-svg is-" + name);
  }
  setMood("idle");
  window.floofMascot = { setMood };

  function particle(html, cls) {
    const el = document.createElement("span");
    el.className = "m-particle " + cls;
    el.innerHTML = html;
    el.style.left = 25 + Math.random() * 50 + "%";
    el.style.setProperty("--dx", (Math.random() * 60 - 30).toFixed(0) + "px");
    el.style.setProperty("--rot", (Math.random() * 40 - 20).toFixed(0) + "deg");
    fx.appendChild(el);
    el.addEventListener("animationend", () => el.remove());
  }
  const HEART = '<svg viewBox="-16 -20 32 32" width="22" height="22"><path d="M0,9 C-15,-3 -12,-19 0,-11 C12,-19 15,-3 0,9 Z" fill="#ff8fb8"/></svg>';
  const SPARK = '<svg viewBox="0 0 20 20" width="16" height="16"><path d="M10 0 L12 8 L20 10 L12 12 L10 20 L8 12 L0 10 L8 8 Z" fill="#b48cff"/></svg>';

  // petting: stroking back and forth over the mascot
  let petScore = 0, petTotal = 0, lastDir = 0, lastPetMove = 0, lastHeart = 0, downX = 0, downY = 0;
  svg.addEventListener("pointermove", (e) => {
    const now = performance.now();
    lastActive = now;
    if (mood === "sleepy") { setMood("poke", 600); return; }
    if (mood === "dizzy") return;
    const dx = e.movementX || 0;
    const dir = Math.sign(dx);
    if (dir && dir !== lastDir) { petScore += 12; lastDir = dir; }
    petScore += Math.abs(dx) * 0.6;
    petScore = Math.min(petScore, 200);
    lastPetMove = now;
    if (petScore > 50) {
      petTotal += Math.abs(dx);
      setMood(petTotal > 2500 ? "love" : "petting");
      if (now - lastHeart > (mood === "love" ? 180 : 420)) { particle(HEART, "heart"); lastHeart = now; }
    }
  });

  // poking: clicks without much movement
  let pokes = [];
  svg.addEventListener("pointerdown", (e) => { downX = e.clientX; downY = e.clientY; });
  svg.addEventListener("pointerup", (e) => {
    if (Math.hypot(e.clientX - downX, e.clientY - downY) > 8) return;
    const now = performance.now();
    lastActive = now;
    pokes = pokes.filter((t) => now - t < 1600).concat(now);
    if (pokes.length >= 5) { pokes = []; petTotal = 0; setMood("dizzy", 2400); for (let i = 0; i < 4; i++) particle(SPARK, "spark"); return; }
    if (mood === "dizzy") return;
    svg.classList.remove("is-poke"); void svg.offsetWidth;
    setMood("poke", 650);
    svg.classList.add("is-poke");
    particle(SPARK, "spark");
  });

  // eyes follow the cursor
  document.addEventListener("pointermove", (e) => {
    const r = svg.getBoundingClientRect();
    const cx = r.left + r.width / 2, cy = r.top + r.height * 0.58;
    const dx = e.clientX - cx, dy = e.clientY - cy;
    const d = Math.hypot(dx, dy) || 1;
    const k = Math.min(d / 300, 1) * 9;
    eyesG.setAttribute("transform", `translate(${(dx / d * k).toFixed(1)},${(dy / d * k).toFixed(1)})`);
    if (mood === "sleepy" && d < 140) { lastActive = performance.now(); setMood("poke", 600); }
  });

  // mood loop: blinking, calming down, falling asleep
  let nextBlink = performance.now() + 2500, lastZ = 0;
  function tick(now) {
    petScore *= 0.94;
    if (moodUntil && now > moodUntil) {
      moodUntil = 0;
      setMood(mood === "blink" || mood === "poke" || mood === "dizzy" ? "idle" : mood);
      if (mood !== "idle") setMood("idle");
    }
    if ((mood === "petting" || mood === "love") && now - lastPetMove > 500) {
      setMood("content", 1600);
    }
    if (mood === "idle" && now > nextBlink) {
      setMood("blink", 140);
      nextBlink = now + 2200 + Math.random() * 3800;
    }
    if (mood === "idle" && now - lastActive > 20000) setMood("sleepy");
    if (mood === "sleepy" && now - lastZ > 1300) {
      particle('<span class="z">z</span>', "zz");
      lastZ = now;
    }
    if (now - lastActive > 4000) petTotal = 0;
    requestAnimationFrame(tick);
  }
  requestAnimationFrame(tick);
})();
