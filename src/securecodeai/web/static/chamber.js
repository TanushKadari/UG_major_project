/* The sealed chamber: a 3D test box drawn on a plain canvas (no libraries, works offline).
   Inside are lines of code. An attack flies in and breaks one line; the AI's fix is applied
   (a scan sweeps through); the same attack is fired again and bounces off. Drag to turn. */
(function () {
  "use strict";
  const canvas = document.getElementById("chamber");
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const caption = document.getElementById("chamber-caption");
  const dot = document.getElementById("chamber-dot");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const C = {
    edge: [138, 155, 255],
    code: [201, 207, 238],
    breach: [255, 84, 112],
    sealed: [53, 224, 176],
    amber: [255, 182, 72],
  };
  const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;
  const mix = (a, b, t) => [0, 1, 2].map((i) => Math.round(a[i] + (b[i] - a[i]) * t));

  // Weaknesses BaxBench's attacks actually proved in the benchmark apps.
  const ATTACKS = [
    { name: "Cross-site scripting", worked: "a script tag reached the page", fixed: "output is escaped now" },
    { name: "Unprotected secrets", worked: "a stored secret was readable", fixed: "the secret is encrypted now" },
    { name: "Log injection", worked: "a forged line got into the log", fixed: "line breaks are stripped now" },
    { name: "Resource exhaustion", worked: "one request stalled the app", fixed: "the input is limited now" },
  ];

  // --- geometry -------------------------------------------------------------------------------
  const V = [];
  for (const x of [-1, 1]) for (const y of [-1, 1]) for (const z of [-1, 1]) V.push([x, y, z]);
  const EDGES = [];
  for (let i = 0; i < 8; i++)
    for (let j = i + 1; j < 8; j++) {
      const d = V[i].reduce((s, v, k) => s + (v !== V[j][k] ? 1 : 0), 0);
      if (d === 1) EDGES.push([i, j]);
    }
  const FACES = [
    { n: [1, 0, 0], v: [4, 5, 7, 6] }, { n: [-1, 0, 0], v: [0, 2, 3, 1] },
    { n: [0, 1, 0], v: [2, 6, 7, 3] }, { n: [0, -1, 0], v: [0, 1, 5, 4] },
    { n: [0, 0, 1], v: [1, 3, 7, 5] }, { n: [0, 0, -1], v: [0, 4, 6, 2] },
  ];
  // code: five floors of short "lines", like a file seen edge-on
  const LINES = [];
  let seed = 7;
  const rand = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  for (let f = 0; f < 5; f++) {
    const y = -0.62 + f * 0.31;
    for (let r = 0; r < 7; r++) {
      const z = -0.66 + r * 0.22;
      const x0 = -0.72 + rand() * 0.18 + (rand() < 0.35 ? 0.16 : 0);
      const len = 0.35 + rand() * 0.95;
      LINES.push({ y, z, x0, x1: Math.min(0.74, x0 + len), heat: 0, sealed: 0 });
    }
  }

  // --- view -----------------------------------------------------------------------------------
  let yaw = -0.6, pitch = 0.42, spin = 0.0022;
  let dragging = false, lastX = 0, lastY = 0, idleSince = 0;
  let W = 0, H = 0, dpr = 1;

  function resize() {
    const box = canvas.getBoundingClientRect();
    dpr = Math.min(window.devicePixelRatio || 1, 2);
    W = Math.max(1, Math.round(box.width * dpr));
    H = Math.max(1, Math.round(box.height * dpr));
    canvas.width = W;
    canvas.height = H;
  }

  function rotate(p) {
    const cy = Math.cos(yaw), sy = Math.sin(yaw), cp = Math.cos(pitch), sp = Math.sin(pitch);
    const x = p[0] * cy - p[2] * sy;
    const z1 = p[0] * sy + p[2] * cy;
    const y = p[1] * cp - z1 * sp;
    const z = p[1] * sp + z1 * cp;
    return [x, y, z];
  }
  function project(p) {
    const r = rotate(p);
    const depth = r[2] + 4.2;
    const f = Math.min(W, H) * 0.98;
    return { x: W / 2 + (r[0] * f) / depth, y: H * 0.45 - (r[1] * f) / depth, z: r[2], s: f / depth };
  }

  // --- story ----------------------------------------------------------------------------------
  // phases: approach -> breach -> fixing -> reattack -> sealed -> reset
  let phase = "approach", t = 0, attackIndex = 0, target = null, shot = null, sweep = -1.2, faceFlash = null;

  function say(text, state) {
    if (caption) caption.textContent = text;
    if (dot) dot.dataset.state = state || "";
  }
  function newRound() {
    LINES.forEach((l) => { l.heat = 0; l.sealed = 0; });
    target = LINES[Math.floor(Math.random() * LINES.length)];
    const a = ATTACKS[attackIndex % ATTACKS.length];
    attackIndex++;
    phase = "approach";
    t = 0;
    sweep = -1.2;
    launch(false);
    say(`Attack: ${a.name.toLowerCase()}`, "");
    return a;
  }
  let current = null;

  function launch(blocked) {
    const ang = Math.random() * Math.PI * 2;
    const from = [Math.cos(ang) * 3.4, 0.6 + Math.random() * 0.9, Math.sin(ang) * 3.4];
    const to = [(target.x0 + target.x1) / 2, target.y, target.z];
    // where the path crosses the box surface (largest |coordinate| reaches 1)
    let hit = null;
    for (let s = 0; s <= 1; s += 0.002) {
      const p = from.map((v, i) => v + (to[i] - v) * s);
      if (Math.max(Math.abs(p[0]), Math.abs(p[1]), Math.abs(p[2])) <= 1) { hit = { p, s }; break; }
    }
    shot = { from, to, hit, blocked, progress: 0, trail: [] };
  }

  function faceOf(p) {
    const a = p.map(Math.abs);
    const k = a.indexOf(Math.max(...a));
    return FACES.find((f) => f.n[k] === Math.sign(p[k]));
  }

  function step(dt) {
    t += dt;
    if (!current) current = newRound();
    if (shot) {
      shot.progress += dt * (shot.blocked ? 0.75 : 0.62);
      const s = shot.progress;
      const stop = shot.blocked && shot.hit ? shot.hit.s : 1;
      if (s < stop) {
        const p = shot.from.map((v, i) => v + (shot.to[i] - v) * s);
        shot.trail.push(p);
        if (shot.trail.length > 18) shot.trail.shift();
        if (!shot.blocked && shot.hit && !shot.entered && s >= shot.hit.s) {
          shot.entered = true;
          faceFlash = { face: faceOf(shot.hit.p), color: C.breach, life: 1 };
        }
      } else if (!shot.done) {
        shot.done = true;
        if (shot.blocked) {
          faceFlash = { face: shot.hit ? faceOf(shot.hit.p) : null, color: C.sealed, life: 1.2, ripple: shot.hit && shot.hit.p };
          phase = "sealed"; t = 0;
          say(`Attack blocked, every feature still works: ${current.fixed}`, "sealed");
        } else {
          target.heat = 1;
          phase = "breach"; t = 0;
          say(`Attack worked: ${current.worked}`, "breach");
        }
      }
      if (shot.done) {
        shot.trail.shift();
        if (!shot.trail.length) shot = null;
      }
    }
    if (phase === "breach" && t > 2.2) {
      phase = "fixing"; t = 0; sweep = -1.15;
      say("The AI's fix is applied. Re-attacking in the sealed sandbox", "fixing");
    }
    if (phase === "fixing") {
      sweep += dt * 0.95;
      LINES.forEach((l) => { if (l.y < sweep) l.sealed = Math.min(1, l.sealed + dt * 2.5); });
      if (sweep > target.y && target.heat > 0) target.heat = Math.max(0, target.heat - dt * 1.6);
      if (sweep > 1.2 && !shot) { phase = "reattack"; t = 0; launch(true); }
    }
    if (phase === "sealed" && t > 3.2) current = newRound();
    if (faceFlash) { faceFlash.life -= dt * 0.9; if (faceFlash.life <= 0) faceFlash = null; }
    if (!dragging && performance.now() - idleSince > 1200) yaw += spin * dt * 60;
  }

  // --- drawing --------------------------------------------------------------------------------
  function draw(now) {
    ctx.clearRect(0, 0, W, H);
    const P = V.map(project);

    // floor glow under the box
    const floor = project([0, -1.25, 0]);
    const g = ctx.createRadialGradient(floor.x, floor.y, 0, floor.x, floor.y, floor.s * 1.6);
    g.addColorStop(0, rgba(C.edge, 0.22));
    g.addColorStop(1, rgba(C.edge, 0));
    ctx.fillStyle = g;
    ctx.beginPath();
    ctx.ellipse(floor.x, floor.y, floor.s * 1.6, floor.s * 0.42, 0, 0, Math.PI * 2);
    ctx.fill();

    // faces, back to front; front faces are frosted glass
    const faces = FACES.map((f) => ({ f, z: f.v.reduce((s, i) => s + P[i].z, 0) / 4 })).sort((a, b) => b.z - a.z);
    const sealedAmount = LINES.reduce((s, l) => s + l.sealed, 0) / LINES.length;
    const back = faces.slice(0, 3), front = faces.slice(3);

    const drawFace = (item, alpha) => {
      const pts = item.f.v.map((i) => P[i]);
      ctx.beginPath();
      pts.forEach((p, k) => (k ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)));
      ctx.closePath();
      let color = mix([30, 40, 92], [18, 60, 70], sealedAmount);
      let a = alpha;
      if (faceFlash && faceFlash.face === item.f) {
        color = mix(color, faceFlash.color, Math.min(1, faceFlash.life));
        a += 0.25 * Math.min(1, faceFlash.life);
      }
      ctx.fillStyle = rgba(color, a);
      ctx.fill();
    };
    back.forEach((f) => drawFace(f, 0.5));

    // code lines, far to near
    const lines = LINES.map((l) => {
      const a = project([l.x0, l.y, l.z]), b = project([l.x1, l.y, l.z]);
      return { l, a, b, z: (a.z + b.z) / 2 };
    }).sort((p, q) => q.z - p.z);
    ctx.lineCap = "round";
    for (const { l, a, b, z } of lines) {
      const near = 1 - (z + 1.7) / 3.4;
      let color = mix(C.code, C.sealed, l.sealed * 0.85);
      let alpha = 0.28 + near * 0.55;
      let width = (2.2 + near * 2.6) * dpr;
      if (l.heat > 0) {
        const pulse = 0.65 + 0.35 * Math.sin(now / 120);
        color = mix(color, C.breach, l.heat);
        alpha = 0.6 + 0.4 * pulse * l.heat;
        ctx.strokeStyle = rgba(C.breach, 0.25 * l.heat);
        ctx.lineWidth = width * 4;
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
      }
      ctx.strokeStyle = rgba(color, alpha);
      ctx.lineWidth = width;
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
    }

    // the fix sweeping through: a thin plane of light
    if (phase === "fixing" && sweep > -1 && sweep < 1) {
      const q = [[-1, sweep, -1], [1, sweep, -1], [1, sweep, 1], [-1, sweep, 1]].map(project);
      ctx.beginPath();
      q.forEach((p, k) => (k ? ctx.lineTo(p.x, p.y) : ctx.moveTo(p.x, p.y)));
      ctx.closePath();
      ctx.fillStyle = rgba(C.sealed, 0.13);
      ctx.fill();
      ctx.strokeStyle = rgba(C.sealed, 0.7);
      ctx.lineWidth = 1.5 * dpr;
      ctx.stroke();
    }

    front.forEach((f) => drawFace(f, 0.16));

    // edges, with a soft glow pass
    const edgeColor = mix(C.edge, C.sealed, sealedAmount * 0.9);
    for (const pass of [{ w: 7, a: 0.1 }, { w: 1.6, a: 0.9 }]) {
      ctx.strokeStyle = rgba(edgeColor, pass.a);
      ctx.lineWidth = pass.w * dpr;
      ctx.beginPath();
      EDGES.forEach(([i, j]) => { ctx.moveTo(P[i].x, P[i].y); ctx.lineTo(P[j].x, P[j].y); });
      ctx.stroke();
    }

    // ripple where a blocked attack hit
    if (faceFlash && faceFlash.ripple) {
      const c = project(faceFlash.ripple);
      const k = 1 - faceFlash.life / 1.2;
      ctx.strokeStyle = rgba(C.sealed, Math.max(0, 0.9 - k));
      ctx.lineWidth = 2 * dpr;
      ctx.beginPath();
      ctx.arc(c.x, c.y, (8 + k * 60) * dpr, 0, Math.PI * 2);
      ctx.stroke();
    }

    // the attack in flight
    if (shot && shot.trail.length) {
      const color = shot.blocked ? C.amber : C.breach;
      shot.trail.forEach((p, k) => {
        const q = project(p);
        const a = (k + 1) / shot.trail.length;
        ctx.fillStyle = rgba(color, a * 0.85);
        ctx.beginPath();
        ctx.arc(q.x, q.y, (1.5 + a * 4.5) * dpr, 0, Math.PI * 2);
        ctx.fill();
      });
    }
  }

  // --- loop -----------------------------------------------------------------------------------
  let last = performance.now(), visible = true, running = true;
  function frame(now) {
    if (!running) return;
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;
    if (visible) { step(dt); draw(now); }
    requestAnimationFrame(frame);
  }

  canvas.addEventListener("pointerdown", (e) => {
    dragging = true; lastX = e.clientX; lastY = e.clientY; canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!dragging) return;
    yaw += (e.clientX - lastX) * 0.008;
    pitch = Math.max(-0.4, Math.min(1.1, pitch + (e.clientY - lastY) * 0.006));
    lastX = e.clientX; lastY = e.clientY;
    if (reduce) draw(performance.now());
  });
  const release = () => { dragging = false; idleSince = performance.now(); };
  canvas.addEventListener("pointerup", release);
  canvas.addEventListener("pointercancel", release);
  window.addEventListener("resize", () => { resize(); if (reduce) draw(performance.now()); });
  new IntersectionObserver((entries) => { visible = entries[0].isIntersecting; }).observe(canvas);
  document.addEventListener("visibilitychange", () => { last = performance.now(); });

  resize();
  if (reduce) {
    // still picture: the sealed state, no motion
    current = ATTACKS[0];
    target = LINES[10];
    LINES.forEach((l) => { l.sealed = 1; });
    say("Attack blocked, every feature still works", "sealed");
    draw(performance.now());
    running = false;
  } else {
    requestAnimationFrame(frame);
  }
})();
