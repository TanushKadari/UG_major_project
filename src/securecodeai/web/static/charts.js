/* A small chart kit for the results page: SVG drawn at the container's real width, redrawn on
   resize, every mark hoverable and keyboard-focusable, every chart backed by a plain table.
   No libraries, works offline. Labels always go in with textContent (data is untrusted). */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const C = {
    s1: "#257de0", s2: "#f47230", s3: "#00b894", ramp: ["#0f4a96", "#1b64be", "#257de0", "#519ced", "#84b9f3"],
    grid: "#e7e7e7", axis: "#c2c2c2", track: "#eef1f8", ink: "#141b47", ink2: "#4a5282", base: "#8f96b8",
  };

  function svgEl(tag, attrs, parent) {
    const node = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  }
  function text(parent, x, y, value, attrs) {
    const node = svgEl("text", { x, y, fill: C.ink, "font-size": 13, ...attrs }, parent);
    node.textContent = value;
    return node;
  }
  /** A horizontal bar with only its data end rounded (4px), anchored at x0. */
  function barPath(x0, y, w, h, r = 4) {
    if (w <= 0) return `M${x0} ${y}h0v${h}h0z`;
    const rr = Math.min(r, w, h / 2);
    return `M${x0} ${y}h${w - rr}a${rr} ${rr} 0 0 1 ${rr} ${rr}v${h - 2 * rr}a${rr} ${rr} 0 0 1 ${-rr} ${rr}h${-(w - rr)}z`;
  }
  const pct = (k, n) => (n ? Math.round((100 * k) / n) : 0);
  /** Wilson 95% range for k of n, as fractions. */
  function wilson(k, n) {
    if (!n) return [0, 0];
    const z = 1.96, p = k / n, d = 1 + (z * z) / n;
    const c = (p + (z * z) / (2 * n)) / d, h = (z * Math.sqrt((p * (1 - p)) / n + (z * z) / (4 * n * n))) / d;
    return [Math.max(0, c - h), Math.min(1, c + h)];
  }

  // ---------------- one tooltip for the whole page ----------------
  const tip = document.createElement("div");
  tip.className = "viz-tip";
  tip.hidden = true;
  document.addEventListener("DOMContentLoaded", () => document.body.appendChild(tip));
  function fillTip(title, rows) {
    tip.replaceChildren();
    const head = document.createElement("div");
    head.className = "viz-tip__title";
    head.textContent = title;
    tip.appendChild(head);
    rows.forEach(([value, label, color]) => {
      const row = document.createElement("div");
      row.className = "viz-tip__row";
      if (color) {
        const key = document.createElement("span");
        key.className = "viz-tip__key";
        key.style.background = color;
        row.appendChild(key);
      }
      const v = document.createElement("b");
      v.textContent = value;
      const l = document.createElement("span");
      l.textContent = label;
      row.append(v, l);
      tip.appendChild(row);
    });
  }
  function place(x, y) {
    tip.hidden = false;
    const w = tip.offsetWidth, h = tip.offsetHeight;
    let left = x + 14, top = y + 14;
    if (left + w > window.innerWidth - 8) left = x - w - 14;
    if (top + h > window.innerHeight - 8) top = y - h - 14;
    tip.style.transform = `translate(${Math.max(8, left)}px, ${Math.max(8, top)}px)`;
  }
  /** Make `node` show a tooltip on hover and keyboard focus. rows: [[value, label, color?]]. */
  function hover(node, title, rows, onClick) {
    node.setAttribute("tabindex", "0");
    node.setAttribute("role", onClick ? "button" : "img");
    node.setAttribute("aria-label", `${title}: ${rows.map((r) => `${r[1]} ${r[0]}`).join(", ")}`);
    node.classList.add("viz-hit");
    node.addEventListener("pointerenter", (e) => { fillTip(title, rows); place(e.clientX, e.clientY); });
    node.addEventListener("pointermove", (e) => place(e.clientX, e.clientY));
    node.addEventListener("pointerleave", () => { tip.hidden = true; });
    node.addEventListener("focus", () => {
      const r = node.getBoundingClientRect();
      fillTip(title, rows);
      place(r.right, r.top);
    });
    node.addEventListener("blur", () => { tip.hidden = true; });
    if (onClick) {
      node.style.cursor = "pointer";
      node.addEventListener("click", onClick);
      node.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onClick(e); } });
    }
  }

  // ---------------- drawing at the real width, redrawn on resize ----------------
  const drawers = new Map();
  const observer = "ResizeObserver" in window ? new ResizeObserver((entries) => {
    entries.forEach((entry) => {
      const item = drawers.get(entry.target);
      if (!item) return;
      const w = Math.round(entry.contentRect.width);
      if (w && w !== item.width) { item.width = w; item.draw(w); }
    });
  }) : null;
  function mount(el, draw) {
    const width = Math.max(280, Math.round(el.clientWidth || 600));
    drawers.set(el, { width, draw });
    if (observer) observer.observe(el);
    draw(width);
  }
  function canvas(el, width, height, label) {
    el.replaceChildren();
    const svg = svgEl("svg", { viewBox: `0 0 ${width} ${height}`, width, height, role: "group", "aria-label": label, class: "viz-svg" }, el);
    return svg;
  }
  function grow(node, attr, to) {
    if (reduce) return;
    node.animate([{ [attr]: 0 }, { [attr]: to }], { duration: 650, easing: "cubic-bezier(.2,.8,.2,1)" });
  }
  function legend(parent, items, x, y) {
    let cx = x;
    items.forEach(({ label, color, shape }) => {
      if (shape === "dot") svgEl("circle", { cx: cx + 5, cy: y - 4, r: 5, fill: color }, parent);
      else if (shape === "ring") svgEl("circle", { cx: cx + 5, cy: y - 4, r: 4.5, fill: "#fff", stroke: color, "stroke-width": 2 }, parent);
      else svgEl("rect", { x: cx, y: y - 10, width: 12, height: 12, rx: 2, fill: color }, parent);
      const t = text(parent, cx + 18, y, label, { fill: C.ink2, "font-size": 12.5 });
      cx += 18 + t.getComputedTextLength() + 20;
    });
  }
  const labelWidth = (w) => Math.min(210, Math.max(120, w * 0.3));
  const NARROW = 520; // below this width, labels sit above their marks instead of beside them

  // ---------------- 1. bars: "k of n" per item ----------------
  function bars(el, { rows, label, color = C.s1, onClick }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 0 : labelWidth(W), right = 72, rowH = narrow ? 72 : 46, top = 8, dy = narrow ? 34 : 0;
      const H = top + rows.length * rowH + 6;
      const svg = canvas(el, W, H, label);
      const plot = W - L - right;
      rows.forEach((r, i) => {
        const y0 = top + i * rowH, y = y0 + dy, share = r.total ? r.value / r.total : 0, w = Math.max(r.value ? 3 : 0, share * plot);
        const g = svgEl("g", {}, svg);
        text(g, 0, y0 + 19, r.label, { "font-weight": 600 });
        if (r.sub) text(g, 0, y0 + (narrow ? 34 : 36), r.sub, { fill: C.ink2, "font-size": 12 });
        svgEl("rect", { x: L, y: y + 8, width: plot, height: 18, rx: 4, fill: C.track }, g);
        const bar = svgEl("path", { d: barPath(L, y + 8, w, 18), fill: r.color || color }, g);
        grow(bar, "opacity", 1);
        text(g, L + plot + 10, y + (narrow ? 26 : 22), `${r.value}/${r.total}`, { "font-weight": 700 });
        if (!narrow) text(g, L + plot + 10, y + 38, `${pct(r.value, r.total)}%`, { fill: C.ink2, "font-size": 12 });
        const hit = svgEl("rect", { x: 0, y: y0, width: W, height: rowH, fill: "transparent" }, g);
        hover(hit, r.label, r.tip || [[`${r.value} of ${r.total}`, "found"]], onClick ? () => onClick(r) : null);
      });
    });
  }

  // ---------------- 2. stacked bars with a legend ----------------
  function stack(el, { rows, keys, label }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 0 : labelWidth(W), right = narrow ? 0 : 104, rowH = narrow ? 62 : 44;
      const top = narrow ? 30 + 20 * (keys.length - 1) : 30;
      const H = top + rows.length * rowH + 4;
      const svg = canvas(el, W, H, label);
      if (narrow) keys.forEach((k, j) => legend(svg, [{ label: k.label, color: k.color }], 0, 14 + 20 * j));
      else legend(svg, keys.map((k) => ({ label: k.label, color: k.color })), 0, 14);
      const plot = W - L - right;
      const max = Math.max(1, ...rows.map((r) => keys.reduce((s, k) => s + (r.parts[k.key] || 0), 0)));
      rows.forEach((r, i) => {
        const y0 = top + i * rowH, y = y0 + (narrow ? 18 : 0);
        text(svg, 0, y0 + (narrow ? 12 : 22), r.label + (narrow && r.note ? `, ${r.note}` : ""), { "font-weight": 600 });
        let x = L;
        const total = keys.reduce((s, k) => s + (r.parts[k.key] || 0), 0);
        keys.forEach((k, j) => {
          const v = r.parts[k.key] || 0;
          if (!v) return;
          const w = (v / max) * plot;
          const last = keys.slice(j + 1).every((n) => !(r.parts[n.key] || 0));
          const seg = svgEl("path", { d: last ? barPath(x, y + 8, Math.max(1, w - 2), 22) : `M${x} ${y + 8}h${Math.max(1, w - 2)}v22h${-Math.max(1, w - 2)}z`, fill: k.color }, svg);
          if (w > 26) text(svg, x + (w - 2) / 2, y + 23.5, String(v), { "text-anchor": "middle", fill: k.ink || "#fff", "font-size": 12, "font-weight": 700, "pointer-events": "none" });
          hover(seg, `${r.label}: ${k.label}`, [[`${v} of ${total}`, "findings"]]);
          x += w;
        });
        if (!total) text(svg, L, y + 23, "no findings", { fill: C.ink2, "font-size": 12 });
        if (r.note && !narrow) text(svg, L + plot + 10, y + 23, r.note, { fill: C.ink2, "font-size": 12.5 });
      });
    });
  }

  // ---------------- 3. funnel: where attempts dropped out ----------------
  function funnel(el, { stages, split, label }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 0 : labelWidth(W) + 10, right = narrow ? 44 : 70, rowH = narrow ? 70 : 50, top = 6;
      const H = top + stages.length * rowH + (split ? (narrow ? 56 : 36) : 4);
      const svg = canvas(el, W, H, label);
      const plot = W - L - right, first = Math.max(1, stages[0].value);
      stages.forEach((s, i) => {
        const y0 = top + i * rowH, y = y0 + (narrow ? 30 : 0), w = Math.max(s.value ? 3 : 0, (s.value / first) * plot);
        const g = svgEl("g", {}, svg);
        text(g, 0, y0 + (narrow ? 14 : 20), s.label + (narrow && i > 0 && stages[i - 1].value ? ` (${pct(s.value, stages[i - 1].value)}%)` : ""), { "font-weight": 600 });
        if (s.sub) text(g, 0, y0 + (narrow ? 29 : 37), s.sub, { fill: C.ink2, "font-size": 12 });
        if (split && split.index === i) {
          const wHeld = (split.held / first) * plot;
          const held = svgEl("path", { d: `M${L} ${y + 8}h${Math.max(1, wHeld - 2)}v24h${-Math.max(1, wHeld - 2)}z`, fill: C.s1 }, g);
          const wrong = svgEl("path", { d: barPath(L + wHeld, y + 8, Math.max(2, w - wHeld), 24), fill: C.s2 }, g);
          if (wHeld > 30) text(g, L + wHeld / 2, y + 24.5, `${split.held} held`, { "text-anchor": "middle", fill: "#fff", "font-size": 12, "font-weight": 700, "pointer-events": "none" });
          if (w - wHeld > 60) text(g, L + wHeld + (w - wHeld) / 2, y + 24.5, narrow ? `${s.value - split.held} wrong` : `${s.value - split.held} still wrong`, { "text-anchor": "middle", fill: "#fff", "font-size": 12, "font-weight": 700, "pointer-events": "none" });
          hover(held, s.label, [[String(split.held), "were accepted by every gate", C.s1]]);
          hover(wrong, s.label, [[String(s.value - split.held), "passed every static check but the attack or a feature test rejected them", C.s2]]);
          grow(held, "opacity", 1);
        } else {
          const bar = svgEl("path", { d: barPath(L, y + 8, w, 24), fill: s.color || C.ramp[Math.min(i, C.ramp.length - 1)] }, g);
          grow(bar, "opacity", 1);
          hover(bar, s.label, s.tip || [[String(s.value), "attempts"]]);
        }
        text(g, L + w + 10, y + 25, String(s.value), { "font-weight": 700 });
        if (!narrow && i > 0 && stages[i - 1].value) text(g, W - 4, y + 25, `${pct(s.value, stages[i - 1].value)}%`, { "text-anchor": "end", fill: C.ink2, "font-size": 12 });
      });
      if (split) {
        const y = top + stages.length * rowH + 18;
        if (narrow) {
          legend(svg, [{ label: "accepted by every gate", color: C.s1 }], 0, y);
          legend(svg, [{ label: "passed static checks, still wrong", color: C.s2 }], 0, y + 20);
        } else legend(svg, [{ label: "accepted by every gate", color: C.s1 }, { label: "passed static checks, still wrong", color: C.s2 }], L, y);
      }
    });
  }

  // ---------------- 4. before -> after on a 0-100% scale, with 95% ranges ----------------
  function axis(svg, L, plot, y0, y1, ticks = [0, 25, 50, 75, 100]) {
    ticks.forEach((t) => {
      const x = L + (t / 100) * plot;
      svgEl("line", { x1: x, x2: x, y1: y0, y2: y1, stroke: C.grid }, svg);
      text(svg, x, y1 + 16, `${t}%`, { "text-anchor": "middle", fill: C.ink2, "font-size": 11.5 });
    });
  }
  function dumbbell(el, { rows, label }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 14 : labelWidth(W) + 20, right = 24, rowH = narrow ? 84 : 58, top = narrow ? 50 : 30;
      const H = top + rows.length * rowH + 26;
      const svg = canvas(el, W, H, label);
      const plot = W - L - right, X = (f) => L + f * plot;
      if (narrow) {
        legend(svg, [{ label: "before fixing", color: C.base, shape: "ring" }], 0, 14);
        legend(svg, [{ label: "after fixing, with 95% range", color: C.s1, shape: "dot" }], 0, 34);
      } else legend(svg, [{ label: "before fixing", color: C.base, shape: "ring" }, { label: "after fixing, with 95% range", color: C.s1, shape: "dot" }], 0, 14);
      axis(svg, L, plot, top - 4, top + rows.length * rowH);
      svgEl("defs", {}, svg).innerHTML = `<marker id="viz-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0 0L10 5L0 10z" fill="${C.s1}"/></marker>`;
      rows.forEach((r, i) => {
        const y = top + i * rowH + (narrow ? 60 : 26), b = r.before / r.total, a = r.after / r.total, [lo, hi] = wilson(r.after, r.total);
        const g = svgEl("g", {}, svg);
        if (narrow) text(g, 0, y - 38, `${r.label}${r.sub ? `, ${r.sub}` : ""}`, { "font-weight": 600 });
        else {
          text(g, 0, y - 2, r.label, { "font-weight": 600 });
          if (r.sub) text(g, 0, y + 15, r.sub, { fill: C.ink2, "font-size": 12 });
        }
        svgEl("line", { x1: X(lo), x2: X(hi), y1: y, y2: y, stroke: C.s1, "stroke-width": 2, opacity: 0.35 }, g);
        [lo, hi].forEach((v) => svgEl("line", { x1: X(v), x2: X(v), y1: y - 6, y2: y + 6, stroke: C.s1, "stroke-width": 2, opacity: 0.35 }, g));
        if (a - b > 0.02) svgEl("line", { x1: X(b) + 7, x2: X(a) - 9, y1: y, y2: y, stroke: C.s1, "stroke-width": 2, "marker-end": "url(#viz-arrow)" }, g);
        svgEl("circle", { cx: X(b), cy: y, r: 6, fill: "#fff", stroke: C.base, "stroke-width": 2.5 }, g);
        const dot = svgEl("circle", { cx: X(a), cy: y, r: 7, fill: C.s1, stroke: "#fff", "stroke-width": 2 }, g);
        text(g, X(b) - (a - b < 0.12 ? 8 : 0), y - 12, `${pct(r.before, r.total)}%`, { "text-anchor": a - b < 0.12 ? "end" : "middle", fill: C.ink2, "font-size": 12 });
        text(g, X(a), y - 12, `${pct(r.after, r.total)}%`, { "text-anchor": "middle", "font-weight": 700, "font-size": 12.5 });
        grow(dot, "opacity", 1);
        const hit = svgEl("rect", { x: 0, y: y - (narrow ? 52 : 26), width: W, height: rowH - 4, fill: "transparent" }, g);
        hover(hit, r.label, [
          [`${r.before} of ${r.total}`, "correct and secure before", C.base],
          [`${r.after} of ${r.total}`, "after fixing", C.s1],
          [`${Math.round(lo * 100)}–${Math.round(hi * 100)}%`, "95% range after"],
          ...(r.tip || []),
        ]);
      });
    });
  }

  // ---------------- 5. two rates per row with 95% ranges (group vs baseline) ----------------
  function ranges(el, { rows, label, names = ["This prompt or model", "Baseline, same tasks"] }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 14 : labelWidth(W) + 30, right = 24, rowH = narrow ? 92 : 62, top = narrow ? 50 : 30;
      const H = top + rows.length * rowH + 26;
      const svg = canvas(el, W, H, label);
      const plot = W - L - right, X = (f) => L + f * plot;
      if (narrow) {
        legend(svg, [{ label: names[0], color: C.s1, shape: "dot" }], 0, 14);
        legend(svg, [{ label: names[1], color: C.base, shape: "ring" }], 0, 34);
      } else legend(svg, [{ label: names[0], color: C.s1, shape: "dot" }, { label: names[1], color: C.base, shape: "ring" }], 0, 14);
      axis(svg, L, plot, top - 4, top + rows.length * rowH);
      rows.forEach((r, i) => {
        const y = top + i * rowH + (narrow ? 58 : 22), g = svgEl("g", {}, svg);
        text(g, 0, narrow ? y - 40 : y + 2, r.label, { "font-weight": 600 });
        if (r.sub) text(g, 0, narrow ? y - 24 : y + 19, r.sub, { fill: C.ink2, "font-size": 12 });
        [[r.base, y + 14, C.base, true], [r.value, y, C.s1, false]].forEach(([v, yy, color, ring]) => {
          const [lo, hi] = wilson(v.k, v.n), p = v.n ? v.k / v.n : 0;
          svgEl("line", { x1: X(lo), x2: X(hi), y1: yy, y2: yy, stroke: color, "stroke-width": 2, opacity: ring ? 0.7 : 0.45 }, g);
          [lo, hi].forEach((e) => svgEl("line", { x1: X(e), x2: X(e), y1: yy - 5, y2: yy + 5, stroke: color, "stroke-width": 2, opacity: ring ? 0.7 : 0.45 }, g));
          svgEl("circle", ring ? { cx: X(p), cy: yy, r: 5.5, fill: "#fff", stroke: color, "stroke-width": 2.5 } : { cx: X(p), cy: yy, r: 7, fill: color, stroke: "#fff", "stroke-width": 2 }, g);
          if (!ring) text(g, X(p), yy - 11, `${pct(v.k, v.n)}%`, { "text-anchor": "middle", "font-weight": 700, "font-size": 12.5 });
        });
        const hit = svgEl("rect", { x: 0, y: y - (narrow ? 56 : 22), width: W, height: rowH - 4, fill: "transparent" }, g);
        const [lo, hi] = wilson(r.value.k, r.value.n), [blo, bhi] = wilson(r.base.k, r.base.n);
        hover(hit, r.label, [
          [`${r.value.k} of ${r.value.n} (${Math.round(lo * 100)}–${Math.round(hi * 100)}%)`, names[0].toLowerCase(), C.s1],
          [`${r.base.k} of ${r.base.n} (${Math.round(blo * 100)}–${Math.round(bhi * 100)}%)`, names[1].toLowerCase(), C.base],
          ...(r.tip || []),
        ]);
      });
    });
  }

  // ---------------- 6. paired bars: without vs with, per group ----------------
  function paired(el, { rows, label, names = ["Without", "With"], unit = "" }) {
    mount(el, (W) => {
      const narrow = W < NARROW, L = narrow ? 0 : labelWidth(W), right = 64, rowH = narrow ? 84 : 60, top = narrow ? 50 : 30;
      const H = top + rows.length * rowH + 4;
      const svg = canvas(el, W, H, label);
      if (narrow) {
        legend(svg, [{ label: names[0], color: C.s1 }], 0, 14);
        legend(svg, [{ label: names[1], color: C.s2 }], 0, 34);
      } else legend(svg, [{ label: names[0], color: C.s1 }, { label: names[1], color: C.s2 }], 0, 14);
      const plot = W - L - right, max = Math.max(1, ...rows.map((r) => r.max || Math.max(r.a, r.b)));
      rows.forEach((r, i) => {
        const y0 = top + i * rowH, y = y0 + (narrow ? 24 : 0), g = svgEl("g", {}, svg);
        text(g, 0, y0 + (narrow ? 14 : 22), r.label + (narrow && r.sub ? `, ${r.sub}` : ""), { "font-weight": 600 });
        if (r.sub && !narrow) text(g, 0, y0 + 39, r.sub, { fill: C.ink2, "font-size": 12 });
        [[r.a, 6, C.s1], [r.b, 28, C.s2]].forEach(([v, dy, color]) => {
          svgEl("path", { d: barPath(L, y + dy, Math.max(v ? 3 : 0, (v / max) * plot), 18), fill: color }, g);
          text(g, L + (v / max) * plot + 8, y + dy + 14, `${v}${r.max ? ` of ${r.max}` : unit}`, { "font-size": 12.5, "font-weight": 700 });
        });
        const hit = svgEl("rect", { x: 0, y: y0, width: W, height: rowH - 4, fill: "transparent" }, g);
        hover(hit, r.label, [[String(r.a), names[0].toLowerCase(), C.s1], [String(r.b), names[1].toLowerCase(), C.s2], ...(r.tip || [])]);
      });
    });
  }

  // ---------------- 7. reliability: stated score vs share that was real ----------------
  function reliability(el, { series, label }) {
    const hidden = new Set();
    mount(el, function draw(W) {
      const size = Math.min(W, 440), padL = 52, padB = 44, padR = 16;
      const legendRows = W < NARROW ? series.length : 1, padT = 22 + 20 * legendRows;
      const plot = size - padL - padR, H = padT + plot + padB;
      const svg = canvas(el, W, H, label);
      const X = (v) => padL + v * plot, Y = (v) => padT + (1 - v) * plot;
      // legend doubles as a toggle
      let lx = 0;
      series.forEach((s, si) => {
        const ly = legendRows > 1 ? si * 20 : 0;
        if (legendRows > 1) lx = 0;
        const g = svgEl("g", { class: "viz-legend-item", opacity: hidden.has(s.name) ? 0.35 : 1 }, svg);
        svgEl("circle", { cx: lx + 6, cy: 12 + ly, r: 6, fill: s.color }, g);
        const t = text(g, lx + 18, 16 + ly, s.name, { fill: C.ink2, "font-size": 12.5 });
        const w = 18 + t.getComputedTextLength() + 18;
        const hit = svgEl("rect", { x: lx, y: ly, width: w, height: 22, fill: "transparent" }, g);
        hover(hit, s.name, [[hidden.has(s.name) ? "hidden" : "shown", "click to toggle"]], () => {
          if (hidden.has(s.name)) hidden.delete(s.name); else hidden.add(s.name);
          draw(W);
        });
        lx += w;
      });
      [0, 0.2, 0.4, 0.6, 0.8, 1].forEach((t) => {
        svgEl("line", { x1: X(t), x2: X(t), y1: Y(0), y2: Y(1), stroke: C.grid }, svg);
        svgEl("line", { x1: X(0), x2: X(1), y1: Y(t), y2: Y(t), stroke: C.grid }, svg);
        text(svg, X(t), Y(0) + 16, `${t * 100}%`, { "text-anchor": "middle", fill: C.ink2, "font-size": 11.5 });
        text(svg, X(0) - 8, Y(t) + 4, `${t * 100}%`, { "text-anchor": "end", fill: C.ink2, "font-size": 11.5 });
      });
      svgEl("line", { x1: X(0), y1: Y(0), x2: X(1), y2: Y(1), stroke: C.axis, "stroke-dasharray": "5 5", "stroke-width": 1.5 }, svg);
      text(svg, X(0.3), Y(0.3) - 6, "perfectly calibrated", { fill: C.ink2, "font-size": 11.5, transform: `rotate(-45 ${X(0.3)} ${Y(0.3) - 6})` });
      text(svg, padL + plot / 2, H - 6, "Score the method gave", { "text-anchor": "middle", fill: C.ink2, "font-size": 12 });
      text(svg, 14, padT + plot / 2, "Share that were real", { "text-anchor": "middle", fill: C.ink2, "font-size": 12, transform: `rotate(-90 14 ${padT + plot / 2})` });
      series.filter((s) => !hidden.has(s.name)).forEach((s) => {
        const pts = s.bins.filter((b) => b.findings);
        pts.forEach((b) => {
          const r = 4 + Math.sqrt(b.findings) * 1.6;
          const c = svgEl("circle", { cx: X(b.average_score), cy: Y(b.share_real), r, fill: s.color, "fill-opacity": 0.85, stroke: "#fff", "stroke-width": 2 }, svg);
          hover(c, `${s.name}, scores ${b.range}`, [
            [String(b.findings), "findings in this range", s.color],
            [`${Math.round(b.average_score * 100)}%`, "average score given"],
            [`${Math.round(b.share_real * 100)}%`, "were real"],
          ]);
        });
      });
    });
  }

  // ---------------- 8. heat table (HTML): shaded by share ----------------
  const RAMP = ["#f4f8fe", "#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac"];
  function shade(share) {
    if (share == null || Number.isNaN(share)) return ["transparent", C.ink];
    const i = Math.min(RAMP.length - 1, Math.round(share * (RAMP.length - 1)));
    return [RAMP[i], i >= 4 ? "#fff" : C.ink];
  }

  /** A plain table from {head:[...], rows:[[...]]}. */
  function table(spec) {
    const t = document.createElement("table");
    t.className = "viz-table";
    const thead = t.createTHead().insertRow();
    spec.head.forEach((h) => { const th = document.createElement("th"); th.scope = "col"; th.textContent = h; thead.appendChild(th); });
    const body = t.createTBody();
    spec.rows.forEach((r) => { const tr = body.insertRow(); r.forEach((c) => { tr.insertCell().textContent = c; }); });
    return t;
  }

  window.SCAICharts = { bars, stack, funnel, dumbbell, ranges, paired, reliability, table, shade, wilson, colors: C, hover };
})();
