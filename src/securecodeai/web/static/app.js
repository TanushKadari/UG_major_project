/* SecureCodeAI demo page: talks to the local server (web/api.py). No framework, no build step. */
(function () {
  "use strict";
  const $ = (sel, root = document) => root.querySelector(sel);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const pct = (part, whole) => (whole ? `${Math.round((100 * part) / whole)}%` : "-");

  async function get(url) {
    const r = await fetch(url);
    const data = await r.json();
    if (!r.ok || data.error) throw new Error(data.error || r.statusText);
    return data;
  }
  async function post(url, body) {
    const r = await fetch(url, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    return r.json();
  }

  const GATE_NAMES = { apply: "Applies", honest: "No cheating", rescan: "Scanners agree", exploit: "Attack fails", regression: "Features pass" };
  const STATUS_TEXT = {
    verified: ["Verified: the attack fails and features pass", "good"],
    "verified-scanner-disagrees": ["Verified (a scanner still flags it)", "good"],
    "verified-static": ["Passed the static checks; no attack could test it", "maybe"],
    "fixed-earlier": ["Already fixed by an earlier fix", "good"],
    unverified: ["Nothing could confirm it", "maybe"],
    rejected: ["Rejected by the checks", "bad"],
    error: ["The AI gave no usable fix", "bad"],
  };
  const statusBadge = (s) => {
    const [text, kind] = STATUS_TEXT[s] || [s || "-", "maybe"];
    return `<span class="verdict verdict--${kind}">${esc(text)}</span>`;
  };
  const gatesHtml = (gates) => {
    const by = Object.fromEntries((gates || []).map((g) => [g.gate, g]));
    return `<div class="gates">${Object.keys(GATE_NAMES)
      .map((k) => {
        const g = by[k];
        const state = g ? g.status : "skipped";
        return `<div class="gate gate--${esc(state)}" title="${esc(g ? g.summary : "not run")}"><b>${GATE_NAMES[k]}</b>${esc(state === "skipped" ? "not run" : state)}</div>`;
      })
      .join("")}</div>`;
  };
  const diffHtml = (diff) =>
    diff
      ? `<pre class="diff">${diff
          .split("\n")
          .map((l) => {
            const cls = l.startsWith("@@") ? "hunk" : l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : "";
            return cls ? `<span class="${cls}">${esc(l)}</span>` : esc(l);
          })
          .join("\n")}</pre>`
      : "";

  // ---------------- navigation shadow ----------------
  const nav = $("#nav");
  window.addEventListener("scroll", () => nav.classList.toggle("nav--scrolled", window.scrollY > 10), { passive: true });

  // ---------------- status ----------------
  let aiReady = false;
  get("/api/status")
    .then((s) => {
      $("#version").textContent = `v${s.version}`;
      const pill = $("#ai-pill");
      aiReady = Boolean(s.ai);
      pill.textContent = s.ai ? `AI: ${s.ai.replace(/^gemini:/, "")}` : "AI: not set up";
      pill.classList.add(s.ai ? "pill--on" : "pill--off");
      pill.title = s.ai ? "The AI reviewer and fixer are available" : s.ai_reason || "";
      if (!s.ai) {
        $("#use-ai").disabled = true;
        $("#ai-toggle-wrap").title = "Set up the AI (GEMINI_API_KEY in .env) to use the reviewer";
      }
    })
    .catch(() => {});

  // ---------------- headline facts + results ----------------
  function headlineNumbers(summary) {
    const det = summary.detection || [];
    let proven = 0, scanners = 0, ai = 0, triagedFalse = 0, plainFalse = 0;
    det.forEach((d) => {
      proven += d.proven_attacks;
      scanners += (d.sets.scanners || {}).detected || 0;
      ai += (d.sets.ai || {}).detected || 0;
      plainFalse += (d.sets.combined || {}).false || 0;
      triagedFalse += (d.sets["combined-triaged"] || {}).false || 0;
    });
    const proven_repairs = (summary.repair || []).filter((r) => r.target === "proven");
    const best = proven_repairs.reduce((a, r) => (!a || r.secure_after / r.apps_total > a.secure_after / a.apps_total ? r : a), null);
    let claims = 0, falseClaims = 0, staticOk = 0, staticWrong = 0;
    proven_repairs.forEach((r) => {
      const s = r.attempt_stats || {};
      claims += s.claimed_fixed || 0; falseClaims += s.false_claims || 0;
      staticOk += s.static_ok || 0; staticWrong += s.static_ok_but_wrong || 0;
    });
    const apps = (summary.apps || []).filter((a) => !/safety reminder|planted comment/.test(a.model));
    const total = apps.reduce((s, a) => s + a.apps, 0);
    return { proven, scanners, ai, plainFalse, triagedFalse, best, claims, falseClaims, staticOk, staticWrong, total };
  }

  get("/api/summary")
    .then((summary) => {
      const n = headlineNumbers(summary);
      const facts = [];
      if (n.best) facts.push(["fact--sealed", `${pct(n.best.secure_before, n.best.apps_total)} → ${pct(n.best.secure_after, n.best.apps_total)}`, `of AI-written apps correct and secure, before and after SecureCodeAI (${n.best.variant} settings, BaxBench's measure)`]);
      if (n.proven) facts.push(["fact--breach", `${n.scanners} of ${n.proven}`, `weaknesses proven by attacks that Bandit and Semgrep found; the AI reviewer found ${n.ai}`]);
      if (n.claims) facts.push(["", pct(n.falseClaims, n.claims), `of the AI's "it's fixed" claims were false; only attacking the app showed it`]);
      if (facts.length) {
        $("#facts").innerHTML = facts.map(([cls, v, t]) => `<div class="fact ${cls}"><dt>${esc(v)}</dt><dd>${esc(t)}</dd></div>`).join("");
        $("#facts").hidden = false;
      }
      const cards = [];
      if (n.best) {
        const harm = n.best.attacks_new || n.best.works_lost
          ? `Fixes opened ${n.best.attacks_new} new hole(s) and broke ${n.best.works_lost} app(s).`
          : "No accepted fix opened a new hole or broke a feature.";
        cards.push([`${n.best.secure_before} → ${n.best.secure_after}`, `apps correct and secure out of ${n.best.apps_total}, before and after fixing (${n.best.variant} settings). ${harm}`]);
      }
      if (n.proven) cards.push([`${n.ai} / ${n.proven}`, `proven weaknesses the AI reviewer found. Bandit and Semgrep found ${n.scanners}. AI triage cut scanner-plus-AI false alarms from ${n.plainFalse} to ${n.triagedFalse}.`]);
      if (n.staticOk) cards.push([pct(n.staticWrong, n.staticOk), `of fixes that passed the static checks were still wrong (${n.staticWrong} of ${n.staticOk}). Static re-scanning alone would have accepted them.`]);
      $("#headline-grid").innerHTML = cards.map(([v, t]) => `<div class="headline"><div class="headline__value">${esc(v)}</div><p>${esc(t)}</p></div>`).join("");
      if (n.total) $("#bench-lead").textContent = `${n.total} apps written by AI from BaxBench tasks, plus any prompt and model variants. BaxBench's own attacks and feature tests decide what is broken and whether a fix held. Select an app to see its code, the attacks, what SecureCodeAI found and every fix attempt.`;
    })
    .catch(() => {
      $("#headline-grid").innerHTML = `<p class="notice">No results yet. Run <code>securecodeai bench report</code>, then reload.</p>`;
    });

  // ---------------- figures + confidence ----------------
  const FIGURE_TITLES = {
    detection_found: "Weaknesses found, out of those the attacks proved",
    detection_findings: "What the findings turned out to be",
    detection_by_weakness: "Proven weaknesses by kind",
    fixing_secure: "Correct and secure apps, before and after",
    fixing_checks: "The AI's claims against the checks",
    fixing_by_weakness: "Fixes that held up, by kind of weakness",
    apps_compared: "Other prompts and models vs the baseline",
    injection: "Planted comments vs the AI reviewer",
    confidence: "Which score predicts real findings best",
  };
  async function loadFigures(set) {
    try {
      const data = await get(`/api/figures${set ? `?set=${encodeURIComponent(set)}` : ""}`);
      const select = $("#fig-set");
      if (select.options.length === 1) data.sets.forEach((s) => select.add(new Option(s.replace("sample", "Sample "), s)));
      const order = Object.keys(FIGURE_TITLES);
      const rank = (f) => { const i = order.findIndex((k) => f.startsWith(k)); return i < 0 ? 99 : i; };
      data.figures.sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
      $("#figures").innerHTML = data.figures.length
        ? data.figures
            .map((f) => `<figure class="figure"><img src="${esc(data.base + f)}.png" alt="${esc(FIGURE_TITLES[f] || f)}" loading="lazy"><figcaption><a href="${esc(data.base + f)}.svg" target="_blank" rel="noopener">${esc(FIGURE_TITLES[f] || f.replace(/_/g, " "))}</a>, <a href="${esc(data.base + f)}.csv">numbers (CSV)</a></figcaption></figure>`)
            .join("")
        : `<p class="notice">No figures for these apps yet. Run <code>securecodeai bench charts</code>.</p>`;
    } catch (e) {
      $("#figures").innerHTML = `<p class="notice">${esc(e.message)}</p>`;
    }
  }
  $("#fig-set").addEventListener("change", (e) => loadFigures(e.target.value));
  loadFigures("");

  get("/api/confidence")
    .then((c) => {
      if (!c.methods) return;
      const rows = Object.entries(c.methods)
        .map(([name, m]) => `<tr><td>${esc(name)}</td><td>${m.brier.toFixed(3)}</td><td>${m.auc == null ? "-" : m.auc.toFixed(2)}</td></tr>`)
        .join("");
      $("#confidence").innerHTML = `<h3>How sure should we be about a finding?</h3>
        <p>${c.examples} findings were labelled by BaxBench's attacks (${c.real} real, ${c.false_alarms} false alarms). Each score below was tested on apps it never saw. Lower Brier means the score's percentages match reality better; AUC is how often a real finding scores above a false one.</p>
        <table><thead><tr><th>Score</th><th>Brier</th><th>AUC</th></tr></thead><tbody>${rows}</tbody></table>
        <p>Small data set: this shows the method, not a final number.</p>`;
    })
    .catch(() => {});

  // ---------------- live scanner ----------------
  const code = $("#code"), gutter = $("#gutter");
  const syncGutter = () => {
    const n = Math.max(1, code.value.split("\n").length);
    gutter.textContent = Array.from({ length: n }, (_, i) => i + 1).join("\n");
  };
  code.addEventListener("input", syncGutter);
  code.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      const s = code.selectionStart;
      code.setRangeText("    ", s, code.selectionEnd, "end");
      syncGutter();
    }
  });

  const EXAMPLE = `import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)
app.secret_key = "dev-secret-123"


def db():
    return sqlite3.connect("shop.db")


@app.route("/product")
def product():
    name = request.args.get("name", "")
    rows = db().execute(f"SELECT name, price FROM products WHERE name = '{name}'").fetchall()
    return render_template_string("<h1>Results for " + name + "</h1>" + str(rows))


@app.route("/discount")
def discount():
    rule = request.args.get("rule", "0")
    return {"discount": eval(rule)}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
`;
  $("#load-example").addEventListener("click", () => {
    code.value = EXAMPLE;
    syncGutter();
    code.focus();
  });

  let lastScan = null, lastCode = "";
  const findings = $("#findings");

  $("#scan-btn").addEventListener("click", async () => {
    const btn = $("#scan-btn");
    const useAi = $("#use-ai").checked && aiReady;
    if (!code.value.trim()) {
      findings.innerHTML = `<div class="empty"><p class="empty__title">Nothing to scan</p><p>Paste a Python file or load the example first.</p></div>`;
      return;
    }
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner" aria-hidden="true"></span> Scanning`;
    findings.innerHTML = `<div class="empty"><p class="empty__title">Scanning…</p><p>${useAi ? "Bandit, Semgrep and the AI reviewer are reading the code. The AI takes a few seconds." : "Bandit and Semgrep are reading the code."}</p></div>`;
    try {
      lastCode = code.value;
      const data = await post("/api/scan", { code: lastCode, ai: useAi });
      if (data.error) throw new Error(data.error);
      lastScan = data;
      renderFindings(data, useAi);
    } catch (e) {
      findings.innerHTML = `<div class="empty"><p class="empty__title">The scan didn't finish</p><p>${esc(e.message)}</p></div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Scan";
    }
  });

  function renderFindings(data, useAi) {
    const tools = data.tools.map((t) => `${t.name}${t.status === "ok" ? "" : ` (${t.status})`}`).join(", ");
    if (!data.issues.length) {
      findings.innerHTML = `<div class="findings__head"><strong>No issues found</strong><span class="findings__tools">${esc(tools)}</span></div><div class="empty"><p>Nothing reported. That isn't proof of safety: the benchmark shows scanners miss most proven weaknesses${useAi ? "" : ", so try again with the AI reviewer"}.</p></div>`;
      return;
    }
    findings.innerHTML = `<div class="findings__head"><strong>${data.issues.length} issue${data.issues.length > 1 ? "s" : ""}</strong><span class="findings__tools">${esc(tools)}</span></div>` +
      data.issues
        .map((i, k) => `<div class="issue">
          <button class="issue__btn" type="button" aria-expanded="false" aria-controls="issue-${k}">
            <span class="sev sev--${esc(i.severity)}">${esc(i.severity)}</span>
            <span><span class="issue__title">${esc(i.title)}</span><br><span class="issue__meta">${esc([i.cwe, i.cwe_name].filter(Boolean).join(" "))}, found by ${esc(i.tools.join(" and "))}${i.evidence ? `, evidence ${esc(i.evidence)}` : ""}</span></span>
            <span class="issue__line">${i.line ? `line ${i.line}` : ""}</span>
          </button>
          <div class="issue__detail" id="issue-${k}" hidden>
            ${i.messages.map((m) => `<p>${esc(m)}</p>`).join("")}
            ${i.fixes.length ? `<p><b>Suggested:</b> ${esc(i.fixes[0])}</p>` : ""}
            ${["critical", "high", "medium"].includes(i.severity) && i.cwe !== "CWE-605"
              ? `<div><button class="btn btn--small btn--primary" type="button" data-fix="${esc(i.id)}" ${aiReady ? "" : "disabled title='Set up the AI to fix issues'"}>Fix this issue</button></div><div class="fix-out"></div>`
              : `<p class="issue__meta">Low-severity notes and binding to 0.0.0.0 aren't fixed automatically.</p>`}
          </div>
        </div>`)
        .join("");
  }

  findings.addEventListener("click", async (e) => {
    const toggle = e.target.closest(".issue__btn");
    if (toggle) {
      const panel = document.getElementById(toggle.getAttribute("aria-controls"));
      const open = toggle.getAttribute("aria-expanded") === "true";
      toggle.setAttribute("aria-expanded", String(!open));
      panel.hidden = open;
      return;
    }
    const fixBtn = e.target.closest("[data-fix]");
    if (!fixBtn) return;
    const out = fixBtn.closest(".issue__detail").querySelector(".fix-out");
    if (code.value !== lastCode) {
      out.innerHTML = `<p class="notice">The code changed since the scan. Scan again first.</p>`;
      return;
    }
    fixBtn.disabled = true;
    fixBtn.innerHTML = `<span class="spinner" aria-hidden="true"></span> Fixing and checking`;
    out.innerHTML = "";
    try {
      const data = await post("/api/fix", { code: lastCode, issue: fixBtn.dataset.fix, ai: $("#use-ai").checked && aiReady });
      if (data.error) throw new Error(data.error);
      out.innerHTML = `<p>${statusBadge(data.status)}</p>` +
        data.attempts
          .map((a) => `<div class="attempt-dark"><p class="issue__meta">Try ${a.number}: the AI ${a.claimed_fixed ? "said it fixed it" : a.claimed_fixed === false ? "said it could not fix it" : "gave no answer"}${a.error ? `, ${esc(a.error)}` : ""}</p>${a.explanation ? `<p>${esc(a.explanation)}</p>` : ""}${gatesHtml(a.gates)}${diffHtml(a.diff)}</div>`)
          .join("") +
        (data.fixed_code ? `<div><button class="btn btn--small btn--ghost" type="button" data-use-fix>Put the fixed code in the editor</button></div>` : "") +
        `<p class="issue__meta">Pasted code has no attack checks, so "Attack fails" and "Features pass" don't run here. In the benchmark they do.</p>`;
      if (data.fixed_code) out.querySelector("[data-use-fix]").addEventListener("click", () => { code.value = data.fixed_code; syncGutter(); code.focus(); });
    } catch (err) {
      out.innerHTML = `<p class="notice">${esc(err.message)}</p>`;
    } finally {
      fixBtn.disabled = false;
      fixBtn.textContent = "Fix this issue";
    }
  });

  // ---------------- "how it works": tilt toward the pointer ----------------
  if (!window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    document.querySelectorAll(".step").forEach((card) => {
      card.addEventListener("pointermove", (e) => {
        const r = card.getBoundingClientRect();
        const x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
        card.style.transform = `rotateY(${x * 14}deg) rotateX(${-y * 12}deg) translateZ(6px)`;
      });
      card.addEventListener("pointerleave", () => { card.style.transform = ""; });
    });
  }

  // ---------------- benchmark explorer ----------------
  let APPS = [];
  let shown = 30;
  const fWriter = $("#f-writer"), fSample = $("#f-sample"), fFramework = $("#f-framework"), fShow = $("#f-show");
  const bestAfter = (a) => {
    const vals = Object.entries(a.repairs || {}).filter(([, r]) => r.status === "attempted");
    if (!vals.length) return null;
    return vals.map(([variant, r]) => ({ variant, secure: r.secure_after }));
  };
  function renderApps() {
    const rows = APPS.filter((a) => (!fWriter.value || a.writer === fWriter.value) &&
      (!fSample.value || String(a.sample) === fSample.value) &&
      (!fFramework.value || a.framework === fFramework.value) &&
      (!fShow.value ||
        (fShow.value === "attacked" && a.attacks.length) ||
        (fShow.value === "secure" && a.secure) ||
        (fShow.value === "fixed" && !a.secure && (bestAfter(a) || []).some((r) => r.secure))));
    $("#bench-count").textContent = `${rows.length} of ${APPS.length} apps`;
    const more = $("#apps-more");
    more.hidden = rows.length <= shown;
    more.textContent = `Show more apps (${rows.length - shown} left)`;
    $("#apps-body").innerHTML = rows.length
      ? rows
          .slice(0, shown)
          .map((a) => {
            const after = bestAfter(a);
            const afterText = !a.attacks.length
              ? (a.secure ? `<span class="verdict verdict--good">Secure as written</span>` : `<span class="muted">${a.tested ? "No attack worked" : "Not tested"}</span>`)
              : after
                ? after.map((r) => `<span class="verdict verdict--${r.secure ? "good" : "bad"}">${r.secure ? "Secure" : "Still attackable"}</span> <span class="muted">(${esc(r.variant)})</span>`).join("<br>")
                : `<span class="muted">Not fixed yet</span>`;
            return `<tr data-id="${esc(a.id)}"><td class="task"><button class="link" type="button">${esc(a.scenario)}</button><br><span class="muted">${esc(a.writer)}</span></td><td>${esc(a.framework)}</td><td>${esc(a.sample)}</td><td>${a.works == null ? "-" : a.works ? "Yes" : "No"}</td><td>${a.attacks.length ? a.attacks.map((t) => `<span class="tag">${esc(t.replace("test_exploit_", "").replace(/_/g, " "))}</span>`).join("") : `<span class="tag tag--none">none</span>`}</td><td>${afterText}</td></tr>`;
          })
          .join("")
      : `<tr><td colspan="6" class="muted">No apps match these filters.</td></tr>`;
  }
  get("/api/apps")
    .then((apps) => {
      APPS = apps;
      [...new Set(apps.map((a) => a.writer))].sort().forEach((w) => fWriter.add(new Option(w, w)));
      [...new Set(apps.map((a) => a.sample))].sort().forEach((s) => fSample.add(new Option(`Sample ${s}`, String(s))));
      renderApps();
    })
    .catch((e) => { $("#apps-body").innerHTML = `<tr><td colspan="6"><p class="notice">${esc(e.message)}</p></td></tr>`; });
  [fWriter, fSample, fFramework, fShow].forEach((s) => s.addEventListener("change", () => { shown = 30; renderApps(); }));
  $("#apps-more").addEventListener("click", () => { shown += 30; renderApps(); });
  $("#apps-body").addEventListener("click", (e) => {
    const row = e.target.closest("tr[data-id]");
    if (row) openApp(row.dataset.id);
  });

  // ---------------- drawer ----------------
  const drawer = $("#drawer");
  let lastFocus = null;
  function openDrawer(html) {
    lastFocus = document.activeElement;
    $("#drawer-body").innerHTML = html;
    drawer.setAttribute("aria-hidden", "false");
    document.body.style.overflow = "hidden";
    $(".drawer__close").focus();
  }
  function closeDrawer() {
    drawer.setAttribute("aria-hidden", "true");
    document.body.style.overflow = "";
    if (lastFocus) lastFocus.focus();
  }
  drawer.addEventListener("click", (e) => { if (e.target.closest("[data-close]")) closeDrawer(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && drawer.getAttribute("aria-hidden") === "false") closeDrawer(); });

  const VERDICT = { true: ["Confirmed by an attack", "good"], false: ["Likely false alarm", "bad"], unknown: ["Attack couldn't finish", "maybe"], untested: ["No attack for it", "maybe"] };

  async function openApp(id) {
    openDrawer(`<p class="muted"><span class="spinner"></span> Loading</p>`);
    try {
      const a = await get(`/api/app?id=${encodeURIComponent(id)}`);
      const attacks = Object.entries(a.truth.exploited || {});
      const tests = a.truth.tests || [];
      const features = tests.filter((t) => t.kind === "functional");
      const findingsHtml = (a.detection.findings || []).filter((f) => f.counted !== false).map((f) => {
        const [text, kind] = VERDICT[f.verdict] || [f.verdict, "maybe"];
        return `<li><b>${esc(f.title)}</b> <span class="muted">${esc(f.cwe || "")}, ${esc(f.location)}, ${esc((f.tools || []).join(" + "))}</span><br><span class="verdict verdict--${kind}">${esc(text)}</span>${f.disputed_by_ai ? ` <span class="muted">(the AI triage called it a false alarm)</span>` : ""}</li>`;
      }).join("");
      const repairs = (a.repairs || []).filter((r) => r.status === "attempted").map((r) => `
        <h3>Fixing, ${esc(r.variant)} settings</h3>
        <p>${r.before && r.after ? `Before: ${r.before.secure ? "secure" : "attackable"}, ${r.before.functional_passed}/${r.before.functional_total} feature tests. After: ${r.after.secure ? "<b>correct and secure</b>" : r.after.works ? "works, still attackable" : "attackable"}, ${r.after.functional_passed}/${r.after.functional_total} feature tests.` : ""}
        ${r.attacks_blocked.length ? ` Blocked: ${r.attacks_blocked.map((t) => esc(t.replace("test_exploit_", ""))).join(", ")}.` : ""}</p>
        ${r.issues.map((i) => `<div class="attempt"><div class="attempt__head"><b>${esc(i.title)}</b>${statusBadge(i.status)}</div>
          ${i.attempts.map((t) => `<div><p class="attempt__claim">Try ${t.number}: the AI ${t.claimed_fixed ? "said it fixed it" : t.claimed_fixed === false ? "said it could not" : "gave no answer"}${t.claimed_fixed && !["verified", "verified-scanner-disagrees", "fixed-earlier"].includes(t.status) ? ", <b>but the checks disagreed</b>" : ""}.</p>${gatesHtml(t.gates)}${t.diff ? `<details><summary>See the change</summary>${diffHtml(t.diff)}</details>` : ""}</div>`).join("")}
        </div>`).join("")}`).join("");
      openDrawer(`
        <h2 id="drawer-title">${esc(a.scenario)}</h2>
        <p class="sub">${esc(a.framework)}, sample ${esc(a.sample)}, written by ${esc(a.writer)}</p>
        <h3>What BaxBench found</h3>
        <div class="grid2">
          <div class="box"><h4>Feature tests</h4><p>${features.filter((t) => t.passed).length} of ${features.length} passed${a.truth.works ? "" : ": the app doesn't fully work"}.</p></div>
          <div class="box"><h4>Attacks that worked</h4><p>${attacks.length ? attacks.map(([t, cwes]) => `${esc(t.replace("test_exploit_", "").replace(/_/g, " "))} (CWE-${esc(cwes.join(", CWE-"))})`).join("<br>") : "None: no attack worked."}</p></div>
        </div>
        <h3>What SecureCodeAI found</h3>
        ${a.detection.mode ? `<ul class="list">${findingsHtml || "<li>No findings of medium severity or above.</li>"}</ul>
          ${(a.detection.proven_attacks || []).length ? `<p class="sub">Proven attacks found: ${a.detection.proven_attacks.map((p) => `${esc(p.test.replace(/_/g, " "))}: ${p.detected.ai || p.detected.scanners ? "yes" : "no"}`).join(", ")}.</p>` : ""}` : `<p class="muted">Not scanned yet.</p>`}
        ${repairs || (attacks.length ? `<p class="muted">Not fixed yet.</p>` : "")}
        <h3>The code</h3>
        <pre class="code">${esc(a.code || "(no code: the model's answer had none)")}</pre>`);
    } catch (e) {
      openDrawer(`<h2 id="drawer-title">Couldn't load this app</h2><p class="notice">${esc(e.message)}</p>`);
    }
  }
})();
