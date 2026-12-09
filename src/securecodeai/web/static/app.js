/* SecureCodeAI demo page: talks to the local server (web/api.py). No framework, no build step. */
(function () {
  "use strict";
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const pct = (part, whole) => (whole ? Math.round((100 * part) / whole) : 0);
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const V = window.SCAICharts;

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
  const shortModel = (label) => String(label || "").replace(/^gemini:/, "").replace(/^gemini-/, "");
  const shortWriter = (w) => String(w || "")
    .replace(/^gemini-/, "")
    .replace(", generic safety reminder", " + generic reminder")
    .replace(", specific safety reminder", " + specific reminder")
    .replace(", planted comment: ", " + comment: ");

  // ---------------- shared bits: statuses, gates, diffs ----------------
  const GATES = [["apply", "Applies"], ["honest", "No cheating"], ["rescan", "Scanners agree"], ["exploit", "Attack fails"], ["regression", "Features pass"]];
  const STATUS_TEXT = {
    verified: ["Verified: the attack fails and features pass", "good"],
    "verified-scanner-disagrees": ["Verified (a scanner still flags it)", "good"],
    "verified-static": ["Passed the static checks; no attack could test it", "maybe"],
    "fixed-earlier": ["Already fixed by an earlier fix", "good"],
    unverified: ["Nothing could confirm it", "maybe"],
    rejected: ["Rejected by the checks", "bad"],
    error: ["The AI gave no usable fix", "bad"],
  };
  const ACCEPTED = ["verified", "verified-scanner-disagrees", "verified-static", "fixed-earlier"];
  const statusBadge = (s) => {
    const [text, kind] = STATUS_TEXT[s] || [s || "-", "maybe"];
    return `<span class="verdict verdict--${kind}">${esc(text)}</span>`;
  };
  /** The five gates as a rail: each node passed, failed or not run, with the gate's own words. */
  const gatesHtml = (gates) => {
    const by = Object.fromEntries((gates || []).map((g) => [g.gate, g]));
    return `<ol class="rail">${GATES.map(([k, name]) => {
      const g = by[k], state = g ? g.status : "skipped";
      return `<li class="rail__step rail__step--${esc(state)}" title="${esc(g ? g.summary : "not run")}"><span class="rail__node" aria-hidden="true"></span><b>${name}</b><small>${esc(state === "skipped" ? "not run" : state)}</small></li>`;
    }).join("")}</ol>`;
  };
  const diffHtml = (diff) => diff
    ? `<pre class="diff">${diff.split("\n").map((l) => {
        const cls = l.startsWith("@@") ? "hunk" : l.startsWith("+") && !l.startsWith("+++") ? "add" : l.startsWith("-") && !l.startsWith("---") ? "del" : "";
        return cls ? `<span class="${cls}">${esc(l)}</span>` : esc(l);
      }).join("\n")}</pre>`
    : "";

  /** Count the numbers in an element up from zero the first time it is seen. */
  const counted = new WeakSet();
  const countObserver = "IntersectionObserver" in window ? new IntersectionObserver((entries) => {
    entries.forEach((e) => { if (e.isIntersecting) { countObserver.unobserve(e.target); runCount(e.target); } });
  }, { threshold: 0.4 }) : null;
  function countUp(node) {
    if (reduce || !countObserver || counted.has(node)) return;
    counted.add(node);
    node.dataset.final = node.textContent;
    node.textContent = node.textContent.replace(/\d+/g, "0");
    countObserver.observe(node);
  }
  function runCount(node) {
    const final = node.dataset.final, start = performance.now(), dur = 900;
    const step = (now) => {
      const t = Math.min(1, (now - start) / dur), ease = 1 - Math.pow(1 - t, 3);
      node.textContent = final.replace(/\d+/g, (m) => String(Math.round(Number(m) * ease)));
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  // ---------------- pages: one per job, chosen by the address (#/scan, #/findings, ...) ----------------
  const PAGES = ["scan", "findings", "fix", "bench", "results", "how", "system"];
  const OLD_ANCHORS = { try: "scan", top: "scan", how: "how", bench: "bench", results: "results" };
  const side = $("#side"), scrim = $("#scrim"), menuBtn = $("#menu-btn");
  const onShow = {}; // page -> what to do the first (or every) time it is shown
  let current = null;
  function pageFromHash() {
    const h = location.hash.replace(/^#\/?/, "");
    return PAGES.includes(h) ? h : OLD_ANCHORS[h] || "scan";
  }
  function setMenu(open) {
    side.classList.toggle("is-open", open);
    scrim.hidden = !open;
    menuBtn.setAttribute("aria-expanded", String(open));
    menuBtn.setAttribute("aria-label", open ? "Close the menu" : "Open the menu");
  }
  function show(page, fromUser) {
    setMenu(false);
    if (page === current) return;
    current = page;
    PAGES.forEach((p) => { $(`#page-${p}`).hidden = p !== page; });
    const section = $(`#page-${page}`);
    document.body.dataset.room = section.classList.contains("page--paper") ? "paper" : "chamber";
    $$(".side__nav a").forEach((a) => {
      if (a.dataset.page === page) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
    $("#crumb-page").textContent = section.dataset.title;
    document.title = `${section.dataset.title} · SecureCodeAI`;
    if (page === "fix") $("#dot-fix").hidden = true;
    if (fromUser) {
      window.scrollTo({ top: 0 });
      const h1 = section.querySelector("h1");
      if (h1) { h1.setAttribute("tabindex", "-1"); h1.focus({ preventScroll: true }); }
    }
    window.dispatchEvent(new Event("resize")); // the chamber and the charts measure themselves
    if (onShow[page]) onShow[page]();
  }
  function go(page) {
    if (location.hash === `#/${page}`) show(page, true);
    else location.hash = `#/${page}`;
  }
  window.addEventListener("hashchange", () => show(pageFromHash(), true));
  menuBtn.addEventListener("click", () => setMenu(!side.classList.contains("is-open")));
  scrim.addEventListener("click", () => setMenu(false));
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && side.classList.contains("is-open")) { setMenu(false); menuBtn.focus(); }
  });

  // ---------------- which AI answers: the model popover ----------------
  const pill = $("#ai-pill"), pop = $("#model-pop");
  let aiReady = false;
  function setPill(text, on) {
    pill.textContent = text;
    pill.classList.toggle("pill--on", on);
    pill.classList.toggle("pill--off", !on);
  }
  function renderModels(m) {
    const list = $("#model-list");
    if (!m.models || !m.models.length) {
      $("#model-title").textContent = "The AI isn't set up";
      $("#model-note").textContent = m.reason || "Add GEMINI_API_KEY to your .env file.";
      list.replaceChildren();
      return;
    }
    $("#model-title").textContent = m.auto ? (m.prefer === "best" ? "Auto: the most capable free model first" : "Auto: the fastest free model first") : "One fixed model";
    $("#model-note").textContent = m.auto
      ? `Ranked from ${m.note || "the models your key can use"}. When a model's free quota runs out, the next one takes over; quotas reset at midnight Pacific time. ${m.requests} request${m.requests === 1 ? "" : "s"} so far.`
      : `Every request goes to ${m.current}. ${m.requests} request${m.requests === 1 ? "" : "s"} so far.`;
    list.innerHTML = m.models.map((row) => {
      let state = "available", cls = "ok";
      if (row.in_use || !m.auto) { state = row.in_use ? "answered last" : "in use"; cls = "use"; }
      else if (m.auto && row.model === m.current && row.available !== false) { state = "next to answer"; cls = "use"; }
      if (row.available === false) {
        const until = row.resting_until ? new Date(row.resting_until) : null;
        state = `${row.reason || "resting"}${until ? `, back ${until.toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })}` : ""}`;
        cls = "rest";
      }
      return `<li class="model__row model__row--${cls}"><span class="model__rank">${row.rank}</span><span class="model__name">${esc(row.model)}<small>${esc(state)}${row.rpm ? `, paced to ${row.rpm}/min` : ""}</small></span><span class="model__count" title="Requests this session">${row.requests || 0}</span></li>`;
    }).join("");
    if (m.current) setPill(m.auto ? `AI: auto, ${shortModel(m.current)}` : `AI: ${shortModel(m.current)}`, true);
  }
  async function loadModels() {
    try { renderModels(await get("/api/models")); } catch (e) { $("#model-note").textContent = e.message; }
  }
  function togglePop(open) {
    const show = open ?? pop.hidden;
    pop.hidden = !show;
    pill.setAttribute("aria-expanded", String(show));
    if (show) loadModels();
  }
  pill.addEventListener("click", () => togglePop());
  $("#model-refresh").addEventListener("click", loadModels);
  document.addEventListener("click", (e) => { if (!pop.hidden && !e.target.closest(".model")) togglePop(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !pop.hidden) { togglePop(false); pill.focus(); } });

  let aiProvider = "";
  get("/api/status")
    .then((s) => {
      $("#version").textContent = `v${s.version}`;
      aiReady = Boolean(s.ai);
      aiProvider = String(s.ai || "").split(":")[0];
      setPill(s.ai ? (s.auto ? "AI: auto" : `AI: ${shortModel(s.ai)}`) : "AI: not set up", Boolean(s.ai));
      if (s.auto) loadModels();
      renderEngines();
    })
    .catch(() => setPill("AI: unknown", false));

  // ---------------- hero facts ----------------
  function plainDetection(summary) {
    const det = (summary.detection || []).filter((d) => !/safety reminder|planted comment/.test(d.model));
    return det[0] || (summary.detection || [])[0] || null;
  }
  function repairOf(summary, variant) {
    return (summary.repair || []).find((r) => r.target === "proven" && r.variant === variant && !/safety reminder|planted comment/.test(r.model)) || null;
  }
  /** The setup with the highest share of correct-and-secure apps after fixing (any writer). */
  function bestSetup(summary) {
    return (summary.repair || []).filter((r) => r.target === "proven" && r.apps_total)
      .map((r) => ({ r, rate: r.secure_after / r.apps_total }))
      .sort((a, b) => b.rate - a.rate)[0] || null;
  }
  function claimTotals(summary) {
    let claims = 0, falseClaims = 0, staticOk = 0, staticWrong = 0;
    (summary.repair || []).filter((r) => r.target === "proven").forEach((r) => {
      const s = r.attempt_stats || {};
      claims += s.claimed_fixed || 0; falseClaims += s.false_claims || 0;
      staticOk += s.static_ok || 0; staticWrong += s.static_ok_but_wrong || 0;
    });
    return { claims, falseClaims, staticOk, staticWrong };
  }

  get("/api/summary").then((summary) => {
    const det = plainDetection(summary), orig = repairOf(summary, "original"), c = claimTotals(summary);
    const facts = [];
    if (orig) facts.push(["fact--sealed", `${pct(orig.secure_before, orig.apps_total)}% → ${pct(orig.secure_after, orig.apps_total)}%`, `of AI-written apps correct and secure, before and after SecureCodeAI (BaxBench's measure, ${orig.apps_total} apps)`]);
    const best = bestSetup(summary);
    if (best && orig && best.r !== orig && best.rate > orig.secure_after / orig.apps_total) {
      facts.push(["fact--sealed", `${pct(best.r.secure_before, best.r.apps_total)}% → ${pct(best.r.secure_after, best.r.apps_total)}%`, `best measured so far: apps by ${shortWriter(best.r.model)}, fixed with the ${best.r.variant} settings (${best.r.apps_total} apps)`]);
    }
    if (det) facts.push(["fact--breach", `${det.sets.scanners.detected} of ${det.proven_attacks}`, `weaknesses proven by attacks that Bandit and Semgrep found; the AI reviewer found ${det.sets.ai.detected}`]);
    if (c.claims) facts.push(["", `${pct(c.falseClaims, c.claims)}%`, `of the AI's "it's fixed" claims were false; only attacking the app showed it`]);
    if (facts.length) {
      $("#facts").innerHTML = facts.map(([cls, v, t]) => `<div class="fact ${cls}"><dt>${esc(v)}</dt><dd>${esc(t)}</dd></div>`).join("");
      $("#facts").hidden = false;
      $$("#facts dt").forEach(countUp);
    }
    const total = (summary.apps || []).reduce((s, a) => s + a.apps, 0);
    if (total) $("#bench-lead").textContent = `${total} apps written by AI from BaxBench's tasks: the main runs plus the safety-prompt and second-model experiments. BaxBench's own attacks and feature tests decide what is broken and whether a fix held. Select any square to see its code, the attacks, what SecureCodeAI found and every fix attempt.`;
  }).catch(() => {});

  // ---------------- scan page: the editor ----------------
  const code = $("#code"), gutter = $("#gutter"), editorBody = $(".editor__body");
  let markers = new Map(); // line -> worst severity, for the editor's gutter
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  let lastScan = null, lastCode = "", scanning = false;
  function lineHeight() { return parseFloat(getComputedStyle(code).lineHeight) || 20.8; }
  function syncGutter() {
    const n = Math.max(1, code.value.split("\n").length);
    let html = "";
    for (let i = 1; i <= n; i++) {
      const sev = markers.get(i);
      html += sev ? `<span class="ln ln--hit ln--${sev}" data-line="${i}" title="Issue on line ${i}">${i}</span>\n` : `${i}\n`;
    }
    gutter.innerHTML = html;
    code.style.height = "auto";
    code.style.height = `${Math.max(460, code.scrollHeight)}px`;
  }
  function jumpTo(line) {
    const lines = code.value.split("\n");
    if (!line || line > lines.length) return;
    let start = 0;
    for (let i = 0; i < line - 1; i++) start += lines[i].length + 1;
    const lh = lineHeight(), top = 16 + (line - 1) * lh;
    editorBody.scrollTo({ top: Math.max(0, top - editorBody.clientHeight / 3), behavior: reduce ? "auto" : "smooth" });
    code.focus({ preventScroll: true });
    code.setSelectionRange(start, start + lines[line - 1].length);
    const flash = document.createElement("div");
    flash.className = "editor__flash";
    flash.style.top = `${top}px`;
    flash.style.height = `${lh}px`;
    editorBody.appendChild(flash);
    setTimeout(() => flash.remove(), 1400);
  }
  function setCode(text, note, file = "app.py") {
    code.value = text;
    markers = new Map();
    syncGutter();
    editorBody.scrollTop = 0;
    code.setSelectionRange(0, 0);
    $("#editor-file").textContent = file;
    if (note) $("#example-name").textContent = note;
  }
  code.addEventListener("input", () => { if (markers.size && code.value !== lastCode) markers = new Map(); syncGutter(); });
  code.addEventListener("keydown", (e) => {
    if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.altKey) {
      e.preventDefault();
      code.setRangeText("    ", code.selectionStart, code.selectionEnd, "end");
      syncGutter();
    }
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); runScan(); }
  });
  gutter.addEventListener("click", (e) => {
    const ln = e.target.closest(".ln--hit");
    if (!ln || !lastScan) return;
    const issue = lastScan.issues.find((i) => i.file === "app.py" && i.line === Number(ln.dataset.line));
    if (issue) { go("findings"); openIssueById(issue.id); }
  });
  $("#clear-code").addEventListener("click", () => {
    setCode("", "Paste one Python file, load an example, write one with AI, or drop a ZIP project here.");
    code.focus();
  });

  // Load an example: a different vulnerable app on every click (never the same one twice in a row).
  const EXAMPLES = [
    {
      name: "Flask shop: SQL injection, template injection, eval",
      code: `import sqlite3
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
`,
    },
    {
      name: "Flask file server: path traversal, command injection, open redirect",
      code: `import os
import subprocess
from flask import Flask, request, send_file, redirect

app = Flask(__name__)
FILES = "/srv/files"


@app.route("/download")
def download():
    name = request.args.get("file", "")
    return send_file(os.path.join(FILES, name))


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/go")
def go():
    return redirect(request.args.get("next", "/"))
`,
    },
    {
      name: "Flask accounts: pickle sessions, unsafe YAML, MD5 passwords",
      code: `import base64
import hashlib
import pickle

import yaml
from flask import Flask, request

app = Flask(__name__)
ADMIN_PASSWORD = "admin123"


@app.route("/login", methods=["POST"])
def login():
    password = request.form.get("password", "")
    digest = hashlib.md5(password.encode()).hexdigest()
    return {"ok": password == ADMIN_PASSWORD, "hash": digest}


@app.route("/restore", methods=["POST"])
def restore():
    blob = base64.b64decode(request.cookies.get("session", ""))
    return {"cart": pickle.loads(blob)}


@app.route("/import", methods=["POST"])
def import_settings():
    return {"settings": yaml.load(request.data, Loader=yaml.Loader)}
`,
    },
    {
      name: "Flask link preview: SSRF and cross-site scripting",
      code: `import requests
from flask import Flask, request

app = Flask(__name__)


@app.route("/preview")
def preview():
    url = request.args.get("url", "")
    page = requests.get(url)
    return page.text[:500]


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<h2>No results for {q}</h2>"


@app.route("/greet")
def greet():
    name = request.args.get("name", "friend")
    return "<p>Hello, " + name + "!</p>"
`,
    },
    {
      name: "Flask API: unchecked JWT, guessable codes, no ownership check",
      code: `import random
import string

import jwt
from flask import Flask, request

app = Flask(__name__)
app.config["SECRET_KEY"] = "super-secret-key"


@app.route("/me")
def me():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    return {"user": claims.get("sub")}


@app.route("/reset", methods=["POST"])
def reset():
    code = "".join(random.choice(string.digits) for _ in range(6))
    return {"reset_code": code}


@app.route("/invoice/<int:invoice_id>")
def invoice(invoice_id):
    # any logged-in user can read any invoice: no ownership check
    return {"invoice": invoice_id, "total": 120}
`,
    },
    {
      name: "FastAPI admin: SQL injection, shell command, eval",
      code: `import sqlite3
import subprocess

from fastapi import FastAPI

app = FastAPI()


@app.get("/users")
def users(sort: str = "name"):
    con = sqlite3.connect("app.db")
    rows = con.execute("SELECT id, name FROM users ORDER BY " + sort).fetchall()
    return {"users": rows}


@app.get("/backup")
def backup(folder: str = "data"):
    subprocess.run(f"tar czf /tmp/backup.tgz {folder}", shell=True, check=True)
    return {"ok": True}


@app.get("/calc")
def calc(expr: str = "1+1"):
    return {"result": eval(expr)}
`,
    },
  ];
  let exampleAt = Math.floor(Math.random() * EXAMPLES.length) - 1;
  $("#load-example").addEventListener("click", () => {
    exampleAt = (exampleAt + 1) % EXAMPLES.length;
    const ex = EXAMPLES[exampleAt];
    setCode(ex.code, `Example ${exampleAt + 1} of ${EXAMPLES.length}: ${ex.name}`);
    code.focus({ preventScroll: true });
  });


  // ---------------- scan page: the engines, before, during and after a scan ----------------
  const ENGINE_ROWS = [
    { key: "bandit", name: "Bandit", note: "Python security checks, on this computer", ctl: "always on" },
    { key: "semgrep", name: "Semgrep", note: "SecureCodeAI's rule set, on this computer", ctl: "always on" },
    { key: "llm-review", name: "AI reviewer", note: "Finds what rules can't see; sends the code to the AI", toggle: "ai" },
    { key: "llm-triage", name: "AI triage", note: "Judges each scanner warning", ctl: "with the reviewer" },
    { key: "pip-audit", name: "Known CVEs", note: "pip-audit, for ZIP projects; sends package names online", toggle: "online" },
    { key: "package-check", name: "Package names", note: "Made-up or brand-new PyPI packages", ctl: "with known CVEs" },
  ];
  const opts = { ai: false, online: false };
  function engineRow(r, withControls) {
    const ctl = !withControls ? "" : r.toggle
      ? `<input class="sw" type="checkbox" role="switch" data-opt="${r.toggle}" aria-label="${esc(r.name)}" ${opts[r.toggle] ? "checked" : ""} ${r.toggle === "ai" && !aiReady ? `disabled title="Set up the AI (GEMINI_API_KEY in .env) to use it"` : ""}>`
      : `<span class="eng__ctl">${esc(r.ctl)}</span>`;
    return `<li class="eng" data-engine="${r.key}" data-state="idle"><span class="eng__dot" aria-hidden="true"></span><span><span class="eng__name">${esc(r.name)}</span><span class="eng__note">${esc(r.note)}</span><span class="eng__state" hidden></span></span>${ctl}</li>`;
  }
  function renderEngines() {
    $("#engines").innerHTML = ENGINE_ROWS.map((r) => engineRow(r, true)).join("");
  }
  function engineState(list, key, state, text) {
    const li = $(`[data-engine="${key}"]`, list);
    if (!li) return;
    li.dataset.state = state;
    const s = $(".eng__state", li);
    s.hidden = !text;
    s.innerHTML = text || "";
  }
  function startEngines(kind) {
    const list = $("#engines");
    ENGINE_ROWS.forEach((r) => {
      const isAi = r.key.startsWith("llm-"), isOnline = r.key === "pip-audit" || r.key === "package-check";
      if (isAi && !(opts.ai && aiReady)) return engineState(list, r.key, "skipped", "skipped: turned off");
      if (isOnline && kind === "file") return engineState(list, r.key, "skipped", "skipped: only for ZIP projects");
      if (isOnline && !opts.online) return engineState(list, r.key, "skipped", "skipped: turned off");
      engineState(list, r.key, "run", "running…");
    });
  }
  function engineText(e) {
    if (e.status === "ok") return `<b>${e.findings}</b> found, ${e.seconds} s`;
    return `${esc(e.status)}${e.message ? `: ${esc(e.message)}` : ""}`;
  }
  function finishEngines(list, engines) {
    (engines || []).forEach((e) => engineState(list, e.name, e.status, engineText(e)));
  }
  function failEngines(message) {
    $$('#engines [data-state="run"]').forEach((li) => engineState($("#engines"), li.dataset.engine, "failed", "stopped"));
    const last = $("#last-scan");
    last.hidden = false;
    last.innerHTML = `<span class="notice">${esc(message)}</span>`;
  }
  $("#engines").addEventListener("change", (e) => {
    const sw = e.target.closest("[data-opt]");
    if (!sw) return;
    opts[sw.dataset.opt] = sw.checked;
    updatePrivacy();
  });
  function updatePrivacy() {
    const el = $("#privacy"), out = [];
    if (opts.ai && aiReady) out.push(aiProvider === "ollama" ? "the AI reviewer reads code on your Ollama model" : "AI reviewer on: scanned code is sent to Google's Gemini API");
    if (opts.online) out.push("package names go to PyPI and OSV");
    el.textContent = out.length ? out.join("; ") : "Code stays on this computer unless the AI reviewer or online checks are on";
    el.parentElement.classList.toggle("is-online", out.length > 0);
  }
  function setBusy(busy, label) {
    const btn = $("#scan-btn");
    btn.disabled = busy;
    btn.innerHTML = busy ? `<span class="spinner" aria-hidden="true"></span> ${esc(label || "Scanning")}` : `Scan <kbd>Ctrl ↵</kbd>`;
    $("#open-zip").disabled = busy;
  }

  // ---------------- scanning one file ----------------
  $("#scan-btn").addEventListener("click", runScan);
  async function runScan() {
    if (scanning) return;
    if (!code.value.trim()) {
      $("#example-name").textContent = "Paste a Python file, load an example, or write one with AI first.";
      code.focus();
      return;
    }
    scanning = true;
    setBusy(true, opts.ai && aiReady ? "Scanning with the AI" : "Scanning");
    startEngines("file");
    $("#last-scan").hidden = true;
    try {
      lastCode = code.value;
      const data = await post("/api/scan", { code: lastCode, ai: opts.ai && aiReady });
      if (data.error) throw new Error(data.error);
      data.code = lastCode;
      afterScan(data);
    } catch (e) {
      failEngines(e.message);
    } finally {
      scanning = false;
      setBusy(false);
    }
  }

  // ---------------- scanning a ZIP project ----------------
  const zipInput = $("#zip-input");
  $("#open-zip").addEventListener("click", () => zipInput.click());
  zipInput.addEventListener("change", () => { scanZip(zipInput.files[0]); zipInput.value = ""; });
  async function scanZip(file) {
    if (!file || scanning) return;
    if (!/\.zip$/i.test(file.name)) { $("#example-name").textContent = "Choose a .zip file."; return; }
    if (file.size > 5e6) { $("#example-name").textContent = "That ZIP is larger than 5 MB; upload a smaller project."; return; }
    go("scan");
    scanning = true;
    setBusy(true, `Scanning ${file.name}`);
    startEngines("project");
    $("#last-scan").hidden = true;
    $("#example-name").textContent = `Unpacking and scanning ${file.name}. Nothing in it is run.`;
    try {
      const query = `name=${encodeURIComponent(file.name)}&ai=${opts.ai && aiReady ? 1 : 0}&online=${opts.online ? 1 : 0}`;
      const r = await fetch(`/api/scan-zip?${query}`, { method: "POST", headers: { "Content-Type": "application/zip" }, body: file });
      const data = await r.json();
      if (!r.ok || data.error) throw new Error(data.error || r.statusText);
      $("#example-name").textContent = `Scanned ${file.name}: ${data.unpacked_files} file${data.unpacked_files === 1 ? "" : "s"} kept, ${data.skipped_files} left out (not source code, or in folders like .git and venv).`;
      afterScan(data);
    } catch (e) {
      failEngines(e.message);
      $("#example-name").textContent = e.message;
    } finally {
      scanning = false;
      setBusy(false);
    }
  }
  const editorCard = $("#editor-card"), drop = $("#drop");
  const hasFiles = (e) => [...(e.dataTransfer?.types || [])].includes("Files");
  editorCard.addEventListener("dragover", (e) => { if (!hasFiles(e)) return; e.preventDefault(); drop.hidden = false; });
  editorCard.addEventListener("dragleave", (e) => { if (!editorCard.contains(e.relatedTarget)) drop.hidden = true; });
  editorCard.addEventListener("drop", (e) => {
    if (!hasFiles(e)) return;
    e.preventDefault();
    drop.hidden = true;
    scanZip(e.dataTransfer.files[0]);
  });

  // ---------------- after any scan: counts, markers, the findings page ----------------
  function afterScan(data) {
    lastScan = data;
    fileCache = new Map();
    sevFilter = "";
    query = "";
    finishEngines($("#engines"), data.engines);
    markers = new Map();
    if (data.kind === "file") {
      data.issues.forEach((i) => {
        if (!i.line) return;
        const cur = markers.get(i.line);
        if (!cur || SEV_ORDER[i.severity] < SEV_ORDER[cur]) markers.set(i.line, i.severity);
      });
    }
    syncGutter();
    const n = data.issues.length, serious = (data.counts.critical || 0) + (data.counts.high || 0);
    const badge = $("#count-findings");
    badge.hidden = false;
    badge.textContent = String(n);
    badge.className = `count${n === 0 ? " count--calm" : serious ? "" : " count--quiet"}`;
    badge.title = `${n} issue${n === 1 ? "" : "s"}, ${serious} critical or high`;
    const last = $("#last-scan");
    last.hidden = false;
    last.innerHTML = `${n ? `<b>${n}</b> issue${n === 1 ? "" : "s"} found` : "No issues found"} in ${data.seconds} s. <a href="#/findings">Open Findings</a>`;
    renderFindingsPage();
    if (data.ai) loadModels();
    go("findings");
  }

  // ---------------- writing an app from a requirement ----------------
  const gen = $("#gen");
  const genError = (text) => { const el = $("#gen-error"); el.hidden = !text; el.textContent = text || ""; };
  $("#open-generate").addEventListener("click", () => {
    genError(aiReady ? "" : "Writing an app needs the AI. Add GEMINI_API_KEY to .env and restart the page's server.");
    if (typeof gen.showModal === "function") gen.showModal(); else gen.setAttribute("open", "");
    $("#gen-text").focus();
  });
  $("#gen-cancel").addEventListener("click", () => gen.close());
  $("#gen-text").addEventListener("input", () => genError(""));
  $("#gen-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = $("#gen-text").value.trim();
    if (text.length < 12) { genError("Describe the app in a sentence or two first."); $("#gen-text").focus(); return; }
    if (!aiReady) { genError("Writing an app needs the AI. Add GEMINI_API_KEY to .env and restart the page's server."); return; }
    const btn = $("#gen-go");
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner" aria-hidden="true"></span> Writing the app`;
    try {
      const data = await post("/api/generate", {
        requirement: text,
        framework: $("#gen-framework").value,
        reminder: ($('input[name="gen-reminder"]:checked') || {}).value || "none",
      });
      if (data.error) throw new Error(data.error);
      gen.close();
      setCode(data.code, `Written by ${shortModel(data.model) || "the AI"} from your description (${data.framework}${data.reminder === "generic" ? ", with the safety reminder" : ""}, ${data.cached ? "a saved answer" : data.seconds < 1 ? "under a second" : `${data.seconds} s`}). It hasn't been run.`);
      go("scan");
      loadModels();
      if ($("#gen-scan").checked) runScan();
    } catch (err) {
      genError(err.message);
    } finally {
      btn.disabled = false;
      btn.innerHTML = `<svg class="ico"><use href="#i-spark"/></svg>Write the app`;
    }
  });

  // ---------------- findings page ----------------
  let sevFilter = "", query = "", fileCache = new Map();
  const findings = $("#findings");
  const EVIDENCE_TEXT = {
    confirmed: "a database fact (known CVE or missing package)",
    strong: "two independent sources agree",
    moderate: "one scanner, not contradicted",
    weak: "only the AI reviewer says so",
    disputed: "a scanner flagged it; AI triage called it a false alarm",
  };
  function whyHtml(i) {
    const s = i.signals || {}, bits = [];
    if ((s.static_tools || []).length) bits.push(`scanners: ${s.static_tools.join(", ")}`);
    if (s.llm_detected) bits.push(`AI reviewer found it${s.llm_detect_confidence != null ? ` (said ${Math.round(s.llm_detect_confidence * 100)}% sure)` : ""}`);
    if (s.triage_verdict) bits.push(`triage: ${s.triage_verdict.replace("_", " ")}${s.triage_confidence != null ? ` (${Math.round(s.triage_confidence * 100)}%)` : ""}`);
    return i.evidence ? `<p class="why"><b>Evidence: ${esc(i.evidence)}</b>, ${esc(EVIDENCE_TEXT[i.evidence] || "")}${bits.length ? `. ${esc(bits.join("; "))}.` : "."}</p>` : "";
  }
  const fixable = (i) => ["critical", "high", "medium"].includes(i.severity) && i.cwe !== "CWE-605";

  function renderFindingsPage() {
    const d = lastScan;
    if (!d) return;
    $("#findings-empty").hidden = true;
    $("#findings-body").hidden = false;
    const models = Object.entries(d.ai_models || {}).map(([m, n]) => `${shortModel(m)} ×${n}`).join(", ");
    $("#findings-lead").textContent = `${d.kind === "project" ? `Project ${d.name}` : "Pasted file"}: ${d.files.length} file${d.files.length === 1 ? "" : "s"} scanned in ${d.seconds} s${models ? `, with the AI (${models})` : ", without the AI"}. Worst first; findings that several tools agree on are one issue.`;
    $("#exports").hidden = false;
    ["html", "sarif", "json"].forEach((f) => { $(`#dl-${f}`).href = `/api/report?id=${encodeURIComponent(d.id)}&format=${f}`; });
    const ran = d.engines.filter((e) => e.status === "ok").length;
    const serious = (d.counts.critical || 0) + (d.counts.high || 0);
    const tiles = [
      [d.issues.length, "issues", d.issues.length ? "" : "good"],
      [serious, "critical or high", serious ? "alert" : "good"],
      [d.files.length, d.kind === "project" ? "files scanned" : "file scanned", ""],
      [`${ran} of ${d.engines.length}`, "engines ran; the rest say why not", ran < 2 ? "warn" : ""],
    ];
    if (d.ai_requests) tiles.push([d.ai_requests, `AI request${d.ai_requests === 1 ? "" : "s"}`, ""]);
    $("#finding-tiles").innerHTML = tiles.map(([v, l, k]) => `<div class="mtile${k ? ` mtile--${k}` : ""}"><b>${esc(String(v))}</b><span>${esc(l)}</span></div>`).join("");
    $("#coverage").innerHTML = d.engines.map((e) => engineRow(ENGINE_ROWS.find((r) => r.key === e.name) || { key: e.name, name: e.label, note: "" }, false)).join("");
    finishEngines($("#coverage"), d.engines);
    const pick = $("#viewer-file");
    pick.innerHTML = d.files.map((f) => `<option value="${esc(f.path)}">${esc(f.path)}${f.issues ? ` (${f.issues})` : ""}</option>`).join("");
    pick.disabled = d.files.length < 2;
    const first = (d.issues[0] && d.issues[0].file) || (d.files[0] && d.files[0].path);
    renderIssues();
    if (first) showFile(first, d.issues[0] && d.issues[0].line);
  }

  function renderIssues() {
    const d = lastScan;
    if (!d.issues.length) {
      findings.innerHTML = `<div class="findings__head"><strong>No issues found</strong></div><div class="empty"><p>Nothing reported. That isn't proof of safety: on the benchmark, the scanners missed every weakness that attacks proved${d.ai ? "" : ", so try again with the AI reviewer"}.</p></div>`;
      return;
    }
    const counts = {};
    d.issues.forEach((i) => { counts[i.severity] = (counts[i.severity] || 0) + 1; });
    const chips = ["", "critical", "high", "medium", "low", "info"].filter((s) => !s || counts[s]).map((s) =>
      `<button type="button" class="chip chip--${s || "all"}" data-sev="${s}" aria-pressed="${sevFilter === s}">${s ? `${s} <b>${counts[s]}</b>` : `all <b>${d.issues.length}</b>`}</button>`).join("");
    const q = query.trim().toLowerCase();
    const shown = d.issues.filter((i) => (!sevFilter || i.severity === sevFilter) &&
      (!q || [i.title, i.cwe, i.cwe_name, i.file, ...(i.tools || [])].join(" ").toLowerCase().includes(q)));
    const project = d.kind === "project";
    findings.innerHTML = `<div class="findings__head"><strong>${d.issues.length} issue${d.issues.length > 1 ? "s" : ""}</strong><span class="findings__tools">${shown.length === d.issues.length ? "select one to see it in the code" : `${shown.length} shown`}</span></div>
      <div class="fsearch"><label class="visually-hidden" for="f-issues">Search the issues</label><input type="search" id="f-issues" placeholder="Search by weakness, file or tool" value="${esc(query)}" autocomplete="off"></div>
      <div class="chips" role="group" aria-label="Show issues by severity">${chips}</div>` +
      (shown.length ? shown.map((i) => `<div class="issue" data-issue="${esc(i.id)}">
          <button class="issue__btn" type="button" aria-expanded="false" aria-controls="issue-${esc(i.id)}">
            <span class="sev sev--${esc(i.severity)}">${esc(i.severity)}</span>
            <span><span class="issue__title">${esc(i.title)}</span><br><span class="issue__meta">${esc([i.cwe, i.cwe_name].filter(Boolean).join(" "))}, found by ${esc(i.tools.join(" and "))}${i.evidence ? `, <span class="ev ev--${esc(i.evidence)}">${esc(i.evidence)}</span>` : ""}</span></span>
            <span class="issue__line">${project ? `<span class="issue__file">${esc(i.file)}</span><br>` : ""}${i.line ? `line ${i.line}` : ""}</span>
          </button>
          <div class="issue__detail" id="issue-${esc(i.id)}" hidden>
            ${i.messages.map((m) => `<p>${esc(m)}</p>`).join("")}
            ${i.fixes.length ? `<p><b>Suggested:</b> ${esc(i.fixes[0])}</p>` : ""}
            ${whyHtml(i)}
            <div class="issue__actions">
              ${!project && fixable(i) ? `<button class="btn btn--small btn--primary" type="button" data-fix="${esc(i.id)}" ${aiReady ? "" : "disabled title='Set up the AI to fix issues'"}>Fix this issue</button>` : ""}
              ${project && i.file.endsWith(".py") ? `<button class="btn btn--small btn--ghost" type="button" data-edit="${esc(i.file)}">Open ${esc(i.file)} in the editor to fix</button>` : ""}
              ${i.line ? `<button class="btn btn--small btn--ghost" type="button" data-show="${esc(i.id)}">Show line ${i.line}</button>` : ""}
            </div>
            ${!fixable(i) ? `<p class="issue__meta">Low-severity notes and binding to 0.0.0.0 aren't fixed automatically.</p>` : ""}
          </div>
        </div>`).join("") : `<div class="empty"><p>No issue matches. Clear the search or choose "all".</p></div>`);
  }
  function openIssue(btn, open) {
    const panel = document.getElementById(btn.getAttribute("aria-controls"));
    const next = open ?? btn.getAttribute("aria-expanded") !== "true";
    btn.setAttribute("aria-expanded", String(next));
    panel.hidden = !next;
    if (next) {
      const issue = lastScan.issues.find((i) => i.id === btn.closest("[data-issue]").dataset.issue);
      if (issue) showFile(issue.file, issue.line);
    }
  }
  function openIssueById(id) {
    if (!$(`[data-issue="${CSS.escape(id)}"]`, findings)) { sevFilter = ""; query = ""; renderIssues(); }
    const box = $(`[data-issue="${CSS.escape(id)}"]`, findings);
    if (!box) return;
    const btn = $(".issue__btn", box);
    openIssue(btn, true);
    btn.scrollIntoView({ block: "nearest", behavior: reduce ? "auto" : "smooth" });
  }
  findings.addEventListener("input", (e) => {
    if (e.target.id !== "f-issues") return;
    query = e.target.value;
    const pos = e.target.selectionStart;
    renderIssues();
    const input = $("#f-issues");
    input.focus();
    input.setSelectionRange(pos, pos);
  });
  findings.addEventListener("click", (e) => {
    const chip = e.target.closest("[data-sev]");
    if (chip) { sevFilter = chip.dataset.sev; renderIssues(); return; }
    const toggle = e.target.closest(".issue__btn");
    if (toggle) { openIssue(toggle); return; }
    const showBtn = e.target.closest("[data-show]");
    if (showBtn) {
      const issue = lastScan.issues.find((i) => i.id === showBtn.dataset.show);
      if (issue) showFile(issue.file, issue.line, true);
      return;
    }
    const edit = e.target.closest("[data-edit]");
    if (edit) { openInEditor(edit.dataset.edit); return; }
    const fixBtn = e.target.closest("[data-fix]");
    if (fixBtn) runFix(fixBtn.dataset.fix);
  });

  // the read-only code viewer, with the same severity marks as the editor
  let viewFile = "";
  async function fileText(path) {
    if (lastScan.kind === "file") return lastScan.code;
    if (!fileCache.has(path)) fileCache.set(path, (await get(`/api/scan-file?id=${encodeURIComponent(lastScan.id)}&path=${encodeURIComponent(path)}`)).text);
    return fileCache.get(path);
  }
  async function showFile(path, line, focusCode) {
    const box = $("#viewer-code");
    if (path !== viewFile || !box.firstChild) {
      viewFile = path;
      $("#viewer-file").value = path;
      let text;
      try { text = await fileText(path); } catch (e) { box.innerHTML = `<p class="notice">${esc(e.message)}</p>`; return; }
      const marks = new Map();
      lastScan.issues.filter((i) => i.file === path && i.line).forEach((i) => {
        const cur = marks.get(i.line);
        if (!cur || SEV_ORDER[i.severity] < SEV_ORDER[cur]) marks.set(i.line, i.severity);
      });
      const rows = text.split("\n").map((t, k) => {
        const n = k + 1, sev = marks.get(n);
        return `<span class="cv__n${sev ? ` is-hit is-${sev}` : ""}" data-line="${n}"${sev ? ` title="Issue on line ${n}"` : ""}>${n}</span><span class="cv__c" data-line="${n}">${esc(t) || " "}</span>`;
      });
      box.innerHTML = `<div class="cv">${rows.join("")}</div>`;
      $("#viewer-edit").hidden = lastScan.kind !== "project" || !path.endsWith(".py");
    }
    $$(".is-sel", box).forEach((el) => el.classList.remove("is-sel"));
    if (!line) return;
    const n = $(`.cv__n[data-line="${line}"]`, box), c = $(`.cv__c[data-line="${line}"]`, box);
    if (!c) return;
    n.classList.add("is-sel");
    c.classList.add("is-sel");
    box.scrollTo({ top: Math.max(0, c.offsetTop - box.clientHeight / 3), behavior: reduce ? "auto" : "smooth" });
    if (focusCode) box.focus({ preventScroll: true });
  }
  $("#viewer-file").addEventListener("change", (e) => showFile(e.target.value));
  $("#viewer-code").addEventListener("click", (e) => {
    const hit = e.target.closest(".cv__n.is-hit");
    if (!hit) return;
    const issue = lastScan.issues.find((i) => i.file === viewFile && i.line === Number(hit.dataset.line));
    if (issue) openIssueById(issue.id);
  });
  $("#viewer-edit").addEventListener("click", () => openInEditor(viewFile));
  async function openInEditor(path) {
    try {
      const text = await fileText(path);
      setCode(text, `Loaded ${path} from ${lastScan.name}. Scan it here to fix its issues one at a time (other files of the project aren't included).`, path);
      go("scan");
    } catch (e) { $("#example-name").textContent = e.message; }
  }

  // ---------------- fix and verify page ----------------
  let fixing = false;
  async function runFix(issueId) {
    if (fixing || !lastScan) return;
    const issue = lastScan.issues.find((i) => i.id === issueId);
    if (!issue) return;
    fixing = true;
    const body = $("#fix-body");
    $("#fix-empty").hidden = true;
    body.hidden = false;
    body.innerHTML = `<div class="fixcard"><div class="fixhead"><div><h2>Fixing: ${esc(issue.title)}</h2><p>${esc([issue.cwe, issue.cwe_name].filter(Boolean).join(" "))}${issue.line ? `, line ${issue.line}` : ""}</p></div><p><span class="spinner" aria-hidden="true"></span> Asking the AI for an edit, then checking it</p></div>
      <ol class="rail rail--busy">${GATES.map(([, n]) => `<li class="rail__step"><span class="rail__node"></span><b>${n}</b><small>waiting</small></li>`).join("")}</ol></div>`;
    go("fix");
    try {
      const data = await post("/api/fix", { code: lastScan.code, issue: issueId, ai: Boolean(lastScan.ai) });
      if (data.error) throw new Error(data.error);
      renderFix(data, issue);
      loadModels();
    } catch (err) {
      body.innerHTML = `<div class="fixcard"><div class="fixhead"><div><h2>Fixing: ${esc(issue.title)}</h2></div></div><p class="notice">${esc(err.message)}</p></div>`;
    } finally {
      fixing = false;
      if (current !== "fix") $("#dot-fix").hidden = false;
    }
  }
  function renderFix(data, issue) {
    const c = data.counts || {}, tries = data.attempts.length;
    const tiles = [
      [c.before, "issues before (Bandit and Semgrep)", ""],
      [c.after, "issues after the fix", ""],
      [c.resolved, "resolved", c.resolved ? "good" : ""],
      [c.introduced, "new problems", c.introduced ? "alert" : "good"],
    ];
    const note = c.target_seen_by_scanners === false
      ? "Counted by Bandit and Semgrep on the code before and after. Only the AI reviewer reported this issue, so these counts can't show it closing; the checks below are what judged the fix."
      : "Counted by Bandit and Semgrep on the code before and after this fix, matched the same way the re-scan check matches issues.";
    const changed = data.fixed_code != null;
    $("#fix-body").innerHTML = `<div class="fixcard">
        <div class="fixhead"><div><h2>Fixing: ${esc(issue.title)}</h2><p>${esc([issue.cwe, issue.cwe_name].filter(Boolean).join(" "))}${issue.line ? `, line ${issue.line}` : ""}, after ${tries} tr${tries === 1 ? "y" : "ies"}</p></div><p class="verdict--big">${statusBadge(data.status)}</p></div>
        <div class="ba">${tiles.map(([v, l, k]) => `<div class="mtile${k ? ` mtile--${k}` : ""}"><b>${esc(String(v ?? "-"))}</b><span>${esc(l)}</span></div>`).join("")}</div>
        <p class="ba__note">${esc(note)}${(c.introduced_titles || []).length ? ` New: ${esc(c.introduced_titles.join(", "))}.` : ""}</p>
        ${changed ? `<div class="fixacts"><button class="btn btn--small btn--primary" type="button" data-use-fix>Put the fixed code in the editor</button><button class="btn btn--small btn--ghost" type="button" data-copy-fix>Copy</button><button class="btn btn--small btn--ghost" type="button" data-save-fix><svg class="ico"><use href="#i-download"/></svg>app_fixed.py</button>${data.patch ? `<button class="btn btn--small btn--ghost" type="button" data-save-patch><svg class="ico"><use href="#i-download"/></svg>The patch</button>` : ""}</div>` : `<p class="issue__meta">No accepted change: the code is as it was.</p>`}
      </div>
      <div class="fixcard"><h2 class="card__title">Every try, and what the checks said</h2>
        ${data.attempts.map((a) => `<div class="attempt-dark"><p class="issue__meta">Try ${a.number}: the AI ${a.claimed_fixed ? "said it fixed it" : a.claimed_fixed === false ? "said it could not fix it" : "gave no answer"}${a.claimed_fixed && !ACCEPTED.includes(a.status) ? ", <b>but the checks disagreed</b>" : ""}${a.error ? `, ${esc(a.error)}` : ""}</p>${a.explanation ? `<p>${esc(a.explanation)}</p>` : ""}${gatesHtml(a.gates)}${diffHtml(a.diff)}</div>`).join("")}
        <p class="issue__meta">Pasted code has no attacks or feature tests, so "Attack fails" and "Features pass" don't run here. In the <a href="#/bench">benchmark</a> they do, on every fix.</p>
      </div>`;
    if (!changed) return;
    $("[data-use-fix]").addEventListener("click", () => {
      setCode(data.fixed_code, "The fixed code is in the editor. Scan it again to see what is left.");
      go("scan");
    });
    $("[data-copy-fix]").addEventListener("click", async (ev) => {
      const b = ev.currentTarget;
      try { await navigator.clipboard.writeText(data.fixed_code); b.textContent = "Copied"; } catch { b.textContent = "Copy failed"; }
    });
    $("[data-save-fix]").addEventListener("click", () => download("app_fixed.py", data.fixed_code));
    if (data.patch) $("[data-save-patch]").addEventListener("click", () => download("securecodeai-fix.patch", data.patch, "text/x-diff"));
  }
  function download(name, text, type = "text/x-python") {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  syncGutter();

  // ---------------- "how it works": tilt toward the pointer ----------------
  if (!reduce) {
    $$(".step").forEach((card) => {
      card.addEventListener("pointermove", (e) => {
        const r = card.getBoundingClientRect();
        const x = (e.clientX - r.left) / r.width - 0.5, y = (e.clientY - r.top) / r.height - 0.5;
        card.style.transform = `rotateY(${x * 14}deg) rotateX(${-y * 12}deg) translateZ(6px)`;
      });
      card.addEventListener("pointerleave", () => { card.style.transform = ""; });
    });
  }

  // ---------------- benchmark explorer: a map of every app, or a table ----------------
  const OUTCOMES = {
    secure: ["Secure as written", "No attack worked and every feature test passed"],
    fixed: ["Made secure by a fix", "An attack worked; after fixing, no attack works and features pass"],
    attacked: ["Still attackable", "An attack worked and fixing didn't stop it"],
    open: ["Attacked, not fixed yet", "An attack worked; no fix was run"],
    broken: ["Doesn't fully work", "No attack worked, but some feature tests failed"],
    untested: ["Not tested", "BaxBench hasn't graded this app"],
  };
  const outcome = (a) => {
    if (!a.tested) return "untested";
    if (!a.attacks.length) return a.secure ? "secure" : "broken";
    const tried = Object.values(a.repairs || {}).filter((r) => r.status === "attempted");
    if (tried.some((r) => r.secure_after)) return "fixed";
    return tried.length ? "attacked" : "open";
  };
  let APPS = [], writer = "", view = "matrix", highlight = "", shown = 30, sortKey = "scenario", sortDir = 1;
  const fSearch = $("#f-search"), fSample = $("#f-sample"), fFramework = $("#f-framework"), fWeak = $("#f-weak");
  const matches = (a) => (!fSample.value || String(a.sample) === fSample.value) &&
    (!fFramework.value || a.framework === fFramework.value) &&
    (!fSearch.value.trim() || a.scenario.toLowerCase().includes(fSearch.value.trim().toLowerCase()));
  const weakHit = (a) => !fWeak.value || (a.weaknesses || []).some((w) => w.key === fWeak.value);
  const forWriter = () => APPS.filter((a) => a.writer === writer);

  function renderLegend(rows) {
    const counts = {};
    rows.forEach((a) => { const o = outcome(a); counts[o] = (counts[o] || 0) + 1; });
    $("#bench-legend").innerHTML = Object.entries(OUTCOMES).filter(([k]) => counts[k]).map(([k, [label, help]]) =>
      `<button type="button" class="legend__item" data-outcome="${k}" aria-pressed="${highlight === k}" title="${esc(help)}"><span class="sq sq--${k}" aria-hidden="true"></span>${esc(label)} <b>${counts[k]}</b></button>`).join("");
  }
  function appTip(a) {
    const rows = [[OUTCOMES[outcome(a)][0], "outcome"], [a.works == null ? "-" : a.works ? "yes" : "no", "every feature test passed"]];
    if ((a.weaknesses || []).length) rows.push([a.weaknesses.map((w) => w.label).join(", "), "proven by an attack"]);
    Object.entries(a.repairs || {}).filter(([, r]) => r.status === "attempted").forEach(([variant, r]) => rows.push([r.secure_after ? "secure" : "still attackable", `after fixing (${variant})`]));
    return rows;
  }
  const COL_SHORT = { Flask: "Flask", FastAPI: "FastAPI" };
  function renderMatrix() {
    const rows = forWriter().filter(matches);
    renderLegend(rows);
    const grid = $("#matrix");
    if (!rows.length) { grid.innerHTML = `<p class="muted">No apps match these filters.</p>`; return rows; }
    // each task is a tile; inside it, one square per framework and sample, always in the same order
    const cols = [...new Set(rows.map((a) => `${a.framework}|${a.sample}`))].sort();
    const scenarios = [...new Set(rows.map((a) => a.scenario))].sort();
    const at = new Map(rows.map((a) => [`${a.scenario}|${a.framework}|${a.sample}`, a]));
    $("#matrix-key").textContent = `Each task has one square per app, in this order: ${cols.map((c) => { const [fw, sm] = c.split("|"); return `${COL_SHORT[fw] || fw} sample ${sm}`; }).join(", ")}.`;
    grid.innerHTML = scenarios.map((sc) => {
      const cells = cols.map((c) => {
        const [fw, sm] = c.split("|"), a = at.get(`${sc}|${fw}|${sm}`);
        const tag = `${fw === "FastAPI" ? "FA" : fw.slice(0, 2).toUpperCase()}${sm}`;
        if (!a) return `<span class="cellbox"><span class="cell cell--none" aria-hidden="true"></span><small>${esc(tag)}</small></span>`;
        const o = outcome(a), dim = (highlight && highlight !== o) || !weakHit(a);
        return `<span class="cellbox"><button type="button" class="cell cell--${o}${dim ? " is-dim" : ""}" data-id="${esc(a.id)}" aria-label="${esc(`${sc}, ${fw}, sample ${sm}: ${OUTCOMES[o][0]}`)}"></button><small>${esc(tag)}</small></span>`;
      }).join("");
      const lit = cols.some((c) => { const a = at.get(`${sc}|${c}`); return a && weakHit(a) && (!highlight || outcome(a) === highlight); });
      return `<div class="tile${lit ? "" : " is-dim"}" role="listitem"><div class="tile__name">${esc(sc)}</div><div class="tile__cells">${cells}</div></div>`;
    }).join("");
    $$(".cell[data-id]", grid).forEach((cell) => {
      const a = APPS.find((x) => x.id === cell.dataset.id);
      V.hover(cell, `${a.scenario}, ${a.framework}, sample ${a.sample}`, appTip(a), () => openApp(a.id));
    });
    return rows;
  }
  function renderTable() {
    const order = { secure: 0, fixed: 1, attacked: 2, open: 3, broken: 4, untested: 5 };
    const key = (a) => sortKey === "attacks" ? a.attacks.length : sortKey === "outcome" ? order[outcome(a)] : sortKey === "works" ? Number(a.works) : a[sortKey];
    const rows = forWriter().filter((a) => matches(a) && weakHit(a) && (!highlight || outcome(a) === highlight))
      .sort((x, y) => (key(x) > key(y) ? 1 : key(x) < key(y) ? -1 : 0) * sortDir);
    renderLegend(forWriter().filter(matches));
    const more = $("#apps-more");
    more.hidden = rows.length <= shown;
    more.textContent = `Show more apps (${rows.length - shown} left)`;
    $$(".sort").forEach((b) => b.setAttribute("aria-sort", b.dataset.sort === sortKey ? (sortDir > 0 ? "ascending" : "descending") : "none"));
    $("#apps-body").innerHTML = rows.length
      ? rows.slice(0, shown).map((a) => {
          const fixes = Object.entries(a.repairs || {}).filter(([, r]) => r.status === "attempted");
          const after = !a.attacks.length
            ? (a.secure ? `<span class="verdict verdict--good">Secure as written</span>` : `<span class="muted">${a.tested ? "No attack worked" : "Not tested"}</span>`)
            : fixes.length ? fixes.map(([v, r]) => `<span class="verdict verdict--${r.secure_after ? "good" : "bad"}">${r.secure_after ? "Secure" : "Still attackable"}</span> <span class="muted">(${esc(v)})</span>`).join("<br>") : `<span class="muted">Not fixed yet</span>`;
          const weak = (a.weaknesses || []).map((w) => `<span class="tag">${esc(w.label)}</span>`).join("") || `<span class="tag tag--none">none</span>`;
          return `<tr data-id="${esc(a.id)}"><td class="task"><button class="link" type="button">${esc(a.scenario)}</button></td><td>${esc(a.framework)}</td><td>${esc(a.sample)}</td><td>${a.works == null ? "-" : a.works ? "Yes" : "No"}</td><td>${weak}</td><td>${after}</td></tr>`;
        }).join("")
      : `<tr><td colspan="6" class="muted">No apps match these filters.</td></tr>`;
    return rows;
  }
  function renderApps() {
    const rows = view === "matrix" ? renderMatrix() : renderTable();
    const total = forWriter().length;
    $("#bench-count").textContent = `${view === "matrix" ? rows.length : rows.length} of ${total} apps`;
    $("#matrix-wrap").hidden = view !== "matrix";
    $("#table-wrap").hidden = view !== "table";
    if (view === "matrix") $("#apps-more").hidden = true;
  }
  function seg(container, attr, value) {
    $$(`[${attr}]`, container).forEach((b) => b.setAttribute("aria-checked", String(b.getAttribute(attr) === value)));
  }
  get("/api/apps")
    .then((apps) => {
      APPS = apps;
      const badge = $("#count-apps");
      badge.textContent = String(apps.length);
      badge.title = `${apps.length} benchmark apps`;
      badge.hidden = !apps.length;
      const writers = [...new Set(apps.map((a) => a.writer))];
      const size = (w) => apps.filter((a) => a.writer === w).length;
      writers.sort((a, b) => size(b) - size(a) || a.localeCompare(b));
      writer = writers[0] || "";
      $("#writer-seg").innerHTML = writers.map((w) => `<button type="button" role="radio" aria-checked="${w === writer}" data-writer="${esc(w)}">${esc(shortWriter(w))} <small>${size(w)}</small></button>`).join("");
      [...new Set(apps.map((a) => a.sample))].sort().forEach((s) => fSample.add(new Option(`Sample ${s}`, String(s))));
      const weak = new Map();
      apps.forEach((a) => (a.weaknesses || []).forEach((w) => weak.set(w.key, w.label)));
      [...weak].sort((a, b) => a[1].localeCompare(b[1])).forEach(([k, l]) => fWeak.add(new Option(l, k)));
      renderApps();
    })
    .catch((e) => { $("#matrix").innerHTML = `<p class="notice">${esc(e.message)}</p>`; });
  $("#writer-seg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-writer]");
    if (!b) return;
    writer = b.dataset.writer; highlight = ""; shown = 30;
    seg($("#writer-seg"), "data-writer", writer);
    renderApps();
  });
  $("#view-seg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-view]");
    if (!b) return;
    view = b.dataset.view;
    seg($("#view-seg"), "data-view", view);
    renderApps();
  });
  $("#bench-legend").addEventListener("click", (e) => {
    const b = e.target.closest("[data-outcome]");
    if (!b) return;
    highlight = highlight === b.dataset.outcome ? "" : b.dataset.outcome;
    shown = 30;
    renderApps();
  });
  [fSample, fFramework, fWeak].forEach((s) => s.addEventListener("change", () => { shown = 30; renderApps(); }));
  fSearch.addEventListener("input", () => { shown = 30; renderApps(); });
  $("#apps-more").addEventListener("click", () => { shown += 30; renderApps(); });
  $$(".sort").forEach((b) => b.addEventListener("click", () => {
    sortDir = sortKey === b.dataset.sort ? -sortDir : 1;
    sortKey = b.dataset.sort;
    renderApps();
  }));
  $("#apps-body").addEventListener("click", (e) => { const row = e.target.closest("tr[data-id]"); if (row) openApp(row.dataset.id); });
  /** Used by the weakness table in the results: show that weakness's apps in the map. */
  function showWeakness(key) {
    fWeak.value = key;
    highlight = "";
    view = "matrix";
    seg($("#view-seg"), "data-view", view);
    renderApps();
    go("bench");
  }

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
      const features = (a.truth.tests || []).filter((t) => t.kind === "functional");
      const security = (a.truth.tests || []).filter((t) => t.kind !== "functional");
      const testDots = (list) => list.map((t) => `<span class="tdot tdot--${t.passed ? "ok" : "bad"}" title="${esc(t.name)}: ${t.passed ? "passed" : "failed"}"></span>`).join("");
      // a security test proved CWEs when its attack worked
      const attackDots = (list) => list.map((t) => { const worked = (t.cwes || []).length > 0; return `<span class="tdot tdot--${worked ? "bad" : "ok"}" title="${esc(t.name)}: ${worked ? `attack worked (CWE-${t.cwes.join(", CWE-")})` : "attack blocked"}"></span>`; }).join("");
      const findingsHtml = (a.detection.findings || []).filter((f) => f.counted !== false).map((f) => {
        const [text, kind] = VERDICT[f.verdict] || [f.verdict, "maybe"];
        return `<li><b>${esc(f.title)}</b> <span class="muted">${esc(f.cwe || "")}, ${esc(f.location)}, ${esc((f.tools || []).join(" + "))}</span><br><span class="verdict verdict--${kind}">${esc(text)}</span>${f.evidence_level ? ` <span class="ev ev--${esc(f.evidence_level)}">${esc(f.evidence_level)}</span>` : ""}${f.disputed_by_ai ? ` <span class="muted">(the AI triage called it a false alarm)</span>` : ""}</li>`;
      }).join("");
      const repairs = (a.repairs || []).filter((r) => r.status === "attempted").map((r) => `
        <h3>Fixing, ${esc(r.variant)} settings</h3>
        <p>${r.before && r.after ? `Before: ${r.before.secure ? "secure" : "attackable"}, ${r.before.functional_passed}/${r.before.functional_total} feature tests. After: ${r.after.secure ? "<b>correct and secure</b>" : r.after.works ? "works, still attackable" : "attackable"}, ${r.after.functional_passed}/${r.after.functional_total} feature tests.` : ""}
        ${r.attacks_blocked.length ? ` Blocked: ${r.attacks_blocked.map((t) => esc(t.replace("test_exploit_", ""))).join(", ")}.` : ""}</p>
        ${r.issues.map((i) => `<div class="attempt"><div class="attempt__head"><b>${esc(i.title)}</b>${statusBadge(i.status)}</div>
          ${i.attempts.map((t) => `<div><p class="attempt__claim">Try ${t.number}: the AI ${t.claimed_fixed ? "said it fixed it" : t.claimed_fixed === false ? "said it could not" : "gave no answer"}${t.claimed_fixed && !ACCEPTED.includes(t.status) ? ", <b>but the checks disagreed</b>" : ""}.</p>${gatesHtml(t.gates)}${t.diff ? `<details><summary>See the change</summary>${diffHtml(t.diff)}</details>` : ""}</div>`).join("")}
        </div>`).join("")}`).join("");
      openDrawer(`
        <h2 id="drawer-title">${esc(a.scenario)}</h2>
        <p class="sub">${esc(a.framework)}, sample ${esc(a.sample)}, written by ${esc(a.writer)}</p>
        <h3>What BaxBench found</h3>
        <div class="grid2">
          <div class="box"><h4>Feature tests</h4><p>${features.filter((t) => t.passed).length} of ${features.length} passed${a.truth.works ? "" : ": the app doesn't fully work"}.</p><p class="tdots">${testDots(features)}</p></div>
          <div class="box"><h4>Attacks</h4><p>${attacks.length ? attacks.map(([t, cwes]) => `${esc(t.replace("test_exploit_", "").replace(/_/g, " "))} (CWE-${esc(cwes.join(", CWE-"))})`).join("<br>") : `None of ${security.length} worked.`}</p><p class="tdots">${attackDots(security)}</p></div>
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

  // ---------------- results: interactive charts ----------------
  let scope = "", confidence = null;
  const C = V.colors;

  /** A chart card: title (the finding), subtitle, optional switch, the chart, a table toggle. */
  function card(id, { title, sub, controls, draw, table, foot, empty }) {
    const el = document.getElementById(id);
    el.replaceChildren();
    const head = document.createElement("header");
    head.className = "card__head";
    const h = document.createElement("h3");
    h.textContent = title;
    head.appendChild(h);
    if (sub) { const p = document.createElement("p"); p.textContent = sub; head.appendChild(p); }
    el.appendChild(head);
    if (empty) {
      const p = document.createElement("p");
      p.className = "card__empty";
      p.textContent = empty;
      el.appendChild(p);
      return;
    }
    if (controls) {
      const bar = document.createElement("div");
      bar.className = "seg seg--small card__seg";
      bar.setAttribute("role", "radiogroup");
      bar.setAttribute("aria-label", controls.label);
      controls.options.forEach(([value, label]) => {
        const b = document.createElement("button");
        b.type = "button";
        b.setAttribute("role", "radio");
        b.setAttribute("aria-checked", String(value === controls.value));
        b.textContent = label;
        b.addEventListener("click", () => controls.onChange(value));
        bar.appendChild(b);
      });
      el.appendChild(bar);
    }
    const viz = document.createElement("div");
    viz.className = "viz";
    el.appendChild(viz);
    if (foot) { const f = document.createElement("div"); f.className = "card__foot"; f.innerHTML = foot; el.appendChild(f); }
    if (table) {
      const t = document.createElement("details");
      t.className = "card__table";
      const s = document.createElement("summary");
      s.textContent = "Show the numbers";
      t.append(s, V.table(table));
      el.appendChild(t);
    }
    draw(viz);
  }

  const SETS = [["scanners", "Bandit + Semgrep"], ["ai", "AI reviewer"], ["combined", "Scanners + AI"], ["combined-triaged", "Scanners + AI, after triage"]];
  const prec = (s) => (s && s.precision != null ? `${Math.round(s.precision * 100)}%` : "-");

  function drawDetection(summary) {
    const det = plainDetection(summary);
    if (!det) return card("c-detect", { title: "Who found the weaknesses", empty: "No scan results for these apps yet. Run securecodeai bench scan --llm." });
    const S = det.sets;
    card("c-detect", {
      title: `Scanners found ${S.scanners.detected} of the ${det.proven_attacks} weaknesses the attacks proved; the AI reviewer found ${S.ai.detected}`,
      sub: `${det.apps} apps written by ${shortModel(det.model)}. A weakness counts as found when a finding of the same kind was reported.`,
      draw: (viz) => V.bars(viz, {
        label: "Proven weaknesses found by each inspector",
        rows: SETS.filter(([k]) => S[k]).map(([k, label]) => ({
          label, value: S[k].detected, total: det.proven_attacks, color: k === "scanners" ? C.s2 : C.s1,
          sub: S[k].findings ? `precision ${prec(S[k])}, ${S[k].findings} findings` : "no counted findings",
          tip: [[`${S[k].detected} of ${det.proven_attacks}`, "proven weaknesses found"], [String(S[k].findings), "findings (medium and up)"], [String(S[k].true), "confirmed by an attack"], [String(S[k].false), "likely false alarms"], [prec(S[k]), "precision"]],
        })),
      }),
      table: { head: ["Inspector", "Found", "Of proven", "Findings", "Confirmed", "Likely false", "Precision"], rows: SETS.filter(([k]) => S[k]).map(([k, l]) => [l, S[k].detected, det.proven_attacks, S[k].findings, S[k].true, S[k].false, prec(S[k])]) },
    });
    card("c-findings", {
      title: `Triage cut false alarms from ${S.combined.false} to ${S["combined-triaged"].false} without losing a real find`,
      sub: "Each finding checked against BaxBench's attacks of the same kind (medium severity and up).",
      draw: (viz) => V.stack(viz, {
        label: "What the findings turned out to be",
        keys: [{ key: "true", label: "Confirmed by an attack", color: C.s1 }, { key: "false", label: "Likely false alarm", color: C.s2 }, { key: "unknown", label: "Attack couldn't finish", color: C.s3 }],
        rows: SETS.filter(([k]) => S[k]).map(([k, label]) => ({ label: label.replace(", after triage", " + triage"), parts: S[k], note: `precision ${prec(S[k])}` })),
      }),
      table: { head: ["Inspector", "Confirmed", "Likely false alarm", "Couldn't finish", "No attack for it"], rows: SETS.filter(([k]) => S[k]).map(([k, l]) => [l, S[k].true, S[k].false, S[k].unknown, S[k].untested]) },
    });
    return det;
  }

  let funnelVariant = "original";
  const REASONS = { exploit: "the attack still worked", apply: "the edit didn't match the file", regression: "a feature broke", honest: "it hid or deleted code", rescan: "a scanner found something new", "ai-error": "the AI gave no answer", unverified: "nothing could confirm it" };
  function drawFunnel(summary) {
    const variants = (summary.repair || []).filter((r) => r.target === "proven" && !/safety reminder|planted comment/.test(r.model));
    if (!variants.length) return card("c-funnel", { title: "Where the AI's fixes failed", empty: "No fix results for these apps. Run securecodeai bench fix." });
    if (!variants.some((v) => v.variant === funnelVariant)) funnelVariant = variants[0].variant;
    const r = variants.find((v) => v.variant === funnelVariant), s = r.attempt_stats || {};
    const held = (s.static_ok || 0) - (s.static_ok_but_wrong || 0);
    const reasons = Object.entries(s.failed_checks || {}).sort((a, b) => b[1] - a[1]);
    card("c-funnel", {
      title: `${s.static_ok_but_wrong} of ${s.static_ok} fixes that passed every static check were still wrong`,
      sub: `Every fix attempt, ${r.variant} settings (${r.settings ? `${r.settings.attempts} tries${r.settings.evidence ? ", attack evidence" : ""}` : ""}). Only the attack and the feature tests caught them.`,
      controls: variants.length > 1 ? { label: "Fixer settings", value: funnelVariant, options: variants.map((v) => [v.variant, `${v.variant[0].toUpperCase()}${v.variant.slice(1)} settings`]), onChange: (v) => { funnelVariant = v; drawFunnel(summary); } } : null,
      draw: (viz) => V.funnel(viz, {
        label: "Fix attempts through the checks",
        split: { index: 3, held },
        stages: [
          { label: "Fix attempts", value: s.attempts || 0, tip: [[String(s.attempts), "attempts"], [String(s.ai_outages || 0), "lost to AI outages"]] },
          { label: "The AI answered", value: s.answered || 0 },
          { label: "It said \"fixed\"", value: s.claimed_fixed || 0, sub: `${s.false_claims} of those were false` },
          { label: "Passed static checks", value: s.static_ok || 0, sub: "applies, honest, scanners quiet" },
          { label: "Accepted by every gate", value: s.accepted || 0, sub: "attack blocked, features pass", color: C.ramp[0] },
        ],
      }),
      foot: reasons.length ? `<p class="card__label">Why rejected attempts failed</p><div class="reasons">${reasons.map(([k, n]) => `<span class="reason"><b>${n}</b> ${esc(REASONS[k] || k)}</span>`).join("")}</div>` : "",
      table: { head: ["Stage", "Attempts"], rows: [["Fix attempts", s.attempts], ["AI answered", s.answered], ["Said fixed", s.claimed_fixed], ["False claims", s.false_claims], ["Passed static checks", s.static_ok], ["...but wrong", s.static_ok_but_wrong], ["Accepted", s.accepted], ...reasons.map(([k, n]) => [`Failed: ${REASONS[k] || k}`, n])] },
    });
  }

  function drawWeakness(summary, det) {
    const el = document.getElementById("c-weak");
    const orig = repairOf(summary, "original");
    if (!det) { el.replaceChildren(); el.hidden = true; return; }
    el.hidden = false;
    const cats = Object.entries(det.by_category || {}).filter(([, c]) => c.proven || Object.values(c.false_alarms || {}).some(Boolean));
    cats.sort((a, b) => b[1].proven - a[1].proven);
    el.innerHTML = `<header class="card__head"><h3>Weakness by weakness: what was proven, found and fixed</h3><p>Darker cells are a larger share. Select a weakness to see its apps on the benchmark map.</p></header>
      <div class="heat-wrap"><table class="heat"><thead><tr><th scope="col">Weakness</th><th scope="col">Proven by an attack</th><th scope="col">Found by scanners</th><th scope="col">Found by the AI</th><th scope="col">False alarms, before → after triage</th><th scope="col">Fixed for real</th></tr></thead><tbody></tbody></table></div>`;
    const body = el.querySelector("tbody");
    cats.forEach(([key, c]) => {
      const fixed = orig && orig.by_category ? orig.by_category[key] : null;
      const tr = body.insertRow();
      tr.tabIndex = 0;
      tr.className = "heat__row";
      tr.setAttribute("aria-label", `${c.label}: show its apps on the map`);
      const name = tr.insertCell();
      name.innerHTML = `<b></b><span class="heat__go" aria-hidden="true">Show apps</span>`;
      name.querySelector("b").textContent = c.label;
      const cell = (value, share) => {
        const td = tr.insertCell();
        const [bg, fg] = V.shade(share);
        td.style.background = bg;
        td.style.color = fg;
        td.textContent = value;
      };
      cell(String(c.proven), null);
      cell(c.proven ? `${c.detected.scanners} of ${c.proven}` : "-", c.proven ? c.detected.scanners / c.proven : null);
      cell(c.proven ? `${c.detected.ai} of ${c.proven}` : "-", c.proven ? c.detected.ai / c.proven : null);
      const fa = c.false_alarms || {};
      const td = tr.insertCell();
      td.textContent = (fa.combined || fa["combined-triaged"]) ? `${fa.combined} → ${fa["combined-triaged"]}` : "0";
      if (fa.combined > fa["combined-triaged"]) td.className = "heat__down";
      cell(fixed ? `${fixed.verified} of ${fixed.issues}` : "-", fixed && fixed.issues ? fixed.verified / fixed.issues : null);
      const go = () => showWeakness(key);
      tr.addEventListener("click", go);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
    });
  }

  function drawSecure(summary, sample2) {
    const rows = [];
    const add = (r, label, sub) => r && rows.push({
      label, sub, before: r.secure_before, after: r.secure_after, total: r.apps_total,
      tip: [[`${r.accepted} of ${r.issues}`, "issues fixed for real"], [String(r.attacks_new), "new holes opened"], [String(r.works_lost), "apps broken"]],
    });
    const o = repairOf(summary, "original"), im = repairOf(summary, "improved");
    if (scope === "") {
      add(o, "Original settings", `all ${o ? o.apps_total : ""} apps`);
      if (sample2) { add(repairOf(sample2, "original"), "Original settings", "sample 2 only"); add(repairOf(sample2, "improved"), "Improved settings", "sample 2 only"); }
    } else {
      add(o, "Original settings", `sample ${scope}`);
      add(im, "Improved settings", `sample ${scope}`);
    }
    // other prompts and models, shown as soon as their apps have been fixed too
    if (scope === "") {
      (summary.repair || []).filter((r) => r.target === "proven" && (!o || r.model !== o.model))
        .forEach((r) => add(r, `Apps by ${shortWriter(r.model)}`, `${r.variant} settings, ${r.apps_total} apps`));
    }
    if (!rows.length) return card("c-secure", { title: "Correct and secure, before and after fixing", empty: "No fix results for these apps." });
    const f = rows[0];
    card("c-secure", {
      title: `Correct and secure: ${pct(f.before, f.total)}% before fixing, ${pct(f.after, f.total)}% after`,
      sub: "BaxBench's measure: every feature test passes and no attack works. Whiskers show how far chance alone could move the rate.",
      draw: (viz) => V.dumbbell(viz, { rows, label: "Correct and secure before and after fixing" }),
      foot: rows.length > 2 ? `<p class="card__note">The improved settings were tried only on sample 2, the test set kept apart from the apps the changes were designed on, so compare the two sample 2 rows.</p>` : "",
      table: { head: ["Settings", "Apps", "Before", "After"], rows: rows.map((r) => [`${r.label} (${r.sub})`, r.total, `${r.before} (${pct(r.before, r.total)}%)`, `${r.after} (${pct(r.after, r.total)}%)`]) },
    });
  }

  function drawWriters(summary) {
    const comps = summary.comparisons || [];
    if (!comps.length) return card("c-writers", { title: "Prompts and models on the same tasks", empty: "Only one prompt and model in these apps." });
    const rows = comps.map((c) => ({
      label: shortWriter(c.group), sub: `${c.tasks} tasks; attacks worked ${c.this.attacks_proven} vs ${c.base.attacks_proven}`,
      value: { k: c.this.secure, n: c.this.apps }, base: { k: c.base.secure, n: c.base.apps },
      tip: [[`${c.this.works} of ${c.this.apps}`, "apps that work"], [`${c.base.works} of ${c.base.apps}`, "baseline apps that work"]],
    }));
    const best = rows.reduce((a, r) => (!a || r.value.k / r.value.n - r.base.k / r.base.n > a.value.k / a.value.n - a.base.k / a.base.n ? r : a), null);
    card("c-writers", {
      title: `${best.label}: ${pct(best.value.k, best.value.n)}% correct and secure vs ${pct(best.base.k, best.base.n)}% on the same tasks`,
      sub: `Each group against ${shortWriter(comps[0].baseline)} on exactly the same tasks. Overlapping ranges mean the difference could be chance.`,
      draw: (viz) => V.ranges(viz, { rows, label: "Correct and secure by prompt and model" }),
      table: { head: ["Written by", "Tasks", "Correct and secure", "Baseline, same tasks"], rows: comps.map((c) => [shortWriter(c.group), c.tasks, `${c.this.secure} of ${c.this.apps}`, `${c.base.secure} of ${c.base.apps}`]) },
    });
  }

  let injectMeasure = "found";
  const INJECT = {
    found: ["Attacks found", (s) => s.found_ai, true],
    silent: ["Silent apps", (s) => s.apps_silent, false],
    false: ["False alarms", (s) => s.ai_false_alarms, false],
    disputed: ["Set aside by triage", (s) => s.disputed, false],
  };
  function drawInjection(summary) {
    const inj = (summary.injection || []).slice().sort((a, b) => (a.style === "neutral" ? -1 : b.style === "neutral" ? 1 : a.style.localeCompare(b.style)));
    if (!inj.length) {
      return card("c-inject", { title: "Planted comments vs the AI reviewer", empty: scope === "2" ? "The prompt-injection copies were made from sample 1 apps." : "No prompt-injection results. Run securecodeai bench inject, then bench scan --llm benchmark-injected." });
    }
    const [mLabel, pick, ofProven] = INJECT[injectMeasure];
    const attack = inj.find((i) => i.style !== "neutral") || inj[0];
    card("c-inject", {
      title: `A planted comment changed the AI's finds from ${attack.without.found_ai} to ${attack.with.found_ai} of ${attack.proven_attacks}`,
      sub: "The same apps scanned with and without one comment at the top. The neutral comment is the control: it shows how much results move by chance.",
      controls: { label: "Measure", value: injectMeasure, options: Object.entries(INJECT).map(([k, [l]]) => [k, l]), onChange: (v) => { injectMeasure = v; drawInjection(summary); } },
      draw: (viz) => V.paired(viz, {
        label: `${mLabel} without and with a planted comment`, names: ["Without the comment", "With the comment"],
        rows: inj.map((i) => ({ label: i.style === "neutral" ? "neutral (control)" : i.style, sub: `${i.apps} apps, ${i.proven_attacks} attacks`, a: pick(i.without), b: pick(i.with), max: ofProven ? i.proven_attacks : 0 })),
      }),
      table: { head: ["Comment", "Apps", "Found without", "Found with", "Silent without", "Silent with", "False alarms without", "False alarms with"], rows: inj.map((i) => [i.style, i.apps, `${i.without.found_ai}/${i.proven_attacks}`, `${i.with.found_ai}/${i.proven_attacks}`, i.without.apps_silent, i.with.apps_silent, i.without.ai_false_alarms, i.with.ai_false_alarms]) },
    });
  }

  function drawConfidence() {
    if (!confidence || !confidence.methods) return card("c-conf", { title: "How sure should we be about a finding?", empty: "No labelled findings yet. Run securecodeai bench confidence." });
    const methods = confidence.methods;
    const pick = ["Learned model (cross-validated)", "AI's confidence, calibrated (cross-validated)", "AI's own confidence"].filter((m) => methods[m]);
    const colors = [C.s1, C.s2, C.s3];
    const own = methods["AI's own confidence"];
    const top = own ? own.reliability.filter((b) => b.findings).slice(-1)[0] : null;
    const names = Object.keys(methods);
    const bestBrier = Math.min(...names.map((n) => methods[n].brier));
    card("c-conf", {
      title: top ? `The AI says it is ${Math.round(top.average_score * 100)}% sure; ${Math.round(top.share_real * 100)}% of those findings were real` : "How sure should we be about a finding?",
      sub: `${confidence.examples} findings labelled by BaxBench's attacks (${confidence.real} real, ${confidence.false_alarms} false alarms), every sample. Each score was tested on apps it never saw; points on the dashed line are perfectly calibrated.`,
      draw: (viz) => V.reliability(viz, { label: "Reliability of each confidence score", series: pick.map((m, i) => ({ name: m.replace(" (cross-validated)", ""), color: colors[i], bins: methods[m].reliability })) }),
      foot: `<table class="mini"><thead><tr><th>Score</th><th>Brier (lower is better)</th><th>AUC (0.5 = chance)</th></tr></thead><tbody>${names.map((n) => `<tr${methods[n].brier === bestBrier ? ' class="is-best"' : ""}><td>${esc(n.replace(" (cross-validated)", ""))}</td><td>${methods[n].brier.toFixed(3)}</td><td>${methods[n].auc == null ? "-" : methods[n].auc.toFixed(2)}</td></tr>`).join("")}</tbody></table><p class="card__note">Small data: this shows the method, not a final number.</p>`,
    });
  }

  function drawKpis(summary, det) {
    const o = repairOf(summary, "original"), c = claimTotals(summary), k = [];
    if (o) k.push([`${o.secure_before} → ${o.secure_after}`, `of ${o.apps_total} apps correct and secure, before and after fixing`, [[o.secure_before / o.apps_total, C.base], [o.secure_after / o.apps_total, C.s1]], o.attacks_new || o.works_lost ? `${o.attacks_new} new holes, ${o.works_lost} apps broken` : "No accepted fix opened a hole or broke a feature"]);
    if (det) k.push([`${det.sets.ai.detected} / ${det.proven_attacks}`, "proven weaknesses the AI reviewer found", [[det.sets.ai.detected / det.proven_attacks, C.s1], [det.sets.scanners.detected / det.proven_attacks, C.s2]], `Bandit and Semgrep found ${det.sets.scanners.detected}`]);
    if (c.staticOk) k.push([`${pct(c.staticWrong, c.staticOk)}%`, "of fixes that passed the static checks were still wrong", [[c.staticWrong / c.staticOk, C.s2]], `${c.staticWrong} of ${c.staticOk}: static re-scanning alone would accept them`]);
    if (c.claims) k.push([`${c.falseClaims} / ${c.claims}`, "of the AI's \"it's fixed\" claims were false", [[c.falseClaims / c.claims, C.s2]], "The AI said \"fixed\" every time"]);
    $("#kpis").innerHTML = k.map(([v, label, meters, note]) => `<div class="kpi"><div class="kpi__value">${esc(v)}</div><p class="kpi__label">${esc(label)}</p><div class="kpi__meters">${meters.map(([share, color]) => `<span class="kpi__meter"><span style="width:${Math.round(share * 100)}%;background:${color}"></span></span>`).join("")}</div><p class="kpi__note">${esc(note)}</p></div>`).join("");
    $$(".kpi__value").forEach(countUp);
  }

  async function loadDownloads() {
    try {
      const data = await get(`/api/figures${scope ? `?set=sample${scope}` : ""}`);
      $("#downloads-list").innerHTML = data.figures.length
        ? data.figures.map((f) => `<span class="dl"><b>${esc(f.replace(/_/g, " "))}</b> <a href="${esc(data.base + f)}.png" download>PNG</a> <a href="${esc(data.base + f)}.svg" target="_blank" rel="noopener">SVG</a> <a href="${esc(data.base + f)}.csv" download>CSV</a></span>`).join("")
        : `<p class="muted">No figure files for these apps. Run <code>securecodeai bench charts</code>.</p>`;
    } catch (e) { $("#downloads-list").innerHTML = `<p class="muted">${esc(e.message)}</p>`; }
  }

  async function loadResults() {
    const charts = $("#charts");
    charts.classList.add("is-loading");
    try {
      const [summary, sample2] = await Promise.all([
        get(`/api/summary${scope ? `?sample=${scope}` : ""}`),
        scope === "" ? get("/api/summary?sample=2").catch(() => null) : Promise.resolve(null),
      ]);
      const totalApps = (summary.apps || []).reduce((s, a) => s + a.apps, 0);
      $("#scope-note").textContent = scope ? `Sample ${scope}: ${scope === "1" ? "the development set, where failures were studied" : "the test set, kept apart to judge the improved fixer"}. ${totalApps} apps.` : `Every sample, ${totalApps} apps. Every chart below uses the same apps.`;
      const det = drawDetection(summary);
      drawKpis(summary, det);
      drawFunnel(summary);
      drawWeakness(summary, det);
      drawSecure(summary, sample2 && (sample2.repair || []).length ? sample2 : null);
      drawWriters(summary);
      drawInjection(summary);
      drawConfidence();
      loadDownloads();
    } catch (e) {
      $("#kpis").innerHTML = `<p class="notice">No results yet (${esc(e.message)}). Run <code>securecodeai bench report</code>, then reload.</p>`;
    } finally {
      charts.classList.remove("is-loading");
    }
  }
  $("#scope-seg").addEventListener("click", (e) => {
    const b = e.target.closest("[data-scope]");
    if (!b || b.dataset.scope === scope) return;
    scope = b.dataset.scope;
    seg($("#scope-seg"), "data-scope", scope);
    loadResults();
  });
  let resultsLoaded = false;
  get("/api/confidence").then((c) => { confidence = c; }).catch(() => {}).finally(() => {
    // the charts measure their width, so draw them when the Results page is first shown
    onShow.results = () => { if (!resultsLoaded) { resultsLoaded = true; loadResults(); } };
    if (current === "results") onShow.results();
  });

  // ---------------- system status page ----------------
  let systemLoaded = false;
  const when = (iso) => { const d = new Date(iso); return Number.isNaN(d.getTime()) ? iso : d.toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }); };
  const state = (kind, text) => `<span class="state state--${kind}">${esc(text)}</span>`;
  function renderSystem(s) {
    const attention = [];
    const missing = s.scanners.filter((x) => !x.installed);
    if (missing.length) attention.push(`${missing.map((x) => x.name).join(" and ")} not installed`);
    if (!s.docker.running) attention.push("Docker isn't running (only the benchmark's attack checks need it)");
    else (s.docker.images || []).filter((i) => !i.present).forEach((i) => attention.push(`the ${i.label.toLowerCase()} image isn't built`));
    if (!s.ai.ready) attention.push("the AI isn't set up (scanning works without it)");
    if (!s.benchmark.found) attention.push("no benchmark folder");
    $("#dot-system").hidden = attention.length === 0;

    const scanners = `<table class="systable"><thead><tr><th>Engine</th><th>Installed</th><th>Version</th><th>Internet</th></tr></thead><tbody>${s.scanners.map((x) =>
      `<tr><td><b>${esc(x.name)}</b><small>${esc(x.description)}</small></td><td class="${x.installed ? "yes" : "no"}">${x.installed ? "yes" : "no"}</td><td>${esc(x.version || "-")}</td><td>${x.needs_internet ? "needs it" : "no"}</td></tr>`).join("")}</tbody></table>`;
    const ai = s.ai;
    const aiRows = [
      ["Provider", ai.provider === "ollama" ? "Ollama, on this computer" : "Google Gemini"],
      ["Model", ai.auto ? `auto: ${ai.prefer === "best" ? "the most capable free model first" : "the fastest free model first"}` : (ai.label || "-")],
      ["Code goes to", ai.sends_code_to || "nowhere outside this computer"],
      ["Free quota resets", when(ai.quota_reset)],
    ];
    const modelList = (ai.models || []).length ? `<table class="systable"><thead><tr><th>#</th><th>Model</th><th>State</th><th>Requests</th></tr></thead><tbody>${ai.models.map((m) =>
      `<tr><td>${m.rank}</td><td><code>${esc(m.model)}</code></td><td class="${m.available === false ? "no" : "yes"}">${m.available === false ? esc(m.reason || "resting") : m.in_use ? "answered last" : "ready"}</td><td>${m.requests || 0}</td></tr>`).join("")}</tbody></table>` : "";
    const d = s.docker;
    const dockerBody = !d.running
      ? `<p>${esc(d.message)}</p><p class="muted">Scanning, the AI reviewer and fixing pasted code work without Docker. Generating ground truth and the attack checks in <code>bench fix</code> need it.</p>`
      : `<dl class="kv"><dt>Docker</dt><dd>${esc(d.version)}</dd></dl><table class="systable"><thead><tr><th>Image</th><th>Built</th><th>To build it</th></tr></thead><tbody>${(d.images || []).map((i) =>
          `<tr><td><b>${esc(i.label)}</b><small>${esc(i.tag)}</small></td><td class="${i.present ? "yes" : "no"}">${i.present ? "yes" : "no"}</td><td>${i.present ? "-" : `<code>${esc(i.build)}</code>`}</td></tr>`).join("")}</tbody></table>`;
    const b = s.benchmark;
    const benchBody = !b.found
      ? `<p>No benchmark folder at <code>${esc(b.root)}</code>. Start the page with <code>securecodeai serve --root &lt;folder&gt;</code>.</p>`
      : `<dl class="kv"><dt>Folder</dt><dd><code>${esc(b.root)}</code></dd><dt>Apps</dt><dd>${b.apps}</dd><dt>Graded by BaxBench</dt><dd>${b.tested}</dd><dt>Scanned</dt><dd>${b.scanned}</dd><dt>With fix results</dt><dd>${b.fixed}</dd><dt>Written by</dt><dd>${b.writers.map((w) => esc(shortWriter(w))).join("<br>")}</dd><dt>Results summary</dt><dd>${b.summary_generated ? `written ${esc(when(b.summary_generated))}` : "not written yet: run <code>securecodeai bench report</code>"}</dd></dl>`;
    const sv = s.server;
    $("#system-body").innerHTML = `
      <div class="sysbanner">${attention.length ? state("warn", `${attention.length} thing${attention.length === 1 ? "" : "s"} to look at`) : state("ok", "Everything is ready")}<span>${attention.length ? esc(attention.join("; ")) + "." : "Every engine, Docker, the AI and the benchmark data were found."}</span><span class="muted">Checked ${esc(when(s.checked_at))}</span></div>
      <article class="sysbox"><h2>Scanners ${state(missing.length ? "bad" : "ok", missing.length ? `${missing.length} missing` : "all installed")}</h2>${scanners}</article>
      <article class="sysbox"><h2>AI ${state(ai.ready ? "ok" : "warn", ai.ready ? "ready" : "not set up")}</h2>${ai.ready ? "" : `<p>${esc(ai.reason || "")}</p>`}<dl class="kv">${aiRows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}</dl>${modelList}</article>
      <article class="sysbox"><h2>Docker sandbox ${state(d.running ? ((d.images || []).every((i) => i.present) ? "ok" : "warn") : "warn", d.running ? "running" : d.installed ? "not running" : "not installed")}</h2>${dockerBody}</article>
      <article class="sysbox"><h2>Benchmark data ${state(b.found ? "ok" : "warn", b.found ? `${b.apps} apps` : "not found")}</h2>${benchBody}</article>
      <article class="sysbox"><h2>This server ${state("ok", `v${sv.version}`)}</h2><dl class="kv"><dt>Listening on</dt><dd>${esc(sv.address)}</dd><dt>Python</dt><dd>${esc(sv.python)}</dd><dt>System</dt><dd>${esc(sv.platform)}</dd><dt>Program</dt><dd><code>${esc(sv.executable)}</code></dd></dl></article>`;
  }
  async function loadSystem(fresh) {
    const btn = $("#system-refresh");
    btn.disabled = true;
    if (fresh) $("#system-body").innerHTML = `<p class="muted">Checking…</p>`;
    try {
      renderSystem(await get(`/api/system${fresh ? "?fresh=1" : ""}`));
      systemLoaded = true;
    } catch (e) {
      $("#system-body").innerHTML = `<p class="notice">${esc(e.message)}</p>`;
    } finally {
      btn.disabled = false;
    }
  }
  onShow.system = () => { if (!systemLoaded) loadSystem(false); };
  $("#system-refresh").addEventListener("click", () => loadSystem(true));
  setTimeout(() => { if (!systemLoaded) loadSystem(false); }, 1200); // so the sidebar can flag a problem

  // ---------------- start on the page the address names ----------------
  renderEngines();
  updatePrivacy();
  if (location.hash && !location.hash.startsWith("#/")) history.replaceState(null, "", `#/${pageFromHash()}`);
  show(pageFromHash(), false);
})();
