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

  // ---------------- navigation: shadow + where you are ----------------
  const nav = $("#nav");
  window.addEventListener("scroll", () => nav.classList.toggle("nav--scrolled", window.scrollY > 10), { passive: true });
  if ("IntersectionObserver" in window) {
    const links = $$(".nav__links a");
    const watch = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        links.forEach((a) => a.toggleAttribute("aria-current", a.getAttribute("href") === `#${e.target.id}`));
      });
    }, { rootMargin: "-45% 0px -50% 0px" });
    ["try", "how", "bench", "results"].forEach((id) => { const s = document.getElementById(id); if (s) watch.observe(s); });
  }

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

  get("/api/status")
    .then((s) => {
      $("#version").textContent = `v${s.version}`;
      aiReady = Boolean(s.ai);
      setPill(s.ai ? (s.auto ? "AI: auto" : `AI: ${shortModel(s.ai)}`) : "AI: not set up", Boolean(s.ai));
      if (s.auto) loadModels();
      if (!s.ai) {
        $("#use-ai").disabled = true;
        $("#ai-toggle-wrap").title = "Set up the AI (GEMINI_API_KEY in .env) to use the reviewer";
      }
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

  // ---------------- live scanner ----------------
  const code = $("#code"), gutter = $("#gutter"), editorBody = $(".editor__body");
  let markers = new Map(); // line -> worst severity
  const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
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
  code.addEventListener("input", () => { if (markers.size && code.value !== lastCode) { markers = new Map(); } syncGutter(); });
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
    if (!ln) return;
    const btn = $(`.issue__btn[data-line="${ln.dataset.line}"]`);
    if (btn) { openIssue(btn, true); btn.scrollIntoView({ block: "nearest", behavior: reduce ? "auto" : "smooth" }); }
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
    code.value = ex.code;
    markers = new Map();
    syncGutter();
    $("#example-name").textContent = `Example ${exampleAt + 1} of ${EXAMPLES.length}: ${ex.name}`;
    code.setSelectionRange(0, 0);
    code.focus({ preventScroll: true });
    editorBody.scrollTop = 0; // start each example at line 1
  });

  // the scan pipeline: stages light up as the scan runs, then show what each one did
  const STAGES = ["bandit", "semgrep", "review", "triage", "evidence"];
  function stage(name, state, note) {
    const li = $(`#pipeline [data-stage="${name}"]`);
    if (!li) return;
    li.dataset.state = state;
    if (note !== undefined) li.querySelector("small").textContent = note;
  }
  let stageTimers = [];
  function startPipeline(useAi) {
    stageTimers.forEach(clearTimeout);
    stageTimers = [];
    STAGES.forEach((s) => stage(s, "wait", "waiting"));
    if (!useAi) { stage("review", "skip", "off"); stage("triage", "skip", "off"); }
    const order = useAi ? STAGES : ["bandit", "semgrep", "evidence"];
    order.forEach((s, i) => stageTimers.push(setTimeout(() => stage(s, "run", "running"), i * (useAi ? 700 : 350))));
  }
  function finishPipeline(data, useAi) {
    stageTimers.forEach(clearTimeout);
    const by = Object.fromEntries((data.tools || []).map((t) => [t.name, t]));
    const show = (key, tool) => {
      const t = by[tool];
      if (!t) return stage(key, useAi || !["review", "triage"].includes(key) ? "skip" : "skip", useAi ? "not run" : "off");
      const ok = t.status === "ok";
      stage(key, ok ? "done" : "fail", ok ? `${t.findings} found, ${t.seconds}s` : t.status);
    };
    show("bandit", "bandit");
    show("semgrep", "semgrep");
    show("review", "llm-review");
    if (by["llm-triage"]) {
      const t = by["llm-triage"];
      stage("triage", t.status === "ok" ? "done" : "fail", t.status === "ok" ? `${t.seconds}s` : t.status);
    } else stage("triage", "skip", useAi ? "nothing to judge" : "off");
    stage("evidence", "done", `${(data.issues || []).length} issue${(data.issues || []).length === 1 ? "" : "s"}`);
  }

  let lastScan = null, lastCode = "", sevFilter = "";
  const findings = $("#findings");
  $("#scan-btn").addEventListener("click", runScan);

  async function runScan() {
    const btn = $("#scan-btn");
    const useAi = $("#use-ai").checked && aiReady;
    if (!code.value.trim()) {
      findings.innerHTML = `<div class="empty"><p class="empty__title">Nothing to scan</p><p>Paste a Python file or load the example first.</p></div>`;
      return;
    }
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner" aria-hidden="true"></span> Scanning`;
    startPipeline(useAi);
    findings.innerHTML = `<div class="empty"><p class="empty__title">Scanning…</p><p>${useAi ? "Bandit, Semgrep and the AI reviewer are reading the code. The AI takes a few seconds." : "Bandit and Semgrep are reading the code."}</p></div>`;
    try {
      lastCode = code.value;
      const data = await post("/api/scan", { code: lastCode, ai: useAi });
      if (data.error) throw new Error(data.error);
      lastScan = data;
      sevFilter = "";
      finishPipeline(data, useAi);
      markers = new Map();
      data.issues.forEach((i) => {
        if (!i.line) return;
        const cur = markers.get(i.line);
        if (!cur || SEV_ORDER[i.severity] < SEV_ORDER[cur]) markers.set(i.line, i.severity);
      });
      syncGutter();
      renderFindings(data, useAi);
      if (useAi) loadModels();
    } catch (e) {
      STAGES.forEach((s) => { const li = $(`#pipeline [data-stage="${s}"]`); if (li.dataset.state === "run") stage(s, "fail", "stopped"); });
      findings.innerHTML = `<div class="empty"><p class="empty__title">The scan didn't finish</p><p>${esc(e.message)}</p></div>`;
    } finally {
      btn.disabled = false;
      btn.innerHTML = `Scan <kbd>Ctrl ↵</kbd>`;
    }
  }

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

  function renderFindings(data, useAi) {
    const tools = data.tools.map((t) => `${t.name}${t.status === "ok" ? "" : ` (${t.status})`}`).join(", ");
    const models = Object.entries(data.ai_models || {}).map(([m, n]) => `${shortModel(m)} ×${n}`).join(", ");
    if (!data.issues.length) {
      findings.innerHTML = `<div class="findings__head"><strong>No issues found</strong><span class="findings__tools">${esc(tools)}</span></div><div class="empty"><p>Nothing reported. That isn't proof of safety: the benchmark shows scanners miss most proven weaknesses${useAi ? "" : ", so try again with the AI reviewer"}.</p></div>`;
      return;
    }
    const counts = {};
    data.issues.forEach((i) => { counts[i.severity] = (counts[i.severity] || 0) + 1; });
    const chips = ["", "critical", "high", "medium", "low", "info"].filter((s) => !s || counts[s]).map((s) =>
      `<button type="button" class="chip chip--${s || "all"}" data-sev="${s}" aria-pressed="${sevFilter === s}">${s ? `${s} <b>${counts[s]}</b>` : `all <b>${data.issues.length}</b>`}</button>`).join("");
    const shown = data.issues.filter((i) => !sevFilter || i.severity === sevFilter);
    findings.innerHTML = `<div class="findings__head"><strong>${data.issues.length} issue${data.issues.length > 1 ? "s" : ""}</strong><span class="findings__tools">${esc(tools)}${models ? `; AI: ${esc(models)}` : ""}</span></div>
      <div class="chips" role="group" aria-label="Show issues by severity">${chips}</div>` +
      shown.map((i, k) => `<div class="issue">
          <button class="issue__btn" type="button" aria-expanded="false" aria-controls="issue-${k}" data-line="${i.line || ""}">
            <span class="sev sev--${esc(i.severity)}">${esc(i.severity)}</span>
            <span><span class="issue__title">${esc(i.title)}</span><br><span class="issue__meta">${esc([i.cwe, i.cwe_name].filter(Boolean).join(" "))}, found by ${esc(i.tools.join(" and "))}${i.evidence ? `, <span class="ev ev--${esc(i.evidence)}">${esc(i.evidence)}</span>` : ""}</span></span>
            <span class="issue__line">${i.line ? `line ${i.line}` : ""}</span>
          </button>
          <div class="issue__detail" id="issue-${k}" hidden>
            ${i.messages.map((m) => `<p>${esc(m)}</p>`).join("")}
            ${i.fixes.length ? `<p><b>Suggested:</b> ${esc(i.fixes[0])}</p>` : ""}
            ${whyHtml(i)}
            ${["critical", "high", "medium"].includes(i.severity) && i.cwe !== "CWE-605"
              ? `<div class="issue__actions"><button class="btn btn--small btn--primary" type="button" data-fix="${esc(i.id)}" ${aiReady ? "" : "disabled title='Set up the AI to fix issues'"}>Fix this issue</button>${i.line ? `<button class="btn btn--small btn--ghost" type="button" data-jump="${i.line}">Show line ${i.line}</button>` : ""}</div><div class="fix-out"></div>`
              : `<p class="issue__meta">Low-severity notes and binding to 0.0.0.0 aren't fixed automatically.</p>`}
          </div>
        </div>`).join("");
  }
  function openIssue(btn, open) {
    const panel = document.getElementById(btn.getAttribute("aria-controls"));
    const isOpen = btn.getAttribute("aria-expanded") === "true";
    const next = open ?? !isOpen;
    btn.setAttribute("aria-expanded", String(next));
    panel.hidden = !next;
    if (next && btn.dataset.line) jumpTo(Number(btn.dataset.line));
  }

  function download(name, text) {
    const url = URL.createObjectURL(new Blob([text], { type: "text/x-python" }));
    const a = Object.assign(document.createElement("a"), { href: url, download: name });
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  findings.addEventListener("click", async (e) => {
    const chip = e.target.closest("[data-sev]");
    if (chip) { sevFilter = chip.dataset.sev; renderFindings(lastScan, $("#use-ai").checked); return; }
    const toggle = e.target.closest(".issue__btn");
    if (toggle) { openIssue(toggle); return; }
    const jump = e.target.closest("[data-jump]");
    if (jump) { jumpTo(Number(jump.dataset.jump)); return; }
    const fixBtn = e.target.closest("[data-fix]");
    if (!fixBtn) return;
    const out = fixBtn.closest(".issue__detail").querySelector(".fix-out");
    if (code.value !== lastCode) {
      out.innerHTML = `<p class="notice">The code changed since the scan. Scan again first.</p>`;
      return;
    }
    fixBtn.disabled = true;
    fixBtn.innerHTML = `<span class="spinner" aria-hidden="true"></span> Fixing and checking`;
    out.innerHTML = `<ol class="rail rail--busy">${GATES.map(([, n]) => `<li class="rail__step"><span class="rail__node"></span><b>${n}</b><small>waiting</small></li>`).join("")}</ol>`;
    try {
      const data = await post("/api/fix", { code: lastCode, issue: fixBtn.dataset.fix, ai: $("#use-ai").checked && aiReady });
      if (data.error) throw new Error(data.error);
      const tries = data.attempts.length;
      out.innerHTML = `<p>${statusBadge(data.status)} <span class="issue__meta">after ${tries} tr${tries === 1 ? "y" : "ies"}${data.ai ? `, ${esc(shortModel(data.ai))}` : ""}</span></p>` +
        data.attempts.map((a) => `<div class="attempt-dark"><p class="issue__meta">Try ${a.number}: the AI ${a.claimed_fixed ? "said it fixed it" : a.claimed_fixed === false ? "said it could not fix it" : "gave no answer"}${a.claimed_fixed && !ACCEPTED.includes(a.status) ? ", <b>but the checks disagreed</b>" : ""}${a.error ? `, ${esc(a.error)}` : ""}</p>${a.explanation ? `<p>${esc(a.explanation)}</p>` : ""}${gatesHtml(a.gates)}${diffHtml(a.diff)}</div>`).join("") +
        (data.fixed_code ? `<div class="issue__actions"><button class="btn btn--small btn--primary" type="button" data-use-fix>Put the fixed code in the editor</button><button class="btn btn--small btn--ghost" type="button" data-copy-fix>Copy</button><button class="btn btn--small btn--ghost" type="button" data-save-fix>Download app_fixed.py</button></div>` : "") +
        `<p class="issue__meta">Pasted code has no attack checks, so "Attack fails" and "Features pass" don't run here. In the benchmark they do.</p>`;
      if (data.fixed_code) {
        out.querySelector("[data-use-fix]").addEventListener("click", () => { code.value = data.fixed_code; markers = new Map(); syncGutter(); code.focus(); });
        out.querySelector("[data-copy-fix]").addEventListener("click", async (ev) => {
          try { await navigator.clipboard.writeText(data.fixed_code); ev.target.textContent = "Copied"; } catch { ev.target.textContent = "Copy failed"; }
        });
        out.querySelector("[data-save-fix]").addEventListener("click", () => download("app_fixed.py", data.fixed_code));
      }
      loadModels();
    } catch (err) {
      out.innerHTML = `<p class="notice">${esc(err.message)}</p>`;
    } finally {
      fixBtn.disabled = false;
      fixBtn.textContent = "Fix this issue";
    }
  });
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
    document.getElementById("bench").scrollIntoView({ behavior: reduce ? "auto" : "smooth" });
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
  get("/api/confidence").then((c) => { confidence = c; }).catch(() => {}).finally(() => {
    // draw the results once they are near the screen (the charts measure their width)
    const target = document.getElementById("results");
    if ("IntersectionObserver" in window) {
      const io = new IntersectionObserver((entries) => { if (entries.some((e) => e.isIntersecting)) { io.disconnect(); loadResults(); } }, { rootMargin: "600px 0px" });
      io.observe(target);
    } else loadResults();
  });
})();
