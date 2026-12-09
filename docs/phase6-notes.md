# Phase 6 notes: the demo page

```bash
securecodeai serve            # opens http://localhost:8765; Ctrl+C stops it
securecodeai serve --root benchmark --port 8800 --no-open
```

## What it shows

* **The chamber** (top): a 3D test box drawn on a plain canvas, no libraries, so it works
  offline. An attack breaks in, the AI's fix is applied, the same attack bounces off. Drag
  to turn it. With "reduce motion" switched on in the system settings it shows a still
  picture. Next to it, three findings computed live from `benchmark/results`.
* **Scan a file:** paste one Python file (or load the example) and scan it with Bandit and
  Semgrep, optionally the AI reviewer. Each issue opens to its explanation; "Fix this
  issue" asks the AI for an edit and shows the five checks and the diff. Pasted code has no
  attack checks, so only the static checks run there (apply, no cheating, scanners agree).
* **How a fix earns its place:** the five stages.
* **The benchmark apps:** every app, filterable (who wrote it, sample, framework, attacked /
  made secure / secure as written). Selecting one opens its feature tests, the attacks that
  worked, what SecureCodeAI found (with each finding's verdict), every fix attempt per
  fixer setting (claim, five checks, diff) and the code.
* **Results:** the headline numbers, every figure from `bench charts` (per sample), and the
  confidence-model table.

## Design

Two rooms: the chamber (deep indigo, where code is attacked) and the paper (the report,
pale blue-grey, for reading tables and figures). One typeface, Archivo, used wide and heavy
for headlines and at normal width for text; JetBrains Mono for code. Colours carry meaning
and nothing else: coral = an attack worked, mint = sealed / verified, amber = unverified or
in progress, periwinkle = things you can press. Keyboard focus is always visible, the
drawer closes with Escape, and the page works down to phone width.

## Safety

* The server listens on 127.0.0.1 only and serves just the page, `results/` folders and the
  JSON API; paths that leave those folders are refused (tests cover `../`).
* Pasted code is written to a temporary folder and only read: scanners and `py_compile`
  never execute it. The benchmark explorer shows saved results; it starts no containers.
* Built on Python's own `http.server`, not FastAPI: current FastAPI releases need a newer
  `opentelemetry-api` than Semgrep allows, and installing it would break the scanner.


## Version 0.6.0a2: a richer page and automatic model choice

Asked for after the first demo: drop the "Drag to turn it" label (dragging still works), use the
best free model all the time instead of one fixed model, more useful statistics, and a more
interactive page.

### Automatic model choice (`llm/router.py`)

`SCAI_LLM_MODEL=auto` is now the default. `AutoClient` ranks the models the key can use (newer
and bigger first, stable before preview; `SCAI_LLM_MODELS` overrides the order), sends each
request to the best one that is available, and falls through to the next when one fails with a
used-up daily quota, no free quota, "not offered to this key" (rested until the reset or for a
day) or a per-minute limit / overload (rested for 90 seconds or 2 minutes). Problems another
model can't fix (no network, unusable output) are reported straight away. Rest periods are saved
in `.scai_cache/model_status.json`. Usage adds up across models, with `usage.models` counting
requests per model (shown in scan reports and on the page).

Benchmark commands (`bench generate`, `bench scan --llm`, `bench fix`) never use auto: they keep
`EXPERIMENT_MODEL` (`gemini-3.5-flash-lite`) unless `--llm-model` says otherwise, so new runs
stay comparable with every saved result. The Gemini client now also fails fast on a daily
quota even when the server suggests a short retry delay, and says in the error which limit it
hit (daily, per-minute, or no free quota).

### Page changes

* **Model popover** (the AI pill in the top bar): auto or fixed, the ranked models, which one
  answered last or answers next, which are resting and until when, requests per model.
* **Scanner:** a five-stage tracker (Bandit, Semgrep, AI reviewer, triage, evidence) that runs
  while the scan does and then shows each tool's findings and time; severity filter chips;
  issue lines marked in the editor's gutter (select an issue or a marker to jump to the line);
  each issue says why it got its evidence level; Ctrl+Enter scans; the fix result shows the
  five gates as a rail and offers copy and download of the fixed file.
* **Benchmark map:** every app as a coloured square inside its task's tile (secure as written,
  made secure by a fix, still attackable, doesn't fully work; each with a symbol, not only a
  colour), switchable between writers (main runs, safety reminders, gemini-3.6-flash), with
  search, sample, framework and weakness filters, an outcome legend that highlights, hover
  details, and a sortable table view.
* **Results:** the static PNG figures were replaced by interactive SVG charts drawn from
  `summary.json`: who found the proven weaknesses, what the findings turned out to be, a funnel
  of fix attempts showing where the static verification gap opens (switch original/improved),
  a weakness-by-weakness heat table (select a row to see those apps on the map), correct and
  secure before and after with 95% ranges, prompts and models on the same tasks, the
  prompt-injection test (four measures), and a reliability diagram for the confidence scores.
  A scope switch (all apps, sample 1, sample 2) redraws every chart and number together. Every
  mark has a tooltip on hover and keyboard focus, and every chart has a "Show the numbers"
  table. The report figures are still downloadable (PNG, SVG, CSV).
* **Fixes:** the hero's floor light made the page scroll sideways (it reached 40% of the
  window past the edge); `hidden` buttons stayed visible because `.btn` set `display`; the code
  editor scrolled separately from its line numbers once the code was longer than the box.

Charts follow the project's data-visualisation rules: the validated palette (blue, orange, aqua;
the two lighter colours carry value labels because they are under 3:1 on white), one axis per
chart, 4px rounded bar ends, value labels, legends for two or more series, and labels set with
`textContent`. On screens narrower than 520px each label moves above its bar.

## Version 0.6.0a3: quicker AI reviewer, rotating examples

Asked for after trying 0.6.0a2: the AI reviewer had become slow with auto, and "Load an
example" always loaded the same app.

### Why auto was slow, and the fix

Two things added up. Auto ranked `pro` first, and `pro` is the slowest model and has almost no
free quota, so requests often waited on it before falling through. And pacing spaced every
request evenly (one every 5 seconds at 12 a minute), so a scan's triage request always waited
for the review request before it.

* `rank_models(names, prefer)` now has two orders. `fast` (the default, `SCAI_LLM_AUTO=fast`):
  `flash-lite`, then `flash`, then `pro`, newest and stable first within each. `best`: the old
  most-capable-first order. The model popover says which one is in use.
* `GeminiClient._pace` counts requests in a rolling 60-second window: up to the per-minute
  allowance goes straight through, and only the request after that waits. A scan's two
  requests no longer wait for each other.

Benchmark commands are unchanged: they still use `gemini-3.5-flash-lite` unless `--llm-model`
says otherwise.

### Page changes

* "Load an example" goes through six different vulnerable apps (Flask shop, file server,
  accounts, link preview, API, and a FastAPI admin), starting at a random one, and names the
  example it loaded. Each was checked with the scanner: three to five issues each.
* The "correct and secure, before and after fixing" chart and the hero facts also show the
  other writers (safety reminders, gemini-3.6-flash) once `securecodeai bench fix` has been run
  on their apps, and the hero names the best measured setup with its number of apps. Nothing is
  shown for a writer until its fixes exist; every number comes from the saved runs.

## Version 0.6.0b1: one page per job, reports, ZIP projects, writing apps, system status

Asked for after comparing the page with another student project that had a sidebar with a
section for each job. Seven things were added; what was left out, and why, is at the end.

### The sidebar app

The page is now an app shell: a sidebar on the left and one page at a time, chosen by the
address (`#/scan`, `#/findings`, `#/fix`, `#/bench`, `#/results`, `#/how`, `#/system`), so the
browser's Back button works and a page can be opened directly in the viva. The sidebar shows
state: a count on Findings (red when anything is critical or high, green at 0), a dot on Fix and
verify when a fix finishes while you are elsewhere, the number of benchmark apps, and an amber
dot on System status when something needs attention. The two rooms stay: Scan, Findings and
Fix are dark (where code is examined); Benchmark, Results, How it works and System status are
the pale record. On phones the sidebar slides in from a menu button.

### Reports to download (`export.py`)

* SARIF 2.1.0: one result per issue (findings several tools agree on are one issue), with the
  tools, evidence level and AI triage verdict in its properties; a rule per CWE with a link to
  MITRE; skipped or failed engines recorded as tool notifications, not left out. GitHub sorts
  alerts by `security-severity`: ours is our severity written as the middle of GitHub's band
  for each level, and the code says plainly that it isn't CVSS.
* HTML: one self-contained page (no scripts, everything escaped), with the issues, the engines
  and their status, and the reminder that a short list isn't proof of safety.
* JSON: the full `ScanResult`, as `scan --json` writes it.

The page keeps its last 20 scans in memory so a download doesn't scan again (or spend AI
quota). The CLI has the same files: `securecodeai scan <path> --sarif r.sarif --html r.html`.

### Every engine is listed, including the ones that didn't run

A scan reports six engines (Bandit, Semgrep, AI reviewer, AI triage, pip-audit, package check)
and, for each one that didn't run, why: turned off, the AI isn't set up (with the reason), a
pasted file has no requirements file, or online checks are off. "Skipped" is never shown as a
pass.

### Before / after / resolved / new after a fix

`fix_code` now scans the fixed file again with Bandit and Semgrep and matches issues with the
same rule the re-scan gate uses (`same_issue`), giving before, after, resolved and new counts.
Issues only the AI reported can't be recounted without asking the AI again, so the page says so
when the issue being fixed is one of those. It also returns a unified diff of the whole change
(downloadable as a .patch).

### ZIP projects (`web/uploads.py`)

A ZIP is untrusted input, so it is unpacked with limits and only scanned: names outside the
folder (`../`, absolute paths, drive letters) refuse the whole upload; links and other special
entries are skipped; sizes are counted while unpacking, not trusted from the ZIP (1 MB per file,
20 MB in all, 400 source files, 5 MB upload); only source and project files are kept, and
dotfiles (such as `.env`), `.git`, virtual environments and build folders are skipped. A single
wrapping folder is dropped so paths read naturally. With "Known CVEs" switched on, pip-audit and
the PyPI check also run on the project's requirements (they send package names online, and the
switch says so). Findings show the file; the read-only viewer shows each file with its marks,
and a file can be opened in the editor to fix its issues one at a time.

### Writing an app from a requirement

"Write an app with AI" sends a description to the AI with BaxBench's own system prompt and
closing rules for Flask or FastAPI (allowed packages, one file, port 5000, the `<CODE>` answer
format), so page-written apps are made the same way as the benchmark apps; the generic safety
reminder can be added. The code goes into the editor and is scanned straight away; it is never
run. This shows the problem live: ask for an app, and see what the scanners and the reviewer
find in it.

### System status

Checks what the page depends on: each scanner (installed, version, needs internet), Docker
(running, version, and whether the fix-sandbox and benchmark images are built, with the command
to build each), the AI (ready or why not, auto order, where code goes, when the free quota
resets, each model's state), the benchmark data (apps, graded, scanned, with fix results, when
the summary was written) and the server itself. The API key is never shown.

### Left out on purpose

* Generated security tests as proof of a fix: if the AI writes both the fix and the tests, the
  fix can pass by construction. The independent BaxBench attacks are what make "verified"
  mean something.
* A hand-made risk score (such as "60.4 / 100"): cut from the plan from the start; the
  confidence model is measured instead (Brier score, AUC).
* Menus of paid AI providers, template code fixes, and running Semgrep through Docker.
