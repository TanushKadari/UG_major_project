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
