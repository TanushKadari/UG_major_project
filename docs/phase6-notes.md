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
