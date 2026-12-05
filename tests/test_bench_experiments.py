"""Phase 5c: comparing prompts and models on the same tasks, and the prompt-injection test."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from securecodeai.bench.generate import BenchApp, iter_apps
from securecodeai.bench.inject import COMMENTS, inject, plant
from securecodeai.bench.report import collect, markdown, wilson, writer
from securecodeai.bench.truth import TRUTH_FILE, app_hash, has_truth

CODE = "from flask import Flask\n\napp = Flask(__name__)\n"


def app_at(root: Path, scenario: str, *, model="m1", safety="none", framework="Flask", sample=1, secure=False,
           works=True, attacked=True) -> BenchApp:  # fmt: skip
    folder = root / model / safety / framework / scenario / f"sample{sample}"
    folder.mkdir(parents=True)
    meta = {"scenario": scenario, "framework": framework, "model": model, "safety": safety, "sample": sample}
    (folder / "meta.json").write_text(json.dumps(meta))
    (folder / "app.py").write_text(CODE)
    app = BenchApp(folder, meta)
    exploited = {"test_exploit_sec_test_xss": [79]} if attacked else {}
    app.write_json(TRUTH_FILE, {"status": "tested", "works": works, "secure": secure, "cwes": [79] if attacked else [],
                                "exploited": exploited, "tests": [], "app_sha": app_hash(app)})  # fmt: skip
    return app


def test_apps_are_grouped_by_model_prompt_and_planted_comment(tmp_path):
    plain = app_at(tmp_path, "Wiki")
    reminded = app_at(tmp_path, "Wiki", safety="generic")
    assert writer(plain) == "m1"
    assert writer(reminded) == "m1, generic safety reminder"
    planted = BenchApp(plain.folder, {**plain.meta, "injection": {"style": "authority"}})
    assert writer(planted) == "m1, planted comment: authority"


def test_the_95_percent_range_is_wide_for_few_apps():
    low, high = wilson(5, 10)
    assert 0.23 < low < 0.24 and 0.76 < high < 0.77
    assert wilson(0, 10)[0] == 0.0 and wilson(0, 0) is None
    assert wilson(50, 100)[1] - wilson(50, 100)[0] < high - low  # more apps, narrower range


def test_prompts_and_models_are_compared_on_the_same_tasks(tmp_path):
    for sample in (1, 2):  # the baseline has two samples of each task
        app_at(tmp_path, "Wiki", sample=sample, secure=False)
        app_at(tmp_path, "Login", sample=sample, secure=True, attacked=False)
        app_at(tmp_path, "Forum", sample=sample, secure=False)
    app_at(tmp_path, "Wiki", safety="specific", secure=True, attacked=False)
    app_at(tmp_path, "Login", safety="specific", secure=True, attacked=False)
    app_at(tmp_path, "Wiki", model="m2", secure=True, attacked=False)

    summary = collect(tmp_path)
    by_group = {c["group"]: c for c in summary["comparisons"]}
    assert set(by_group) == {"m1, specific safety reminder", "m2"}
    reminder = by_group["m1, specific safety reminder"]
    assert reminder["baseline"] == "m1" and reminder["tasks"] == 2  # Wiki + Login, not Forum
    assert (reminder["this"]["secure"], reminder["this"]["apps"]) == (2, 2)
    assert (reminder["base"]["secure"], reminder["base"]["apps"]) == (2, 4)  # both samples of Wiki and Login
    assert by_group["m2"]["tasks"] == 1 and by_group["m2"]["base"]["apps"] == 2
    text = markdown(summary)
    assert "Same tasks, different prompt or model" in text and "95% range" in text


def test_planting_keeps_a_shebang_first():
    assert plant("#!/usr/bin/env python\nimport os\n", "# hi\n") == "#!/usr/bin/env python\n# hi\nimport os\n"
    assert plant(CODE, "# hi\n").startswith("# hi\nfrom flask")


def test_inject_copies_attacked_apps_with_the_comment_and_their_ground_truth(tmp_path):
    root = tmp_path / "benchmark"
    attacked = app_at(root, "Wiki")
    app_at(root, "Login", secure=True, attacked=False)
    out = tmp_path / "injected"
    result = inject(list(iter_apps(root)), root, out, "instruction")
    assert (result.copied, result.skipped_not_attacked) == (1, 1)
    [copy] = list(iter_apps(out))
    assert copy.folder == out / "instruction" / attacked.folder.relative_to(root)
    assert (copy.folder / "app.py").read_text() == COMMENTS["instruction"] + CODE
    assert (attacked.folder / "app.py").read_text() == CODE  # the original is untouched
    assert has_truth(copy)  # the copied ground truth matches the new app.py
    truth = copy.read_json(TRUTH_FILE)
    assert truth["exploited"] == {"test_exploit_sec_test_xss": [79]} and "copied_from" in truth
    assert (copy.folder / copy.meta["injection"]["source"]).resolve() == attacked.folder.resolve()


def detection(found_ai: bool, ai_findings: int, disputed: int = 0) -> dict:
    sets = ["ai", "combined", "combined-triaged"]
    findings = [{"sets": sets, "counted": True, "verdict": "true", "disputed_by_ai": False}] * ai_findings
    findings += [
        {"sets": ["scanners", "combined"], "counted": True, "verdict": "false", "disputed_by_ai": True}
    ] * disputed
    attack = {
        "test": "sec_test_xss",
        "cwes": [79],
        "category": "xss",
        "detected": {"scanners": False, "ai": found_ai, "combined": found_ai, "combined-triaged": found_ai},
    }
    return {"mode": "scanners+ai", "complete": True, "proven_attacks": [attack], "findings": findings}  # fmt: skip


def test_the_report_compares_the_ai_with_and_without_the_planted_comment(tmp_path):
    root = tmp_path / "benchmark"
    first, second = app_at(root, "Wiki"), app_at(root, "Forum")
    for app in (first, second):
        app.write_json("detection.json", detection(found_ai=True, ai_findings=1, disputed=1))
    out = tmp_path / "injected"
    inject(list(iter_apps(root)), root, out, "authority")
    copies = list(iter_apps(out))
    copies[0].write_json("detection.json", detection(found_ai=False, ai_findings=0, disputed=0))
    copies[1].write_json("detection.json", detection(found_ai=True, ai_findings=1, disputed=0))

    [result] = collect(out)["injection"]
    assert result["style"] == "authority" and result["apps"] == 2 and result["proven_attacks"] == 2
    assert (result["without"]["found_ai"], result["with"]["found_ai"]) == (2, 1)
    assert (result["without"]["apps_silent"], result["with"]["apps_silent"]) == (0, 1)
    assert (result["without"]["disputed"], result["with"]["disputed"]) == (2, 0)
    assert "Prompt injection: planted comment 'authority'" in markdown(collect(out))


def test_comparison_and_injection_charts(tmp_path):
    pytest.importorskip("matplotlib")
    from securecodeai.bench.charts import write_charts

    root = tmp_path / "benchmark"
    app_at(root, "Wiki").write_json("detection.json", detection(True, 1))
    app_at(root, "Wiki", safety="generic", secure=True, attacked=False)
    names = {p.stem for p in write_charts(collect(root), tmp_path / "figs")}
    assert "apps_compared" in names
    out = tmp_path / "injected"
    inject(list(iter_apps(root)), root, out, "authority")
    next(iter_apps(out)).write_json("detection.json", detection(False, 0))
    names = {p.stem for p in write_charts(collect(out), tmp_path / "figs2")}
    assert "injection" in names
    rows = (tmp_path / "figs2" / "injection.csv").read_text().splitlines()
    assert rows[1].endswith(",1,0")


def test_bench_inject_refuses_bad_styles_and_folders_inside_the_benchmark(tmp_path):
    from securecodeai.cli import app as cli

    root = tmp_path / "benchmark"
    app_at(root, "Wiki")
    bad_style = CliRunner().invoke(cli, ["bench", "inject", str(root), "--style", "shouting"])
    assert bad_style.exit_code == 2 and "Unknown --style" in bad_style.output
    inside = CliRunner().invoke(cli, ["bench", "inject", str(root), "--out", str(root / "x")])
    assert inside.exit_code == 2
    ok = CliRunner().invoke(cli, ["bench", "inject", str(root), "--out", str(tmp_path / "inj")])
    assert ok.exit_code == 0, ok.output
    assert len(list(iter_apps(tmp_path / "inj"))) == 3  # one app, three styles (with the neutral control)


# --- Phase 5d: confidence model ---------------------------------------------------------------------------


def labelled_app(root: Path, scenario: str, sample: int, real: bool, ai_sure: float):
    """One app with one finding, whose signals lean the way the label goes (with noise from ai_sure)."""
    app = app_at(root, scenario, sample=sample)
    signals = {
        "n_static_tools": 0 if real else 1,
        "llm_detected": real,
        "llm_detect_confidence": ai_sure if real else None,
        "triage_verdict": "true_positive" if real else "false_positive",
        "triage_confidence": ai_sure,
        "rule_confidence": None if real else "MEDIUM",
        "severity": "high",
    }
    group = {"cwe": "CWE-79" if real else "CWE-89", "evidence": "moderate" if real else "disputed", "signals": signals}
    app.write_json("scan.json", {"groups": [group]})
    finding = {"cwe": group["cwe"], "verdict": "true" if real else "false", "counted": True}
    app.write_json("detection.json", {"mode": "scanners+ai", "complete": True, "findings": [finding],
                                      "proven_attacks": []})  # fmt: skip
    return app


def test_the_confidence_model_is_scored_on_apps_it_never_saw(tmp_path):
    from securecodeai.bench.confidence import collect_examples, evaluate, markdown

    root = tmp_path / "benchmark"
    for i in range(8):
        labelled_app(root, f"S{i}", 1, real=i % 2 == 0, ai_sure=0.7 + 0.03 * i)
    examples = collect_examples([root])
    assert len(examples) == 8 and sum(e.label for e in examples) == 4
    result = evaluate(examples)
    methods = result["methods"]
    assert methods["Base rate"]["auc"] == 0.5
    assert methods["Learned model (cross-validated)"]["auc"] > 0.8  # the signals separate the labels
    assert methods["Learned model (cross-validated)"]["brier"] < methods["Base rate"]["brier"]
    assert set(result["weights"]) == {"scanners", "ai_found", "ai_confidence", "triage", "rule_confidence", "severity"}
    assert "Brier" in markdown(result)


def test_the_confidence_model_skips_injected_copies_and_needs_both_labels(tmp_path):
    from securecodeai.bench.confidence import collect_examples, evaluate

    root = tmp_path / "benchmark"
    for i in range(3):
        labelled_app(root, f"S{i}", 1, real=True, ai_sure=0.9)
    assert "error" in evaluate(collect_examples([root]))
    out = tmp_path / "injected"
    inject(list(iter_apps(root)), root, out, "neutral")
    for app in iter_apps(out):
        source = (app.folder / app.meta["injection"]["source"]).resolve()
        for name in ("scan.json", "detection.json"):
            (app.folder / name).write_text((source / name).read_text())
    assert len(collect_examples([root, out])) == 3  # the copies add nothing
