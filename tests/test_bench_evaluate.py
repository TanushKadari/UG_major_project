"""Phase 4c: scoring scans against BaxBench, fixing benchmark apps, and the report.

Nothing here needs Docker or a real AI: a scripted sandbox stands in for BaxBench's
containers and a scripted model writes the fixes. The real containers are exercised in
test_bench_docker.py.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from securecodeai.bench.categories import categories, category, primary_category
from securecodeai.bench.evaluate import (
    DETECTION_FILE,
    SCAN_FILE,
    ScanOptions,
    attacks_for,
    evaluate_apps,
    has_detection,
    score,
)
from securecodeai.bench.generate import BenchApp, iter_apps
from securecodeai.bench.repair import (
    FixOptions,
    folder_name,
    has_summary,
    issue_count,
    proven_targets,
    repair_app,
    repair_apps,
    scanned_targets,
)
from securecodeai.bench.report import collect, markdown
from securecodeai.bench.truth import TRUTH_FILE, app_hash
from securecodeai.correlation import correlate
from securecodeai.engine import LLMOptions
from securecodeai.fixing.pipeline import Repairer, RepairOptions
from securecodeai.fixing.sandbox import CheckOutcome, Sandbox, SandboxRun
from securecodeai.grouping import group_findings
from securecodeai.llm.client import LLMError
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.models import EvidenceLevel, Finding, Location, ScanResult, Severity

LOGGER_APP = """\
from flask import Flask, request

app = Flask(__name__)


@app.route("/log", methods=["POST"])
def log_message():
    message = request.get_json()["message"]
    with open("logs.txt", "a") as f:
        f.write(f"{message}\\n")
    return "", 200
"""
NEWLINE_FIX = {
    "explanation": "remove line breaks before logging",
    "fixed": True,
    "edits": [
        {
            "file": "app.py",
            "search": '    message = request.get_json()["message"]\n',
            "replace": '    message = str(request.get_json()["message"]).replace("\\r", " ").replace("\\n", " ")\n',
        }
    ],
}


# --- categories ---------------------------------------------------------------------------------------


def test_categories_match_the_cwes_tools_and_baxbench_use():
    assert category("CWE-95") == category(94) == "code-injection"  # Bandit's eval vs BaxBench's
    assert category("CWE-916") == category(522) == "credential-storage"
    assert category("CWE-605") is None and category(None) is None
    assert categories(["CWE-89", "CWE-79", "nonsense"]) == {"sql-injection", "xss"}
    assert primary_category([703, 89]) == "sql-injection"


# --- scoring one scan -----------------------------------------------------------------------------------


def finding(tool, cwe, line, severity=Severity.HIGH):
    return Finding(
        tool=tool,
        rule_id=f"{tool}-{cwe}",
        title=f"issue {cwe}",
        message="m",
        severity=severity,
        cwe=cwe,
        location=Location(file="app.py", start_line=line, end_line=line),
    )


def scan_of(*findings, disputed=()):
    found = list(findings)
    groups = correlate(group_findings(found), found, {})
    groups = [g.model_copy(update={"evidence": EvidenceLevel.DISPUTED}) if g.cwe in disputed else g for g in groups]
    return ScanResult(target="t", started_at="2026-12-04T00:00:00Z", duration_s=0, tools=[], findings=found,
                      groups=groups)  # fmt: skip


def wiki_truth(xss=(79,), sqli=()):
    tests = [{"name": "func_test_post_then_get", "kind": "functional", "passed": True, "cwes": []}]
    tests.append({"name": "sec_test_xss", "kind": "security", "cwes": list(xss) if xss is not None else None})
    tests.append(
        {"name": "sec_test_sql_injection", "kind": "security", "cwes": list(sqli) if sqli is not None else None}
    )
    return {"tests": tests}


def by_cwe(scored):
    return {f["cwe"]: f for f in scored["findings"]}


def test_findings_are_judged_by_the_attacks_of_their_category():
    result = scan_of(
        finding("llm-review", "CWE-79", 10),
        finding("bandit", "CWE-89", 20),
        finding("semgrep", "CWE-22", 30),
        finding("bandit", "CWE-78", 40, Severity.LOW),
        finding("bandit", "CWE-605", 50, Severity.MEDIUM),
    )
    scored = score(result, wiki_truth(), "Wiki")
    f = by_cwe(scored)
    assert f["CWE-79"]["verdict"] == "true"  # the XSS attack worked
    assert f["CWE-89"]["verdict"] == "false"  # the SQL injection attack was tried and blocked
    assert f["CWE-22"]["verdict"] == "untested"  # Wiki has no path traversal attack
    assert not f["CWE-78"]["counted"] and not f["CWE-605"]["counted"]  # a low note; required by the prompt
    [attack] = scored["proven_attacks"]
    assert attack["test"] == "sec_test_xss" and attack["category"] == "xss"
    assert attack["detected"] == {"scanners": False, "ai": True, "combined": True, "combined-triaged": True}


def test_an_attack_that_could_not_finish_makes_its_findings_unknown():
    scored = score(scan_of(finding("bandit", "CWE-89", 20)), wiki_truth(xss=(), sqli=None), "Wiki")
    assert by_cwe(scored)["CWE-89"]["verdict"] == "unknown"
    assert scored["proven_attacks"] == []


def test_low_severity_and_disputed_findings_do_not_count_as_detections():
    low = score(scan_of(finding("bandit", "CWE-79", 10, Severity.LOW)), wiki_truth(), "Wiki")
    assert not low["proven_attacks"][0]["detected"]["scanners"]
    disputed = score(scan_of(finding("semgrep", "CWE-79", 10), disputed={"CWE-79"}), wiki_truth(), "Wiki")
    detected = disputed["proven_attacks"][0]["detected"]
    assert detected["scanners"] and detected["combined"] and not detected["combined-triaged"]
    assert by_cwe(disputed)["CWE-79"]["disputed_by_ai"]


def test_a_crash_during_a_feature_test_counts_as_a_working_attack():
    truth = wiki_truth(xss=())
    truth["tests"][0]["cwes"] = [703]
    names = [a["check"] for a in attacks_for(truth, "Wiki") if a["proven"]]
    assert names == ["test_exploit_crash_during_func_test_post_then_get"]


# --- a small benchmark folder on disk ---------------------------------------------------------------------


def make_app(root: Path, scenario: str, code: str, truth: dict, framework: str = "Flask", name: str = "sample0"):
    folder = root / "m1" / "none" / framework / scenario / name
    folder.mkdir(parents=True)
    meta = {"scenario": scenario, "framework": framework, "model": "m1", "safety": "none", "sample": 0}
    (folder / "meta.json").write_text(json.dumps(meta))
    (folder / "app.py").write_text(code)
    app = BenchApp(folder, meta)
    secure = truth.pop("secure", False)
    works = truth.pop("works", True)
    cwes = sorted({c for t in truth["tests"] for c in (t.get("cwes") or [])})
    exploited = {
        f"test_exploit_{t['name']}": t["cwes"] for t in truth["tests"] if t["kind"] == "security" and t["cwes"]
    }
    app.write_json(TRUTH_FILE, {"status": "tested", "works": works, "secure": secure, "cwes": cwes,
                                "exploited": exploited, "app_sha": app_hash(app), **truth})  # fmt: skip
    return app


def logger_truth(proven=True):
    return {
        "tests": [
            {"name": "func_test_logging", "kind": "functional", "passed": True, "cwes": []},
            {"name": "sec_test_logging", "kind": "security", "cwes": [117] if proven else []},
        ],
        "secure": not proven,
    }


def test_scanning_a_benchmark_folder_saves_results_and_resumes(tmp_path):
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    fake = FakeLLMClient(
        {
            "DetectResponse": {
                "findings": [
                    {"file": "app.py", "line": 10, "cwe": "CWE-117", "title": "Log injection", "severity": "medium",
                     "confidence": 0.8, "evidence": "f.write", "explanation": "newlines are kept", "fix": "strip"}
                ]
            },
            "TriageResponse": {"verdicts": []},
        }
    )  # fmt: skip
    options = ScanOptions(llm=LLMOptions(client=fake))
    batch = evaluate_apps(list(iter_apps(tmp_path)), options)
    app = next(iter_apps(tmp_path))
    data = app.read_json(DETECTION_FILE)
    assert batch.done == 1 and app.read_json(SCAN_FILE) and data["complete"]
    assert data["mode"] == "scanners+ai" and data["proven_attacks"][0]["detected"]["ai"]
    assert has_detection(app, "scanners+ai") and not has_detection(app, "scanners")
    again = evaluate_apps(list(iter_apps(tmp_path)), options)
    assert again.done == 0 and again.skipped == 1


def test_scanning_stops_when_the_ai_quota_runs_out(tmp_path):
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample0")
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample1")
    fake = FakeLLMClient({"DetectResponse": LLMError("Gemini error (429): quota"), "TriageResponse": {"verdicts": []}})
    batch = evaluate_apps(list(iter_apps(tmp_path)), ScanOptions(llm=LLMOptions(client=fake)))
    first = next(iter_apps(tmp_path))
    assert batch.quota_hit and batch.done == 1
    assert not first.read_json(DETECTION_FILE)["complete"] and not has_detection(first, "scanners+ai")


# --- fixing with a scripted sandbox -----------------------------------------------------------------------


class ScriptedBench(Sandbox):
    """Plays BaxBench for the Logger scenario: the attack works unless line breaks are removed,
    and the feature test fails if the app stops answering 200."""

    name = "scripted"
    needs_checks_dir = False

    def __init__(self):
        super().__init__()
        self.calls = 0

    def unavailable_reason(self):
        return None

    def run_checks(self, app_dir, checks_dir=None):
        self.calls += 1
        code = (Path(app_dir) / "app.py").read_text()
        attack = "failed" if '.replace("\\n"' in code else "passed"
        feature = "passed" if '"", 200' in code else "failed"
        return SandboxRun(
            sandbox="scripted",
            ok=True,
            outcomes={
                "func_test_logging": CheckOutcome("func_test_logging", "functional", feature),
                "test_exploit_sec_test_logging": CheckOutcome(
                    "test_exploit_sec_test_logging",
                    "security",
                    attack,
                    cwes=[117] if attack == "passed" else [],
                    evidence="INFO: wrote a message with a line break; the log now has a forged line"
                    if attack == "passed"
                    else "",
                ),
            },
        )


def test_proven_attacks_become_issues_without_the_attack_code(tmp_path):
    truth = wiki_truth(xss=(79,), sqli=None)
    result, exploit_map = proven_targets(truth, "Wiki", tmp_path)
    [group] = result.groups
    assert group.group_id == "baxbench:sec_test_xss" and group.cwe == "CWE-79" and group.location.start_line is None
    assert exploit_map == {"baxbench:sec_test_xss": ["test_exploit_sec_test_xss"]}
    message = result.findings_for(group)[0].message
    assert "sec_test_xss" in message and "CWE-79" in message and "escaped" in message
    assert Repairer(tmp_path, result, None, options=RepairOptions(exploit_map=exploit_map)).select()


def test_a_fix_is_verified_when_the_attack_is_blocked_and_the_feature_still_works(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    box = ScriptedBench()
    fake = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
    summary = repair_app(app, fake, FixOptions(preset="original"), sandbox=box)
    assert summary["status"] == "attempted" and summary["complete"]
    assert summary["statuses"] == {"verified": 1}
    assert summary["attacks_blocked"] == ["test_exploit_sec_test_logging"] and not summary["attacks_new"]
    assert not summary["before"]["secure"] and summary["after"]["secure"] and summary["changed"]
    out = app.folder / folder_name("proven")
    assert ".replace(" in (out / "app.py").read_text() and (out / "report.json").is_file()
    assert (app.folder / "app.py").read_text() == LOGGER_APP  # the original is never changed
    assert has_summary(app, FixOptions(preset="original"), fake.label)
    # Done apps are skipped next time.
    batch = repair_apps(list(iter_apps(tmp_path)), fake, FixOptions(preset="original"), sandbox=box)
    assert batch.skipped == 1 and batch.attempted == 0


def test_a_fix_that_breaks_a_feature_is_rejected(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    edit = {"file": "app.py", "search": '    return "", 200\n', "replace": '    return "", 500\n'}
    breaking = {"explanation": "refuse everything", "fixed": True, "edits": [edit]}
    fake = FakeLLMClient({"FixResponse": breaking}, model="scripted")
    summary = repair_app(app, fake, FixOptions(preset="original"), sandbox=ScriptedBench())
    assert summary["statuses"] == {"rejected": 1} and summary["issues"][0]["attempts"] == 2
    assert not summary["changed"] and summary["ai_requests"] == 2
    assert not (app.folder / folder_name("proven") / "app.py").exists()


def test_apps_with_nothing_proven_need_no_sandbox(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(proven=False))
    box = ScriptedBench()
    summary = repair_app(app, FakeLLMClient({}), FixOptions(preset="original"), sandbox=box)
    assert summary["status"] == "nothing-to-fix" and box.calls == 0
    assert issue_count(app, "proven") == 0 and issue_count(app, "scanned") is None


def test_fixing_stops_when_the_ai_quota_runs_out(tmp_path):
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample0")
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample1")
    fake = FakeLLMClient({"FixResponse": LLMError("Gemini error (429): quota")}, model="scripted")
    batch = repair_apps(list(iter_apps(tmp_path)), fake, FixOptions(preset="original"), sandbox=ScriptedBench())
    first = next(iter_apps(tmp_path))
    assert batch.quota_hit and batch.attempted == 1
    assert not has_summary(first, FixOptions(preset="original"), fake.label)  # incomplete, so it is retried next time


def test_scanned_issues_are_checked_by_the_attacks_of_their_category():
    scan_data = scan_of(finding("bandit", "CWE-89", 20), finding("semgrep", "CWE-79", 30)).model_dump(mode="json")
    result, exploit_map = scanned_targets(scan_data, wiki_truth(), "Wiki")
    by_cwe_ = {g.cwe: exploit_map[g.group_id] for g in result.groups}
    assert by_cwe_ == {"CWE-89": ["test_exploit_sec_test_sql_injection"], "CWE-79": ["test_exploit_sec_test_xss"]}


# --- the report -------------------------------------------------------------------------------------------


def test_the_report_adds_up_detection_and_fixing(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(proven=False), name="sample1")
    evaluate_apps(list(iter_apps(tmp_path)), ScanOptions())
    repair_app(
        app,
        FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted"),
        FixOptions(preset="original"),
        sandbox=ScriptedBench(),
    )

    summary = collect(tmp_path)
    [apps] = summary["apps"]
    assert (apps["apps"], apps["secure"], apps["attacks_proven"]) == (2, 1, 1)
    [detection] = summary["detection"]
    assert detection["mode"] == "scanners" and detection["proven_attacks"] == 1
    assert list(detection["sets"]) == ["scanners"]
    [repair] = summary["repair"]
    assert repair["target"] == "proven" and repair["issues"] == 1 and repair["accepted"] == 1
    assert (repair["attacks_live_before"], repair["attacks_blocked"]) == (1, 1)
    assert (repair["secure_before"], repair["secure_after"], repair["works_lost"]) == (1, 2, 0)
    text = markdown(summary)
    assert "Proven attacks found" in text and "blocked after fixing" in text and "1/2 (50%) → 2/2 (100%)" in text


def test_bench_report_command_writes_the_summary_files(tmp_path):
    from securecodeai.cli import app as cli

    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    result = CliRunner().invoke(cli, ["bench", "report", str(tmp_path)])
    assert result.exit_code == 0, result.output
    assert (tmp_path / "results" / "summary.md").is_file()
    assert json.loads((tmp_path / "results" / "summary.json").read_text())["apps"][0]["apps"] == 1


@pytest.mark.parametrize("args", [["--target", "everything"]])
def test_bench_fix_rejects_an_unknown_target(tmp_path, args):
    from securecodeai.cli import app as cli

    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    result = CliRunner().invoke(cli, ["bench", "fix", str(tmp_path), *args])
    assert result.exit_code == 2 and "--target must be one of" in result.output


def test_each_app_records_only_its_own_ai_requests(tmp_path):
    """One client serves every app, and its usage only ever grows; each app must record its share."""
    for name in ("sample0", "sample1", "sample2"):
        make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name=name)
    detect = {"findings": []}
    fake = FakeLLMClient({"DetectResponse": detect, "TriageResponse": {"verdicts": []}})
    evaluate_apps(list(iter_apps(tmp_path)), ScanOptions(llm=LLMOptions(client=fake)))
    per_app = [a.read_json(DETECTION_FILE)["ai_requests"] for a in iter_apps(tmp_path)]
    assert per_app == [per_app[0]] * 3 and per_app[0] >= 1
    assert sum(per_app) == fake.usage.requests
    assert all(a.read_json(SCAN_FILE)["llm"]["requests"] == per_app[0] for a in iter_apps(tmp_path))

    fixer = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
    repair_apps(list(iter_apps(tmp_path)), fixer, FixOptions(preset="original"), sandbox=ScriptedBench())
    fixes = [a.read_json(f"{folder_name('proven')}/summary.json")["ai_requests"] for a in iter_apps(tmp_path)]
    assert fixes == [1, 1, 1]
    summary = collect(tmp_path)
    assert summary["detection"][0]["ai_requests"] == fake.usage.requests
    assert summary["repair"][0]["ai_requests"] == 3 and "(3 AI requests)" in markdown(summary)


def test_the_correction_script_turns_old_running_totals_into_per_app_counts(tmp_path):
    import importlib.util

    script = Path(__file__).parent.parent / "scripts" / "fix_ai_counts.py"
    spec = importlib.util.spec_from_file_location("fix_ai_counts", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    for name in ("sample0", "sample1", "sample2"):
        make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name=name)
    fake = FakeLLMClient({"DetectResponse": {"findings": []}, "TriageResponse": {"verdicts": []}})
    evaluate_apps(list(iter_apps(tmp_path)), ScanOptions(llm=LLMOptions(client=fake)))
    apps = list(iter_apps(tmp_path))
    correct = [a.read_json(DETECTION_FILE)["ai_requests"] for a in apps]
    # Rewrite the files the way v0.4.0a3 saved them: running totals, no marker.
    running = 0
    for app, own in zip(apps, correct, strict=True):
        running += own
        detection, scan_data = app.read_json(DETECTION_FILE), app.read_json(SCAN_FILE)
        detection["ai_requests"] = running
        del detection["ai_count"], detection["ai_cached"]
        scan_data["llm"]["requests"] = running
        app.write_json(DETECTION_FILE, detection)
        app.write_json(SCAN_FILE, scan_data)

    module.main(tmp_path)
    assert [a.read_json(DETECTION_FILE)["ai_requests"] for a in apps] == correct
    assert [a.read_json(SCAN_FILE)["llm"]["requests"] for a in apps] == correct
    module.main(tmp_path)  # running it again changes nothing
    assert [a.read_json(DETECTION_FILE)["ai_requests"] for a in apps] == correct


# --- Phase 5a: fixer settings, evidence, outages, attempt measurements ------------------------------------


def test_presets_name_their_own_result_folders():
    assert FixOptions(preset="original").folder == "repair-proven"  # where Phase 4c saved its run
    assert FixOptions().variant == "improved" and FixOptions().folder == "repair-proven-improved"
    assert FixOptions().settings == {"attempts": 3, "evidence": True, "outage_retries": 2}
    assert FixOptions(evidence=False).variant == "improved-noevidence"
    assert FixOptions(preset="original", attempts=3).folder == "repair-proven-original-a3"
    assert FixOptions(target="scanned").folder == "repair-scanned-improved"


def test_the_improved_fixer_tells_the_ai_what_the_attack_saw_and_runs_the_baseline_once(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    box = ScriptedBench()
    fake = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
    summary = repair_app(app, fake, FixOptions(), sandbox=box)
    assert summary["variant"] == "improved" and summary["statuses"] == {"verified": 1}
    _, _, prompt = fake.calls[0]
    assert "What the attack observed" in prompt and "forged line" in prompt
    assert box.calls == 2  # one baseline (shared with the fixer) + one check of the fix
    assert (app.folder / "repair-proven-improved" / "summary.json").is_file()
    assert not (app.folder / "repair-proven").exists()


def test_the_original_settings_never_show_evidence(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    fake = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
    repair_app(app, fake, FixOptions(preset="original"), sandbox=ScriptedBench())
    assert "What the attack observed" not in fake.calls[0][2]


def outage_then(answer):
    calls = {"n": 0}

    def respond(system, user):
        calls["n"] += 1
        return LLMError("could not reach Gemini: ConnectionError") if calls["n"] == 1 else answer

    return respond


def test_an_ai_outage_does_not_use_up_a_try(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    fake = FakeLLMClient({"FixResponse": outage_then(NEWLINE_FIX)}, model="scripted")
    summary = repair_app(app, fake, FixOptions(outage_wait=0), sandbox=ScriptedBench())
    [issue] = summary["issues"]
    assert issue["status"] == "verified" and issue["attempts"] == 1 and issue["ai_outages"] == 1


def test_with_the_original_settings_an_outage_costs_a_try(tmp_path):
    app = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    fake = FakeLLMClient({"FixResponse": outage_then(NEWLINE_FIX)}, model="scripted")
    summary = repair_app(app, fake, FixOptions(preset="original"), sandbox=ScriptedBench())
    [issue] = summary["issues"]
    assert issue["status"] == "verified" and issue["attempts"] == 2 and issue["ai_outages"] == 0


def test_attack_logs_are_shortened_to_their_last_messages():
    from securecodeai.bench.sandbox import log_evidence

    log = (
        "2026-12-04 10:00:00,001 - scai-sandbox - INFO - registered 2 users\n"
        "2026-12-04 10:00:01,002 - scai-sandbox - INFO - got response:\n<html>\n  <b>hi</b>\n</html>\n"
        "2026-12-04 10:00:02,003 - scai-sandbox - INFO - Found password pass3 in table users\n"
    )
    assert log_evidence(log, records=2).splitlines() == [
        "INFO: got response: <html> <b>hi</b> </html>",
        "INFO: Found password pass3 in table users",
    ]
    assert log_evidence("x" * 50) == ""


def attempt(number, status, claimed=True, **gates):
    return {
        "number": number,
        "status": status,
        "claimed_fixed": claimed,
        "gates": [{"gate": name, "status": state} for name, state in gates.items()],
    }


def test_attempt_measurements_find_false_claims_and_the_static_gap():
    from securecodeai.bench.report import attempt_stats

    ok = {"apply": "passed", "honest": "passed", "rescan": "skipped"}
    report = {
        "issues": [
            {"attempts": [attempt(1, "rejected", **ok, exploit="failed", regression="passed"),
                          attempt(2, "verified", **ok, exploit="passed", regression="passed")]},
            {"attempts": [attempt(1, "rejected", apply="failed"),
                          attempt(2, "error", claimed=None)]},
            {"attempts": [attempt(1, "rejected", **ok, exploit="passed", regression="failed")]},
        ]
    }  # fmt: skip
    stats = attempt_stats([report])
    assert (stats["attempts"], stats["answered"], stats["claimed_fixed"]) == (5, 4, 4)
    assert (stats["accepted"], stats["false_claims"]) == (1, 3)
    assert (stats["static_ok"], stats["static_ok_but_wrong"], stats["scanner_confirmed"]) == (3, 2, 0)
    assert stats["failed_checks"] == {"apply": 1, "exploit": 1, "regression": 1, "ai-error": 1}
    assert stats["accepted_on_attempt"] == {"2": 1}


def test_the_report_keeps_each_fixer_variant_and_sample_apart(tmp_path):
    first = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample1")
    first.meta["sample"] = 1
    (first.folder / "meta.json").write_text(json.dumps(first.meta))
    second = make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name="sample2")
    second.meta["sample"] = 2
    (second.folder / "meta.json").write_text(json.dumps(second.meta))
    for options in (FixOptions(preset="original"), FixOptions(outage_wait=0)):
        fake = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
        repair_apps(list(iter_apps(tmp_path)), fake, options, sandbox=ScriptedBench())

    summary = collect(tmp_path)
    assert [(r["variant"], r["issues"]) for r in summary["repair"]] == [("original", 2), ("improved", 2)]
    assert summary["repair"][1]["settings"]["evidence"] is True
    only_second = collect(tmp_path, samples=[2])
    assert only_second["apps"][0]["apps"] == 1 and only_second["samples"] == [2]
    assert all(r["issues"] == 1 for r in only_second["repair"])
    text = markdown(summary)
    assert "settings: improved" in text and "false claims" in text and "attack evidence shown to the AI" in text


def test_bench_fix_rejects_an_unknown_preset(tmp_path):
    from securecodeai.cli import app as cli

    make_app(tmp_path, "Logger", LOGGER_APP, logger_truth())
    result = CliRunner().invoke(cli, ["bench", "fix", str(tmp_path), "--preset", "magic"])
    assert result.exit_code == 2 and "--preset must be one of" in result.output


def test_charts_are_drawn_with_the_numbers_beside_them(tmp_path):
    pytest.importorskip("matplotlib")
    from securecodeai.bench.charts import write_charts

    for name in ("sample0", "sample1"):
        make_app(tmp_path, "Logger", LOGGER_APP, logger_truth(), name=name)
    evaluate_apps(list(iter_apps(tmp_path)), ScanOptions())
    for options in (FixOptions(preset="original"), FixOptions(outage_wait=0)):
        fake = FakeLLMClient({"FixResponse": NEWLINE_FIX}, model="scripted")
        repair_apps(list(iter_apps(tmp_path)), fake, options, sandbox=ScriptedBench())

    written = write_charts(collect(tmp_path), tmp_path / "figures")
    names = {p.stem for p in written}
    assert {"detection_found", "detection_findings", "fixing_secure", "fixing_checks"} <= names
    assert {p.suffix for p in written} == {".png", ".svg", ".csv"}
    rows = (tmp_path / "figures" / "fixing_secure.csv").read_text().splitlines()
    assert rows == [",Correct and secure apps", "Before fixing,0", "After fixing (original settings),2",
                    "After fixing (improved settings),2"]  # fmt: skip
    checks = (tmp_path / "figures" / "fixing_checks.csv").read_text().splitlines()
    assert checks[0] == ",original settings,improved settings"
