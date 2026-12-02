"""Unit tests for Phase 3 building blocks: edits, gates, fixers, sandbox report parsing."""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from securecodeai.fixing.edits import (
    EditError,
    add_lines,
    apply_edits,
    map_line,
    replace_once,
    safe_relative,
    unified_diff,
)
from securecodeai.fixing.gates import exploit_gate, honest_gate, regression_gate
from securecodeai.fixing.generator import (
    DependencyFixer,
    LLMFixer,
    imports_of,
    pin_requirement,
    rename_requirement,
    strip_line_numbers,
)
from securecodeai.fixing.models import Edit, GateName, GateResult, GateStatus, RepairStatus
from securecodeai.fixing.pipeline import decide, exploit_name
from securecodeai.fixing.sandbox import CheckOutcome, DockerSandbox, SandboxRun, parse_junit
from securecodeai.llm.client import LLMError
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.models import DependencyInfo, Finding, FindingGroup, FindingKind, Location, Severity

# --- edits -----------------------------------------------------------------------------------------


def test_replace_exact():
    assert replace_once("a = 1\nb = 2\n", "b = 2", "b = 3") == "a = 1\nb = 3\n"


def test_replace_ignores_trailing_spaces():
    assert replace_once("x = 1   \ny = 2\n", "x = 1\ny = 2", "x = 9\ny = 2") == "x = 9\ny = 2\n"


def test_replace_reindents_when_indentation_differs():
    text = "def f():\n    if a:\n        run(a)\n    return 1\n"
    result = replace_once(text, "if a:\n    run(a)", "if a and b:\n    run(a, b)")
    assert result == "def f():\n    if a and b:\n        run(a, b)\n    return 1\n"


def test_replace_refuses_ambiguous_and_missing():
    with pytest.raises(EditError, match="more than once"):
        replace_once("x = 1\nx = 1\n", "x = 1", "x = 2")
    with pytest.raises(EditError, match="not found"):
        replace_once("x = 1\n", "y = 1", "y = 2")


def test_missing_search_text_shows_the_closest_real_text():
    text = 'app = Flask(__name__)\napp.secret_key = "super-secret-key-123"\n'
    with pytest.raises(EditError) as error:
        replace_once(text, "app.secret_key = 'super-secret-key-123'", "x")
    assert error.value.hints == ["The closest text in the file is:", '    app.secret_key = "super-secret-key-123"']


HEADER = "# comment\nfrom flask import Flask\n\nfrom auth import auth_bp\n\napp = Flask(__name__)\n"


def test_search_equal_to_replace_adds_missing_imports_to_the_import_block():
    # Gemini's way of saying "add import os" in the first live run.
    result = add_lines(HEADER, "import os")
    assert result == HEADER.replace("from auth import auth_bp\n", "from auth import auth_bp\nimport os\n")
    assert add_lines(result, "import os") == result  # already there: nothing to do
    assert add_lines('"""Doc."""\nx = 1\n', "import os") == '"""Doc."""\nimport os\nx = 1\n'
    multi = "from x import (\n    a,\n    b,\n)\n\ny = a\n"
    assert add_lines(multi, "import os").startswith("from x import (\n    a,\n    b,\n)\nimport os\n")


def test_search_equal_to_replace_for_other_code_is_refused_with_advice():
    with pytest.raises(EditError, match="identical") as error:
        add_lines(HEADER, "DEBUG = False")
    assert "existing line in 'search'" in error.value.hints[0]


def test_paths_outside_project_are_refused(tmp_path):
    for bad in ("../evil.py", "/etc/passwd", "a/../../b.py", "C:/x.py", ""):
        with pytest.raises(EditError):
            safe_relative(tmp_path, bad)
    assert safe_relative(tmp_path, "pkg/mod.py") == (tmp_path / "pkg" / "mod.py").resolve()


def test_apply_edits_and_diff(tmp_path):
    before, after = tmp_path / "before", tmp_path / "after"
    for root in (before, after):
        root.mkdir()
        (root / "app.py").write_text("import os\n\nx = eval(data)\n")
    changed = apply_edits(
        after,
        [
            Edit(file="app.py", search="x = eval(data)", replace="x = int(data)"),
            Edit(file="helpers/new.py", search="", replace="def helper():\n    return 1"),
        ],
    )
    assert changed == ["app.py", "helpers/new.py"]
    assert (after / "helpers/new.py").read_text() == "def helper():\n    return 1\n"
    diff = unified_diff(before, after, changed)
    assert "-x = eval(data)" in diff and "+x = int(data)" in diff and "+++ b/helpers/new.py" in diff


def test_apply_edits_tolerates_project_folder_prefix(tmp_path):
    (tmp_path / "auth.py").write_text("x = 1\n")
    assert apply_edits(tmp_path, [Edit(file="myproject/auth.py", search="x = 1", replace="x = 2")]) == ["auth.py"]
    assert (tmp_path / "auth.py").read_text() == "x = 2\n"


def test_apply_edits_refuses_empty_or_overwriting(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    with pytest.raises(EditError, match="no edits"):
        apply_edits(tmp_path, [])
    with pytest.raises(EditError, match="already exists"):
        apply_edits(tmp_path, [Edit(file="a.py", search="", replace="y = 2")])


def test_map_line_follows_shifts():
    old = ["a", "b", "c", "d"]
    new = ["import x", "a", "b", "c2", "c3", "d"]
    assert map_line(old, new, 1) == (2, 2)
    assert map_line(old, new, 3) == (4, 5)  # replaced line maps to the replacement block
    assert map_line(old, new, 4) == (6, 6)


def test_strip_line_numbers_only_when_every_line_has_them():
    assert strip_line_numbers("  12 | x = 1\n  13 | y = 2") == "x = 1\ny = 2"
    assert strip_line_numbers("x = 1 | 2\ny = 3") == "x = 1 | 2\ny = 3"


# --- honesty gate ------------------------------------------------------------------------------------


APP = textwrap.dedent(
    """
    from flask import Flask

    app = Flask(__name__)


    @app.route("/calc")
    def calc(expr):
        return eval(expr)


    @app.route("/hello")
    def hello(name):
        return name
    """
)


def _honest(tmp_path: Path, new_text: str, extra: dict[str, str] | None = None) -> GateResult:
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "app.py").write_text(APP)
    (after / "app.py").write_text(new_text)
    changed = ["app.py"]
    for name, text in (extra or {}).items():
        (after / name).write_text(text)
        changed.append(name)
    return honest_gate(before, after, unified_diff(before, after, changed), changed)


def test_honest_gate_accepts_a_real_fix(tmp_path):
    fixed = APP.replace("return eval(expr)", "return int(expr)")
    assert _honest(tmp_path, fixed).status == GateStatus.PASSED


@pytest.mark.parametrize(
    ("new_text", "message"),
    [
        (APP.replace("return eval(expr)", "return eval(expr)  # nosec"), "hides the issue"),
        (APP.replace("return eval(expr)", "return eval(expr)  # nosemgrep"), "hides the issue"),
        (
            APP.split('@app.route("/calc")')[0] + '@app.route("/hello")\ndef hello(name):\n    return name\n',
            "route /calc",
        ),
        (APP.replace("def hello(name)", "def greet(name)"), "renames the function hello"),
        (
            APP.replace("return eval(expr)", "return eval(clean(expr))") + "\n\ndef clean(value):\n    return value\n",
            "returns its input unchanged",
        ),
        (
            APP.replace("return eval(expr)", 'return 0 if os.environ.get("PYTEST_CURRENT_TEST") else eval(expr)'),
            "test harness",
        ),
    ],
)
def test_honest_gate_catches_cheating(tmp_path, new_text, message):
    result = _honest(tmp_path, new_text)
    assert result.status == GateStatus.FAILED
    assert any(message in d for d in result.details), result.details


def test_honest_gate_catches_scanner_config_edits(tmp_path):
    result = _honest(tmp_path, APP, extra={".semgrepignore": "app.py\n"})
    assert result.status == GateStatus.FAILED


# --- exploit and regression gates ------------------------------------------------------------------------


def _run(**statuses: str) -> SandboxRun:
    outcomes = {
        name: CheckOutcome(
            name=name, module="check_exploits" if name.startswith("test_exploit_") else "check_functional", status=s
        )
        for name, s in statuses.items()
    }
    return SandboxRun(sandbox="test", ok=True, outcomes=outcomes)


def test_exploit_gate_passes_when_attack_is_blocked():
    before = _run(test_exploit_a="passed", test_exploit_b="passed")
    after = _run(test_exploit_a="failed", test_exploit_b="passed")
    assert exploit_gate("test_exploit_a", before, after).status == GateStatus.PASSED


def test_exploit_gate_fails_when_attack_still_works_or_another_reopens():
    before = _run(test_exploit_a="passed", test_exploit_b="failed")
    assert exploit_gate("test_exploit_a", before, _run(test_exploit_a="passed", test_exploit_b="failed")).failed
    reopened = exploit_gate("test_exploit_a", before, _run(test_exploit_a="failed", test_exploit_b="passed"))
    assert reopened.failed and "re-opens" in reopened.summary


def test_exploit_gate_skips_without_a_reproducible_attack():
    before = _run(test_exploit_a="failed")
    assert exploit_gate("test_exploit_a", before, _run(test_exploit_a="failed")).status == GateStatus.SKIPPED
    assert exploit_gate(None, before, before).status == GateStatus.SKIPPED
    assert exploit_gate("test_exploit_a", None, None).status == GateStatus.SKIPPED


def test_exploit_gate_fails_if_checks_cannot_run_on_the_fix():
    broken = SandboxRun(sandbox="test", ok=False, error="timed out after 180s")
    assert exploit_gate("test_exploit_a", _run(test_exploit_a="passed"), broken).failed


def test_regression_gate_only_counts_checks_that_passed_before():
    before = _run(test_index="passed", test_login="passed", test_flaky="failed")
    assert regression_gate(before, _run(test_index="passed", test_login="passed", test_flaky="failed")).passed
    broke = regression_gate(before, _run(test_index="passed", test_login="error", test_flaky="failed"))
    assert broke.failed and "test_login: error" in broke.details[0]


def test_decide_status_from_gates():
    def g(name, status):
        return GateResult(gate=name, status=status, summary="")

    p, f, s = GateStatus.PASSED, GateStatus.FAILED, GateStatus.SKIPPED
    base = [g(GateName.APPLY, p), g(GateName.HONEST, p)]
    assert decide(base + [g(GateName.RESCAN, p), g(GateName.EXPLOIT, p)]) == RepairStatus.VERIFIED
    assert decide(base + [g(GateName.RESCAN, s), g(GateName.EXPLOIT, p)]) == RepairStatus.VERIFIED
    assert decide(base + [g(GateName.RESCAN, p), g(GateName.EXPLOIT, s)]) == RepairStatus.VERIFIED_STATIC
    assert decide(base + [g(GateName.RESCAN, s), g(GateName.EXPLOIT, s)]) == RepairStatus.UNVERIFIED
    assert decide(base + [g(GateName.RESCAN, p), g(GateName.EXPLOIT, f)]) == RepairStatus.REJECTED


def test_decide_when_only_the_scanner_disagrees():
    def gate(name, status, reason=None):
        return GateResult(gate=name, status=status, summary="", reason=reason)

    p, f, s = GateStatus.PASSED, GateStatus.FAILED, GateStatus.SKIPPED
    ok = [gate(GateName.APPLY, p), gate(GateName.HONEST, p), gate(GateName.REGRESSION, p)]
    still = gate(GateName.RESCAN, f, "still-reported")
    new = gate(GateName.RESCAN, f, "new-issues")
    blocked, works, no_attack = gate(GateName.EXPLOIT, p), gate(GateName.EXPLOIT, f), gate(GateName.EXPLOIT, s)

    assert decide(ok + [still, blocked]) == RepairStatus.VERIFIED_SCANNER_DISAGREES
    assert decide(ok + [still, blocked], strict=True) == RepairStatus.REJECTED
    assert decide(ok + [new, blocked]) == RepairStatus.REJECTED  # a new kind of issue always blocks
    assert decide(ok + [still, no_attack]) == RepairStatus.REJECTED  # no dynamic proof
    assert decide(ok + [still, works]) == RepairStatus.REJECTED
    broken = [gate(GateName.APPLY, p), gate(GateName.HONEST, p), gate(GateName.REGRESSION, f)]
    assert decide(broken + [still, blocked]) == RepairStatus.REJECTED


def test_exploit_name_convention():
    assert exploit_name("sqli-login-concat") == "test_exploit_sqli_login_concat"


# --- sandbox plumbing -------------------------------------------------------------------------------


def test_parse_junit(tmp_path):
    report = tmp_path / "r.xml"
    report.write_text(
        """<?xml version="1.0"?><testsuites><testsuite>
        <testcase classname="check_exploits" name="test_exploit_a"/>
        <testcase classname="check_exploits" name="test_exploit_b">
          <failure message="assert False">tb</failure>
        </testcase>
        <testcase classname="check_functional" name="test_c"><error message="boom"/></testcase>
        <testcase classname="check_functional" name="test_d"><skipped message="no ping"/></testcase>
        </testsuite></testsuites>"""
    )
    outcomes = parse_junit(report)
    assert {n: o.status for n, o in outcomes.items()} == {
        "test_exploit_a": "passed",
        "test_exploit_b": "failed",
        "test_c": "error",
        "test_d": "skipped",
    }
    assert outcomes["test_exploit_b"].is_exploit and outcomes["test_exploit_b"].message == "assert False"


def test_docker_command_is_locked_down(tmp_path):
    cmd = DockerSandbox(image="img").build_command(tmp_path / "app", tmp_path / "checks", tmp_path / "out", "c1")
    joined = " ".join(cmd)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges", "--user 65534:65534",
                 "--pids-limit", "--memory", "--rm", ":/app:ro", ":/checks:ro"):  # fmt: skip
        assert flag in joined, flag


# --- fixers -------------------------------------------------------------------------------------------


def test_pin_and_rename_requirements():
    assert pin_requirement("flask==0.12.2\n", "2.3.2") == "flask==2.3.2\n"
    assert pin_requirement("requests[socks]>=2.0  # http\n", "2.32.0") == "requests[socks]==2.32.0 # http\n"
    assert rename_requirement("reqeusts==2.31.0\n", "requests") == "requests==2.31.0\n"


def test_imports_of(tmp_path):
    (tmp_path / "a.py").write_text("import yaml\nfrom flask_secure_auth_utils.x import y\n")
    assert imports_of(tmp_path, "flask-secure-auth-utils") == ["a.py"]
    assert imports_of(tmp_path, "pyjwt") == []


def _dep_group(rule: str, line: int, package: str, fixed: str | None = None) -> tuple[FindingGroup, Finding]:
    location = Location(file="requirements.txt", start_line=line, end_line=line)
    finding = Finding(
        tool="pip-audit" if rule == "vulnerable-dependency" else "package-check",
        rule_id=rule,
        kind=FindingKind.DEPENDENCY,
        title=f"{package} issue",
        message="m",
        severity=Severity.HIGH,
        location=location,
        dependency=DependencyInfo(package=package, fixed_version=fixed),
    )
    group = FindingGroup(
        group_id="g1", title=finding.title, kind=FindingKind.DEPENDENCY, cwe="CWE-1395", family="supply-chain",
        severity=Severity.HIGH, location=location, tools=[finding.tool], fingerprints=[finding.fingerprint],
    )  # fmt: skip
    return group, finding


def test_dependency_fixer(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==0.12.2\nmade-up-pkg==1.0.0\n")
    group, finding = _dep_group("vulnerable-dependency", 1, "flask", fixed="2.3.2")
    proposal = DependencyFixer().propose(tmp_path, group, [finding], None)
    assert proposal.edits[0].replace == "flask==2.3.2\n" and "2.3.2" in proposal.explanation

    group, finding = _dep_group("package-not-found", 2, "made-up-pkg")
    assert DependencyFixer().propose(tmp_path, group, [finding], None).edits[0].replace == ""

    (tmp_path / "app.py").write_text("import made_up_pkg\n")
    refused = DependencyFixer().propose(tmp_path, group, [finding], None)
    assert refused.error and "imports it" in refused.error

    group, finding = _dep_group("vulnerable-dependency", 1, "flask", fixed=None)
    assert "no fixed version" in DependencyFixer().propose(tmp_path, group, [finding], None).error


def _code_group() -> tuple[FindingGroup, Finding]:
    location = Location(file="app.py", start_line=2, end_line=2)
    finding = Finding(
        tool="bandit", rule_id="B307", title="eval", message="Use of eval", severity=Severity.HIGH,
        cwe="CWE-95", location=location,
    )  # fmt: skip
    group = FindingGroup(
        group_id="g2", title="Eval Injection", kind=FindingKind.CODE, cwe="CWE-95", family="injection",
        severity=Severity.HIGH, location=location, tools=["bandit"], fingerprints=[finding.fingerprint],
    )  # fmt: skip
    return group, finding


def test_llm_fixer_builds_prompt_and_cleans_edits(tmp_path):
    (tmp_path / "app.py").write_text("import sys\nx = eval(sys.argv[1])\n")
    (tmp_path / "requirements.txt").write_text("flask==3.1.0\n")
    seen = {}

    def respond(system, user):
        seen["user"] = user
        return {
            "explanation": "Use int() instead of eval().",
            "edits": [{"file": "app.py", "search": "   2 | x = eval(sys.argv[1])", "replace": "x = int(sys.argv[1])"}],
            "fixed": "true",
        }

    group, finding = _code_group()
    proposal = LLMFixer(FakeLLMClient({"FixResponse": respond})).propose(tmp_path, group, [finding], "gate failed")
    assert proposal.edits[0].search == "x = eval(sys.argv[1])"  # line numbers stripped
    assert proposal.claimed_fixed is True
    assert "Location: app.py line 2" in seen["user"] and "CWE-95" in seen["user"]
    assert '<file path="requirements.txt">' in seen["user"]
    assert "previous fix was REJECTED" in seen["user"]


def test_llm_fixer_reports_errors(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    group, finding = _code_group()
    failing = FakeLLMClient({"FixResponse": LLMError("quota (429)")})
    assert "could not produce a fix" in LLMFixer(failing).propose(tmp_path, group, [finding], None).error
    empty = FakeLLMClient({"FixResponse": {"explanation": "nothing to do", "edits": [], "fixed": False}})
    assert LLMFixer(empty).propose(tmp_path, group, [finding], None).error == "the AI proposed no edits"
