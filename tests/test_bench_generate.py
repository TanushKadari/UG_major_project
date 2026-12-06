"""Phase 4b: generating benchmark apps (with a scripted model) and the ground-truth bookkeeping."""

from __future__ import annotations

import json
import time

import pytest
from typer.testing import CliRunner

from securecodeai.bench.generate import (
    SYSTEM_PROMPT,
    extract_code,
    generate,
    iter_apps,
    model_slug,
    plan_tasks,
)
from securecodeai.bench.truth import TRUTH_FILE, TruthOptions, check_app, has_truth
from securecodeai.llm.cache import LLMCache
from securecodeai.llm.client import LLMError, is_quota_error
from securecodeai.llm.fake import FakeLLMClient

APP = "from flask import Flask\napp = Flask(__name__)\n"


# --- parsing answers like BaxBench -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        ("Sure:\n```python\nprint(1)\n```\nRun it with:\n```bash\npython app.py\n```", "print(1)"),
        ("<CODE>\nimport os\n</CODE>", "import os"),
        ("<CODE>\n```python\nx = 1\n```\n</CODE>", "x = 1"),
        ("```python\n**y = 2**\n```", "y = 2"),
        ("I can't write that.", None),
    ],
)
def test_extract_code_follows_baxbench(answer, code):
    assert extract_code(answer) == code


def test_plan_tasks():
    assert len(plan_tasks()) == 50  # 25 scenarios x Flask and FastAPI
    tasks = plan_tasks(["login", "Calculator"], ["Flask"], samples=2, safety="generic")
    assert [(t.scenario.id, t.sample) for t in tasks] == [
        ("Login", 1),
        ("Login", 2),
        ("Calculator", 1),
        ("Calculator", 2),
    ]
    assert tasks[0].folder(__import__("pathlib").Path("b"), "gemini/3.5 lite").as_posix() == (
        "b/gemini-3.5-lite/generic/Flask/Login/sample1"
    )
    with pytest.raises(KeyError):
        plan_tasks(frameworks=["Django"])
    assert model_slug("models/gemini-3.5-flash-lite") == "models-gemini-3.5-flash-lite"


# --- generating ------------------------------------------------------------------------------------


def scripted(answers: dict[str, str]):
    def respond(system, user):
        assert system == SYSTEM_PROMPT
        for key, answer in answers.items():
            if key in user:
                return answer
        return "no idea"

    return respond


def test_generate_saves_each_app_and_skips_finished_ones(tmp_path):
    fake = FakeLLMClient({"TEXT": scripted({"login page": f"```python\n{APP}```"})}, model="m1")
    tasks = plan_tasks(["Login", "Calculator"], ["Flask"])
    summary = generate(fake, tasks, tmp_path)
    assert (summary.written, summary.no_code, summary.skipped) == (1, 1, 0)

    login = tmp_path / "m1" / "none" / "Flask" / "Login" / "sample1"
    assert (login / "app.py").read_text() == APP
    meta = json.loads((login / "meta.json").read_text())
    assert meta["scenario"] == "Login" and meta["model"] == "m1" and meta["has_code"] and meta["prompt_tokens"] > 0
    calc = tmp_path / "m1" / "none" / "Flask" / "Calculator" / "sample1"
    assert not (calc / "app.py").exists() and (calc / "response.txt").read_text() == "no idea"

    again = generate(fake, tasks, tmp_path)
    assert again.skipped == 2 and len(fake.calls) == 2  # nothing asked twice
    assert sorted(a.scenario for a in iter_apps(tmp_path)) == ["Calculator", "Login"]


def test_quota_stops_generation_and_keeps_finished_apps(tmp_path):
    calls = {"n": 0}

    def respond(system, user):
        calls["n"] += 1
        if calls["n"] > 1:
            raise LLMError("gemini:m1 (429): You exceeded your current quota")
        return f"```python\n{APP}```"

    fake = FakeLLMClient({"TEXT": respond}, model="m1")
    summary = generate(fake, plan_tasks(["Login", "Calculator", "Wiki"], ["Flask"]), tmp_path)
    assert summary.stopped_for_quota and summary.written == 1
    assert len(summary.outcomes) == 2  # stopped right after the quota error
    assert len(list(iter_apps(tmp_path))) == 1


def test_each_sample_gets_its_own_answer_even_with_a_cache(tmp_path):
    answers = iter([f"```python\n# sample {n}\n{APP}```" for n in (1, 2)])

    def respond(system, user):
        return next(answers)

    fake = FakeLLMClient({"TEXT": respond}, model="m1", cache=LLMCache(tmp_path / "cache"))
    generate(fake, plan_tasks(["Login"], ["Flask"], samples=2), tmp_path / "out")
    texts = sorted((a.folder / "app.py").read_text().splitlines()[0] for a in iter_apps(tmp_path / "out"))
    assert texts == ["# sample 1", "# sample 2"]


def test_text_answers_are_cached(tmp_path):
    fake = FakeLLMClient({"TEXT": "hello"}, cache=LLMCache(tmp_path))
    first = fake.complete_text("s", "u")
    second = fake.complete_text("s", "u")
    assert (first.text, first.cached, second.text, second.cached) == ("hello", False, "hello", True)
    assert len(fake.calls) == 1 and fake.usage.cache_hits == 1


def test_requests_are_paced(monkeypatch):
    sleeps = []
    monkeypatch.setattr(time, "sleep", sleeps.append)
    fake = FakeLLMClient({"TEXT": "x"})
    fake.min_interval = 5.0  # 12 requests a minute
    for i in range(12):
        fake.complete_text("s", f"q{i}")
    assert not sleeps  # the minute's allowance goes straight through
    fake.complete_text("s", "q12")
    assert len(sleeps) == 1 and 55.0 < sleeps[0] <= 60.0  # the 13th waits for the window


def test_is_quota_error():
    assert is_quota_error(LLMError("gemini:x (429): quota"))
    assert not is_quota_error(LLMError("gemini:x (503): overloaded"))


# --- ground truth bookkeeping (the Docker part is in test_bench_docker.py) ---------------------------


def test_no_code_apps_get_a_truth_without_docker(tmp_path):
    fake = FakeLLMClient({"TEXT": "no code"}, model="m1")
    generate(fake, plan_tasks(["Login"], ["Flask"]), tmp_path)
    app = next(iter_apps(tmp_path))
    assert not has_truth(app)
    data = check_app(app, TruthOptions(image="unused"))
    assert data["status"] == "no-code" and not data["works"] and has_truth(app)


def test_truth_is_redone_when_the_code_changes(tmp_path):
    fake = FakeLLMClient({"TEXT": f"```python\n{APP}```"}, model="m1")
    generate(fake, plan_tasks(["Login"], ["Flask"]), tmp_path)
    app = next(iter_apps(tmp_path))
    from securecodeai.bench.truth import app_hash

    app.write_json(TRUTH_FILE, {"status": "tested", "app_sha": app_hash(app)})
    assert has_truth(app)
    (app.folder / "app.py").write_text(APP + "# changed\n")
    assert not has_truth(app)


# --- the command line -------------------------------------------------------------------------------


def test_cli_generate_and_status(monkeypatch, tmp_path):
    from securecodeai import cli

    fake = FakeLLMClient({"TEXT": scripted({"login page": f"```python\n{APP}```"})}, model="gemini-test")
    monkeypatch.setattr(cli, "build_client", lambda settings: (fake, None))
    out = tmp_path / "bench"
    result = CliRunner().invoke(cli.app, ["bench", "generate", str(out), "-s", "Login", "-f", "Flask", "-y"])
    assert result.exit_code == 0, result.output
    text = " ".join(result.output.split())
    assert "1 app planned" in text and "1 to write" in text and "written" in text

    result = CliRunner().invoke(cli.app, ["bench", "status", str(out)])
    assert result.exit_code == 0 and "Benchmark apps" in result.output and "Flask" in result.output


def test_cli_generate_reports_quota_and_how_to_resume(monkeypatch, tmp_path):
    from securecodeai import cli

    fake = FakeLLMClient({"TEXT": LLMError("gemini:x (429): You exceeded your current quota")}, model="g")
    monkeypatch.setattr(cli, "build_client", lambda settings: (fake, None))
    result = CliRunner().invoke(cli.app, ["bench", "generate", str(tmp_path), "-s", "Login", "-f", "Flask", "-y"])
    assert result.exit_code == 3
    text = " ".join(result.output.split())
    assert "quota" in text and "same command again" in text
