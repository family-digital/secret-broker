"""The demo in demo/ keeps working: it runs, every step behaves as it shows, it leaves nothing
behind, and neither its output nor its transcript holds the token."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from types import ModuleType

import pytest

from secret_broker.redact import forms

ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "demo" / "demo.py"

# The demo approves its policy at a pseudo-terminal, as a person would; Windows has none.
needs_terminal = pytest.mark.skipif(
    not hasattr(os, "openpty"),
    reason="the demo needs a pseudo-terminal (os.openpty), not on Windows",
)


def load_demo() -> ModuleType:
    spec = importlib.util.spec_from_file_location("secret_broker_demo", DEMO)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look their module up while the file runs
    spec.loader.exec_module(module)
    return module


def holds(data: str, value: str) -> bool:
    blob = data.encode("utf-8")
    return any(form in blob for form in forms(value))


@needs_terminal
def test_the_demo_runs_from_the_command_line_and_leaves_nothing(tmp_path: Path) -> None:
    # As the README says to run it, with its temporary folder made under tmp_path.
    temp = tmp_path / "temp"
    temp.mkdir()
    env = {**os.environ, "TMPDIR": str(temp), "NO_COLOR": "1"}
    done = subprocess.run(
        [sys.executable, str(DEMO), "--check"],
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        cwd=ROOT,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout.startswith("demo check: ")
    assert done.stdout.rstrip().endswith("checks passed")
    assert list(temp.iterdir()) == []  # the temporary folder is gone


@needs_terminal
def test_every_step_and_the_transcript_and_no_token_anywhere(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    demo = load_demo()
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    token = secrets.token_urlsafe(30)
    transcript = tmp_path / "transcript.json"

    code = demo.main(["--transcript", str(transcript)], token=token)
    out, err = capsys.readouterr()
    assert code == 0, out + err
    assert list(temp.iterdir()) == []

    # The narration: every step, the masked token, the redaction marker, the honest closing.
    for number, title in enumerate(demo.STEPS, 1):
        assert f"{number}. {title}" in out
    assert f"Authorization: Bearer {token[:4]}…" in out
    assert '"authorization": "Bearer [REDACTED:DEMO_TOKEN]"' in out
    assert '"token_base64": "[REDACTED:DEMO_TOKEN]"' in out
    words = " ".join(out.split())  # the narration wraps long lines
    assert "DEMO_TOKEN may not be sent to this path" in words
    assert "DEMO_TOKEN may not be sent to elsewhere.example" in words
    assert "What it does not show: a boundary against an agent that can run code" in words
    assert 'See "An agent with a shell" in README.md' in words
    assert "\033[" not in out  # no colour when the output is not a terminal
    assert str(temp) not in out and os.path.realpath(temp) not in out

    # The transcript: real results, the token masked, and held nowhere.
    text = transcript.read_text(encoding="utf-8")
    record = json.loads(text)
    assert record["format"] == "secret-broker-demo-transcript"
    assert record["version"] == 1
    assert [s["title"] for s in record["steps"]] == list(demo.STEPS)
    assert record["secret"] == {
        "name": "DEMO_TOKEN",
        "placeholder": "{{secret:DEMO_TOKEN}}",
        "length": len(token),
        "masked": token[:4] + "…",
    }
    policy, listed, allowed, refused, audit, checked = record["steps"]
    assert [c["exit_code"] for c in policy["commands"]] == [0, 0]
    assert listed["calls"][0]["agent_got_back"]["structuredContent"]["secrets"][0]["name"] == (
        "DEMO_TOKEN"
    )
    call = allowed["calls"][0]
    assert call["agent_sent"]["arguments"]["headers"] == {
        "Authorization": "Bearer {{secret:DEMO_TOKEN}}"
    }
    assert call["backend_received"]["authorization"] == f"Bearer {token[:4]}…"
    body = json.loads(call["agent_got_back"]["structuredContent"]["body"])
    assert body["authorization"] == "Bearer [REDACTED:DEMO_TOKEN]"
    assert body["token_base64"] == "[REDACTED:DEMO_TOKEN]"
    assert [c["backend_received"] for c in refused["calls"]] == [None, None]
    assert all(c["agent_got_back"]["isError"] for c in refused["calls"])
    assert all(c["refusal"] for c in refused["calls"])
    shown, verified = audit["commands"]
    assert len(shown["lines"]) == 4
    assert verified["intact"] is True
    assert checked["token_appears_nowhere"] is True
    assert checked["places_holding_it"] == []
    assert all(c["passed"] for c in checked["checks"])
    assert str(temp) not in text and os.path.realpath(temp) not in text

    for where in (text, out, err):
        assert not holds(where, token)


@needs_terminal
def test_a_step_that_does_not_behave_as_shown_fails_the_demo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # The "refused" path is the allowed one: the broker sends the call, so the demo must say
    # that step failed, exit 1, and still remove its folder.
    demo = load_demo()
    monkeypatch.setattr(demo, "OTHER_PATH", demo.ALLOWED_PATH)
    temp = tmp_path / "temp"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    transcript = tmp_path / "transcript.json"

    code = demo.main(["--check", "--transcript", str(transcript)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "✗ a path the policy does not list is refused, and nothing is sent" in err
    assert not transcript.exists()
    assert list(temp.iterdir()) == []


def test_the_narration_withholds_a_line_that_holds_the_token(
    capsys: pytest.CaptureFixture[str],
) -> None:
    demo = load_demo()
    token = secrets.token_urlsafe(30)
    narrator = demo.Narrator(sys.stdout, colour=False, quiet=False)
    narrator.guard = demo.Redactor({demo.NAME: token})
    narrator.say(f"Authorization: Bearer {token}")
    narrator.say(base64.b64encode(token.encode()).decode())
    narrator.say(f"Bearer {demo.mask(token)}")
    out = capsys.readouterr().out
    assert not holds(out + narrator.text(), token)
    assert out.count("(a line that held the token was withheld by the demo)") == 2
    assert f"Bearer {token[:4]}…" in out


def test_a_transcript_that_would_hold_the_token_is_not_written(tmp_path: Path) -> None:
    demo = load_demo()
    narrator = demo.Narrator(sys.stdout, colour=False, quiet=True)
    run = demo.Demo(narrator, tmp_path, 0.0, False)
    run.steps.append({"number": 1, "title": "a leak", "output": f"Bearer {run.token}"})
    path = tmp_path / "transcript.json"
    with pytest.raises(demo.DemoFailed):
        demo.write_transcript(run, path, demo.CLOSING)
    assert not path.exists()
