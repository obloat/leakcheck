import json
import os
import subprocess
import sys

import fakes
import pytest
from helpers import SRC_DIR, requires_git, write

from leakcheck import __version__
from leakcheck.cli import main


@pytest.fixture
def leaky(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FORCE_COLOR", raising=False)
    write(tmp_path / "app.py", f'TOKEN = "{fakes.GITHUB_TOKEN}"\npassword = "hunter2!x"\n')
    write(tmp_path / "clean.py", "print('hello')\n")
    return tmp_path


def test_exit_code_and_text_report(leaky, capsys):
    assert main(["--no-color"]) == 1
    out = capsys.readouterr().out
    assert "app.py" in out
    assert "1:10" in out and "CRITICAL" in out and "[github-token]" in out
    assert "2:13" in out and "MEDIUM" in out and "[generic-secret]" in out
    assert "Found 2 potential secrets in 1 file: 1 critical, 1 medium" in out
    assert "\x1b[" not in out


def test_raw_secrets_never_printed(leaky, capsys):
    main(["--no-color"])
    main(["--format", "json"])
    out = capsys.readouterr().out
    assert fakes.GITHUB_TOKEN not in out
    assert "hunter2!x" not in out


def test_clean_scan_exits_zero(leaky, capsys):
    assert main(["clean.py"]) == 0
    assert "No secrets found (1 file scanned)." in capsys.readouterr().out


def test_json_report(leaky, capsys):
    assert main(["--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "leakcheck"
    assert data["summary"] == {"critical": 1, "high": 0, "medium": 1, "low": 0}
    first = data["findings"][0]
    assert first["path"] == "app.py"
    assert first["line"] == 1
    assert first["rule"] == "github-token"
    assert first["severity"] == "critical"
    assert first["masked_secret"].startswith("ghp_****")


def test_min_severity(leaky, capsys):
    assert main(["--min-severity", "critical", "--format", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert [f["rule"] for f in data["findings"]] == ["github-token"]


def test_exclude(leaky, capsys):
    assert main(["--exclude", "app.py"]) == 0


def test_missing_path_exits_two(leaky, capsys):
    assert main(["does-not-exist"]) == 2
    assert "no such file or directory" in capsys.readouterr().err


def test_force_requires_install_hook(leaky):
    with pytest.raises(SystemExit) as exc:
        main(["--force"])
    assert exc.value.code == 2


def test_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    for rule in (
        "aws-access-key-id",
        "github-token",
        "discord-bot-token",
        "private-key",
        "high-entropy",
    ):
        assert rule in out


def test_force_color(leaky, capsys, monkeypatch):
    monkeypatch.setenv("FORCE_COLOR", "1")
    main([])
    assert "\x1b[1;31mCRITICAL" in capsys.readouterr().out


def test_control_characters_in_files_are_neutralised(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    write(tmp_path / "evil.py", f'TOKEN = "{fakes.GITHUB_TOKEN}"  \x1b[2J\n')
    main(["--no-color"])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "?[2J" in out


@requires_git
def test_install_and_uninstall_hook_via_cli(repo, capsys):
    assert main(["--install-hook", str(repo)]) == 0
    assert "installed pre-commit hook" in capsys.readouterr().out
    assert main(["--install-hook", str(repo)]) == 0  # idempotent
    assert main(["--uninstall-hook", str(repo)]) == 0
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_python_dash_m_and_version():
    env = dict(os.environ, PYTHONPATH=str(SRC_DIR))
    proc = subprocess.run(
        [sys.executable, "-m", "leakcheck", "--version"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert proc.returncode == 0
    assert proc.stdout.strip() == f"leakcheck {__version__}"
