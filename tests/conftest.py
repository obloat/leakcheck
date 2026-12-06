import os

import pytest
from helpers import SRC_DIR, git


@pytest.fixture
def git_env(tmp_path, monkeypatch):
    """Run git isolated from the user's global and system configuration, and
    make the source tree importable by hooks that git runs."""
    config = tmp_path / "gitconfig"
    config.write_text(
        "[user]\n\tname = Test User\n\temail = test@example.com\n"
        "[init]\n\tdefaultBranch = main\n"
        "[commit]\n\tgpgsign = false\n",
        encoding="utf-8",
    )
    for name in list(os.environ):
        if name.startswith("GIT_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    existing = os.environ.get("PYTHONPATH")
    monkeypatch.setenv("PYTHONPATH", str(SRC_DIR) + (os.pathsep + existing if existing else ""))


@pytest.fixture
def repo(tmp_path, git_env):
    """An empty git repository."""
    path = tmp_path / "repo"
    path.mkdir()
    git(path, "init", "-q")
    return path
