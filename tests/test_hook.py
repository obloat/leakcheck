import os
import stat
import sys

import fakes
import pytest
from helpers import git, requires_git, write

from leakcheck.errors import LeakcheckError
from leakcheck.hook import BACKUP_NAME, HOOK_MARKER, install_hook, render_hook, uninstall_hook

pytestmark = requires_git


def hooks_dir(repo):
    return repo / ".git" / "hooks"


def test_render_hook_uses_forward_slashes_and_escapes():
    script = render_hook('C:\\Program Files\\Py "3"\\python.exe')
    assert 'LEAKCHECK_PYTHON="C:/Program Files/Py \\"3\\"/python.exe"' in script
    assert script.startswith("#!/bin/sh\n")
    assert "\r" not in script


def test_install_writes_executable_hook(repo):
    hook, backup = install_hook(repo)
    assert backup is None
    assert hook == hooks_dir(repo) / "pre-commit"
    content = hook.read_bytes()
    assert HOOK_MARKER.encode() in content
    assert b"--staged" in content
    assert b"\r\n" not in content
    if os.name != "nt":
        assert hook.stat().st_mode & stat.S_IXUSR


def test_reinstall_over_own_hook_is_fine(repo):
    install_hook(repo)
    install_hook(repo)
    assert not (hooks_dir(repo) / BACKUP_NAME).exists()


def test_existing_hook_is_not_overwritten_without_force(repo):
    existing = write(hooks_dir(repo) / "pre-commit", "#!/bin/sh\necho mine\n")
    with pytest.raises(LeakcheckError, match="--force"):
        install_hook(repo)
    assert existing.read_text() == "#!/bin/sh\necho mine\n"


def test_force_backs_up_and_uninstall_restores(repo):
    write(hooks_dir(repo) / "pre-commit", "#!/bin/sh\necho mine\n")
    hook, backup = install_hook(repo, force=True)
    assert backup == hooks_dir(repo) / BACKUP_NAME
    assert backup.read_text() == "#!/bin/sh\necho mine\n"
    assert HOOK_MARKER in hook.read_text()

    _, restored = uninstall_hook(repo)
    assert restored
    assert hook.read_text() == "#!/bin/sh\necho mine\n"
    assert not backup.exists()


def test_uninstall_refuses_foreign_hook(repo):
    write(hooks_dir(repo) / "pre-commit", "#!/bin/sh\necho mine\n")
    with pytest.raises(LeakcheckError, match="not installed by leakcheck"):
        uninstall_hook(repo)


def test_install_outside_repo_fails(tmp_path, git_env):
    with pytest.raises(LeakcheckError):
        install_hook(tmp_path)


def test_honours_core_hooks_path(repo):
    git(repo, "config", "core.hooksPath", "custom-hooks")
    hook, _ = install_hook(repo)
    assert hook.resolve() == (repo / "custom-hooks" / "pre-commit").resolve()


# --------------------------------------------------------------------------
# End to end: git actually runs the hook
# --------------------------------------------------------------------------


def commit(repo, message="test"):
    return git(repo, "commit", "-m", message, check=False)


def test_hook_blocks_commit_with_secret(repo):
    install_hook(repo, python=sys.executable)
    write(repo / "config.py", f'TOKEN = "{fakes.GITHUB_TOKEN}"\n')
    git(repo, "add", "config.py")

    proc = commit(repo)
    output = proc.stdout + proc.stderr
    assert proc.returncode != 0, output
    assert "github-token" in output
    assert "commit blocked" in output
    assert fakes.GITHUB_TOKEN not in output  # masked even in hook output
    assert git(repo, "rev-parse", "--verify", "HEAD", check=False).returncode != 0


def test_hook_allows_clean_commit_and_chains_previous_hook(repo, tmp_path):
    marker = tmp_path / "previous-hook-ran"
    write(
        hooks_dir(repo) / "pre-commit",
        f'#!/bin/sh\necho ran > "{marker.as_posix()}"\n',
    )
    if os.name != "nt":
        (hooks_dir(repo) / "pre-commit").chmod(0o755)
    install_hook(repo, force=True, python=sys.executable)

    write(repo / "app.py", "print('hello')\n")
    git(repo, "add", "app.py")
    proc = commit(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert marker.exists()


def test_hook_allows_ignored_false_positive(repo):
    install_hook(repo, python=sys.executable)
    write(repo / "docs.py", f'EXAMPLE = "{fakes.GITHUB_TOKEN}"  # leakcheck:ignore\n')
    git(repo, "add", "docs.py")
    proc = commit(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
