"""Installing and removing the git pre-commit hook."""

from __future__ import annotations

import stat
import sys
from pathlib import Path
from typing import Optional, Tuple, Union

from . import git
from .errors import LeakcheckError

HOOK_MARKER = "# leakcheck-hook"
HOOK_NAME = "pre-commit"
BACKUP_NAME = "pre-commit.leakcheck-backup"

_HOOK_TEMPLATE = """\
#!/bin/sh
{marker} -- installed by `leakcheck --install-hook`.
# Scans the changes staged for commit and blocks the commit if they contain
# secrets. Bypass once, only if you are sure: git commit --no-verify
# Remove with: leakcheck --uninstall-hook

LEAKCHECK_PYTHON="{python}"

if "$LEAKCHECK_PYTHON" -c "import leakcheck" >/dev/null 2>&1; then
    "$LEAKCHECK_PYTHON" -m leakcheck --staged || exit $?
elif command -v leakcheck >/dev/null 2>&1; then
    leakcheck --staged || exit $?
else
    echo "leakcheck: cannot run leakcheck (tried $LEAKCHECK_PYTHON and 'leakcheck' on PATH)." >&2
    echo "leakcheck: reinstall it and run 'leakcheck --install-hook' again, or bypass with 'git commit --no-verify'." >&2
    exit 1
fi

# Chain to the hook that was here before leakcheck was installed, if any.
previous="$(dirname "$0")/{backup}"
if [ -x "$previous" ]; then
    exec "$previous" "$@"
fi
exit 0
"""


def _sh_double_quote(value: str) -> str:
    """Escape ``value`` for use inside a double-quoted POSIX shell string."""
    for ch in ("\\", '"', "$", "`"):
        value = value.replace(ch, "\\" + ch)
    return value


def render_hook(python: Optional[str] = None) -> str:
    # Git runs hooks with sh, also on Windows (Git Bash), where forward
    # slashes work in paths and backslashes would need escaping.
    interpreter = (python or sys.executable).replace("\\", "/")
    return _HOOK_TEMPLATE.format(
        marker=HOOK_MARKER, python=_sh_double_quote(interpreter), backup=BACKUP_NAME
    )


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def is_leakcheck_hook(path: Path) -> bool:
    return path.is_file() and HOOK_MARKER in _read(path)


def install_hook(
    repo: Union[str, Path] = ".", force: bool = False, python: Optional[str] = None
) -> Tuple[Path, Optional[Path]]:
    """Install the pre-commit hook. Returns ``(hook_path, backup_path)``.

    An existing hook that leakcheck did not write is left alone unless
    ``force`` is set; then it is renamed to ``pre-commit.leakcheck-backup``
    and the new hook runs it after a clean scan, so nothing is lost.
    """
    hooks = git.hooks_dir(repo)
    hooks.mkdir(parents=True, exist_ok=True)
    hook = hooks / HOOK_NAME
    backup: Optional[Path] = None
    if (hook.exists() or hook.is_symlink()) and not is_leakcheck_hook(hook):
        if not force:
            raise LeakcheckError(
                f"a pre-commit hook already exists at {hook}.\n"
                f"Re-run with --force to replace it; the existing hook is kept as "
                f"{BACKUP_NAME} and still runs after leakcheck."
            )
        backup = hooks / BACKUP_NAME
        if backup.exists() or backup.is_symlink():
            raise LeakcheckError(
                f"cannot back up the existing hook: {backup} already exists. "
                "Move one of them out of the way and try again."
            )
        hook.replace(backup)
    if hook.is_symlink():
        hook.unlink()  # do not write through a symlink into someone else's file
    with open(hook, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_hook(python))
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook, backup


def uninstall_hook(repo: Union[str, Path] = ".") -> Tuple[Path, bool]:
    """Remove leakcheck's hook. Returns ``(hook_path, restored_previous_hook)``."""
    hooks = git.hooks_dir(repo)
    hook = hooks / HOOK_NAME
    if not hook.exists():
        raise LeakcheckError(f"no pre-commit hook found at {hook}")
    if not is_leakcheck_hook(hook):
        raise LeakcheckError(f"{hook} was not installed by leakcheck; leaving it alone")
    hook.unlink()
    backup = hooks / BACKUP_NAME
    if backup.exists():
        backup.replace(hook)
        return hook, True
    return hook, False
