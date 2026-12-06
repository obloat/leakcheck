"""Thin wrappers around the git command line."""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Sequence, Tuple, Union

from .errors import LeakcheckError

PathLike = Union[str, Path]


class GitError(LeakcheckError):
    pass


def git_available() -> bool:
    return shutil.which("git") is not None


def run_git(args: Sequence[str], cwd: PathLike) -> bytes:
    """Run ``git <args>`` in ``cwd`` and return stdout. Raises GitError."""
    try:
        proc = subprocess.run(
            ["git", *args],
            cwd=str(cwd),
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
    except FileNotFoundError:
        raise GitError("git executable not found on PATH") from None
    except OSError as exc:
        raise GitError(f"could not run git: {exc}") from None
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip() or f"exit code {proc.returncode}"
        raise GitError(f"`git {' '.join(args)}` failed: {message}")
    return proc.stdout


def is_work_tree(path: PathLike) -> bool:
    """True if ``path`` is inside a git work tree and git is installed."""
    if not git_available():
        return False
    try:
        return run_git(["rev-parse", "--is-inside-work-tree"], path).strip() == b"true"
    except GitError:
        return False


def toplevel(path: PathLike) -> Path:
    out = run_git(["rev-parse", "--show-toplevel"], path)
    return Path(out.decode("utf-8", "surrogateescape").strip())


def hooks_dir(path: PathLike) -> Path:
    """The directory git runs hooks from (honours ``core.hooksPath``)."""
    if not is_work_tree(path):
        if not git_available():
            raise GitError("git executable not found on PATH")
        raise GitError(f"not inside a git work tree: {path}")
    out = run_git(["rev-parse", "--git-path", "hooks"], path)
    hooks = Path(out.decode("utf-8", "surrogateescape").strip())
    if not hooks.is_absolute():
        hooks = Path(path).resolve() / hooks
    return hooks


def list_files(path: PathLike) -> List[str]:
    """Tracked files plus untracked files that are not ignored, relative to
    ``path``. Tracked files are listed even if they match .gitignore: they
    are committed, so they are exposed."""
    out = run_git(["ls-files", "-z", "--cached", "--others", "--exclude-standard"], path)
    names = (n.decode("utf-8", "surrogateescape") for n in out.split(b"\0") if n)
    return list(dict.fromkeys(names))  # merge conflicts list a path once per stage


def staged_diff(path: PathLike) -> str:
    """Unified diff (no context lines) of what is staged for the next commit."""
    out = run_git(
        [
            "-c",
            "core.quotePath=false",
            "diff",
            "--cached",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "--unified=0",
            "--diff-filter=ACMR",
            "--src-prefix=a/",
            "--dst-prefix=b/",
        ],
        path,
    )
    return out.decode("utf-8", "replace")


_HUNK_RE = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_C_ESCAPES = {"a": 7, "b": 8, "t": 9, "n": 10, "v": 11, "f": 12, "r": 13, '"': 34, "\\": 92}


def _unquote_path(name: str) -> str:
    """Undo git's C-style quoting of unusual file names."""
    if len(name) < 2 or not (name[0] == name[-1] == '"'):
        return name
    body, out, i = name[1:-1], bytearray(), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            nxt = body[i + 1]
            if nxt in _C_ESCAPES:
                out.append(_C_ESCAPES[nxt])
                i += 2
                continue
            if re.fullmatch(r"[0-3][0-7]{2}", body[i + 1 : i + 4]):
                out.append(int(body[i + 1 : i + 4], 8))
                i += 4
                continue
        out.extend(c.encode("utf-8", "surrogateescape"))
        i += 1
    return out.decode("utf-8", "replace")


def parse_unified_diff(diff: str) -> Dict[str, List[Tuple[int, str]]]:
    """Map each file in a unified diff to its added lines as (line_no, text).

    Line numbers refer to the new version of the file. Hunk lengths are used to
    tell diff headers from content, so an added line that itself starts with
    ``++`` cannot be mistaken for a ``+++`` file header.
    """
    files: Dict[str, List[Tuple[int, str]]] = {}
    current: List[Tuple[int, str]] = []
    in_file = False
    old_left = new_left = 0
    line_no = 0
    for raw in diff.split("\n"):
        line = raw[:-1] if raw.endswith("\r") else raw
        if old_left > 0 or new_left > 0:
            if line.startswith("+"):
                if in_file:
                    current.append((line_no, line[1:]))
                line_no += 1
                new_left -= 1
            elif line.startswith("-"):
                old_left -= 1
            elif line.startswith(" "):
                old_left -= 1
                new_left -= 1
                line_no += 1
            # "\ No newline at end of file" and anything else: skip
            continue
        if line.startswith("diff --git "):
            in_file = False
        elif line.startswith("+++ "):
            target = _unquote_path(line[4:].rstrip("\t"))
            if target == "/dev/null":
                in_file = False
            else:
                if target.startswith("b/"):
                    target = target[2:]
                current = files.setdefault(target, [])
                in_file = True
        else:
            hunk = _HUNK_RE.match(line)
            if hunk:
                old_left = int(hunk.group(1)) if hunk.group(1) is not None else 1
                line_no = int(hunk.group(2))
                new_left = int(hunk.group(3)) if hunk.group(3) is not None else 1
    return files
