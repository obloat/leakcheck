"""A small, dependency-free implementation of gitignore matching.

Used when scanning a folder that is not a git work tree (or when git is not
installed), and for ``.leakcheckignore`` / ``--exclude`` patterns, which use
the same syntax. Inside a git work tree leakcheck asks git itself which files
are ignored, which also honours global excludes.

Supported: comments, blank lines, ``!`` negation, trailing ``/`` (directories
only), patterns anchored by a ``/``, ``*``, ``?``, ``[...]`` classes, ``**``,
backslash escapes, and nested ``.gitignore`` files where deeper files take
precedence. Matching is case-sensitive, like git on Linux.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Union


class IgnorePattern:
    __slots__ = ("pattern", "regex", "negated", "dir_only")

    def __init__(self, pattern: str, regex: re.Pattern[str], negated: bool, dir_only: bool):
        self.pattern = pattern
        self.regex = regex
        self.negated = negated
        self.dir_only = dir_only

    def matches(self, rel_path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        return self.regex.fullmatch(rel_path) is not None

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"IgnorePattern({self.pattern!r})"


def _translate(pattern: str) -> str:
    """Translate a gitignore glob (without anchoring slash) into a regex."""
    out: List[str] = []
    i, n = 0, len(pattern)
    while i < n:
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**", i):
                at_segment_start = i == 0 or pattern[i - 1] == "/"
                after = i + 2
                if at_segment_start and after == n:
                    out.append(".*")  # trailing "/**": everything inside
                    i = after
                    continue
                if at_segment_start and pattern[after] == "/":
                    out.append("(?:.*/)?")  # "**/": zero or more directories
                    i = after + 1
                    continue
                while i < n and pattern[i] == "*":  # "a**b" behaves like "a*b"
                    i += 1
                out.append("[^/]*")
                continue
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:  # no closing bracket: literal "["
                out.append(re.escape(c))
                i += 1
                continue
            body = pattern[i + 1 : j]
            negate = body[:1] in ("!", "^")
            if negate:
                body = body[1:]
            body = body.replace("\\", "\\\\").replace("[", "\\[")
            out.append(f"[{'^/' if negate else ''}{body}]")
            i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(pattern[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def parse_pattern(line: str) -> Optional[IgnorePattern]:
    """Parse one line of a gitignore file. Returns None for blanks/comments."""
    line = line.rstrip("\r\n")
    if not line or line.startswith("#"):
        return None
    # Trailing spaces are ignored unless escaped with a backslash.
    stripped = line.rstrip(" ")
    if stripped.endswith("\\") and len(stripped) < len(line):
        stripped += " "
    line = stripped
    raw = line
    negated = False
    if line.startswith("!"):
        negated = True
        line = line[1:]
    elif line.startswith(("\\!", "\\#")):
        line = line[1:]
    dir_only = line.endswith("/")
    line = line.rstrip("/")
    if not line:
        return None
    anchored = "/" in line
    line = line.lstrip("/")
    regex = _translate(line)
    if not anchored:
        regex = "(?:.*/)?" + regex
    return IgnorePattern(raw, re.compile(regex, re.DOTALL), negated, dir_only)


class IgnoreMatcher:
    """A set of gitignore patterns, each attached to the directory it applies to.

    Paths are POSIX-style and relative to the matcher's root.
    """

    def __init__(self) -> None:
        self._rules: Dict[str, List[IgnorePattern]] = {}
        self._order: List[str] = []

    def __bool__(self) -> bool:
        return bool(self._rules)

    def add_patterns(self, base: str, lines: Iterable[str]) -> None:
        """Add patterns that apply below directory ``base`` ("" = root)."""
        patterns = [p for p in map(parse_pattern, lines) if p is not None]
        if not patterns:
            return
        base = base.strip("/")
        if base not in self._rules:
            self._rules[base] = []
            # Shallow directories first, so deeper files override them.
            self._order = sorted([*self._order, base], key=lambda b: (b.count("/") + bool(b), b))
        self._rules[base].extend(patterns)

    def add_file(self, base: str, path: Union[str, Path]) -> None:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError:
            return
        self.add_patterns(base, text.splitlines())

    def match(self, rel_path: str, is_dir: bool = False) -> bool:
        """Whether ``rel_path`` itself is ignored. Parent directories are not
        checked; see :meth:`is_ignored` for that."""
        ignored = False
        for base in self._order:
            if base:
                if not rel_path.startswith(base + "/"):
                    continue
                sub = rel_path[len(base) + 1 :]
            else:
                sub = rel_path
            for pattern in self._rules[base]:
                if pattern.matches(sub, is_dir):
                    ignored = not pattern.negated
        return ignored

    def is_ignored(self, rel_path: str, is_dir: bool = False) -> bool:
        """Whether ``rel_path`` is ignored, either itself or because one of its
        parent directories is (a file inside an ignored directory cannot be
        re-included, as in git)."""
        parts = rel_path.strip("/").split("/")
        for i in range(1, len(parts)):
            if self.match("/".join(parts[:i]), is_dir=True):
                return True
        return self.match("/".join(parts), is_dir)
