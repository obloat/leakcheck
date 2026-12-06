"""Finding secrets in files, folders and staged git changes."""

from __future__ import annotations

import bisect
import codecs
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple, Union

from . import git
from .entropy import DEFAULT_ENTROPY_THRESHOLD, find_high_entropy
from .errors import LeakcheckError
from .gitignore import IgnoreMatcher
from .masking import mask_secret
from .rules import (
    ENTROPY_CONTEXT_DESCRIPTION,
    ENTROPY_DESCRIPTION,
    ENTROPY_RULE_ID,
    RULES,
    Severity,
    file_extension,
    is_known_example,
)

#: Put this anywhere on a line (usually in a comment) to suppress findings on it.
IGNORE_MARKER_RE = re.compile(r"leakcheck:\s*(?:ignore|allow)", re.IGNORECASE)

#: Per-repository file with gitignore-style patterns of paths to skip.
IGNORE_FILE_NAME = ".leakcheckignore"

#: Never descended into when walking a folder.
DEFAULT_EXCLUDED_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        ".tox",
        ".nox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

#: Skipped without reading them.
BINARY_EXTENSIONS = frozenset(
    """
    png jpg jpeg gif bmp ico icns webp tif tiff psd ai heic avif pdf
    zip gz tgz bz2 xz zst 7z rar jar war ear aar apk ipa class dex
    exe dll so dylib o a lib obj pdb pyc pyo pyd whl egg
    woff woff2 ttf otf eot mp3 mp4 m4a m4v wav ogg flac aac avi mov mkv webm
    sqlite sqlite3 db bin iso dmg img msi deb rpm parquet npy npz pkl
    """.split()
)

#: Files full of legitimate hashes and encoded blobs: the entropy detector is
#: switched off for them (the pattern rules still run).
ENTROPY_SKIP_NAMES = frozenset(
    {
        "package-lock.json",
        "npm-shrinkwrap.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lock",
        "poetry.lock",
        "pipfile.lock",
        "pdm.lock",
        "uv.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
        "flake.lock",
        "packages.lock.json",
        "podfile.lock",
        "mix.lock",
        "pubspec.lock",
    }
)
ENTROPY_SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".svg", ".lock", ".crt", ".cer", ".pub")

_MAX_CONTEXT = 120
_PEM_BEGIN = "-----BEGIN "
_PEM_END = "-----END "


@dataclass
class ScanOptions:
    entropy: bool = True
    entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD
    respect_gitignore: bool = True
    use_git: bool = True
    excludes: Sequence[str] = ()
    max_file_size: int = 1_000_000
    min_severity: Severity = Severity.LOW


@dataclass(frozen=True)
class Finding:
    """One suspected secret. Holds only the *masked* secret."""

    path: str
    line: int
    column: int
    rule_id: str
    description: str
    severity: Severity
    masked: str
    context: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "column": self.column,
            "rule": self.rule_id,
            "description": self.description,
            "severity": self.severity.label,
            "masked_secret": self.masked,
            "context": self.context,
        }


@dataclass
class ScanResult:
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda f: (f.path, f.line, f.column, -f.severity))

    def counts(self) -> Dict[str, int]:
        counts = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[f.severity.label] += 1
        return counts


# --------------------------------------------------------------------------
# Line scanning
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class _Hit:
    start: int
    end: int
    rule_id: str
    description: str
    severity: Severity
    masked: str


class _Spans:
    """Non-overlapping secret spans on one line, kept sorted by start, so
    overlap checks stay fast even on huge minified lines."""

    def __init__(self) -> None:
        self.starts: List[int] = []
        self.ends: List[int] = []

    def overlaps(self, start: int, end: int) -> bool:
        i = bisect.bisect_left(self.starts, start)
        if i > 0 and self.ends[i - 1] > start:
            return True
        return i < len(self.starts) and self.starts[i] < end

    def add(self, start: int, end: int) -> None:
        i = bisect.bisect_left(self.starts, start)
        self.starts.insert(i, start)
        self.ends.insert(i, end)


def _scan_line(line: str, path: str, options: ScanOptions, entropy: bool) -> List[_Hit]:
    lowered = line.lower()
    hits: List[_Hit] = []
    spans = _Spans()
    for rule in RULES:
        if rule.keywords and not any(k in lowered for k in rule.keywords):
            continue
        for match in rule.pattern.finditer(line):
            span = rule.secret_span(match)
            if span is None:
                continue
            start, end = span
            secret = line[start:end]
            if is_known_example(secret):
                continue
            if rule.validator is not None and not rule.validator(secret, match, path):
                continue
            if spans.overlaps(start, end):
                continue
            spans.add(start, end)
            masked = secret if rule.reveal else mask_secret(secret, full=rule.full_mask)
            hits.append(_Hit(start, end, rule.id, rule.description, rule.severity, masked))
    if entropy:
        for eh in find_high_entropy(line, options.entropy_threshold):
            if is_known_example(eh.value) or spans.overlaps(eh.start, eh.end):
                continue
            spans.add(eh.start, eh.end)
            if eh.has_context:
                severity, description = Severity.MEDIUM, ENTROPY_CONTEXT_DESCRIPTION
            else:
                severity, description = Severity.LOW, ENTROPY_DESCRIPTION
            hits.append(
                _Hit(
                    eh.start, eh.end, ENTROPY_RULE_ID, description, severity, mask_secret(eh.value)
                )
            )
    return hits


def _render_context(line: str, hits: List[_Hit]) -> str:
    """The line with every detected secret masked, trimmed to a sane width."""
    pieces: List[str] = []
    pos = 0
    first: Optional[int] = None
    for hit in sorted(hits, key=lambda h: h.start):
        pieces.append(line[pos : hit.start])
        if first is None:
            first = sum(map(len, pieces))
        pieces.append(hit.masked)
        pos = hit.end
    pieces.append(line[pos:])
    text = "".join(pieces).replace("\t", " ")
    stripped = text.lstrip()
    first = max(0, (first or 0) - (len(text) - len(stripped)))
    text = stripped.rstrip()
    if len(text) <= _MAX_CONTEXT:
        return text
    start = max(0, min(first - 30, len(text) - _MAX_CONTEXT))
    snippet = text[start : start + _MAX_CONTEXT]
    if start > 0:
        snippet = "..." + snippet[3:]
    if start + _MAX_CONTEXT < len(text):
        snippet = snippet[:-3] + "..."
    return snippet


def _entropy_applies(path: str) -> bool:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name not in ENTROPY_SKIP_NAMES and not name.endswith(ENTROPY_SKIP_SUFFIXES)


def scan_lines(
    lines: Iterable[Tuple[int, str]], path: str, options: Optional[ScanOptions] = None
) -> List[Finding]:
    """Scan ``(line_number, text)`` pairs that belong to the file ``path``."""
    options = options or ScanOptions()
    entropy = options.entropy and _entropy_applies(path)
    findings: List[Finding] = []
    in_pem_block = False
    for line_no, line in lines:
        # Bodies of PEM blocks (certificates, keys) are base64 noise for the
        # entropy detector; the private-key rule already flags the header.
        if _PEM_BEGIN in line:
            in_pem_block = _PEM_END not in line
        elif in_pem_block and _PEM_END in line:
            in_pem_block = False
            continue
        if not line.strip() or IGNORE_MARKER_RE.search(line):
            continue
        hits = _scan_line(line, path, options, entropy and not in_pem_block)
        if not hits:
            continue
        context = _render_context(line, hits)
        for hit in sorted(hits, key=lambda h: h.start):
            if hit.severity < options.min_severity:
                continue
            findings.append(
                Finding(
                    path=path,
                    line=line_no,
                    column=hit.start + 1,
                    rule_id=hit.rule_id,
                    description=hit.description,
                    severity=hit.severity,
                    masked=hit.masked,
                    context=context,
                )
            )
    return findings


def split_lines(text: str) -> List[str]:
    # Not str.splitlines(): that also splits on form feeds and Unicode line
    # separators, which would make line numbers disagree with editors and git.
    return [line[:-1] if line.endswith("\r") else line for line in text.split("\n")]


def scan_text(
    text: str, path: str = "<text>", options: Optional[ScanOptions] = None
) -> List[Finding]:
    return scan_lines(enumerate(split_lines(text), start=1), path, options)


# --------------------------------------------------------------------------
# Files and folders
# --------------------------------------------------------------------------


def read_text_file(path: Path, max_size: int) -> Optional[str]:
    """Return the file's text, or None if it is too big, binary or unreadable."""
    try:
        if path.stat().st_size > max_size:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8-sig", "replace")


def _join(base: str, name: str) -> str:
    return f"{base}/{name}" if base else name


def _walk(root: Path, respect_gitignore: bool) -> Iterator[Tuple[Path, str]]:
    """Walk ``root`` applying .gitignore files ourselves (no git needed)."""
    matcher = IgnoreMatcher()
    if respect_gitignore:
        info_exclude = root / ".git" / "info" / "exclude"
        if info_exclude.is_file():
            matcher.add_file("", info_exclude)
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        if respect_gitignore and (current / ".gitignore").is_file():
            matcher.add_file(rel_dir, current / ".gitignore")
        kept = []
        for name in sorted(dirnames):
            if name in DEFAULT_EXCLUDED_DIRS:
                continue
            if respect_gitignore and matcher.match(_join(rel_dir, name), is_dir=True):
                continue
            kept.append(name)
        dirnames[:] = kept  # prune: os.walk will not descend into the rest
        for name in sorted(filenames):
            full = current / name
            rel = _join(rel_dir, name)
            if full.is_symlink():
                continue
            if respect_gitignore and matcher.match(rel, is_dir=False):
                continue
            yield full, rel


def iter_files(root: Path, options: ScanOptions) -> Iterator[Tuple[Path, str]]:
    """Yield ``(absolute_path, path_relative_to_root)`` for files to scan."""
    if options.respect_gitignore and options.use_git and git.is_work_tree(root):
        for rel in git.list_files(root):
            full = root / rel
            if full.is_symlink() or not full.is_file():
                continue  # submodules, deleted files, symlinks
            yield full, rel
        return
    yield from _walk(root, options.respect_gitignore)


class _PathFilter:
    """``--exclude`` patterns plus ``.leakcheckignore`` files."""

    def __init__(self) -> None:
        self._entries: List[Tuple[IgnoreMatcher, str]] = []

    def add(self, matcher: IgnoreMatcher, prefix: str = "") -> None:
        if matcher:
            self._entries.append((matcher, prefix))

    def excluded(self, rel: str) -> bool:
        return any(m.is_ignored(_join(prefix, rel)) for m, prefix in self._entries)


def _build_filter(root: Path, options: ScanOptions) -> _PathFilter:
    """Filter for paths relative to ``root``. Reads ``root/.leakcheckignore``
    and, when ``root`` is inside a git repo, the one at the repo's top level."""
    path_filter = _PathFilter()
    matcher = IgnoreMatcher()
    matcher.add_patterns("", options.excludes)
    if (root / IGNORE_FILE_NAME).is_file():
        matcher.add_file("", root / IGNORE_FILE_NAME)
    path_filter.add(matcher)
    if options.use_git and git.is_work_tree(root):
        try:
            top = git.toplevel(root).resolve()
            prefix = root.resolve().relative_to(top).as_posix()
        except (git.GitError, ValueError):
            return path_filter
        if prefix not in ("", ".") and (top / IGNORE_FILE_NAME).is_file():
            top_matcher = IgnoreMatcher()
            top_matcher.add_file("", top / IGNORE_FILE_NAME)
            path_filter.add(top_matcher, prefix)
    return path_filter


def _display_path(base: str, rel: str) -> str:
    if base in ("", "."):
        return rel
    return os.path.normpath(os.path.join(base, rel)).replace("\\", "/")


def _scan_file(full: Path, shown: str, options: ScanOptions, result: ScanResult) -> None:
    if file_extension(shown) in BINARY_EXTENSIONS:
        result.files_skipped += 1
        return
    text = read_text_file(full, options.max_file_size)
    if text is None:
        result.files_skipped += 1
        return
    result.files_scanned += 1
    result.findings.extend(scan_text(text, shown, options))


def scan_paths(
    paths: Sequence[Union[str, Path]], options: Optional[ScanOptions] = None
) -> ScanResult:
    """Scan files and folders.

    Folders are walked, skipping what .gitignore, ``.leakcheckignore`` and
    ``--exclude`` say to skip. Files named explicitly are always read (only
    ``.leakcheckignore``/``--exclude`` apply to them), which suits tools like
    pre-commit that pass a list of staged files.
    """
    options = options or ScanOptions()
    result = ScanResult()
    cwd = Path.cwd()
    cwd_filter: Optional[_PathFilter] = None
    for raw in paths:
        raw_str = str(raw)
        path = Path(raw)
        if not path.exists():
            raise LeakcheckError(f"no such file or directory: {raw_str}")
        if path.is_file():
            try:
                rel = path.resolve().relative_to(cwd.resolve()).as_posix()
            except ValueError:
                rel = None
            if rel is not None:
                if cwd_filter is None:
                    cwd_filter = _build_filter(cwd, options)
                if cwd_filter.excluded(rel):
                    continue
            _scan_file(path, raw_str.replace("\\", "/"), options, result)
            continue
        root = path.resolve()
        path_filter = _build_filter(root, options)
        for full, rel in iter_files(root, options):
            if path_filter.excluded(rel):
                continue
            _scan_file(full, _display_path(raw_str, rel), options, result)
    return result


def scan_staged(repo: Union[str, Path] = ".", options: Optional[ScanOptions] = None) -> ScanResult:
    """Scan only the lines added in changes staged for commit."""
    options = options or ScanOptions()
    start = Path(repo)
    if not start.is_dir():
        raise LeakcheckError(f"not a directory: {repo}")
    if not git.is_work_tree(start):
        if not git.git_available():
            raise LeakcheckError("--staged needs git, but git was not found on PATH")
        raise LeakcheckError(f"not inside a git work tree: {repo}")
    top = git.toplevel(start)
    added = git.parse_unified_diff(git.staged_diff(top))
    path_filter = _build_filter(top, options)
    result = ScanResult()
    for rel, lines in added.items():
        if path_filter.excluded(rel) or file_extension(rel) in BINARY_EXTENSIONS:
            continue
        if not lines:
            continue
        result.files_scanned += 1
        result.findings.extend(scan_lines(lines, rel, options))
    return result
