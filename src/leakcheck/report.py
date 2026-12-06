"""Rendering scan results as text or JSON."""

from __future__ import annotations

import json
import os
import re
from itertools import groupby
from typing import IO, List

from . import __version__
from .rules import Severity, rule_catalog
from .scanner import ScanResult

_SEVERITY_SGR = {
    Severity.CRITICAL: "1;31",
    Severity.HIGH: "31",
    Severity.MEDIUM: "33",
    Severity.LOW: "36",
}

# Control characters (which could inject terminal escape sequences from a
# scanned file) and bidirectional overrides ("Trojan Source").
_UNSAFE_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f‪-‮⁦-⁩]")


def sanitize(text: str) -> str:
    return _UNSAFE_RE.sub("?", text)


def _enable_windows_ansi() -> bool:
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))  # VT processing
    except Exception:
        return False


def use_color(stream: IO[str], disabled: bool = False) -> bool:
    """Decide whether to emit ANSI colors (honours NO_COLOR and FORCE_COLOR)."""
    if disabled or os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    if not (hasattr(stream, "isatty") and stream.isatty()):
        return False
    return os.name != "nt" or _enable_windows_ansi()


class _Style:
    def __init__(self, enabled: bool):
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def severity(self, severity: Severity, text: str) -> str:
        return self._wrap(_SEVERITY_SGR[severity], text)


def _plural(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def summary_line(result: ScanResult) -> str:
    scanned = _plural(result.files_scanned, "file")
    if not result.findings:
        return f"No secrets found ({scanned} scanned)."
    files = len({f.path for f in result.findings})
    breakdown = ", ".join(f"{n} {label}" for label, n in result.counts().items() if n)
    return (
        f"Found {_plural(len(result.findings), 'potential secret')} in "
        f"{_plural(files, 'file')}: {breakdown} ({scanned} scanned)."
    )


def render_text(result: ScanResult, color: bool = False) -> str:
    style = _Style(color)
    out: List[str] = []
    findings = result.sorted_findings()
    for path, group in groupby(findings, key=lambda f: f.path):
        items = list(group)
        out.append(style.bold(sanitize(path)))
        loc_width = max(len(f"{f.line}:{f.column}") for f in items)
        indent = " " * (2 + loc_width + 2 + 8 + 2)
        for f in items:
            loc = f"{f.line}:{f.column}".ljust(loc_width)
            sev = style.severity(f.severity, f.severity.name.ljust(8))
            out.append(f"  {loc}  {sev}  {f.description} {style.dim('[' + f.rule_id + ']')}")
            out.append(indent + style.dim(sanitize(f.context)))
        out.append("")
    summary = summary_line(result)
    if result.findings:
        worst = max(f.severity for f in result.findings)
        out.append(style.severity(worst, summary))
    else:
        out.append(style.green(summary))
    return "\n".join(out)


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "leakcheck",
        "version": __version__,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "summary": result.counts(),
        "findings": [f.to_dict() for f in result.sorted_findings()],
    }
    return json.dumps(payload, indent=2)


def render_rules() -> str:
    rows = rule_catalog()
    id_width = max(len(r[0]) for r in rows)
    sev_width = max(len(r[1]) for r in rows)
    lines = [f"{'RULE'.ljust(id_width)}  {'SEVERITY'.ljust(sev_width)}  DESCRIPTION"]
    lines += [f"{rid.ljust(id_width)}  {sev.ljust(sev_width)}  {desc}" for rid, sev, desc in rows]
    return "\n".join(lines)
