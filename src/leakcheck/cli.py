"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import sys
from typing import List, Optional, Sequence

from . import __version__
from .entropy import DEFAULT_ENTROPY_THRESHOLD
from .errors import LeakcheckError
from .hook import install_hook, uninstall_hook
from .report import render_json, render_rules, render_text, use_color
from .rules import Severity
from .scanner import ScanOptions, scan_paths, scan_staged

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2

_EPILOG = """\
examples:
  leakcheck                         scan the current folder (or repo)
  leakcheck src config.yml          scan specific folders and files
  leakcheck --min-severity high     only report high and critical findings
  leakcheck --format json > out.json
  leakcheck --install-hook          block commits that contain secrets
  leakcheck --staged                scan what is staged for commit

suppress a false positive by adding "leakcheck:ignore" to the line, or list
paths in a .leakcheckignore file (gitignore syntax).

exit status: 0 = no findings, 1 = findings, 2 = error
"""

_BLOCKED_MESSAGE = """\
leakcheck: commit blocked because the staged changes contain possible secrets.
  - Remove the secret, rotate it if it was ever pushed, and stage the fix.
  - False positive? Add "leakcheck:ignore" to the line, or add the path to .leakcheckignore.
  - To skip the check for this one commit (not recommended): git commit --no-verify"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="leakcheck",
        description="Find accidentally exposed secrets (API keys, tokens, passwords, "
        "private keys) in a folder or git repository.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="PATH",
        help="files or folders to scan (default: current folder)",
    )

    actions = parser.add_argument_group("actions (default: scan PATHs)")
    mode = actions.add_mutually_exclusive_group()
    mode.add_argument(
        "--staged",
        action="store_true",
        help="scan only lines added in changes staged for commit (used by the hook)",
    )
    mode.add_argument(
        "--install-hook",
        action="store_true",
        help="install a git pre-commit hook in the repo at PATH that blocks commits with secrets",
    )
    mode.add_argument(
        "--uninstall-hook",
        action="store_true",
        help="remove the pre-commit hook installed by --install-hook",
    )
    mode.add_argument("--list-rules", action="store_true", help="list detection rules and exit")
    actions.add_argument(
        "--force",
        action="store_true",
        help="with --install-hook: replace an existing pre-commit hook (it is backed up and "
        "chained, so it still runs)",
    )

    scan = parser.add_argument_group("scan options")
    scan.add_argument(
        "-f", "--format", choices=("text", "json"), default="text", help="output format"
    )
    scan.add_argument(
        "-s",
        "--min-severity",
        choices=[s.label for s in Severity],
        default="low",
        help="only report findings at or above this severity (default: low)",
    )
    scan.add_argument(
        "-e",
        "--exclude",
        action="append",
        default=[],
        metavar="PATTERN",
        help="skip paths matching this gitignore-style pattern (repeatable)",
    )
    scan.add_argument(
        "--no-gitignore",
        action="store_true",
        help="also scan files that .gitignore excludes",
    )
    scan.add_argument(
        "--no-entropy",
        action="store_true",
        help="disable the generic high-entropy string detector",
    )
    scan.add_argument(
        "--entropy-threshold",
        type=float,
        default=DEFAULT_ENTROPY_THRESHOLD,
        metavar="BITS",
        help=f"minimum entropy for context-free random strings (default: {DEFAULT_ENTROPY_THRESHOLD})",
    )
    scan.add_argument(
        "--max-file-size",
        type=int,
        default=1_000_000,
        metavar="BYTES",
        help="skip files larger than this (default: 1000000)",
    )
    scan.add_argument("--no-color", action="store_true", help="disable colored output")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _configure_streams() -> None:
    # Never crash on an unencodable file name or line on a legacy console.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors="replace")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    paths: List[str] = args.paths or ["."]

    if args.force and not args.install_hook:
        parser.error("--force can only be used with --install-hook")
    if (args.install_hook or args.uninstall_hook or args.staged) and len(paths) > 1:
        parser.error("this action takes at most one PATH (the repository)")
    if args.entropy_threshold <= 0:
        parser.error("--entropy-threshold must be positive")
    if args.max_file_size <= 0:
        parser.error("--max-file-size must be positive")

    _configure_streams()
    try:
        if args.list_rules:
            print(render_rules())
            return EXIT_CLEAN
        if args.install_hook:
            hook, backup = install_hook(paths[0], force=args.force)
            print(f"leakcheck: installed pre-commit hook at {hook}")
            if backup is not None:
                print(f"leakcheck: previous hook saved as {backup} and will still run")
            return EXIT_CLEAN
        if args.uninstall_hook:
            hook, restored = uninstall_hook(paths[0])
            print(f"leakcheck: removed pre-commit hook at {hook}")
            if restored:
                print("leakcheck: restored the hook that was there before")
            return EXIT_CLEAN

        options = ScanOptions(
            entropy=not args.no_entropy,
            entropy_threshold=args.entropy_threshold,
            respect_gitignore=not args.no_gitignore,
            excludes=tuple(args.exclude),
            max_file_size=args.max_file_size,
            min_severity=Severity.parse(args.min_severity),
        )
        result = scan_staged(paths[0], options) if args.staged else scan_paths(paths, options)
    except LeakcheckError as exc:
        print(f"leakcheck: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("leakcheck: interrupted", file=sys.stderr)
        return 130

    if args.format == "json":
        print(render_json(result))
    else:
        # Flush so the report comes before the stderr message when both go
        # to the same pipe (as they do when git runs the hook).
        print(render_text(result, color=use_color(sys.stdout, disabled=args.no_color)), flush=True)
        if args.staged and result.findings:
            print("\n" + _BLOCKED_MESSAGE, file=sys.stderr)
    return EXIT_FINDINGS if result.findings else EXIT_CLEAN
