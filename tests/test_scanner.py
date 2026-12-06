import fakes
import pytest
from helpers import git, requires_git, write

from leakcheck.errors import LeakcheckError
from leakcheck.scanner import ScanOptions, scan_paths

SECRET_LINE = f'TOKEN = "{fakes.GITHUB_TOKEN}"\n'


def scanned(root, **options):
    """Paths with findings, scanning ``root`` without asking git."""
    options.setdefault("use_git", False)
    result = scan_paths([root], ScanOptions(**options))
    return sorted({f.path for f in result.findings}), result


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    write(root / "app.py", SECRET_LINE)
    write(root / ".env", SECRET_LINE)
    write(root / "logs" / "debug.log", SECRET_LINE)
    write(root / "keep" / "important.log", SECRET_LINE)
    write(root / "keep" / ".gitignore", "!important.log\n")
    write(root / ".gitignore", ".env\n*.log\n")
    return root


def test_respects_gitignore_without_git(project):
    paths, _ = scanned(project)
    assert paths == [
        project.as_posix() + "/app.py",
        project.as_posix() + "/keep/important.log",
    ]


def test_no_gitignore_scans_everything(project):
    paths, _ = scanned(project, respect_gitignore=False)
    assert len(paths) == 4


def test_paths_are_shown_relative_to_the_argument(project, monkeypatch):
    monkeypatch.chdir(project)
    result = scan_paths(["."], ScanOptions(use_git=False))
    assert sorted({f.path for f in result.findings}) == ["app.py", "keep/important.log"]
    result = scan_paths(["keep"], ScanOptions(use_git=False))
    assert {f.path for f in result.findings} == {"keep/important.log"}


def test_default_excluded_dirs(tmp_path):
    write(tmp_path / "node_modules" / "pkg" / "index.js", SECRET_LINE)
    write(tmp_path / ".venv" / "lib" / "x.py", SECRET_LINE)
    paths, _ = scanned(tmp_path, respect_gitignore=False)
    assert paths == []


def test_binary_and_large_files_are_skipped(tmp_path):
    (tmp_path / "blob.dat").write_bytes(b"\x00\x01" + SECRET_LINE.encode())
    (tmp_path / "image.png").write_bytes(SECRET_LINE.encode())
    write(tmp_path / "big.txt", SECRET_LINE + "x" * 2000)
    paths, result = scanned(tmp_path, max_file_size=1000)
    assert paths == []
    assert result.files_skipped == 3
    assert result.files_scanned == 0


def test_utf16_files_are_decoded(tmp_path):
    (tmp_path / "creds.txt").write_bytes(SECRET_LINE.encode("utf-16"))
    paths, _ = scanned(tmp_path)
    assert len(paths) == 1


def test_leakcheckignore_and_exclude(tmp_path):
    write(tmp_path / "src" / "app.py", SECRET_LINE)
    write(tmp_path / "tests" / "fixtures" / "fake.py", SECRET_LINE)
    write(tmp_path / "docs" / "example.md", SECRET_LINE)
    write(tmp_path / ".leakcheckignore", "# fixtures hold fake keys\ntests/\n")
    paths, _ = scanned(tmp_path, excludes=["*.md"])
    assert [p.rsplit("/", 2)[-2:] for p in paths] == [["src", "app.py"]]


def test_explicit_file_is_scanned_even_if_gitignored(project):
    result = scan_paths([project / ".env"], ScanOptions(use_git=False))
    assert len(result.findings) == 1


def test_missing_path_is_an_error(tmp_path):
    with pytest.raises(LeakcheckError):
        scan_paths([tmp_path / "nope"])


def test_findings_have_line_numbers(tmp_path):
    write(tmp_path / "settings.py", f'DEBUG = True\n\nAPI = "{fakes.STRIPE_KEY}"\n')
    _, result = scanned(tmp_path)
    (finding,) = result.findings
    assert (finding.line, finding.column, finding.rule_id) == (3, 8, "stripe-secret-key")


@requires_git
def test_git_mode_uses_git_ignore_rules(repo):
    write(repo / ".gitignore", ".env\nignored-but-tracked.txt\n")
    write(repo / ".env", SECRET_LINE)
    write(repo / "app.py", SECRET_LINE)
    write(repo / "ignored-but-tracked.txt", SECRET_LINE)
    # A tracked file stays exposed even if it is later added to .gitignore.
    git(repo, "add", "-f", "ignored-but-tracked.txt")
    write(repo / ".git" / "info" / "exclude", "app.py\n")
    git(repo, "add", "app.py", "-f")

    result = scan_paths([repo], ScanOptions())
    names = sorted(f.path.rsplit("/", 1)[-1] for f in result.findings)
    assert names == ["app.py", "ignored-but-tracked.txt"]


@requires_git
def test_git_mode_reads_leakcheckignore_from_repo_root(repo, monkeypatch):
    write(repo / ".leakcheckignore", "pkg/fixtures/\n")
    write(repo / "pkg" / "fixtures" / "fake.py", SECRET_LINE)
    write(repo / "pkg" / "real.py", SECRET_LINE)
    monkeypatch.chdir(repo / "pkg")
    result = scan_paths(["."], ScanOptions())
    assert [f.path for f in result.findings] == ["real.py"]
