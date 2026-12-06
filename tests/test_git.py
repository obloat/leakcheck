import fakes
import pytest
from helpers import git, requires_git, write

from leakcheck.errors import LeakcheckError
from leakcheck.git import parse_unified_diff
from leakcheck.scanner import ScanOptions, scan_staged

SAMPLE_DIFF = """\
diff --git a/app.py b/app.py
index 1111111..2222222 100644
--- a/app.py
+++ b/app.py
@@ -2,0 +3,2 @@ def main():
+    token = load()
+++ this added line starts with two plus signs
@@ -10 +12 @@
-    old = 1
+    new = 2
diff --git a/my file.txt b/my file.txt
new file mode 100644
--- /dev/null
+++ b/my file.txt\t
@@ -0,0 +1 @@
+hello
\\ No newline at end of file
diff --git "a/caf\\303\\251.txt" "b/caf\\303\\251.txt"
--- "a/caf\\303\\251.txt"
+++ "b/caf\\303\\251.txt"
@@ -1 +1 @@
--- removed line that starts with two minus signs
+added
"""


def test_parse_unified_diff():
    files = parse_unified_diff(SAMPLE_DIFF)
    assert files == {
        "app.py": [
            (3, "    token = load()"),
            (4, "++ this added line starts with two plus signs"),
            (12, "    new = 2"),
        ],
        "my file.txt": [(1, "hello")],
        "café.txt": [(1, "added")],
    }


def test_parse_unified_diff_handles_crlf():
    diff = "+++ b/a.txt\r\n@@ -0,0 +1,2 @@\r\n+one\r\n+two\r\n"
    assert parse_unified_diff(diff) == {"a.txt": [(1, "one"), (2, "two")]}


@requires_git
def test_staged_scan_reports_only_added_lines(repo):
    write(repo / "config.py", "DEBUG = True\n")
    git(repo, "add", "config.py")
    git(repo, "commit", "-q", "-m", "initial")

    write(repo / "config.py", f'DEBUG = True\nTOKEN = "{fakes.GITHUB_TOKEN}"\n')
    write(repo / "unstaged.py", f'KEY = "{fakes.STRIPE_KEY}"\n')  # not staged
    git(repo, "add", "config.py")

    result = scan_staged(repo)
    assert [(f.path, f.line, f.rule_id) for f in result.findings] == [
        ("config.py", 2, "github-token")
    ]


@requires_git
def test_staged_scan_uses_index_content_not_working_tree(repo):
    write(repo / "a.py", f'TOKEN = "{fakes.GITHUB_TOKEN}"\n')
    git(repo, "add", "a.py")
    write(repo / "a.py", "TOKEN = load_token()\n")  # fixed on disk, but not re-staged
    assert len(scan_staged(repo).findings) == 1


@requires_git
def test_staged_scan_works_before_first_commit_and_from_subdirectory(repo):
    write(repo / "pkg" / "settings.py", f'SECRET = "{fakes.AWS_ACCESS_KEY_ID}"\n')
    git(repo, "add", ".")
    result = scan_staged(repo / "pkg")
    assert [f.path for f in result.findings] == ["pkg/settings.py"]


@requires_git
def test_staged_scan_respects_leakcheckignore(repo):
    write(repo / ".leakcheckignore", "fixtures/\n")
    write(repo / "fixtures" / "fake.py", f'TOKEN = "{fakes.GITHUB_TOKEN}"\n')
    git(repo, "add", ".")
    assert scan_staged(repo).findings == []


@requires_git
def test_staged_scan_outside_repo_is_an_error(tmp_path, git_env):
    with pytest.raises(LeakcheckError):
        scan_staged(tmp_path, ScanOptions())
