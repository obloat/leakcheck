import pytest

from leakcheck.gitignore import IgnoreMatcher, parse_pattern


def matcher(*lines, base=""):
    m = IgnoreMatcher()
    m.add_patterns(base, lines)
    return m


@pytest.mark.parametrize(
    "patterns, path, is_dir, ignored",
    [
        # plain names match at any depth
        (["*.log"], "debug.log", False, True),
        (["*.log"], "logs/today/debug.log", False, True),
        (["*.log"], "debug.log.txt", False, False),
        ([".env"], "services/api/.env", False, True),
        # leading slash anchors to the base directory
        (["/build"], "build", True, True),
        (["/build"], "src/build", True, False),
        # a slash in the middle also anchors
        (["doc/frotz"], "doc/frotz", True, True),
        (["doc/frotz"], "a/doc/frotz", True, False),
        # trailing slash: directories only
        (["cache/"], "cache", True, True),
        (["cache/"], "cache", False, False),
        (["cache/"], "deep/cache", True, True),
        # wildcards do not cross directories
        (["src/*.py"], "src/app.py", False, True),
        (["src/*.py"], "src/pkg/app.py", False, False),
        (["file?.txt"], "file1.txt", False, True),
        (["file?.txt"], "file10.txt", False, False),
        (["[abc].txt"], "b.txt", False, True),
        (["[!abc].txt"], "b.txt", False, False),
        (["[!abc].txt"], "d.txt", False, True),
        # double star
        (["**/secrets"], "secrets", True, True),
        (["**/secrets"], "a/b/secrets", True, True),
        (["config/**"], "config/a/b.yml", False, True),
        (["a/**/b"], "a/b", False, True),
        (["a/**/b"], "a/x/y/b", False, True),
        # negation: last match wins
        (["*.env", "!example.env"], "example.env", False, False),
        (["*.env", "!example.env"], "prod.env", False, True),
        (["!keep.txt", "*.txt"], "keep.txt", False, True),
        # comments, blanks and escapes
        (["# comment", "", "  "], "# comment", False, False),
        (["\\#hash"], "#hash", False, True),
        (["\\!bang"], "!bang", False, True),
        (["trailing   "], "trailing", False, True),
    ],
)
def test_patterns(patterns, path, is_dir, ignored):
    assert matcher(*patterns).is_ignored(path, is_dir) is ignored


def test_files_inside_ignored_directory_cannot_be_reincluded():
    m = matcher("logs/", "!logs/keep.log")
    assert m.is_ignored("logs/keep.log")


def test_nested_files_override_parents():
    m = IgnoreMatcher()
    m.add_patterns("", ["*.secret"])
    m.add_patterns("public", ["!*.secret"])
    assert m.is_ignored("private/a.secret")
    assert not m.is_ignored("public/a.secret")


def test_patterns_are_relative_to_their_base():
    m = matcher("/local.cfg", base="app")
    assert m.is_ignored("app/local.cfg")
    assert not m.is_ignored("local.cfg")
    assert not m.is_ignored("app/sub/local.cfg")


def test_parse_pattern_ignores_blanks_and_comments():
    assert parse_pattern("") is None
    assert parse_pattern("# note") is None
    assert parse_pattern("/") is None
    assert parse_pattern("!x").negated
    assert parse_pattern("dir/").dir_only
