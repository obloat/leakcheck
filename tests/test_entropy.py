import fakes
import pytest

from leakcheck.entropy import find_high_entropy, shannon_entropy, word_fraction
from leakcheck.rules import Severity
from leakcheck.scanner import ScanOptions, scan_text


def entropy_findings(text, path="app.py", **options):
    return [f for f in scan_text(text, path, ScanOptions(**options)) if f.rule_id == "high-entropy"]


@pytest.mark.parametrize(
    "value, expected",
    [("", 0.0), ("aaaa", 0.0), ("ab", 1.0), ("abcd", 2.0), ("aabb", 1.0)],
)
def test_shannon_entropy(value, expected):
    assert shannon_entropy(value) == pytest.approx(expected)


def test_word_fraction():
    assert word_fraction("HttpRequestHandler") > 0.8
    assert word_fraction("a1B2c3D4") == 0.0


def test_random_token_without_context_is_low():
    token = fakes.random_token(40, seed=1)
    (finding,) = entropy_findings(f'value = "{token}"')
    assert finding.severity is Severity.LOW
    assert finding.description == "High-entropy string"


def test_random_token_with_context_is_medium():
    token = fakes.random_token(24, seed=2)
    (finding,) = entropy_findings(f'client.auth("{token}")')
    assert finding.severity is Severity.MEDIUM


def test_hex_needs_context():
    digest = "3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a39"
    assert entropy_findings(f'commit = "{digest}"') == []
    # A *_hash key is not a generic-secret match, but the line has context.
    (finding,) = entropy_findings(f'secret_hash = "{digest}"')
    assert finding.severity is Severity.MEDIUM


@pytest.mark.parametrize(
    "line",
    [
        'cls = "AbstractSingletonProxyFactoryBean2Impl"',
        'path = "src/components/Button2Group/index.tsx"',
        'name = "Windows10SDK_DesktopApplications_x64"',
        'method = "getUserAccountSettingsByIdAndType2"',
        'id = "123e4567-e89b-12d3-a456-426614174000"',
        "key = API_KEY_HEADER_NAME_V2",
    ],
)
def test_identifiers_and_ids_are_not_flagged(line):
    assert entropy_findings(line) == []


def test_encoded_blobs_are_not_flagged():
    blob = fakes.random_token(64, seed=4)
    assert entropy_findings(f'"integrity": "sha512-{blob}=="') == []
    assert entropy_findings(f'src="data:image/png;base64,{blob}"') == []
    assert entropy_findings(f"ssh-ed25519 AAAAC3{blob} user@host") == []


def test_lockfiles_are_skipped():
    token = fakes.random_token(40, seed=5)
    line = f'"resolved": "https://registry.example.com/pkg-{token}.tgz"'
    assert entropy_findings(line, path="package-lock.json") == []
    assert entropy_findings(line, path="frontend/app.js") != []


def test_can_be_disabled_or_tuned():
    token = fakes.random_token(40, seed=6)
    line = f'value = "{token}"'
    assert entropy_findings(line, entropy=False) == []
    assert entropy_findings(line, entropy_threshold=6.0) == []


def test_find_high_entropy_reports_span():
    token = fakes.random_token(48, seed=7)
    line = f"x = '{token}'"
    (hit,) = find_high_entropy(line)
    assert line[hit.start : hit.end] == token
    assert hit.entropy > 4.0
