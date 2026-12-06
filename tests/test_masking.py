import fakes
import pytest

from leakcheck.masking import mask_secret
from leakcheck.scanner import scan_text


@pytest.mark.parametrize(
    "secret, expected",
    [
        ("abc", "***"),
        ("hunter2!xyz", "***********"),
        ("AKIAQ7RXQ7RXQ7RXQ7RX", "AKIA****************"),
        ("ghp_" + "aB3d" * 9, "ghp_" + "*" * 20 + "aB3d"),
    ],
)
def test_mask_secret(secret, expected):
    assert mask_secret(secret) == expected


def test_full_mask_hides_everything():
    assert mask_secret("correct-horse-battery", full=True) == "*" * 16
    assert mask_secret("hunter2", full=True) == "*" * 7


@pytest.mark.parametrize(
    "secret",
    [
        fakes.GITHUB_TOKEN,
        fakes.AWS_SECRET_ACCESS_KEY,
        fakes.DISCORD_BOT_TOKEN,
        fakes.STRIPE_KEY,
        fakes.ANTHROPIC_KEY,
        fakes.random_token(40, seed=11),
    ],
)
def test_findings_never_contain_the_raw_secret(secret):
    line = f'aws_secret_access_key = "{secret}"'
    found = scan_text(line, "app.py")
    assert found, "expected a finding"
    for f in found:
        assert secret not in f.masked
        assert secret not in f.context
        assert secret not in str(f.to_dict())


def test_password_is_fully_masked_in_context():
    (finding,) = scan_text('db_password = "hunter2!xyz"', "app.py")
    assert finding.context == 'db_password = "***********"'


def test_long_lines_are_trimmed_around_the_secret():
    line = "x" * 300 + f' token="{fakes.GITHUB_TOKEN}" ' + "y" * 300
    (finding,) = scan_text(line, "app.min.html")
    assert len(finding.context) <= 120
    assert "ghp_****" in finding.context
    assert finding.context.startswith("...") and finding.context.endswith("...")
