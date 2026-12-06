import fakes
import pytest

from leakcheck.rules import RULES, Severity, key_parts, looks_like_placeholder, rule_catalog
from leakcheck.scanner import ScanOptions, scan_text


def findings(text, path="app.py", **options):
    return scan_text(text, path, ScanOptions(**options))


def rule_ids(text, path="app.py", **options):
    return [f.rule_id for f in findings(text, path, **options)]


@pytest.mark.parametrize(
    "line, path, rule",
    [
        (fakes.PRIVATE_KEY_HEADER, "id_rsa", "private-key"),
        (f"AWS_ACCESS_KEY_ID={fakes.AWS_ACCESS_KEY_ID}", ".env", "aws-access-key-id"),
        (
            f'aws_secret_access_key = "{fakes.AWS_SECRET_ACCESS_KEY}"',
            "app.py",
            "aws-secret-access-key",
        ),
        (
            f"aws_secret_access_key: {fakes.AWS_SECRET_ACCESS_KEY}",
            "creds.yml",
            "aws-secret-access-key",
        ),
        (f'gh = Github("{fakes.GITHUB_TOKEN}")', "app.py", "github-token"),
        (f"token: {fakes.GITHUB_FINE_GRAINED}", "ci.yml", "github-fine-grained-pat"),
        (f'client.run("{fakes.DISCORD_BOT_TOKEN}")', "bot.py", "discord-bot-token"),
        (f'HOOK = "{fakes.DISCORD_WEBHOOK}"', "notify.py", "discord-webhook-url"),
        (f'slack = WebClient("{fakes.SLACK_TOKEN}")', "app.py", "slack-token"),
        (f'url = "{fakes.SLACK_WEBHOOK}"', "app.py", "slack-webhook-url"),
        (f'stripe.api_key = "{fakes.STRIPE_KEY}"', "billing.py", "stripe-secret-key"),
        (f'const maps = "{fakes.GOOGLE_API_KEY}";', "maps.js", "google-api-key"),
        (f'OpenAI(api_key="{fakes.OPENAI_KEY}")', "llm.py", "openai-api-key"),
        (f'Anthropic(api_key="{fakes.ANTHROPIC_KEY}")', "llm.py", "anthropic-api-key"),
        (f"//registry.npmjs.org/:_authToken={fakes.NPM_TOKEN}", ".npmrc", "npm-token"),
        (f'sg = SendGridAPIClient("{fakes.SENDGRID_KEY}")', "mail.py", "sendgrid-api-key"),
        (f'bot = Bot("{fakes.TELEGRAM_TOKEN}")', "bot.py", "telegram-bot-token"),
        (f"Authorization: Bearer {fakes.JWT}", "request.http", "jwt"),
        ("DATABASE_URL=postgres://app:S3cr3tPassw0rd@db:5432/app", ".env", "url-credentials"),
        ('password = "hunter2!x"', "app.py", "generic-secret"),
        ('password: str = "hunter2!x"', "app.py", "generic-secret"),
        ('"dbPassword": "c0rrect-h0rse"', "config.json", "generic-secret"),
        ("DB_PASSWORD=Sup3rSecret!", ".env", "generic-secret"),
        ("  password: Sup3rSecret!", "config.yaml", "generic-secret"),
        ("export API_KEY=9f8e7d6c5b4a", "deploy.sh", "generic-secret"),
        ("ENV CLIENT_SECRET=abc123def456", "Dockerfile", "generic-secret"),
        ("secret_key = django-insecure-4x9#kq", "settings.ini", "generic-secret"),
    ],
)
def test_detects(line, path, rule):
    assert rule in rule_ids(line, path)


def test_severity_and_location():
    (finding,) = findings(f'x = 1; token = "{fakes.GITHUB_TOKEN}"')
    assert finding.rule_id == "github-token"
    assert finding.severity is Severity.CRITICAL
    assert finding.line == 1
    assert finding.column == len('x = 1; token = "') + 1


@pytest.mark.parametrize(
    "line, path",
    [
        ('password = os.environ["DB_PASSWORD"]', "app.py"),
        ('password = os.getenv("DB_PASSWORD")', "app.py"),
        ("password = get_password()", "app.py"),
        ("password = settings.DB_PASSWORD", "app.py"),
        ('password = "changeme"', "app.py"),
        ('password = "password123"', "app.py"),
        ('password = "${DB_PASSWORD}"', "app.py"),
        ('api_key = "<your-api-key>"', "app.py"),
        ('token = "your_token_here"', "app.py"),
        ('token = "xxxxxxxxxxxx"', "app.py"),
        ('tokenizer = "bert-base-uncased-v2"', "app.py"),
        ("max_tokens = 4096", "app.py"),
        ('password_reset_url = "https://example.com/reset"', "app.py"),
        ('"password": "Passwort"', "de.json"),
        ("secret_name: prod-db-credentials", "values.yaml"),
        ("password: !vault |", "vars.yml"),
        ("TOKEN_TYPE=bearer", ".env"),
        ('pwd = "/home/user/project"', "app.py"),
        ('private_key_path = "keys/id_rsa.pem"', "app.py"),
        ('private_key = "server.pem"', "app.py"),
        ("GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", "ci.yml"),
        ("postgres://user:${DB_PASS}@localhost/db", "app.py"),
        ("http://localhost:8080/path", "app.py"),
        ("-----BEGIN PUBLIC KEY-----", "key.pub"),
        ('aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"', "app.py"),
        ('author = "Jane Doe"', "setup.py"),
        ('<input type="password" name="password">', "login.html"),
    ],
)
def test_ignores_non_secrets(line, path):
    assert rule_ids(line, path) == []


def test_inline_ignore_marker():
    assert rule_ids(f'token = "{fakes.GITHUB_TOKEN}"  # leakcheck:ignore') == []
    assert rule_ids(f'token = "{fakes.GITHUB_TOKEN}"  // leakcheck: allow') == []


def test_one_finding_per_secret():
    # The GitHub rule, the generic rule and the entropy detector all match;
    # only the most specific one is reported.
    assert rule_ids(f'GITHUB_TOKEN = "{fakes.GITHUB_TOKEN}"') == ["github-token"]


def test_multiple_secrets_on_one_line_are_all_masked():
    line = f'cfg(gh="{fakes.GITHUB_TOKEN}", slack="{fakes.SLACK_TOKEN}")'
    result = findings(line)
    assert [f.rule_id for f in result] == ["github-token", "slack-token"]
    for f in result:
        assert fakes.GITHUB_TOKEN not in f.context
        assert fakes.SLACK_TOKEN not in f.context


def test_discord_token_requires_snowflake_id():
    # Same shape as a Discord token, but the first segment is not a base64 ID.
    lookalike = "M" + "aB3d" * 6 + "." + "Gh3kLm" + "." + "aB3dE" * 5 + "aB"
    assert "discord-bot-token" not in rule_ids(f'x = "{lookalike}"')


def test_private_key_header_is_shown_but_body_is_not_scanned_for_entropy():
    body = fakes.random_token(64, seed=3)
    text = "\n".join([fakes.PRIVATE_KEY_HEADER, body, body, fakes.PRIVATE_KEY_FOOTER])
    result = findings(text, "id_rsa")
    assert [(f.rule_id, f.line) for f in result] == [("private-key", 1)]
    assert result[0].masked == fakes.PRIVATE_KEY_HEADER


def test_min_severity_filters():
    text = f'password = "hunter2!x"\ntoken = "{fakes.GITHUB_TOKEN}"'
    assert rule_ids(text, min_severity=Severity.HIGH) == ["github-token"]


@pytest.mark.parametrize(
    "key, parts",
    [
        ("DB_PASSWORD", ["db", "password"]),
        ("dbPassword", ["db", "password"]),
        ("client-secret", ["client", "secret"]),
        ("settings.apiKey", ["settings", "api", "key"]),
    ],
)
def test_key_parts(key, parts):
    assert key_parts(key) == parts


@pytest.mark.parametrize(
    "value", ["changeme", "<token>", "${X}", "xxxx", "your-key", "000000", "null"]
)
def test_placeholders(value):
    assert looks_like_placeholder(value)


@pytest.mark.parametrize("value", ["hunter2!x", "Tr0ub4dor&3", "barcelona2024"])
def test_not_placeholders(value):
    assert not looks_like_placeholder(value)


def test_rule_ids_are_unique_and_listed():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
    assert [row[0] for row in rule_catalog()] == [*ids, "high-entropy"]
