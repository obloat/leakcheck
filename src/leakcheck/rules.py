"""Secret detection rules.

Each rule is a regular expression with a named group that captures the secret
itself, an optional cheap keyword pre-filter, and an optional validator that
weeds out false positives (placeholders, variable references, and so on).
"""

from __future__ import annotations

import base64
import binascii
import enum
import re
from dataclasses import dataclass
from typing import Callable, List, Optional, Tuple

from .entropy import shannon_entropy


class Severity(enum.IntEnum):
    """How bad a finding is. Ordered, so severities can be compared."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @property
    def label(self) -> str:
        return self.name.lower()

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            choices = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {choices})") from None


Validator = Callable[[str, "re.Match[str]", str], bool]


@dataclass(frozen=True)
class Rule:
    """A single detector.

    ``pattern`` contains one or more of the named groups listed in ``groups``;
    the first group that takes part in a match is the secret. ``keywords`` are
    lowercase substrings, one of which must occur in the lowercased line before
    the regex is tried. ``validator(secret, match, path)`` returns False to
    drop a false positive. ``reveal`` marks matches that are markers rather
    than secrets (a private key header) and may be shown as-is; ``full_mask``
    hides every character of the secret in reports (used for passwords).
    """

    id: str
    description: str
    severity: Severity
    pattern: re.Pattern[str]
    groups: Tuple[str, ...] = ("secret",)
    keywords: Tuple[str, ...] = ()
    validator: Optional[Validator] = None
    reveal: bool = False
    full_mask: bool = False

    def secret_span(self, match: re.Match[str]) -> Optional[Tuple[int, int]]:
        for name in self.groups:
            if match.group(name) is not None:
                return match.span(name)
        return None


# --------------------------------------------------------------------------
# Shared helpers
# --------------------------------------------------------------------------

#: File extensions treated as program source. In these files an unquoted
#: value after ``password =`` is a variable or expression, not a literal.
CODE_EXTENSIONS = frozenset(
    """
    c cc cpp cxx h hh hpp cs fs go java kt kts scala groovy gradle swift m mm rs
    py pyi rb php pl pm lua dart js jsx mjs cjs ts tsx mts cts vue svelte astro
    ex exs erl clj cljs hs ml r jl zig nim v
    """.split()
)

_PLACEHOLDER_RE = re.compile(
    r"""^(?:
        x{3,}.*|\*{3,}.*|\.{3,}|-{2,}|_{2,}|
        <[^>]*>|\[[^\]]*\]|\{[^}]*\}|\(.*\)|
        \$.*|%[\w.]+%|%\(?\w*\)?s|@\w+@|
        (?:change|replace|update|fill)[_-]?(?:me|this|it).*|
        (?:your|my|insert|enter|put|add|some|the)[_-].*|
        (?:example|sample|dummy|fake|mock|test|placeholder|default)[_-].*|
        (?:example|sample|dummy|fake|mock|placeholder|redacted|hidden|masked|removed|
           test|testing|todo|tbd|tbc|foo|foobar|bar|baz|none|null|nil|undefined|true|false|
           yes|no|on|off|empty|default|string|value|secret|secrets|password|passwd|
           pass|pwd|token|apikey|api[_-]?key|bearer|basic|required|optional|
           unknown|unset|notset|not[_-]?set|na|n/a)[\d_.!-]{0,8}
    )$""",
    re.IGNORECASE | re.VERBOSE,
)

_PLACEHOLDER_SUBSTRINGS = (
    "${",
    "{{",
    "}}",
    "%(",
    "<%",
    "#{",
    "example",
    "placeholder",
    "changeme",
    "xxxxx",
    "*****",
    "....",
    "process.env",
    "os.environ",
    "getenv",
    "env(",
    "secrets.",
    "vault:",
)

_PATH_OR_URL_RE = re.compile(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*://|/|\./|\.\./|~/|[A-Za-z]:[\\/])")
_FILE_NAME_RE = re.compile(
    r"(?i)\.(?:pem|key|crt|cer|der|p8|p12|pfx|jks|keystore|json|txt|ya?ml|env|ini|cfg|conf|"
    r"toml|xml|properties|gpg|asc|kdbx)$"
)


def file_extension(path: str) -> str:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return name.rsplit(".", 1)[1] if "." in name else ""


def is_code_file(path: str) -> bool:
    return file_extension(path) in CODE_EXTENSIONS


def is_known_example(secret: str) -> bool:
    """Values from vendor documentation, e.g. AWS's ``AKIAIOSFODNN7EXAMPLE``."""
    return "EXAMPLE" in secret.upper()


def looks_like_placeholder(value: str) -> bool:
    """True for values that are obviously not real secrets."""
    v = value.strip()
    if not v or _PLACEHOLDER_RE.match(v):
        return True
    lowered = v.lower()
    if any(s in lowered for s in _PLACEHOLDER_SUBSTRINGS):
        return True
    return len(set(v)) <= 2  # "aaaaaa", "000000", "abab"


def _mixed_alnum(secret: str) -> bool:
    return (
        any(c.isupper() for c in secret)
        and any(c.islower() for c in secret)
        and any(c.isdigit() for c in secret)
    )


# --------------------------------------------------------------------------
# Validators
# --------------------------------------------------------------------------


def _discord_token_ok(secret: str, match: re.Match[str], path: str) -> bool:
    # The first segment of a Discord token is the bot's user ID (a 17-20
    # digit snowflake) in base64. Checking that removes nearly all false
    # positives from other dotted base64 strings.
    first = secret.split(".", 1)[0]
    try:
        decoded = base64.urlsafe_b64decode(first + "=" * (-len(first) % 4))
    except (ValueError, binascii.Error):
        return False
    return decoded.isdigit() and 15 <= len(decoded) <= 21


def _aws_secret_ok(secret: str, match: re.Match[str], path: str) -> bool:
    return _mixed_alnum(secret)


def _url_password_ok(secret: str, match: re.Match[str], path: str) -> bool:
    return not looks_like_placeholder(secret)


_SECRET_WORDS = frozenset(
    {
        "password",
        "passwd",
        "passphrase",
        "pwd",
        "pass",
        "secret",
        "token",
        "apikey",
        "credential",
        "credentials",
        "privatekey",
        "secretkey",
        "accesskey",
        "authtoken",
        "clientsecret",
    }
)
_SECRET_PAIRS = frozenset(
    {
        ("api", "key"),
        ("access", "key"),
        ("private", "key"),
        ("secret", "key"),
        ("client", "secret"),
        ("auth", "token"),
        ("signing", "key"),
        ("encryption", "key"),
        ("master", "key"),
        ("app", "secret"),
    }
)
# A key ending in one of these names *describes* a secret rather than holding
# one: password_url, token_type, secret_name, api_key_header, ...
_NON_SECRET_SUFFIXES = frozenset(
    """
    url uri urls endpoint host hostname port name names file filename path dir
    type types kind field fields label id ids header headers env var variable
    length len count size bytes bits regex pattern prompt placeholder hint
    message msg text title description desc expiry expires expiration ttl
    timeout limit max min mode method format version policy provider required
    enabled enable disabled class hash hashed digest salt rule rules reset
    confirm confirmation input form error errors validator validation strength
    store manager param params parameter location prefix suffix template
    """.split()
)
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")


def key_parts(key: str) -> List[str]:
    """Split an identifier like ``dbPassword`` or ``DB_PASSWORD`` into words."""
    key = _CAMEL_RE.sub(r"\1_\2", key)
    return [p for p in re.split(r"[^a-zA-Z0-9]+", key.lower()) if p]


def _names_a_secret(parts: List[str]) -> bool:
    if any(p in _SECRET_WORDS for p in parts):
        return True
    return any(pair in _SECRET_PAIRS for pair in zip(parts, parts[1:]))


def _generic_secret_ok(secret: str, match: re.Match[str], path: str) -> bool:
    parts = key_parts(match.group("key"))
    if not parts or not _names_a_secret(parts) or parts[-1] in _NON_SECRET_SUFFIXES:
        return False

    if match.group("usecret") is not None:  # unquoted value
        if is_code_file(path):
            return False  # `password = get_password()` is code, not a literal
        if secret[0] in "!&*|>@%":
            return False  # YAML tags, anchors and block scalars
        nxt = match.string[match.end("usecret") : match.end("usecret") + 1]
        if nxt and nxt in "([{":
            return False

    if looks_like_placeholder(secret):
        return False
    if _PATH_OR_URL_RE.match(secret) or _FILE_NAME_RE.search(secret):
        return False
    if secret.isdigit():
        return False
    if secret.lower() in parts or secret.lower() == match.group("key").lower():
        return False
    if any(not c.isalpha() for c in secret):
        return True
    # Letters only: accept long random-looking values, reject plain words such
    # as UI labels and translations ("Passwort", "Contrasena").
    return len(secret) >= 16 and shannon_entropy(secret) >= 3.5


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

_C = Severity.CRITICAL
_H = Severity.HIGH
_M = Severity.MEDIUM

_GENERIC_KEY = r"(?:pass|pwd|secret|token|key|credential)"

RULES: Tuple[Rule, ...] = (
    Rule(
        "private-key",
        "Private key",
        _C,
        re.compile(r"(?P<secret>-----BEGIN[ A-Z0-9]{0,30}PRIVATE KEY(?: BLOCK)?-----)"),
        keywords=("private key",),
        reveal=True,
    ),
    Rule(
        "aws-access-key-id",
        "AWS access key ID",
        _H,
        re.compile(r"\b(?P<secret>(?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16})\b"),
        keywords=("akia", "asia", "abia", "acca", "a3t"),
    ),
    Rule(
        "aws-secret-access-key",
        "AWS secret access key",
        _C,
        re.compile(
            r"(?i)aws[\w.-]{0,30}?(?:secret|private)[\w.-]{0,30}?[\"']?\s*(?::=|=>|[:=])\s*"
            r"[\"']?(?P<secret>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"
        ),
        keywords=("aws",),
        validator=_aws_secret_ok,
    ),
    Rule(
        "github-token",
        "GitHub token",
        _C,
        re.compile(r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{36,251})\b"),
        keywords=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    Rule(
        "github-fine-grained-pat",
        "GitHub fine-grained personal access token",
        _C,
        re.compile(r"\b(?P<secret>github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59})\b"),
        keywords=("github_pat_",),
    ),
    Rule(
        "discord-bot-token",
        "Discord bot token",
        _C,
        re.compile(
            r"(?<![A-Za-z0-9_-])(?P<secret>[MNO][A-Za-z0-9_-]{22,26}\.[A-Za-z0-9_-]{6}"
            r"\.[A-Za-z0-9_-]{27,38})(?![A-Za-z0-9_-])"
        ),
        keywords=(".",),
        validator=_discord_token_ok,
    ),
    Rule(
        "discord-webhook-url",
        "Discord webhook URL",
        _H,
        re.compile(
            r"https://(?:(?:ptb|canary)\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/"
            r"(?P<secret>[A-Za-z0-9_-]{60,70})"
        ),
        keywords=("discord",),
    ),
    Rule(
        "slack-token",
        "Slack token",
        _H,
        re.compile(r"\b(?P<secret>xox[abposr]-[A-Za-z0-9-]{10,250})\b"),
        keywords=("xox",),
    ),
    Rule(
        "slack-webhook-url",
        "Slack incoming webhook URL",
        _M,
        re.compile(
            r"hooks\.slack\.com/services/(?P<secret>T[A-Z0-9]{6,12}/B[A-Z0-9]{6,12}/[A-Za-z0-9]{20,32})"
        ),
        keywords=("hooks.slack.com",),
    ),
    Rule(
        "stripe-secret-key",
        "Stripe live secret key",
        _C,
        re.compile(r"\b(?P<secret>(?:sk|rk)_live_[A-Za-z0-9]{20,247})\b"),
        keywords=("_live_",),
    ),
    Rule(
        "google-api-key",
        "Google API key",
        _H,
        re.compile(r"\b(?P<secret>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])"),
        keywords=("aiza",),
    ),
    Rule(
        "openai-api-key",
        "OpenAI API key",
        _C,
        re.compile(
            r"\b(?P<secret>sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}T3BlbkFJ[A-Za-z0-9_-]{16,})"
            r"(?![A-Za-z0-9_-])"
        ),
        keywords=("t3blbkfj",),
    ),
    Rule(
        "anthropic-api-key",
        "Anthropic API key",
        _C,
        re.compile(
            r"\b(?P<secret>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120})(?![A-Za-z0-9_-])"
        ),
        keywords=("sk-ant-",),
    ),
    Rule(
        "npm-token",
        "npm access token",
        _H,
        re.compile(r"\b(?P<secret>npm_[A-Za-z0-9]{36})\b"),
        keywords=("npm_",),
    ),
    Rule(
        "sendgrid-api-key",
        "SendGrid API key",
        _H,
        re.compile(r"\b(?P<secret>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"),
        keywords=("sg.",),
    ),
    Rule(
        "telegram-bot-token",
        "Telegram bot token",
        _H,
        re.compile(r"\b(?P<secret>\d{8,10}:AA[A-Za-z0-9_-]{33})(?![A-Za-z0-9_-])"),
        keywords=(":aa",),
    ),
    Rule(
        "jwt",
        "JSON Web Token",
        _M,
        re.compile(
            r"\b(?P<secret>eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
        ),
        keywords=("eyj",),
    ),
    Rule(
        "url-credentials",
        "Password in URL or connection string",
        _H,
        re.compile(
            r"\b[a-zA-Z][a-zA-Z0-9+.-]{1,20}://[^\s:/@'\"`]{1,100}:"
            r"(?P<secret>[^\s:/@'\"`]{3,200})@[A-Za-z0-9._-]+"
        ),
        keywords=("://",),
        validator=_url_password_ok,
        full_mask=True,
    ),
    Rule(
        "generic-secret",
        "Hardcoded password or secret",
        _M,
        re.compile(
            r"(?i)(?P<key>[A-Za-z0-9_.-]{0,40}?" + _GENERIC_KEY + r"[A-Za-z0-9_.-]{0,40})"
            # optional type annotation, as in `password: str = "..."`
            r"[\"']?(?:\s*:\s*[A-Za-z_][\w.]{0,30})?\s*(?::=|=>|[:=])\s*"
            r"(?:(?P<quote>[\"'`])(?P<qsecret>[^\s\"'`]{6,200})(?P=quote)"
            r"|(?P<usecret>[^\s\"'`;,(){}\[\]<>]{6,200}))"
        ),
        groups=("qsecret", "usecret"),
        keywords=("pass", "pwd", "secret", "token", "key", "credential"),
        validator=_generic_secret_ok,
        full_mask=True,
    ),
)

ENTROPY_RULE_ID = "high-entropy"
ENTROPY_DESCRIPTION = "High-entropy string"
ENTROPY_CONTEXT_DESCRIPTION = "High-entropy string next to a secret-like name"


def rule_catalog() -> List[Tuple[str, str, str]]:
    """``(id, severity, description)`` for every detector, for ``--list-rules``."""
    rows = [(r.id, r.severity.label, r.description) for r in RULES]
    rows.append((ENTROPY_RULE_ID, "low/medium", ENTROPY_DESCRIPTION + " (random-looking token)"))
    return rows
