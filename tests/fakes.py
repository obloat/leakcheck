"""Fake secrets for tests.

Every value is assembled at runtime so that no complete token appears in the
source. That keeps this repository clean for leakcheck itself and for other
secret scanners (such as GitHub push protection).
"""

import base64
import random
import string

AWS_ACCESS_KEY_ID = "AKIA" + "Q7RX" * 4
AWS_SECRET_ACCESS_KEY = "wJa1/Rk9" * 5
GITHUB_TOKEN = "ghp_" + "aB3d" * 9
GITHUB_FINE_GRAINED = "github_pat_" + "aB3d" * 5 + "aB" + "_" + "xY7z" * 14 + "xY7"
DISCORD_BOT_TOKEN = (
    base64.b64encode(b"123456789012345678").decode().rstrip("=")
    + "."
    + "Gh3kLm"
    + "."
    + "aB3dE" * 5
    + "aB"
)
DISCORD_WEBHOOK = "https://discord.com/api/webhooks/123456789012345678/" + "aB3d_" * 13
SLACK_TOKEN = "xoxb-" + "1234567890-" + "aB3d" * 6
SLACK_WEBHOOK = "https://hooks.slack.com/services/" + "T0ABC1234/B0ABC5678/" + "aB3d" * 6
STRIPE_KEY = "sk_" + "live_" + "aB3d" * 6
GOOGLE_API_KEY = "AIza" + "Sy" + "aB3d_" * 6 + "aBc"
OPENAI_KEY = "sk-proj-" + "aB3d" * 5 + "T3Blbk" + "FJ" + "xY7z" * 5
ANTHROPIC_KEY = "sk-ant-" + "api03-" + "aB3d-" * 18 + "xY"
NPM_TOKEN = "npm_" + "aB3d" * 9
SENDGRID_KEY = "SG." + "aB3d" * 5 + "aB" + "." + "xY7z" * 10 + "xY7"
TELEGRAM_TOKEN = "123456789:" + "AA" + "aB3d" * 8 + "x"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0In0" + "." + "aB3dE" * 5
PRIVATE_KEY_HEADER = "-----BEGIN " + "RSA PRIVATE KEY-----"
PRIVATE_KEY_FOOTER = "-----END " + "RSA PRIVATE KEY-----"


def random_token(
    length: int, seed: int = 0, alphabet: str = string.ascii_letters + string.digits
) -> str:
    """A deterministic random-looking token (high entropy)."""
    rng = random.Random(seed)
    while True:
        token = "".join(rng.choice(alphabet) for _ in range(length))
        if any(c.isdigit() for c in token) and any(c.isupper() for c in token):
            return token
