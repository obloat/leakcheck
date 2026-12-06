<div align="center">

# leakcheck

### Catch secrets before they ship.

**Stop leaking API keys, tokens and passwords. leakcheck blocks the commit before GitHub ever sees it.**

Zero dependencies. One command. Works on Windows, macOS and Linux.

<br>

![python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![tests](https://img.shields.io/badge/tests-185%20passing-brightgreen)
![license](https://img.shields.io/badge/license-MIT-yellow)
[![CI](https://github.com/obloat/leakcheck/actions/workflows/ci.yml/badge.svg)](https://github.com/obloat/leakcheck/actions)

<br>

[**Get started**](#get-started) · [**What it catches**](#what-it-catches) · [**Pre-commit hook**](#stop-leaks-at-commit-time) · [**Limits**](#honest-limits) · [**Full docs**](docs/usage.md)

<br>

<img src="docs/demo.gif" alt="leakcheck blocking a commit that contains a Discord bot token" width="760">

<sub>leakcheck stopping a commit that contains a token. The secret is masked in the output.</sub>

</div>

---

## Why leakcheck?

One leaked key can cost real money or get an account banned. Bots scan GitHub around the clock, and a secret you delete in the next commit is still in your history. The cheapest fix is to never commit it at all.

**leakcheck sits in front of your commit and says no.**

- **Blocks leaks at commit time.** The git hook scans exactly what you staged, not just what is on disk.
- **Fails closed.** If the scan can't run, the commit is blocked instead of slipping through.
- **Quiet when it should be.** Placeholders, env lookups, example keys, hashes, UUIDs and lock files are skipped, so you won't learn to ignore it.
- **Never shows the secret.** Output is masked, and passwords are hidden completely.
- **Nothing to install except itself.** Python standard library only.

## What it catches

19 rules covering the services developers actually leak:

| Category | Examples |
|---|---|
| Cloud and code hosting | AWS key ID and secret, GitHub classic and fine-grained tokens, npm |
| Chat and bots | Discord bot tokens and webhooks, Slack, Telegram |
| Payments and email | Stripe, SendGrid |
| AI and Google | OpenAI, Anthropic, Google API keys |
| Generic | Private keys, JWTs, passwords inside URLs, `password = "..."` assignments |

On top of the rules, a **high-entropy check** flags random-looking strings that no rule recognises. They get low severity on their own, and medium severity when they sit next to a name like `token` or `secret`. Discord tokens are decoded and the bot ID inside is checked, which removes most false alarms.

## Get started

```bash
pip install git+https://github.com/obloat/leakcheck

leakcheck .
```

Example output:

```text
bot/config.py
  12:10  CRITICAL  Discord bot token [discord-bot-token]
                   TOKEN = "MTIz********************2O76"

Found 1 potential secret in 1 file: 1 critical (1 file scanned).
```

Exit codes: `0` clean, `1` findings, `2` error. Add `--format json` for machine-readable output.

## Stop leaks at commit time

```bash
leakcheck --install-hook
```

From now on, every `git commit` is checked first. If a secret is staged, the commit is blocked and you see where it is.

- Already have a pre-commit hook? leakcheck refuses to overwrite it unless you pass `--force`. With `--force` it keeps your old hook and still runs it after a clean scan.
- `leakcheck --uninstall-hook` restores what you had before.
- Using the [pre-commit](https://pre-commit.com) framework? A `.pre-commit-hooks.yaml` is included.

## Tune it

- Skip a path: add it to a `.leakcheckignore` file, or use `--exclude`.
- Skip one line: add `leakcheck:ignore` to it.
- `.gitignore` is respected, but a file that is already tracked is still scanned.

Every option, rule, severity level and the JSON format are in the [usage guide](docs/usage.md).

## Honest limits

leakcheck is a safety net, not a guarantee.

- It finds known patterns and suspicious-looking strings. It **will miss** some secrets.
- It scans files as they are now, **not your git history**. If a secret was committed in the past, rotate it.
- If a real secret is ever pushed, treat it as leaked: revoke it and create a new one. Deleting it is not enough.

## License

MIT
