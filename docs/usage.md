# leakcheck usage guide

This is the full reference for leakcheck. For a short overview, see the [README](../README.md).

- [Installation](#installation)
- [Scanning](#scanning)
- [Detection rules](#detection-rules)
- [Choosing which files to scan](#choosing-which-files-to-scan)
- [Pre-commit hook](#pre-commit-hook)
- [Using it in CI](#using-it-in-ci)
- [JSON output](#json-output)
- [Command-line reference](#command-line-reference)
- [Limitations](#limitations)
- [Development](#development)

## Installation

leakcheck needs Python 3.9 or later and has no other dependencies.

Install it from a clone of the repository:

```sh
pip install .
```

Or install it as an isolated command-line tool with [pipx](https://pipx.pypa.io/):

```sh
pipx install git+https://github.com/obloat/leakcheck.git
```

You can also run it without installing it: `python -m leakcheck` from the `src` folder.

## Scanning

```sh
cd my-project
leakcheck
```

Example output (colored when run in a terminal):

```text
deploy/aws.env
  1:19  HIGH      AWS access key ID [aws-access-key-id]
                  AWS_ACCESS_KEY_ID=AKIA****************
  2:23  CRITICAL  AWS secret access key [aws-secret-access-key]
                  AWS_SECRET_ACCESS_KEY=q8Vh********************0WkX

src/bot.py
  4:13  CRITICAL  Discord bot token [discord-bot-token]
                  client.run("OTg3********************l0Mq")

src/settings.py
  4:17  CRITICAL  GitHub token [github-token]
                  GITHUB_TOKEN = "ghp_********************0NiK"
  5:32  HIGH      Password in URL or connection string [url-credentials]
                  DATABASE_URL = "postgres://app:************@db.internal:5432/app"

Found 5 potential secrets in 3 files: 3 critical, 2 high (4 files scanned).
```

Findings are grouped by file. Each finding shows `line:column`, the severity, what was found, and the rule ID in brackets. Below that is the line itself, with every secret masked.

More examples:

```sh
leakcheck src/ config/prod.yml       # scan specific folders and files
leakcheck --min-severity high        # only report high and critical findings
leakcheck --exclude "*.ipynb"        # skip paths (gitignore syntax, repeatable)
leakcheck --no-gitignore             # also scan ignored files, such as a local .env
leakcheck --no-entropy               # only use the named rules
leakcheck --format json > leaks.json # machine-readable output
leakcheck --list-rules               # show every detection rule
```

## Detection rules

| Rule ID | Severity | What it finds |
|---|---|---|
| `private-key` | critical | PEM private key headers (RSA, EC, DSA, OpenSSH, PGP, PKCS#8) |
| `aws-access-key-id` | high | AWS access key IDs (`AKIA...`, `ASIA...`) |
| `aws-secret-access-key` | critical | 40-character AWS secret keys assigned to an `aws..secret` name |
| `github-token` | critical | GitHub personal, OAuth, app and refresh tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) |
| `github-fine-grained-pat` | critical | GitHub fine-grained personal access tokens (`github_pat_...`) |
| `discord-bot-token` | critical | Discord bot tokens. The bot ID at the start of the token is decoded and checked, which removes most false positives |
| `discord-webhook-url` | high | Discord webhook URLs |
| `slack-token` | high | Slack bot, user and app tokens (`xoxb-`, `xoxp-`, ...) |
| `slack-webhook-url` | medium | Slack incoming webhook URLs |
| `stripe-secret-key` | critical | Stripe live secret and restricted keys |
| `google-api-key` | high | Google API keys (`AIza...`) |
| `openai-api-key` | critical | OpenAI API keys |
| `anthropic-api-key` | critical | Anthropic API keys |
| `npm-token` | high | npm access tokens |
| `sendgrid-api-key` | high | SendGrid API keys |
| `telegram-bot-token` | high | Telegram bot tokens |
| `jwt` | medium | JSON Web Tokens |
| `url-credentials` | high | Passwords in URLs and connection strings (`scheme://user:password@host`) |
| `generic-secret` | medium | Literal values assigned to names such as `password`, `secret`, `api_key`, `client_secret` or `DB_PASSWORD`, in code, `.env`, YAML, JSON, INI, shell scripts and Dockerfiles |
| `high-entropy` | low or medium | Random-looking strings. Medium when a secret-like name is on the same line, low otherwise |

`leakcheck --list-rules` prints the same list.

### Severity levels

- **critical**: a live credential in a well-known format, or a private key. Revoke and rotate it.
- **high**: a credential that gives access, but is limited or must be combined with another value.
- **medium**: probably a secret, found by a heuristic (password assignments, JWTs, high-entropy values next to a secret-like name).
- **low**: a random-looking string with no other evidence. Review it.

Use `--min-severity` to hide findings below a level.

### How false positives are kept down

- Placeholders are skipped: `changeme`, `<your-token>`, `${DB_PASSWORD}`, `{{ secrets.X }}`, `xxxx`, `os.environ[...]`, `process.env.X`, and values that are variable references in code.
- Names that describe a secret instead of holding one are skipped: `password_url`, `token_type`, `secret_name`, `api_key_header`, `max_tokens`, `tokenizer`, and so on.
- Example values from vendor documentation (anything containing `EXAMPLE`, such as AWS's sample key) are skipped.
- The entropy detector skips UUIDs, git hashes and other bare hex strings, `sha512-...` integrity hashes, `data:` URIs, SSH public keys, the body of PEM blocks, lock files (`package-lock.json`, `poetry.lock`, `go.sum`, ...), minified files and source maps.
- Binary files, files over 1 MB (change this with `--max-file-size`), and folders such as `node_modules`, `.venv` and `__pycache__` are skipped.

## Choosing which files to scan

### `.gitignore`

Inside a git work tree, leakcheck scans the files git knows about: tracked files, and untracked files that are not ignored. It uses `git ls-files`, so global excludes and `.git/info/exclude` apply as well.

A tracked file is always scanned, even if it matches `.gitignore`. Adding a committed file to `.gitignore` does not remove it from the repository, so the file is still exposed.

Outside a git work tree, or if git is not installed, leakcheck reads `.gitignore` files itself, including nested ones and `!` negations.

Use `--no-gitignore` to scan ignored files too. This is useful to check what is in your local `.env` files.

Files that you name on the command line are always scanned, even if `.gitignore` excludes them. `.leakcheckignore` and `--exclude` still apply to them.

### `.leakcheckignore` and `--exclude`

To skip paths that hold intentional fake secrets, such as test fixtures, create a `.leakcheckignore` file in the root of the repository. It uses gitignore syntax:

```gitignore
# Fixtures with fake credentials
tests/fixtures/
*.snap
```

`--exclude PATTERN` does the same for a single run, and you can repeat it.

### Ignoring a single line

Put `leakcheck:ignore` anywhere on the line, usually in a comment:

```python
api_key = "not-a-real-key-123"  # leakcheck:ignore
```

`leakcheck: allow` works too.

## Pre-commit hook

Install the hook in the repository in the current folder, or in the repository at a path you give:

```sh
leakcheck --install-hook
leakcheck --install-hook path/to/repo
```

From then on, every `git commit` runs `leakcheck --staged`. This scans only the lines that the commit adds, as they are in the index (not in your working tree). If it finds a secret, the commit is stopped:

```text
$ git commit -m "Add deploy config"
deploy/aws.env
  1:19  HIGH      AWS access key ID [aws-access-key-id]
                  AWS_ACCESS_KEY_ID=AKIA****************

Found 1 potential secret in 1 file: 1 high (1 file scanned).

leakcheck: commit blocked because the staged changes contain possible secrets.
  - Remove the secret, rotate it if it was ever pushed, and stage the fix.
  - False positive? Add "leakcheck:ignore" to the line, or add the path to .leakcheckignore.
  - To skip the check for this one commit (not recommended): git commit --no-verify
```

Details:

- The hook calls the Python interpreter that ran `--install-hook`. If that interpreter is gone (for example, a deleted virtual environment), it falls back to a `leakcheck` command on your `PATH`. If neither works, the commit is blocked with a message that tells you what to do. The hook fails closed.
- If a `pre-commit` hook already exists, leakcheck does not change it. Run `leakcheck --install-hook --force` to replace it. The old hook is renamed to `pre-commit.leakcheck-backup`, and the new hook still runs it after a clean scan, so nothing is lost.
- `core.hooksPath` is respected.
- `leakcheck --uninstall-hook` removes the hook and restores the previous one, if there was one.
- Run `leakcheck --staged` yourself at any time to check what is staged.

### With the pre-commit framework

If you use [pre-commit](https://pre-commit.com/), add this to `.pre-commit-config.yaml`. Set `rev` to a release tag or commit SHA:

```yaml
repos:
  - repo: https://github.com/obloat/leakcheck
    rev: v0.1.0
    hooks:
      - id: leakcheck
```

In this mode, pre-commit passes the staged files to leakcheck, and leakcheck scans those files in full.

## Using it in CI

leakcheck exits with status 1 when it finds something, so it can fail a CI job. A GitHub Actions step:

```yaml
- uses: actions/setup-python@v6
  with:
    python-version: "3.13"
- run: pip install git+https://github.com/obloat/leakcheck.git
- run: leakcheck --min-severity medium
```

## JSON output

`--format json` writes a document like this to stdout. Secrets are masked here too:

```json
{
  "tool": "leakcheck",
  "version": "0.1.0",
  "files_scanned": 1,
  "files_skipped": 0,
  "summary": {
    "critical": 1,
    "high": 0,
    "medium": 0,
    "low": 0
  },
  "findings": [
    {
      "path": "bot/config.py",
      "line": 12,
      "column": 10,
      "rule": "discord-bot-token",
      "description": "Discord bot token",
      "severity": "critical",
      "masked_secret": "MTIz********************2O76",
      "context": "TOKEN = \"MTIz********************2O76\""
    }
  ]
}
```

## Command-line reference

Output of `leakcheck --help`:

```text
usage: leakcheck [-h]
                 [--staged | --install-hook | --uninstall-hook | --list-rules]
                 [--force] [-f {text,json}] [-s {low,medium,high,critical}]
                 [-e PATTERN] [--no-gitignore] [--no-entropy]
                 [--entropy-threshold BITS] [--max-file-size BYTES]
                 [--no-color] [-V]
                 [PATH ...]

positional arguments:
  PATH                  files or folders to scan (default: current folder)

options:
  -h, --help            show this help message and exit
  -V, --version         show program's version number and exit

actions (default: scan PATHs):
  --staged              scan only lines added in changes staged for commit
                        (used by the hook)
  --install-hook        install a git pre-commit hook in the repo at PATH that
                        blocks commits with secrets
  --uninstall-hook      remove the pre-commit hook installed by --install-hook
  --list-rules          list detection rules and exit
  --force               with --install-hook: replace an existing pre-commit
                        hook (it is backed up and chained, so it still runs)

scan options:
  -f {text,json}, --format {text,json}
                        output format
  -s {low,medium,high,critical}, --min-severity {low,medium,high,critical}
                        only report findings at or above this severity
                        (default: low)
  -e PATTERN, --exclude PATTERN
                        skip paths matching this gitignore-style pattern
                        (repeatable)
  --no-gitignore        also scan files that .gitignore excludes
  --no-entropy          disable the generic high-entropy string detector
  --entropy-threshold BITS
                        minimum entropy for context-free random strings
                        (default: 4.0)
  --max-file-size BYTES
                        skip files larger than this (default: 1000000)
  --no-color            disable colored output
```

Colors are also turned off when `NO_COLOR` is set or the output is not a terminal. Set `FORCE_COLOR` to keep them on.

### Exit status

| Code | Meaning |
|---|---|
| 0 | No findings at or above `--min-severity` |
| 1 | One or more findings |
| 2 | Error (for example, a path that does not exist, or `--staged` outside a git repository) |
| 130 | Interrupted with Ctrl+C |

### Masking

Secrets never appear in full in any output:

- Passwords (`generic-secret`, `url-credentials`) are fully masked.
- Secrets shorter than 12 characters are fully masked.
- Secrets of 12 to 23 characters keep their first 4 characters, which is usually a vendor prefix such as `AKIA`.
- Longer secrets keep their first and last 4 characters.

Control characters and Unicode direction overrides in scanned files are replaced with `?`, so a malicious file cannot inject terminal escape sequences into the report.

## Limitations

- leakcheck scans files as they are now, not git history. A secret that was committed and later deleted is still in the history. If a secret was ever pushed, revoke and rotate it. Deleting it is not enough.
- Detection is based on patterns and heuristics. It cannot find every secret, and it can report strings that are not secrets. Use `leakcheck:ignore` and `.leakcheckignore` for false positives.
- Matching works one line at a time, so a secret split across lines is not detected. Private keys are found by their header line.

## Development

```sh
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

The tests build their fake credentials at runtime, so no complete token appears in the source. The test folder is listed in `.leakcheckignore` because the tests also contain secret-like strings, such as `password = "..."`, on purpose. CI runs the test suite on Linux (Python 3.9 to 3.14), Windows and macOS, checks lint and formatting, builds the package, and scans this repository with leakcheck.
