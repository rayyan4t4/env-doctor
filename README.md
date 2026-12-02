# env-doctor

**A pre-push check that stops you leaking API keys to GitHub.**

You are about to run `git push` for the first time. Somewhere in your project there is a `.env` file with your database password, an OpenAI key pasted into `app.py`, or a `.pem` file you forgot about. The moment it lands on GitHub, bots find it — often within minutes — and deleting the file afterwards does **not** fix it, because the key is still in the git history and must be rotated.

env-doctor is a secret scanner you run *before* that push. It scans a project folder for secrets and risky files, cross-checks whether your `.gitignore` actually covers them, and tells you in plain language what to fix, in priority order.

> ⚠️ **All example keys in this repository are fake.** They contain the word `FAKE` on purpose (e.g. `sk-FAKE0000...`) so the examples trigger the scanner without being real credentials. Never put a real key in an example, a screenshot, or a commit.

## Why not just use gitleaks?

gitleaks and trufflehog are excellent — for CI pipelines and experienced teams. For a beginner they are friction:

| | gitleaks / trufflehog | env-doctor |
|---|---|---|
| Install | Download a binary / install a tool | **No install** — one Python file, standard library only |
| Config | Config files, rules, allowlists | **No config** — sensible defaults, just point it at a folder |
| Output | Rule IDs and hashes aimed at engineers | **Plain-language fixes** ("Add .env to .gitignore and never commit it") |
| `.gitignore` check | Not the focus | **Cross-checks every risky file: covered or EXPOSED** |
| Audience | CI / security teams | Students & freelancers pushing for the first time |

Use env-doctor before your first push. Graduate to gitleaks in CI later — they complement each other.

## Usage

No installation. You only need Python 3.

```bash
python3 env_doctor.py <folder>
python3 env_doctor.py <folder> --json   # machine-readable output for scripts
```

Try it on the bundled examples:

```bash
python3 env_doctor.py examples/fake-project
python3 env_doctor.py examples/clean-project
```

Exit code is `1` if any HIGH finding exists, `0` if it is safe to push — so it also works in a script or a pre-push hook.

## Example output

Scanning the intentionally broken `examples/fake-project` (all keys fake):

```
env-doctor scanning: /path/to/examples/fake-project
.gitignore: NOT FOUND

== HIGH ==
[HIGH] .env — .env file (secrets / config) [EXPOSED]
       Fix: Add .env to .gitignore and never commit it. Keep real values only on your machine; commit a .env.example with placeholder values instead.
[HIGH] app.py:5 — OpenAI API key found in code/content [EXPOSED]
       Found: sk-F*** (redacted)
       Fix: This key must be rotated — deleting the file is not enough once pushed. Remove the secret from the code, load it from an environment variable instead, and rotate / revoke the old key at the provider.
[HIGH] config.py:2 — Hardcoded secret assignment found in code/content [EXPOSED]
       Found: FAKE*** (redacted)
       Fix: This key must be rotated — deleting the file is not enough once pushed. ...

Summary: 5 HIGH, 0 LOW
Verdict: FIX BEFORE PUSHING
```

Scanning `examples/clean-project`:

```
No problems found.
Summary: 0 HIGH, 0 LOW
Verdict: SAFE TO PUSH
```

## What it checks

- **Risky filenames (HIGH):** `.env` and `.env.*` (except `.env.example` / `.env.sample`), `*.pem`, `*.key`, `id_rsa*`, `credentials*.json`, files with `secret` in the name, a non-empty `.npmrc`, and wallet files.
- **Secret patterns in file contents (HIGH, with `file:line`, value redacted to its first 4 characters):** AWS keys (`AKIA...`), GitHub tokens (`ghp_`, `gho_`, `github_pat_`), OpenAI keys (`sk-...`), Google API keys (`AIza...`), Slack tokens (`xox[baprs]-`), `BEGIN ... PRIVATE KEY` headers, and generic assignments like `api_key = "..."`, `password = "..."`, `token = "..."`.
- **`.gitignore` cross-check:** every risky file is reported as `covered` or `EXPOSED`, using simple glob matching (exact name, `*.ext`, folder patterns).
- **Large files (LOW):** files over 25 MB — GitHub warns over 50 MB and blocks files over 100 MB, so you want to know before the push fails.
- Skips `.git`, `node_modules`, `__pycache__`, `.venv`, `dist`, and `build` while walking the tree.

## If env-doctor finds something

1. **Not pushed yet?** Remove the secret, add the file to `.gitignore`, load secrets from environment variables, and re-run env-doctor until it says `SAFE TO PUSH`.
2. **Already pushed?** Rotate / revoke the key immediately at the provider. Deleting the file is not enough — the secret stays in git history and scanners have usually already copied it.

## Keywords

secret scanner, env file, github safety, api key leak, pre-push check, cli tool, .gitignore checker, leaked credentials, python, zero-dependency

## License

MIT — use it, share it, ship it with your course or bootcamp materials.
