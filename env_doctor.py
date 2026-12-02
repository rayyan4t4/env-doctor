#!/usr/bin/env python3
import argparse
import fnmatch
import json
import os
import re
import sys

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "dist", "build"}
LARGE_FILE_BYTES = 25 * 1024 * 1024
MAX_CONTENT_BYTES = 5 * 1024 * 1024

CONTENT_PATTERNS = [
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), 0),
    ("GitHub token", re.compile(r"(?:ghp_|gho_|github_pat_)[A-Za-z0-9_]{20,}"), 0),
    ("OpenAI API key", re.compile(r"sk-[A-Za-z0-9_\-]{20,}"), 0),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), 0),
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9\-]{10,}"), 0),
    ("Private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), 0),
    ("Hardcoded secret assignment", re.compile(r"(?i)(?:api_key|apikey|secret|password|token)\s*=\s*['\"]([^'\"]{8,})['\"]"), 1),
]

SECRET_FIX = "This key must be rotated \u2014 deleting the file is not enough once pushed. Remove the secret from the code, load it from an environment variable instead, and rotate / revoke the old key at the provider."
ENV_FIX = "Add .env to .gitignore and never commit it. Keep real values only on your machine; commit a .env.example with placeholder values instead."
KEY_FILE_FIX = "Add this file to .gitignore and never commit it. Private keys and credentials must never go to GitHub \u2014 anyone who gets them controls your account. If it was already pushed, rotate / replace the key."
LARGE_FIX = "This file is over 25MB. GitHub warns on files over 50MB and blocks files over 100MB. Remove it from the repo, add it to .gitignore, and use Git LFS or external storage if you really need it versioned."


def redact(value):
    if not value:
        return "***"
    return value[:4] + "***"


def risky_file_reason(path):
    name = os.path.basename(path)
    lower = name.lower()
    if name in (".env.example", ".env.sample"):
        return None
    if name == ".env" or name.startswith(".env."):
        return (".env file (secrets / config)", ENV_FIX)
    if lower.endswith(".pem") or lower.endswith(".key"):
        return ("Private key / certificate file", KEY_FILE_FIX)
    if lower.startswith("id_rsa"):
        return ("SSH private key file", KEY_FILE_FIX)
    if fnmatch.fnmatch(lower, "credentials*.json"):
        return ("Credentials file", KEY_FILE_FIX)
    if "secret" in lower:
        return ("File with 'secret' in its name", KEY_FILE_FIX)
    if name == ".npmrc":
        try:
            if os.path.getsize(path) > 0:
                return (".npmrc file with content (may contain an npm auth token)", KEY_FILE_FIX)
        except OSError:
            pass
        return None
    if lower.endswith(".wallet") or lower == "wallet.dat" or "wallet" in lower:
        return ("Wallet file (may contain crypto / payment keys)", KEY_FILE_FIX)
    return None


def load_gitignore_patterns(root):
    path = os.path.join(root, ".gitignore")
    patterns = []
    if os.path.isfile(path):
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for raw in f:
                    line = raw.strip()
                    if not line or line.startswith("#") or line.startswith("!"):
                        continue
                    patterns.append(line)
        except OSError:
            pass
    return patterns


def is_ignored(rel_path, patterns):
    rel = rel_path.replace(os.sep, "/")
    base = os.path.basename(rel)
    parts = rel.split("/")
    for pat in patterns:
        p = pat.strip().lstrip("/")
        if not p:
            continue
        if p.endswith("/"):
            folder = p.rstrip("/")
            if folder in parts or rel.startswith(folder + "/") or fnmatch.fnmatch(rel, folder + "/*"):
                return True
            continue
        if "/" in p:
            if fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(rel, p + "/*") or rel == p:
                return True
        else:
            if fnmatch.fnmatch(base, p) or fnmatch.fnmatch(rel, p):
                return True
    return False


def scan(root):
    patterns = load_gitignore_patterns(root)
    has_gitignore = os.path.isfile(os.path.join(root, ".gitignore"))
    findings = []

    def add(severity, kind, rel, line, detail, matched, fix):
        status = "covered" if is_ignored(rel, patterns) else "EXPOSED"
        findings.append({
            "severity": severity,
            "type": kind,
            "file": rel,
            "line": line,
            "detail": detail,
            "match": redact(matched) if matched else None,
            "gitignore": status,
            "has_gitignore": has_gitignore,
            "fix": fix,
        })

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            full = os.path.join(dirpath, filename)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                size = os.path.getsize(full)
            except OSError:
                continue

            reason = risky_file_reason(full)
            if reason:
                detail, fix = reason
                add("HIGH", "risky_file", rel, None, detail, None, fix)

            if size > LARGE_FILE_BYTES:
                add("LOW", "large_file", rel, None,
                    f"Large file ({size / (1024 * 1024):.1f} MB, over the 25MB warning size)",
                    None, LARGE_FIX)

            if size > MAX_CONTENT_BYTES:
                continue
            try:
                with open(full, encoding="utf-8", errors="ignore") as f:
                    for lineno, line in enumerate(f, 1):
                        for label, regex, group in CONTENT_PATTERNS:
                            m = regex.search(line)
                            if m:
                                secret = m.group(group) if group else m.group(0)
                                add("HIGH", "secret_content", rel, lineno,
                                    f"{label} found in code/content", secret, SECRET_FIX)
            except (OSError, UnicodeError):
                continue

    order = {"HIGH": 0, "LOW": 1}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), x["file"], x["line"] or 0))
    return findings, has_gitignore


def print_text(root, findings, has_gitignore):
    high = [f for f in findings if f["severity"] == "HIGH"]
    low = [f for f in findings if f["severity"] == "LOW"]
    print(f"env-doctor scanning: {root}")
    print(f".gitignore: {'found' if has_gitignore else 'NOT FOUND'}")
    print()
    if not findings:
        print("No problems found.")
    for severity, group in (("HIGH", high), ("LOW", low)):
        if not group:
            continue
        print(f"== {severity} ==")
        for f in group:
            loc = f["file"] + (f":{f['line']}" if f["line"] else "")
            print(f"[{severity}] {loc} \u2014 {f['detail']} [{f['gitignore']}]")
            if f["match"]:
                print(f"       Found: {f['match']} (redacted)")
            print(f"       Fix: {f['fix']}")
        print()
    print(f"Summary: {len(high)} HIGH, {len(low)} LOW")
    if high:
        print("Verdict: FIX BEFORE PUSHING")
    else:
        print("Verdict: SAFE TO PUSH")


def main(argv=None):
    parser = argparse.ArgumentParser(prog="env-doctor", description="Scan a project folder for secrets and risky files before you push to GitHub.")
    parser.add_argument("folder", help="Project folder to scan")
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON")
    args = parser.parse_args(argv)

    root = os.path.abspath(args.folder)
    if not os.path.isdir(root):
        print(f"error: folder not found: {args.folder}", file=sys.stderr)
        return 2

    findings, has_gitignore = scan(root)
    has_high = any(f["severity"] == "HIGH" for f in findings)
    verdict = "FIX BEFORE PUSHING" if has_high else "SAFE TO PUSH"

    if args.json:
        payload = {
            "folder": root,
            "has_gitignore": has_gitignore,
            "verdict": verdict,
            "safe_to_push": not has_high,
            "summary": {
                "high": sum(1 for f in findings if f["severity"] == "HIGH"),
                "low": sum(1 for f in findings if f["severity"] == "LOW"),
                "total": len(findings),
            },
            "findings": findings,
        }
        print(json.dumps(payload, indent=2))
    else:
        print_text(root, findings, has_gitignore)

    return 1 if has_high else 0


if __name__ == "__main__":
    sys.exit(main())
