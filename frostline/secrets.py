"""Finds passwords and keys left in files. Values are never printed or saved."""
import os
import re

from .core import Finding

PATTERNS = {
    "AWS key": r"\bAKIA[0-9A-Z]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})",
    "Private key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
    "Slack token": r"\bxox[abprs]-[A-Za-z0-9-]{20,}",
    "Stripe live key": r"\b[sr]k_live_[A-Za-z0-9]{20,}",
    "Google API key": r"\bAIza[0-9A-Za-z_-]{35}",
    "Written-down password": r"(?i)\b(?:password|passwd|secret|api_?key)\b[\"']?\s*[:=]\s*[\"']?(?!\$|\{|<|os\.|process\.|env|none\b|null\b|true\b|false\b)[^\s\"',;]{8,}",
}
COMPILED = {k: re.compile(v) for k, v in PATTERNS.items()}
SKIP = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".next"}


def scan(folder, max_bytes=1_000_000):
    """Yields (kind, relative path, line number). Never the value itself."""
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if d not in SKIP]
        for name in sorted(files):
            path = os.path.join(root, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) > max_bytes:
                    continue
                with open(path, "rb") as f:
                    raw = f.read()
            except OSError:
                continue
            if b"\0" in raw:
                continue
            for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
                for kind, rx in COMPILED.items():
                    if rx.search(line):
                        yield kind, os.path.relpath(path, folder), n
                        break


def check(folder):
    if not os.path.isdir(folder):
        raise ValueError(f"{folder} is not a folder")
    hits = list(scan(folder))
    if not hits:
        return [Finding("secrets", "ok", "No passwords or keys found in that folder.")]
    out = [Finding("secrets", "high", f"{kind} in {path}, line {n}.",
                   "Change it now, then move it to a password manager. Deleting the line is not enough if the file was ever shared.")
           for kind, path, n in hits[:50]]
    if len(hits) > 50:
        out.append(Finding("secrets", "high", f"{len(hits) - 50} more were found. Fix these first, then run it again."))
    return out
