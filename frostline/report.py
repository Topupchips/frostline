import json
import os
from datetime import datetime
from html import escape

from .core import counts, sort

NAMES = {"high": "Fix now", "medium": "Fix soon", "info": "Check by hand", "ok": "Good"}
CSS = """body{font:17px/1.55 system-ui,sans-serif;max-width:760px;margin:48px auto;padding:0 20px;color:#16202b;background:#fff}
h1{font-size:32px;margin:0 0 4px}h2{margin:36px 0 8px;font-size:21px}.sub{color:#5a6673;margin:0 0 24px}
.n{display:flex;gap:28px;flex-wrap:wrap;margin:0 0 8px}.n b{display:block;font-size:30px}
li{margin:0 0 14px}.fix{color:#44505c}.high{color:#b3261e}.medium{color:#8a5a00}.ok{color:#1c6b3c}.info{color:#44505c}
.plan{white-space:pre-wrap;border-top:1px solid #d5dbe1;border-bottom:1px solid #d5dbe1;padding:16px 0}"""


def text(findings):
    lines = []
    for f in sort(findings):
        lines.append(f"[{NAMES[f.level]}] {f.title}")
        if f.fix:
            lines.append(f"    -> {f.fix}")
    c = counts(findings)
    lines.append("\n" + ", ".join(f"{NAMES[k]}: {v}" for k, v in c.items()))
    return "\n".join(lines)


def html(findings, plan=""):
    c = counts(findings)
    out = [f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width'>"
           f"<title>Security self-check</title><style>{CSS}</style><h1>Security self-check</h1>"
           f"<p class=sub>{datetime.now():%d %B %Y, %H:%M}. Made on this computer. Keep it private: it lists your weak spots.</p><div class=n>"]
    out += [f"<div class={k}><b>{v}</b>{NAMES[k]}</div>" for k, v in c.items()]
    out.append("</div>")
    if plan:
        out.append(f"<h2>Your plan</h2><p class=sub>Written by the AI model on this computer. Check it against the list below.</p><div class=plan>{escape(plan)}</div>")
    for level in c:
        group = [f for f in findings if f.level == level]
        if group:
            out.append(f"<h2 class={level}>{NAMES[level]}</h2><ul>")
            out += [f"<li>{escape(f.title)}" + (f"<br><span class=fix>{escape(f.fix)}</span>" if f.fix else "") + "</li>" for f in group]
            out.append("</ul>")
    return "".join(out) + "</html>"


def save(findings, path, plan=""):
    data = json.dumps({"findings": [f.dict() for f in sort(findings)], "plan": plan}, indent=2) if path.endswith(".json") else html(findings, plan)
    # Only the current user can read it (on Mac and Linux).
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)
