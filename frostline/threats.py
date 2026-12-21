"""Early warning: which of your programs have a flaw that attackers are using right now?

Uses CISA's public Known Exploited Vulnerabilities list. The list is downloaded to this
computer and compared here. Your list of programs is never sent anywhere.
"""
import json
import os
import platform
import re
import urllib.error
import urllib.request
from datetime import date, timedelta

from .core import Finding
from .device import run

FEED = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
# Words too common to identify a program on their own.
VAGUE = {"multiple products", "windows", "kernel", "server", "office", "android", "ios", "router", "routers", "firmware"}


def download(url=FEED, max_bytes=30_000_000):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return json.loads(r.read(max_bytes))
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise ValueError("the public threat list could not be downloaded. Check your connection and try again") from e


def installed(system=None):
    """Names of programs on this computer. An empty list means they could not be read."""
    system = system or platform.system()
    if system == "Darwin":
        names = []
        for folder in ("/Applications", os.path.expanduser("~/Applications")):
            if os.path.isdir(folder):
                names += [n[:-4] for n in os.listdir(folder) if n.endswith(".app")]
        return sorted(set(names))
    if system == "Windows":
        tail = r"Microsoft\Windows\CurrentVersion\Uninstall\*"
        paths = ",".join(f"'{p}{tail}'" for p in ("HKLM:\\Software\\", "HKLM:\\Software\\WOW6432Node\\", "HKCU:\\Software\\"))
        t = run(["powershell", "-NoProfile", "-Command",
                 f"Get-ItemProperty {paths} -ErrorAction SilentlyContinue | ForEach-Object DisplayName"])
    else:
        t = run(["dpkg-query", "-W", "-f", "${Package}\n"]) or run(["rpm", "-qa", "--qf", "%{NAME}\n"])
    return sorted({x.strip() for x in (t or "").splitlines() if x.strip()})


def _words(text):
    return re.findall(r"[a-z0-9]+", text.lower())


def matches(program, vendor, product):
    """True when the product name appears in the program name as whole words, in order."""
    if product.lower().strip() in VAGUE:
        return False
    have, want = _words(program), _words(product)
    if want[:1] == _words(vendor)[:1] and len(want) > 1:
        want = want[1:]
        if " ".join(want) in VAGUE:
            return False
    if len(want) == 1 and have[:1] != want and _words(vendor)[:1] != have[:1]:
        return False  # one common word in the middle of a name, like "core", proves nothing
    return bool(want) and any(have[i:i + len(want)] == want for i in range(len(have) - len(want) + 1))


def check(programs, feed, days=120, today=None):
    if not programs:
        return [Finding("threats", "info", "Could not read the programs on this computer, so none were compared with the threat list.",
                        "Write your programs in a text file, one per line, and pass it with --programs.")]
    since = ((today or date.today()) - timedelta(days=days)).isoformat()
    recent = [v for v in feed["vulnerabilities"] if v["dateAdded"] >= since]
    hits = {}
    for v in recent:
        for p in programs:
            if matches(p, v["vendorProject"], v["product"]):
                hits.setdefault(p, []).append(v)
    out = []
    for p, vs in sorted(hits.items()):
        vs.sort(key=lambda v: v["dateAdded"], reverse=True)
        ransom = any(v.get("knownRansomwareCampaignUse") == "Known" for v in vs)
        out.append(Finding("threats", "high" if ransom else "medium",
                           f"{p}: attackers are using {'a flaw' if len(vs) == 1 else f'{len(vs)} flaws'} in this product"
                           f"{', some for ransomware' if ransom else ''}. Latest: {vs[0]['cveID']}, listed {vs[0]['dateAdded']}.",
                           "Update it today. This compares names, not versions, so you may already be safe if it's up to date."))
    return out or [Finding("threats", "ok", f"None of your {len(programs)} programs match the {len(recent)} flaws listed in the last {days} days.")]
