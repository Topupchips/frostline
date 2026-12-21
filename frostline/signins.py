"""Looks through a sign-in log for the patterns the Cyber Centre tells companies to watch for.

CSV columns: time (ISO 8601), user, ip, result (success or fail). Optional: country.
"""
import csv
from collections import defaultdict
from datetime import datetime, timedelta

from .core import Finding

NEED = {"time", "user", "ip", "result"}


def _when(text):
    t = datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    return t.replace(tzinfo=None) - t.utcoffset() if t.tzinfo else t


def read(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f)
        r.fieldnames = [(n or "").strip().lower() for n in r.fieldnames or []]
        if NEED - set(r.fieldnames):
            raise ValueError(f"the log is missing these columns: {', '.join(sorted(NEED - set(r.fieldnames)))}")
        rows = []
        for i, x in enumerate(r, 2):
            try:
                rows.append({"t": _when(x["time"]), "user": x["user"].strip().lower(), "ip": x["ip"].strip(),
                             "ok": x["result"].strip().lower() in ("success", "ok", "succeeded"),
                             "country": (x.get("country") or "").strip()})
            except (ValueError, AttributeError) as e:
                raise ValueError(f"line {i} of the log could not be read: {e}") from e
    return sorted(rows, key=lambda x: x["t"])


def check(path, fails=8, spray=5, window=timedelta(minutes=30)):
    rows = read(path)
    if not rows:
        return [Finding("sign-ins", "info", "The sign-in log is empty.")]
    out = []
    by_user, by_ip = defaultdict(list), defaultdict(list)
    for x in rows:
        by_user[x["user"]].append(x)
        by_ip[x["ip"]].append(x)

    for user, xs in by_user.items():
        for i, x in enumerate(xs):          # many failures, then in
            if x["ok"]:
                n = 0
                for y in reversed(xs[:i]):
                    if y["ok"] or x["t"] - y["t"] > window:
                        break
                    n += 1
                if n >= fails:
                    out.append(Finding("sign-ins", "high", f"{user}: {n} failed sign-ins, then a successful one at {x['t']:%Y-%m-%d %H:%M}.",
                                       "Treat it as a break-in until proven otherwise: sign the account out everywhere, reset the password and check its mail rules."))
                    break
        good = [x for x in xs if x["ok"] and x["country"]]
        for a, b in zip(good, good[1:]):    # two countries, too close together
            if a["country"] != b["country"] and b["t"] - a["t"] < timedelta(hours=2):
                out.append(Finding("sign-ins", "high", f"{user}: signed in from {a['country']} and {b['country']} within two hours.",
                                   "Ask the person. A VPN can explain it. If not, lock the account."))
                break

    for ip, xs in by_ip.items():            # one address trying many accounts
        bad = [x for x in xs if not x["ok"]]
        start = 0
        for end in range(len(bad)):
            while bad[end]["t"] - bad[start]["t"] > window:
                start += 1
            users = {x["user"] for x in bad[start:end + 1]}
            if len(users) >= spray:
                total = len({x["user"] for x in bad})
                out.append(Finding("sign-ins", "high", f"{ip} failed to sign in to {total} different accounts.",
                                   "Block the address and make sure every one of those accounts uses MFA."))
                break
    return out or [Finding("sign-ins", "ok", f"Nothing suspicious in {len(rows)} sign-ins.")]
