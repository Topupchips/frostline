"""Checks on your company's domain. Everything here is a public lookup or one normal page visit."""
import http.client
import re
import socket
import ssl
import time

from .core import Finding

DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


class LookupFailed(Exception):
    pass


def clean(domain):
    d = re.sub(r"^https?://", "", domain.strip().lower()).split("/")[0].rstrip(".")
    if not DOMAIN.match(d):
        raise ValueError(f"{domain!r} doesn't look like a domain. Try something like yourcompany.ca")
    return d


def lookup(name, kind):
    """DNS answers as strings. [] means there is no such record; LookupFailed means we could not tell."""
    import dns.exception
    import dns.resolver
    try:
        ans = dns.resolver.resolve(name, kind, lifetime=4)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []
    except dns.exception.DNSException as e:
        raise LookupFailed(str(e)) from e
    if kind == "TXT":
        return [b"".join(r.strings).decode("utf-8", "replace") for r in ans]
    return [r.to_text() for r in ans]


def check_email(domain, lookup=lookup):
    """Can a scammer send email that looks like it came from you?"""
    try:
        spf = [t for t in lookup(domain, "TXT") if t.lower().startswith("v=spf1")]
        dmarc = [t for t in lookup("_dmarc." + domain, "TXT") if t.lower().startswith("v=dmarc1")]
    except LookupFailed:
        return [Finding("email", "info", f"Could not look up the email records for {domain}. Check your connection and run it again.")]
    out = []
    if not spf:
        out.append(Finding("email", "high", f"{domain} has no SPF record, so nothing lists who may send email as you.",
                           "Add the SPF record your email provider gives you."))
    elif len(spf) > 1:
        out.append(Finding("email", "medium", f"{domain} has {len(spf)} SPF records. Only one is allowed, so mail servers may ignore them all.",
                           "Merge them into one record."))
    elif re.search(r"(^|\s)\+?all(\s|$)", spf[0].lower()):
        out.append(Finding("email", "high", "Your SPF record allows anyone in the world to send as you.", "Change the ending to ~all or -all."))
    else:
        out.append(Finding("email", "ok", "SPF is set up."))
    m = re.search(r"(?:^|;)\s*p\s*=\s*(\w+)", dmarc[0].lower()) if dmarc else None
    policy = m.group(1) if m else None
    if policy in ("quarantine", "reject"):
        out.append(Finding("email", "ok", f"DMARC is set to {policy}, so fake email from your domain gets stopped."))
    elif policy == "none":
        out.append(Finding("email", "medium", "DMARC is only watching. Fake email from your domain still gets delivered.",
                           "Read the DMARC reports for a few weeks, then move p=none to p=quarantine, then p=reject."))
    else:
        out.append(Finding("email", "high", f"{domain} has no working DMARC record, so scammers can put your address in the From line.",
                           "Add a DMARC record. Start with p=none and a report address, then tighten it."))
    return out


def lookalikes(domain):
    """Domains one small slip away from yours, the kind used in fake invoices."""
    name, _, rest = domain.partition(".")
    out = set()
    for i, ch in enumerate(name):
        out.add(name[:i] + ch + name[i:])                       # doubled letter
        out.add(name[:i] + name[i + 1:])                        # missing letter
        if i + 1 < len(name):
            out.add(name[:i] + name[i + 1] + ch + name[i + 2:])  # swapped letters
        for a, b in (("l", "1"), ("i", "l"), ("o", "0"), ("e", "3"), ("m", "rn"), ("w", "vv")):
            if ch == a:
                out.add(name[:i] + b + name[i + 1:])
    out.add(name + "s")
    found = {f"{n}.{rest}" for n in out} | {f"{name}.{t}" for t in ("ca", "com", "co", "net")}
    return sorted(d for d in found if d != domain and DOMAIN.match(d))


def check_lookalikes(domain, lookup=lookup, limit=80):
    taken, unsure = [], 0
    todo = lookalikes(domain)[:limit]
    for d in todo:
        try:
            if lookup(d, "NS"):
                taken.append(d)
        except LookupFailed:
            unsure += 1
    if unsure > len(todo) / 2:
        return [Finding("lookalikes", "info", "Could not check lookalike domains. Check your connection and run it again.")]
    if not taken:
        return [Finding("lookalikes", "ok", f"None of the {len(todo)} lookalike domains checked are registered.")]
    shown = ", ".join(taken[:8]) + (f" and {len(taken) - 8} more" if len(taken) > 8 else "")
    return [Finding("lookalikes", "medium", f"{len(taken)} domains that look like yours are registered: {shown}.",
                    "Some may be real businesses. Check who owns them, warn your staff and customers, and buy the closest free ones.")]


def fetch(domain):
    """One ordinary HTTPS visit. Returns (headers, certificate expiry as a unix time)."""
    ctx = ssl.create_default_context()
    c = http.client.HTTPSConnection(domain, timeout=8, context=ctx)
    try:
        c.connect()
        expiry = ssl.cert_time_to_seconds(c.sock.getpeercert()["notAfter"])
        c.request("GET", "/", headers={"User-Agent": "frostline-self-check"})
        r = c.getresponse()
        return {k.lower(): v for k, v in r.getheaders()}, expiry
    finally:
        c.close()


def check_website(domain, fetch=fetch, now=None):
    try:
        headers, expiry = fetch(domain)
    except ssl.SSLCertVerificationError as e:
        return [Finding("website", "high", f"The security certificate for {domain} is not valid: {e.verify_message}.",
                        "Renew or fix the certificate with your web host.")]
    except (OSError, http.client.HTTPException, socket.timeout) as e:
        return [Finding("website", "info", f"Could not open https://{domain} ({type(e).__name__}).")]
    out = []
    days = int((expiry - (now or time.time())) / 86400)
    out.append(Finding("website", "medium", f"Your website certificate runs out in {days} days.", "Turn on automatic renewal.")
               if days < 14 else Finding("website", "ok", f"The website certificate is valid for {days} more days."))
    if "strict-transport-security" not in headers:
        out.append(Finding("website", "medium", "Your site doesn't force a secure connection (no HSTS header).",
                           "Ask your web host to turn on HSTS."))
    leaks = [f"{h}: {headers[h]}" for h in ("server", "x-powered-by") if re.search(r"\d+\.\d+", headers.get(h, ""))]
    if leaks:
        out.append(Finding("website", "medium", f"Your site tells everyone its software version ({'; '.join(leaks)}).",
                           "Hide version numbers. Automated tools use them to pick an attack."))
    return out


def reachable(domain, lookup=lookup):
    """True only if DNS can see the domain at all. Without this, a broken network looks like missing records."""
    try:
        return any(lookup(domain, kind) for kind in ("NS", "A", "MX"))
    except LookupFailed:
        return False


def check_all(domain, lookup=lookup, fetch=fetch):
    d = clean(domain)
    if not reachable(d, lookup):
        return [Finding("domain", "info", f"Could not find {d} online, so the domain checks were skipped.",
                        "Check the spelling and your internet connection, then run it again.")]
    return [*check_email(d, lookup), *check_lookalikes(d, lookup), *check_website(d, fetch)]
