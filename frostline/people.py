"""The questions no scanner can answer."""
from .core import Finding

QUESTIONS = [
    ("Does every email and admin account need a second step to sign in (MFA)?", "high", "Turn on MFA everywhere, starting with email. Passkeys or security keys are the strongest."),
    ("Before paying new bank details, does someone call a number you already had?", "high", "Make it a rule: no change to payment details without a phone call to a known number."),
    ("Do you have a backup that is kept offline?", "high", "Keep one copy unplugged or offline, so ransomware can't reach it."),
    ("Have you restored a file from that backup in the last 3 months?", "medium", "Test it. A backup you've never restored is a guess."),
    ("Do updates install by themselves on every computer?", "high", "Turn on automatic updates for the system, browsers and apps."),
    ("Is it written down who can shut off an account or a server in an emergency?", "medium", "Write a one-page plan with names and phone numbers, and print it."),
    ("Do you remove a person's access on the day they leave?", "medium", "Keep a list of every account and close them the same day."),
    ("Does your team have a code word for urgent requests by phone or video?", "medium", "Pick one in person. A cloned voice won't know it."),
]


def check(ask=input):
    out = []
    for q, level, fix in QUESTIONS:
        a = ask(f"{q} [y/n/skip] ").strip().lower()
        if a.startswith("y"):
            out.append(Finding("people", "ok", q.rstrip("?") + ": yes."))
        elif a.startswith("n"):
            out.append(Finding("people", level, q.rstrip("?") + ": no.", fix))
        else:
            out.append(Finding("people", "info", q.rstrip("?") + ": not answered.", fix))
    return out
