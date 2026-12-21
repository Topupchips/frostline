"""Checks a suspicious email (.eml or plain text)."""
import re
from email import message_from_string, policy
from email.utils import parseaddr

from .core import Finding, LEVELS
from .domain import lookalikes

SIGNS = [
    ("high", r"\b(?:new|updated?|chang\w+)\b.{0,40}\b(?:bank\w*|account (?:number|details)|payment details|direct deposit)", "It asks you to use new bank or payment details."),
    ("high", r"\bgift cards?\b", "It asks for gift cards."),
    ("high", r"\b(?:verify|confirm|update)\b.{0,30}\b(?:password|login|credentials|account)\b", "It asks you to confirm a login."),
    ("medium", r"\b(?:urgent|immediately|right away|within \d+ hours|before end of day|asap)\b", "It rushes you."),
    ("medium", r"\b(?:don'?t (?:tell|call|mention)|keep this (?:between us|confidential)|can'?t talk|in a meeting)\b", "It tries to stop you checking with someone."),
]
RULE = "Don't reply or click. Call the person on a number you already had, not one from the message."


def _body(msg):
    part = msg.get_body(preferencelist=("plain", "html")) if hasattr(msg, "get_body") else None
    try:
        text = part.get_content() if part else str(msg.get_payload())
    except (LookupError, KeyError):
        text = str(part.get_payload())
    return re.sub(r"<[^>]+>", " ", text)


def check(raw, trusted=()):
    msg = message_from_string(raw, policy=policy.default)
    has_headers = bool(msg.get("From"))
    body = _body(msg) if has_headers else raw
    text = re.sub(r"\s+", " ", f"{msg.get('Subject', '') if has_headers else ''} {body}")
    out = [Finding("message", lv, title, RULE) for lv, rx, title in SIGNS if re.search(rx, text, re.I)]
    if has_headers:
        sender = parseaddr(str(msg["From"]))[1].rpartition("@")[2].lower()
        reply = parseaddr(str(msg.get("Reply-To", "")))[1].rpartition("@")[2].lower()
        if reply and reply != sender:
            out.append(Finding("message", "high", f"Replies go to {reply}, not {sender}.", RULE))
        for t in trusted:
            if sender in lookalikes(t):
                out.append(Finding("message", "high", f"The sender's domain {sender} is a near copy of {t}.", RULE))
        if re.search(r"\b(?:spf|dkim|dmarc)=fail", str(msg.get("Authentication-Results", "")), re.I):
            out.append(Finding("message", "high", "The email failed its sender checks.", RULE))
    return out or [Finding("message", "info", "No common warning signs found. That doesn't prove it's safe.",
                           "If it involves money or a login, call the person anyway.")]


def combine(rules_level, model_level):
    """The model may raise the alarm, never lower it: a scam email can contain text aimed at the AI."""
    if model_level not in LEVELS:
        return rules_level
    return max(rules_level, model_level, key=LEVELS.index)
