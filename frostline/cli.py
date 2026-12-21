import argparse
import sys

from . import device, domain, message, model, people, report, secrets, signins
from .core import Finding, sort


def parser():
    p = argparse.ArgumentParser(prog="frostline", description="A security self-check for your own company. Runs on this computer.")
    s = p.add_subparsers(dest="cmd", required=True)
    c = s.add_parser("check", help="run the full self-check")
    c.add_argument("--domain", help="your company's domain, like yourcompany.ca")
    c.add_argument("--folder", help="a folder to search for leaked passwords and keys")
    c.add_argument("--signins", help="a sign-in log (CSV)")
    c.add_argument("--no-questions", action="store_true", help="skip the yes/no questions")
    c.add_argument("--ai", action="store_true", help="have the local model write a plan")
    c.add_argument("--out", default="frostline-report.html", help="where to save the report (.html or .json)")
    m = s.add_parser("message", help="check a suspicious email")
    m.add_argument("file", help="an .eml or .txt file, or - to paste it")
    m.add_argument("--trusted", nargs="*", default=[], help="domains you really deal with, to catch near copies")
    m.add_argument("--ai", action="store_true", help="also ask the local model")
    return p


def run_check(a):
    found = device.check_all()
    if a.domain:
        found += domain.check_all(a.domain)
    if a.folder:
        found += secrets.check(a.folder)
    if a.signins:
        found += signins.check(a.signins)
    if not a.no_questions:
        found += people.check()
    plan = ""
    if a.ai:
        try:
            plan = model.plan(found)
        except model.ModelError as e:
            print(f"No AI plan this time: {e}\n", file=sys.stderr)
    print(report.text(found))
    if plan:
        print("\nPLAN (from the AI on this computer)\n" + plan)
    report.save(found, a.out, plan)
    print(f"\nSaved to {a.out}. Keep it private.")
    return 1 if any(f.level == "high" for f in found) else 0


def run_message(a):
    if a.file == "-":
        raw = sys.stdin.read()
    else:
        with open(a.file, encoding="utf-8", errors="replace") as f:
            raw = f.read()
    found = sort(message.check(raw, [domain.clean(t) for t in a.trusted]))
    level = found[0].level
    if a.ai:
        try:
            opinion, why = model.judge(raw)
            level = message.combine(level, opinion)
            found.append(Finding("message", opinion, "The local AI says: " + why))
        except model.ModelError as e:
            print(f"The AI wasn't used: {e}\n", file=sys.stderr)
    print({"high": "LIKELY A SCAM", "medium": "BE CAREFUL"}.get(level, "NO CLEAR SIGNS") + "\n")
    for f in found:
        print("- " + f.title)
    print("\n" + message.RULE)
    return 1 if level == "high" else 0


def main(argv=None):
    a = parser().parse_args(argv)
    try:
        return (run_check if a.cmd == "check" else run_message)(a)
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
