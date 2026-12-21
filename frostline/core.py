from dataclasses import dataclass, asdict

LEVELS = ["ok", "info", "medium", "high"]


@dataclass
class Finding:
    check: str      # which check produced it
    level: str      # ok | info | medium | high
    title: str      # one plain sentence
    fix: str = ""   # what to do about it

    def __post_init__(self):
        if self.level not in LEVELS:
            raise ValueError(f"bad level {self.level!r}")

    def dict(self):
        return asdict(self)


def sort(findings):
    return sorted(findings, key=lambda f: -LEVELS.index(f.level))


def counts(findings):
    return {lv: sum(f.level == lv for f in findings) for lv in reversed(LEVELS)}
