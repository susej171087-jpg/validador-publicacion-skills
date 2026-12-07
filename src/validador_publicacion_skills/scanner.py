"""Motor determinista de detección de referencias potencialmente privadas."""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re
from typing import Any, Iterable


DEFAULT_POLICY = {
    "forbidden_key_patterns": ["password", "secret", "token", "api[_-]?key", "private"],
    "forbidden_value_patterns": [
        "BEGIN [A-Z ]*PRIVATE KEY",
        "sk-[A-Za-z0-9_-]{12,}",
        "ghp_[A-Za-z0-9]{20,}",
    ],
}


@dataclass(frozen=True)
class Finding:
    path: str
    rule: str
    kind: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def _compile(patterns: Iterable[str]) -> list[re.Pattern[str]]:
    return [re.compile(pattern, re.IGNORECASE) for pattern in patterns]


def _path(parent: str, part: str) -> str:
    return f"{parent}.{part}" if parent else part


def scan_document(document: Any, policy: dict[str, list[str]] | None = None) -> list[Finding]:
    """Return ordered findings without retaining the matched sensitive value."""
    merged = {**DEFAULT_POLICY, **(policy or {})}
    key_rules = _compile(merged["forbidden_key_patterns"])
    value_rules = _compile(merged["forbidden_value_patterns"])
    findings: list[Finding] = []

    def visit(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for key, nested in value.items():
                child_path = _path(path, str(key))
                for rule in key_rules:
                    if rule.search(str(key)):
                        findings.append(Finding(child_path, rule.pattern, "key"))
                visit(nested, child_path)
        elif isinstance(value, list):
            for index, nested in enumerate(value):
                visit(nested, f"{path}[{index}]")
        elif isinstance(value, str):
            for rule in value_rules:
                if rule.search(value):
                    findings.append(Finding(path or "$", rule.pattern, "value"))

    visit(document, "")
    return findings
