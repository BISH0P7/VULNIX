"""Read-only, local secret detection for VULNIX."""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_FILE_BYTES = 1_000_000
MAX_FILES = 50_000
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    ".tox", ".mypy_cache", ".pytest_cache", "node_modules", "vendor",
    "dist", "build", ".next", ".idea", ".vscode",
}
SKIP_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip",
    ".gz", ".tar", ".7z", ".rar", ".exe", ".dll", ".so", ".dylib",
    ".class", ".jar", ".pyc", ".db", ".sqlite", ".mp4", ".mp3",
}


@dataclass(frozen=True)
class SecretFinding:
    rule_id: str
    title: str
    severity: str
    confidence: str
    path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: str
    confidence: str
    remediation: str


RULES = (
    SecretRule(
        "VULNIX-SECRET-PRIVATE-KEY", "Private key material",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        "critical", "high",
        "Remove the private key from the repository, rotate it if exposed, "
        "and use a secret manager.",
    ),
    SecretRule(
        "VULNIX-SECRET-AWS-ACCESS-KEY", "AWS access key identifier",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "high", "high",
        "Revoke or rotate the exposed AWS key and store replacement credentials "
        "outside source control.",
    ),
    SecretRule(
        "VULNIX-SECRET-GITHUB-TOKEN", "GitHub token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        "critical", "high",
        "Revoke the token in GitHub settings and replace it with a least-privilege secret.",
    ),
    SecretRule(
        "VULNIX-SECRET-SLACK-TOKEN", "Slack token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b"),
        "high", "high",
        "Revoke the Slack token and store replacement credentials in a secret manager.",
    ),
    SecretRule(
        "VULNIX-SECRET-GENERIC-ASSIGNMENT", "Possible hard-coded credential",
        re.compile(
            r"(?i)\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"
            r"password|passwd|secret[_-]?key)\b\s*[:=]\s*"
            r"(['\"])([^'\"]{12,})\1"
        ),
        "high", "medium",
        "Confirm whether the value is a credential. If real, rotate it and load it "
        "from an environment variable or secret manager.",
    ),
)


def _is_probably_binary(data: bytes) -> bool:
    return b"\x00" in data


def _display_evidence(line: str) -> str:
    """Redact every detected value on a line before it can enter a finding."""
    safe = line.rstrip("\r\n")
    for rule in RULES:
        if rule.rule_id == "VULNIX-SECRET-GENERIC-ASSIGNMENT":
            safe = rule.pattern.sub(lambda match: match.group(0).replace(
                match.group(2), "[REDACTED]"
            ), safe)
        else:
            safe = rule.pattern.sub("[REDACTED]", safe)
    if len(safe) > 180:
        safe = safe[:177] + "..."
    return safe


def scan_file(path: Path, root: Path) -> list[SecretFinding]:
    """Scan one eligible text file. Unreadable/oversized files are skipped safely."""
    try:
        if path.is_symlink() or path.suffix.lower() in SKIP_SUFFIXES:
            return []
        data = path.read_bytes()
        if len(data) > MAX_FILE_BYTES or _is_probably_binary(data):
            return []
        text = data.decode("utf-8")
    except (OSError, UnicodeError):
        return []

    findings: list[SecretFinding] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        evidence = _display_evidence(line)
        for rule in RULES:
            for _match in rule.pattern.finditer(line):
                findings.append(SecretFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    path=path.relative_to(root).as_posix(),
                    line=line_number,
                    evidence=evidence,
                    remediation=rule.remediation,
                ))
    return findings


def scan_directory(target: Path) -> list[SecretFinding]:
    """Recursively scan a directory without following symlinks or executing files."""
    root = target.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(f"scan target is not a directory: {target}")

    findings: list[SecretFinding] = []
    visited = 0
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = [
            name for name in dirs
            if name not in SKIP_DIRS and not (current_path / name).is_symlink()
        ]
        for filename in files:
            visited += 1
            if visited > MAX_FILES:
                return sorted(findings, key=lambda item: (item.path, item.line, item.rule_id))
            findings.extend(scan_file(current_path / filename, root))
    return sorted(findings, key=lambda item: (item.path, item.line, item.rule_id))
