"""Static Dockerfile and GitHub Actions security checks."""
from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_CONFIG_BYTES = 1_000_000
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "vendor", "dist", "build"}


@dataclass(frozen=True)
class ConfigFinding:
    rule_id: str
    title: str
    severity: str
    path: str
    line: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _finding(
    rule: str, title: str, severity: str, path: Path, root: Path,
    line: int, evidence: str, fix: str,
) -> ConfigFinding:
    return ConfigFinding(
        rule, title, severity, path.relative_to(root).as_posix(),
        line, evidence[:180], fix,
    )


def _read(path: Path) -> str | None:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_CONFIG_BYTES:
            return None
        data = path.read_bytes()
        if b"\x00" in data:
            return None
        return data.decode("utf-8")
    except (OSError, UnicodeError):
        return None


def _dockerfile(path: Path, root: Path, text: str) -> list[ConfigFinding]:
    findings = []
    instructions = [
        (number, line.strip())
        for number, line in enumerate(text.splitlines(), 1)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    has_user = any(
        re.match(r"(?i)^USER\s+", line) for _, line in instructions
    )
    for number, line in instructions:
        if re.match(r"(?i)^FROM\s+[^\s]+:latest(?:\s|$)", line):
            findings.append(_finding(
                "VULNIX-DOCKER-LATEST", "Unpinned latest base image", "medium",
                path, root, number, "FROM image:latest",
                "Pin the base image to a reviewed version or immutable digest.",
            ))
        if re.match(r"(?i)^USER\s+root(?:\s|$)", line):
            findings.append(_finding(
                "VULNIX-DOCKER-ROOT", "Container explicitly runs as root", "high",
                path, root, number, "USER root",
                "Create and use a dedicated non-root user for the application.",
            ))
        if re.match(r"(?i)^ADD\s+https?://", line):
            findings.append(_finding(
                "VULNIX-DOCKER-REMOTE-ADD", "Remote URL used with ADD", "medium",
                path, root, number, "ADD https://…",
                "Download and verify artifacts in a separate controlled build step.",
            ))
        secret_arg = re.match(
            r"(?i)^(?:ARG|ENV)\s+[A-Z0-9_]*"
            r"(?:TOKEN|SECRET|PASSWORD|API_KEY)[A-Z0-9_]*\s*=",
            line,
        )
        if secret_arg:
            safe_line = re.sub(r"(?i)(=).*", r"\1[REDACTED]", line)[:180]
            findings.append(_finding(
                "VULNIX-DOCKER-SECRET-ARG", "Possible secret in Docker ARG/ENV",
                "high", path, root, number, safe_line,
                "Do not bake credentials into image layers; use runtime secret injection.",
            ))
    if not has_user and instructions:
        findings.append(_finding(
            "VULNIX-DOCKER-NO-USER", "No non-root USER instruction found", "medium",
            path, root, instructions[-1][0], "No USER instruction",
            "Add a dedicated non-root user and switch to it before the runtime command.",
        ))
    return findings


def _workflow(path: Path, root: Path, text: str) -> list[ConfigFinding]:
    findings = []
    lines = text.splitlines()
    permissions_seen = False
    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if re.match(r"^permissions\s*:", stripped):
            permissions_seen = True
        if re.match(r"^\s*(?:-\s*)?uses:\s*[^\s]+@(?:main|master|v?\d+)$", stripped):
            findings.append(_finding(
                "VULNIX-GHA-UNPINNED-ACTION",
                "GitHub Action is not pinned to a commit SHA", "medium",
                path, root, number, stripped[:160],
                "Pin third-party actions to a verified full commit SHA and document the version.",
            ))
        if "pull_request_target:" in stripped:
            findings.append(_finding(
                "VULNIX-GHA-PR-TARGET",
                "Privileged pull_request_target workflow", "high",
                path, root, number, "pull_request_target:",
                "Avoid checking out or executing untrusted pull-request code "
                "in privileged workflows.",
            ))
        event_expression = re.search(
            r"\$\{\{\s*github\.event\.(?:issue|comment|pull_request)", line
        )
        nearby_run = re.search(
            r"\brun\s*:", "\n".join(lines[max(0, number - 3):number])
        )
        if event_expression and nearby_run:
            findings.append(_finding(
                "VULNIX-GHA-SCRIPT-INJECTION",
                "Possible untrusted GitHub event data in shell", "high",
                path, root, number, "[untrusted GitHub event expression]",
                "Pass event data through environment variables and validate it; "
                "never interpolate it into shell source.",
            ))
    if not permissions_seen:
        findings.append(_finding(
            "VULNIX-GHA-NO-PERMISSIONS",
            "Workflow does not declare explicit token permissions", "medium",
            path, root, 1, "No top-level permissions block detected",
            "Declare least-privilege workflow permissions, such as contents: read.",
        ))
    return findings


def scan_configurations(target: Path) -> list[ConfigFinding]:
    """Audit supported Dockerfiles and GitHub Actions YAML without executing them."""
    root = target.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(str(target))
    findings = []
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = [
            directory for directory in dirs
            if directory not in SKIP_DIRS
            and not (current_path / directory).is_symlink()
        ]
        for filename in files:
            path = current_path / filename
            if path.is_symlink():
                continue
            is_docker = filename == "Dockerfile" or filename.startswith("Dockerfile.")
            relative = path.relative_to(root).as_posix()
            is_workflow = (
                relative.startswith(".github/workflows/")
                and filename.endswith((".yml", ".yaml"))
            )
            if not (is_docker or is_workflow):
                continue
            text = _read(path)
            if text is None:
                continue
            if is_docker:
                findings.extend(_dockerfile(path, root, text))
            else:
                findings.extend(_workflow(path, root, text))
    return sorted(findings, key=lambda item: (item.path, item.line, item.rule_id))
