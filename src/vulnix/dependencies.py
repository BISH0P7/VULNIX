"""Dependency inventory and opt-in OSV vulnerability checks."""
from __future__ import annotations

import json
import re
import tomllib
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path

MAX_MANIFEST_BYTES = 2_000_000
OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"


@dataclass(frozen=True)
class Dependency:
    name: str
    version: str
    ecosystem: str
    source: str


@dataclass(frozen=True)
class DependencyFinding:
    package: str
    version: str
    ecosystem: str
    source: str
    advisory_id: str
    aliases: list[str]
    summary: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


def _read_text(path: Path) -> str | None:
    try:
        if path.is_symlink() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return None
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _python_requirement(value: str, source: str) -> Dependency | None:
    value = value.split(";", 1)[0].strip()
    match = re.match(
        r"([A-Za-z0-9_.-]+)\s*(?:\[[^]]+\])?\s*(===|==)\s*([A-Za-z0-9_.+!-]+)",
        value,
    )
    if not match or "*" in match.group(3):
        return None
    return Dependency(match.group(1), match.group(3), "PyPI", source)


def _parse_requirements(path: Path, text: str) -> list[Dependency]:
    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:")):
            continue
        item = _python_requirement(line, path.name)
        if item:
            found.append(item)
    return found


def _parse_pyproject(path: Path, text: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    project = data.get("project", {})
    found = []
    for requirement in project.get("dependencies", []):
        item = _python_requirement(requirement, path.name)
        if item:
            found.append(item)
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    for name, spec in poetry.items():
        if name.lower() == "python" or not isinstance(spec, (str, dict)):
            continue
        version = spec if isinstance(spec, str) else spec.get("version", "")
        match = re.search(r"(?:==|^)([0-9][A-Za-z0-9_.+!-]*)$", version.strip())
        if match and "*" not in match.group(1):
            found.append(Dependency(name, match.group(1), "PyPI", path.name))
    return found


def _parse_poetry_lock(path: Path, text: str) -> list[Dependency]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    return [
        Dependency(item["name"], item["version"], "PyPI", path.name)
        for item in data.get("package", [])
        if item.get("name") and item.get("version")
    ]


def _parse_package_lock(path: Path, text: str) -> list[Dependency]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return []
    found = []
    packages = data.get("packages", {})
    if isinstance(packages, dict):
        for location, item in packages.items():
            if not location or not isinstance(item, dict):
                continue
            name = item.get("name") or location.rsplit("node_modules/", 1)[-1]
            version = item.get("version")
            if name and version:
                found.append(Dependency(name, version, "npm", path.name))
    if not found:
        def walk(items: dict) -> None:
            for name, item in items.items():
                if not isinstance(item, dict):
                    continue
                if item.get("version"):
                    found.append(Dependency(name, item["version"], "npm", path.name))
                walk(item.get("dependencies", {}))
        walk(data.get("dependencies", {}))
    return found


def collect_dependencies(target: Path) -> list[Dependency]:
    """Collect exact, resolvable versions from supported manifests and lockfiles."""
    root = target.resolve(strict=True)
    if not root.is_dir():
        raise NotADirectoryError(str(target))

    collected: dict[tuple[str, str, str], Dependency] = {}
    for path in root.rglob("*"):
        if path.is_symlink() or any(
            part in {".git", ".venv", "venv", "node_modules", "vendor", "dist", "build"}
            for part in path.parts
        ):
            continue
        if not path.is_file():
            continue
        name = path.name
        if not (
            name.startswith("requirements") and name.endswith(".txt")
            or name in {"pyproject.toml", "poetry.lock", "package-lock.json"}
        ):
            continue
        text = _read_text(path)
        if text is None:
            continue
        if name.startswith("requirements"):
            items = _parse_requirements(path, text)
        elif name == "pyproject.toml":
            items = _parse_pyproject(path, text)
        elif name == "poetry.lock":
            items = _parse_poetry_lock(path, text)
        else:
            items = _parse_package_lock(path, text)
        for item in items:
            key = (item.ecosystem.lower(), item.name.lower(), item.version)
            collected[key] = item
    return sorted(
        collected.values(),
        key=lambda item: (item.ecosystem, item.name.lower(), item.version),
    )


def check_osv(dependencies: list[Dependency], timeout: float = 15.0) -> list[DependencyFinding]:
    """Query OSV with package coordinates only; no repository files are transmitted."""
    if not dependencies:
        return []
    queries = [
        {"package": {"name": item.name, "ecosystem": item.ecosystem}, "version": item.version}
        for item in dependencies
    ]
    payload = json.dumps({"queries": queries}).encode("utf-8")
    request = urllib.request.Request(
        OSV_BATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "VULNIX/0.2.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            result = json.loads(response.read().decode("utf-8"))
    except (
        urllib.error.URLError, TimeoutError, OSError, UnicodeError, json.JSONDecodeError
    ) as exc:
        raise RuntimeError(f"OSV query failed: {exc}") from exc

    findings = []
    for dependency, response in zip(dependencies, result.get("results", []), strict=False):
        for advisory in response.get("vulns", []):
            summary = (
                advisory.get("summary")
                or advisory.get("details")
                or "Known vulnerability reported by OSV"
            ).splitlines()[0][:240]
            findings.append(DependencyFinding(
                package=dependency.name,
                version=dependency.version,
                ecosystem=dependency.ecosystem,
                source=dependency.source,
                advisory_id=advisory.get("id", "OSV-UNKNOWN"),
                aliases=advisory.get("aliases", []),
                summary=summary,
            ))
    return findings
