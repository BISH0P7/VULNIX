from pathlib import Path

from vulnix.configuration import scan_configurations


def test_flags_dockerfile_risks(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM python:latest\nARG API_TOKEN=example-secret-value\nUSER root\n",
        encoding="utf-8",
    )
    findings = scan_configurations(tmp_path)
    rules = {item.rule_id for item in findings}
    assert "VULNIX-DOCKER-LATEST" in rules
    assert "VULNIX-DOCKER-SECRET-ARG" in rules
    assert "VULNIX-DOCKER-ROOT" in rules
    assert "VULNIX-DOCKER-NO-USER" not in rules
    assert "example-secret-value" not in str(findings)


def test_flags_missing_non_root_user(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM alpine:3.20\nCMD [\"app\"]\n")
    findings = scan_configurations(tmp_path)
    assert "VULNIX-DOCKER-NO-USER" in {item.rule_id for item in findings}


def test_flags_workflow_permissions_and_unpinned_action(tmp_path: Path) -> None:
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "build.yml").write_text(
        "name: build\non: push\njobs:\n  test:\n    steps:\n"
        "      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    findings = scan_configurations(tmp_path)
    rules = {item.rule_id for item in findings}
    assert "VULNIX-GHA-NO-PERMISSIONS" in rules
    assert "VULNIX-GHA-UNPINNED-ACTION" in rules


def test_flags_pull_request_target(tmp_path: Path) -> None:
    workflow = tmp_path / ".github" / "workflows"
    workflow.mkdir(parents=True)
    (workflow / "pr.yml").write_text(
        "permissions:\n  contents: read\non:\n  pull_request_target:\n",
        encoding="utf-8",
    )
    findings = scan_configurations(tmp_path)
    assert "VULNIX-GHA-PR-TARGET" in {item.rule_id for item in findings}


def test_skips_symlinked_dockerfile(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.write_text("FROM alpine:latest\n")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Dockerfile").symlink_to(outside)
    assert scan_configurations(repo) == []
