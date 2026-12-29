import json
from pathlib import Path

from vulnix.cli import main


def test_audit_json_combines_local_scanners(tmp_path: Path, capsys) -> None:
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\n", encoding="utf-8")
    code = main(["audit", str(tmp_path), "--format", "json"])
    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output["scanner"] == "vulnix"
    assert any(item["rule_id"] == "VULNIX-DOCKER-LATEST"
               for item in output["findings"])


def test_sarif_output_has_required_top_level_fields(tmp_path: Path, capsys) -> None:
    (tmp_path / "Dockerfile").write_text("FROM alpine:latest\n", encoding="utf-8")
    code = main(["audit", str(tmp_path), "--format", "sarif"])
    output = json.loads(capsys.readouterr().out)
    assert code == 1
    assert output["version"] == "2.1.0"
    assert output["runs"][0]["tool"]["driver"]["name"] == "VULNIX"


def test_scan_returns_two_for_missing_target(tmp_path: Path, capsys) -> None:
    code = main(["scan", str(tmp_path / "missing")])
    assert code == 2
    assert "does not exist" in capsys.readouterr().err
