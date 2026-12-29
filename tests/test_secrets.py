from pathlib import Path

from vulnix.secrets import scan_directory


def test_detects_and_redacts_aws_key(tmp_path: Path) -> None:
    secret = "AKIA1234567890ABCDEF"
    (tmp_path / "settings.py").write_text(f'AWS_KEY = "{secret}"\n', encoding="utf-8")

    findings = scan_directory(tmp_path)

    assert len(findings) == 1
    assert findings[0].rule_id == "VULNIX-SECRET-AWS-ACCESS-KEY"
    assert findings[0].path == "settings.py"
    assert findings[0].line == 1
    assert secret not in findings[0].evidence


def test_detects_generic_assignment_without_exposing_value(tmp_path: Path) -> None:
    secret = "not-a-real-secret-value-123"
    (tmp_path / "config.env").write_text(f'client_secret="{secret}"\n', encoding="utf-8")

    findings = scan_directory(tmp_path)

    assert any(item.rule_id == "VULNIX-SECRET-GENERIC-ASSIGNMENT" for item in findings)
    assert all(secret not in item.evidence for item in findings)


def test_detects_private_key_header(tmp_path: Path) -> None:
    (tmp_path / "key.pem").write_text(
        "-----BEGIN PRIVATE KEY-----\nplaceholder\n", encoding="utf-8"
    )
    findings = scan_directory(tmp_path)
    assert any(item.rule_id == "VULNIX-SECRET-PRIVATE-KEY" for item in findings)


def test_skips_common_generated_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "config.js").write_text('token = "ghp_' + "A" * 36 + '"', encoding="utf-8")
    assert scan_directory(tmp_path) == []


def test_skips_binary_and_oversized_files(tmp_path: Path) -> None:
    (tmp_path / "image.bin").write_bytes(b"\x00AKIA1234567890ABCDEF")
    (tmp_path / "large.txt").write_bytes(b"x" * 1_000_001)
    assert scan_directory(tmp_path) == []

def test_redacts_multiple_secrets_on_same_line(tmp_path: Path) -> None:
    first = "AKIA1234567890ABCDEF"
    second = "ghp_" + "A" * 36
    (tmp_path / "multi.txt").write_text(
        f'aws="{first}" token="{second}"\\n', encoding="utf-8"
    )
    findings = scan_directory(tmp_path)
    assert len(findings) == 2
    assert all(first not in item.evidence and second not in item.evidence for item in findings)
