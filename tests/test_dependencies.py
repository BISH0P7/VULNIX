from pathlib import Path

from vulnix.dependencies import check_osv, collect_dependencies


def test_collects_pinned_python_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "requests==2.31.0\nflask>=3.0\n# comment\n", encoding="utf-8"
    )
    dependencies = collect_dependencies(tmp_path)
    assert [(item.name, item.version, item.ecosystem) for item in dependencies] == [
        ("requests", "2.31.0", "PyPI")
    ]


def test_collects_poetry_lock_packages(tmp_path: Path) -> None:
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "urllib3"\nversion = "2.0.7"\n',
        encoding="utf-8",
    )
    dependencies = collect_dependencies(tmp_path)
    assert len(dependencies) == 1
    assert dependencies[0].name == "urllib3"
    assert dependencies[0].version == "2.0.7"


def test_collects_npm_lock_packages(tmp_path: Path) -> None:
    (tmp_path / "package-lock.json").write_text(
        '{"lockfileVersion": 3, "packages": {'
        '"": {"name": "demo"}, '
        '"node_modules/lodash": {"version": "4.17.20"}'
        '}}',
        encoding="utf-8",
    )
    dependencies = collect_dependencies(tmp_path)
    assert len(dependencies) == 1
    assert dependencies[0].name == "lodash"
    assert dependencies[0].ecosystem == "npm"


def test_collects_exact_project_dependencies(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["httpx==0.27.0", "click>=8"]\n',
        encoding="utf-8",
    )
    dependencies = collect_dependencies(tmp_path)
    assert [(item.name, item.version) for item in dependencies] == [("httpx", "0.27.0")]


def test_empty_osv_batch_does_not_make_request() -> None:
    assert check_osv([]) == []


def test_skips_node_modules(tmp_path: Path) -> None:
    nested = tmp_path / "node_modules" / "demo"
    nested.mkdir(parents=True)
    (nested / "package-lock.json").write_text(
        '{"packages":{"node_modules/demo":{"version":"1.0.0"}}}',
        encoding="utf-8",
    )
    assert collect_dependencies(tmp_path) == []
