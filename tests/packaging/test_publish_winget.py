"""Packaging and distribution tests for WinGet (tests/packaging/test_publish_winget.py).

Verifies manifest rendering, template validation, and CLI parameter handling.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(script_name: str):
    module_path = REPO_ROOT / "scripts" / script_name
    spec = importlib.util.spec_from_file_location(script_name.replace(".py", ""), module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.packaging
def test_winget_render_manifests(tmp_path, monkeypatch):
    import shutil

    publish_winget = _load_module("publish_winget.py")
    dist_winget = tmp_path / "dist" / "winget"
    winget_dir = tmp_path / "packaging" / "winget"
    shutil.copytree(REPO_ROOT / "packaging" / "winget", winget_dir)
    monkeypatch.setattr(publish_winget, "DIST_WINGET", dist_winget)
    monkeypatch.setattr(publish_winget, "WINGET_DIR", winget_dir)

    version = "5.1.0"
    test_sha = "B0CB6DF0F3698CD5EEB84041B2AA97AD203DCD30299FEFBB400FB21C596DAEE1"

    singleton_file, multi_dir = publish_winget.render_manifests(version, test_sha)

    # 1. Verify singleton manifest
    assert singleton_file.exists()
    singleton_text = singleton_file.read_text(encoding="utf-8")
    assert "winget-manifest.singleton.1.28.0.schema.json" in singleton_text
    assert "ManifestVersion: 1.28.0" in singleton_text
    assert "PrivacyUrl: https://github.com/farman20ali/kport/blob/main/PRIVACY.md" in singleton_text
    assert f"PackageVersion: {version}" in singleton_text
    assert "PackageIdentifier: AlienHub.kport" in singleton_text
    assert "InstallerType: nullsoft" in singleton_text
    assert "Silent: /S" in singleton_text
    assert test_sha in singleton_text
    assert f"https://github.com/farman20ali/kport/releases/download/v{version}/kport-{version}-setup.exe" in singleton_text

    # 2. Verify multi-file manifest
    assert multi_dir.exists()
    version_file = multi_dir / "AlienHub.kport.yaml"
    installer_file = multi_dir / "AlienHub.kport.installer.yaml"
    locale_file = multi_dir / "AlienHub.kport.locale.en-US.yaml"

    assert version_file.exists()
    assert installer_file.exists()
    assert locale_file.exists()

    version_text = version_file.read_text(encoding="utf-8")
    assert "winget-manifest.version.1.28.0.schema.json" in version_text
    assert "ManifestVersion: 1.28.0" in version_text

    installer_text = installer_file.read_text(encoding="utf-8")
    assert "winget-manifest.installer.1.28.0.schema.json" in installer_text
    assert "ManifestVersion: 1.28.0" in installer_text
    assert "InstallerType: nullsoft" in installer_text
    assert test_sha in installer_text
    assert "Silent: /S" in installer_text

    locale_text = locale_file.read_text(encoding="utf-8")
    assert "winget-manifest.defaultLocale.1.28.0.schema.json" in locale_text
    assert "ManifestVersion: 1.28.0" in locale_text
    assert "PrivacyUrl: https://github.com/farman20ali/kport/blob/main/PRIVACY.md" in locale_text


@pytest.mark.packaging
def test_winget_fallback_templates_and_privacy_policy(tmp_path, monkeypatch):
    publish_winget = _load_module("publish_winget.py")
    dist_winget = tmp_path / "dist" / "winget"
    monkeypatch.setattr(publish_winget, "DIST_WINGET", dist_winget)
    monkeypatch.setattr(publish_winget, "WINGET_DIR", tmp_path / "missing_winget_dir")

    singleton_file, multi_dir = publish_winget.render_manifests("5.3.0", "A" * 64)
    assert "ManifestVersion: 1.28.0" in singleton_file.read_text(encoding="utf-8")
    assert "winget-manifest.version.1.28.0.schema.json" in (multi_dir / "AlienHub.kport.yaml").read_text(encoding="utf-8")
    assert "winget-manifest.installer.1.28.0.schema.json" in (multi_dir / "AlienHub.kport.installer.yaml").read_text(encoding="utf-8")
    locale_text = (multi_dir / "AlienHub.kport.locale.en-US.yaml").read_text(encoding="utf-8")
    assert "winget-manifest.defaultLocale.1.28.0.schema.json" in locale_text
    assert "PrivacyUrl: https://github.com/farman20ali/kport/blob/main/PRIVACY.md" in locale_text
    assert (REPO_ROOT / "PRIVACY.md").exists()


@pytest.mark.packaging
def test_winget_installer_template_and_windows_packaging_hardening():
    installer_tmpl = (REPO_ROOT / "packaging" / "winget" / "AlienHub.kport.installer.yaml.template").read_text(encoding="utf-8")
    assert "Scope: machine" in installer_tmpl
    assert "UpgradeBehavior: install" in installer_tmpl
    assert "- kport" in installer_tmpl
    assert "AppsAndFeaturesEntries:" in installer_tmpl

    nsi_text = (REPO_ROOT / "packaging" / "windows" / "installer.nsi").read_text(encoding="utf-8")
    assert "powershell.exe" not in nsi_text.lower()
    assert "nsexec" not in nsi_text.lower()
    assert "ExecutionPolicy" not in nsi_text
    assert "VIProductVersion" in nsi_text
    assert "SetCompressor /SOLID lzma" in nsi_text
    assert '"Alien Hub"' in nsi_text

    choco_uninstall = (REPO_ROOT / "packaging" / "chocolatey" / "tools" / "chocolateyuninstall.ps1").read_text(encoding="utf-8")
    assert "$packageName  = $env:ChocolateyPackageName" in choco_uninstall
    assert ".Trim('\"')" in choco_uninstall


@pytest.mark.packaging
def test_src_imports_do_not_use_pyinstaller_excluded_modules():
    import ast

    spec_text = (REPO_ROOT / "packaging" / "windows" / "kport.spec").read_text(encoding="utf-8")
    # Parse excludes list literals from kport.spec
    tree_spec = ast.parse(spec_text)
    excluded: set[str] = set()
    for node in ast.walk(tree_spec):
        if isinstance(node, ast.keyword) and node.arg == "excludes" and isinstance(node.value, ast.List):
            for elt in node.value.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    excluded.add(elt.value)

    assert excluded, "Expected non-empty excludes list in kport.spec"

    for py_file in (REPO_ROOT / "src" / "kport").rglob("*.py"):
        mod_tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(mod_tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    assert top not in excluded, f"{py_file} imports PyInstaller-excluded module '{top}'"
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".")[0]
                assert top not in excluded, f"{py_file} imports PyInstaller-excluded module '{top}'"


@pytest.mark.packaging
def test_winget_token_resolution(monkeypatch):
    publish_winget = _load_module("publish_winget.py")

    monkeypatch.delenv("WINGET_GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    # When gh CLI is not available, should return None
    monkeypatch.setattr("shutil.which", lambda cmd: None)
    assert publish_winget.get_token() is None

    # When env var is set, returns env var
    monkeypatch.setenv("WINGET_GITHUB_TOKEN", "ghp_test_token")
    assert publish_winget.get_token() == "ghp_test_token"

    # Explicit overrides env
    assert publish_winget.get_token("explicit_token") == "explicit_token"


@pytest.mark.packaging
def test_winget_release_url():
    publish_winget = _load_module("publish_winget.py")
    url = publish_winget.release_installer_url("5.1.0")
    assert url == "https://github.com/farman20ali/kport/releases/download/v5.1.0/kport-5.1.0-setup.exe"
