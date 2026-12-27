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

    version = publish_winget.read_version()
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

    version = publish_winget.read_version()
    singleton_file, multi_dir = publish_winget.render_manifests(version, "A" * 64)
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
    assert "ReadRegStr" not in nsi_text
    assert "RegQueryValueExW" in nsi_text
    assert "RegSetValueExW" in nsi_text
    assert "PATH_BUF_BYTES 65536" in nsi_text
    assert "msvcrt::" not in nsi_text
    assert "VIProductVersion" in nsi_text
    assert "SetCompressor /SOLID lzma" in nsi_text
    assert '"Alien Hub"' in nsi_text

    choco_install = (REPO_ROOT / "packaging" / "chocolatey" / "tools" / "chocolateyinstall.ps1.template").read_text(encoding="utf-8")
    assert "Install-BinFile" not in choco_install
    assert "Update-SessionEnvironment" in choco_install

    choco_uninstall = (REPO_ROOT / "packaging" / "chocolatey" / "tools" / "chocolateyuninstall.ps1").read_text(encoding="utf-8")
    assert "Uninstall-BinFile" not in choco_uninstall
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
    version = publish_winget.read_version()
    url = publish_winget.release_installer_url(version)
    assert url == f"https://github.com/farman20ali/kport/releases/download/v{version}/kport-{version}-setup.exe"


@pytest.mark.packaging
def test_winget_render_does_not_dirty_repo_by_default(tmp_path, monkeypatch):
    import shutil

    publish_winget = _load_module("publish_winget.py")
    dist_winget = tmp_path / "dist" / "winget"
    winget_dir = tmp_path / "packaging" / "winget"
    shutil.copytree(REPO_ROOT / "packaging" / "winget", winget_dir)
    monkeypatch.setattr(publish_winget, "DIST_WINGET", dist_winget)
    monkeypatch.setattr(publish_winget, "WINGET_DIR", winget_dir)

    repo_target = winget_dir / "manifests" / "a" / "AlienHub" / "kport" / "9.9.9"
    assert not repo_target.exists()

    publish_winget.render_manifests("9.9.9", "A" * 64)
    assert not repo_target.exists()

    publish_winget.render_manifests("9.9.9", "A" * 64, sync_repo=True)
    assert (repo_target / "AlienHub.kport.yaml").exists()


@pytest.mark.packaging
def test_winget_publish_aborts_on_validation_failure(tmp_path, monkeypatch):
    publish_winget = _load_module("publish_winget.py")
    monkeypatch.setattr(publish_winget, "DIST_WINGET", tmp_path / "dist" / "winget")
    monkeypatch.setattr(publish_winget, "resolve_sha256", lambda *a, **kw: "B" * 64)
    monkeypatch.setattr(publish_winget, "validate_manifests", lambda *a, **kw: False)

    called = []
    monkeypatch.setattr(publish_winget, "submit_update", lambda *a, **kw: called.append("update") or True)
    monkeypatch.setattr(publish_winget, "submit_first_time", lambda *a, **kw: called.append("first") or True)

    version = publish_winget.read_version()
    assert publish_winget.publish_winget(version, token="tok", yes=True, manifest_only=True) is False
    assert publish_winget.publish_winget(version, token="tok", yes=True, manifest_only=False) is False
    assert called == []


@pytest.mark.packaging
def test_winget_submit_update_submits_validated_manifests_with_current_arp(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    publish_winget = _load_module("publish_winget.py")
    monkeypatch.setattr(publish_winget, "DIST_WINGET", tmp_path / "dist" / "winget")
    monkeypatch.setattr("shutil.which", lambda cmd: "wingetcreate.exe" if cmd == "wingetcreate" else None)

    version = publish_winget.read_version()
    _, multi_dir = publish_winget.render_manifests(version, "C" * 64, release_date="2026-12-27")
    inst_text = (multi_dir / "AlienHub.kport.installer.yaml").read_text(encoding="utf-8")
    assert f"DisplayName: kport {version}" in inst_text
    assert f"DisplayVersion: {version}" in inst_text
    assert "ReleaseDate: 2026-12-27" in inst_text

    recorded_cmds = []

    def fake_run(cmd, **kwargs):
        recorded_cmds.append(cmd)
        res = MagicMock()
        res.returncode = 0
        res.stdout = "1.28.1.0"
        res.stderr = ""
        return res

    monkeypatch.setattr("subprocess.run", fake_run)
    ok_res = publish_winget.submit_update(version, token="secret_tok", multi_dir=multi_dir)
    assert ok_res is True

    submit_cmd = next(c for c in recorded_cmds if len(c) > 1 and c[1] == "submit")
    assert str(multi_dir) in submit_cmd
    assert "--prtitle" in submit_cmd
    assert f"New version: AlienHub.kport version {version}" in submit_cmd
    assert "--no-open" in submit_cmd


@pytest.mark.packaging
def test_winget_find_local_installer_requires_exact_version(tmp_path, monkeypatch):
    publish_winget = _load_module("publish_winget.py")
    dist_win = tmp_path / "dist" / "win"
    dist_win.mkdir(parents=True)
    older_version = "0.0.1"
    current_version = publish_winget.read_version()
    (dist_win / f"kport-{older_version}-setup.exe").write_bytes(b"old")
    monkeypatch.setattr(publish_winget, "REPO_ROOT", tmp_path)

    assert publish_winget.find_local_installer(current_version) is None
    assert publish_winget.find_local_installer(older_version) == dist_win / f"kport-{older_version}-setup.exe"
