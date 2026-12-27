# kport v5.3.2 — Release Notes

**Release Date:** December 27, 2026  
**Tag:** `v5.3.2`  
**Repository:** [farman20ali/kport](https://github.com/farman20ali/kport)  
**Previous Version:** [v5.3.1](./RELEASE_NOTES_5.3.1.md)

---

## What's New in v5.3.2

`kport 5.3.2` is a **Windows packaging, Chocolatey shim cleanup, and WinGet automation** patch release. It eliminates Chocolatey's unsigned `kport.exe` bin shim that conflicted with Windows 11 Smart App Control, hardens the NSIS installer's long-`PATH` registry manipulation to the full 64 KiB Windows environment limit, and streamlines `publish_winget.py` validation and PR submission.

---

## Windows Packaging, Chocolatey & WinGet Fixes

### 1. NSIS Long-`PATH` Registry Hardening (`packaging/windows/installer.nsi`)
- **64 KiB Environment Buffer (`PATH_BUF_BYTES = 65536`):** Expanded the Win32 `RegQueryValueExW` / `RegSetValueExW` buffer from 32 KiB to the full 64 KiB Windows `PATH` limit (`32,767` UTF-16 characters + NUL) and capped reads at `PATH_MAX_READ_BYTES` (`65534`) so trailing NUL termination is guaranteed even on malformed registry values.
- **Length Guard Before Append:** Explicitly checks `strlen(existing) + strlen($INSTDIR) + 2 <= 32767` before appending `$INSTDIR` to `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment\Path`.
- **Native `__stdcall` Win32 APIs:** Replaced `msvcrt::wcschr` and `msvcrt::_wcsicmp` with `shlwapi::StrChrW` and `kernel32::lstrcmpiW`, eliminating `__cdecl` calling-convention mismatches in `System::Call`.
- **Clean Uninstall No-Op:** Tracks a `removed` flag in `un.RemoveInstDirFromMachinePath` and skips `RegSetValueExW` / `WM_WININICHANGE` completely if `$INSTDIR` is not present in `Path`.

### 2. Chocolatey Unsigned-Shim Removal (`packaging/chocolatey/`)
- **Removed `Install-BinFile` (`chocolateyinstall.ps1.template`):** Stopped generating Chocolatey's unsigned `%ChocolateyInstall%\bin\kport.exe` shim ahead of `C:\Program Files\kport` on `PATH` (which triggered Smart App Control blocks on Windows 11), since `kport-*-setup.exe` registers `C:\Program Files\kport` directly on the machine `PATH`. Calls `Update-SessionEnvironment` (when available) so the active shell picks up `PATH` changes.
- **Removed `Uninstall-BinFile` (`chocolateyuninstall.ps1`):** Removed the matching shim-removal call now that no Chocolatey bin shim is created.

### 3. WinGet Publisher Hardening (`scripts/publish_winget.py`)
- **Clean Working Tree by Default:** `render_manifests()` writes only to `dist/winget/` unless `--sync-repo` is explicitly passed, avoiding accidental modifications to tracked templates and manifests under `packaging/winget/`.
- **Fail-Fast Manifest Validation:** `publish_winget()` now aborts immediately if `validate_manifests()` returns a failure rather than proceeding to submission.
- **Accurate `wingetcreate update` Flags:** `submit_update()` passes `--urls <url>|x64` (matching the `x64` installer node cleanly for NSIS stubs), `--release-notes-url`, `--release-date`, and `--no-open`, masks `--token` / `-t` values in dry-run/command output via `_format_cmd_masked()`, and warns if `wingetcreate` is older than `1.28.0`.

---

## Testing & Verification

- **463 tests passed, 1 skipped** (`python -m pytest -q`)
- **0 lint errors** (`ruff check src/ tests/ scripts/`)
- **0 errors / 0 warnings** compiling `packaging/windows/installer.nsi` (`makensis`)
- Added regression tests in `tests/packaging/test_publish_winget.py` covering `render_manifests()`, validation fail-fast behavior, `submit_update()` flags, Chocolatey shim removal, and NSIS 64 KiB `PATH` registry invariants.

---

## Version Metadata Updated (`5.3.2`)

Synchronized across:
- `pyproject.toml`
- `src/kport/__init__.py`
- `packaging/windows/installer.nsi`
- `packaging/windows/version.txt`
- `packaging/macos/distribution.xml`
- `vscode-extension/package.json`
- `README.md` (version badge)

---

## Upgrade Instructions

```bash
# pip / pipx
pip install --upgrade kport
pipx upgrade kport
```

```powershell
# WinGet (Windows)
winget upgrade AlienHub.kport

# Chocolatey (Windows)
choco upgrade kport
```

```bash
# Snap (Linux)
sudo snap refresh kport
```

For the full changelog, see [CHANGELOG.md](../CHANGELOG.md#532---2026-12-27).
