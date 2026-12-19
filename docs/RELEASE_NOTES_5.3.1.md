# kport v5.3.1 — Release Notes

**Release Date:** December 19, 2026  
**Tag:** `v5.3.1`  
**Repository:** [farman20ali/kport](https://github.com/farman20ali/kport)  
**Previous Version:** [v5.3.0](./RELEASE_NOTES_5.3.0.md)

---

## What's New in v5.3.1

`kport 5.3.1` is a **security, system-safety, and Windows distribution hardening** release. It strengthens process/port protection guarantees across CLI and MCP integrations, removes Windows installer heuristics that triggered Smart App Control / Defender blocks, fixes Chocolatey uninstall bugs, aligns WinGet manifest templates, and adds optional Authenticode code-signing support in CI.

---

## Security & System-Safety Hardening

### 1. Critical PID, Process & Self-Protection Guards
- **Invalid PID Rejection (`pid <= 0`):** Rejected across `safety.check_safety_policy()`, `BaseInspector.kill_pid()`, `BaseInspector.kill_process_tree()`, CLI `handle_kill_pid_cli()`, and MCP `handle_kill_pid()` — preventing `os.kill(0, ...)` (process-group termination) and `os.kill(-1, ...)` (all-process termination on POSIX).
- **Self-Kill Protection (`os.getpid()`):** `kport` refuses to terminate its own PID and excludes `os.getpid()` in `kill-process` and MCP `handle_kill_process`.
- **Critical OS PIDs:** Protects PID `1` (`init`/`systemd`/`launchd`) on all platforms and PID `4` (`System`) on Windows even when `get_process_info()` cannot read process metadata (`None`).
- **Expanded Protected OS Process List (`constants.py`):**
  - **Windows:** `system`, `system idle process`, `registry`, `memory compression`, `svchost.exe`, `dwm.exe`, `spoolsv.exe`, `fontdrvhost.exe`, `sihost.exe`
  - **macOS:** `launchd`, `kernel_task`, `windowserver`, `loginwindow`
  - **Linux:** `systemd-journald`, `systemd-udevd`, `systemd-resolved`, `systemd-logind`, `networkmanager`, `wpa_supplicant`, `udevd`, `journald`

### 2. Config & Input Hardening
- **No Config-Based Safety Bypass:** `apply_config_defaults()` no longer reads `bypass_safety` from `.kport.json` files (preventing untrusted project-directory `.kport.json` files from silently disabling safety shields). Only an explicit `--bypass-safety` CLI flag can override shields.
- **Service Name Validation (`service_actions.py`):** `stop_service()` validates service names with strict character allowlists (`_UNIX_SERVICE_RE`, `_WIN_SERVICE_RE`) before invoking `systemctl`, `pm2`, `supervisorctl`, or PowerShell `Stop-Service`.
- **Toast Notification XML Escaping (`notify.py`):** Escapes XML characters via `html.escape()` in `_notify_windows()`.

### 3. MCP Server & `swap` Enforcement
- **Unconditional `swap` Safety Check:** Both CLI `handle_swap()` and MCP `handle_swap()` now enforce safety checks even when the target port is currently free, closing a gap where `swap` on an unoccupied protected port (e.g. `22`, `443`) could bypass the shield.
- **Complete Audit Logging (`audit.py`):** Added `audit.log_swap()` and MCP Docker action logging (`audit.log_docker_action()`).
- **MCP Policy Lock (`KPORT_MCP_RULES_LOCK`):** Setting `KPORT_MCP_RULES_LOCK=1` prevents AI clients from modifying or weakening the active MCP v2 ruleset via `set_safety_rules`.

---

## Windows Packaging, WinGet & Chocolatey Fixes

- **PowerShell-Free NSIS Installer (`packaging/windows/installer.nsi`):**
  - Removed `nsExec::ExecToLog 'powershell.exe -NoProfile -ExecutionPolicy Bypass ...'` during install and uninstall.
  - Replaced Machine `PATH` updates with a 32 KiB Win32 `System::Call` (`advapi32::Reg*` + `WM_WININICHANGE` broadcast) that preserves long `PATH` strings without spawning PowerShell.
  - Added PE `VIProductVersion` / `VIAddVersionKey` metadata (`Alien Hub`, `kport Windows Installer`), `SetCompressor /SOLID lzma`, `QuietUninstallString`, and aligned `Publisher` to `Alien Hub`.
- **Chocolatey Uninstall Fix (`packaging/chocolatey/tools/chocolateyuninstall.ps1`):**
  - Fixed quoted `UninstallString` path handling (`.Trim('"')`), defined `$packageName` and `$softwareName`, and aligned `kport.nuspec.template` author metadata.
- **WinGet Template Alignment (`packaging/winget/*.template`, `scripts/publish_winget.py`):**
  - Added `Scope: machine`, `InstallModes`, `UpgradeBehavior: install`, `Commands: [kport]`, and `AppsAndFeaturesEntries` on schema `1.28.0` with `PrivacyUrl`.
- **Optional CI Authenticode Code Signing (`.github/workflows/build-packages.yml`, `docs/WINDOWS_SIGNING.md`):**
  - Signs `kport.exe` and `kport-*-setup.exe` with `signtool.exe` when `WINDOWS_CERT_PFX_B64` and `WINDOWS_CERT_PASSWORD` secrets are configured, and documents SignPath.io + Microsoft WDSI reputation submission.

---

## Verification

- **459 tests passed, 1 skipped** (`pytest`)
- **0 lint errors** (`ruff check`)
- **0 warnings / 0 errors** compiling `packaging/windows/installer.nsi` (`makensis`)
- **Manifest validation succeeded** (`winget validate`)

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

For the full list of changes, see [CHANGELOG.md](../CHANGELOG.md#531---2026-12-19).
