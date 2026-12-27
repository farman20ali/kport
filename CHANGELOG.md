# Changelog

All notable changes to `kport` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [5.3.2] - 2026-12-27

### Fixed

- **Windows NSIS Long-`PATH` Registry Safety** (`packaging/windows/installer.nsi`):
  - Raised the Win32 `RegQueryValueExW` / `RegSetValueExW` environment buffer from 32 KiB to 64 KiB (`PATH_BUF_BYTES = 65536`, max `32,767` UTF-16 characters + NUL) and capped reads at `PATH_MAX_READ_BYTES` (`65534`) for guaranteed NUL termination.
  - Checked `strlen(existing) + strlen($INSTDIR) + 2 <= 32767` before appending to machine `Path`.
  - Replaced `msvcrt::wcschr` and `msvcrt::_wcsicmp` with native `__stdcall` Win32 APIs (`shlwapi::StrChrW` and `kernel32::lstrcmpiW`).
  - Added a `removed` tracking flag in `un.RemoveInstDirFromMachinePath` so uninstall skips registry writes when `$INSTDIR` is not in `Path`.
- **Chocolatey Unsigned Shim Removal** (`packaging/chocolatey/tools/chocolateyinstall.ps1.template`, `packaging/chocolatey/tools/chocolateyuninstall.ps1`):
  - Removed `Install-BinFile` and `Uninstall-BinFile` so Chocolatey no longer places an unsigned shim in `%ChocolateyInstall%\bin\kport.exe` ahead of the NSIS-registered `C:\Program Files\kport` directory; added guarded `Update-SessionEnvironment` in `chocolateyinstall.ps1.template`.
- **WinGet Publisher Reliability** (`scripts/publish_winget.py`):
  - Defaulted `render_manifests()` to writing only into `dist/winget/` unless `--sync-repo` is specified, and added `{release_date}` placeholder substitution.
  - Made `publish_winget()` abort immediately when `validate_manifests()` fails.
  - Updated `submit_update()` to pass `--urls <url>|x64`, `--release-notes-url`, `--release-date`, and `--no-open`, masked token arguments via `_format_cmd_masked()`, and warned when `wingetcreate` is older than `1.28.0`.

### Testing

- **463 passed, 1 skipped** (up from 459 in v5.3.1) — **0 failures, 0 ruff lint errors**.
- Expanded `tests/packaging/test_publish_winget.py` with unit tests for WinGet manifest isolation, validation fail-fast, `submit_update()` metadata flags, Chocolatey shim removal, and NSIS 64 KiB `PATH` hardening.

---

## [5.3.1] - 2026-12-19

### Security

- **Critical PID & Self-Protection Guards** (`safety.py`, `inspectors/base.py`, `cli_commands.py`, `mcp_server.py`):
  - Reject non-positive PIDs (`pid <= 0`) across `check_safety_policy()`, `BaseInspector.kill_pid()`, `BaseInspector.kill_process_tree()`, CLI `handle_kill_pid_cli()`, and MCP `handle_kill_pid()` — preventing `os.kill(0, ...)` process-group kills and `os.kill(-1, ...)` user-wide kills on POSIX.
  - Block killing `os.getpid()` (the running `kport` process itself) in `check_safety_policy()`, `BaseInspector`, and `kill-process` / MCP `handle_kill_process()`.
  - Protect critical OS system PIDs (`1` on all platforms and Windows `4`) even when process metadata is unreadable (`get_process_info()` returns `None`).
- **Expanded Protected OS Processes** (`constants.py`):
  - Added critical system daemons/processes across Windows (`system`, `system idle process`, `registry`, `memory compression`, `svchost.exe`, `dwm.exe`, `spoolsv.exe`, `fontdrvhost.exe`, `sihost.exe`), macOS (`launchd`, `kernel_task`, `windowserver`, `loginwindow`), and Linux (`systemd-journald`, `systemd-udevd`, `systemd-resolved`, `systemd-logind`, `networkmanager`, `wpa_supplicant`, `udevd`, `journald`).
- **Prevent Untrusted Config Safety Bypass** (`cli_utils.py`):
  - `apply_config_defaults()` no longer reads `bypass_safety` from `.kport.json` config files (including project-local `./.kport.json`). Shield overrides require explicit `--bypass-safety` on the CLI.
- **MCP `swap` & Policy Lock Hardening** (`mcp_server.py`, `cli_commands.py`, `audit.py`):
  - `handle_swap` in both MCP and CLI now runs safety checks unconditionally even when the target port is currently free, preventing safety-shield bypasses on protected ports such as `22`, `80`, or `443`.
  - Added `audit.log_swap()` and MCP Docker audit logging (`audit.log_docker_action()`).
  - Fixed `handle_kill_port()` overwriting an injected `inspector` argument.
  - Added `KPORT_MCP_RULES_LOCK` environment guard (`1`/`true`/`yes`) so operators can lock MCP v2 safety rules against runtime modification via `set_safety_rules`.
- **Service & Notification Input Hardening** (`service_actions.py`, `notify.py`):
  - Validated service names in `stop_service()` against strict allowlists (`_UNIX_SERVICE_RE`, `_WIN_SERVICE_RE`) to block command/flag injection.
  - Escaped XML entities via `html.escape()` in Windows toast notification titles and messages (`_notify_windows()`).

### Fixed

- **Windows NSIS Installer Hardening** (`packaging/windows/installer.nsi`, `scripts/build_win.py`):
  - Removed `nsExec::ExecToLog` `powershell.exe -ExecutionPolicy Bypass` execution during install and uninstall; replaced Machine `PATH` updates with a 32 KiB Win32 `System::Call` (`advapi32::Reg*` + `WM_WININICHANGE` broadcast) that preserves long `PATH` entries without spawning PowerShell.
  - Added PE `VIProductVersion` / `VIAddVersionKey` metadata (`Alien Hub`, `kport Windows Installer`), `SetCompressor /SOLID lzma`, `QuietUninstallString`, and aligned ARP `Publisher` to `Alien Hub`.
- **Chocolatey Packaging Fixes** (`packaging/chocolatey/tools/chocolateyuninstall.ps1`, `packaging/chocolatey/kport.nuspec.template`):
  - Fixed quoted `UninstallString` path stripping (`.Trim('"')`), defined `$packageName` and `$softwareName` variables for warning paths, and aligned `<authors>` metadata.
- **WinGet Manifest Template Alignment** (`packaging/winget/*.template`, `scripts/publish_winget.py`):
  - Added `Scope: machine`, `InstallModes`, `UpgradeBehavior: install`, `Commands: [kport]`, and `AppsAndFeaturesEntries` alongside schema `1.28.0` and `PrivacyUrl`.

### Added

- **CI Authenticode Code Signing Hook & Guide** (`.github/workflows/build-packages.yml`, `docs/WINDOWS_SIGNING.md`):
  - Added optional `signtool.exe` signing steps in `build-win` for `kport.exe` and `kport-*-setup.exe` when `WINDOWS_CERT_PFX_B64` and `WINDOWS_CERT_PASSWORD` secrets are configured.
  - Added `docs/WINDOWS_SIGNING.md` covering SignPath.io (free OSS signing), PFX CI secrets, and Microsoft Security Intelligence (`wdsi/filesubmission`) reputation submission.
- **Version Sync Enhancement** (`scripts/sync_version.py`):
  - Also synchronizes `VERSION_QUAD` in `packaging/windows/installer.nsi`.

### Testing

- **459 passed, 1 skipped** (up from 440 in v5.3.0) — **0 failures, 0 ruff lint errors**.
- Added regression tests for invalid/self/system PIDs, `.kport.json` `bypass_safety` rejection, service-name command injection, Windows toast XML escaping, MCP `swap` free-port safety enforcement, `KPORT_MCP_RULES_LOCK`, and Windows/WinGet/Chocolatey packaging hardening.

---

## [5.3.0] - 2026-10-25

### Added

#### Roadmap Phases 1 – 4 (completed in this cycle)

- **Phase 1 — Local Binding Intelligence** (`v5.3.0`):
  - Dual-stack IPv4/IPv6 binding scope detection (`127.0.0.1` loopback vs `0.0.0.0` vs `::` dual-stack).
  - "Loopback Leak" risk flagging in `kport diagnose` with `netcheck` cross-tool hints.
  - Stale socket state detection (`TIME_WAIT`, `CLOSE_WAIT`, `FIN_WAIT_2`) with `SO_REUSEADDR` guidance.

- **Phase 2 — Container & Cloud Runtime Visibility** (`v5.4.0`):
  - Unified `container_engine.py` supporting Docker and rootless Podman; `docker_engine.py` retained as a fully backward-compatible alias.
  - Docker/Podman Compose project & service label parsing (`com.docker.compose.*`, `io.podman.compose.*`); new `--compose-project` / `--compose-service` filters on `kport list` and `kport docker`.
  - Kubernetes port-forward & proxy detection (`kubectl port-forward`, `oc`, `minikube`, `kind`, `telepresence`) via new `k8s_detector.py`; enriched process names show target resource/namespace (e.g. `kubectl (port-forward → svc/billing-api:80, ns: prod)`).

- **Phase 3 — Advanced Remediation & Process Manager Coordination** (`v5.5.0`):
  - Service-aware kill (`kport kill --service-aware`): detects managing supervisors (`systemd`, `pm2`, `supervisor`, Windows Service) and issues graceful stop commands instead of triggering restart loops.
  - Atomic port reservation & handover (`kport swap <port> [--command <cmd>] [--timeout <sec>]`): frees the port, binds an exclusive holding socket, and performs zero-race hand-over directly to the new process.
  - Audit export formats (`kport audit --format=[table|json|ndjson|siem] --export <file>`) for enterprise CI/CD and SIEM telemetry (Common Event Format / CEF).

- **Phase 4 — High-Performance Core & Real-Time Port Ops** (`v6.0.0`):
  - **Event-Driven Port Watcher** (`kport/watcher.py`): `PortWatcher` class with background thread, `on_event` callback, `poll()` / `drain_events()` API. `kport watch` (no port) → global all-ports event-driven mode. `kport watcher-info` command shows platform strategy.
  - **High-Performance Inspection Acceleration**: Linux `/proc/net/tcp` & `/proc/net/udp` direct parser (`fast_list_listening_linux()`) for sub-millisecond scans; Windows `GetExtendedTcpTable` Win32 API via ctypes (`fast_list_listening_windows()`), zero subprocess overhead.
  - **MCP v2 Safety Rulebuilder** (`kport/mcp_rules.py`): `McpRule` / `RuleSet` dataclasses with first-match rule engine, per-agent identity controls, action allow/deny lists, port-range and PID scopes. Three built-in presets: `dev` (permissive), `ci` (ephemeral ports only), `enterprise` (deny-by-default). JSON persistence at `~/.kport/mcp_rules.json` (env-overridable via `KPORT_MCP_RULES`).

#### Process Inspection Improvements

- **`kport --pid <pid>`**: Rich metadata card now shows `Command`, `User`, `Parent PID` (with live parent name or `(terminated)` for orphaned processes), and `CWD` beneath the port binding table.
- **`kport -ip <name>` / `inspect_process`**: Accurate process name matching engine (`matches_process_name()` in `inspectors/base.py`) that inspects only binary executable names and runtime targets — never command-line workspace arguments. Eliminates false positives from IDEs and language servers that pass project directories as CLI flags.
- **Process Launcher / Parent Relationships**: `kport -ip` detects and labels related instances that are launchers or parents of listening child processes (e.g. `kport.exe — Launcher / Parent of PID 17764`).
- **`(terminated)` Parent PID Label**: Orphaned/detached processes (e.g. `explorer.exe` whose `userinit.exe` parent already exited) now consistently display `Parent PID: 5104 (terminated)` across both `--pid` and `-ip` inspection paths.
- **Windows Launcher Architecture Recognition**: `enrich_process_name()` in `inspectors/base.py` now recognises Windows pip-generated `.exe` console stubs (e.g. `Scripts\kport.exe`) and extensionless Unix scripts, labelling them correctly as `python (kport)` rather than as the Python interpreter.

#### MCP Server Expansion

- **21 registered MCP tools** (up from 15 in v5.2.0):
  - New read-only: `inspect_process`, `get_safety_rules`, `watch_ports_snapshot`, `watcher_info`
  - New destructive: `swap`
  - New write: `set_safety_rules`
- **`inspect_process`** tool: inspect all processes matching a name, list active port bindings, display rich process metadata, and detect related launchers — mirrors `kport -ip` CLI.
- **`swap`** tool: atomically free and reserve a port via MCP; respects all safety shields and requires `agent_id` in the tool schema for audit tracing.
- **`get_safety_rules` / `set_safety_rules`** tools: read and write the MCP v2 rule set at runtime without restarting the server.
- **`watch_ports_snapshot` / `watcher_info`** tools: capture a one-shot snapshot from the `PortWatcher` event queue and query platform-specific watcher strategy details.
- **`agent_id` field** added to all destructive tool input schemas (`kill_port`, `kill_pid`, `kill_process`, `stop_service`, `swap`) for per-agent identity tracking and audit correlation.
- **Dynamic MCP v2 safety evaluation**: `_check_mcp_safety()` now calls `mcp_rules.evaluate()` after static policy checks, enabling per-agent rule enforcement at the RPC call level.

### Fixed

- **False-positive process matching** (`kport -ip kport` matching `language_server_windows_x64.exe` and `Antigravity IDE.exe`): replaced loose `target in cmdline` substring check with `matches_process_name()` which inspects only binary name and runtime target.
- **`psutil.AccessDenied` on system PIDs**: `cmdline()` access guarded — only called when `p.name()` is in `RUNTIME_ENRICHMENT_NAMES`, preventing crashes during process list iteration on Windows.
- **Parent PID inconsistency**: `kport -ip` now displays `(terminated)` for dead parents, matching the output of `kport --pid`.

### Changed

- **CLI module refactoring**: Extracted command handlers and orchestration logic into new `cli_commands.py` module for cleaner separation between argument parsing and command execution.
- **`pyproject.toml`**: Added Python 3.13 classifier; project now tested and certified on Python 3.8 – 3.13.

### Testing

- **440 tests, 1 skipped** (up from 335 in v5.2.0) — **0 failures, 0 ruff lint errors**.
- New test suites added: `tests/unit/test_enrichment.py`, `tests/mcp/test_mcp_features.py`, `tests/mcp/test_mcp_pid_tools.py`, `tests/mcp/test_mcp_safety.py`.
- Updated `tests/mcp/test_mcp_server.py` and `tests/mcp/test_mcp_tools.py` to reflect the expanded 21-tool MCP surface.
- Test reorganisation: all test files renamed to reflect their subject (e.g. `test_enrichment.py`, `test_mcp_features.py`) rather than roadmap phase numbers.

---

## [5.2.0] - 2026-10-11

### Added
- **WinGet Package Manager Support**: Full `wingetcreate`-based publishing pipeline for Windows Package Manager.
  - First-time package submission via `wingetcreate submit` for `AlienHub.kport` initial onboarding PR.
  - Subsequent version updates via `wingetcreate update` (no manifest files needed in repo for updates).
  - Validated multi-file manifests committed to `packaging/winget/manifests/a/AlienHub/kport/5.1.0/`.
  - Singleton manifest template (`packaging/winget/kport.yaml.template`) and three multi-file templates.
  - `scripts/publish_winget.py` with auto-detect first-time vs update, SHA-256 from GitHub Release, `winget validate`, interactive menu, and CI flags (`--publish`, `--dry-run`, `--manifest-only`, `--validate`, `--first-time`).
  - `manage.py publish --winget` and `manage.py publish --winget --winget-version X.Y.Z` support.
- **Packaging Scripts Overhaul** (`scripts/publish_packages.py`):
  - Unified `--from-release` flag: downloads artifacts (`.whl`, `.tar.gz`, `.snap`, `.exe`) from GitHub Releases for Chocolatey, PyPI, Snap, and WinGet without requiring a local build.
  - `--winget`, `--winget-version` CLI flags added to `publish_packages.py` and `manage.py`.
- **Snap Publishing Script** (`scripts/publish_snap.py`): Full snap build and `snapcraft upload` automation with `--from-release` artifact download support.
- **Test Infrastructure Hardening**:
  - 335 tests across CLI, MCP, TUI, unit, and packaging layers (up from ~240).
  - New test suites: `tests/packaging/test_publish_winget.py`, `tests/tui/test_tui_diagnose.py`, `tests/unit/test_enrichment.py`, `tests/unit/test_connections.py`, and 15+ other new test modules.
  - `conftest.py` psutil stub now includes `psutil.Error` base exception and properly defaulted `Process` mock (fixes CI on Linux without psutil installed).
- **GitHub Actions CI** (`.github/workflows/build-packages.yml`): Added packaging build and test pipeline covering Windows, Linux (x64), and macOS.

### Fixed
- **WinGet manifest `kport.yaml.template` missing** on CI after previous commit deleted the file — `render_manifests()` now falls back to embedded default templates, so manifest generation never fails even in minimal checkouts.
- **`psutil.Error` `AttributeError` on Linux CI**: When psutil is not installed and the stub module is used, `except psutil.Error` clauses in `psutil_impl.py` previously raised `AttributeError`. Fixed by adding `psutil.Error = Exception` guard in the module and adding `stub.Error` to the test stub.
- **`test_psutil_inspector_enrichment` mock assertion failure**: Stub `psutil.Process` returned unconfigured `MagicMock` for `ppid()`. Fixed by giving the stub's `Process` side-effect realistic defaults (`os.getppid()`, `os.getcwd()`, etc.).
- **Curses wrapper tests fail on Windows CI** (`ModuleNotFoundError: No module named '_curses'`): `TestCursesWrapperExceptionHandling` tests now skip on platforms where `_curses` is unavailable via `pytest.importorskip("_curses")`.
- **Repo rename `port-killer` → `kport`**: Updated all remaining references across workflow files, packaging configs, docs, and scripts.

### Changed
- **WinGet update flow** (v5.2.0 onwards): Subsequent releases no longer require committing new manifest files to the repo. `wingetcreate update AlienHub.kport --version X.Y.Z --urls <installer_url> --submit --token <TOKEN>` handles everything automatically. Only the initial first-time submission manifests remain in `packaging/winget/manifests/`.
- **`publish_winget.py` `render_manifests()`**: Changed from raising `FileNotFoundError` when template is missing to falling back to hardcoded default templates, allowing the script to run on any clean checkout.

---

## [5.1.0] - 2026-09-10

### Added
- **`kport setup-sudo` Subcommand**: Automatically installs a system-wide `/usr/local/bin/kport` wrapper script pointing to the exact Python interpreter/virtualenv, permanently solving `sudo: kport: command not found` for pip and pipx users.
- **Port Holding & Reservation (`kport hold <port>`)**: Temporarily binds and listens on a port to reserve it, blocking other applications/daemons from snatching it until released or timed out (`--timeout N`).
- **Audit Log History CLI (`kport audit`)**: Inspect destructive operation logs from `~/.kport/audit.log` via CLI or `--json`.
- **Alternative Port Recommendations**: `suggest_next_free_port()` algorithm automatically finds and recommends available unassigned ports when target ports are occupied. Exposed in `diagnose` output and MCP responses.
- **New MCP Tools**: Added `find_alternative_port` and `get_audit_history` to the Model Context Protocol (MCP) server for AI coding agents.

### Fixed
- **Rootless Linux PID Resolution**: Fixed `/proc` native scanner to fall through to `ss -tlnp` / `lsof` when socket PIDs are unreadable by unprivileged users, resolving the "rootless cannot find PID" issue.
- **Sudo TTY Password Prompt Lockup**: Preserved interactive TTY handles (`sys.stdin`/`sys.stdout`) during `sudo kill` executions, allowing interactive sudo password prompts without hanging or timing out.
- **ANSI Table Padding Column Skew**: Applied column width truncation and `.ljust()` padding on raw unstyled strings prior to ANSI colorization across all table formatters.
- **Watch Mode Protocol Pass-Through**: Passed `--proto` selection down to `find_bindings_on_port` and `find_pids_on_port` inside watch mode polling loops.
- **Reachable `fuser` Fallback**: Restored `fuser -k` fallback invocation when forced and fixed protocol parameter binding (`fuser -k <port>/<proto>`).

### Performance
- **O(1) Single-Pass Batch Docker Query**: `docker_mappings_for_host_ports()` queries `docker ps` once for multi-port inspection and kill commands, eliminating $O(N)$ child process launches.
- **Windows PowerShell Query Consolidation**: Combined `Get-NetTCPConnection` and `Get-NetUDPEndpoint` into a single hashtable query when `--proto both` is passed on Windows.
- **Live Watch Mode TTL Caching**: 1.5-second TTL process metadata cache prevents CPU and disk churn during high-frequency watch mode polling ticks.

### Changed
- **JSON Envelope Harmonization**: Wrapped all 18 legacy flag `--json` outputs with versioned envelope `_json_out(command, data)` (`schema_version: 1`).

---

## [5.0.0] - 2026-08-22

### Added
- **Diagnostic Intelligence (`kport diagnose` / `diagnose_port` MCP)**: Structured port diagnostics outputting observations, inferences (process managers, project context, container isolation), risk assessments, and safe remediation recommendations.
- **Phase 10 — TUI Diagnose Integration (`kport interactive`)**: Press `d` on any selected port row in the interactive TUI to open a scrollable diagnostic overlay. The overlay presents port status, bound PIDs and process names, project/git context, process-manager inferences, risks, and recommended remediation. The overlay is strictly **read-only** — no process is terminated by opening it. Close with `Esc` or `q`; the TUI returns to the exact previous state and selection. The `d <num>` command is also supported in the non-curses text fallback picker.
- **Environment Doctor (`kport doctor` / `doctor` MCP)**: Aggregated health check reporting platform capabilities, backend status (psutil/fallback), listening sockets, connection state summary, process metadata, and Docker mappings.
- **Active Connection Inspection (`kport connections` / `list_connections` MCP)**: Cross-platform TCP/UDP connection enumeration and filtering by PID, process name, port, and connection state with bounded result caps.
- **Docker Conflict Detection (`conflicts` MCP)**: Identify host ports mapped to Docker containers that are concurrently occupied by native host processes.
- **Process Lineage & Context Enrichment**: Enriched `ProcessInfo` with `ppid`, `cwd`, `start_time`, and parent process name (`parent_name`) for deep lineage context.
- **Windows Service Detection**: Inspect Windows services running behind PIDs using `tasklist /SVC` to provide service names and prevent auto-restart loops.
- **Git Project & Worktree Context**: Resolve process working directories to Git repository root, current branch, worktree state, and credential-sanitized remote URLs.

### Changed
- **Centralized Safety Policy (`kport.safety`)**: Consolidated safety checks, configuration loading, and protected resource lists into a single source of truth used identically across CLI, TUI, and MCP.
- **Decoupled Kill Confirmation**: Refactored core process termination logic in `BaseInspector` to accept an injectable `confirm_fn` callback. Removed presentation-layer dependencies on `confirm_prompt` and console interactivity from the domain/infrastructure layer, allowing headless execution environments to safely refuse/abort when no bypass is given.
- **Relocated Port Polling Utility**: Moved the neutral socket polling helper `_poll_until_free` to a dedicated `port_utils.py` module. Maintained backward compatibility via a deprecated delegation alias in `cli_utils`.
- **Additive Configuration Semantics**: `protected_ports` and `protected_processes` defined in configuration files now extend the hard-coded safety defaults rather than overwriting them.
- **MCP Server Optimization**: Reuses a single inspector instance per server session with clean cache invalidation instead of instantiating new inspectors per RPC call.
- **Audit Log Completeness**: TUI (`kport interactive`) kill operations and MCP `kill_port` calls now emit `audit.log_kill_port` records, matching the existing CLI audit behavior. No CLI/MCP protocol behavior changes.

### Fixed
- **Corrected non-exact process-name lookup**: Modified `find_pids_by_name()` in both `PsutilInspector` and `FallbackInspector` to search process executables/names only, ensuring command-line arguments do not cause false-positive matches (such as kport matching itself or parent shell processes matching search terms).
- **Added self-process exclusion**: Ensured kport's own PID (`os.getpid()`) is consistently excluded from all process name search results across all backend environments.
- **Hardened TUI Ctrl+C handling**: Captured `KeyboardInterrupt` at the TUI's `curses.wrapper()` call site, ensuring that canceling the TUI with Ctrl+C cleanly restores the terminal and prints "Cancelled." instead of bubbling up a traceback.

### Security
- **Strict MCP Safety Shield**: The MCP server strictly enforces safety shields on destructive actions (`kill_port`) and cannot be requested to bypass safety.
- **Credential Sanitization**: Git remote origin URLs resolved during process inspection automatically strip user/token credentials.

### Testing
- Comprehensive test coverage across all new modules: `test_diagnose.py`, `test_doctor.py`, `test_connections.py`, `test_project.py`, `test_process_manager_win.py`, `test_audit.py`, `test_mcp.py`, and `test_phase4.py` bringing the test suite to 193 passing tests.
- Phase 9: Added `test_audit_completeness.py` with 10 targeted tests verifying audit record emission from the TUI and MCP kill paths (success, failure, dry-run, safety-blocked, docker-row, and pid-None cases).
- Phase 10: Added `tests/tui/test_tui_diagnose.py` with 6 focused tests covering curses `d` key handling, overlay close via `Esc`/`q`, scrolling, empty-row guard, error modal on diagnosis failure, and the non-curses fallback `d <num>` flow. Added `TestDiagnosticsArchitecture.test_diagnostics_imports_boundary_regression` (AST-level check) to `tests/unit/test_diagnostics.py` to enforce that `diagnostics.py` never imports `interactive`, `formatter`, `cli`, `cli_commands`, `cli_utils`, or `mcp_server`. Test suite total: **311 passed, 1 skipped**.


---

## [4.0.3] - 2026-07-31

### Fixed
- **Chocolatey uninstall**: Added `Uninstall-BinFile -Name "kport"` to `chocolateyuninstall.ps1` to clean up the shim created by `Install-BinFile`, resolving Chocolatey community reviewer rejection.
- **Windows elevation hint**: Improved elevation hint messages in CLI to show Windows-specific guidance (`Run as Administrator`) rather than Linux-only `sudo` instructions.
- **FallbackInspector proto parameter**: Added missing `proto: str = "tcp"` parameter to `FallbackInspector.find_ports_by_process_name()`, aligning the signature with `BaseInspector` and `PsutilInspector`.

### Changed
- **CI**: Bumped `actions/setup-python` from `v6` to `v7` across all GitHub Actions workflows, incorporating the Dependabot PR #17 upgrade.
- **Code quality**: Removed unused imports (`sys`, `USING_PSUTIL`) from `benchmarks/bench_list.py` and replaced the unused `import pytest` with `importlib.util.find_spec` in `manage.py`, resolving all Ruff F401 violations.

---

## [4.0.0] - 2026-07-21

### Added
- **Interactive TUI Picker Mode** (`kport -I` / `kport interactive`): Live interactive curses interface with fuzzy search, multi-selection, and bulk kill, with graceful text menu fallback.
- **Process Manager Awareness**: `explain` now cgroup-detects systemd units (`systemd:unit.service`), PM2 worker processes (`pm2:app-name`), and supervisorctl tasks.
- **Advanced Watch Mode**: `--until free` and `--until occupied` flags with optional `--timeout <seconds>`.
- **UDP Protocol Support**: `--proto tcp|udp|both` across all commands (`list`, `inspect`, `kill`, `conflicts`, `watch`).
- **Recursive Process Tree Kill**: `--kill-tree` flag on all kill commands (traverses children depth-first).
- **Wait for Exit**: `--wait-for-exit <seconds>` option to block script execution until the target port socket is fully closed.
- **Optional High Performance**: `fast` installation extra (`pip install kport[fast]`) allowing users to choose high-performance psutil backend while keeping the core package zero-dependency.

### Changed
- Moved `psutil` package from required dependencies to optional dependencies.
- Standardized shell autocompletions for all shells (`bash`, `zsh`, `fish`, `powershell`) with support for the new flags.

---

## [3.2.6] - 2026-07-11

### Added
- Root `NOTICE` file per Apache 2.0 license best practices.
- Stable, versioned JSON output envelope contract (`schema_version: 1`).
- Named Port Profiles support (`--profile <name>`) read from `.kport.json` config.
- Desktop notification dispatch mechanism via `src/kport/notify.py` module.
- NDJSON-formatted audit logging (`~/.kport/audit.log`) for all destructive operations.
- CLI-driven autocompletion script generation (`kport completion <shell>`).
- License drift guard to check and prevent AGPL/GPL dependencies in CI.

### Changed
- Upgraded `vscode-extension/LICENSE` from AGPL-3.0 to Apache 2.0.
- Hard-gated Docker container removal (`docker_action=rm`) to require both `--yes` and `--force`.

---

## [3.2.5] - 2026-06-18

### Changed
- Standardized Apache 2.0 licensing headers on code files.
- Improved Linux native netstat parser to handle container edge-cases.

---

## [3.2.0] - 2026-05-10

### Added
- Live watch mode monitoring port ownership.
- Core safety shields block list preventing accidental termination of critical system ports (SSH, K8s, DB, DNS).
- Config file loading defaults via `.kport.json`.
- Stable Model Context Protocol (MCP) server integration.
