# Privacy Policy for kport

**Effective Date:** December 13, 2026  
**Product:** kport (`AlienHub.kport` CLI, interactive TUI, MCP server, and companion packaging)  
**Publisher:** Alien Hub (Farman Ali Ujjan)  
**Repository:** https://github.com/farman20ali/kport  
**Contact:** alienhub.dev@gmail.com  

This Privacy Policy explains how **kport** accesses, processes, persists, and exposes local system and workspace information, including when used through its Model Context Protocol (MCP) server integration with AI clients.

kport is a local-first developer utility. It does **not** include telemetry, analytics, crash reporting, advertising SDKs, or automatic update-check network calls, and it does **not** send any data to Alien Hub servers or any publisher-operated backend.

---

## 1. Information kport Accesses and Collects

When you run kport commands (CLI, TUI, watch mode, or MCP tools), kport queries your local operating system and local development environment strictly as needed to perform port inspection, diagnostics, and process/container management:

### a. Local Process Information
- Process IDs (`pid`), parent PIDs (`ppid`), process names, executable paths (`exe`), command-line arguments (`cmdline`), OS usernames (`user`), current working directories (`cwd`), and process start times (`start_time`).
- Runtime enrichment details extracted from command-line arguments (for example, script filenames, Python modules, Java JAR names, or Kubernetes proxy flags such as `kubectl port-forward`, `oc`, `minikube`, `telepresence`, and `kind`).
- Process/service manager context derived from local OS facilities:
  - On Linux: `/proc/<pid>/cgroup` (to detect `systemd` units) and `/proc/<pid>/environ` (checked for PM2 environment variables such as `pm_id`, `PM2_HOME`, `name`, `PM2_APP_NAME`, and `APP_NAME`), as well as `pm2 jlist` and `supervisorctl status` output when available.
  - On Windows: Windows Service names associated with a PID via `tasklist /SVC`.

### b. Network Bindings and Connection Metadata
- Listening sockets and active network connections (`tcp` and `udp`, IPv4 and IPv6), including local IP/interface addresses, local ports, remote IP addresses, remote ports, socket states (`LISTEN`, `ESTABLISHED`, `TIME_WAIT`, `CLOSE_WAIT`, etc.), and owning PIDs/process names.

### c. Container Runtime Information (Docker & Podman)
- When `docker` or `podman` is installed and running locally, kport executes local CLI queries (`docker ps` / `podman ps`) to read running container IDs, container names, image names, statuses, host-to-container port mappings, network names, and Compose labels (`com.docker.compose.*`, `io.podman.compose.*`).

### d. Git and Project Metadata
- When running project-aware diagnostics or MCP `find_project`, kport inspects the local filesystem starting from a process's working directory (`cwd`) or a user-provided path to read:
  - Local `.git` directory/worktree metadata: repository root path, directory/project name, active branch name or detached commit prefix (`HEAD`), and the `[remote "origin"]` URL from `.git/config`.
  - Embedded credentials (`username:password@` or `user@`) in HTTP/HTTPS Git remote URLs are stripped before display or return.
  - Local project manifest files (`package.json`, `pyproject.toml`, `requirements.txt`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle`, `build.gradle.kts`, and `*.csproj`) to identify the project name and framework.
- kport reads these files locally and **never** executes `git fetch`, `git pull`, or other remote Git network commands.

### e. Audit Metadata and Safety Configuration
- When destructive actions are executed (`kill_port`, `kill_pid`, `docker_action`, or `stop_service`), kport records the UTC timestamp (`ts`), kport version, current OS username (`user` via `getpass.getuser()`, falling back to UID or `"unknown"`), action type, target details (port, PID(s), process name, container ID/name, or service manager/unit/command), `dry_run` flag, `success` status, and result message.
- When MCP v2 safety rules are used or updated, kport reads and stores rule definitions (rule IDs, allow/deny effects, configured `agent_ids`, allowed/denied actions, port ranges, PIDs, and process name filters).

---

## 2. Local Persistence

kport stores only minimal operational state on your local machine:

| Data | Default Local Path | Format & Trigger |
|---|---|---|
| **Audit History Log** | `~/.kport/audit.log` (rotated to `~/.kport/audit.log.1` at 10 MiB) | NDJSON; appended automatically whenever a destructive action (`kill_port`, `kill_pid`, `docker_action`, `stop_service`) runs via CLI or MCP. |
| **MCP v2 Safety Rules** | `~/.kport/mcp_rules.json` (on Windows: `%APPDATA%\.kport\mcp_rules.json` if `APPDATA` is set, otherwise `~\.kport\mcp_rules.json`; overridable via `KPORT_MCP_RULES`) | JSON; created or updated only when configured by the user or via the `set_safety_rules` MCP tool. |
| **User / Project Config** | `./.kport.json`, `~/.kport.json`, `~/.config/kport/config.json`, or `--config <path>` | Read-only JSON created and maintained by the user for custom protected ports/processes and port profiles. |
| **Explicit Audit Exports** | User-specified path via `kport audit --export <filepath>` | `json`, `ndjson`, or `siem` (CEF) file written only when explicitly requested by the user. |
| **VS Code Extension MCP Config** *(optional extension)* | `<workspace>/.vscode/mcp.json` | JSON; written only if you install the companion VS Code extension and enable `kport.mcp.autoConfigure`. |

kport does **not** persist continuous port scans, active connection tables, process command lines (outside explicit destructive-action messages if any), or Git metadata to any background database or remote store.

---

## 3. MCP and AI-Client Transmission

kport includes an optional Model Context Protocol server (`kport mcp` / `kport --mcp`) that communicates with an MCP host or AI client (such as Claude Desktop, Cursor, VS Code Copilot, or another user-configured client) strictly over **local standard input and output (`stdio`) using JSON-RPC 2.0**, with diagnostic logs written only to `stderr`.

- **No direct transmission by kport:** kport itself does not open outbound network connections, host a remote HTTP listener, or transmit data directly to any AI model provider or third-party server.
- **Transmission via your MCP host / AI client:** When you connect kport to an MCP-compatible AI client and allow it to invoke kport tools, tool responses returned by kport over `stdio` become part of the AI client's conversation context and **may be transmitted by that client to its configured LLM provider or cloud backend** in accordance with your AI client's and model provider's terms and privacy policies.
- **Data exposed through MCP tools:** Depending on which MCP tools are called, responses can include:
  - Process IDs, names, executable paths, command lines, OS usernames, parent PIDs, and working directories (`inspect_port`, `inspect_pid`, `diagnose_port`);
  - Listening ports, network interface bindings, and active local/remote connections (`list_ports`, `list_connections`, `doctor`, `watch_ports_snapshot`);
  - Docker/Podman container IDs, names, images, statuses, and port mappings (`list_ports`, `inspect_port`, `conflicts`);
  - Git repository root paths, project names, branches, sanitized `origin` URLs, and framework metadata (`find_project`, `diagnose_port`);
  - Local audit history entries, including OS usernames and past destructive targets (`get_audit_history`);
  - Active MCP safety rules (`get_safety_rules`).

---

## 4. Processors and Recipients

- **Publisher (Alien Hub):** Alien Hub does not receive, collect, or have access to any runtime, telemetry, host, process, or audit data generated by kport.
- **User-Chosen MCP Hosts and AI Model Providers:** When you enable MCP integration, the MCP client you configure and its underlying AI model provider(s) receive and process the tool outputs requested during your session.
- **Local Operating System & Local Tools:** kport interacts solely with local OS APIs, local container CLIs (`docker`, `podman`), local service managers (`systemctl`, `pm2`, `supervisorctl`, Windows Services), and—only when `kport watch --notify` is explicitly used—your local OS desktop notification service (`notify-send`, `osascript`, or Windows toast notifications).
- **Package Distribution Platforms:** Downloading or installing kport via WinGet, GitHub Releases, PyPI, Chocolatey, Snapcraft, or OS package managers is subject to the respective platform's privacy policy.

---

## 5. Retention and Deletion

- **Transient Inspection Data:** Process details, network bindings, active connections, container mappings, and Git metadata inspected in CLI, TUI, watch mode, or read-only MCP calls are held in volatile memory only for the duration of the command or tool call and are discarded immediately afterward.
- **Local Audit Log:** `~/.kport/audit.log` is retained locally on disk and rotates once when it reaches 10 MiB (keeping at most one rotated file, `~/.kport/audit.log.1`). You can inspect it with `kport audit` and delete it at any time by removing those files:
  - **Windows (PowerShell):** `Remove-Item "$HOME\.kport\audit.log*" -ErrorAction SilentlyContinue`
  - **Linux / macOS:** `rm -f ~/.kport/audit.log*`
- **Local Rules and Config Files:** `~/.kport/mcp_rules.json` (or `%APPDATA%\.kport\mcp_rules.json`) and any `.kport.json` or exported audit files persist locally until you edit or delete them.
- **AI Client Retention:** Any tool outputs forwarded by an MCP host to a third-party AI model provider are governed by that client's and provider's retention and deletion controls.

---

## 6. User Consent and Controls

- **Explicit Invocation:** kport inspects your system and executes actions only when you invoke it directly or configure an MCP host to run `kport mcp`.
- **Opt-In MCP Integration:** The MCP server does not run in the background by default; you must explicitly start it or register it in your AI client configuration.
- **Interactive Confirmation & Dry-Run:** Destructive CLI actions prompt for confirmation by default (unless `-y` / `--yes` is explicitly passed) and support `--dry-run` to preview actions without modifying processes or containers.
- **Granular MCP Safety Rules & Protections:**
  - Critical system ports (e.g., SSH, DNS, HTTP/HTTPS, databases, Kubernetes API, Docker daemon) and critical system processes are protected by default in both CLI and MCP. The `--bypass-safety` override is **never** available to MCP tools.
  - You can restrict or deny destructive MCP operations (`kill_port`, `kill_pid`, `kill_process`, `stop_service`, `swap`) per `agent_id`, action, port range, PID, or process name using `~/.kport/mcp_rules.json` (including built-in `enterprise` deny-by-default or `ci` presets).

---

## 7. Security Practices

- **Credential Sanitization:** Before returning Git `remote_origin` URLs in diagnostics or MCP responses, kport strips embedded `user:password@` or `user@` credentials from HTTP/HTTPS URLs.
- **Zero Outbound Telemetry & Minimal Network Footprint:** kport makes no outbound network requests during inspection, diagnostics, or MCP execution. It opens a local listening socket only when you explicitly invoke `kport hold` or `kport swap` (or the MCP `swap` tool) to reserve a port.
- **Least-Privilege Execution:** kport runs with the privileges of the invoking user and only accesses process/socket metadata permitted by the operating system.
- **Two-Layer MCP Safety Shield:** All destructive MCP calls are validated against both static system protection lists and the configurable MCP v2 ruleset before execution.
- **Local File Protection:** Local files written by kport (`audit.log`, `mcp_rules.json`) are stored inside your user profile directory under standard OS user permissions.
- **Handover Command Caution:** If you or an authorized MCP client explicitly supplies a handover command to `kport swap --command` (or the MCP `swap` tool's `command` parameter), that command is executed locally via a shell subprocess; use MCP v2 `enterprise` rules to restrict `swap` to trusted agents or deny it where not needed.

---

## 8. Changes to This Policy & Contact

Updates to this Privacy Policy will be published in this file at `https://github.com/farman20ali/kport/blob/main/PRIVACY.md` with an updated effective date.

If you have questions, privacy concerns, or security reports regarding kport:
- **Email:** alienhub.dev@gmail.com
- **GitHub Issues:** https://github.com/farman20ali/kport/issues
