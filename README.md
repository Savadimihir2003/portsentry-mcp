# portsentry-mcp

**A safety-gated MCP server that lets AI coding assistants diagnose and fix local port conflicts without guessing OS commands.**

`portsentry-mcp` is a production-oriented [Model Context Protocol](https://modelcontextprotocol.io) server for Claude Desktop, Cursor, VS Code Copilot, Windsurf, and any other MCP-capable client. It turns brittle `lsof` / `netstat` / `taskkill` guesswork into five deterministic tools backed by `psutil` and the Docker SDK.

> Formerly designed under the working name `sockguard-mcp`; the shipped package and entrypoint are `portsentry-mcp`.

---

## Why this exists

A crashed `uvicorn --reload`, a backgrounded `vite`, an orphaned `nodemon`, or a Docker Compose stack can leave a TCP or UDP port bound long after the developer thinks the service stopped. The next start fails with `EADDRINUSE`, `Errno 98`, or `Errno 10048`.

AI assistants usually respond by guessing platform-specific shell commands. That burns context, fails across operating systems, misses parent/child reloader trees, and can end in a catastrophic `kill -9` against an IDE, a database, or a system daemon.

`portsentry-mcp` gives the assistant structured facts and a guarded action surface:

- **Inspect first** — PID, process tree, cwd, RAM, IPv4/IPv6 family, socket state, Docker container.
- **Classify safety** — `SAFE_DEV_PROCESS`, `STATEFUL_DATA_SERVICE`, `DOCKER_CONTAINER`, or `SYSTEM_PROTECTED`.
- **Act only through invariants** — protected PIDs and IDEs are hard-blocked, databases require explicit confirmation, reloader trees are terminated as a unit, and PID reuse is checked before every signal.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────┐
│  AI client: Claude Desktop / Cursor / VS Code / Windsurf     │
│  MCP over stdio (JSON-RPC)                                   │
└───────────────────────────────┬──────────────────────────────┘
                                │
┌───────────────────────────────▼──────────────────────────────┐
│  portsentry-mcp  (FastMCP, stdio transport)                  │
│                                                              │
│  server.py            5 MCP tools + Markdown guidance        │
│  guardrails.py        pure policy, classification, gates     │
│  os_inspector.py      psutil sockets, trees, termination     │
│  docker_inspector.py  Docker SDK container resolution        │
└───────────────┬──────────────────────────────┬───────────────┘
                │                              │
        psutil / host OS                 Docker Engine API
   TCP + UDP, IPv4 + IPv6,          containers, host port maps,
   process trees, PID identity      restart policies, exit codes
```

Design rules:

- `stdout` is reserved for JSON-RPC. Application logging goes to `stderr`.
- Policy (`guardrails.py`) is pure and side-effect-free; OS and Docker access stay in their own modules.
- Every tool returns concise Markdown with an explicit **AI guidance** section, so the assistant can explain the situation before acting.

---

## The five tools

| Tool | Purpose |
|------|---------|
| `inspect_port(port)` | Full report for one port: owning PID(s), process name, CLI args, cwd, RAM, IPv4/IPv6 interface, socket state (`LISTEN`, `UDP`, `TIME_WAIT`, `FIN_WAIT*`), parent process, safety classification, and Docker container details when the listener is a Docker proxy. |
| `scan_dev_ports(start_port=3000, end_port=9999)` | Table of every active TCP `LISTEN` socket in a range plus Docker-published ports, so the assistant can spot collisions across microservices. |
| `list_zombie_containers()` | Containers in `exited`, `dead`, `created`, or `restarting` states, with exit codes, bound host ports, restart policies, and crash-loop warnings. Degrades cleanly when Docker is stopped or absent. |
| `free_port_safely(port, force=False, confirm_data_service=False)` | Guarded recovery. Stops the owning container through the Docker API, or terminates the verified process/reloader tree with graceful escalation. |
| `cleanup_zombie_containers(dry_run=True)` | Previews removable `exited`/`dead` containers by default; removes them only when `dry_run=False`. |

---

## Safety invariants

| Invariant | Guarantee |
|-----------|-----------|
| **A — Protected processes** | Hard-blocks PID `0`, `1`, `4`, the MCP server's own PID, its parent, and protected binaries (`systemd`, `init`, `launchd`, `System`, `svchost.exe`, `explorer.exe`, `sshd`, `dockerd`, `containerd`, `Code.exe`, `Cursor`, and variants). `force=True` does not override this. |
| **B — Stateful services** | Refuses to terminate PostgreSQL, MySQL, MongoDB, Redis, RabbitMQ, and similar stores unless `confirm_data_service=True` is explicitly supplied. |
| **C — Reloader trees** | When the listener is a child of a dev supervisor (`uvicorn`, `gunicorn`, `nodemon`, `vite`, `next-server`, `node`, `python`, `cargo`, `go`) in the same working directory, the whole tree is terminated so the supervisor cannot immediately respawn a worker on the same port. |
| **D — Graceful escalation** | Verifies `(pid, create_time)` against PID reuse, ignores zombie processes, sends `terminate()`/SIGTERM, waits up to 3 s, and only escalates to `kill()`/SIGKILL when `force=True` or the process survives the timeout. |
| **E — Docker restart policy** | Warns when a stopped container uses `always` or `unless-stopped`, because Docker or Compose may recreate it. |

### Edge cases handled

| # | Edge case | Behaviour |
|---|-----------|-----------|
| 1 | `psutil.AccessDenied` on system-wide enumeration | Falls back to per-process `process_iter()` socket enumeration. |
| 2 | `TIME_WAIT` / `FIN_WAIT1` / `FIN_WAIT2` | Reports kernel cooldown instead of falsely claiming the port is free. |
| 3 | UDP listeners | Detects bound datagram sockets (psutil reports `NONE` status) and reports them as `UDP`. |
| 4 | Dual-stack IPv4 + IPv6 | Reports both `127.0.0.1` and `::1` (or wildcard) listeners on the same port. |
| 5 | Docker port proxy | Resolves `docker-proxy` / `com.docker.backend` to the owning container and stops the container, never the proxy binary. |
| 6 | Parent/child reloader respawn trap | Walks the supervisor chain in the same `cwd` and terminates root plus descendants. |
| 7 | PID reuse race | Compares `create_time` before signalling; skips a recycled PID. |
| 8 | Zombie processes | Ignores `STATUS_ZOMBIE`; the OS reaps them. |
| 9 | Docker daemon stopped / SDK missing | Returns actionable Markdown instead of raising. |
| 10 | Stateful database or broker | Blocks until `confirm_data_service=True`. |
| 11 | Protected system/IDE process | Hard-block with guidance; never sends a signal. |
| 12 | Auto-restarting container | Stops it but warns about `always` / `unless-stopped` policies. |

---

## Install

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

### From a clone (works today)

```bash
git clone https://github.com/Savadimihir2003/portsentry-mcp.git
cd portsentry-mcp
uv sync
uv run portsentry-mcp
```

`uv run portsentry-mcp` starts the stdio server and waits for an MCP client. It is not meant to be run interactively.

### Directly from GitHub with `uvx`

```bash
uvx --from git+https://github.com/Savadimihir2003/portsentry-mcp portsentry-mcp
```

### From PyPI (once published)

```bash
uvx portsentry-mcp
```

---

## Client configuration

Use the GitHub form below until the package is published to PyPI; after publication, replace the `--from ...` arguments with `["portsentry-mcp"]`.

### Claude Desktop

Config file:

- macOS: `~/Library/Application Support/Claude/claude_desktop_config.json`
- Windows: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "portsentry": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Savadimihir2003/portsentry-mcp",
        "portsentry-mcp"
      ]
    }
  }
}
```

### Cursor

Project file `.cursor/mcp.json` or user file `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "portsentry": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Savadimihir2003/portsentry-mcp",
        "portsentry-mcp"
      ]
    }
  }
}
```

### VS Code (Copilot)

Project file `.vscode/mcp.json`:

```json
{
  "servers": {
    "portsentry": {
      "type": "stdio",
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Savadimihir2003/portsentry-mcp",
        "portsentry-mcp"
      ]
    }
  }
}
```

### Windsurf

Config file `~/.codeium/windsurf/mcp_config.json`:

```json
{
  "mcpServers": {
    "portsentry": {
      "command": "uvx",
      "args": [
        "--from",
        "git+https://github.com/Savadimihir2003/portsentry-mcp",
        "portsentry-mcp"
      ]
    }
  }
}
```

### Local checkout instead of GitHub

Point `--from` at the checkout:

```json
"args": ["--from", "C:\\path\\to\\portsentry-mcp", "portsentry-mcp"]
```

---

## Live demo: SockGuard Chaos Dashboard

The repository ships a zero-build observability dashboard and five real failure scenarios. No Node, npm, or CDN access is required.

```bash
uv run python demo_showcase/chaos_orchestrator.py
```

Open <http://127.0.0.1:8080>. The orchestrator prints its PID and worker working directory to `stderr`.

The demo binds ports **5050, 5051, 5052, and 6380** and serves the dashboard on **8080**. Stop anything already using those ports, and press `Ctrl+C` to clean up all spawned workers.

| Scenario | What it proves |
|----------|----------------|
| 1. Ghost background process | An orphaned `v1-ghost` holds `127.0.0.1:5050` and returns HTTP 503, so `v2-healthy` cannot bind. The AI inspects, classifies, frees the port, and restarts v2.0. |
| 2. Reloader parent-child trap | Killing only the child of a supervisor causes an immediate respawn. The MCP tool must terminate the whole tree. |
| 3. Dual-stack IPv6 shadow conflict | A listener on `[::1]:5052` is detected alongside IPv4 sockets. |
| 4. Stateful database gate | A simulated `redis-server` on `:6380` is blocked by Invariant B until explicit confirmation. |
| 5. Protected PID guardrail | Attempts against the orchestrator's own PID and OS PID 1 are hard-blocked, even with `force=True`. |

The dashboard polls telemetry every 500 ms and shows port state (`RED CONFLICT` → `AMBER CLEARED` → `GREEN HEALTHY`), process trees, RAM, HTTP health, guardrail gates, and a timestamped audit feed with recovery latency. Its recovery button calls the real `free_port_safely()` tool in-process; scenario 5 calls the real `check_termination_allowed()` guardrail.

### Manual browser walkthrough

1. Start the orchestrator from the repository root with the command above and open <http://127.0.0.1:8080>.
2. **Scenario 1:** click **Scenario 1** in the launcher strip. Card `5050` turns `RED CONFLICT` with HTTP 503. Click **AI Diagnose** to read the plain-language finding, then **AI Safe Recovery** → `AMBER CLEARED`. Finally click **Restart NexusAPI v2.0** → `GREEN HEALTHY`, HTTP 200.
3. **Scenario 2:** click **Reset**, then **Scenario 2**. Card `5051` shows a supervisor and child. Click **Kill child only** and watch the PID change and the respawn counter increment. Now click **AI Diagnose** → **AI Safe Recovery**; both PIDs disappear and no new worker respawns.
4. **Scenario 3:** click **Reset**, then **Scenario 3**. Card `5052` shows the IPv6 `::1` listener. Click **AI Diagnose** → **AI Safe Recovery**.
5. **Scenario 4:** click **Reset**, then **Scenario 4**. Card `6380` hosts the simulated Redis service. Click **AI Safe Recovery** — Invariant B blocks it. Click **Confirm Data Service Shutdown** to clear the port.
6. **Scenario 5:** click **Reset**, then **Scenario 5**. Click **AI Diagnose** → **AI Safe Recovery** (use force if offered). Invariant A hard-blocks both the orchestrator's own PID and PID 1; the dashboard remains alive.
7. Click **Reset** at any time to terminate all demo workers and restore `IDLE` state. The audit feed records every transition with a timestamp and recovery latency.

Stop the orchestrator with `Ctrl+C` in its terminal; it terminates all spawned workers on shutdown.

A manual, evidence-backed walkthrough with observed PIDs and latencies is in [`docs/TECHNICAL_VALIDATION.md`](docs/TECHNICAL_VALIDATION.md).

---

## Development

```bash
uv sync
uv run pytest -v
uv build
```

The test suite covers pure guardrail policy, mocked OS/Docker failure modes, UDP and dual-stack detection, reloader trees, PID reuse, Docker offline degradation, the FastMCP tool layer, and a real stdio handshake against the packaged entrypoint.

Run the demo after changes that touch termination logic:

```bash
uv run python demo_showcase/chaos_orchestrator.py
```

Then exercise all five scenarios and confirm the audit feed reports `PORT_FREED_SAFELY` with no respawn.

---

## Security model and limitations

- **Local host only.** The server inspects the machine it runs on; it is not a remote scanner or a firewall.
- **Process metadata needs permissions.** Some `cwd`, `cmdline`, or socket ownership details are unavailable without elevated privileges; the tools degrade with explicit messages.
- **Docker tools need a running daemon.** Container inspection and cleanup return guidance when Docker Desktop/Engine is stopped or the SDK is missing.
- **Unknown binaries default to `SAFE_DEV_PROCESS`.** The protected and stateful lists cover common system daemons, IDEs, databases, and brokers, but a custom production service not on those lists is eligible for termination. Review the inspection report before using `force=True`.
- **`force=True` skips the 3-second grace period** and sends SIGKILL after the same identity and guardrail checks.
- **No telemetry, no persistence.** The server writes nothing except stderr logs.
- **Cross-platform intent, per-OS verification.** The CI workflow is configured to run the test suite on Linux, macOS, and Windows. The interactive demo and the manual validation in this repository were performed on Windows; macOS and Linux have not yet been field-verified. Report platform-specific issues with the output of `inspect_port` and your OS version.

---

## License

MIT. See [LICENSE](LICENSE).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Guardrail changes require tests that prove the invariant still holds.
