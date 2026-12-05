# portsentry-mcp

A safety-gated MCP server that lets AI coding assistants diagnose and fix local port conflicts on Windows — without guessing `lsof`/`netstat`/`taskkill`.

## What it is

`portsentry-mcp` is a Windows-first [Model Context Protocol](https://modelcontextprotocol.io) server for Claude Desktop, Cursor, VS Code Copilot, Windsurf, and any other MCP-capable client. It exposes five deterministic tools over stdio (JSON-RPC) that inspect which process or Docker container holds a TCP/UDP port, classify the safety risk, and terminate only what is safe to stop.

It is built for local development on Windows: orphaned `uvicorn --reload`, backgrounded `vite`, or a stopped Docker Compose stack can leave a port bound after you think the service is gone. The next start fails with `EADDRINUSE` / `Errno 10048`. `portsentry-mcp` turns that guesswork into a structured, safety-gated recovery.

## Why it exists

AI assistants usually respond to port conflicts by guessing platform-specific shell commands. That burns context, misses parent/child reloader trees, and can end in a catastrophic `kill -9` against an IDE, a database, or a system daemon. `portsentry-mcp` gives the assistant structured facts and a guarded action surface:

- **Inspect first** — PID, process tree, cwd, RAM, IPv4/IPv6 family, socket state, Docker container.
- **Classify safety** — `SAFE_DEV_PROCESS`, `STATEFUL_DATA_SERVICE`, `DOCKER_CONTAINER`, or `SYSTEM_PROTECTED`.
- **Act only through invariants** — protected PIDs and IDEs are hard-blocked, databases require explicit confirmation, reloader trees are terminated as a unit, and PID reuse is checked before every signal. Unknown/custom binaries are blocked by default until you explicitly opt in (`confirm_custom_service=True` or `PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1`).

## The five tools

| Tool | Purpose |
|------|---------|
| `inspect_port(port)` | Full report for one port: owning PID(s), process name, CLI args, cwd, RAM, interface, socket state, parent process, safety classification, Docker container details. |
| `scan_dev_ports(start_port=3000, end_port=9999)` | Table of every active TCP `LISTEN` socket in a range plus Docker-published ports, to spot collisions across microservices. |
| `list_zombie_containers()` | Containers in `exited`, `dead`, `created`, or `restarting` states, with exit codes, host ports, restart policies, crash-loop warnings. Degrades cleanly when Docker is stopped. |
| `free_port_safely(port, force=False, confirm_data_service=False, confirm_custom_service=False)` | Guarded recovery. Stops the owning container through the Docker API, or terminates the verified process/reloader tree with graceful escalation. |
| `cleanup_zombie_containers(dry_run=True)` | Previews removable `exited`/`dead` containers by default; removes them only when `dry_run=False`. |

## How it works end to end

![End-to-end recovery flow](docs/assets/portsentry-flow.png)

The assistant never guesses shell commands. It asks `portsentry-mcp` for facts, receives a structured report (PID, process tree, socket family, Docker owner), and then calls `free_port_safely` only for an owner the guardrails allow. Protected processes, stateful databases, and custom binaries stop the flow until a human explicitly opts in.

[Open the interactive flow](docs/assets/portsentry-flow.html) for pan, zoom, focus, search, and export. It opens at full scale with no auto-playing camera, so the whole path stays readable.

## Safety invariants

| Invariant | Guarantee |
|-----------|-----------|
| **A — Protected processes** | Hard-blocks PID `0`, `1`, `4`, the MCP server's own PID, its parent, and protected binaries (System, svchost.exe, explorer.exe, dockerd, Code.exe, Cursor, sshd, and variants). `force=True` does not override. |
| **B — Stateful services** | Refuses to terminate PostgreSQL, MySQL, MongoDB, Redis, RabbitMQ, and similar stores unless `confirm_data_service=True` is explicitly supplied. |
| **C — Reloader trees** | When the listener is a child of a dev supervisor (`uvicorn`, `gunicorn`, `nodemon`, `vite`, `next-server`, `node`, `python`, `cargo`, `go`) in the same working directory, the whole tree is terminated so the supervisor cannot respawn a worker on the same port. |
| **D — Graceful escalation** | Verifies `(pid, create_time)` against PID reuse, ignores zombies, sends `terminate()`/SIGTERM, waits up to 3 s, and only escalates to `kill()`/SIGKILL when `force=True` or the process survives the timeout. |
| **E — Docker restart policy** | Warns when a stopped container uses `always` or `unless-stopped`, because Docker or Compose may recreate it. |

## Install on Windows

Requires Python 3.10+ and [uv](https://docs.astral.sh/uv/).

### From a clone

```powershell
git clone https://github.com/Savadimihir2003/portsentry-mcp.git
cd portsentry-mcp
uv sync
uv run portsentry-mcp
```

`uv run portsentry-mcp` starts the stdio server and waits for an MCP client. It is not meant to be run interactively.

### Directly from GitHub with `uvx`

```powershell
uvx --from git+https://github.com/Savadimihir2003/portsentry-mcp portsentry-mcp
```

## Client configuration (Windows)

Add to your MCP client config. Windows paths:

**Claude Desktop** — `%APPDATA%\Claude\claude_desktop_config.json`:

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

**Cursor** — `~/.cursor/mcp.json` or `.cursor/mcp.json`:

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

## Live demo: chaos dashboard

The repository ships a zero-dependency dashboard and five live failure scenarios:

![portsentry-mcp chaos dashboard](docs/assets/dashboard.png)

*Simulation mode: Scenario 2 (reloader trap) is active while Scenario 1 is already recovered. Every panel shown here runs without binding live ports or touching Docker.*

```powershell
uv run python demo_showcase/chaos_orchestrator.py
```

Open <http://127.0.0.1:8080>. The demo binds ports 5050–5052 and 6380 and serves the dashboard on 8080. Stop anything already using those ports, and press `Ctrl+C` to clean up all spawned workers.

The dashboard walks through five scenarios: ghost conflict, reloader trap, IPv6 shadow, stateful DB gate, and protected PID guardrail. It includes a guided 1→5 scenario flow, a reset-all control, a `--sim` simulation mode that runs without binding live ports or Docker, and an exportable JSON audit log with per-scenario recovery latency summaries.

## Safety model and limitations

- **Local host only.** The server inspects the machine it runs on; it is not a remote scanner or a firewall.
- **Windows-first.** CI and field verification are scoped to Windows (`windows-latest`).
- **Process metadata needs permissions.** Some `cwd`, `cmdline`, or socket ownership details are unavailable without elevated privileges; the tools degrade with explicit messages.
- **Docker tools need a running daemon.** Container inspection and cleanup return guidance when Docker Desktop is stopped.
- **Unknown binaries default to blocked.** A custom production service not on the protected/stateful lists requires explicit opt-in before termination.
- **No telemetry, no persistence.** The server writes nothing except stderr logs. `stdout` is reserved for JSON-RPC.

## Development

```powershell
uv sync
uv run pytest -v
uv build
```

Guardrail changes require tests that prove the invariant still holds. See [CONTRIBUTING.md](CONTRIBUTING.md).