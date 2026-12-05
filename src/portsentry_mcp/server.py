"""portsentry-mcp FastMCP server — 5 tools over stdio transport.

IMPORTANT: Never print() to stdout. All logging goes to stderr so the
stdio JSON-RPC framing is never corrupted.

Tool responses are written as structured, actionable Markdown so an AI
assistant can reason about the situation and guide the developer step-by-step
to resolution in plain language.
"""

from __future__ import annotations

import logging
import os
import sys
from textwrap import dedent

import psutil
from mcp.server.fastmcp import FastMCP

from .docker_inspector import (
    cleanup_zombies,
    find_containers_by_port,
    list_zombie_containers_info,
    stop_container_safely,
)
from .guardrails import (
    SafetyClassification,
    check_termination_allowed,
    is_dev_supervisor,
)
from .os_inspector import (
    find_port_entries,
    resolve_reloader_root,
    scan_listening_ports,
    terminate_process_tree,
    validate_port,
)

# ── Logging ──────────────────────────────────────────────────────────────────
# Redirect all log output to stderr; stdout is reserved for JSON-RPC frames.
logging.basicConfig(
    stream=sys.stderr,
    level=logging.WARNING,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("portsentry_mcp.server")

# ── FastMCP application ───────────────────────────────────────────────────────
mcp = FastMCP(
    "portsentry-mcp",
    instructions=(
        "Windows MCP server that gives AI coding assistants deterministic, "
        "safety-gated control over local network port conflicts, orphaned dev-server "
        "process trees, and zombie Docker containers."
    ),
)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _fmt_cmdline(cmdline: list[str]) -> str:
    if not cmdline:
        return "*(unavailable)*"
    joined = " ".join(cmdline)
    return f"`{joined[:200]}`" if len(joined) <= 200 else f"`{joined[:200]}…`"


def _fmt_mb(mb: float | None) -> str:
    return f"{mb:.1f} MB" if mb is not None else "*(unavailable)*"


def _next_steps_for_classification(
    classification: str,
    port: int,
    name: str | None,
    confirm_data_service: bool = False,
    confirm_custom_service: bool = False,
) -> str:
    name = name or "unknown"
    if classification == SafetyClassification.SAFE_DEV_PROCESS:
        return (
            f"**AI guidance:** Call `free_port_safely(port={port})` to safely terminate "
            f"**{name}** (and its full reloader tree if it has one). "
            "The tool will send SIGTERM, wait 3 s, then SIGKILL only if needed."
        )
    if classification == SafetyClassification.STATEFUL_DATA_SERVICE:
        if confirm_data_service:
            return (
                f"**AI guidance:** `confirm_data_service=True` was set. "
                f"Call `free_port_safely(port={port}, confirm_data_service=True)` to stop **{name}**. "
                "Warn the developer that an ungraceful shutdown risks data loss."
            )
        return (
            f"**AI guidance:** **{name}** is a stateful data service (database / broker). "
            "Stopping it without an orderly shutdown risks data corruption. "
            f"Ask the developer to confirm, then call `free_port_safely(port={port}, confirm_data_service=True)`. "
            "Alternatively, use the native service manager (e.g. `pg_ctl stop`, `redis-cli shutdown`)."
        )
    if classification == SafetyClassification.DOCKER_CONTAINER:
        return (
            f"**AI guidance:** Port {port} is managed by Docker. "
            "Call `list_zombie_containers()` to inspect the container state, then "
            f"`free_port_safely(port={port})` which will route through the Docker stop path. "
            "Check the restart policy — if it is `always` or `unless-stopped` the container "
            "will restart automatically unless you update the policy or run `docker compose down`."
        )
    if classification == SafetyClassification.CUSTOM_SERVICE:
        if confirm_custom_service:
            return (
                f"**AI guidance:** `confirm_custom_service=True` was set. "
                f"Call `free_port_safely(port={port}, confirm_custom_service=True)` to stop **{name}**."
            )
        return (
            f"**AI guidance:** **{name}** is a custom or unrecognized binary (not a known dev runtime/supervisor). "
            "Ask the developer to confirm stopping it, then call "
            f"`free_port_safely(port={port}, confirm_custom_service=True)` "
            "(or set `PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1`)."
        )
    # SYSTEM_PROTECTED
    return (
        f"**AI guidance:** Port {port} is held by a **protected system/IDE process** (`{name}`). "
        "portsentry-mcp will not terminate it. "
        "Choose a different port for your dev server or investigate the conflict manually."
    )


# ─────────────────────────────────────────────────────────────────────────────
# Tool 1 — inspect_port
# ─────────────────────────────────────────────────────────────────────────────

@mcp.tool()
def inspect_port(port: int) -> str:
    """Inspect which process or Docker container is occupying a specific TCP/UDP port.

    Returns structured Markdown with PID, process name, CLI arguments, working
    directory, RAM usage, socket address family, safety classification, and
    AI-guided next steps so your assistant can explain the situation and walk
    you through the resolution.

    Edge cases handled:
    - psutil.AccessDenied (restricted Windows permissions): falls back to per-process enumeration.
    - TIME_WAIT / FIN_WAIT kernel cooldown sockets (pid=None).
    - Docker port-proxy resolution → actual container name, image, restart policy.
    - Dual-stack IPv4 + IPv6 listeners reported together.

    Args:
        port: TCP/UDP port number to inspect (1–65535).
    """
    try:
        validate_port(port)
    except ValueError as exc:
        return f"❌ **Invalid port:** {exc}"

    entries = find_port_entries(port)

    if not entries:
        # Also check Docker even when no OS socket found (container might have stopped
        # but port was recently freed)
        docker_containers, _docker_err = find_containers_by_port(port)
        if docker_containers:
            lines = [f"## 🐳 Port {port} — Docker Containers (no OS socket found)\n"]
            for c in docker_containers:
                lines.append(f"- **{c.name}** (`{c.id_short}`) image=`{c.image}` "
                              f"status=`{c.status}` restart-policy=`{c.restart_policy}`")
            lines.append("")
            lines.append(_next_steps_for_classification(
                SafetyClassification.DOCKER_CONTAINER, port, docker_containers[0].name
            ))
            return "\n".join(lines)

        return dedent(f"""\
            ## ✅ Port {port} — Free

            No active LISTEN, TIME_WAIT, or FIN_WAIT sockets found on port {port}.
            No running Docker containers are publishing this host port.

            **AI guidance:** Port {port} appears to be available. \
            You can safely start your service on this port.
        """)

    lines: list[str] = [f"## 🔍 Port {port} — Inspection Report\n"]

    for entry in entries:
        is_cooldown = entry.status in ("TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2")
        status_icon = "⏳" if is_cooldown else "🔴"

        lines.append(f"### {status_icon} Socket: `{entry.ip}:{port}` ({entry.family}) — `{entry.status}`")

        # --- Sockets without a visible owning process (cooldown or restricted) ---
        if is_cooldown or entry.pid is None:
            lines.append(
                f"- **Status:** `{entry.status}` — no owning user-space process is visible"
            )
            lines.append("- **Classification:** `SYSTEM_PROTECTED`")
            lines.append("")
            lines.append(
                f"**AI guidance:** No user-space process is visible for this `{entry.status}` socket. "
                "If it is in `TIME_WAIT`/`FIN_WAIT`, the kernel is draining it — wait 30–120 s. "
                "If it is a UDP socket, re-run the MCP server with elevated privileges to resolve "
                "the owner, or start your replacement service on a different port."
            )
            lines.append("")
            continue

        # --- Docker proxy resolution ---
        if entry.is_docker_proxy:
            docker_containers, _docker_err = find_containers_by_port(port)
            lines.append(f"- **PID:** `{entry.pid}` (`{entry.process_name}` — Docker port proxy)")
            lines.append(f"- **Interface:** `{entry.ip}` ({entry.family})")
            if docker_containers:
                for c in docker_containers:
                    lines.append(f"- **Container:** `{c.name}` (`{c.id_short}`)")
                    lines.append(f"- **Image:** `{c.image}`")
                    lines.append(f"- **Container status:** `{c.status}`")
                    lines.append(f"- **Restart policy:** `{c.restart_policy}`")
                    lines.append(f"- **Bound ports:** {', '.join(c.host_ports) or 'none'}")
            else:
                lines.append("- **Container:** *(could not resolve — Docker may be stopping)*")
            lines.append(f"- **Classification:** `DOCKER_CONTAINER`")
            lines.append("")
            lines.append(_next_steps_for_classification(
                SafetyClassification.DOCKER_CONTAINER,
                port,
                docker_containers[0].name if docker_containers else entry.process_name,
            ))
            lines.append("")
            continue

        # --- Regular process ---
        lines.append(f"- **PID:** `{entry.pid}`")
        lines.append(f"- **Process:** `{entry.process_name or '(unknown)'}`")
        lines.append(f"- **Command:** {_fmt_cmdline(entry.cmdline)}")
        lines.append(f"- **Working dir:** `{entry.cwd or '(unavailable)'}`")
        lines.append(f"- **RAM usage:** {_fmt_mb(entry.ram_mb)}")
        lines.append(f"- **Interface:** `{entry.ip}` ({entry.family})")
        lines.append(f"- **Classification:** `{entry.classification}`")

        if entry.parent_pid is not None:
            lines.append(
                f"- **Parent process:** PID `{entry.parent_pid}` (`{entry.parent_name or '?'}`)"
            )

        lines.append("")
        lines.append(_next_steps_for_classification(
            entry.classification, port, entry.process_name
        ))
        lines.append("")

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Tool 2 — scan_dev_ports
# ─────────────────────────────────────────────────────────────────────────────

@mcp.tool()
def scan_dev_ports(start_port: int = 3000, end_port: int = 9999) -> str:
    """Scan a port range for active LISTEN sockets and map each to its owning process or Docker container.

    Returns a structured Markdown table of all occupied ports in the range so your
    AI assistant can spot collisions across microservices and suggest which ports
    to free before starting a new service.

    Args:
        start_port: Lower bound of the scan range (inclusive, default 3000).
        end_port:   Upper bound of the scan range (inclusive, default 9999).
    """
    try:
        validate_port(start_port)
        validate_port(end_port)
        if start_port > end_port:
            return f"❌ **Invalid range:** start_port ({start_port}) must be ≤ end_port ({end_port})."
    except ValueError as exc:
        return f"❌ **Invalid port range:** {exc}"

    entries = scan_listening_ports(start_port, end_port)

    # Augment with Docker bound ports
    from .docker_inspector import list_all_bound_ports
    docker_by_port, _docker_err = list_all_bound_ports()

    if not entries and not docker_by_port:
        return dedent(f"""\
            ## ✅ Port Scan: {start_port}–{end_port}

            No active LISTEN sockets or Docker-managed ports found in this range.

            **AI guidance:** The range {start_port}–{end_port} is clear. \
            You can start your services on any port in this range.
        """)

    lines: list[str] = [
        f"## 📡 Port Scan: {start_port}–{end_port}\n",
        f"Found **{len(entries)} OS socket(s)** + "
        f"**{sum(len(v) for v in docker_by_port.values())} Docker binding(s)**.\n",
        "| Port | Interface | Family | PID | Process | RAM | Classification |",
        "|------|-----------|--------|-----|---------|-----|----------------|",
    ]

    seen_ports: set[int] = set()
    for entry in entries:
        seen_ports.add(entry.port)
        pid_str = str(entry.pid) if entry.pid is not None else "kernel"
        name_str = entry.process_name or "unknown"
        ram_str = _fmt_mb(entry.ram_mb)
        lines.append(
            f"| `{entry.port}` | `{entry.ip}` | {entry.family} "
            f"| `{pid_str}` | `{name_str}` | {ram_str} | `{entry.classification}` |"
        )

    for port_num, containers in sorted(docker_by_port.items()):
        if start_port <= port_num <= end_port and port_num not in seen_ports:
            for c in containers:
                lines.append(
                    f"| `{port_num}` | Docker | — | — | `{c.name}` (`{c.image}`) | — | `DOCKER_CONTAINER` |"
                )

    lines.append("")

    # Identify conflicts (same port appearing multiple times)
    from collections import Counter
    port_counts: Counter[int] = Counter(e.port for e in entries)
    conflicts = [p for p, count in port_counts.items() if count > 1]
    if conflicts:
        lines.append(f"⚠️ **Port conflicts detected:** `{', '.join(str(p) for p in sorted(conflicts))}`")
        lines.append(
            "**AI guidance:** Multiple sockets share the same port. "
            "Call `inspect_port(port)` on each conflicting port for details, then "
            "`free_port_safely(port)` to clear the blocker before starting your service."
        )
    else:
        lines.append(
            "**AI guidance:** No port conflicts detected in this range. "
            "Call `inspect_port(port)` on any specific port for deeper details."
        )

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Tool 3 — list_zombie_containers
# ─────────────────────────────────────────────────────────────────────────────

@mcp.tool()
def list_zombie_containers() -> str:
    """List Docker containers in crashed, exited, or stuck restart-loop states.

    Shows exit codes, bound host ports, and restart policies so your AI assistant
    can identify containers that may be holding ports hostage or wasting resources,
    and suggest whether to remove or restart them.

    Returns a clean message if the Docker daemon is stopped or not installed.
    """
    zombies, err = list_zombie_containers_info()

    if err and not zombies:
        return dedent(f"""\
            ## 🐳 Docker Zombie Containers

            **Docker is unavailable:** {err}

            **AI guidance:** The Docker daemon is not running or not installed. \
            If you need Docker for this project, start Docker Desktop on Windows. \
            Port conflicts from Docker containers are not visible until the daemon is running.
        """)

    if not zombies:
        return dedent("""\
            ## ✅ Docker Zombie Containers

            No containers in `exited`, `dead`, `created`, or `restarting` states found.

            **AI guidance:** All Docker containers are healthy or stopped cleanly. \
            Call `cleanup_zombie_containers(dry_run=True)` to preview any removable \
            exited containers, or `scan_dev_ports()` to look for port conflicts.
        """)

    lines: list[str] = [
        f"## 🧟 Docker Zombie Containers ({len(zombies)} found)\n",
        "| Container | ID | Image | Status | Exit Code | Host Ports | Restart Policy |",
        "|-----------|-----|-------|--------|-----------|------------|----------------|",
    ]

    has_crash_loop = False
    for c in zombies:
        exit_str = str(c.exit_code) if c.exit_code is not None else "—"
        ports_str = ", ".join(c.host_ports) if c.host_ports else "none"
        restart_badge = f"⚠️ `{c.restart_policy}`" if c.has_auto_restart else f"`{c.restart_policy}`"
        status_icon = "🔄" if c.status == "restarting" else "💀"
        lines.append(
            f"| `{c.name}` | `{c.id_short}` | `{c.image}` | {status_icon} `{c.status}` "
            f"| `{exit_str}` | `{ports_str}` | {restart_badge} |"
        )
        if c.status == "restarting":
            has_crash_loop = True

    lines.append("")

    if has_crash_loop:
        lines.append(
            "⚠️ **Crash-loop detected:** One or more containers are in a `restarting` loop — "
            "they may be repeatedly binding and releasing ports, causing intermittent `EADDRINUSE` errors."
        )
        lines.append(
            "**AI guidance:** Run `docker logs <container_id>` to diagnose the crash reason. "
            "Call `free_port_safely(port)` on any affected port to stop the container, "
            "or `cleanup_zombie_containers(dry_run=False)` to remove the exited/dead ones."
        )
    else:
        lines.append(
            "**AI guidance:** Call `cleanup_zombie_containers(dry_run=True)` to preview which "
            "containers can be removed, then `cleanup_zombie_containers(dry_run=False)` to delete them. "
            "Containers with `always` or `unless-stopped` restart policies will be recreated by Docker "
            "automatically — use `docker update --restart=no <id>` or `docker compose down` first."
        )

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Tool 4 — free_port_safely
# ─────────────────────────────────────────────────────────────────────────────

@mcp.tool()
def free_port_safely(
    port: int,
    force: bool = False,
    confirm_data_service: bool = False,
    confirm_custom_service: bool = False,
) -> str:
    """Safely terminate the process or Docker container blocking a port.

    Enforces five invariants (plus custom-binary opt-in) before any termination:
    - **Invariant A:** Hard-blocks OS/kernel PIDs (0, 1, 4), self, parent, and
      protected system binaries (System, svchost.exe, explorer.exe, dockerd, VS Code, Cursor, etc.).
    - **Invariant B:** Refuses to stop databases/brokers (postgres, mysqld, mongod,
      redis-server, rabbitmq) unless `confirm_data_service=True`.
    - **Custom binaries:** Blocks unknown or custom binaries unless
      `confirm_custom_service=True` or `PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1` is set.
    - **Invariant C:** When a listener is a child worker under a reloader supervisor
      (uvicorn, gunicorn, nodemon, vite, next, node, python…) in the same directory,
      terminates the **entire process tree** so the supervisor cannot respawn a new
      worker on the same port.
    - **Invariant D:** Verifies (pid, create_time) against PID-reuse race conditions,
      ignores zombie processes, sends SIGTERM first, waits up to 3 s, escalates to
      SIGKILL only if `force=True` or the process survives the timeout.
    - **Invariant E:** Warns when stopping a Docker container with `always` or
      `unless-stopped` restart policy (it will be recreated automatically).

    Args:
        port:                   Port to free (1–65535).
        force:                  Skip graceful SIGTERM and go straight to SIGKILL.
        confirm_data_service:   Required to stop a stateful database/broker process.
        confirm_custom_service: Required to stop a custom or unrecognized binary.
    """
    try:
        validate_port(port)
    except ValueError as exc:
        return f"❌ **Invalid port:** {exc}"

    entries = find_port_entries(port)

    if not entries:
        return dedent(f"""\
            ## ✅ Port {port} — Already Free

            No LISTEN or cooldown sockets found on port {port}.

            **AI guidance:** Port {port} is already available. \
            You can start your service immediately.
        """)

    # TCP and UDP are independent port spaces. When a TCP listener is the
    # conflict, do not terminate an unrelated UDP process that happens to use
    # the same numeric port. Pure-UDP conflicts are still actionable.
    tcp_entries = [entry for entry in entries if entry.status != "UDP"]
    udp_entries = [entry for entry in entries if entry.status == "UDP"]
    target_entries = tcp_entries or udp_entries

    lines: list[str] = [f"## 🔧 Freeing Port {port}\n"]
    if tcp_entries and udp_entries:
        lines.append(
            f"ℹ️ **Skipping {len(udp_entries)} UDP socket(s) on port {port}.** "
            "A TCP listener owns this conflict; TCP and UDP port spaces are independent, "
            "so the UDP process does not need to be stopped to bind a TCP server.\n"
        )
    any_action = False

    for entry in target_entries:
        is_cooldown = entry.status in ("TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2")

        if is_cooldown or entry.pid is None:
            lines.append(
                f"⏳ **`{entry.ip}:{port}` ({entry.family}) — `{entry.status}` (no visible owner)**\n"
                "No owning process is visible to terminate. If this is a TCP cooldown state, wait "
                "30–120 s for the kernel to drain it; if it is a UDP socket, re-run with elevated "
                "privileges or bind your replacement service on a different port.\n"
            )
            continue

        # ── Docker container path (Invariant E) ─────────────────────────────
        # Route Docker proxies before the raw-process guardrail: the proxy
        # binary is deliberately not killable as an OS process, but its
        # owning container can be stopped through the Docker API.
        if entry.is_docker_proxy:
            docker_containers, _err = find_containers_by_port(port)
            if not docker_containers:
                lines.append(
                    f"⚠️ **Docker proxy PID `{entry.pid}` found but container could not be resolved.** "
                    "The container may already be stopping. "
                    "Run `docker ps -a` to verify state.\n"
                )
                continue

            for c in docker_containers:
                result = stop_container_safely(c.id_short)
                if result["success"]:
                    lines.append(
                        f"✅ **Stopped Docker container `{c.name}` (`{c.id_short}`)**\n"
                        f"- Image: `{c.image}`\n"
                        f"- Previous status: `{result['previous_status']}`\n"
                        f"- Restart policy: `{result['restart_policy']}`\n"
                    )
                    if result.get("restart_warning"):
                        lines.append(f"⚠️ {result['restart_warning']}\n")
                    any_action = True
                else:
                    lines.append(
                        f"❌ **Failed to stop container `{c.name}`:** {result['message']}\n"
                        "**AI guidance:** Try `docker stop <container_id>` manually, "
                        "or run `docker compose down` to bring down the full stack.\n"
                    )
            continue

        # ── Guardrail check ──────────────────────────────────────────────────
        decision = check_termination_allowed(
            pid=entry.pid,
            name=entry.process_name or "",
            confirm_data_service=confirm_data_service,
            cmdline=entry.cmdline,
            is_docker_proxy=entry.is_docker_proxy,
            confirm_custom_service=confirm_custom_service,
        )

        if not decision.allowed:
            lines.append(
                f"🚫 **BLOCKED — `{entry.process_name}` (PID `{entry.pid}`)**\n\n"
                f"**Reason:** {decision.reason}\n\n"
                f"**AI guidance:** {decision.guidance}\n"
            )
            if decision.requires_confirmation:
                if decision.classification == SafetyClassification.CUSTOM_SERVICE:
                    lines.append(
                        f"To proceed, re-call `free_port_safely(port={port}, confirm_custom_service=True)` "
                        "(or set `PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1`) after the developer confirms.\n"
                    )
                else:
                    lines.append(
                        f"To proceed, re-call `free_port_safely(port={port}, confirm_data_service=True)` "
                        "after the developer confirms they understand the risk.\n"
                    )
            continue

        # ── OS process path (Invariants C + D) ──────────────────────────────
        # Resolve the full reloader supervisor tree (Invariant C)
        try:
            root, tree_procs = resolve_reloader_root(entry.pid, entry.create_time)
            tree_pids = [(p.pid, p.create_time()) for p in tree_procs]
            is_tree = len(tree_procs) > 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # Process already gone or access denied — treat as single-pid
            tree_pids = [(entry.pid, entry.create_time)]
            is_tree = False
            root = None

        if is_tree:
            pid_list = ", ".join(f"`{p}`" for p, _ in tree_pids)
            lines.append(
                f"🌲 **Reloader tree detected for `{entry.process_name}` (PID `{entry.pid}`)**\n"
                f"Terminating full process tree: {pid_list}\n"
                "(Invariant C: terminating only the child worker would trigger an immediate respawn)\n"
            )
        else:
            lines.append(
                f"🎯 **Terminating `{entry.process_name}` (PID `{entry.pid}`)**\n"
            )

        # Terminate (Invariant D)
        result = terminate_process_tree(tree_pids, force=force)

        terminated = result.get("terminated", [])
        killed = result.get("killed", [])
        zombies = result.get("ignored_zombies", [])
        already_gone = result.get("already_exited", [])
        reused = result.get("skipped_pid_reused", [])
        protected = result.get("skipped_protected", [])
        denied = result.get("access_denied", [])

        if terminated:
            lines.append(
                f"✅ **Gracefully terminated (SIGTERM):** PIDs {', '.join(f'`{p}`' for p in terminated)}\n"
            )
        if killed:
            lines.append(
                f"⚡ **Force-killed (SIGKILL):** PIDs {', '.join(f'`{p}`' for p in killed)}\n"
            )
        if already_gone:
            lines.append(
                f"ℹ️ **Already exited:** PIDs {', '.join(f'`{p}`' for p in already_gone)}\n"
            )
        if zombies:
            lines.append(
                f"🧟 **Zombie processes (ignored):** PIDs {', '.join(f'`{p}`' for p in zombies)} — "
                "the OS will reap these automatically.\n"
            )
        if reused:
            lines.append(
                f"⚠️ **PID-reuse detected:** PIDs {', '.join(f'`{p}`' for p in reused)} had a "
                "different create_time — skipped to avoid killing the wrong process.\n"
            )
        if protected:
            lines.append(
                f"🚫 **Protected (skipped):** PIDs {', '.join(f'`{p}`' for p in protected)}\n"
            )
        if denied:
            lines.append(
                f"🔒 **Access denied:** PIDs {', '.join(f'`{p}`' for p in denied)} — "
                "try running with elevated privileges.\n"
            )

        if terminated or killed or already_gone:
            any_action = True

    # ── Final status ─────────────────────────────────────────────────────────
    lines.append("---")
    if any_action:
        lines.append(
            f"\n✅ **Port {port} cleared.** You can now start your service on this port. "
            "Call `inspect_port(" + str(port) + ")` to confirm it is free before binding."
        )
    else:
        lines.append(
            f"\n⚠️ **Port {port} could not be fully cleared** (see blocked/denied entries above). "
            "Review the guidance for each blocked process and take the suggested action."
        )

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Tool 5 — cleanup_zombie_containers
# ─────────────────────────────────────────────────────────────────────────────

@mcp.tool()
def cleanup_zombie_containers(dry_run: bool = True) -> str:
    """Preview or remove exited and dead Docker containers to reclaim ports and resources.

    Defaults to `dry_run=True` to show a safe preview before any containers
    are deleted. Set `dry_run=False` only after confirming with the developer.

    Only `exited` and `dead` containers are removed. Containers in `restarting`
    or `created` states are listed by `list_zombie_containers()` for visibility
    but are not automatically removed here.

    Args:
        dry_run: If True (default), preview only — no containers are removed.
                 If False, permanently remove all exited/dead containers.
    """
    result = cleanup_zombies(dry_run=dry_run)

    if not result.get("available"):
        return dedent(f"""\
            ## 🐳 Zombie Container Cleanup

            **Docker unavailable:** {result.get("message", "Docker daemon is not reachable.")}

            **AI guidance:** Start the Docker daemon and retry. \
            On Windows, open Docker Desktop.
        """)

    candidates: list = result.get("candidates", [])
    removed: list = result.get("removed", [])
    skipped: list = result.get("skipped", [])
    message: str = result.get("message", "")

    if dry_run:
        if not candidates:
            return dedent("""\
                ## ✅ Zombie Container Cleanup (Dry Run)

                No `exited` or `dead` containers found — nothing to remove.

                **AI guidance:** Docker is clean. Use `list_zombie_containers()` to check \
                for containers in other non-healthy states.
            """)

        lines = [
            f"## 🗑️ Zombie Container Cleanup — Dry Run Preview ({len(candidates)} candidate(s))\n",
            "The following containers **would be removed** when `dry_run=False`:\n",
            "| Container | ID | Image | Status | Exit Code | Host Ports | Restart Policy |",
            "|-----------|-----|-------|--------|-----------|------------|----------------|",
        ]
        for c in candidates:
            exit_str = str(c.exit_code) if c.exit_code is not None else "—"
            ports_str = ", ".join(c.host_ports) if c.host_ports else "none"
            rp = f"⚠️ `{c.restart_policy}`" if c.has_auto_restart else f"`{c.restart_policy}`"
            lines.append(
                f"| `{c.name}` | `{c.id_short}` | `{c.image}` | `{c.status}` "
                f"| `{exit_str}` | `{ports_str}` | {rp} |"
            )
        lines.append("")
        lines.append(
            "**AI guidance:** Show this list to the developer and ask for confirmation. "
            f"Then call `cleanup_zombie_containers(dry_run=False)` to delete all {len(candidates)} container(s). "
            "Any container with an `always`/`unless-stopped` restart policy will be recreated by Docker "
            "automatically — run `docker update --restart=no <id>` first if you want it gone permanently."
        )
        return "\n".join(lines)

    # Actual removal
    lines = [f"## 🗑️ Zombie Container Cleanup — {message}\n"]

    if removed:
        lines.append(f"**✅ Removed ({len(removed)}):**\n")
        for c in removed:
            ports_str = ", ".join(c.host_ports) if c.host_ports else "none"
            lines.append(f"- `{c.name}` (`{c.id_short}`) — `{c.image}` — ports: `{ports_str}`")
        lines.append("")

    if skipped:
        lines.append(f"**⚠️ Skipped ({len(skipped)}):**\n")
        for s in skipped:
            lines.append(f"- `{s.get('name', '?')}` (`{s.get('id_short', '?')}`): {s.get('reason', '?')}")
        lines.append("")

    if not removed and not skipped:
        lines.append("No containers were removed (all may have already been cleaned up).\n")

    lines.append(
        "**AI guidance:** Zombie containers have been cleared. "
        "Call `scan_dev_ports()` to verify that the freed host ports are now available, "
        "and `list_zombie_containers()` to check for any remaining non-healthy containers."
    )

    return "\n".join(lines)


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    """Start the portsentry-mcp server over stdio (JSON-RPC transport).

    Never reassign ``sys.stdout``: the MCP stdio transport wraps
    ``sys.stdout.buffer`` at run time to emit JSON-RPC frames. Redirecting
    stdout to stderr would silently send every response to the wrong stream
    and the client would see an immediate "Connection closed".
    All application logging is already routed to stderr via
    ``logging.basicConfig(stream=sys.stderr, ...)`` above.
    """
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
