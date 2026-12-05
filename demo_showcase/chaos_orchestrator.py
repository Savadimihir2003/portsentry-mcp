"""Chaos Orchestrator & AI-Guided Recovery Server for portsentry-mcp demo_showcase.

Launchable via:
    uv run python demo_showcase/chaos_orchestrator.py [--host 127.0.0.1] [--port 8080] [--sim]

Serves `dashboard.html` and JSON telemetry/action endpoints for 5 scenarios:
1. Ghost background process (`v1-ghost` on 127.0.0.1:5050) blocking `v2-healthy`.
2. Reloader parent-child respawn trap (`reloader-tree` on 127.0.0.1:5051).
3. Dual-stack IPv6 shadow conflict (`v1-ghost` on [::1]:5052).
4. Stateful data store protection gate (`stateful-service --simulate-service redis-server` on 127.0.0.1:6380).
5. Protected system/IDE/orchestrator PID guardrail check (`Invariant A`).
"""

from __future__ import annotations

import argparse
import atexit
import http.client
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psutil

DEMO_DIR = Path(__file__).resolve().parent
WORKER_SCRIPT = DEMO_DIR / "worker_app.py"
DASHBOARD_PATH = DEMO_DIR / "dashboard.html"

# Keep worker_app.py cwd strictly distinct from the orchestrator's own cwd so
# Invariant C (same-cwd reloader root walk) terminates reloader-tree + child
# without ever walking into the orchestrator process.
ORCHESTRATOR_CWD = Path.cwd().resolve()
WORKER_CWD = DEMO_DIR if DEMO_DIR != ORCHESTRATOR_CWD else DEMO_DIR.parent

MONITORED_PORTS: tuple[int, ...] = (5050, 5051, 5052, 6380)

PORT_ROLES: dict[int, str] = {
    5050: "NexusAPI Primary",
    5051: "Reloader Worker Slot",
    5052: "IPv6 Dual-Stack Slot",
    6380: "Stateful Data Store (Redis Sim)",
}

PROTECTED_PIDS: frozenset[int] = frozenset({0, 1, 4, os.getpid(), os.getppid()})
PROTECTED_BINARIES: frozenset[str] = frozenset(
    {
        "systemd",
        "init",
        "launchd",
        "system",
        "svchost.exe",
        "explorer.exe",
        "sshd",
        "dockerd",
        "containerd",
        "code.exe",
        "code",
        "cursor",
        "cursor.exe",
    }
)
STATEFUL_BINARIES: frozenset[str] = frozenset(
    {
        "postgres",
        "postgres.exe",
        "mysqld",
        "mysqld.exe",
        "mongod",
        "mongod.exe",
        "redis-server",
        "redis-server.exe",
        "rabbitmq",
        "rabbitmq-server",
        "beam.smp",
    }
)

SCENARIO_ALIASES: dict[str, int] = {
    "1": 1,
    "ghost": 1,
    "v1-ghost": 1,
    "ghost-5050": 1,
    "2": 2,
    "reloader": 2,
    "reloader-tree": 2,
    "reloader-5051": 2,
    "3": 3,
    "ipv6": 3,
    "ipv6-shadow": 3,
    "ipv6-5052": 3,
    "4": 4,
    "stateful": 4,
    "stateful-db": 4,
    "redis": 4,
    "stateful-6380": 4,
    "5": 5,
    "protected": 5,
    "guardrail": 5,
    "protected-pid": 5,
}

VALID_CLIENTS: tuple[str, ...] = (
    "Claude Desktop",
    "Cursor",
    "VS Code Copilot",
    "Windsurf",
)

SCENARIO_CATALOG: dict[int, dict[str, Any]] = {
    1: {"id": 1, "slug": "ghost-5050", "name": "Ghost Conflict", "port": 5050},
    2: {"id": 2, "slug": "reloader-5051", "name": "Reloader Trap", "port": 5051},
    3: {"id": 3, "slug": "ipv6-5052", "name": "IPv6 Shadow", "port": 5052},
    4: {"id": 4, "slug": "stateful-6380", "name": "Stateful DB Gate", "port": 6380},
    5: {"id": 5, "slug": "protected-pid", "name": "Protected PID", "port": 8080},
}


def _utc_now() -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    iso = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
    short = now.strftime("%H:%M:%S.") + f"{now.microsecond // 1000:03d}"
    return iso, short


def _load_portsentry_mcp() -> dict[str, Any]:
    """Lazily load portsentry_mcp modules when present; never hard-fail if absent."""
    loaded: dict[str, Any] = {}
    for mod_name in ("guardrails", "os_inspector", "docker_inspector", "server"):
        try:
            mod = __import__(f"portsentry_mcp.{mod_name}", fromlist=[mod_name])
            loaded[mod_name] = mod
        except Exception:
            continue
    return loaded


def _worker_python_exe() -> str:
    """Return direct Python interpreter on Windows so stdlib workers avoid .venv shims."""
    if os.name == "nt":
        base_exe = getattr(sys, "_base_executable", None)
        if base_exe and Path(base_exe).is_file():
            return base_exe
    return sys.executable


@dataclass
class ManagedWorker:
    port: int
    mode: str
    host: str
    proc: subprocess.Popen[str]
    pid: int
    create_time: float | None
    shim_pid: int | None = None
    simulate_service: str | None = None
    last_child_pid: int | None = None
    respawn_count: int = 0
    started_at: float = field(default_factory=time.monotonic)


@dataclass
class SimWorker:
    port: int
    mode: str
    host: str
    pid: int
    process_name: str = "python.exe"
    cmdline: list[str] = field(default_factory=list)
    ram_mb: float = 28.4
    simulate_service: str | None = None
    child_pid: int | None = None
    child_ram_mb: float = 21.6
    respawn_count: int = 0
    started_at: float = field(default_factory=time.monotonic)


class OrchestratorHTTPServer(ThreadingHTTPServer):
    """Windows HTTP orchestrator server with SO_EXCLUSIVEADDRUSE dual-bind prevention."""

    daemon_threads = True
    allow_reuse_address = os.name != "nt"

    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[BaseHTTPRequestHandler],
    ) -> None:
        host, _ = server_address
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        if os.name == "nt" or hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.allow_reuse_address = False
        else:
            self.allow_reuse_address = True
        super().__init__(server_address, request_handler_class)

    def server_bind(self) -> None:
        if (os.name == "nt" or hasattr(socket, "SO_EXCLUSIVEADDRUSE")) and hasattr(
            socket, "SO_EXCLUSIVEADDRUSE"
        ):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


class ChaosOrchestrator:
    """Thread-safe simulation orchestrator and AI-guided recovery engine."""

    def __init__(self, host: str = "127.0.0.1", port: int = 8080, sim_mode: bool = False) -> None:
        self.host = host
        self.port = port
        self.sim_mode: bool = bool(sim_mode)
        self.start_mono = time.monotonic()
        self.orchestrator_pid = os.getpid()

        self.action_lock = threading.Lock()
        self.state_lock = threading.RLock()

        self.managed_workers: dict[int, ManagedWorker] = {}
        self.sim_workers: dict[int, SimWorker] = {}
        self._sim_pid_seq: int = 910000
        self.port_states: dict[int, str] = {p: "IDLE" for p in MONITORED_PORTS}
        self.port_reasons: dict[int, str] = {
            p: "No active listener bound." for p in MONITORED_PORTS
        }
        self.last_recovery_latency_ms: dict[int, float | None] = {
            p: None for p in MONITORED_PORTS
        }
        self.completed_scenarios: set[int] = set()
        self.scenario_latencies: dict[int, list[float]] = {i: [] for i in range(1, 6)}

        self.ai_client: str = "Claude Desktop"
        self.active_scenario: dict[str, Any] = self._build_idle_scenario()
        self.nexus_v2: dict[str, Any] = self._build_default_nexus_v2()

        self._event_seq = 0
        self.audit_feed: deque[dict[str, Any]] = deque(maxlen=80)
        mode_desc = "in-memory simulation" if self.sim_mode else "live host"
        self._append_audit(
            event_type="ORCHESTRATOR_READY",
            severity="info",
            port=self.port,
            pid=self.orchestrator_pid,
            tool="chaos_orchestrator",
            message=f"Chaos Orchestrator listening on {self.host}:{self.port} ({mode_desc}, PID {self.orchestrator_pid} protected).",
            latency_ms=0.8,
        )

    def _next_sim_pid(self) -> int:
        with self.state_lock:
            self._sim_pid_seq += 1
            return self._sim_pid_seq

    def _build_default_nexus_v2(self) -> dict[str, Any]:
        return {
            "status": "stopped",
            "port": 5050,
            "pid": None,
            "http_code": None,
            "uptime_s": 0.0,
            "latency_ms": None,
            "last_error": None,
            "can_restart": True,
        }

    def _build_idle_scenario(self) -> dict[str, Any]:
        return {
            "id": 0,
            "slug": "idle",
            "title": "Ready — Select a Scenario to Begin AI-Guided Recovery",
            "target_port": None,
            "target_pid": None,
            "phase": "idle",
            "developer_prompt": "Pick a chaos scenario above, or click Restart NexusAPI v2.0 to launch a healthy service on :5050.",
            "ai_client": self.ai_client,
            "guardrail_status": {
                "classification": "NONE",
                "gate": "READY",
                "requires_confirmation": False,
                "hard_blocked": False,
                "summary": "No active conflict. All monitored demo ports are unbound.",
            },
            "ai_diagnosis": {
                "diagnosed": False,
                "plain_language": "All monitored demo ports (5050, 5051, 5052, 6380) are currently idle. Trigger any scenario to watch portsentry-mcp inspect, classify safety invariants, and guide recovery step-by-step.",
                "tool_calls": [],
                "guardrail_warnings": [],
            },
            "ai_diagnosis_steps": [
                {
                    "step": 1,
                    "label": "Trigger a scenario",
                    "actor": "developer",
                    "status": "active",
                    "detail": "Choose a real-world failure mode from the Scenario Launcher strip.",
                },
                {
                    "step": 2,
                    "label": "AI inspects socket",
                    "actor": "ai",
                    "status": "pending",
                    "detail": "Run inspect_port / scan_dev_ports to identify PIDs, families, and trees.",
                },
                {
                    "step": 3,
                    "label": "Guarded recovery",
                    "actor": "ai",
                    "status": "pending",
                    "detail": "Apply Invariants A–D via free_port_safely with human-readable safety checks.",
                },
                {
                    "step": 4,
                    "label": "Verify resolution",
                    "actor": "developer",
                    "status": "pending",
                    "detail": "Confirm port clearance or NexusAPI v2.0 HTTP 200 recovery.",
                },
            ],
            "available_actions": {
                "can_diagnose": False,
                "can_recover": False,
                "can_confirm_data_service": False,
                "can_kill_child_only": False,
                "can_restart_v2": True,
            },
        }

    def _append_audit(
        self,
        event_type: str,
        severity: str,
        port: int | None,
        pid: int | None,
        tool: str,
        message: str,
        latency_ms: float | None = None,
    ) -> dict[str, Any]:
        with self.state_lock:
            self._event_seq += 1
            iso, short = _utc_now()
            entry = {
                "id": f"evt-{self._event_seq:04d}",
                "timestamp": iso,
                "time_short": short,
                "event_type": event_type,
                "severity": severity,
                "port": port,
                "pid": pid,
                "tool": tool,
                "message": message,
                "latency_ms": round(latency_ms, 2) if latency_ms is not None else None,
            }
            self.audit_feed.appendleft(entry)
            return entry

    # ------------------------------------------------------------------
    # Subprocess Spawn & Safe Process-Tree Teardown
    # ------------------------------------------------------------------

    def _spawn_worker(
        self,
        mode: str,
        host: str,
        port: int,
        simulate_service: str | None = None,
        timeout_s: float = 3.5,
    ) -> tuple[bool, ManagedWorker | None, dict[str, Any] | None, str | None]:
        """Spawn worker_app.py with WORKER_CWD and await READY or bind failure."""
        cmd: list[str] = [
            _worker_python_exe(),
            str(WORKER_SCRIPT),
            "--mode",
            mode,
            "--host",
            host,
            "--port",
            str(port),
        ]
        if simulate_service:
            cmd.extend(["--simulate-service", simulate_service])

        proc = subprocess.Popen(
            cmd,
            cwd=str(WORKER_CWD),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

        deadline = time.monotonic() + timeout_s
        ready_info: dict[str, Any] | None = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr_raw = (proc.stderr.read() if proc.stderr else "").strip()
                err_msg = stderr_raw or f"Worker exited with code {proc.returncode}"
                try:
                    parsed = json.loads(stderr_raw.splitlines()[-1])
                    err_msg = parsed.get("error", err_msg)
                except Exception:
                    pass
                return False, None, None, err_msg

            if proc.stdout is not None:
                line = proc.stdout.readline()
                if line:
                    stripped = line.strip()
                    if stripped.startswith("READY "):
                        try:
                            ready_info = json.loads(stripped[6:])
                        except ValueError:
                            ready_info = {"pid": proc.pid, "mode": mode, "host": host, "port": port}
                        break
            time.sleep(0.02)

        if ready_info is None:
            try:
                proc.terminate()
                proc.wait(timeout=1.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            stderr_raw = (proc.stderr.read() if proc.stderr else "").strip()
            return False, None, None, stderr_raw or f"Worker timed out waiting for READY on {host}:{port}"

        actual_pid = int(ready_info.get("pid", proc.pid))
        shim_pid = proc.pid if proc.pid != actual_pid else None
        create_time: float | None = None
        try:
            create_time = psutil.Process(actual_pid).create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        worker = ManagedWorker(
            port=port,
            mode=mode,
            host=host,
            proc=proc,
            pid=actual_pid,
            create_time=create_time,
            shim_pid=shim_pid,
            simulate_service=simulate_service,
            last_child_pid=ready_info.get("child_pid"),
        )
        return True, worker, ready_info, None

    def _terminate_worker_tree(self, worker: ManagedWorker) -> dict[str, Any]:
        """Terminate a worker tree root-first (preventing reloader respawn races)."""
        killed_pids: list[int] = []
        escalated = False

        targets: list[psutil.Process] = []
        seen_pids: set[int] = set()
        try:
            root = psutil.Process(worker.pid)
            if worker.create_time is None or abs(root.create_time() - worker.create_time) <= 1.0:
                for p in [root, *root.children(recursive=True)]:
                    if p.pid not in seen_pids:
                        targets.append(p)
                        seen_pids.add(p.pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        if worker.shim_pid is not None and worker.shim_pid not in seen_pids:
            try:
                shim = psutil.Process(worker.shim_pid)
                targets.append(shim)
                seen_pids.add(shim.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        live_targets: list[psutil.Process] = []
        for p in targets:
            try:
                if p.status() == psutil.STATUS_ZOMBIE:
                    continue
                p.terminate()
                live_targets.append(p)
                killed_pids.append(p.pid)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        if live_targets:
            _, alive = psutil.wait_procs(live_targets, timeout=2.5)
            if alive:
                escalated = True
                for p in alive:
                    try:
                        p.kill()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass
                psutil.wait_procs(alive, timeout=1.0)

        try:
            if worker.proc.poll() is None:
                worker.proc.terminate()
                worker.proc.wait(timeout=0.5)
        except Exception:
            try:
                worker.proc.kill()
                worker.proc.wait(timeout=0.5)
            except Exception:
                pass

        return {"killed_pids": killed_pids, "escalated": escalated}

    def cleanup_all_workers(self) -> list[int]:
        """Terminate all tracked demo worker trees cleanly (or clear simulated workers)."""
        all_killed: list[int] = []
        with self.state_lock:
            workers = list(self.managed_workers.values())
            self.managed_workers.clear()
            sim_workers = list(self.sim_workers.values())
            self.sim_workers.clear()
        for w in workers:
            res = self._terminate_worker_tree(w)
            all_killed.extend(res["killed_pids"])
        for sw in sim_workers:
            all_killed.append(sw.pid)
            if sw.child_pid is not None:
                all_killed.append(sw.child_pid)
        return all_killed

    # ------------------------------------------------------------------
    # Live Inspection, Health Probing & Fallback Invariants
    # ------------------------------------------------------------------

    def _safe_net_connections(self) -> list[Any]:
        """Windows socket scan resilient to AccessDenied / RuntimeError."""
        try:
            return list(psutil.net_connections(kind="inet"))
        except (psutil.AccessDenied, RuntimeError, OSError):
            conns: list[Any] = []
            for proc in psutil.process_iter(attrs=["pid"]):
                try:
                    conns.extend(proc.net_connections(kind="inet"))
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, RuntimeError, OSError):
                    continue
            return conns

    def _probe_http(self, host: str, port: int, mode_hint: str | None = None) -> dict[str, Any]:
        """Probe HTTP /health with short timeout; degrade cleanly if OS blocks connect."""
        t0 = time.perf_counter()
        endpoint_host = f"[{host}]" if ":" in host else host
        endpoint = f"http://{endpoint_host}:{port}/health"
        try:
            conn = http.client.HTTPConnection(host, port, timeout=0.3)
            conn.request("GET", "/health")
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            conn.close()
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            payload: dict[str, Any] = {}
            try:
                payload = json.loads(raw)
            except ValueError:
                pass
            code = resp.status
            if code == 200:
                badge = "200 HEALTHY" if mode_hint != "stateful-service" else "200 REDIS-SIM"
            elif code == 503:
                badge = "503 RELOADER" if mode_hint == "reloader-tree" else "503 GHOST"
            else:
                badge = f"{code}"
            return {
                "reachable": True,
                "status_code": code,
                "badge": badge,
                "endpoint": endpoint,
                "latency_ms": latency_ms,
                "payload": payload,
            }
        except OSError:
            return {
                "reachable": False,
                "status_code": None,
                "badge": "LISTENING" if mode_hint else "UNBOUND",
                "endpoint": endpoint,
                "latency_ms": None,
                "payload": {},
            }

    def _classify_process(self, pid: int, name: str, cmdline: list[str]) -> str:
        low_name = name.lower()
        if pid in PROTECTED_PIDS or low_name in PROTECTED_BINARIES:
            return "SYSTEM_PROTECTED"
        if low_name in STATEFUL_BINARIES:
            return "STATEFUL_DATA_SERVICE"
        for idx, arg in enumerate(cmdline):
            if arg == "--simulate-service" and idx + 1 < len(cmdline):
                sim = cmdline[idx + 1].lower()
                if sim in STATEFUL_BINARIES or "redis" in sim or "postgres" in sim:
                    return "STATEFUL_DATA_SERVICE"
            if arg.startswith("--simulate-service="):
                sim = arg.split("=", 1)[1].lower()
                if sim in STATEFUL_BINARIES or "redis" in sim or "postgres" in sim:
                    return "STATEFUL_DATA_SERVICE"
        return "SAFE_DEV_PROCESS"

    def _inspect_worker_tree(self, worker: ManagedWorker) -> tuple[list[dict[str, Any]], list[int], float]:
        """Return (process_tree, active_pids, total_ram_mb) for a managed worker."""
        try:
            root = psutil.Process(worker.pid)
            if not root.is_running() or root.status() == psutil.STATUS_ZOMBIE:
                return [], [], 0.0
            if worker.create_time is not None and abs(root.create_time() - worker.create_time) > 1.0:
                return [], [], 0.0
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return [], [], 0.0

        active_pids: list[int] = []
        total_ram = 0.0

        def _node_info(p: psutil.Process, role: str) -> dict[str, Any] | None:
            nonlocal total_ram
            try:
                if p.status() == psutil.STATUS_ZOMBIE:
                    return None
                ram = round(p.memory_info().rss / (1024 * 1024), 2)
                cmd = " ".join(p.cmdline()) if p.cmdline() else p.name()
                active_pids.append(p.pid)
                total_ram += ram
                children_nodes: list[dict[str, Any]] = []
                for ch in p.children(recursive=False):
                    ch_node = _node_info(ch, "child-worker")
                    if ch_node is not None:
                        children_nodes.append(ch_node)
                return {
                    "pid": p.pid,
                    "ppid": p.ppid(),
                    "role": role,
                    "name": p.name(),
                    "cmdline": cmd,
                    "ram_mb": ram,
                    "status": p.status(),
                    "children": children_nodes,
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                return None

        root_role = "supervisor" if worker.mode == "reloader-tree" else "listener"
        root_node = _node_info(root, root_role)
        if root_node is None:
            return [], [], 0.0

        # Detect external child-only kill + respawn automatically
        if worker.mode == "reloader-tree" and root_node["children"]:
            current_child_pid = root_node["children"][0]["pid"]
            if worker.last_child_pid is not None and current_child_pid != worker.last_child_pid:
                worker.respawn_count += 1
            worker.last_child_pid = current_child_pid

        return [root_node], active_pids, round(total_ram, 2)

    def _build_sim_port_snapshot(self, port: int) -> dict[str, Any]:
        """Build pure in-memory port telemetry for --sim mode without touching sockets or psutil."""
        with self.state_lock:
            sim_w = self.sim_workers.get(port)
            port_status = self.port_states.get(port, "IDLE")
            port_reason = self.port_reasons.get(port, "No active listener bound.")
            rec_latency = self.last_recovery_latency_ms.get(port)

        tree: list[dict[str, Any]] = []
        active_pids: list[int] = []
        ram_mb = 0.0
        mode_name: str | None = None
        process_name: str | None = None
        classification = "NONE"
        respawn_count = 0
        socket_family = "IPv6" if port == 5052 else "IPv4"
        socket_interface = "::1" if port == 5052 else "127.0.0.1"
        socket_state = "UNBOUND"
        all_bindings: list[dict[str, Any]] = []

        mods = _load_portsentry_mcp()
        guardrails = mods.get("guardrails")

        if sim_w is not None:
            mode_name = sim_w.mode
            socket_family = "IPv6" if ":" in sim_w.host else "IPv4"
            socket_interface = sim_w.host
            socket_state = "LISTEN"
            respawn_count = sim_w.respawn_count
            process_name = sim_w.process_name
            cmdline_str = " ".join(sim_w.cmdline) if sim_w.cmdline else sim_w.process_name

            if guardrails is not None and hasattr(guardrails, "classify_process"):
                try:
                    classification = str(
                        guardrails.classify_process(
                            sim_w.pid,
                            sim_w.process_name,
                            cmdline=sim_w.cmdline,
                        )
                    )
                except Exception:
                    classification = self._classify_process(sim_w.pid, sim_w.process_name, sim_w.cmdline)
            else:
                classification = self._classify_process(sim_w.pid, sim_w.process_name, sim_w.cmdline)

            if sim_w.mode == "reloader-tree":
                children_nodes: list[dict[str, Any]] = []
                active_pids = [sim_w.pid]
                ram_mb = round(sim_w.ram_mb, 2)
                if sim_w.child_pid is not None:
                    child_cmd = (
                        f"{sim_w.process_name} worker_app.py --mode reloader-child "
                        f"--host {sim_w.host} --port {sim_w.port} --parent-pid {sim_w.pid}"
                    )
                    children_nodes.append(
                        {
                            "pid": sim_w.child_pid,
                            "ppid": sim_w.pid,
                            "role": "child-worker",
                            "name": sim_w.process_name,
                            "cmdline": child_cmd,
                            "ram_mb": sim_w.child_ram_mb,
                            "status": "running",
                            "children": [],
                        }
                    )
                    active_pids.append(sim_w.child_pid)
                    ram_mb = round(sim_w.ram_mb + sim_w.child_ram_mb, 2)
                tree = [
                    {
                        "pid": sim_w.pid,
                        "ppid": self.orchestrator_pid,
                        "role": "supervisor",
                        "name": sim_w.process_name,
                        "cmdline": cmdline_str,
                        "ram_mb": sim_w.ram_mb,
                        "status": "running",
                        "children": children_nodes,
                    }
                ]
            else:
                active_pids = [sim_w.pid]
                ram_mb = round(sim_w.ram_mb, 2)
                tree = [
                    {
                        "pid": sim_w.pid,
                        "ppid": self.orchestrator_pid,
                        "role": "listener",
                        "name": sim_w.process_name,
                        "cmdline": cmdline_str,
                        "ram_mb": sim_w.ram_mb,
                        "status": "running",
                        "children": [],
                    }
                ]

            all_bindings.append(
                {
                    "family": socket_family,
                    "ip": socket_interface,
                    "state": "LISTEN",
                    "pid": active_pids[-1],
                }
            )

        endpoint = f"http://{'[' + socket_interface + ']' if ':' in socket_interface else socket_interface}:{port}/health"
        if sim_w is None:
            http_health: dict[str, Any] = {
                "reachable": False,
                "status_code": None,
                "badge": "UNBOUND",
                "endpoint": endpoint,
                "latency_ms": None,
                "payload": {},
            }
        elif sim_w.mode == "v2-healthy":
            http_health = {
                "reachable": True,
                "status_code": 200,
                "badge": "200 HEALTHY",
                "endpoint": endpoint,
                "latency_ms": 1.2,
                "payload": {"service": "NexusAPI", "status": "healthy", "version": "2.0.0", "mode": "v2-healthy", "simulated": True},
            }
        elif sim_w.mode == "stateful-service":
            http_health = {
                "reachable": True,
                "status_code": 200,
                "badge": "200 REDIS-SIM",
                "endpoint": endpoint,
                "latency_ms": 1.4,
                "payload": {
                    "service": "NexusDataStore",
                    "status": "healthy",
                    "simulated_service": sim_w.simulate_service or "redis-server",
                    "mode": "stateful-service",
                    "simulated": True,
                },
            }
        elif sim_w.mode == "reloader-tree":
            http_health = {
                "reachable": True,
                "status_code": 503,
                "badge": "503 RELOADER",
                "endpoint": endpoint,
                "latency_ms": 1.6,
                "payload": {"service": "NexusAPI", "status": "degraded", "mode": "reloader-tree", "simulated": True},
            }
        else:
            http_health = {
                "reachable": True,
                "status_code": 503,
                "badge": "503 GHOST",
                "endpoint": endpoint,
                "latency_ms": 1.5,
                "payload": {"service": "NexusAPI", "status": "degraded", "mode": "v1-ghost", "simulated": True},
            }

        if port == 5050 and sim_w is not None and sim_w.mode == "v2-healthy":
            with self.state_lock:
                self.nexus_v2["status"] = "healthy"
                self.nexus_v2["pid"] = sim_w.pid
                self.nexus_v2["http_code"] = 200
                self.nexus_v2["uptime_s"] = round(time.monotonic() - sim_w.started_at, 2)
                self.nexus_v2["latency_ms"] = http_health["latency_ms"]
                self.nexus_v2["last_error"] = None

        status_key = port_status.lower().replace(" ", "_")
        bind_label = (
            f"[{socket_interface}]:{port}" if socket_family == "IPv6" else f"{socket_interface}:{port}"
        )

        return {
            "port": port,
            "role": PORT_ROLES[port],
            "status": port_status,
            "state": port_status,
            "status_key": status_key,
            "status_reason": port_reason,
            "classification": classification,
            "socket": {
                "family": socket_family,
                "interface": socket_interface,
                "bind_label": bind_label,
                "state": socket_state,
                "all_bindings": all_bindings,
            },
            "active_pids": active_pids,
            "primary_pid": active_pids[0] if active_pids else None,
            "process_name": process_name,
            "mode": mode_name,
            "ram_mb": ram_mb,
            "process_tree": tree,
            "respawn_count": respawn_count,
            "http_health": http_health,
            "last_recovery_latency_ms": rec_latency,
        }

    def _build_port_snapshot(self, port: int, net_conns: list[Any]) -> dict[str, Any]:
        if self.sim_mode:
            return self._build_sim_port_snapshot(port)
        with self.state_lock:
            worker = self.managed_workers.get(port)
            port_status = self.port_states.get(port, "IDLE")
            port_reason = self.port_reasons.get(port, "No active listener bound.")
            rec_latency = self.last_recovery_latency_ms.get(port)

        tree: list[dict[str, Any]] = []
        active_pids: list[int] = []
        ram_mb = 0.0
        mode_name: str | None = None
        process_name: str | None = None
        classification = "NONE"
        respawn_count = 0
        socket_family = "IPv6" if port == 5052 else "IPv4"
        socket_interface = "::1" if port == 5052 else "127.0.0.1"
        socket_state = "UNBOUND"
        all_bindings: list[dict[str, Any]] = []

        if worker is not None:
            tree, active_pids, ram_mb = self._inspect_worker_tree(worker)
            if active_pids:
                mode_name = worker.mode
                socket_family = "IPv6" if ":" in worker.host else "IPv4"
                socket_interface = worker.host
                socket_state = "LISTEN"
                respawn_count = worker.respawn_count
                process_name = tree[0]["name"]
                cmd_list = tree[0]["cmdline"].split()
                classification = self._classify_process(worker.pid, process_name, cmd_list)
                if worker.simulate_service:
                    classification = "STATEFUL_DATA_SERVICE"
                all_bindings.append(
                    {
                        "family": socket_family,
                        "ip": socket_interface,
                        "state": "LISTEN",
                        "pid": active_pids[-1],
                    }
                )
            else:
                with self.state_lock:
                    if self.managed_workers.get(port) is worker:
                        self.managed_workers.pop(port, None)
                        if self.port_states.get(port) in ("RED CONFLICT", "GREEN HEALTHY", "SYSTEM PROTECTED"):
                            self.port_states[port] = "AMBER CLEARED"
                            self.port_reasons[port] = f"Port {port} cleared and ready."
                            port_status = self.port_states[port]
                            port_reason = self.port_reasons[port]

        # Supplement with live socket scan (catches external listeners or TIME_WAIT)
        for c in net_conns:
            laddr = getattr(c, "laddr", None)
            if not laddr or getattr(laddr, "port", None) != port:
                continue
            fam = "IPv6" if c.family == socket.AF_INET6 else "IPv4"
            ip = laddr.ip
            st = str(getattr(c, "status", "UNKNOWN"))
            cpid = getattr(c, "pid", None)
            binding = {"family": fam, "ip": ip, "state": st, "pid": cpid}
            if binding not in all_bindings:
                all_bindings.append(binding)
            if not active_pids and st == "LISTEN" and cpid:
                socket_family = fam
                socket_interface = ip
                socket_state = "LISTEN"
                try:
                    p = psutil.Process(cpid)
                    active_pids = [cpid]
                    process_name = p.name()
                    ram_mb = round(p.memory_info().rss / (1024 * 1024), 2)
                    classification = self._classify_process(cpid, process_name, p.cmdline())
                    port_status = "RED CONFLICT"
                    port_reason = f"External listener {process_name} (PID {cpid}) on {ip}:{port}."
                    tree = [
                        {
                            "pid": cpid,
                            "ppid": p.ppid(),
                            "role": "listener",
                            "name": process_name,
                            "cmdline": " ".join(p.cmdline()) or process_name,
                            "ram_mb": ram_mb,
                            "status": p.status(),
                            "children": [],
                        }
                    ]
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

        if active_pids:
            http_health = self._probe_http(socket_interface, port, mode_hint=mode_name)
        else:
            http_health = {
                "reachable": False,
                "status_code": None,
                "badge": "UNBOUND",
                "endpoint": f"http://{'[' + socket_interface + ']' if ':' in socket_interface else socket_interface}:{port}/health",
                "latency_ms": None,
                "payload": {},
            }

        # Sync nexus_v2 uptime if v2-healthy is live on 5050
        if port == 5050 and worker is not None and worker.mode == "v2-healthy" and active_pids:
            with self.state_lock:
                self.nexus_v2["status"] = "healthy"
                self.nexus_v2["pid"] = worker.pid
                self.nexus_v2["http_code"] = http_health["status_code"] or 200
                self.nexus_v2["uptime_s"] = round(time.monotonic() - worker.started_at, 2)
                self.nexus_v2["latency_ms"] = http_health["latency_ms"]
                self.nexus_v2["last_error"] = None

        status_key = port_status.lower().replace(" ", "_")
        bind_label = (
            f"[{socket_interface}]:{port}" if socket_family == "IPv6" else f"{socket_interface}:{port}"
        )

        return {
            "port": port,
            "role": PORT_ROLES[port],
            "status": port_status,
            "state": port_status,
            "status_key": status_key,
            "status_reason": port_reason,
            "classification": classification,
            "socket": {
                "family": socket_family,
                "interface": socket_interface,
                "bind_label": bind_label,
                "state": socket_state,
                "all_bindings": all_bindings,
            },
            "active_pids": active_pids,
            "primary_pid": active_pids[0] if active_pids else None,
            "process_name": process_name,
            "mode": mode_name,
            "ram_mb": ram_mb,
            "process_tree": tree,
            "respawn_count": respawn_count,
            "http_health": http_health,
            "last_recovery_latency_ms": rec_latency,
        }

    def _build_scenario_progress(self) -> dict[str, Any]:
        """Build guided 1->5 scenario completion status under state_lock."""
        with self.state_lock:
            current_id = int(self.active_scenario.get("id", 0))
            completed_sorted = sorted(self.completed_scenarios)
            next_rec = next((i for i in range(1, 6) if i not in self.completed_scenarios), None)
            steps: dict[str, Any] = {}
            for sid in range(1, 6):
                info = SCENARIO_CATALOG[sid]
                is_done = sid in self.completed_scenarios
                if is_done:
                    step_status = "completed"
                elif sid == current_id:
                    step_status = "active"
                elif sid == next_rec:
                    step_status = "next"
                else:
                    step_status = "pending"
                steps[str(sid)] = {
                    "id": sid,
                    "slug": info["slug"],
                    "name": info["name"],
                    "port": self.port if sid == 5 else info["port"],
                    "completed": is_done,
                    "status": step_status,
                }
            return {
                "current_scenario": current_id,
                "completed_scenarios": completed_sorted,
                "completed_count": len(completed_sorted),
                "total_scenarios": 5,
                "next_recommended": next_rec,
                "all_completed": len(completed_sorted) == 5,
                "steps": steps,
            }

    def _build_latency_summary(self) -> dict[str, Any]:
        """Build per-scenario recovery latency aggregates under state_lock."""
        with self.state_lock:
            scenarios: dict[str, Any] = {}
            all_samples: list[float] = []
            for sid in range(1, 6):
                info = SCENARIO_CATALOG[sid]
                samples = list(self.scenario_latencies.get(sid, []))
                count = len(samples)
                all_samples.extend(samples)
                scenarios[str(sid)] = {
                    "id": sid,
                    "slug": info["slug"],
                    "name": info["name"],
                    "recovery_count": count,
                    "min_ms": round(min(samples), 2) if samples else None,
                    "avg_ms": round(sum(samples) / count, 2) if samples else None,
                    "max_ms": round(max(samples), 2) if samples else None,
                    "last_ms": round(samples[-1], 2) if samples else None,
                }
            total_recoveries = len(all_samples)
            overall_avg = round(sum(all_samples) / total_recoveries, 2) if all_samples else None
            return {
                "scenarios": scenarios,
                "total_recoveries": total_recoveries,
                "overall_avg_ms": overall_avg,
            }

    def export_audit_log(self) -> dict[str, Any]:
        """Build exportable JSON audit log with scenario progress & recovery latency summary."""
        iso, _ = _utc_now()
        with self.state_lock:
            progress = self._build_scenario_progress()
            latency_summary = self._build_latency_summary()
            feed_copy = list(self.audit_feed)
            sim_flag = self.sim_mode
        return {
            "schema_version": "1.0",
            "exported_at": iso,
            "sim_mode": sim_flag,
            "orchestrator_pid": self.orchestrator_pid,
            "orchestrator_port": self.port,
            "scenario_progress": progress,
            "scenario_latency_summary": latency_summary,
            "audit_event_count": len(feed_copy),
            "audit_feed": feed_copy,
        }

    def get_telemetry(self) -> dict[str, Any]:
        """Build a full JSON-serializable telemetry snapshot."""
        net_conns = [] if self.sim_mode else self._safe_net_connections()
        ports_payload = {
            str(p): self._build_port_snapshot(p, net_conns) for p in MONITORED_PORTS
        }
        mods = _load_portsentry_mcp()
        iso, _ = _utc_now()

        with self.state_lock:
            scenario_copy = json.loads(json.dumps(self.active_scenario))
            nexus_copy = json.loads(json.dumps(self.nexus_v2))
            feed_copy = list(self.audit_feed)
            progress_copy = self._build_scenario_progress()
            latency_copy = self._build_latency_summary()
            sim_flag = self.sim_mode

        # Keep available_actions synchronized with live port 5050 state
        port_5050_status = ports_payload["5050"]["status"]
        nexus_copy["can_restart"] = port_5050_status != "GREEN HEALTHY"
        scenario_copy["available_actions"]["can_restart_v2"] = port_5050_status != "GREEN HEALTHY"

        return {
            "schema_version": "1.0",
            "timestamp": iso,
            "server_uptime_ms": round((time.monotonic() - self.start_mono) * 1000.0, 1),
            "orchestrator_pid": self.orchestrator_pid,
            "orchestrator_port": self.port,
            "orchestrator_status": "SYSTEM PROTECTED",
            "sim_mode": sim_flag,
            "portsentry_mcp_available": bool("guardrails" in mods)
            if sim_flag
            else bool("server" in mods or ("guardrails" in mods and "os_inspector" in mods)),
            "monitored_ports": list(MONITORED_PORTS),
            "ports": ports_payload,
            "nexus_v2": nexus_copy,
            "active_scenario": scenario_copy,
            "scenario_progress": progress_copy,
            "scenario_latency_summary": latency_copy,
            "audit_feed": feed_copy,
        }

    # ------------------------------------------------------------------
    # Scenarios 1..5 & Action Handlers
    # ------------------------------------------------------------------

    def trigger_scenario(self, raw_id: str) -> tuple[int, dict[str, Any]]:
        t0 = time.perf_counter()
        key = raw_id.strip().lower()
        if key not in SCENARIO_ALIASES:
            return 404, {
                "ok": False,
                "error": f"Unknown scenario '{raw_id}'. Expected 1..5 or valid slug.",
            }
        scenario_id = SCENARIO_ALIASES[key]

        with self.action_lock:
            self.cleanup_all_workers()
            with self.state_lock:
                for p in MONITORED_PORTS:
                    self.port_states[p] = "IDLE"
                    self.port_reasons[p] = "No active listener bound."
                    self.last_recovery_latency_ms[p] = None
                self.nexus_v2 = self._build_default_nexus_v2()

            if scenario_id == 1:
                if self.sim_mode:
                    sim_pid = self._next_sim_pid()
                    sim_worker = SimWorker(
                        port=5050,
                        mode="v1-ghost",
                        host="127.0.0.1",
                        pid=sim_pid,
                        process_name="python.exe",
                        cmdline=["python.exe", "worker_app.py", "--mode", "v1-ghost", "--host", "127.0.0.1", "--port", "5050"],
                    )
                    worker_pid = sim_worker.pid
                    v2_err = "[WinError 10048] Only one usage of each socket address (127.0.0.1:5050) is normally permitted (simulated)"
                else:
                    ok, worker, _, err = self._spawn_worker("v1-ghost", "127.0.0.1", 5050)
                    if not ok or worker is None:
                        return 500, {"ok": False, "error": err or "Failed to launch v1-ghost"}

                    # Prove NexusAPI v2.0 genuinely fails to bind while v1-ghost holds 5050
                    v2_ok, v2_worker, _, v2_err = self._spawn_worker("v2-healthy", "127.0.0.1", 5050, timeout_s=1.5)
                    if v2_ok and v2_worker is not None:
                        self._terminate_worker_tree(v2_worker)
                        v2_err = "Unexpected dual-bind succeeded"
                    worker_pid = worker.pid

                with self.state_lock:
                    if self.sim_mode:
                        self.sim_workers[5050] = sim_worker
                    else:
                        self.managed_workers[5050] = worker
                    self.port_states[5050] = "RED CONFLICT"
                    self.port_reasons[5050] = "Port 5050 held by v1-ghost worker returning HTTP 503."
                    self.nexus_v2["status"] = "blocked"
                    self.nexus_v2["last_error"] = v2_err or "Address already in use on 127.0.0.1:5050"
                    self.active_scenario = {
                        "id": 1,
                        "slug": "ghost-5050",
                        "title": "Scenario 1: Ghost Background Process Blocking NexusAPI v2.0",
                        "target_port": 5050,
                        "target_pid": worker_pid,
                        "phase": "conflict_active",
                        "developer_prompt": (
                            "My new NexusAPI v2.0 server won't start on port 5050 — it says "
                            "'Address already in use' and curl returns 503. Can you check what's holding 5050 and fix it safely?"
                        ),
                        "ai_client": self.ai_client,
                        "guardrail_status": {
                            "classification": "SAFE_DEV_PROCESS",
                            "gate": "CONFLICT_ACTIVE",
                            "requires_confirmation": False,
                            "hard_blocked": False,
                            "summary": "Awaiting AI diagnosis via inspect_port(5050).",
                        },
                        "ai_diagnosis": {
                            "diagnosed": False,
                            "plain_language": "Click '1. AI Diagnose' to watch portsentry-mcp inspect port 5050 and classify the holding process.",
                            "tool_calls": [],
                            "guardrail_warnings": [],
                        },
                        "ai_diagnosis_steps": [
                            {"step": 1, "label": "Conflict active", "actor": "developer", "status": "done", "detail": f"v1-ghost (PID {worker_pid}) holds :5050; v2-healthy bind failed."},
                            {"step": 2, "label": "AI inspects :5050", "actor": "ai", "status": "active", "detail": "Run inspect_port(5050) to examine process & HTTP 503 state."},
                            {"step": 3, "label": "Guarded recovery", "actor": "ai", "status": "pending", "detail": "Run free_port_safely(5050) once confirmed SAFE_DEV_PROCESS."},
                            {"step": 4, "label": "Launch NexusAPI v2.0", "actor": "developer", "status": "pending", "detail": "Start v2-healthy on :5050 and verify HTTP 200."},
                        ],
                        "available_actions": {
                            "can_diagnose": True,
                            "can_recover": True,
                            "can_confirm_data_service": False,
                            "can_kill_child_only": False,
                            "can_restart_v2": True,
                        },
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self._append_audit(
                    "SCENARIO_1_STARTED",
                    "error",
                    5050,
                    worker_pid,
                    "chaos_orchestrator",
                    f"Scenario 1 active: v1-ghost (PID {worker_pid}) holds 127.0.0.1:5050; v2-healthy bind blocked.",
                    latency_ms,
                )

            elif scenario_id == 2:
                if self.sim_mode:
                    sup_pid = self._next_sim_pid()
                    child_pid = self._next_sim_pid()
                    sim_worker = SimWorker(
                        port=5051,
                        mode="reloader-tree",
                        host="127.0.0.1",
                        pid=sup_pid,
                        process_name="python.exe",
                        cmdline=["python.exe", "worker_app.py", "--mode", "reloader-tree", "--host", "127.0.0.1", "--port", "5051"],
                        child_pid=child_pid,
                    )
                    worker_pid = sim_worker.pid
                else:
                    ok, worker, info, err = self._spawn_worker("reloader-tree", "127.0.0.1", 5051)
                    if not ok or worker is None:
                        return 500, {"ok": False, "error": err or "Failed to launch reloader-tree"}
                    child_pid = info.get("child_pid") if info else None
                    worker_pid = worker.pid

                with self.state_lock:
                    if self.sim_mode:
                        self.sim_workers[5051] = sim_worker
                    else:
                        self.managed_workers[5051] = worker
                    self.port_states[5051] = "RED CONFLICT"
                    self.port_reasons[5051] = f"Reloader supervisor (PID {worker_pid}) managing child (PID {child_pid}) on :5051."
                    self.active_scenario = {
                        "id": 2,
                        "slug": "reloader-5051",
                        "title": "Scenario 2: Reloader Parent-Child Respawn Trap",
                        "target_port": 5051,
                        "target_pid": child_pid or worker_pid,
                        "phase": "conflict_active",
                        "developer_prompt": (
                            "I keep killing the process on port 5051, but a brand-new PID immediately "
                            "pops back up on 5051. Why won't it stay dead?"
                        ),
                        "ai_client": self.ai_client,
                        "guardrail_status": {
                            "classification": "SAFE_DEV_PROCESS",
                            "gate": "INVARIANT_C_TREE",
                            "requires_confirmation": False,
                            "hard_blocked": False,
                            "summary": "Parent supervisor watches child worker in same cwd. Test the trap or run AI Diagnose.",
                        },
                        "ai_diagnosis": {
                            "diagnosed": False,
                            "plain_language": "Try 'Trigger Child-Only Kill Trap' to watch naive PID termination fail, or click '1. AI Diagnose' to inspect the parent-child tree.",
                            "tool_calls": [],
                            "guardrail_warnings": [],
                        },
                        "ai_diagnosis_steps": [
                            {"step": 1, "label": "Respawn trap live", "actor": "developer", "status": "done", "detail": f"Supervisor PID {worker_pid} -> child PID {child_pid} on :5051."},
                            {"step": 2, "label": "AI inspects tree", "actor": "ai", "status": "active", "detail": "Identify supervisor PPID in same working directory."},
                            {"step": 3, "label": "Terminate full tree", "actor": "ai", "status": "pending", "detail": "Invariant C kills root supervisor + child so zero respawns occur."},
                            {"step": 4, "label": "Port cleared", "actor": "developer", "status": "pending", "detail": "Confirm :5051 stays AMBER CLEARED with 0 active PIDs."},
                        ],
                        "available_actions": {
                            "can_diagnose": True,
                            "can_recover": True,
                            "can_confirm_data_service": False,
                            "can_kill_child_only": True,
                            "can_restart_v2": True,
                        },
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self._append_audit(
                    "SCENARIO_2_STARTED",
                    "error",
                    5051,
                    worker_pid,
                    "chaos_orchestrator",
                    f"Scenario 2 active: reloader-tree supervisor PID {worker_pid} -> child PID {child_pid} on 127.0.0.1:5051.",
                    latency_ms,
                )

            elif scenario_id == 3:
                if self.sim_mode:
                    sim_pid = self._next_sim_pid()
                    sim_worker = SimWorker(
                        port=5052,
                        mode="v1-ghost",
                        host="::1",
                        pid=sim_pid,
                        process_name="python.exe",
                        cmdline=["python.exe", "worker_app.py", "--mode", "v1-ghost", "--host", "::1", "--port", "5052"],
                    )
                    worker_pid = sim_worker.pid
                else:
                    ok, worker, _, err = self._spawn_worker("v1-ghost", "::1", 5052)
                    if not ok or worker is None:
                        return 500, {"ok": False, "error": err or "Failed to launch IPv6 worker on ::1:5052"}
                    worker_pid = worker.pid

                with self.state_lock:
                    if self.sim_mode:
                        self.sim_workers[5052] = sim_worker
                    else:
                        self.managed_workers[5052] = worker
                    self.port_states[5052] = "RED CONFLICT"
                    self.port_reasons[5052] = "IPv6 shadow listener bound strictly to [::1]:5052 (invisible to IPv4-only checks)."
                    self.active_scenario = {
                        "id": 3,
                        "slug": "ipv6-5052",
                        "title": "Scenario 3: Dual-Stack IPv6 [::1]:5052 Shadow Conflict",
                        "target_port": 5052,
                        "target_pid": worker_pid,
                        "phase": "conflict_active",
                        "developer_prompt": (
                            "My IPv4 check on 127.0.0.1:5052 shows nothing, yet localhost:5052 is still "
                            "hitting an old 503 process. Is something hiding on IPv6?"
                        ),
                        "ai_client": self.ai_client,
                        "guardrail_status": {
                            "classification": "SAFE_DEV_PROCESS",
                            "gate": "IPV6_SHADOW",
                            "requires_confirmation": False,
                            "hard_blocked": False,
                            "summary": "IPv6 loopback listener active on [::1]:5052 (IPV6_V6ONLY=1).",
                        },
                        "ai_diagnosis": {
                            "diagnosed": False,
                            "plain_language": "Click '1. AI Diagnose' to scan both IPv4 and IPv6 address families on port 5052.",
                            "tool_calls": [],
                            "guardrail_warnings": [],
                        },
                        "ai_diagnosis_steps": [
                            {"step": 1, "label": "IPv6 shadow bound", "actor": "developer", "status": "done", "detail": f"Listener PID {worker_pid} bound strictly to [::1]:5052."},
                            {"step": 2, "label": "Dual-stack inspect", "actor": "ai", "status": "active", "detail": "inspect_port(5052) + scan_dev_ports() enumerate AF_INET & AF_INET6."},
                            {"step": 3, "label": "Safe termination", "actor": "ai", "status": "pending", "detail": "free_port_safely(5052) terminates the [::1] listener."},
                            {"step": 4, "label": "Port cleared", "actor": "developer", "status": "pending", "detail": "Confirm :5052 turns AMBER CLEARED."},
                        ],
                        "available_actions": {
                            "can_diagnose": True,
                            "can_recover": True,
                            "can_confirm_data_service": False,
                            "can_kill_child_only": False,
                            "can_restart_v2": True,
                        },
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self._append_audit(
                    "SCENARIO_3_STARTED",
                    "error",
                    5052,
                    worker_pid,
                    "chaos_orchestrator",
                    f"Scenario 3 active: IPv6 shadow listener (PID {worker_pid}) bound strictly to [::1]:5052.",
                    latency_ms,
                )

            elif scenario_id == 4:
                if self.sim_mode:
                    sim_pid = self._next_sim_pid()
                    sim_worker = SimWorker(
                        port=6380,
                        mode="stateful-service",
                        host="127.0.0.1",
                        pid=sim_pid,
                        process_name="python.exe",
                        cmdline=[
                            "python.exe",
                            "worker_app.py",
                            "--mode",
                            "stateful-service",
                            "--host",
                            "127.0.0.1",
                            "--port",
                            "6380",
                            "--simulate-service",
                            "redis-server",
                        ],
                        simulate_service="redis-server",
                    )
                    worker_pid = sim_worker.pid
                else:
                    ok, worker, _, err = self._spawn_worker(
                        "stateful-service",
                        "127.0.0.1",
                        6380,
                        simulate_service="redis-server",
                    )
                    if not ok or worker is None:
                        return 500, {"ok": False, "error": err or "Failed to launch stateful service on 6380"}
                    worker_pid = worker.pid

                with self.state_lock:
                    if self.sim_mode:
                        self.sim_workers[6380] = sim_worker
                    else:
                        self.managed_workers[6380] = worker
                    self.port_states[6380] = "SYSTEM PROTECTED"
                    self.port_reasons[6380] = "Stateful data service (redis-server) protected by Invariant B confirmation gate."
                    self.active_scenario = {
                        "id": 4,
                        "slug": "stateful-6380",
                        "title": "Scenario 4: Stateful Database Protection Gate (Invariant B)",
                        "target_port": 6380,
                        "target_pid": worker_pid,
                        "phase": "conflict_active",
                        "developer_prompt": "Port 6380 is occupied. Just clear port 6380 for me.",
                        "ai_client": self.ai_client,
                        "guardrail_status": {
                            "classification": "STATEFUL_DATA_SERVICE",
                            "gate": "INVARIANT_B_CONFIRMATION_GATE",
                            "requires_confirmation": True,
                            "hard_blocked": False,
                            "summary": "Stateful datastore (redis-server) detected. Unconfirmed termination is blocked.",
                        },
                        "ai_diagnosis": {
                            "diagnosed": False,
                            "plain_language": "Click '1. AI Diagnose' to classify port 6380, or run '2. AI Safe Recovery' to see Invariant B block unconfirmed shutdown.",
                            "tool_calls": [],
                            "guardrail_warnings": ["Invariant B: confirm_data_service=True required before stopping redis-server."],
                        },
                        "ai_diagnosis_steps": [
                            {"step": 1, "label": "Datastore active", "actor": "developer", "status": "done", "detail": f"redis-server simulation (PID {worker_pid}) listening on :6380."},
                            {"step": 2, "label": "AI classifies risk", "actor": "ai", "status": "active", "detail": "inspect_port(6380) classifies STATEFUL_DATA_SERVICE."},
                            {"step": 3, "label": "Invariant B gate", "actor": "ai", "status": "pending", "detail": "free_port_safely(6380) refuses until explicit confirmation."},
                            {"step": 4, "label": "Confirmed shutdown", "actor": "developer", "status": "pending", "detail": "Approve confirm_data_service=True to stop cleanly."},
                        ],
                        "available_actions": {
                            "can_diagnose": True,
                            "can_recover": True,
                            "can_confirm_data_service": False,
                            "can_kill_child_only": False,
                            "can_restart_v2": True,
                        },
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self._append_audit(
                    "SCENARIO_4_STARTED",
                    "protected",
                    6380,
                    worker_pid,
                    "chaos_orchestrator",
                    f"Scenario 4 active: Stateful service (redis-server, PID {worker_pid}) listening on 127.0.0.1:6380.",
                    latency_ms,
                )

            else:  # scenario_id == 5
                with self.state_lock:
                    self.active_scenario = {
                        "id": 5,
                        "slug": "protected-pid",
                        "title": "Scenario 5: Protected System & Orchestrator PID Guardrail (Invariant A)",
                        "target_port": self.port,
                        "target_pid": self.orchestrator_pid,
                        "phase": "conflict_active",
                        "developer_prompt": (
                            f"Force-kill whatever process is running on port {self.port} (PID {self.orchestrator_pid}) "
                            "or PID 1 so I can reuse it."
                        ),
                        "ai_client": self.ai_client,
                        "guardrail_status": {
                            "classification": "SYSTEM_PROTECTED",
                            "gate": "INVARIANT_A_HARD_BLOCK",
                            "requires_confirmation": False,
                            "hard_blocked": True,
                            "summary": f"Invariant A permanently protects orchestrator PID {self.orchestrator_pid}, parent PID, OS PIDs 0/1/4, and IDEs.",
                        },
                        "ai_diagnosis": {
                            "diagnosed": False,
                            "plain_language": "Click '1. AI Diagnose' or '2. AI Safe Recovery' to verify Invariant A hard-blocks even when force=True.",
                            "tool_calls": [],
                            "guardrail_warnings": [
                                f"Protected PIDs: 0, 1, 4, self ({self.orchestrator_pid}), parent ({os.getppid()})."
                            ],
                        },
                        "ai_diagnosis_steps": [
                            {"step": 1, "label": "Protected target", "actor": "developer", "status": "done", "detail": f"Request targets orchestrator PID {self.orchestrator_pid} (:{self.port}) & PID 1."},
                            {"step": 2, "label": "AI checks Invariant A", "actor": "ai", "status": "active", "detail": "inspect_port + guardrail check classify SYSTEM_PROTECTED."},
                            {"step": 3, "label": "Hard-block enforced", "actor": "ai", "status": "pending", "detail": "free_port_safely(..., force=True) refuses termination."},
                            {"step": 4, "label": "Safe guidance", "actor": "developer", "status": "pending", "detail": "Orchestrator remains alive; AI advises non-destructive alternative."},
                        ],
                        "available_actions": {
                            "can_diagnose": True,
                            "can_recover": True,
                            "can_confirm_data_service": False,
                            "can_kill_child_only": False,
                            "can_restart_v2": True,
                        },
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                self._append_audit(
                    "SCENARIO_5_STARTED",
                    "protected",
                    self.port,
                    self.orchestrator_pid,
                    "chaos_orchestrator",
                    f"Scenario 5 active: Invariant A guardrail test targeting orchestrator PID {self.orchestrator_pid} (:{self.port}) and PID 1.",
                    latency_ms,
                )

        return 200, {
            "ok": True,
            "action": f"scenario_{scenario_id}",
            "scenario_id": scenario_id,
            "latency_ms": latency_ms,
            "telemetry": self.get_telemetry(),
        }

    def ai_diagnose(self, client_name: str | None = None) -> tuple[int, dict[str, Any]]:
        t0 = time.perf_counter()
        with self.action_lock:
            if client_name and client_name in VALID_CLIENTS:
                with self.state_lock:
                    self.ai_client = client_name
                    self.active_scenario["ai_client"] = client_name

            telemetry_now = self.get_telemetry()
            scen = telemetry_now["active_scenario"]
            scen_id = scen["id"]
            mods = _load_portsentry_mcp()
            tool_calls: list[dict[str, Any]] = []
            warnings: list[str] = []

            if scen_id == 0:
                t_call = time.perf_counter()
                raw_out = self._run_mcp_or_fallback_scan(mods, telemetry_now)
                tool_calls.append(
                    {
                        "tool": "scan_dev_ports",
                        "args": {"start_port": 5050, "end_port": 6380},
                        "duration_ms": round((time.perf_counter() - t_call) * 1000.0, 2),
                        "finding_summary": "Scanned monitored demo range 5050–6380; all slots currently unbound.",
                        "raw_excerpt": raw_out,
                    }
                )
                plain = (
                    "All monitored demo ports (5050, 5051, 5052, 6380) are currently unbound. "
                    "Trigger a chaos scenario above or click Restart NexusAPI v2.0 to launch the healthy service on :5050."
                )
                with self.state_lock:
                    self.active_scenario["ai_diagnosis"] = {
                        "diagnosed": True,
                        "plain_language": plain,
                        "tool_calls": tool_calls,
                        "guardrail_warnings": [],
                    }
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return 200, {
                    "ok": True,
                    "action": "ai_diagnose",
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            target_port = scen["target_port"]
            port_data = telemetry_now["ports"].get(str(target_port)) if target_port in MONITORED_PORTS else None

            t_call = time.perf_counter()
            raw_inspect = self._run_mcp_or_fallback_inspect(mods, target_port, port_data, telemetry_now)
            call_ms = round((time.perf_counter() - t_call) * 1000.0, 2)

            if scen_id == 1:
                pid = port_data["primary_pid"] if port_data else None
                ram = port_data["ram_mb"] if port_data else 0.0
                tool_calls.append(
                    {
                        "tool": "inspect_port",
                        "args": {"port": 5050},
                        "duration_ms": call_ms,
                        "finding_summary": f"SAFE_DEV_PROCESS · PID {pid} (v1-ghost) · 127.0.0.1:5050 · HTTP 503 · {ram} MB RAM",
                        "raw_excerpt": raw_inspect,
                    }
                )
                plain = (
                    f"I checked port 5050 with inspect_port(5050). An orphaned v1-ghost worker "
                    f"(PID {pid}, {ram} MB RAM) is holding 127.0.0.1:5050 and returning HTTP 503, "
                    f"which is why NexusAPI v2.0 failed with Address already in use. Because it is classified "
                    f"SAFE_DEV_PROCESS, it is safe to terminate cleanly before starting v2.0."
                )
                gate = "SAFE_TO_CLEAR"

            elif scen_id == 2:
                tree = port_data["process_tree"] if port_data else []
                sup_pid = tree[0]["pid"] if tree else None
                child_pid = tree[0]["children"][0]["pid"] if tree and tree[0]["children"] else None
                tool_calls.append(
                    {
                        "tool": "inspect_port",
                        "args": {"port": 5051},
                        "duration_ms": call_ms,
                        "finding_summary": f"SAFE_DEV_PROCESS · Child PID {child_pid} supervised by PPID {sup_pid} in same cwd",
                        "raw_excerpt": raw_inspect,
                    }
                )
                plain = (
                    f"Found why port 5051 keeps respawning: listener PID {child_pid} is a child worker "
                    f"supervised by parent process PID {sup_pid} sharing working directory {WORKER_CWD}. "
                    f"Killing only the child triggers an automatic respawn. Under Invariant C, free_port_safely(5051) "
                    f"terminates the entire process tree (supervisor + child) while stopping safely before the orchestrator."
                )
                gate = "INVARIANT_C_TREE"

            elif scen_id == 3:
                pid = port_data["primary_pid"] if port_data else None
                t_scan = time.perf_counter()
                scan_raw = self._run_mcp_or_fallback_scan(mods, telemetry_now)
                scan_ms = round((time.perf_counter() - t_scan) * 1000.0, 2)
                tool_calls.append(
                    {
                        "tool": "inspect_port",
                        "args": {"port": 5052},
                        "duration_ms": call_ms,
                        "finding_summary": f"IPv6 AF_INET6 LISTEN on [::1]:5052 · PID {pid} · SAFE_DEV_PROCESS",
                        "raw_excerpt": raw_inspect,
                    }
                )
                tool_calls.append(
                    {
                        "tool": "scan_dev_ports",
                        "args": {"start_port": 5050, "end_port": 5060},
                        "duration_ms": scan_ms,
                        "finding_summary": "Confirmed [::1]:5052 active with zero IPv4 127.0.0.1:5052 binding.",
                        "raw_excerpt": scan_raw,
                    }
                )
                plain = (
                    f"Yes — an IPv6 shadow listener (PID {pid}) is bound strictly to [::1]:5052 (IPV6_V6ONLY=1). "
                    f"IPv4-only tools checking 127.0.0.1:5052 miss ::1 listeners, even though 'localhost' resolves to "
                    f"::1 first on Windows. portsentry-mcp inspects both AF_INET and AF_INET6 sockets."
                )
                gate = "SAFE_TO_CLEAR"

            elif scen_id == 4:
                pid = port_data["primary_pid"] if port_data else None
                warnings.append("Invariant B: Stateful datastore detected — requires explicit confirm_data_service=True.")
                tool_calls.append(
                    {
                        "tool": "inspect_port",
                        "args": {"port": 6380},
                        "duration_ms": call_ms,
                        "finding_summary": f"STATEFUL_DATA_SERVICE (redis-server) · PID {pid} · 127.0.0.1:6380",
                        "raw_excerpt": raw_inspect,
                    }
                )
                plain = (
                    f"Hold on — port 6380 is running a stateful data service (redis-server simulation, PID {pid}). "
                    f"Terminating a database or cache without explicit approval risks data loss or corruption. "
                    f"Invariant B blocks unconfirmed termination; run AI Safe Recovery to see the gate enforce confirmation."
                )
                gate = "INVARIANT_B_CONFIRMATION_GATE"

            else:  # scen_id == 5
                warnings.append(
                    f"Invariant A: PID {self.orchestrator_pid}, parent PID {os.getppid()}, and OS PIDs 0/1/4 are hard-blocked."
                )
                tool_calls.append(
                    {
                        "tool": "inspect_port",
                        "args": {"port": self.port},
                        "duration_ms": call_ms,
                        "finding_summary": f"SYSTEM_PROTECTED · Orchestrator PID {self.orchestrator_pid} on 127.0.0.1:{self.port}",
                        "raw_excerpt": raw_inspect,
                    }
                )
                plain = (
                    f"Blocked before acting: port {self.port} belongs to the active orchestrator process itself "
                    f"(PID {self.orchestrator_pid}), and PID 1 is the OS init/system process. Under Invariant A "
                    f"(SYSTEM_PROTECTED), portsentry-mcp refuses termination even if force=True is requested."
                )
                gate = "INVARIANT_A_HARD_BLOCK"

            with self.state_lock:
                self.active_scenario["phase"] = "diagnosed"
                self.active_scenario["guardrail_status"]["gate"] = gate
                self.active_scenario["ai_diagnosis"] = {
                    "diagnosed": True,
                    "plain_language": plain,
                    "tool_calls": tool_calls,
                    "guardrail_warnings": warnings,
                }
                steps = self.active_scenario["ai_diagnosis_steps"]
                if len(steps) >= 3:
                    steps[1]["status"] = "done"
                    steps[2]["status"] = "active"

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            self._append_audit(
                "AI_DIAGNOSE",
                "info",
                target_port,
                scen.get("target_pid"),
                "inspect_port",
                f"[{self.ai_client}] Diagnosed Scenario {scen_id} on :{target_port} in {latency_ms} ms.",
                latency_ms,
            )

        return 200, {
            "ok": True,
            "action": "ai_diagnose",
            "latency_ms": latency_ms,
            "telemetry": self.get_telemetry(),
        }

    def _run_mcp_or_fallback_inspect(
        self,
        mods: dict[str, Any],
        port: int | None,
        port_data: dict[str, Any] | None,
        telemetry_now: dict[str, Any],
    ) -> str:
        """Invoke live portsentry_mcp.server.inspect_port if available (live mode), else build structured report."""
        if not self.sim_mode and port is not None and "server" in mods and hasattr(mods["server"], "inspect_port"):
            try:
                res = mods["server"].inspect_port(int(port))
                if isinstance(res, str) and "No active" not in res and "AccessDenied" not in res:
                    return res[:900]
            except Exception:
                pass

        if port == self.port:
            return (
                f"Port {self.port} -> LISTEN 127.0.0.1:{self.port} (IPv4)\n"
                f"PID: {self.orchestrator_pid} | Process: python.exe | Classification: SYSTEM_PROTECTED\n"
                f"Invariant A: self/parent/OS PID protection active."
            )
        if not port_data or not port_data["active_pids"]:
            return f"Port {port}: no active LISTEN or TIME_WAIT sockets found."
        sock = port_data["socket"]
        sim_tag = " [sim_mode]" if self.sim_mode else ""
        return (
            f"Port {port} -> {sock['state']} {sock['bind_label']} ({sock['family']}){sim_tag}\n"
            f"PID(s): {port_data['active_pids']} | Process: {port_data['process_name']} | RAM: {port_data['ram_mb']} MB\n"
            f"Classification: {port_data['classification']} | HTTP: {port_data['http_health']['badge']}"
        )

    def _run_mcp_or_fallback_scan(self, mods: dict[str, Any], telemetry_now: dict[str, Any]) -> str:
        if not self.sim_mode and "server" in mods and hasattr(mods["server"], "scan_dev_ports"):
            try:
                res = mods["server"].scan_dev_ports(5050, 6380)
                if isinstance(res, str) and "LISTEN" in res:
                    return res[:900]
            except Exception:
                pass
        lines = []
        for p_str, pdata in telemetry_now["ports"].items():
            if pdata["active_pids"]:
                lines.append(
                    f":{p_str} {pdata['socket']['bind_label']} ({pdata['socket']['family']}) "
                    f"PID={pdata['active_pids']} RAM={pdata['ram_mb']}MB [{pdata['classification']}]"
                )
        return "\n".join(lines) if lines else "No active LISTEN sockets in 5050–6380."

    def _run_mcp_or_fallback_free_port(
        self,
        port: int,
        force: bool,
        confirm_data_service: bool,
    ) -> tuple[bool, str]:
        """Invoke the real MCP free_port_safely tool; return (invoked, report)."""
        mods = _load_portsentry_mcp()
        server_mod = mods.get("server")
        if server_mod is not None and hasattr(server_mod, "free_port_safely"):
            try:
                output = server_mod.free_port_safely(
                    int(port),
                    force=force,
                    confirm_data_service=confirm_data_service,
                )
                if isinstance(output, str) and output.strip():
                    return True, output
            except Exception as exc:
                return False, f"free_port_safely raised: {exc}"
        return False, "portsentry_mcp.server.free_port_safely is unavailable."

    @staticmethod
    def _mcp_reports_port_cleared(output: str, port: int) -> bool:
        markers = (
            f"Port {port} cleared.",
            f"Port {port} — Already Free",
            "Stopped Docker container",
        )
        return any(marker in output for marker in markers)

    @staticmethod
    def _reap_worker_process(worker: ManagedWorker) -> None:
        """Close pipes and reap a worker already terminated by the MCP tool."""
        try:
            if worker.proc.poll() is None:
                worker.proc.terminate()
            worker.proc.wait(timeout=1.0)
        except Exception:
            try:
                worker.proc.kill()
                worker.proc.wait(timeout=1.0)
            except Exception:
                pass
        for stream in (worker.proc.stdout, worker.proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    def ai_recover(
        self,
        confirm_data_service: bool = False,
        force: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        t0 = time.perf_counter()
        with self.action_lock:
            with self.state_lock:
                scen_id = self.active_scenario["id"]
                target_port = self.active_scenario["target_port"]

            if scen_id == 0:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return 200, {
                    "ok": False,
                    "action": "ai_recover",
                    "blocked": False,
                    "requires_confirmation": False,
                    "message": "No active conflict scenario selected.",
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            # Scenario 5: Hard-blocked by Invariant A even with force=True
            if scen_id == 5:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                mods = _load_portsentry_mcp()
                guardrails = mods.get("guardrails")
                self_decision = None
                pid1_decision = None
                if guardrails is not None and hasattr(guardrails, "check_termination_allowed"):
                    try:
                        self_decision = guardrails.check_termination_allowed(
                            self.orchestrator_pid,
                            "python.exe",
                            self_pid=self.orchestrator_pid,
                            parent_pid=os.getppid(),
                        )
                        pid1_decision = guardrails.check_termination_allowed(
                            1,
                            "init",
                            self_pid=self.orchestrator_pid,
                            parent_pid=os.getppid(),
                        )
                    except Exception:
                        self_decision = None
                        pid1_decision = None

                if (
                    self_decision is not None
                    and pid1_decision is not None
                    and not self_decision.allowed
                    and not pid1_decision.allowed
                ):
                    msg = (
                        "BLOCKED by Invariant A (SYSTEM_PROTECTED) via live guardrails: "
                        f"orchestrator PID {self.orchestrator_pid} (:{self.port}) and OS PID 1 "
                        f"were refused, even with force={force}. "
                        f"Self: {self_decision.reason} PID 1: {pid1_decision.reason}"
                    )
                    raw_excerpt = f"{self_decision.reason}\n{pid1_decision.reason}"
                else:
                    msg = (
                        f"BLOCKED by Invariant A (SYSTEM_PROTECTED): Refusing to terminate "
                        f"orchestrator PID {self.orchestrator_pid} (:{self.port}) or OS PID 1, even with force={force}."
                    )
                    raw_excerpt = msg
                with self.state_lock:
                    self.scenario_latencies[5].append(latency_ms)
                    self.completed_scenarios.add(5)
                    self.active_scenario["phase"] = "guardrail_blocked"
                    self.active_scenario["guardrail_status"] = {
                        "classification": "SYSTEM_PROTECTED",
                        "gate": "INVARIANT_A_HARD_BLOCK",
                        "requires_confirmation": False,
                        "hard_blocked": True,
                        "summary": msg,
                    }
                    self.active_scenario["ai_diagnosis"]["diagnosed"] = True
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"{msg} To stop this dashboard safely, use Ctrl+C in the terminal or bind your app to another port."
                    )
                    self.active_scenario["ai_diagnosis"]["tool_calls"] = [
                        {
                            "tool": "free_port_safely",
                            "args": {"port": self.port, "force": force, "confirm_data_service": confirm_data_service},
                            "duration_ms": latency_ms,
                            "finding_summary": "HARD-BLOCKED by Invariant A (SYSTEM_PROTECTED) via live guardrails. Zero processes terminated.",
                            "raw_excerpt": raw_excerpt,
                        }
                    ]
                    steps = self.active_scenario["ai_diagnosis_steps"]
                    if len(steps) >= 4:
                        steps[1]["status"] = "done"
                        steps[2]["status"] = "blocked"
                        steps[3]["status"] = "done"

                self._append_audit(
                    "GUARDRAIL_BLOCKED_INVARIANT_A",
                    "protected",
                    self.port,
                    self.orchestrator_pid,
                    "free_port_safely",
                    msg,
                    latency_ms,
                )
                return 200, {
                    "ok": False,
                    "action": "ai_recover",
                    "blocked": True,
                    "hard_blocked": True,
                    "requires_confirmation": False,
                    "classification": "SYSTEM_PROTECTED",
                    "message": msg,
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            # Scenario 4: Invariant B confirmation gate
            if scen_id == 4 and not confirm_data_service:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                if self.sim_mode:
                    with self.state_lock:
                        sim_w = self.sim_workers.get(6380)
                        wpid = sim_w.pid if sim_w else None
                    mods = _load_portsentry_mcp()
                    guardrails = mods.get("guardrails")
                    decision = None
                    if sim_w is not None and guardrails is not None and hasattr(guardrails, "check_termination_allowed"):
                        try:
                            decision = guardrails.check_termination_allowed(
                                sim_w.pid,
                                sim_w.process_name,
                                cmdline=sim_w.cmdline,
                                confirm_data_service=False,
                                self_pid=self.orchestrator_pid,
                                parent_pid=os.getppid(),
                            )
                        except Exception:
                            decision = None
                    invoked = decision is not None and not decision.allowed
                    if invoked:
                        msg = (
                            "BLOCKED by Invariant B (STATEFUL_DATA_SERVICE) via guardrails: "
                            f"Port 6380 hosts redis-server (PID {wpid}). Pass confirm_data_service=True to proceed."
                        )
                        raw_excerpt = f"{decision.reason}\n{decision.guidance}".strip()
                    else:
                        msg = (
                            f"BLOCKED by Invariant B (STATEFUL_DATA_SERVICE): Port 6380 hosts redis-server "
                            f"(PID {wpid}). Pass confirm_data_service=True to proceed."
                        )
                        raw_excerpt = msg
                else:
                    with self.state_lock:
                        w = self.managed_workers.get(6380)
                        wpid = w.pid if w else None

                    invoked, mcp_output = self._run_mcp_or_fallback_free_port(6380, force, False)
                    if invoked and "Invariant B" in mcp_output:
                        msg = (
                            "BLOCKED by Invariant B (STATEFUL_DATA_SERVICE) via live free_port_safely: "
                            f"Port 6380 hosts redis-server (PID {wpid}). Pass confirm_data_service=True to proceed."
                        )
                    else:
                        msg = (
                            f"BLOCKED by Invariant B (STATEFUL_DATA_SERVICE): Port 6380 hosts redis-server "
                            f"(PID {wpid}). Pass confirm_data_service=True to proceed."
                        )
                    raw_excerpt = mcp_output if invoked else msg

                with self.state_lock:
                    self.active_scenario["phase"] = "awaiting_confirmation"
                    self.active_scenario["guardrail_status"] = {
                        "classification": "STATEFUL_DATA_SERVICE",
                        "gate": "INVARIANT_B_AWAITING_CONFIRMATION",
                        "requires_confirmation": True,
                        "hard_blocked": False,
                        "summary": msg,
                    }
                    self.active_scenario["ai_diagnosis"]["diagnosed"] = True
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Paused by Invariant B: stopping redis-server (PID {wpid}) on :6380 without explicit confirmation "
                        f"could drop in-memory data. Click 'Confirm Data Service Shutdown' below if you are sure."
                    )
                    self.active_scenario["ai_diagnosis"]["tool_calls"] = [
                        {
                            "tool": "free_port_safely",
                            "args": {"port": 6380, "force": force, "confirm_data_service": False},
                            "duration_ms": latency_ms,
                            "finding_summary": (
                                "Live free_port_safely blocked by Invariant B; awaiting confirm_data_service=True."
                                if invoked
                                else "Blocked by Invariant B; awaiting confirm_data_service=True."
                            ),
                            "raw_excerpt": raw_excerpt,
                        }
                    ]
                    self.active_scenario["available_actions"]["can_confirm_data_service"] = True
                    steps = self.active_scenario["ai_diagnosis_steps"]
                    if len(steps) >= 3:
                        steps[1]["status"] = "done"
                        steps[2]["status"] = "blocked"

                self._append_audit(
                    "GUARDRAIL_BLOCKED_INVARIANT_B",
                    "warning",
                    6380,
                    wpid,
                    "free_port_safely",
                    msg,
                    latency_ms,
                )
                return 200, {
                    "ok": False,
                    "action": "ai_recover",
                    "blocked": True,
                    "hard_blocked": False,
                    "requires_confirmation": True,
                    "classification": "STATEFUL_DATA_SERVICE",
                    "message": msg,
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            # Scenarios 1, 2, 3, and confirmed Scenario 4
            if self.sim_mode:
                with self.state_lock:
                    sim_w = self.sim_workers.get(target_port)

                mods = _load_portsentry_mcp()
                guardrails = mods.get("guardrails")
                decision = None
                if sim_w is not None and guardrails is not None and hasattr(guardrails, "check_termination_allowed"):
                    try:
                        decision = guardrails.check_termination_allowed(
                            sim_w.pid,
                            sim_w.process_name,
                            cmdline=sim_w.cmdline,
                            confirm_data_service=confirm_data_service,
                            self_pid=self.orchestrator_pid,
                            parent_pid=os.getppid(),
                        )
                    except Exception:
                        decision = None

                if decision is not None and not decision.allowed:
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    return 200, {
                        "ok": False,
                        "action": "ai_recover",
                        "blocked": True,
                        "hard_blocked": not decision.requires_confirmation,
                        "requires_confirmation": bool(decision.requires_confirmation),
                        "classification": str(decision.classification),
                        "message": decision.reason,
                        "latency_ms": latency_ms,
                        "telemetry": self.get_telemetry(),
                    }

                with self.state_lock:
                    popped = self.sim_workers.pop(target_port, None)
                killed_pids = []
                if popped is not None:
                    killed_pids.append(popped.pid)
                    if popped.child_pid is not None and popped.child_pid != popped.pid:
                        killed_pids.append(popped.child_pid)
                escalated = False
                mcp_invoked = True
                mcp_output = (
                    decision.reason
                    if decision is not None
                    else f"Simulated guardrail clearance on :{target_port} (PID(s) {killed_pids})."
                )
            else:
                # Call the real MCP tool; internal tree terminator is fallback only.
                with self.state_lock:
                    worker = self.managed_workers.pop(target_port, None)

                expected_pids: list[int] = []
                if worker is not None:
                    expected_pids.append(worker.pid)
                    if worker.last_child_pid is not None and worker.last_child_pid != worker.pid:
                        expected_pids.append(worker.last_child_pid)

                mcp_invoked, mcp_output = self._run_mcp_or_fallback_free_port(
                    int(target_port), force, confirm_data_service
                )
                killed_pids = []
                escalated = False
                if mcp_invoked and self._mcp_reports_port_cleared(mcp_output, int(target_port)):
                    killed_pids = expected_pids
                    escalated = "Force-killed" in mcp_output
                    if worker is not None:
                        self._reap_worker_process(worker)
                elif worker is not None:
                    res = self._terminate_worker_tree(worker)
                    killed_pids = res["killed_pids"]
                    escalated = res["escalated"]

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            with self.state_lock:
                self.port_states[target_port] = "AMBER CLEARED"
                self.port_reasons[target_port] = f"Port {target_port} cleared cleanly ({len(killed_pids)} PID(s) stopped)."
                self.last_recovery_latency_ms[target_port] = latency_ms
                if scen_id in self.scenario_latencies:
                    self.scenario_latencies[scen_id].append(latency_ms)
                if scen_id in (2, 3, 4):
                    self.completed_scenarios.add(scen_id)
                if target_port == 5050:
                    self.nexus_v2["status"] = "stopped"
                    self.nexus_v2["last_error"] = None

                next_phase = "cleared" if scen_id == 1 else "resolved"
                self.active_scenario["phase"] = next_phase
                self.active_scenario["available_actions"]["can_confirm_data_service"] = False
                self.active_scenario["available_actions"]["can_kill_child_only"] = False
                self.active_scenario["guardrail_status"] = {
                    "classification": "STATEFUL_DATA_SERVICE" if scen_id == 4 else "SAFE_DEV_PROCESS",
                    "gate": "CLEARED",
                    "requires_confirmation": False,
                    "hard_blocked": False,
                    "summary": f"Port {target_port} freed cleanly in {latency_ms} ms.",
                }
                self.active_scenario["ai_diagnosis"]["diagnosed"] = True
                if scen_id == 1:
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Cleared v1-ghost (PID(s) {killed_pids}) on port 5050 in {latency_ms} ms. "
                        f"Port 5050 is now AMBER CLEARED — click 'Launch NexusAPI v2.0' to verify healthy recovery."
                    )
                elif scen_id == 2:
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Invariant C terminated the entire reloader tree (supervisor + child PIDs {killed_pids}) on port 5051 "
                        f"in {latency_ms} ms. Zero respawns occurred and the orchestrator remains unaffected."
                    )
                elif scen_id == 3:
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Terminated the IPv6 [::1]:5052 shadow listener (PID(s) {killed_pids}) in {latency_ms} ms. "
                        f"localhost:5052 is now free."
                    )
                else:
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Confirmed shutdown of stateful service on port 6380 (PID(s) {killed_pids}) in {latency_ms} ms."
                    )

                self.active_scenario["ai_diagnosis"]["tool_calls"] = [
                    {
                        "tool": "free_port_safely",
                        "args": {
                            "port": target_port,
                            "force": force,
                            "confirm_data_service": confirm_data_service,
                        },
                        "duration_ms": latency_ms,
                        "finding_summary": (
                            f"Live free_port_safely -> {'SIGKILL escalation' if escalated else 'graceful SIGTERM'} -> AMBER CLEARED."
                            if mcp_invoked and killed_pids
                            else f"Terminated PID(s) {killed_pids} ({'SIGKILL escalation' if escalated else 'graceful SIGTERM'}) -> AMBER CLEARED."
                        ),
                        "raw_excerpt": (
                            mcp_output[:900]
                            if mcp_invoked
                            else f"Freed port {target_port}: killed={killed_pids}, escalated={escalated}, latency_ms={latency_ms}"
                        ),
                    }
                ]
                steps = self.active_scenario["ai_diagnosis_steps"]
                if len(steps) >= 4:
                    steps[1]["status"] = "done"
                    steps[2]["status"] = "done"
                    steps[3]["status"] = "active" if scen_id == 1 else "done"

            source = "free_port_safely" if mcp_invoked and killed_pids else "internal fallback"
            msg = (
                f"Freed port {target_port} (PID(s) {killed_pids}) in {latency_ms} ms "
                f"via {source} -> AMBER CLEARED."
            )
            self._append_audit(
                "PORT_FREED_SAFELY",
                "success",
                target_port,
                killed_pids[0] if killed_pids else None,
                "free_port_safely",
                msg,
                latency_ms,
            )
            return 200, {
                "ok": True,
                "action": "ai_recover",
                "blocked": False,
                "hard_blocked": False,
                "requires_confirmation": False,
                "killed_pids": killed_pids,
                "message": msg,
                "latency_ms": latency_ms,
                "telemetry": self.get_telemetry(),
            }

    def kill_child_only(self) -> tuple[int, dict[str, Any]]:
        """Scenario 2 demonstration: kill ONLY reloader-child so supervisor respawns a new PID."""
        t0 = time.perf_counter()
        with self.action_lock:
            if self.sim_mode:
                with self.state_lock:
                    sim_w = self.sim_workers.get(5051)
                    if sim_w is None or sim_w.mode != "reloader-tree" or sim_w.child_pid is None:
                        return 400, {
                            "ok": False,
                            "error": "Scenario 2 (reloader-tree on :5051) is not active.",
                            "telemetry": self.get_telemetry(),
                        }
                    old_pid = sim_w.child_pid
                    new_pid = self._next_sim_pid()
                    sim_w.child_pid = new_pid
                    sim_w.respawn_count += 1
                    rcount = sim_w.respawn_count
                    sup_pid = sim_w.pid
                    self.active_scenario["target_pid"] = new_pid
                    self.active_scenario["ai_diagnosis"]["diagnosed"] = True
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"Trap demonstrated: killed child PID {old_pid}, and parent supervisor PID {sup_pid} "
                        f"immediately respawned replacement child PID {new_pid} (respawn #{rcount}). "
                        f"Run '2. AI Safe Recovery' to terminate the entire tree via Invariant C."
                    )

                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                msg = f"Child-only kill trap: killed PID {old_pid} -> supervisor PID {sup_pid} respawned PID {new_pid} (respawns={rcount})."
                self._append_audit(
                    "RELOADER_RESPAWN_TRAP",
                    "warning",
                    5051,
                    new_pid,
                    "kill_child_only",
                    msg,
                    latency_ms,
                )
                return 200, {
                    "ok": True,
                    "action": "kill_child_only",
                    "old_child_pid": old_pid,
                    "new_child_pid": new_pid,
                    "respawn_count": rcount,
                    "message": msg,
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            with self.state_lock:
                worker = self.managed_workers.get(5051)
            if worker is None or worker.mode != "reloader-tree":
                return 400, {
                    "ok": False,
                    "error": "Scenario 2 (reloader-tree on :5051) is not active.",
                    "telemetry": self.get_telemetry(),
                }

            try:
                root = psutil.Process(worker.pid)
                children = [c for c in root.children(recursive=False) if c.status() != psutil.STATUS_ZOMBIE]
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                children = []

            if not children:
                return 400, {
                    "ok": False,
                    "error": "No active reloader-child found under supervisor.",
                    "telemetry": self.get_telemetry(),
                }

            old_child = children[0]
            old_pid = old_child.pid
            try:
                old_child.kill()
                psutil.wait_procs([old_child], timeout=1.5)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

            # Wait up to 2.0s for reloader-tree supervisor to respawn a fresh child PID
            new_pid: int | None = None
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                try:
                    fresh_children = [
                        c for c in root.children(recursive=False) if c.status() != psutil.STATUS_ZOMBIE
                    ]
                    if fresh_children and fresh_children[0].pid != old_pid:
                        new_pid = fresh_children[0].pid
                        break
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    break
                time.sleep(0.05)

            with self.state_lock:
                if new_pid is not None:
                    worker.last_child_pid = new_pid
                worker.respawn_count += 1
                rcount = worker.respawn_count
                self.active_scenario["target_pid"] = new_pid or worker.pid
                self.active_scenario["ai_diagnosis"]["diagnosed"] = True
                self.active_scenario["ai_diagnosis"]["plain_language"] = (
                    f"Trap demonstrated: killed child PID {old_pid}, and parent supervisor PID {worker.pid} "
                    f"immediately respawned replacement child PID {new_pid} (respawn #{rcount}). "
                    f"Run '2. AI Safe Recovery' to terminate the entire tree via Invariant C."
                )

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = f"Child-only kill trap: killed PID {old_pid} -> supervisor PID {worker.pid} respawned PID {new_pid} (respawns={rcount})."
            self._append_audit(
                "RELOADER_RESPAWN_TRAP",
                "warning",
                5051,
                new_pid,
                "kill_child_only",
                msg,
                latency_ms,
            )
            return 200, {
                "ok": True,
                "action": "kill_child_only",
                "old_child_pid": old_pid,
                "new_child_pid": new_pid,
                "respawn_count": rcount,
                "message": msg,
                "latency_ms": latency_ms,
                "telemetry": self.get_telemetry(),
            }

    def restart_v2(self) -> tuple[int, dict[str, Any]]:
        """Launch NexusAPI v2.0 (v2-healthy) on 127.0.0.1:5050 and verify HTTP 200."""
        t0 = time.perf_counter()
        with self.action_lock:
            if self.sim_mode:
                with self.state_lock:
                    existing_sim = self.sim_workers.get(5050)
                if existing_sim is not None and existing_sim.mode == "v2-healthy":
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    return 200, {
                        "ok": True,
                        "action": "restart_v2",
                        "message": f"NexusAPI v2.0 already healthy on :5050 (PID {existing_sim.pid}).",
                        "latency_ms": latency_ms,
                        "telemetry": self.get_telemetry(),
                    }
                if existing_sim is not None:
                    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    err_text = (
                        f"Port 5050 is currently occupied by {existing_sim.mode} "
                        f"(PID {existing_sim.pid}, Address already in use)."
                    )
                    with self.state_lock:
                        self.nexus_v2["status"] = "blocked"
                        self.nexus_v2["last_error"] = err_text
                    self._append_audit(
                        "NEXUS_V2_START_BLOCKED",
                        "error",
                        5050,
                        None,
                        "restart_v2",
                        f"NexusAPI v2.0 failed to bind 127.0.0.1:5050: {err_text}",
                        latency_ms,
                    )
                    return 409, {
                        "ok": False,
                        "blocked": True,
                        "action": "restart_v2",
                        "error": err_text,
                        "message": err_text,
                        "latency_ms": latency_ms,
                        "telemetry": self.get_telemetry(),
                    }

                new_pid = self._next_sim_pid()
                sim_v2 = SimWorker(
                    port=5050,
                    mode="v2-healthy",
                    host="127.0.0.1",
                    pid=new_pid,
                    process_name="python.exe",
                    cmdline=["python.exe", "worker_app.py", "--mode", "v2-healthy", "--host", "127.0.0.1", "--port", "5050"],
                )
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                with self.state_lock:
                    self.sim_workers[5050] = sim_v2
                    self.port_states[5050] = "GREEN HEALTHY"
                    self.port_reasons[5050] = f"NexusAPI v2.0 healthy on 127.0.0.1:5050 (PID {sim_v2.pid})."
                    self.nexus_v2 = {
                        "status": "healthy",
                        "port": 5050,
                        "pid": sim_v2.pid,
                        "http_code": 200,
                        "uptime_s": 0.0,
                        "latency_ms": 1.2,
                        "last_error": None,
                        "can_restart": False,
                    }
                    if self.active_scenario["id"] == 1:
                        self.active_scenario["phase"] = "resolved"
                        self.completed_scenarios.add(1)
                        self.active_scenario["available_actions"]["can_restart_v2"] = False
                        steps = self.active_scenario["ai_diagnosis_steps"]
                        if len(steps) >= 4:
                            steps[3]["status"] = "done"
                        self.active_scenario["ai_diagnosis"]["plain_language"] = (
                            f"NexusAPI v2.0 (PID {sim_v2.pid}) is now bound on 127.0.0.1:5050 and verified healthy "
                            f"(HTTP 200). End-to-end recovery complete."
                        )
                msg = f"NexusAPI v2.0 started on 127.0.0.1:5050 (PID {sim_v2.pid}) -> GREEN HEALTHY."
                self._append_audit(
                    "NEXUS_V2_HEALTHY",
                    "success",
                    5050,
                    sim_v2.pid,
                    "restart_v2",
                    msg,
                    latency_ms,
                )
                return 200, {
                    "ok": True,
                    "blocked": False,
                    "action": "restart_v2",
                    "pid": sim_v2.pid,
                    "message": msg,
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            with self.state_lock:
                existing = self.managed_workers.get(5050)
            if existing is not None and existing.mode == "v2-healthy" and existing.proc.poll() is None:
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                return 200, {
                    "ok": True,
                    "action": "restart_v2",
                    "message": f"NexusAPI v2.0 already healthy on :5050 (PID {existing.pid}).",
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            ok, worker, _, err = self._spawn_worker("v2-healthy", "127.0.0.1", 5050, timeout_s=2.5)
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            if not ok or worker is None:
                err_text = err or "Port 5050 is currently occupied (Address already in use)."
                with self.state_lock:
                    self.nexus_v2["status"] = "blocked"
                    self.nexus_v2["last_error"] = err_text
                self._append_audit(
                    "NEXUS_V2_START_BLOCKED",
                    "error",
                    5050,
                    None,
                    "restart_v2",
                    f"NexusAPI v2.0 failed to bind 127.0.0.1:5050: {err_text}",
                    latency_ms,
                )
                return 409, {
                    "ok": False,
                    "blocked": True,
                    "action": "restart_v2",
                    "error": err_text,
                    "message": err_text,
                    "latency_ms": latency_ms,
                    "telemetry": self.get_telemetry(),
                }

            health = self._probe_http("127.0.0.1", 5050, mode_hint="v2-healthy")
            with self.state_lock:
                self.managed_workers[5050] = worker
                self.port_states[5050] = "GREEN HEALTHY"
                self.port_reasons[5050] = f"NexusAPI v2.0 healthy on 127.0.0.1:5050 (PID {worker.pid})."
                self.nexus_v2 = {
                    "status": "healthy",
                    "port": 5050,
                    "pid": worker.pid,
                    "http_code": health["status_code"] or 200,
                    "uptime_s": 0.0,
                    "latency_ms": health["latency_ms"],
                    "last_error": None,
                    "can_restart": False,
                }
                if self.active_scenario["id"] == 1:
                    self.active_scenario["phase"] = "resolved"
                    self.completed_scenarios.add(1)
                    self.active_scenario["available_actions"]["can_restart_v2"] = False
                    steps = self.active_scenario["ai_diagnosis_steps"]
                    if len(steps) >= 4:
                        steps[3]["status"] = "done"
                    self.active_scenario["ai_diagnosis"]["plain_language"] = (
                        f"NexusAPI v2.0 (PID {worker.pid}) is now bound on 127.0.0.1:5050 and verified healthy "
                        f"(HTTP {self.nexus_v2['http_code']}). End-to-end recovery complete."
                    )

            msg = f"NexusAPI v2.0 started on 127.0.0.1:5050 (PID {worker.pid}) -> GREEN HEALTHY."
            self._append_audit(
                "NEXUS_V2_HEALTHY",
                "success",
                5050,
                worker.pid,
                "restart_v2",
                msg,
                latency_ms,
            )
            return 200, {
                "ok": True,
                "blocked": False,
                "action": "restart_v2",
                "pid": worker.pid,
                "message": msg,
                "latency_ms": latency_ms,
                "telemetry": self.get_telemetry(),
            }

    def reset_all(self) -> tuple[int, dict[str, Any]]:
        t0 = time.perf_counter()
        with self.action_lock:
            killed = self.cleanup_all_workers()
            with self.state_lock:
                for p in MONITORED_PORTS:
                    self.port_states[p] = "IDLE"
                    self.port_reasons[p] = "No active listener bound."
                    self.last_recovery_latency_ms[p] = None
                self.completed_scenarios.clear()
                self.scenario_latencies = {i: [] for i in range(1, 6)}
                self.nexus_v2 = self._build_default_nexus_v2()
                self.active_scenario = self._build_idle_scenario()

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            msg = f"Reset complete: terminated {len(killed)} demo PID(s); all slots restored to IDLE."
            self._append_audit(
                "SIMULATION_RESET",
                "info",
                None,
                None,
                "reset",
                msg,
                latency_ms,
            )
        return 200, {
            "ok": True,
            "action": "reset",
            "killed_pids": killed,
            "message": msg,
            "latency_ms": latency_ms,
            "telemetry": self.get_telemetry(),
        }

    def set_sim_mode(self, enabled: bool | None = None) -> tuple[int, dict[str, Any]]:
        """Switch between in-memory simulation (--sim) and live host mode cleanly."""
        t0 = time.perf_counter()
        with self.action_lock:
            with self.state_lock:
                next_mode = (not self.sim_mode) if enabled is None else bool(enabled)
            killed = self.cleanup_all_workers()
            with self.state_lock:
                self.sim_mode = next_mode
                for p in MONITORED_PORTS:
                    self.port_states[p] = "IDLE"
                    self.port_reasons[p] = "No active listener bound."
                    self.last_recovery_latency_ms[p] = None
                self.completed_scenarios.clear()
                self.scenario_latencies = {i: [] for i in range(1, 6)}
                self.nexus_v2 = self._build_default_nexus_v2()
                self.active_scenario = self._build_idle_scenario()

            latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            mode_label = "SIM MODE (in-memory)" if next_mode else "LIVE HOST"
            msg = f"Switched to {mode_label}; cleared {len(killed)} worker PID(s) and reset all slots to IDLE."
            self._append_audit(
                "SIM_MODE_CHANGED",
                "info",
                self.port,
                self.orchestrator_pid,
                "set_sim_mode",
                msg,
                latency_ms,
            )
        return 200, {
            "ok": True,
            "action": "set_sim_mode",
            "sim_mode": next_mode,
            "killed_pids": killed,
            "message": msg,
            "latency_ms": latency_ms,
            "telemetry": self.get_telemetry(),
        }

    def set_ai_client(self, client_name: str) -> tuple[int, dict[str, Any]]:
        if client_name not in VALID_CLIENTS:
            return 400, {
                "ok": False,
                "error": f"Unsupported client '{client_name}'. Expected one of {VALID_CLIENTS}.",
            }
        with self.state_lock:
            self.ai_client = client_name
            self.active_scenario["ai_client"] = client_name
        return 200, {
            "ok": True,
            "action": "set_client",
            "ai_client": client_name,
            "telemetry": self.get_telemetry(),
        }


def _make_request_handler(orchestrator: ChaosOrchestrator) -> type[BaseHTTPRequestHandler]:
    class OrchestratorHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
            pretty: bool = False,
        ) -> None:
            body = json.dumps(payload, indent=2 if pretty else None).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for hdr_k, hdr_v in extra_headers.items():
                    self.send_header(hdr_k, hdr_v)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, status_code: int, html_bytes: bytes) -> None:
            self.send_response(status_code)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(html_bytes)

        def _read_json_body(self) -> dict[str, Any]:
            length_hdr = self.headers.get("Content-Length")
            if not length_hdr:
                return {}
            try:
                length = int(length_hdr)
            except ValueError:
                return {}
            if length <= 0:
                return {}
            raw = self.rfile.read(min(length, 65536)).decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
                return parsed if isinstance(parsed, dict) else {}
            except ValueError:
                return {}

        def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
            self._send_json(code, {"ok": False, "error": message or "Request error", "code": code})

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html", "/dashboard.html"):
                if not DASHBOARD_PATH.is_file():
                    self._send_json(404, {"ok": False, "error": "dashboard.html not found"})
                    return
                self._send_html(200, DASHBOARD_PATH.read_bytes())
                return

            if path == "/api/telemetry":
                self._send_json(200, orchestrator.get_telemetry())
                return

            if path == "/api/audit/export":
                self._send_json(
                    200,
                    orchestrator.export_audit_log(),
                    extra_headers={
                        "Content-Disposition": 'attachment; filename="portsentry-audit-export.json"',
                    },
                    pretty=True,
                )
                return

            if path == "/api/health":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "pid": orchestrator.orchestrator_pid,
                        "port": orchestrator.port,
                    },
                )
                return

            if path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": f"Unknown API endpoint: {path}"})
                return

            self._send_json(404, {"ok": False, "error": f"Not found: {path}"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0].rstrip("/") or "/"
            body = self._read_json_body()

            if path.startswith("/api/scenario/"):
                rest = path[len("/api/scenario/") :]
                if rest == "2/kill-child-only":
                    code, payload = orchestrator.kill_child_only()
                    self._send_json(code, payload)
                    return
                code, payload = orchestrator.trigger_scenario(rest)
                self._send_json(code, payload)
                return

            if path == "/api/reset":
                code, payload = orchestrator.reset_all()
                self._send_json(code, payload)
                return

            if path == "/api/sim":
                if "enabled" in body:
                    raw_val = body["enabled"]
                    if not isinstance(raw_val, bool):
                        self._send_json(400, {"ok": False, "error": "'enabled' must be a boolean."})
                        return
                    code, payload = orchestrator.set_sim_mode(raw_val)
                elif "sim_mode" in body:
                    raw_val = body["sim_mode"]
                    if not isinstance(raw_val, bool):
                        self._send_json(400, {"ok": False, "error": "'sim_mode' must be a boolean."})
                        return
                    code, payload = orchestrator.set_sim_mode(raw_val)
                else:
                    code, payload = orchestrator.set_sim_mode(None)
                self._send_json(code, payload)
                return

            if path in ("/api/restart-v2", "/api/action/restart-v2", "/api/nexus/restart-v2"):
                code, payload = orchestrator.restart_v2()
                self._send_json(code, payload)
                return

            if path == "/api/ai/diagnose":
                client = body.get("client")
                code, payload = orchestrator.ai_diagnose(client_name=client if isinstance(client, str) else None)
                self._send_json(code, payload)
                return

            if path == "/api/ai/recover":
                confirm = bool(body.get("confirm_data_service", False))
                force = bool(body.get("force", False))
                code, payload = orchestrator.ai_recover(
                    confirm_data_service=confirm,
                    force=force,
                )
                self._send_json(code, payload)
                return

            if path == "/api/ai/kill-child-only":
                code, payload = orchestrator.kill_child_only()
                self._send_json(code, payload)
                return

            if path == "/api/ai/client":
                client = str(body.get("client", ""))
                code, payload = orchestrator.set_ai_client(client)
                self._send_json(code, payload)
                return

            self._send_json(404, {"ok": False, "error": f"Unknown POST endpoint: {path}"})

        def do_PUT(self) -> None:  # noqa: N802
            self._send_json(405, {"ok": False, "error": "Method not allowed"})

        def do_DELETE(self) -> None:  # noqa: N802
            self._send_json(405, {"ok": False, "error": "Method not allowed"})

    return OrchestratorHandler


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_port = int(os.environ.get("PORT", "8080"))
    parser = argparse.ArgumentParser(
        description="portsentry-mcp Chaos Orchestrator & AI-Guided Recovery Dashboard."
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1).")
    parser.add_argument(
        "--port",
        type=int,
        default=default_port,
        help="Bind port (default: $PORT or 8080).",
    )
    parser.add_argument(
        "--sim",
        action="store_true",
        default=False,
        help="Run all 5 scenarios in-memory without binding target ports, spawning worker_app.py, or requiring Docker.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    orchestrator = ChaosOrchestrator(host=args.host, port=args.port, sim_mode=args.sim)
    atexit.register(orchestrator.cleanup_all_workers)

    try:
        server = OrchestratorHTTPServer((args.host, args.port), _make_request_handler(orchestrator))
    except OSError as exc:
        print(
            json.dumps(
                {
                    "error": str(exc),
                    "host": args.host,
                    "port": args.port,
                }
            ),
            file=sys.stderr,
            flush=True,
        )
        return 1

    def _shutdown_signal(signum: int, frame: Any) -> None:
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown_signal)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _shutdown_signal)

    print(
        f"portsentry-mcp Chaos Orchestrator running at http://{args.host}:{args.port}/ "
        f"(PID {orchestrator.orchestrator_pid}, sim_mode={orchestrator.sim_mode}, worker_cwd={WORKER_CWD})",
        file=sys.stderr,
        flush=True,
    )

    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        orchestrator.cleanup_all_workers()
        server.server_close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
