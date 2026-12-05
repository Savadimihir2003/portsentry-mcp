"""NexusAPI configurable target worker for the portsentry-mcp demo showcase.

Supports five operational modes:
- ``v1-ghost``: Binds host:port and returns HTTP 503 degraded telemetry.
- ``v2-healthy``: Binds host:port and returns HTTP 200 healthy telemetry.
- ``reloader-tree``: Parent supervisor spawning a ``reloader-child`` in the
  same ``cwd`` and respawning it automatically if only the child dies.
- ``reloader-child``: Child HTTP listener returning HTTP 503 degraded telemetry.
- ``stateful-service``: Simulated stateful datastore (e.g. ``redis-server``)
  keeping ``--simulate-service <name>`` in ``sys.argv`` for Invariant B.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

START_MONO = time.monotonic()


class NexusHTTPServer(ThreadingHTTPServer):
    """Windows HTTP server with SO_EXCLUSIVEADDRUSE dual-bind prevention and IPv6 isolation."""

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
        if self.address_family == socket.AF_INET6 and hasattr(socket, "IPV6_V6ONLY"):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


def _make_handler(
    mode: str,
    simulate_service: str | None,
    parent_pid: int | None,
) -> type[BaseHTTPRequestHandler]:
    """Build a request handler bound to the worker's operational mode."""

    class NexusRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Keep stdout clean for the single-line READY handshake.
            return

        def _write_json(self, status_code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:  # noqa: N802
            t0 = time.perf_counter()
            uptime_s = round(time.monotonic() - START_MONO, 3)

            if self.path not in ("/", "/health", "/status"):
                self._write_json(
                    404,
                    {
                        "service": "NexusAPI",
                        "error": f"Unknown path: {self.path}",
                        "mode": mode,
                    },
                )
                return

            if mode == "v2-healthy":
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                self._write_json(
                    200,
                    {
                        "service": "NexusAPI",
                        "status": "healthy",
                        "version": "2.0.0",
                        "mode": mode,
                        "pid": os.getpid(),
                        "ppid": os.getppid(),
                        "uptime_s": uptime_s,
                        "latency_ms": latency_ms,
                    },
                )
                return

            if mode == "stateful-service":
                svc = simulate_service or "redis-server"
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                self._write_json(
                    200,
                    {
                        "service": "NexusDataStore",
                        "status": "healthy",
                        "simulated_service": svc,
                        "mode": mode,
                        "pid": os.getpid(),
                        "ppid": os.getppid(),
                        "uptime_s": uptime_s,
                        "latency_ms": latency_ms,
                    },
                )
                return

            if mode == "reloader-child":
                latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                self._write_json(
                    503,
                    {
                        "service": "NexusAPI",
                        "status": "degraded",
                        "version": "1.0.0-reloader",
                        "mode": mode,
                        "pid": os.getpid(),
                        "ppid": os.getppid(),
                        "parent_pid": parent_pid or os.getppid(),
                        "uptime_s": uptime_s,
                        "latency_ms": latency_ms,
                        "error": "Reloader child worker managed by parent supervisor",
                    },
                )
                return

            # Default / v1-ghost
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
            self._write_json(
                503,
                {
                    "service": "NexusAPI",
                    "status": "degraded",
                    "version": "1.0.0-ghost",
                    "mode": mode,
                    "pid": os.getpid(),
                    "ppid": os.getppid(),
                    "uptime_s": uptime_s,
                    "latency_ms": latency_ms,
                    "error": "Orphaned v1-ghost worker holding port",
                },
            )

    return NexusRequestHandler


def _emit_ready(payload: dict[str, Any]) -> None:
    print(f"READY {json.dumps(payload)}", file=sys.stdout, flush=True)


def _emit_bind_error(exc: OSError, mode: str, host: str, port: int) -> None:
    err_payload = {
        "error": str(exc),
        "errno": exc.errno,
        "winerror": getattr(exc, "winerror", None),
        "mode": mode,
        "host": host,
        "port": port,
    }
    print(json.dumps(err_payload), file=sys.stderr, flush=True)


def _worker_python_exe() -> str:
    """Return the direct Python interpreter on Windows to avoid .venv shim processes."""
    if os.name == "nt":
        base_exe = getattr(sys, "_base_executable", None)
        if base_exe and Path(base_exe).is_file():
            return base_exe
    return sys.executable


def _spawn_reloader_child(host: str, port: int) -> tuple[subprocess.Popen[str], int | None]:
    """Spawn a reloader-child worker in the exact same cwd and await READY."""
    cmd = [
        _worker_python_exe(),
        str(Path(__file__).resolve()),
        "--mode",
        "reloader-child",
        "--host",
        host,
        "--port",
        str(port),
        "--parent-pid",
        str(os.getpid()),
    ]
    child = subprocess.Popen(
        cmd,
        cwd=os.getcwd(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    deadline = time.monotonic() + 3.0
    child_pid: int | None = child.pid
    while time.monotonic() < deadline:
        if child.poll() is not None:
            stderr_text = (child.stderr.read() if child.stderr else "").strip()
            raise OSError(stderr_text or f"reloader-child exited with code {child.returncode}")
        if child.stdout is not None:
            line = child.stdout.readline()
            if line:
                stripped = line.strip()
                if stripped.startswith("READY "):
                    try:
                        info = json.loads(stripped[6:])
                        child_pid = int(info.get("pid", child.pid))
                    except (ValueError, TypeError):
                        child_pid = child.pid
                    return child, child_pid
        time.sleep(0.02)

    return child, child_pid


def _terminate_child(child: subprocess.Popen[str] | None) -> None:
    if child is None or child.poll() is not None:
        return
    try:
        child.terminate()
        child.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        try:
            child.kill()
            child.wait(timeout=1.0)
        except OSError:
            pass
    except OSError:
        pass


def _run_reloader_tree(host: str, port: int) -> int:
    """Run parent supervisor mode that respawns reloader-child on unexpected exit."""
    stopping = threading.Event()
    current_child: subprocess.Popen[str] | None = None

    def _handle_stop(signum: int, frame: Any) -> None:
        stopping.set()

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    try:
        current_child, child_pid = _spawn_reloader_child(host, port)
    except OSError as exc:
        _terminate_child(current_child)
        _emit_bind_error(exc, "reloader-tree", host, port)
        return 1

    _emit_ready(
        {
            "pid": os.getpid(),
            "ppid": os.getppid(),
            "child_pid": child_pid,
            "mode": "reloader-tree",
            "host": host,
            "port": port,
            "cwd": os.getcwd(),
        }
    )

    try:
        while not stopping.is_set():
            if current_child is not None and current_child.poll() is not None and not stopping.is_set():
                # Brief retry window while OS finishes releasing the closed socket.
                respawned = False
                for _ in range(8):
                    if stopping.is_set():
                        break
                    try:
                        current_child, new_child_pid = _spawn_reloader_child(host, port)
                        print(
                            json.dumps(
                                {
                                    "event": "respawn",
                                    "supervisor_pid": os.getpid(),
                                    "child_pid": new_child_pid,
                                    "port": port,
                                }
                            ),
                            file=sys.stderr,
                            flush=True,
                        )
                        respawned = True
                        break
                    except OSError:
                        time.sleep(0.1)
                if not respawned and not stopping.is_set():
                    time.sleep(0.2)
            stopping.wait(0.15)
    finally:
        _terminate_child(current_child)

    return 0


def _run_http_worker(
    mode: str,
    host: str,
    port: int,
    simulate_service: str | None,
    parent_pid: int | None,
) -> int:
    handler_cls = _make_handler(mode=mode, simulate_service=simulate_service, parent_pid=parent_pid)
    try:
        server = NexusHTTPServer((host, port), handler_cls)
    except OSError as exc:
        _emit_bind_error(exc, mode, host, port)
        return 1

    stopping = threading.Event()

    def _handle_stop(signum: int, frame: Any) -> None:
        stopping.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _handle_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _handle_stop)

    ready_payload: dict[str, Any] = {
        "pid": os.getpid(),
        "ppid": os.getppid(),
        "mode": mode,
        "host": host,
        "port": server.server_address[1],
        "family": "IPv6" if ":" in host else "IPv4",
        "cwd": os.getcwd(),
    }
    if simulate_service:
        ready_payload["simulate_service"] = simulate_service
    if parent_pid is not None:
        ready_payload["parent_pid"] = parent_pid

    _emit_ready(ready_payload)

    try:
        server.serve_forever(poll_interval=0.2)
    finally:
        server.server_close()

    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="NexusAPI target worker for portsentry-mcp demo.")
    parser.add_argument(
        "--mode",
        choices=["v1-ghost", "v2-healthy", "reloader-tree", "reloader-child", "stateful-service"],
        default="v2-healthy",
        help="Worker operational mode.",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Host interface to bind (e.g. 127.0.0.1, ::1, 0.0.0.0, ::).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=5050,
        help="TCP port to bind.",
    )
    parser.add_argument(
        "--simulate-service",
        default=None,
        help="Optional stateful service name kept in cmdline (e.g. redis-server).",
    )
    parser.add_argument(
        "--parent-pid",
        type=int,
        default=None,
        help="Parent supervisor PID when running in reloader-child mode.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.mode == "reloader-tree":
        return _run_reloader_tree(host=args.host, port=args.port)
    return _run_http_worker(
        mode=args.mode,
        host=args.host,
        port=args.port,
        simulate_service=args.simulate_service,
        parent_pid=args.parent_pid,
    )


if __name__ == "__main__":
    raise SystemExit(main())
