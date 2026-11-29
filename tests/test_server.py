"""Integration-style tests for the FastMCP tool layer in portsentry_mcp.server."""

from __future__ import annotations

import sys

import psutil
import pytest

from portsentry_mcp import server
from portsentry_mcp.docker_inspector import ContainerInfo
from portsentry_mcp.os_inspector import SocketEntry


def _docker_proxy_entry(port: int = 5050) -> SocketEntry:
    return SocketEntry(
        ip="0.0.0.0",
        port=port,
        family="IPv4",
        status="LISTEN",
        pid=4242,
        process_name="docker-proxy",
        cmdline=["docker-proxy", "-host-port", str(port)],
        cwd=None,
        ram_mb=12.0,
        create_time=1700000000.0,
        classification="DOCKER_CONTAINER",
        is_docker_proxy=True,
        parent_pid=None,
        parent_name=None,
        parent_cwd=None,
    )


def _container() -> ContainerInfo:
    return ContainerInfo(
        id_short="abc123def456",
        name="nexus-api",
        image="nexus/api:2.0",
        status="running",
        exit_code=None,
        restart_policy="always",
        host_ports=["0.0.0.0:5050->5050/tcp"],
    )


def test_free_port_safely_routes_docker_proxy_to_container_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A docker-proxy listener must be stopped via the Docker API, not raw SIGTERM."""
    monkeypatch.setattr(server, "find_port_entries", lambda port: [_docker_proxy_entry(port)])
    monkeypatch.setattr(server, "find_containers_by_port", lambda port: ([_container()], None))
    stopped: list[str] = []

    def fake_stop(container_id: str) -> dict[str, object]:
        stopped.append(container_id)
        return {
            "success": True,
            "container": _container(),
            "id_short": container_id,
            "name": "nexus-api",
            "image": "nexus/api:2.0",
            "previous_status": "running",
            "restart_policy": "always",
            "restart_warning": "Invariant E Warning: container will restart automatically.",
            "message": "Stopped.",
            "error": None,
        }

    monkeypatch.setattr(server, "stop_container_safely", fake_stop)

    output = server.free_port_safely(5050)

    assert stopped == ["abc123def456"]
    assert "Stopped Docker container" in output
    assert "Invariant E Warning" in output
    assert "BLOCKED" not in output


def _plain_entry(port: int, pid: int, name: str, status: str) -> SocketEntry:
    return SocketEntry(
        ip="127.0.0.1",
        port=port,
        family="IPv4",
        status=status,
        pid=pid,
        process_name=name,
        cmdline=[name, "app.py"],
        cwd=None,
        ram_mb=10.0,
        create_time=1700000000.0,
        classification="SAFE_DEV_PROCESS",
        is_docker_proxy=False,
        parent_pid=None,
        parent_name=None,
        parent_cwd=None,
    )


def test_free_port_safely_skips_udp_when_tcp_conflict_exists(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A UDP process on the same numeric port must not be killed for a TCP conflict."""
    tcp_entry = _plain_entry(5050, 1234, "python.exe", "LISTEN")
    udp_entry = _plain_entry(5050, 9999, "unrelated-udp", "UDP")
    monkeypatch.setattr(server, "find_port_entries", lambda port: [tcp_entry, udp_entry])

    def fake_resolve(pid: int, create_time: float | None) -> tuple[object, list[object]]:
        raise psutil.NoSuchProcess(pid)

    monkeypatch.setattr(server, "resolve_reloader_root", fake_resolve)

    signalled: list[int] = []

    def fake_terminate(
        targets: list[tuple[int, float | None]],
        force: bool = False,
    ) -> dict[str, list[int]]:
        pids = [pid for pid, _ in targets]
        signalled.extend(pids)
        return {
            "terminated": pids,
            "killed": [],
            "already_exited": [],
            "ignored_zombies": [],
            "skipped_pid_reused": [],
            "skipped_protected": [],
            "access_denied": [],
        }

    monkeypatch.setattr(server, "terminate_process_tree", fake_terminate)

    output = server.free_port_safely(5050)

    assert signalled == [1234]
    assert "Skipping 1 UDP socket" in output
    assert "unrelated-udp" not in output


def test_main_runs_stdio_without_reassigning_stdout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """main() must leave sys.stdout intact for the MCP JSON-RPC framing."""
    calls: dict[str, object] = {}
    monkeypatch.setattr(server.mcp, "run", lambda **kwargs: calls.update(kwargs))
    original_stdout = sys.stdout

    server.main()

    assert calls == {"transport": "stdio"}
    assert sys.stdout is original_stdout
