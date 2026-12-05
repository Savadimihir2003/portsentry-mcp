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


def _plain_entry(
    port: int,
    pid: int,
    name: str,
    status: str,
    classification: str = "SAFE_DEV_PROCESS",
    cmdline: list[str] | None = None,
) -> SocketEntry:
    return SocketEntry(
        ip="127.0.0.1",
        port=port,
        family="IPv4",
        status=status,
        pid=pid,
        process_name=name,
        cmdline=list(cmdline) if cmdline is not None else [name, "app.py"],
        cwd=None,
        ram_mb=10.0,
        create_time=1700000000.0,
        classification=classification,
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


def test_free_port_safely_blocks_unknown_binary_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Unknown/custom binaries must be blocked unless explicitly opted in."""
    monkeypatch.delenv("PORTSENTRY_CONFIRM_CUSTOM_SERVICE", raising=False)
    entry = _plain_entry(
        5050,
        2345,
        "custom-worker.exe",
        "LISTEN",
        classification="CUSTOM_SERVICE",
    )
    monkeypatch.setattr(server, "find_port_entries", lambda port: [entry])

    terminated_calls: list[object] = []
    monkeypatch.setattr(
        server,
        "terminate_process_tree",
        lambda *args, **kwargs: terminated_calls.append((args, kwargs)),
    )

    output = server.free_port_safely(5050)

    assert terminated_calls == []
    assert "BLOCKED" in output
    assert "confirm_custom_service=True" in output
    assert "PORTSENTRY_CONFIRM_CUSTOM_SERVICE" in output


def test_free_port_safely_allows_unknown_binary_with_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """confirm_custom_service=True allows terminating an unknown/custom binary."""
    monkeypatch.delenv("PORTSENTRY_CONFIRM_CUSTOM_SERVICE", raising=False)
    entry = _plain_entry(
        5050,
        2345,
        "custom-worker.exe",
        "LISTEN",
        classification="CUSTOM_SERVICE",
    )
    monkeypatch.setattr(server, "find_port_entries", lambda port: [entry])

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

    output = server.free_port_safely(5050, confirm_custom_service=True)

    assert signalled == [2345]
    assert "Port 5050 cleared" in output
    assert "BLOCKED" not in output


def test_free_port_safely_allows_unknown_binary_with_env_var(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1 allows terminating an unknown/custom binary."""
    monkeypatch.setenv("PORTSENTRY_CONFIRM_CUSTOM_SERVICE", "1")
    entry = _plain_entry(
        5050,
        2345,
        "custom-worker.exe",
        "LISTEN",
        classification="CUSTOM_SERVICE",
    )
    monkeypatch.setattr(server, "find_port_entries", lambda port: [entry])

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

    assert signalled == [2345]
    assert "Port 5050 cleared" in output
    assert "BLOCKED" not in output


def test_free_port_safely_invariants_a_and_b_override_custom_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invariants A and B remain blocked even when both custom opt-ins are active."""
    monkeypatch.setenv("PORTSENTRY_CONFIRM_CUSTOM_SERVICE", "1")

    signalled: list[int] = []
    monkeypatch.setattr(
        server,
        "terminate_process_tree",
        lambda targets, force=False: signalled.extend(p for p, _ in targets) or {},
    )

    # Invariant A: protected binary
    protected_entry = _plain_entry(
        5050,
        5555,
        "Code.exe",
        "LISTEN",
        classification="SYSTEM_PROTECTED",
    )
    monkeypatch.setattr(server, "find_port_entries", lambda port: [protected_entry])
    out_a = server.free_port_safely(5050, confirm_custom_service=True)
    assert "BLOCKED" in out_a
    assert signalled == []

    # Invariant B: stateful binary and --simulate-service
    for name, cmdline in [
        ("postgres.exe", ["postgres.exe"]),
        ("python.exe", ["python.exe", "worker_app.py", "--simulate-service", "redis-server"]),
    ]:
        stateful_entry = _plain_entry(
            5432,
            6666,
            name,
            "LISTEN",
            classification="STATEFUL_DATA_SERVICE",
            cmdline=cmdline,
        )
        monkeypatch.setattr(server, "find_port_entries", lambda port, e=stateful_entry: [e])
        out_b = server.free_port_safely(5432, confirm_custom_service=True)
        assert "BLOCKED" in out_b
        assert "confirm_data_service=True" in out_b
        assert signalled == []


def test_inspect_port_unknown_binary_guidance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """inspect_port must emit CUSTOM_SERVICE guidance rather than SYSTEM_PROTECTED."""
    entry = _plain_entry(
        5050,
        2345,
        "custom-worker.exe",
        "LISTEN",
        classification="CUSTOM_SERVICE",
    )
    monkeypatch.setattr(server, "find_port_entries", lambda port: [entry])

    output = server.inspect_port(5050)

    assert "CUSTOM_SERVICE" in output
    assert "confirm_custom_service=True" in output
    assert "PORTSENTRY_CONFIRM_CUSTOM_SERVICE" in output
    assert "protected system/IDE process" not in output


def test_public_mcp_tool_count_at_most_five() -> None:
    """Public MCP tool surface stays at most 5 tools and exposes confirm_custom_service."""
    tools = server.mcp._tool_manager.list_tools()
    names = {t.name for t in tools}

    assert len(tools) <= 5
    assert names == {
        "inspect_port",
        "scan_dev_ports",
        "list_zombie_containers",
        "free_port_safely",
        "cleanup_zombie_containers",
    }

    free_tool = next(t for t in tools if t.name == "free_port_safely")
    assert "confirm_custom_service" in free_tool.parameters.get("properties", {})


def test_server_tools_emit_zero_stdout(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """All 5 MCP tools must emit zero output to stdout."""
    monkeypatch.setattr(server, "find_port_entries", lambda port: [])
    monkeypatch.setattr(server, "find_containers_by_port", lambda port: ([], None))
    monkeypatch.setattr(server, "scan_listening_ports", lambda start, end: [])
    monkeypatch.setattr(
        "portsentry_mcp.docker_inspector.list_all_bound_ports",
        lambda: ({}, None),
    )
    monkeypatch.setattr(server, "list_zombie_containers_info", lambda: ([], None))
    monkeypatch.setattr(
        server,
        "cleanup_zombies",
        lambda dry_run=True: {
            "available": True,
            "candidates": [],
            "removed": [],
            "skipped": [],
            "message": "Dry run.",
        },
    )

    server.inspect_port(5050)
    server.scan_dev_ports(5050, 5055)
    server.list_zombie_containers()
    server.free_port_safely(5050)
    server.cleanup_zombie_containers(dry_run=True)

    captured = capsys.readouterr()
    assert captured.out == ""
