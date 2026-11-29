"""Unit tests for portsentry_mcp.os_inspector (sockets, fallback, reloader trees, escalation)."""

from __future__ import annotations

from collections import namedtuple
import os
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock

import psutil
import pytest

from portsentry_mcp import os_inspector
from portsentry_mcp.guardrails import SafetyClassification

_sconn = namedtuple("sconn", ["fd", "family", "type", "laddr", "raddr", "status", "pid"])
_pconn = namedtuple("pconn", ["fd", "family", "type", "laddr", "raddr", "status"])
_addr = namedtuple("addr", ["ip", "port"])
_mem = namedtuple("pmem", ["rss"])
_REAL_PROCESS_CLS = psutil.Process


def _make_mock_process(
    pid: int,
    name: str = "python.exe",
    cmdline: list[str] | None = None,
    cwd: str | None = r"C:\projects\nexus",
    rss_bytes: int = 48 * 1024 * 1024,
    create_time: float = 1700000000.0,
    status: str = "running",
    parent: object | None = None,
    children: list[object] | None = None,
    pconns: list[object] | None = None,
) -> MagicMock:
    proc = MagicMock(spec=_REAL_PROCESS_CLS)
    proc.pid = pid
    proc.name.return_value = name
    proc.cmdline.return_value = cmdline if cmdline is not None else [name, "app.py"]
    proc.cwd.return_value = cwd
    proc.memory_info.return_value = _mem(rss=rss_bytes)
    proc.create_time.return_value = create_time
    proc.status.return_value = status
    proc.parent.return_value = parent
    proc.children.return_value = children if children is not None else []
    proc.net_connections.return_value = pconns if pconns is not None else []
    return proc


class TestValidatePort:
    @pytest.mark.parametrize("port", [1, 80, 5050, 65535])
    def test_valid_ports(self, port: int) -> None:
        os_inspector.validate_port(port)

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, 99999, True, False, "5050", None, 80.5])
    def test_invalid_ports_raise_value_error(self, bad_port: object) -> None:
        with pytest.raises(ValueError):
            os_inspector.validate_port(bad_port)  # type: ignore[arg-type]


class TestFindPortEntriesAndFallbacks:
    @pytest.mark.parametrize("exc_cls", [psutil.AccessDenied, RuntimeError])
    def test_fallback_to_process_iter_on_access_denied_or_runtime_error(
        self,
        monkeypatch: pytest.MonkeyPatch,
        exc_cls: type[Exception],
    ) -> None:
        monkeypatch.setattr(
            psutil,
            "net_connections",
            MagicMock(side_effect=exc_cls("GetExtendedTcpTable failed")),
        )

        # 6-field pconn (has NO .pid attribute)
        good_conn = _pconn(
            fd=10,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=_addr("127.0.0.1", 5050),
            raddr=(),
            status=psutil.CONN_LISTEN,
        )
        other_conn = _pconn(
            fd=11,
            family=socket.AF_INET,
            type=socket.SOCK_STREAM,
            laddr=_addr("127.0.0.1", 9000),
            raddr=(),
            status=psutil.CONN_LISTEN,
        )

        good_proc = _make_mock_process(
            pid=45050,
            name="python.exe",
            cmdline=["python.exe", "worker_app.py", "--port", "5050"],
            cwd=r"C:\work\app",
            pconns=[good_conn, other_conn],
        )
        denied_proc = MagicMock(spec=psutil.Process)
        denied_proc.pid = 45051
        denied_proc.net_connections.side_effect = psutil.AccessDenied(45051)

        zombie_proc = MagicMock(spec=psutil.Process)
        zombie_proc.pid = 45052
        zombie_proc.net_connections.side_effect = psutil.ZombieProcess(45052)

        gone_proc = MagicMock(spec=psutil.Process)
        gone_proc.pid = 45053
        gone_proc.net_connections.side_effect = psutil.NoSuchProcess(45053)

        monkeypatch.setattr(
            psutil,
            "process_iter",
            MagicMock(return_value=[denied_proc, zombie_proc, gone_proc, good_proc]),
        )
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=good_proc))

        entries = os_inspector.find_port_entries(5050)
        assert len(entries) == 1
        entry = entries[0]
        assert entry.ip == "127.0.0.1"
        assert entry.port == 5050
        assert entry.family == "IPv4"
        assert entry.status == "LISTEN"
        assert entry.pid == 45050
        assert entry.process_name == "python.exe"
        assert entry.ram_mb == 48.0
        assert entry.classification == SafetyClassification.SAFE_DEV_PROCESS.value

    def test_cooldown_sockets_never_call_process_with_none(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(-1, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 5050), _addr("127.0.0.1", 51234), psutil.CONN_TIME_WAIT, None),
            _sconn(-1, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 5050), (), psutil.CONN_FIN_WAIT1, None),
            _sconn(-1, socket.AF_INET6, socket.SOCK_STREAM, _addr("::1", 5050), (), psutil.CONN_FIN_WAIT2, None),
            # Empty laddr tuple must be ignored cleanly
            _sconn(-1, socket.AF_INET, socket.SOCK_STREAM, (), (), psutil.CONN_LISTEN, 99999),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))

        process_ctor = MagicMock(side_effect=AssertionError("Process(None) must never be called"))
        monkeypatch.setattr(psutil, "Process", process_ctor)

        entries = os_inspector.find_port_entries(5050)
        assert len(entries) == 3
        assert {e.status for e in entries} == {"TIME_WAIT", "FIN_WAIT1", "FIN_WAIT2"}
        assert all(e.pid is None for e in entries)
        assert all(e.process_name is None for e in entries)
        assert all(e.classification == "SYSTEM_PROTECTED" for e in entries)
        process_ctor.assert_not_called()

    def test_protected_pids_0_1_4_never_query_process_metadata(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(4, socket.AF_INET, socket.SOCK_STREAM, _addr("0.0.0.0", 445), (), psutil.CONN_LISTEN, 4),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))
        process_ctor = MagicMock(side_effect=AssertionError("Process(4) metadata must not be queried"))
        monkeypatch.setattr(psutil, "Process", process_ctor)

        entries = os_inspector.find_port_entries(445)
        assert len(entries) == 1
        assert entries[0].pid == 4
        assert entries[0].process_name == "System"
        assert entries[0].classification == "SYSTEM_PROTECTED"
        process_ctor.assert_not_called()

    def test_dual_stack_ipv4_and_ipv6_shadow_conflict_returns_all_entries(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(20, socket.AF_INET6, socket.SOCK_STREAM, _addr("::1", 5052), (), psutil.CONN_LISTEN, 51001),
            _sconn(21, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 5052), (), psutil.CONN_LISTEN, 51002),
            # ESTABLISHED on same port should not be returned by find_port_entries
            _sconn(22, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 5052), _addr("127.0.0.1", 60000), psutil.CONN_ESTABLISHED, 51002),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))

        proc_v6 = _make_mock_process(51001, name="node.exe", cmdline=["node.exe", "shadow.js"])
        proc_v4 = _make_mock_process(51002, name="python.exe", cmdline=["python.exe", "api.py"])
        monkeypatch.setattr(
            psutil,
            "Process",
            MagicMock(side_effect=lambda pid: proc_v6 if pid == 51001 else proc_v4),
        )

        entries = os_inspector.find_port_entries(5052)
        assert len(entries) == 2
        assert {(e.family, e.ip, e.pid) for e in entries} == {
            ("IPv6", "::1", 51001),
            ("IPv4", "127.0.0.1", 51002),
        }

    def test_udp_bound_socket_is_detected(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(
                40,
                socket.AF_INET,
                socket.SOCK_DGRAM,
                _addr("127.0.0.1", 5050),
                (),
                psutil.CONN_NONE,
                53000,
            ),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))
        udp_proc = _make_mock_process(
            53000,
            name="python.exe",
            cmdline=["python.exe", "dns_server.py"],
        )
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=udp_proc))

        entries = os_inspector.find_port_entries(5050)
        assert len(entries) == 1
        assert entries[0].status == "UDP"
        assert entries[0].pid == 53000
        assert entries[0].classification == "SAFE_DEV_PROCESS"

    def test_docker_proxy_flagged_on_socket_entry(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(30, socket.AF_INET, socket.SOCK_STREAM, _addr("0.0.0.0", 8080), (), psutil.CONN_LISTEN, 52000),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))
        proxy_proc = _make_mock_process(
            52000,
            name="com.docker.backend.exe",
            cmdline=[r"C:\Program Files\Docker\com.docker.backend.exe"],
        )
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=proxy_proc))

        entries = os_inspector.find_port_entries(8080)
        assert len(entries) == 1
        assert entries[0].is_docker_proxy is True
        assert entries[0].classification == "DOCKER_CONTAINER"


class TestScanListeningPorts:
    def test_scan_filters_by_range_and_listen_only(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        conns = [
            _sconn(1, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 2999), (), psutil.CONN_LISTEN, 60001),
            _sconn(2, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 3000), (), psutil.CONN_LISTEN, 60001),
            _sconn(3, socket.AF_INET6, socket.SOCK_STREAM, _addr("::", 5050), (), psutil.CONN_LISTEN, 60002),
            _sconn(4, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 5051), (), psutil.CONN_TIME_WAIT, None),
            _sconn(5, socket.AF_INET, socket.SOCK_STREAM, _addr("127.0.0.1", 10000), (), psutil.CONN_LISTEN, 60001),
        ]
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=conns))
        proc = _make_mock_process(60001, name="node.exe")
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=proc))

        entries = os_inspector.scan_listening_ports(3000, 9999)
        assert [(e.port, e.family) for e in entries] == [
            (3000, "IPv4"),
            (5050, "IPv6"),
        ]

    def test_scan_rejects_inverted_range(self) -> None:
        with pytest.raises(ValueError, match="start_port"):
            os_inspector.scan_listening_ports(8000, 3000)


class TestResolveReloaderRoot:
    def test_walks_up_reloader_chain_in_same_cwd_and_collects_children(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        shell_parent = _make_mock_process(
            pid=70000,
            name="powershell.exe",
            cwd=r"C:\projects\nexus",
            parent=None,
        )
        supervisor = _make_mock_process(
            pid=70001,
            name="uvicorn",
            cmdline=["uvicorn", "main:app", "--reload"],
            cwd=r"C:\projects\nexus",
            create_time=100.0,
            parent=shell_parent,
        )
        worker = _make_mock_process(
            pid=70002,
            name="python.exe",
            cmdline=["python.exe", "-c", "worker"],
            cwd=r"c:\projects\nexus",  # case difference on Windows normcase
            create_time=101.0,
            parent=supervisor,
        )
        zombie_child = _make_mock_process(
            pid=70003,
            name="python.exe",
            status=psutil.STATUS_ZOMBIE,
        )
        supervisor.children.return_value = [worker, zombie_child]
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=worker))

        root, targets = os_inspector.resolve_reloader_root(70002, 101.0)
        assert root.pid == 70001
        assert [p.pid for p in targets] == [70001, 70002]

    def test_stops_climbing_when_cwd_differs_or_parent_is_protected(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ide_parent = _make_mock_process(
            pid=71000,
            name="Code.exe",
            cwd=r"C:\projects\nexus",
        )
        different_cwd_python = _make_mock_process(
            pid=71001,
            name="python.exe",
            cwd=r"C:\other\dir",
            parent=ide_parent,
        )
        child = _make_mock_process(
            pid=71002,
            name="python.exe",
            cwd=r"C:\projects\nexus",
            create_time=200.0,
            parent=different_cwd_python,
        )
        child.children.return_value = []
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=child))

        root, targets = os_inspector.resolve_reloader_root(71002, 200.0)
        assert root.pid == 71002
        assert [p.pid for p in targets] == [71002]

        # Also verify stopping cleanly before os.getppid() even if same cwd and python name
        os_parent = _make_mock_process(
            pid=os.getppid(),
            name="python.exe",
            cwd=r"C:\projects\nexus",
        )
        child.parent.return_value = os_parent
        root2, targets2 = os_inspector.resolve_reloader_root(71002, 200.0)
        assert root2.pid == 71002
        assert [p.pid for p in targets2] == [71002]

    def test_pid_reuse_raises_no_such_process(self, monkeypatch: pytest.MonkeyPatch) -> None:
        reused = _make_mock_process(pid=72000, name="python.exe", create_time=999.0)
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=reused))

        with pytest.raises(psutil.NoSuchProcess):
            os_inspector.resolve_reloader_root(72000, 100.0)


class TestTerminateProcessTree:
    def test_graceful_terminate_without_escalation(self, monkeypatch: pytest.MonkeyPatch) -> None:
        proc = _make_mock_process(pid=80001, name="python.exe", create_time=500.0)
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=proc))
        wait_mock = MagicMock(return_value=([proc], []))
        monkeypatch.setattr(psutil, "wait_procs", wait_mock)

        res = os_inspector.terminate_process_tree([(80001, 500.0)], force=False)
        proc.terminate.assert_called_once()
        proc.kill.assert_not_called()
        wait_mock.assert_called_once_with([proc], timeout=3.0)
        assert res["terminated"] == [80001]
        assert res["killed"] == []

    def test_timeout_escalates_to_kill(self, monkeypatch: pytest.MonkeyPatch) -> None:
        proc = _make_mock_process(pid=80002, name="node.exe", create_time=501.0)
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=proc))
        wait_mock = MagicMock(side_effect=[([], [proc]), ([proc], [])])
        monkeypatch.setattr(psutil, "wait_procs", wait_mock)

        res = os_inspector.terminate_process_tree([(80002, 501.0)], force=False)
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()
        assert wait_mock.call_args_list[0].kwargs["timeout"] == 3.0
        assert res["terminated"] == []
        assert res["killed"] == [80002]

    def test_force_true_kills_immediately(self, monkeypatch: pytest.MonkeyPatch) -> None:
        proc = _make_mock_process(pid=80003, name="node.exe", create_time=502.0)
        monkeypatch.setattr(psutil, "Process", MagicMock(return_value=proc))
        monkeypatch.setattr(psutil, "wait_procs", MagicMock(return_value=([proc], [])))

        res = os_inspector.terminate_process_tree([(80003, 502.0)], force=True)
        proc.terminate.assert_not_called()
        proc.kill.assert_called_once()
        assert res["killed"] == [80003]

    def test_pid_reuse_zombie_and_protected_guards(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        reused_proc = _make_mock_process(pid=81001, name="python.exe", create_time=999.0)
        zombie_status_proc = _make_mock_process(
            pid=81002,
            name="python.exe",
            create_time=100.0,
            status=psutil.STATUS_ZOMBIE,
        )
        ide_proc = _make_mock_process(pid=81003, name="Code.exe", create_time=100.0)

        def proc_factory(pid: int) -> MagicMock:
            if pid == 81001:
                return reused_proc
            if pid == 81002:
                return zombie_status_proc
            if pid == 81003:
                return ide_proc
            if pid == 81004:
                raise psutil.ZombieProcess(81004)
            if pid == 81005:
                raise psutil.NoSuchProcess(81005)
            raise psutil.AccessDenied(pid)

        monkeypatch.setattr(psutil, "Process", MagicMock(side_effect=proc_factory))

        res = os_inspector.terminate_process_tree(
            [
                (0, None),
                (1, None),
                (4, None),
                (os.getpid(), None),
                (os.getppid(), None),
                (81001, 100.0),
                (81002, 100.0),
                (81003, 100.0),
                (81004, None),
                (81005, None),
                (81006, None),
            ],
            force=False,
        )

        assert set(res["skipped_protected"]) == {0, 1, 4, os.getpid(), os.getppid(), 81003}
        assert res["skipped_pid_reused"] == [81001]
        assert res["ignored_zombies"] == [81002, 81004]
        assert res["already_exited"] == [81005]
        assert res["access_denied"] == [81006]

        reused_proc.terminate.assert_not_called()
        zombie_status_proc.terminate.assert_not_called()
        ide_proc.terminate.assert_not_called()

    def test_zero_stdout_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        monkeypatch.setattr(psutil, "net_connections", MagicMock(return_value=[]))
        os_inspector.find_port_entries(5050)
        os_inspector.scan_listening_ports(3000, 9999)
        os_inspector.terminate_process_tree([(1, None)])
        captured = capsys.readouterr()
        assert captured.out == ""
