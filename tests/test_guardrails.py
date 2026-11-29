"""Unit tests for portsentry_mcp.guardrails (Invariants A, B, C & Docker proxies)."""

from __future__ import annotations

import os

import pytest

from portsentry_mcp.guardrails import (
    SafetyClassification,
    check_termination_allowed,
    classify_process,
    is_dev_supervisor,
    is_docker_proxy_binary,
)


class TestSafetyClassificationEnum:
    def test_str_representation_and_equality(self) -> None:
        assert str(SafetyClassification.SAFE_DEV_PROCESS) == "SAFE_DEV_PROCESS"
        assert SafetyClassification.SAFE_DEV_PROCESS == "SAFE_DEV_PROCESS"
        assert str(SafetyClassification.STATEFUL_DATA_SERVICE) == "STATEFUL_DATA_SERVICE"
        assert str(SafetyClassification.DOCKER_CONTAINER) == "DOCKER_CONTAINER"
        assert str(SafetyClassification.SYSTEM_PROTECTED) == "SYSTEM_PROTECTED"


class TestInvariantAProtectedPidsAndBinaries:
    @pytest.mark.parametrize("pid", [0, 1, 4, os.getpid(), os.getppid()])
    def test_hard_blocked_pids(self, pid: int) -> None:
        assert classify_process(pid, "python") == SafetyClassification.SYSTEM_PROTECTED

        decision = check_termination_allowed(pid, "python")
        assert decision.allowed is False
        assert decision.requires_confirmation is False
        assert decision.classification == SafetyClassification.SYSTEM_PROTECTED
        assert decision.reason
        assert decision.guidance

    def test_custom_self_and_parent_pids_are_hard_blocked(self) -> None:
        self_decision = check_termination_allowed(
            4242,
            "node",
            self_pid=4242,
            parent_pid=9999,
        )
        assert self_decision.allowed is False
        assert self_decision.classification == SafetyClassification.SYSTEM_PROTECTED
        assert "self" in self_decision.reason.lower()

        parent_decision = check_termination_allowed(
            9999,
            "node",
            self_pid=4242,
            parent_pid=9999,
        )
        assert parent_decision.allowed is False
        assert parent_decision.classification == SafetyClassification.SYSTEM_PROTECTED
        assert "parent" in parent_decision.reason.lower()

    def test_none_pid_is_blocked_as_system_protected(self) -> None:
        assert classify_process(None, "") == SafetyClassification.SYSTEM_PROTECTED
        decision = check_termination_allowed(None, "")  # type: ignore[arg-type]
        assert decision.allowed is False
        assert decision.classification == SafetyClassification.SYSTEM_PROTECTED
        assert decision.requires_confirmation is False

    @pytest.mark.parametrize(
        "binary_name",
        [
            "systemd",
            "init",
            "launchd",
            "System",
            "System Idle Process",
            "svchost",
            "svchost.exe",
            "explorer",
            "explorer.exe",
            "sshd",
            "dockerd",
            "containerd",
            "Code.exe",
            "code",
            "Cursor",
            "Cursor.exe",
            "CODE.EXE",
            "SVCHOST.EXE",
            r"C:\Program Files\Microsoft VS Code\Code.exe",
            "/usr/sbin/sshd",
            "/Applications/Cursor.app/Contents/MacOS/Cursor",
        ],
    )
    def test_protected_binaries_blocked_case_insensitively(self, binary_name: str) -> None:
        assert classify_process(55123, binary_name) == SafetyClassification.SYSTEM_PROTECTED
        assert is_dev_supervisor(binary_name) is False

        decision = check_termination_allowed(
            55123,
            binary_name,
            confirm_data_service=True,
            self_pid=11111,
            parent_pid=22222,
        )
        assert decision.allowed is False
        assert decision.requires_confirmation is False
        assert decision.classification == SafetyClassification.SYSTEM_PROTECTED
        assert decision.reason
        assert decision.guidance


class TestInvariantBStatefulDataServices:
    @pytest.mark.parametrize(
        "service_name",
        [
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
            "REDIS-SERVER.EXE",
            "/usr/local/bin/postgres",
            r"C:\Program Files\PostgreSQL\16\bin\postgres.exe",
        ],
    )
    def test_stateful_services_require_confirmation(self, service_name: str) -> None:
        assert classify_process(31000, service_name) == SafetyClassification.STATEFUL_DATA_SERVICE
        assert is_dev_supervisor(service_name) is False

        blocked = check_termination_allowed(
            31000,
            service_name,
            confirm_data_service=False,
            self_pid=11111,
            parent_pid=22222,
        )
        assert blocked.allowed is False
        assert blocked.requires_confirmation is True
        assert blocked.classification == SafetyClassification.STATEFUL_DATA_SERVICE
        assert "confirm_data_service=True" in blocked.guidance

        confirmed = check_termination_allowed(
            31000,
            service_name,
            confirm_data_service=True,
            self_pid=11111,
            parent_pid=22222,
        )
        assert confirmed.allowed is True
        assert confirmed.requires_confirmation is False
        assert confirmed.classification == SafetyClassification.STATEFUL_DATA_SERVICE

    @pytest.mark.parametrize(
        "cmdline",
        [
            ["python", "worker_app.py", "--simulate-service", "redis-server", "--port", "6380"],
            ["python.exe", "worker_app.py", "--simulate-service=postgres", "--port", "5432"],
            ["node", "db_mock.js", "--simulate-service", "MONGOD.EXE"],
        ],
    )
    def test_simulate_service_flag_triggers_invariant_b(self, cmdline: list[str]) -> None:
        assert (
            classify_process(31001, cmdline[0], cmdline=cmdline)
            == SafetyClassification.STATEFUL_DATA_SERVICE
        )
        assert is_dev_supervisor(cmdline[0], cmdline=cmdline) is False

        blocked = check_termination_allowed(
            31001,
            cmdline[0],
            confirm_data_service=False,
            self_pid=11111,
            parent_pid=22222,
            cmdline=cmdline,
        )
        assert blocked.allowed is False
        assert blocked.requires_confirmation is True
        assert blocked.classification == SafetyClassification.STATEFUL_DATA_SERVICE

        confirmed = check_termination_allowed(
            31001,
            cmdline[0],
            confirm_data_service=True,
            self_pid=11111,
            parent_pid=22222,
            cmdline=cmdline,
        )
        assert confirmed.allowed is True
        assert confirmed.requires_confirmation is False

    def test_non_stateful_simulate_flag_does_not_trigger_gate(self) -> None:
        cmdline = ["python", "worker_app.py", "--simulate-service", "nexus-api"]
        assert classify_process(31002, "python", cmdline=cmdline) == SafetyClassification.SAFE_DEV_PROCESS
        assert is_dev_supervisor("python", cmdline=cmdline) is True


class TestDockerProxyAndDevSupervisors:
    @pytest.mark.parametrize(
        "proxy_name",
        [
            "docker-proxy",
            "com.docker.backend",
            "com.docker.backend.exe",
            "vpnkit",
            "vpnkit.exe",
            r"C:\Program Files\Docker\Docker\resources\com.docker.backend.exe",
        ],
    )
    def test_docker_proxy_blocks_raw_os_kill(self, proxy_name: str) -> None:
        assert is_docker_proxy_binary(proxy_name) is True
        assert is_dev_supervisor(proxy_name) is False
        assert classify_process(32000, proxy_name) == SafetyClassification.DOCKER_CONTAINER

        decision = check_termination_allowed(
            32000,
            proxy_name,
            confirm_data_service=True,
            self_pid=11111,
            parent_pid=22222,
        )
        assert decision.allowed is False
        assert decision.requires_confirmation is False
        assert decision.classification == SafetyClassification.DOCKER_CONTAINER
        assert "stop_container_safely" in decision.guidance

    def test_is_docker_proxy_flag_overrides_generic_binary(self) -> None:
        assert (
            classify_process(32001, "helper", is_docker_proxy=True)
            == SafetyClassification.DOCKER_CONTAINER
        )
        decision = check_termination_allowed(
            32001,
            "helper",
            self_pid=11111,
            parent_pid=22222,
            is_docker_proxy=True,
        )
        assert decision.allowed is False
        assert decision.classification == SafetyClassification.DOCKER_CONTAINER

    @pytest.mark.parametrize(
        "supervisor",
        [
            "uvicorn",
            "gunicorn",
            "nodemon",
            "vite",
            "next-server",
            "python",
            "python3",
            "python.exe",
            "python3.14",
            "node",
            "node.exe",
            "cargo",
            "cargo.exe",
            "go",
            "go.exe",
        ],
    )
    def test_dev_supervisors_recognized_and_safe(self, supervisor: str) -> None:
        assert is_dev_supervisor(supervisor) is True
        assert classify_process(33000, supervisor) == SafetyClassification.SAFE_DEV_PROCESS

        decision = check_termination_allowed(
            33000,
            supervisor,
            self_pid=11111,
            parent_pid=22222,
        )
        assert decision.allowed is True
        assert decision.requires_confirmation is False
        assert decision.classification == SafetyClassification.SAFE_DEV_PROCESS
        assert decision.reason
        assert decision.guidance

    def test_generic_dev_binary_not_supervisor_still_safe(self) -> None:
        assert is_dev_supervisor("my-local-api") is False
        assert classify_process(33001, "my-local-api") == SafetyClassification.SAFE_DEV_PROCESS
        decision = check_termination_allowed(
            33001,
            "my-local-api",
            self_pid=11111,
            parent_pid=22222,
        )
        assert decision.allowed is True

    def test_zero_stdout_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        classify_process(33002, "python")
        check_termination_allowed(0, "System")
        check_termination_allowed(33002, "redis-server")
        captured = capsys.readouterr()
        assert captured.out == ""
