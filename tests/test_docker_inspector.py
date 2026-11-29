"""Unit tests for portsentry_mcp.docker_inspector (offline, RestartPolicy, zombies, cleanup)."""

from __future__ import annotations

import importlib
import sys
from typing import Any
from unittest.mock import MagicMock

from docker.errors import APIError, DockerException, NotFound
import pytest

from portsentry_mcp import docker_inspector


class _ContainerMock:
    """Container-shaped mock whose .image property raises if accidentally accessed."""

    def __init__(
        self,
        *,
        container_id: str = "abcdef1234567890",
        name: str = "/web-api",
        image: str = "nginx:1.27-alpine",
        status: str = "running",
        exit_code: int | None = 0,
        restart_policy: dict[str, Any] | None = None,
        ports: dict[str, Any] | None = None,
        port_bindings: dict[str, Any] | None = None,
        include_network_settings: bool = True,
        include_host_config: bool = True,
    ) -> None:
        self.id = container_id
        self.short_id = container_id[:12]
        self.name = name.lstrip("/")
        self.status = status
        self.stop = MagicMock()
        self.remove = MagicMock()

        attrs: dict[str, Any] = {
            "Id": container_id,
            "Name": name,
            "Config": {"Image": image},
            "State": {"Status": status, "ExitCode": exit_code},
        }
        if include_network_settings:
            attrs["NetworkSettings"] = {"Ports": ports}
        if include_host_config:
            hc: dict[str, Any] = {}
            if restart_policy is not None:
                hc["RestartPolicy"] = restart_policy
            if port_bindings is not None:
                hc["PortBindings"] = port_bindings
            attrs["HostConfig"] = hc
        self.attrs = attrs

    @property
    def image(self) -> Any:
        raise AssertionError("Container.image must not be accessed; read attrs['Config']['Image'].")


def _make_mock_client(containers: list[_ContainerMock] | None = None) -> MagicMock:
    client = MagicMock()
    client.ping.return_value = True
    client.close = MagicMock()
    client.containers = MagicMock()
    items = containers or []
    client.containers.list.return_value = items
    by_key: dict[str, _ContainerMock] = {}
    for c in items:
        by_key[c.id] = c
        by_key[c.short_id] = c
        by_key[c.name] = c
    client.containers.get.side_effect = lambda key: by_key[key]
    return client


class TestDockerAvailabilityAndOfflineDegradation:
    def test_is_docker_available_true_and_closes_client(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        client = _make_mock_client()
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        available, message = docker_inspector.is_docker_available()
        assert available is True
        assert "reachable" in message.lower()
        client.ping.assert_called_once()
        client.close.assert_called_once()

    def test_from_env_failure_returns_unavailable(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            docker_inspector.docker,
            "from_env",
            MagicMock(
                side_effect=DockerException(
                    "Error while fetching server API version: (2, 'CreateFile', 'The system cannot find the file specified.')"
                )
            ),
        )

        available, message = docker_inspector.is_docker_available()
        assert available is False
        assert "unreachable" in message.lower()

    def test_ping_failure_closes_client_and_returns_unavailable(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        client = _make_mock_client()
        client.ping.side_effect = DockerException("daemon stopped")
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        available, message = docker_inspector.is_docker_available()
        assert available is False
        assert "daemon stopped" in message
        client.close.assert_called_once()

    def test_missing_docker_sdk_degrades_cleanly_across_all_functions(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(docker_inspector, "docker", None)

        avail, msg = docker_inspector.is_docker_available()
        assert avail is False
        assert "not installed" in msg.lower()

        by_port, err1 = docker_inspector.find_containers_by_port(8080)
        assert by_port == [] and err1 is not None

        all_ports, err2 = docker_inspector.list_all_bound_ports()
        assert all_ports == {} and err2 is not None

        zombies, err3 = docker_inspector.list_zombie_containers_info()
        assert zombies == [] and err3 is not None

        stop_res = docker_inspector.stop_container_safely("web")
        assert stop_res["success"] is False
        assert stop_res["error"] == "docker_unavailable"

        cleanup_res = docker_inspector.cleanup_zombies(dry_run=True)
        assert cleanup_res["available"] is False
        assert cleanup_res["candidates"] == []

    def test_import_fallback_exceptions_do_not_alias_generic_exception(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setitem(sys.modules, "docker", None)
        monkeypatch.setitem(sys.modules, "docker.errors", None)
        reloaded = importlib.reload(docker_inspector)
        try:
            assert reloaded.DockerException is not Exception
            assert reloaded.APIError is not Exception
            assert reloaded.NotFound is not Exception
            assert issubclass(reloaded.NotFound, reloaded.APIError)
            assert issubclass(reloaded.APIError, reloaded.DockerException)
            avail, _ = reloaded.is_docker_available()
            assert avail is False
        finally:
            monkeypatch.undo()
            importlib.reload(docker_inspector)


class TestPortBindingAndEdgeCases:
    def test_ports_none_and_dual_stack_deduplication_and_status_filtering(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        running = _ContainerMock(
            container_id="111111111111aaaa",
            name="/api-gateway",
            image="node:22-alpine",
            status="running",
            ports={
                "80/tcp": None,
                "3000/tcp": [
                    {"HostIp": "0.0.0.0", "HostPort": "3000"},
                    {"HostIp": "::", "HostPort": "3000"},
                ],
                "8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8080"}],
            },
        )
        restarting = _ContainerMock(
            container_id="222222222222bbbb",
            name="/worker-loop",
            image="python:3.12",
            status="restarting",
            restart_policy={"Name": "always"},
            ports={"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]},
        )
        exited = _ContainerMock(
            container_id="333333333333cccc",
            name="/old-exited",
            image="redis:7",
            status="exited",
            exit_code=137,
            ports=None,
            port_bindings={"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]},
        )
        no_net = _ContainerMock(
            container_id="444444444444dddd",
            name="/created-only",
            image="alpine:latest",
            status="created",
            include_network_settings=False,
        )

        client = _make_mock_client([running, restarting, exited, no_net])
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        # Unmapped exposed port 80 returns [] without TypeError
        matches_80, err = docker_inspector.find_containers_by_port(80)
        assert err is None
        assert matches_80 == []

        # Dual-stack 3000 returns container once
        matches_3000, err = docker_inspector.find_containers_by_port(3000)
        assert err is None
        assert len(matches_3000) == 1
        assert matches_3000[0].name == "api-gateway"
        assert matches_3000[0].image == "node:22-alpine"

        # Exited container on 8080 is excluded; running & restarting are included
        matches_8080, err = docker_inspector.find_containers_by_port(8080)
        assert err is None
        assert {c.name for c in matches_8080} == {"api-gateway", "worker-loop"}

        bound_map, err = docker_inspector.list_all_bound_ports()
        assert err is None
        assert len(bound_map[3000]) == 1
        assert {c.name for c in bound_map[8080]} == {"api-gateway", "worker-loop"}
        assert client.close.call_count == 4

    @pytest.mark.parametrize("bad_port", [0, 65536, True, "8080"])
    def test_find_containers_validates_port(self, bad_port: object) -> None:
        with pytest.raises(ValueError):
            docker_inspector.find_containers_by_port(bad_port)  # type: ignore[arg-type]


class TestStopContainerAndInvariantE:
    @pytest.mark.parametrize("policy", ["always", "unless-stopped"])
    def test_auto_restart_policies_emit_invariant_e_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
        policy: str,
    ) -> None:
        container = _ContainerMock(
            container_id="aaaa1111bbbb2222",
            name="/compose-db",
            image="postgres:16",
            status="running",
            restart_policy={"Name": policy},
        )
        client = _make_mock_client([container])
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        res = docker_inspector.stop_container_safely("compose-db")
        assert res["success"] is True
        assert res["restart_policy"] == policy
        assert res["restart_warning"] is not None
        assert policy in res["restart_warning"]
        assert "docker update --restart=no" in res["restart_warning"]
        container.stop.assert_called_once_with(timeout=10)
        client.close.assert_called_once()

    @pytest.mark.parametrize(
        "policy_obj,expected",
        [
            ({"Name": "no"}, "no"),
            ({"Name": ""}, "no"),
            ({}, "no"),
            (None, "no"),
            ({"Name": "on-failure"}, "on-failure"),
        ],
    )
    def test_non_persistent_restart_policies_have_no_warning(
        self,
        monkeypatch: pytest.MonkeyPatch,
        policy_obj: dict[str, Any] | None,
        expected: str,
    ) -> None:
        container = _ContainerMock(
            container_id="cccc3333dddd4444",
            name="/dev-web",
            status="running",
            restart_policy=policy_obj,
        )
        client = _make_mock_client([container])
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        res = docker_inspector.stop_container_safely("dev-web")
        assert res["success"] is True
        assert res["restart_policy"] == expected
        assert res["restart_warning"] is None
        client.close.assert_called_once()

    def test_not_found_and_api_errors_handled_cleanly(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        container = _ContainerMock(container_id="eeee5555ffff6666", name="/err-web")
        container.stop.side_effect = APIError("500 internal error")
        client = _make_mock_client([container])

        def get_side_effect(key: str) -> _ContainerMock:
            if key == "missing":
                raise NotFound("no such container")
            return container

        client.containers.get.side_effect = get_side_effect
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        missing_res = docker_inspector.stop_container_safely("missing")
        assert missing_res["success"] is False
        assert missing_res["error"] == "not_found"

        err_res = docker_inspector.stop_container_safely("err-web")
        assert err_res["success"] is False
        assert err_res["error"] == "api_error"
        assert client.close.call_count == 2

    def test_list_api_error_degrades_gracefully(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        client = _make_mock_client()
        client.containers.list.side_effect = APIError("daemon list error")
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        assert docker_inspector.find_containers_by_port(3000)[1] is not None
        assert docker_inspector.list_all_bound_ports()[1] is not None
        assert docker_inspector.list_zombie_containers_info()[1] is not None
        cleanup_res = docker_inspector.cleanup_zombies(dry_run=True)
        assert "failed" in cleanup_res["message"].lower()
        assert client.close.call_count == 4


class TestZombieListingAndCleanup:
    def _sample_fleet(self) -> list[_ContainerMock]:
        return [
            _ContainerMock(
                container_id="z11111111111",
                name="/exited-api",
                status="exited",
                exit_code=137,
                ports=None,
                port_bindings={"5050/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5050"}]},
            ),
            _ContainerMock(
                container_id="z22222222222",
                name="/dead-worker",
                status="dead",
                exit_code=1,
                ports=None,
            ),
            _ContainerMock(
                container_id="z33333333333",
                name="/created-init",
                status="created",
                exit_code=0,
                ports=None,
                port_bindings={"8000/tcp": [{"HostIp": "", "HostPort": "8000"}]},
            ),
            _ContainerMock(
                container_id="z44444444444",
                name="/crash-loop",
                status="restarting",
                exit_code=2,
                restart_policy={"Name": "always"},
                ports={"6379/tcp": [{"HostIp": "0.0.0.0", "HostPort": "6379"}]},
            ),
            _ContainerMock(
                container_id="r55555555555",
                name="/healthy-run",
                status="running",
                exit_code=0,
            ),
            _ContainerMock(
                container_id="p66666666666",
                name="/paused-job",
                status="paused",
                exit_code=0,
            ),
        ]

    def test_list_zombie_containers_info_includes_all_4_states_with_port_bindings(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fleet = self._sample_fleet()
        client = _make_mock_client(fleet)
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        zombies, err = docker_inspector.list_zombie_containers_info()
        assert err is None
        assert {z.name for z in zombies} == {
            "exited-api",
            "dead-worker",
            "created-init",
            "crash-loop",
        }
        by_name = {z.name: z for z in zombies}
        assert by_name["exited-api"].exit_code == 137
        assert by_name["exited-api"].host_ports == ["127.0.0.1:5050->5050/tcp"]
        assert by_name["created-init"].host_ports == ["8000->8000/tcp"]
        assert by_name["crash-loop"].restart_policy == "always"
        client.close.assert_called_once()

    def test_cleanup_zombies_dry_run_and_execute_and_partial_failures(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        fleet = self._sample_fleet()
        client = _make_mock_client(fleet)
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        # Default dry_run=True previews exited + dead only, never calls remove()
        dry = docker_inspector.cleanup_zombies()
        assert dry["dry_run"] is True
        assert {c.name for c in dry["candidates"]} == {"exited-api", "dead-worker"}
        assert dry["removed"] == []
        for c in fleet:
            c.remove.assert_not_called()

        # dry_run=False removes only exited & dead, leaves created/restarting/running/paused
        res = docker_inspector.cleanup_zombies(dry_run=False)
        assert res["dry_run"] is False
        assert {c.name for c in res["removed"]} == {"exited-api", "dead-worker"}
        fleet[0].remove.assert_called_once_with(force=False)
        fleet[1].remove.assert_called_once_with(force=False)
        fleet[2].remove.assert_not_called()
        fleet[3].remove.assert_not_called()
        fleet[4].remove.assert_not_called()

        # Partial failure continues across remaining containers
        c_not_found = _ContainerMock(container_id="a1", name="/gone", status="exited")
        c_not_found.remove.side_effect = NotFound("gone")
        c_api_err = _ContainerMock(container_id="a2", name="/locked", status="dead")
        c_api_err.remove.side_effect = APIError("in use")
        c_ok = _ContainerMock(container_id="a3", name="/clean", status="exited")

        client2 = _make_mock_client([c_not_found, c_api_err, c_ok])
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client2))

        partial = docker_inspector.cleanup_zombies(dry_run=False)
        assert [c.name for c in partial["removed"]] == ["clean"]
        assert [item["name"] for item in partial["skipped"]] == ["gone", "locked"]

    def test_zero_stdout_output(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        client = _make_mock_client(self._sample_fleet())
        monkeypatch.setattr(docker_inspector.docker, "from_env", MagicMock(return_value=client))

        docker_inspector.is_docker_available()
        docker_inspector.find_containers_by_port(6379)
        docker_inspector.list_all_bound_ports()
        docker_inspector.list_zombie_containers_info()
        docker_inspector.stop_container_safely("crash-loop")
        docker_inspector.cleanup_zombies(dry_run=True)

        captured = capsys.readouterr()
        assert captured.out == ""


class TestOptionalLiveDockerSmoke:
    def test_live_docker_readonly_smoke(self) -> None:
        available, msg = docker_inspector.is_docker_available()
        if not available:
            pytest.skip(f"Docker daemon not running locally: {msg}")

        bound, err1 = docker_inspector.list_all_bound_ports()
        assert err1 is None
        assert isinstance(bound, dict)

        zombies, err2 = docker_inspector.list_zombie_containers_info()
        assert err2 is None
        assert isinstance(zombies, list)
