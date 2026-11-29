"""Safe Docker container inspection and lifecycle management for portsentry-mcp."""

from __future__ import annotations

from dataclasses import dataclass
import logging
from typing import Any

from .os_inspector import validate_port

try:
    import docker
    from docker.errors import APIError, DockerException, NotFound
except ImportError:
    docker = None  # type: ignore[assignment]

    class _DockerUnavailableError(Exception):
        """Private fallback when docker SDK is not installed."""

    class _DockerAPIUnavailableError(_DockerUnavailableError):
        """Private fallback matching APIError inheritance."""

    class _DockerNotFoundUnavailableError(_DockerAPIUnavailableError):
        """Private fallback matching NotFound inheritance."""

    DockerException = _DockerUnavailableError  # type: ignore[misc, assignment]
    APIError = _DockerAPIUnavailableError  # type: ignore[misc, assignment]
    NotFound = _DockerNotFoundUnavailableError  # type: ignore[misc, assignment]

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

ZOMBIE_STATUSES: frozenset[str] = frozenset({"exited", "dead", "created", "restarting"})
REMOVABLE_ZOMBIE_STATUSES: frozenset[str] = frozenset({"exited", "dead"})
ACTIVE_PORT_STATUSES: frozenset[str] = frozenset({"running", "restarting"})
WARN_RESTART_POLICIES: frozenset[str] = frozenset({"always", "unless-stopped"})


@dataclass(frozen=True)
class DockerStatus:
    """Availability state of the local Docker daemon."""

    available: bool
    message: str


@dataclass(frozen=True)
class ContainerInfo:
    """Normalized metadata for a Docker container."""

    id_short: str
    name: str
    image: str
    status: str
    exit_code: int | None
    restart_policy: str
    host_ports: list[str]

    @property
    def has_auto_restart(self) -> bool:
        """Return True if the container has an auto-restart policy (Invariant E)."""
        return self.restart_policy in WARN_RESTART_POLICIES


def _close_client(client: Any) -> None:
    if client is None:
        return
    try:
        client.close()
    except Exception as exc:  # pragma: no cover - defensive cleanup
        logger.debug("Ignored error closing Docker client: %s", exc)


def _get_client() -> tuple[Any | None, str | None]:
    if docker is None:
        return None, "Docker Python SDK is not installed; container inspection is unavailable."

    client: Any = None
    try:
        client = docker.from_env()
        client.ping()
        return client, None
    except (DockerException, OSError) as exc:
        _close_client(client)
        logger.debug("Docker daemon unavailable: %s", exc)
        return None, f"Docker daemon is unreachable or stopped: {exc}"


def _extract_host_port_bindings(
    attrs: dict[str, Any],
    *,
    include_configured_fallback: bool,
) -> tuple[list[str], set[int]]:
    network_settings = attrs.get("NetworkSettings") or {}
    ports_map = network_settings.get("Ports")

    if not ports_map and include_configured_fallback:
        host_config = attrs.get("HostConfig") or {}
        ports_map = host_config.get("PortBindings")

    if not isinstance(ports_map, dict):
        return [], set()

    formatted: list[str] = []
    seen_formatted: set[str] = set()
    bound_ports: set[int] = set()

    for container_port, bindings in ports_map.items():
        if not bindings or not isinstance(bindings, list):
            continue
        for binding in bindings:
            if not isinstance(binding, dict):
                continue
            raw_host_port = binding.get("HostPort")
            if raw_host_port in (None, ""):
                continue
            try:
                port_num = int(raw_host_port)
            except (TypeError, ValueError):
                continue
            if port_num < 1 or port_num > 65535:
                continue

            bound_ports.add(port_num)
            host_ip = str(binding.get("HostIp") or "").strip()
            label = (
                f"{host_ip}:{port_num}->{container_port}"
                if host_ip
                else f"{port_num}->{container_port}"
            )
            if label not in seen_formatted:
                seen_formatted.add(label)
                formatted.append(label)

    return formatted, bound_ports


def _container_to_info(
    container: Any,
    *,
    include_configured_ports: bool = False,
) -> tuple[ContainerInfo, set[int]]:
    attrs = getattr(container, "attrs", None)
    if not isinstance(attrs, dict):
        attrs = {}

    raw_id = str(attrs.get("Id") or getattr(container, "id", "") or getattr(container, "short_id", ""))
    id_short = raw_id[:12] if raw_id else "unknown"

    raw_name = str(attrs.get("Name") or getattr(container, "name", "") or id_short)
    name = raw_name.lstrip("/") or id_short

    config = attrs.get("Config") or {}
    image = str(config.get("Image") or attrs.get("Image") or "unknown")

    state = attrs.get("State")
    if isinstance(state, dict):
        raw_status = state.get("Status") or getattr(container, "status", "unknown")
        status = str(raw_status).strip().lower() or "unknown"
        raw_exit = state.get("ExitCode")
        exit_code = int(raw_exit) if isinstance(raw_exit, int) and not isinstance(raw_exit, bool) else None
    else:
        raw_status = state or getattr(container, "status", "unknown")
        status = str(raw_status).strip().lower() or "unknown"
        exit_code = None

    host_config = attrs.get("HostConfig") or {}
    restart_policy_obj = host_config.get("RestartPolicy") or {}
    rp_name = restart_policy_obj.get("Name") if isinstance(restart_policy_obj, dict) else None
    restart_policy = str(rp_name).strip().lower() if rp_name else "no"
    if not restart_policy:
        restart_policy = "no"

    host_ports, bound_ints = _extract_host_port_bindings(
        attrs,
        include_configured_fallback=include_configured_ports,
    )

    info = ContainerInfo(
        id_short=id_short,
        name=name,
        image=image,
        status=status,
        exit_code=exit_code,
        restart_policy=restart_policy,
        host_ports=host_ports,
    )
    return info, bound_ints


def is_docker_available() -> tuple[bool, str]:
    """Return ``(available, status_message)`` for the local Docker daemon."""
    client, err = _get_client()
    if client is None:
        return False, err or "Docker daemon is unavailable."
    try:
        return True, "Docker daemon is reachable."
    finally:
        _close_client(client)


def find_containers_by_port(port: int) -> tuple[list[ContainerInfo], str | None]:
    """Find running/restarting containers actively publishing host ``port``."""
    validate_port(port)

    client, err = _get_client()
    if client is None:
        return [], err

    try:
        containers = client.containers.list(all=True, ignore_removed=True)
    except (APIError, DockerException, OSError) as exc:
        logger.warning("Failed listing Docker containers for port %d: %s", port, exc)
        return [], f"Failed to query Docker containers: {exc}"
    finally:
        _close_client(client)

    matches: list[ContainerInfo] = []
    for container in containers:
        info, bound_ints = _container_to_info(container, include_configured_ports=False)
        if info.status in ACTIVE_PORT_STATUSES and port in bound_ints:
            matches.append(info)
    return matches, None


def list_all_bound_ports() -> tuple[dict[int, list[ContainerInfo]], str | None]:
    """Return a map of ``host_port -> [ContainerInfo, ...]`` for active containers."""
    client, err = _get_client()
    if client is None:
        return {}, err

    try:
        containers = client.containers.list(all=True, ignore_removed=True)
    except (APIError, DockerException, OSError) as exc:
        logger.warning("Failed listing Docker bound ports: %s", exc)
        return {}, f"Failed to query Docker containers: {exc}"
    finally:
        _close_client(client)

    by_port: dict[int, list[ContainerInfo]] = {}
    for container in containers:
        info, bound_ints = _container_to_info(container, include_configured_ports=False)
        if info.status not in ACTIVE_PORT_STATUSES:
            continue
        for port_num in sorted(bound_ints):
            by_port.setdefault(port_num, []).append(info)
    return by_port, None


def list_zombie_containers_info() -> tuple[list[ContainerInfo], str | None]:
    """List containers in exited, dead, created, or restarting states."""
    client, err = _get_client()
    if client is None:
        return [], err

    try:
        containers = client.containers.list(all=True, ignore_removed=True)
    except (APIError, DockerException, OSError) as exc:
        logger.warning("Failed listing Docker zombie containers: %s", exc)
        return [], f"Failed to query Docker containers: {exc}"
    finally:
        _close_client(client)

    zombies: list[ContainerInfo] = []
    for container in containers:
        info, _ = _container_to_info(container, include_configured_ports=True)
        if info.status in ZOMBIE_STATUSES:
            zombies.append(info)
    return zombies, None


def stop_container_safely(container_id_or_name: str) -> dict[str, Any]:
    """Stop a container and emit an Invariant E warning if auto-restart is configured."""
    client, err = _get_client()
    if client is None:
        return {
            "success": False,
            "container": None,
            "id_short": "",
            "name": container_id_or_name,
            "image": "",
            "previous_status": "",
            "restart_policy": "no",
            "restart_warning": None,
            "message": err or "Docker daemon is unavailable.",
            "error": "docker_unavailable",
        }

    try:
        container = client.containers.get(container_id_or_name)
        info, _ = _container_to_info(container, include_configured_ports=True)

        restart_warning: str | None = None
        if info.has_auto_restart:
            restart_warning = (
                f"Invariant E Warning: Container '{info.name}' ({info.id_short}) has "
                f"RestartPolicy='{info.restart_policy}'. Docker or Docker Compose may "
                "automatically recreate/restart it if the daemon restarts or Compose "
                f"reconciles. Run `docker update --restart=no {info.id_short}` or "
                "`docker compose down` if you want it to stay stopped."
            )

        container.stop(timeout=10)
        return {
            "success": True,
            "container": info,
            "id_short": info.id_short,
            "name": info.name,
            "image": info.image,
            "previous_status": info.status,
            "restart_policy": info.restart_policy,
            "restart_warning": restart_warning,
            "message": f"Stopped container '{info.name}' ({info.id_short}).",
            "error": None,
        }
    except NotFound as exc:
        return {
            "success": False,
            "container": None,
            "id_short": "",
            "name": container_id_or_name,
            "image": "",
            "previous_status": "",
            "restart_policy": "no",
            "restart_warning": None,
            "message": f"Container '{container_id_or_name}' not found: {exc}",
            "error": "not_found",
        }
    except (APIError, DockerException, OSError) as exc:
        return {
            "success": False,
            "container": None,
            "id_short": "",
            "name": container_id_or_name,
            "image": "",
            "previous_status": "",
            "restart_policy": "no",
            "restart_warning": None,
            "message": f"Failed to stop container '{container_id_or_name}': {exc}",
            "error": "api_error",
        }
    finally:
        _close_client(client)


def cleanup_zombies(dry_run: bool = True) -> dict[str, Any]:
    """Preview (dry_run=True) or remove (dry_run=False) exited/dead containers only."""
    client, err = _get_client()
    if client is None:
        return {
            "available": False,
            "dry_run": dry_run,
            "candidates": [],
            "removed": [],
            "skipped": [],
            "message": err or "Docker daemon is unavailable.",
        }

    try:
        try:
            containers = client.containers.list(all=True, ignore_removed=True)
        except (APIError, DockerException, OSError) as exc:
            return {
                "available": True,
                "dry_run": dry_run,
                "candidates": [],
                "removed": [],
                "skipped": [],
                "message": f"Failed to list Docker containers: {exc}",
            }

        removable: list[tuple[Any, ContainerInfo]] = []
        for container in containers:
            info, _ = _container_to_info(container, include_configured_ports=True)
            if info.status in REMOVABLE_ZOMBIE_STATUSES:
                removable.append((container, info))

        candidates = [info for _, info in removable]
        if dry_run:
            return {
                "available": True,
                "dry_run": True,
                "candidates": candidates,
                "removed": [],
                "skipped": [],
                "message": (
                    f"Dry run: found {len(candidates)} removable exited/dead container(s). "
                    "Re-run with dry_run=False to delete them."
                ),
            }

        removed: list[ContainerInfo] = []
        skipped: list[dict[str, str]] = []
        for container, info in removable:
            try:
                container.remove(force=False)
                removed.append(info)
            except NotFound as exc:
                skipped.append(
                    {
                        "id_short": info.id_short,
                        "name": info.name,
                        "reason": f"Already removed: {exc}",
                    }
                )
            except (APIError, DockerException, OSError) as exc:
                skipped.append(
                    {
                        "id_short": info.id_short,
                        "name": info.name,
                        "reason": str(exc),
                    }
                )

        return {
            "available": True,
            "dry_run": False,
            "candidates": candidates,
            "removed": removed,
            "skipped": skipped,
            "message": (
                f"Removed {len(removed)} exited/dead container(s); "
                f"skipped {len(skipped)}."
            ),
        }
    finally:
        _close_client(client)


__all__ = [
    "ACTIVE_PORT_STATUSES",
    "ContainerInfo",
    "DockerStatus",
    "REMOVABLE_ZOMBIE_STATUSES",
    "WARN_RESTART_POLICIES",
    "ZOMBIE_STATUSES",
    "cleanup_zombies",
    "find_containers_by_port",
    "is_docker_available",
    "list_all_bound_ports",
    "list_zombie_containers_info",
    "stop_container_safely",
]
