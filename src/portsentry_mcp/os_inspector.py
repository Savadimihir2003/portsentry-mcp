"""Cross-platform OS socket and process-tree inspector/terminator."""

from __future__ import annotations

from dataclasses import dataclass
import logging
import os
import socket
from typing import Any

import psutil

from .guardrails import (
    PROTECTED_PIDS,
    SafetyClassification,
    classify_process,
    is_dev_supervisor,
    is_docker_proxy_binary,
)

logger = logging.getLogger(__name__)
logger.addHandler(logging.NullHandler())

_STATIC_PROTECTED_NAMES: dict[int, str] = {
    0: "System Idle Process",
    1: "init",
    4: "System",
}

_COOLDOWN_STATUSES: frozenset[str] = frozenset(
    {
        psutil.CONN_TIME_WAIT,
        psutil.CONN_FIN_WAIT1,
        psutil.CONN_FIN_WAIT2,
    }
)

_TARGET_STATUSES: frozenset[str] = frozenset({psutil.CONN_LISTEN}) | _COOLDOWN_STATUSES
_UDP_DISPLAY_STATUS: str = "UDP"
_CREATE_TIME_TOLERANCE_SEC: float = 1e-3


@dataclass
class SocketEntry:
    """Structured snapshot of a local TCP/UDP socket and its owning process."""

    ip: str
    port: int
    family: str
    status: str
    pid: int | None
    process_name: str | None
    cmdline: list[str]
    cwd: str | None
    ram_mb: float | None
    create_time: float | None
    classification: str
    is_docker_proxy: bool
    parent_pid: int | None
    parent_name: str | None
    parent_cwd: str | None


def validate_port(port: int) -> None:
    """Validate that port is an integer (not bool) in the range 1..65535."""
    if isinstance(port, bool) or not isinstance(port, int) or port < 1 or port > 65535:
        raise ValueError(f"Invalid port {port!r}: must be an integer between 1 and 65535.")


def _normalize_cwd(path: str | None) -> str | None:
    if not path:
        return None
    return os.path.normcase(os.path.abspath(path))


def _family_label(family: Any) -> str | None:
    if family == socket.AF_INET:
        return "IPv4"
    if family == socket.AF_INET6:
        return "IPv6"
    return None


def _is_udp_socket(conn: Any) -> bool:
    """Return True for datagram sockets (psutil reports their status as NONE)."""
    return getattr(conn, "type", None) == socket.SOCK_DGRAM


def _extract_laddr(laddr: Any) -> tuple[str, int] | None:
    if not laddr:
        return None
    ip = getattr(laddr, "ip", None)
    port_val = getattr(laddr, "port", None)
    if ip is None or port_val is None:
        if isinstance(laddr, tuple) and len(laddr) >= 2:
            ip, port_val = laddr[0], laddr[1]
        else:
            return None
    try:
        return str(ip), int(port_val)
    except (TypeError, ValueError):
        return None


def _enumerate_inet_connections() -> list[tuple[Any, int | None]]:
    """Enumerate system-wide inet sockets with fallback to per-process enumeration."""
    try:
        return [(conn, getattr(conn, "pid", None)) for conn in psutil.net_connections(kind="inet")]
    except (psutil.AccessDenied, RuntimeError) as exc:
        logger.warning(
            "System-wide psutil.net_connections(kind='inet') unavailable (%s); "
            "falling back to process_iter() per-process socket enumeration.",
            exc,
        )

    collected: list[tuple[Any, int | None]] = []
    for proc in psutil.process_iter():
        try:
            pconns = proc.net_connections(kind="inet")
        except (
            psutil.ZombieProcess,
            psutil.NoSuchProcess,
            psutil.AccessDenied,
            RuntimeError,
            OSError,
        ):
            continue
        for conn in pconns:
            collected.append((conn, proc.pid))
    return collected


def _inspect_process_metadata(pid: int | None) -> dict[str, Any]:
    """Safely extract process metadata without calling Process(None) or Process(0/1/4) APIs."""
    if pid is None:
        return {
            "process_name": None,
            "cmdline": [],
            "cwd": None,
            "ram_mb": None,
            "create_time": None,
            "classification": SafetyClassification.SYSTEM_PROTECTED.value,
            "is_docker_proxy": False,
            "parent_pid": None,
            "parent_name": None,
            "parent_cwd": None,
        }

    if pid in PROTECTED_PIDS:
        return {
            "process_name": _STATIC_PROTECTED_NAMES.get(pid, f"pid-{pid}"),
            "cmdline": [],
            "cwd": None,
            "ram_mb": None,
            "create_time": None,
            "classification": SafetyClassification.SYSTEM_PROTECTED.value,
            "is_docker_proxy": False,
            "parent_pid": None,
            "parent_name": None,
            "parent_cwd": None,
        }

    process_name: str | None = None
    cmdline: list[str] = []
    cwd: str | None = None
    ram_mb: float | None = None
    create_time: float | None = None
    parent_pid: int | None = None
    parent_name: str | None = None
    parent_cwd: str | None = None

    try:
        proc = psutil.Process(pid)
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        classification = classify_process(pid, "").value
        return {
            "process_name": None,
            "cmdline": [],
            "cwd": None,
            "ram_mb": None,
            "create_time": None,
            "classification": classification,
            "is_docker_proxy": False,
            "parent_pid": None,
            "parent_name": None,
            "parent_cwd": None,
        }

    try:
        process_name = proc.name()
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        process_name = None

    try:
        raw_cmdline = proc.cmdline()
        if isinstance(raw_cmdline, list):
            cmdline = [str(arg) for arg in raw_cmdline]
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        cmdline = []

    try:
        cwd = proc.cwd()
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        cwd = None

    try:
        mem_info = proc.memory_info()
        ram_mb = round(mem_info.rss / (1024 * 1024), 2)
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        ram_mb = None

    try:
        create_time = proc.create_time()
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        create_time = None

    try:
        parent = proc.parent()
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        parent = None

    if parent is not None:
        parent_pid = parent.pid
        if parent_pid in PROTECTED_PIDS:
            parent_name = _STATIC_PROTECTED_NAMES.get(parent_pid, f"pid-{parent_pid}")
            parent_cwd = None
        else:
            try:
                parent_name = parent.name()
            except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                parent_name = None
            try:
                parent_cwd = parent.cwd()
            except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                parent_cwd = None

    proxy_flag = is_docker_proxy_binary(process_name or "", cmdline)
    classification = classify_process(
        pid,
        process_name or "",
        cmdline=cmdline,
        is_docker_proxy=proxy_flag,
    ).value

    return {
        "process_name": process_name,
        "cmdline": cmdline,
        "cwd": cwd,
        "ram_mb": ram_mb,
        "create_time": create_time,
        "classification": classification,
        "is_docker_proxy": proxy_flag,
        "parent_pid": parent_pid,
        "parent_name": parent_name,
        "parent_cwd": parent_cwd,
    }


def _build_socket_entry(
    ip: str,
    port: int,
    family: str,
    status: str,
    pid: int | None,
    meta_cache: dict[int | None, dict[str, Any]],
) -> SocketEntry:
    if pid not in meta_cache:
        meta_cache[pid] = _inspect_process_metadata(pid)
    meta = meta_cache[pid]
    return SocketEntry(
        ip=ip,
        port=port,
        family=family,
        status=status,
        pid=pid,
        process_name=meta["process_name"],
        cmdline=list(meta["cmdline"]),
        cwd=meta["cwd"],
        ram_mb=meta["ram_mb"],
        create_time=meta["create_time"],
        classification=meta["classification"],
        is_docker_proxy=meta["is_docker_proxy"],
        parent_pid=meta["parent_pid"],
        parent_name=meta["parent_name"],
        parent_cwd=meta["parent_cwd"],
    )


def find_port_entries(port: int) -> list[SocketEntry]:
    """Return all IPv4/IPv6 LISTEN, UDP, and cooldown sockets on port."""
    validate_port(port)

    entries: list[SocketEntry] = []
    seen: set[tuple[str, int, str, str, int | None]] = set()
    meta_cache: dict[int | None, dict[str, Any]] = {}

    for conn, pid in _enumerate_inet_connections():
        laddr = _extract_laddr(getattr(conn, "laddr", None))
        if laddr is None:
            continue
        ip, lport = laddr
        if lport != port:
            continue
        is_udp = _is_udp_socket(conn)
        status = str(getattr(conn, "status", "") or "").upper()
        if not is_udp and status not in _TARGET_STATUSES:
            continue
        family = _family_label(getattr(conn, "family", None))
        if family is None:
            continue

        display_status = _UDP_DISPLAY_STATUS if is_udp else status
        dedup_key = (ip, lport, family, display_status, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        entries.append(_build_socket_entry(ip, lport, family, display_status, pid, meta_cache))

    entries.sort(
        key=lambda e: (
            0 if e.status == psutil.CONN_LISTEN else 1,
            e.family,
            e.ip,
            e.pid if e.pid is not None else -1,
        )
    )
    return entries


def scan_listening_ports(start_port: int = 3000, end_port: int = 9999) -> list[SocketEntry]:
    """Return all active LISTEN sockets within [start_port, end_port]."""
    validate_port(start_port)
    validate_port(end_port)
    if start_port > end_port:
        raise ValueError(
            f"Invalid port range: start_port ({start_port}) must be <= end_port ({end_port})."
        )

    entries: list[SocketEntry] = []
    seen: set[tuple[str, int, str, str, int | None]] = set()
    meta_cache: dict[int | None, dict[str, Any]] = {}

    for conn, pid in _enumerate_inet_connections():
        laddr = _extract_laddr(getattr(conn, "laddr", None))
        if laddr is None:
            continue
        ip, lport = laddr
        if lport < start_port or lport > end_port:
            continue
        status = str(getattr(conn, "status", "") or "").upper()
        if status != psutil.CONN_LISTEN:
            continue
        family = _family_label(getattr(conn, "family", None))
        if family is None:
            continue

        dedup_key = (ip, lport, family, status, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        entries.append(_build_socket_entry(ip, lport, family, status, pid, meta_cache))

    entries.sort(key=lambda e: (e.port, e.family, e.ip, e.pid if e.pid is not None else -1))
    return entries


def resolve_reloader_root(
    pid: int,
    create_time: float | None,
) -> tuple[psutil.Process, list[psutil.Process]]:
    """Resolve the dev-supervisor root and full child tree for a listener PID.

    Walks up the parent chain while each parent is a non-protected dev supervisor
    sharing the exact same non-empty normalized ``cwd``. Returns ``(root, targets)``
    with ``root`` ordered before its recursive children so supervisors cannot respawn
    new workers during termination.
    """
    protected_pids = PROTECTED_PIDS | {os.getpid(), os.getppid()}
    if pid is None or pid in protected_pids:
        raise psutil.AccessDenied(pid, msg="Protected PID cannot be resolved for termination.")

    current = psutil.Process(pid)
    try:
        if current.status() == psutil.STATUS_ZOMBIE:
            raise psutil.ZombieProcess(pid)
        if create_time is not None:
            actual_ct = current.create_time()
            if abs(actual_ct - create_time) > _CREATE_TIME_TOLERANCE_SEC:
                raise psutil.NoSuchProcess(pid, msg="PID has been reused (create_time mismatch).")
        current_name = current.name()
    except psutil.ZombieProcess:
        raise
    except psutil.NoSuchProcess:
        raise

    if classify_process(current.pid, current_name) == SafetyClassification.SYSTEM_PROTECTED:
        raise psutil.AccessDenied(current.pid, msg=f"Protected process '{current_name}'.")

    try:
        base_cwd = _normalize_cwd(current.cwd())
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        base_cwd = None

    visited: set[int] = {current.pid}
    while base_cwd:
        try:
            parent = current.parent()
        except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            break
        if parent is None or parent.pid in visited or parent.pid in protected_pids:
            break
        visited.add(parent.pid)

        try:
            if parent.status() == psutil.STATUS_ZOMBIE:
                break
            parent_name = parent.name()
            parent_cmdline = parent.cmdline()
            parent_cwd = _normalize_cwd(parent.cwd())
        except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            break

        if classify_process(
            parent.pid,
            parent_name,
            cmdline=parent_cmdline,
        ) == SafetyClassification.SYSTEM_PROTECTED:
            break
        if not is_dev_supervisor(parent_name, parent_cmdline):
            break
        if not parent_cwd or parent_cwd != base_cwd:
            break

        current = parent

    root = current
    targets: list[psutil.Process] = [root]
    seen_pids: set[int] = {root.pid}

    try:
        descendants = root.children(recursive=True)
    except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
        descendants = []

    for child in descendants:
        if child.pid in seen_pids or child.pid in protected_pids:
            continue
        try:
            if child.status() == psutil.STATUS_ZOMBIE:
                continue
            child_name = child.name()
            child_cmdline = child.cmdline()
        except (psutil.ZombieProcess, psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
        if classify_process(
            child.pid,
            child_name,
            cmdline=child_cmdline,
        ) == SafetyClassification.SYSTEM_PROTECTED:
            continue
        seen_pids.add(child.pid)
        targets.append(child)

    return root, targets


def terminate_process_tree(
    target_pids: list[tuple[int, float | None]],
    force: bool = False,
) -> dict[str, list[int]]:
    """Verify PID-reuse identity and terminate target processes safely.

    Follows Invariant D: ignores ``STATUS_ZOMBIE``, verifies ``(pid, create_time)``,
    sends ``terminate()`` first, waits up to 3.0s via ``psutil.wait_procs()``, and
    sends ``kill()`` only if ``force=True`` or processes remain alive after timeout.
    """
    protected_pids = PROTECTED_PIDS | {os.getpid(), os.getppid()}
    result: dict[str, list[int]] = {
        "terminated": [],
        "killed": [],
        "already_exited": [],
        "ignored_zombies": [],
        "skipped_pid_reused": [],
        "skipped_protected": [],
        "access_denied": [],
    }

    verified_procs: list[psutil.Process] = []
    seen_pids: set[int] = set()

    for pid, expected_create_time in target_pids:
        if pid is None:
            continue
        if pid in seen_pids:
            continue
        seen_pids.add(pid)

        if pid in protected_pids:
            result["skipped_protected"].append(pid)
            continue

        try:
            proc = psutil.Process(pid)
        except psutil.ZombieProcess:
            result["ignored_zombies"].append(pid)
            continue
        except psutil.NoSuchProcess:
            result["already_exited"].append(pid)
            continue
        except psutil.AccessDenied:
            result["access_denied"].append(pid)
            continue

        try:
            if proc.status() == psutil.STATUS_ZOMBIE:
                result["ignored_zombies"].append(pid)
                continue
            proc_name = proc.name()
            proc_cmdline = proc.cmdline()
            if (
                classify_process(pid, proc_name, cmdline=proc_cmdline)
                == SafetyClassification.SYSTEM_PROTECTED
            ):
                result["skipped_protected"].append(pid)
                continue
            if expected_create_time is not None:
                actual_ct = proc.create_time()
                if abs(actual_ct - expected_create_time) > _CREATE_TIME_TOLERANCE_SEC:
                    result["skipped_pid_reused"].append(pid)
                    continue
        except psutil.ZombieProcess:
            result["ignored_zombies"].append(pid)
            continue
        except psutil.NoSuchProcess:
            result["already_exited"].append(pid)
            continue
        except psutil.AccessDenied:
            result["access_denied"].append(pid)
            continue

        verified_procs.append(proc)

    if not verified_procs:
        return result

    if force:
        forced_procs: list[psutil.Process] = []
        for proc in verified_procs:
            try:
                proc.kill()
                forced_procs.append(proc)
            except psutil.ZombieProcess:
                result["ignored_zombies"].append(proc.pid)
            except psutil.NoSuchProcess:
                result["already_exited"].append(proc.pid)
            except psutil.AccessDenied:
                result["access_denied"].append(proc.pid)

        if forced_procs:
            gone, alive = psutil.wait_procs(forced_procs, timeout=1.0)
            for proc in gone:
                result["killed"].append(proc.pid)
            for proc in alive:
                result["killed"].append(proc.pid)
        return result

    term_procs: list[psutil.Process] = []
    for proc in verified_procs:
        try:
            proc.terminate()
            term_procs.append(proc)
        except psutil.ZombieProcess:
            result["ignored_zombies"].append(proc.pid)
        except psutil.NoSuchProcess:
            result["already_exited"].append(proc.pid)
        except psutil.AccessDenied:
            result["access_denied"].append(proc.pid)

    if not term_procs:
        return result

    gone, alive = psutil.wait_procs(term_procs, timeout=3.0)
    for proc in gone:
        result["terminated"].append(proc.pid)

    if alive:
        escalated_procs: list[psutil.Process] = []
        for proc in alive:
            try:
                if proc.status() == psutil.STATUS_ZOMBIE:
                    result["ignored_zombies"].append(proc.pid)
                    continue
                proc.kill()
                escalated_procs.append(proc)
            except psutil.ZombieProcess:
                result["ignored_zombies"].append(proc.pid)
            except psutil.NoSuchProcess:
                result["terminated"].append(proc.pid)
            except psutil.AccessDenied:
                result["access_denied"].append(proc.pid)

        if escalated_procs:
            gone_after_kill, still_alive = psutil.wait_procs(escalated_procs, timeout=1.0)
            for proc in gone_after_kill:
                result["killed"].append(proc.pid)
            for proc in still_alive:
                result["killed"].append(proc.pid)

    return result


__all__ = [
    "SocketEntry",
    "find_port_entries",
    "resolve_reloader_root",
    "scan_listening_ports",
    "terminate_process_tree",
    "validate_port",
]
