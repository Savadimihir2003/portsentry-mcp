"""Pure safety classification and guardrail policy layer for portsentry-mcp.

This module intentionally avoids importing ``psutil`` or ``docker`` so policy
decisions remain deterministic, side-effect-free, and easy to verify in isolation.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import os
import re


class SafetyClassification(str, Enum):
    """Safety category assigned to a process or port owner."""

    SAFE_DEV_PROCESS = "SAFE_DEV_PROCESS"
    CUSTOM_SERVICE = "CUSTOM_SERVICE"
    STATEFUL_DATA_SERVICE = "STATEFUL_DATA_SERVICE"
    DOCKER_CONTAINER = "DOCKER_CONTAINER"
    SYSTEM_PROTECTED = "SYSTEM_PROTECTED"

    def __str__(self) -> str:
        return self.value


PROTECTED_PIDS: frozenset[int] = frozenset({0, 1, 4})

PROTECTED_BINARIES: frozenset[str] = frozenset(
    {
        "systemd",
        "init",
        "launchd",
        "system",
        "system idle process",
        "svchost",
        "svchost.exe",
        "explorer",
        "explorer.exe",
        "sshd",
        "dockerd",
        "containerd",
        "code",
        "code.exe",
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

DEV_SUPERVISORS: frozenset[str] = frozenset(
    {
        "uvicorn",
        "gunicorn",
        "nodemon",
        "vite",
        "next-server",
        "python",
        "python3",
        "python.exe",
        "node",
        "node.exe",
        "cargo",
        "cargo.exe",
        "go",
        "go.exe",
    }
)

DOCKER_PROXY_BINARIES: frozenset[str] = frozenset(
    {
        "docker-proxy",
        "com.docker.backend",
        "com.docker.backend.exe",
        "vpnkit",
        "vpnkit.exe",
    }
)

_PYTHON_VERSIONED_RE = re.compile(r"^python\d+(?:\.\d+)*$")
_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})


def _env_confirm_custom_service() -> bool:
    """Return True when PORTSENTRY_CONFIRM_CUSTOM_SERVICE enables custom-binary opt-in."""
    raw = os.environ.get("PORTSENTRY_CONFIRM_CUSTOM_SERVICE", "")
    return raw.strip().lower() in _TRUTHY_ENV_VALUES


def _is_known_dev_candidates(candidates: set[str]) -> bool:
    """Return True if normalized candidates match a recognized dev runtime or supervisor."""
    if candidates & DEV_SUPERVISORS:
        return True
    return any(_PYTHON_VERSIONED_RE.fullmatch(candidate) is not None for candidate in candidates)


@dataclass(frozen=True)
class GuardrailDecision:
    """Result of evaluating termination guardrails for a target process."""

    allowed: bool
    classification: SafetyClassification
    reason: str
    requires_confirmation: bool = False
    guidance: str = ""


def _normalize_binary_candidates(name: str | None) -> set[str]:
    """Return normalized lowercase basename candidates (with and without .exe)."""
    if not name:
        return set()
    cleaned = name.strip()
    if not cleaned:
        return set()
    base = cleaned.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    if not base:
        return set()
    if base.endswith(".exe") and len(base) > 4:
        return {base, base[:-4]}
    return {base}


def _extract_simulated_service(cmdline: list[str] | None) -> str | None:
    """Detect ``--simulate-service <stateful>`` or ``--simulate-service=<stateful>``."""
    if not cmdline:
        return None
    for idx, arg in enumerate(cmdline):
        if not isinstance(arg, str):
            continue
        candidate: str | None = None
        if arg == "--simulate-service" and idx + 1 < len(cmdline):
            next_arg = cmdline[idx + 1]
            if isinstance(next_arg, str):
                candidate = next_arg
        elif arg.startswith("--simulate-service="):
            candidate = arg.split("=", 1)[1]
        if candidate and (_normalize_binary_candidates(candidate) & STATEFUL_BINARIES):
            return candidate.strip()
    return None


def is_docker_proxy_binary(name: str, cmdline: list[str] | None = None) -> bool:
    """Return True if the process binary represents a Docker port-forwarding proxy."""
    if _normalize_binary_candidates(name) & DOCKER_PROXY_BINARIES:
        return True
    if cmdline and isinstance(cmdline[0], str):
        if _normalize_binary_candidates(cmdline[0]) & DOCKER_PROXY_BINARIES:
            return True
    return False


def classify_process(
    pid: int | None,
    name: str,
    cmdline: list[str] | None = None,
    is_docker_proxy: bool = False,
) -> SafetyClassification:
    """Classify a process into one of the safety tiers."""
    if pid is None:
        if not (name or "").strip():
            return SafetyClassification.SYSTEM_PROTECTED
    else:
        protected_pids = PROTECTED_PIDS | {os.getpid(), os.getppid()}
        if pid in protected_pids:
            return SafetyClassification.SYSTEM_PROTECTED

    candidates = _normalize_binary_candidates(name)
    if not candidates and cmdline and isinstance(cmdline[0], str):
        candidates = _normalize_binary_candidates(cmdline[0])

    if candidates & PROTECTED_BINARIES:
        return SafetyClassification.SYSTEM_PROTECTED

    if (candidates & STATEFUL_BINARIES) or (_extract_simulated_service(cmdline) is not None):
        return SafetyClassification.STATEFUL_DATA_SERVICE

    if is_docker_proxy or is_docker_proxy_binary(name, cmdline):
        return SafetyClassification.DOCKER_CONTAINER

    if _is_known_dev_candidates(candidates):
        return SafetyClassification.SAFE_DEV_PROCESS

    return SafetyClassification.CUSTOM_SERVICE


def is_dev_supervisor(name: str, cmdline: list[str] | None = None) -> bool:
    """Return True if the process is an eligible dev server/reloader supervisor."""
    candidates = _normalize_binary_candidates(name)
    if not candidates:
        return False
    if candidates & PROTECTED_BINARIES:
        return False
    if (candidates & STATEFUL_BINARIES) or (_extract_simulated_service(cmdline) is not None):
        return False
    if is_docker_proxy_binary(name, cmdline):
        return False
    return _is_known_dev_candidates(candidates)


def check_termination_allowed(
    pid: int,
    name: str,
    confirm_data_service: bool = False,
    self_pid: int | None = None,
    parent_pid: int | None = None,
    cmdline: list[str] | None = None,
    is_docker_proxy: bool = False,
    confirm_custom_service: bool = False,
) -> GuardrailDecision:
    """Evaluate termination invariants A, B, Docker proxy routing, and custom-binary opt-in."""
    effective_self_pid = os.getpid() if self_pid is None else self_pid
    effective_parent_pid = os.getppid() if parent_pid is None else parent_pid

    # Invariant A: Self, parent, kernel/OS PIDs, and protected system/IDE binaries
    if pid is None:
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.SYSTEM_PROTECTED,
            reason=(
                "Blocked by Invariant A: Socket has no owning PID (pid=None), typically a "
                "kernel-managed TIME_WAIT/FIN_WAIT cooldown state."
            ),
            requires_confirmation=False,
            guidance=(
                "No user-space process owns this socket. Wait for the OS TCP cooldown window "
                "to expire or bind your replacement service only after the port clears."
            ),
        )

    if pid in PROTECTED_PIDS:
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.SYSTEM_PROTECTED,
            reason=(
                f"Blocked by Invariant A: PID {pid} is a protected OS/kernel system PID "
                f"(protected set: {sorted(PROTECTED_PIDS)})."
            ),
            requires_confirmation=False,
            guidance=(
                "Never terminate kernel or init PIDs (0, 1, 4). Inspect which service or "
                "kernel subsystem holds the port before taking manual host-level action."
            ),
        )

    if pid == effective_self_pid:
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.SYSTEM_PROTECTED,
            reason=(
                f"Blocked by Invariant A: PID {pid} is the active portsentry-mcp server "
                "process itself (self-termination prohibited)."
            ),
            requires_confirmation=False,
            guidance=(
                "Do not terminate the MCP server process. Reconfigure the target application "
                "to use a different port or restart the MCP client session if needed."
            ),
        )

    if pid == effective_parent_pid:
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.SYSTEM_PROTECTED,
            reason=(
                f"Blocked by Invariant A: PID {pid} is the parent host/session process "
                "that launched portsentry-mcp."
            ),
            requires_confirmation=False,
            guidance=(
                "Terminating the parent process would sever the active AI assistant/IDE "
                "session. Choose a non-conflicting port for your dev server instead."
            ),
        )

    candidates = _normalize_binary_candidates(name)
    if not candidates and cmdline and isinstance(cmdline[0], str):
        candidates = _normalize_binary_candidates(cmdline[0])

    if candidates & PROTECTED_BINARIES:
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.SYSTEM_PROTECTED,
            reason=(
                f"Blocked by Invariant A: '{name}' (PID {pid}) is a protected system, "
                "container runtime, or IDE binary."
            ),
            requires_confirmation=False,
            guidance=(
                "Protected OS daemons, container engines, and IDEs (VS Code, Cursor, sshd, "
                "dockerd) cannot be killed by portsentry-mcp. Stop the specific service or "
                "configure your app to bind a different port."
            ),
        )

    # Invariant B: Stateful databases and message brokers require explicit confirmation
    simulated_service = _extract_simulated_service(cmdline)
    if (candidates & STATEFUL_BINARIES) or (simulated_service is not None):
        service_label = simulated_service or name
        if not confirm_data_service:
            return GuardrailDecision(
                allowed=False,
                classification=SafetyClassification.STATEFUL_DATA_SERVICE,
                reason=(
                    f"Blocked by Invariant B: '{name}' (PID {pid}) is a stateful data service "
                    f"({service_label}). Abrupt termination risks data corruption or dropped "
                    "transactions."
                ),
                requires_confirmation=True,
                guidance=(
                    f"Explain to the developer that {service_label} on PID {pid} is a stateful "
                    "database/broker. Ask for explicit confirmation, and only then re-run "
                    "free_port_safely with confirm_data_service=True (or stop it via its "
                    "service manager)."
                ),
            )
        return GuardrailDecision(
            allowed=True,
            classification=SafetyClassification.STATEFUL_DATA_SERVICE,
            reason=(
                f"Stateful data service '{name}' (PID {pid}, service={service_label}) "
                "cleared via explicit confirm_data_service=True."
            ),
            requires_confirmation=False,
            guidance=(
                "Send graceful termination first so the data service can flush buffers and "
                "close connections cleanly before any forced escalation."
            ),
        )

    # Docker proxy processes must be resolved to containers, never killed raw
    if is_docker_proxy or is_docker_proxy_binary(name, cmdline):
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.DOCKER_CONTAINER,
            reason=(
                f"Blocked raw OS termination: '{name}' (PID {pid}) is a Docker port-forwarding "
                "proxy. Killing the proxy binary does not cleanly stop the container and can "
                "disrupt Docker Desktop networking for all containers."
            ),
            requires_confirmation=False,
            guidance=(
                "Use docker_inspector.find_containers_by_port(port) and "
                "docker_inspector.stop_container_safely(container_id) to stop the owning "
                "container and check its RestartPolicy (Invariant E)."
            ),
        )

    if _is_known_dev_candidates(candidates):
        return GuardrailDecision(
            allowed=True,
            classification=SafetyClassification.SAFE_DEV_PROCESS,
            reason=(
                f"Process '{name}' (PID {pid}) is a recognized dev runtime/supervisor "
                "(SAFE_DEV_PROCESS) and is cleared for graceful termination."
            ),
            requires_confirmation=False,
            guidance=(
                "Resolve any reloader supervisor tree in the same working directory, terminate "
                "gracefully first, wait up to 3 seconds, and escalate only if still alive."
            ),
        )

    if not (confirm_custom_service or _env_confirm_custom_service()):
        return GuardrailDecision(
            allowed=False,
            classification=SafetyClassification.CUSTOM_SERVICE,
            reason=(
                f"Blocked unknown/custom binary: '{name}' (PID {pid}) is not a recognized "
                "dev runtime or supervisor. Stopping an unverified custom/production service "
                "requires explicit opt-in confirmation."
            ),
            requires_confirmation=True,
            guidance=(
                f"Explain to the developer that '{name}' (PID {pid}) is a custom or "
                "unrecognized binary. Ask for explicit confirmation, then re-run "
                "free_port_safely with confirm_custom_service=True (or set "
                "PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1)."
            ),
        )

    opt_in_source = (
        "confirm_custom_service=True"
        if confirm_custom_service
        else "PORTSENTRY_CONFIRM_CUSTOM_SERVICE"
    )
    return GuardrailDecision(
        allowed=True,
        classification=SafetyClassification.CUSTOM_SERVICE,
        reason=(
            f"Custom/unknown process '{name}' (PID {pid}) cleared via explicit {opt_in_source}."
        ),
        requires_confirmation=False,
        guidance=(
            "Send graceful termination first, wait up to 3 seconds, and escalate only if "
            "still alive."
        ),
    )


__all__ = [
    "DEV_SUPERVISORS",
    "DOCKER_PROXY_BINARIES",
    "GuardrailDecision",
    "PROTECTED_BINARIES",
    "PROTECTED_PIDS",
    "STATEFUL_BINARIES",
    "SafetyClassification",
    "check_termination_allowed",
    "classify_process",
    "is_dev_supervisor",
    "is_docker_proxy_binary",
]
