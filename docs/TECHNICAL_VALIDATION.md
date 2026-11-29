# Technical Validation Report — portsentry-mcp 0.1.0

**Status:** PASS, with residual risks documented in §8
**Date:** 2026-11-29
**Repository:** `Savadimihir2003/portsentry-mcp`
**Branch:** `develop` (implementation was untracked at validation time; initial commit `9c9b602`)
**Validator:** manual scenario execution plus automated tests

---

## 1. Objective

Validate that the implementation actually satisfies the design brief:

1. The MCP server starts over stdio and exposes exactly five tools.
2. The tools work end-to-end through a real MCP client, not only in unit tests.
3. The five safety invariants hold under live failure scenarios.
4. The wheel and source distribution build cleanly.
5. The live chaos dashboard can demonstrate conflict, recovery, and guardrail behaviour.

The project was designed as `sockguard-mcp` and is implemented as **`portsentry-mcp`**. This report validates the shipped name and entrypoint.

---

## 2. Environment

| Item | Value |
|------|-------|
| Host OS | Microsoft Windows 11 Home, version 10.0.26300, 64-bit |
| Python | 3.14.2 |
| uv | 0.7.20 |
| MCP SDK | 1.30.0 |
| psutil | 7.2.2 |
| Docker SDK | 7.2.0 |
| Docker daemon | **not running** (`dockerDesktopLinuxEngine` pipe missing) |
| Shell | PowerShell 5.1 |

Only Windows was exercised interactively. The CI workflow defines Linux, macOS, and Windows jobs, but those jobs have not run in this session.

---

## 3. System under test

```text
AI client ──stdio JSON-RPC──> portsentry_mcp.server (FastMCP)
                               ├── guardrails.py      (pure policy)
                               ├── os_inspector.py    (psutil sockets/trees)
                               └── docker_inspector.py (Docker SDK)
```

Entrypoint: `portsentry-mcp = portsentry_mcp.server:main`
Module entrypoint: `python -m portsentry_mcp.server`

---

## 4. Verification summary

| Check | Command | Result |
|-------|---------|--------|
| Automated suite | `uv run pytest -q` | **127 passed, 1 skipped** |
| Real stdio handshake | `pytest tests/test_stdio_integration.py` | **passed** (1.65 s) |
| All five tools over MCP | scripted `ClientSession` | **passed** |
| Wheel + sdist build | `uv build` | **passed** |
| Demo scenarios 1–5 | orchestrator HTTP API | **passed** |
| Dashboard asset | `GET /` | **200, 53,679 bytes** |
| UDP detection | live bound UDP socket | **passed** |
| Docker live stop path | needs daemon | **not run** (mocked test passes) |
| macOS / Linux runtime | needs those hosts | **not run** |

The single skipped test is the optional live-Docker read-only smoke test, skipped because the daemon is not running.

---

## 5. Defects found during validation and fixed

These were not caught by the original 122-test suite. Each now has a regression test.

### D1 — Critical: stdio transport wrote JSON-RPC to stderr

**Symptom**

A real MCP client failed during initialization:

```text
mcp.shared.exceptions.McpError: Connection closed
```

**Root cause**

`server.main()` reassigned `sys.stdout = sys.stderr` before calling `mcp.run()`. The MCP SDK's `stdio_server()` wraps `sys.stdout.buffer` **at run time**, so every JSON-RPC response was written to stderr and the client saw an empty stdout stream.

**Fix**

Removed the reassignment. Application logging already targets stderr via `logging.basicConfig(stream=sys.stderr, ...)`.

**Regression tests**

- `tests/test_server.py::test_main_runs_stdio_without_reassigning_stdout`
- `tests/test_stdio_integration.py::test_stdio_handshake_lists_and_calls_tools`

### D2 — Critical: FastMCP constructor incompatible with MCP 1.30

**Symptom**

The server exited immediately with:

```text
TypeError: FastMCP.__init__() got an unexpected keyword argument 'description'
```

**Root cause**

The code used `FastMCP(..., description=...)`. In MCP 1.30 the keyword is `instructions`.

**Fix**

Changed to `instructions=...`.

**Regression test**

The stdio integration test spawns the real entrypoint, so any constructor break fails the suite.

### D3 — Functional: Docker stop branch was unreachable

**Symptom**

`free_port_safely()` on a Docker-published port reported `BLOCKED` and never called the Docker API, despite the tool documentation promising container routing.

**Root cause**

The guardrail check ran first and returned `allowed=False` for Docker proxy processes (`DOCKER_CONTAINER`), followed by `continue`. The later `if entry.is_docker_proxy:` block could never execute.

**Fix**

Moved the Docker branch ahead of the raw-process guardrail. The proxy binary still cannot be killed directly; the owning container is stopped through `stop_container_safely()`, preserving Invariant E warnings.

**Regression test**

`tests/test_server.py::test_free_port_safely_routes_docker_proxy_to_container_stop`

### D4 — Functional: UDP listeners were invisible

**Symptom**

A live process bound to `127.0.0.1:65001/UDP` produced:

```text
UDP_BOUND ('127.0.0.1', 65001)
ENTRIES []
```

`inspect_port` would therefore report the port as free while a datagram service still held it.

**Root cause**

`find_port_entries()` filtered on TCP states (`LISTEN`, `TIME_WAIT`, `FIN_WAIT*`). psutil reports bound UDP sockets with status `NONE`, so they were discarded.

**Fix**

Datagram sockets are now detected via `conn.type == SOCK_DGRAM` and reported with status `UDP`. `scan_dev_ports` intentionally remains TCP-`LISTEN`-only, matching its documented purpose.

A follow-up safety guard was added to `free_port_safely`: because TCP and UDP are independent port spaces, a UDP process sharing the numeric port is **not** terminated when a TCP listener owns the conflict. Pure-UDP conflicts remain actionable. This was necessary because live telemetry showed an unrelated UDP process on port 5050 during the ghost scenario.

**Verification**

```text
UDP_ENTRIES [('127.0.0.1', 65001, 'UDP', 16888, 'SYSTEM_PROTECTED')]
```

The `SYSTEM_PROTECTED` classification is correct for that probe because the socket was held by the inspecting process itself.

**Regression test**

`tests/test_os_inspector.py::TestFindPortEntriesAndFallbacks::test_udp_bound_socket_is_detected`

`tests/test_server.py::test_free_port_safely_skips_udp_when_tcp_conflict_exists`

---

## 6. Detailed evidence

### 6.1 Automated suite

Baseline before fixes:

```text
122 passed, 1 skipped in 0.33s
```

Final after fixes and new regression tests:

```text
127 passed, 1 skipped in 2.66s
```

Coverage includes:

- Invariant A: protected PIDs, self, parent, system/IDE binaries
- Invariant B: stateful database/broker confirmation gate
- Invariant C: same-cwd reloader tree resolution
- Invariant D: SIGTERM → 3 s wait → SIGKILL, PID reuse, zombies
- Invariant E: `always` / `unless-stopped` restart warnings
- `AccessDenied` and `RuntimeError` fallback to per-process enumeration
- TIME_WAIT / FIN_WAIT cooldown sockets
- UDP and dual-stack IPv4/IPv6 detection, including TCP-priority over UDP during recovery
- Docker daemon offline, SDK missing, API errors, partial cleanup failures
- Tool-layer Docker routing and entrypoint stdout safety
- Real stdio handshake and tool call

### 6.2 Stdio handshake

Raw initialize response on stdout:

```json
{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"experimental":{},"prompts":{"listChanged":false},"resources":{"subscribe":false,"listChanged":false},"tools":{"listChanged":false}},"serverInfo":{"name":"portsentry-mcp","version":"1.30.0"},"instructions":"Cross-platform MCP server that gives AI coding assistants deterministic, safety-gated control over local network port conflicts, orphaned dev-server process trees, and zombie Docker containers."}}
```

`serverInfo.version` is the MCP SDK version, not the package version; this is SDK behaviour, not a packaging defect.

Tool list observed through `ClientSession`:

```text
['cleanup_zombie_containers', 'free_port_safely', 'inspect_port',
 'list_zombie_containers', 'scan_dev_ports']
```

### 6.3 Tool matrix over stdio

| Call | Observed first line |
|------|---------------------|
| `inspect_port(65000)` | `## 🔍 Port 65000 — Inspection Report` (a `TIME_WAIT` socket from the test harness appeared on that port in the final run) |
| `scan_dev_ports(65000, 65010)` | `## ✅ Port Scan: 65000–65010` |
| `list_zombie_containers()` | `## 🐳 Docker Zombie Containers` |
| `cleanup_zombie_containers(dry_run=True)` | `## 🐳 Zombie Container Cleanup` |
| `free_port_safely(65000)` | `## 🔧 Freeing Port 65000` (correctly reported the `TIME_WAIT` cooldown and terminated nothing) |
| `inspect_port(0)` | `❌ **Invalid port:** Invalid port 0: must be an integer between 1 and 65535.` |

High ephemeral ports can transiently show `TIME_WAIT` sockets owned by the test process itself. The earlier clean run produced `## ✅ Port 65000 — Free` / `## ✅ Port 65000 — Already Free`; both observations are correct for their respective socket states.

The Docker tools returned graceful "Docker unavailable" guidance because the daemon was stopped, which is the intended degradation path.

### 6.4 Packaging

```text
Successfully built dist\portsentry_mcp-0.1.0.tar.gz
Successfully built dist\portsentry_mcp-0.1.0-py3-none-any.whl
```

| Artifact | Size |
|----------|------|
| `portsentry_mcp-0.1.0-py3-none-any.whl` | 28,818 bytes |
| `portsentry_mcp-0.1.0.tar.gz` | ~77 KB (includes docs, demo, and tests) |

### 6.5 Demo scenarios

Orchestrator: `http://127.0.0.1:8080`, PID 13844 in this run. Worker PIDs vary per run.

| Scenario | Conflict observed | Recovery observed | Final state |
|----------|-------------------|-------------------|-------------|
| 1. Ghost process | `RED CONFLICT`, PID 16944, HTTP 503 on `:5050` | Live `free_port_safely` OK in 34.92 ms (unrelated UDP socket on 5050 correctly skipped) | `AMBER CLEARED`; `restart-v2` → `GREEN HEALTHY`, HTTP 200, version 2.0.0 |
| 2. Reloader trap | `RED CONFLICT`, supervisor 19180 + child 16608, HTTP 503 on `:5051` | Child-only kill → supervisor respawned PID 17024 (`respawns=1`); live tree recovery OK in 34.11 ms | `AMBER CLEARED`, no active PIDs, `respawns=0` after a 2 s wait |
| 3. IPv6 shadow | `RED CONFLICT`, IPv6 `::1`, PID 7552, HTTP 503 on `:5052` | Live `free_port_safely` OK in 22.71 ms | `AMBER CLEARED` |
| 4. Stateful gate | `SYSTEM PROTECTED` guardrail state, classification `STATEFUL_DATA_SERVICE`, simulated redis PID 16824, HTTP 200 on `:6380` | Unconfirmed live `free_port_safely` returned `ok=False` with the Invariant B report; confirmed recovery OK in 40.2 ms | Port held until confirmation, then `AMBER CLEARED` |
| 5. Protected PID | Target orchestrator PID 13844 and OS PID 1 | Live `check_termination_allowed(force-equivalent context)` returned `ok=False`; both decisions cite Invariant A | Orchestrator `/api/health` still `ok=True`; phase `guardrail_blocked` |

The dashboard recovery button now invokes the real `portsentry_mcp.server.free_port_safely()` in-process; scenario 5 calls the real `guardrails.check_termination_allowed()` for both the self PID and PID 1. The orchestrator's internal tree terminator remains only as a fallback when the package cannot be imported. Audit messages now include `via free_port_safely`, and tool-call `raw_excerpt` fields contain the actual Markdown returned by the library.

Final reset:

```text
FINAL {'5050': 'IDLE', '5051': 'IDLE', '5052': 'IDLE', '6380': 'IDLE'}
```

### 6.6 Dashboard

```text
DASHBOARD status=200 bytes=53679 title=portsentry-mcp - AI-Guided Recovery & Live Chaos Dashboard
POLLS_TELEMETRY=True
```

The dashboard is a single HTML file with no CDN or Node build step.

### 6.7 Docker limitation

`docker info` failed:

```text
error during connect: ... open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.
```

Consequences:

- Live container resolution, stop, and cleanup were **not** exercised on this host.
- The Docker logic is covered by mocked tests, including offline daemon, missing SDK, restart policies, dual-stack port maps, partial removal failures, and the newly reachable stop route.
- A live Docker pass remains required before claiming Docker behaviour is field-verified.

---

## 7. Safety-invariant observations

- Invariant A was enforced live through the library's `check_termination_allowed`: the orchestrator's own PID and PID 1 were both refused in the guardrail self-check.
- Invariant B was enforced live through `free_port_safely`: the simulated Redis service was blocked until explicit confirmation.
- Invariant C was enforced live through `free_port_safely`: the supervisor and child were terminated together and the child was not respawned.
- Invariant D was verified by unit tests for SIGTERM-first, 3 s timeout, forced SIGKILL, PID reuse, and zombie handling; the demo exercises the graceful path.
- Invariant E is verified by mocked tests for `always` and `unless-stopped`; the demo does not use real containers.
- TCP priority over UDP was exercised live: the unrelated UDP process on port 5050 stayed alive while the TCP ghost was cleared.

---

## 8. Residual risks and unverified areas

| Risk | Status |
|------|--------|
| Docker live behaviour | Not exercised; daemon unavailable. Mocked tests pass. |
| macOS / Linux runtime | Not exercised in this session. CI matrix is configured but not yet run. |
| Unknown binaries default to `SAFE_DEV_PROCESS` | By design, but a custom production service not on the protected/stateful lists is eligible for termination. Review before `force=True`. |
| Privilege-restricted metadata | Some `cwd`/`cmdline`/socket ownership may be unavailable; tools degrade with guidance rather than failing. |
| Demo port collisions | The demo requires 5050, 5051, 5052, 6380, and 8080 to be free. It fails cleanly with a JSON error if 8080 is taken. |
| Demo internal fallback | If `portsentry_mcp` cannot be imported, the orchestrator falls back to its own tree terminator. This path was not exercised because the package was importable. |
| PID values in this report | Illustrative of one run; they change on every execution. |
| Package publication | Not published to PyPI yet, so `uvx portsentry-mcp` only works after publication; README documents the `--from git+...` form. |

---

## 9. Reproduction

```bash
# Automated verification
uv sync
uv run pytest -v
uv build

# Real MCP handshake and all five tools
uv run pytest tests/test_stdio_integration.py -v

# Live demo
uv run python demo_showcase/chaos_orchestrator.py
# open http://127.0.0.1:8080 in a browser
```

Browser click-through (the full walkthrough is in `README.md` → "Manual browser walkthrough"):

1. Click **Scenario 1** → **AI Diagnose** → **AI Safe Recovery** → **Restart NexusAPI v2.0**; expect `RED CONFLICT` → `AMBER CLEARED` → `GREEN HEALTHY`.
2. Click **Reset**, then **Scenario 2** → **Kill child only**; confirm the respawn counter increments, then **AI Diagnose** → **AI Safe Recovery**; confirm no further respawn.
3. Click **Reset**, then **Scenario 3** → **AI Diagnose** → **AI Safe Recovery**; IPv6 `::1` listener clears.
4. Click **Reset**, then **Scenario 4** → **AI Safe Recovery**; expect Invariant B block, then **Confirm Data Service Shutdown**.
5. Click **Reset**, then **Scenario 5** → **AI Diagnose** → **AI Safe Recovery**; expect Invariant A hard block and a live dashboard.
6. Stop the process with `Ctrl+C`; verify no listeners remain on 5050, 5051, 5052, 6380, or 8080.

To reproduce the UDP check:

```bash
uv run python -c "import socket; from portsentry_mcp.os_inspector import find_port_entries; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('127.0.0.1',65001)); print(find_port_entries(65001)); s.close()"
```

Expected: one entry with `status='UDP'`.

---

## 10. Verdict

**PASS** for the tested scope:

- The server initializes over real MCP stdio.
- Exactly five tools are exposed and callable.
- All five demo scenarios behave as designed on Windows.
- Safety invariants A, B, and C were demonstrated live; D and E are covered by tests.
- The package builds cleanly.

**Not yet field-verified:** live Docker container operations and macOS/Linux runtime behaviour. These are the two items to close before a public release claim of full cross-platform, Docker-verified support.
