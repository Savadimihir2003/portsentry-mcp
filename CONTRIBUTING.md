# Contributing to portsentry-mcp

Thanks for helping make port recovery safer for AI-assisted development.

## Ground rules

1. **Read before writing.** The guardrail layer is security-sensitive. Understand `guardrails.py`, `os_inspector.py`, and the caller in `server.py` before changing termination behaviour.
2. **Never weaken an invariant silently.** If a change affects Invariants A–E, add or update tests that prove the block, confirmation gate, tree resolution, PID-reuse check, or Docker warning still holds.
3. **Never write to stdout.** stdout carries MCP JSON-RPC frames. Log to stderr only. A stray `print()` breaks the client connection.
4. **Keep policy pure.** `guardrails.py` must not import `psutil` or `docker`; it should stay deterministic and unit-testable.

## Setup

```bash
git clone https://github.com/Savadimihir2003/portsentry-mcp.git
cd portsentry-mcp
uv sync
```

Requires Windows, Python 3.10+, and [uv](https://docs.astral.sh/uv/).

## Verification before a pull request

Run all of these from the repository root:

```bash
uv run pytest -v
uv build
```

The suite must pass on Windows. The stdio integration test spawns the real server and fails if stdout is redirected or the FastMCP constructor regresses.

For changes to termination, process-tree, Docker, or socket logic, also run the live demo:

```bash
uv run python demo_showcase/chaos_orchestrator.py
```

Open <http://127.0.0.1:8080> and confirm:

- Scenario 1 frees `5050` and `Restart NexusAPI v2.0` returns HTTP 200.
- Scenario 2 does **not** respawn after AI recovery.
- Scenario 3 detects the IPv6 listener.
- Scenario 4 blocks without confirmation and clears with it.
- Scenario 5 stays hard-blocked and the orchestrator stays alive.

## Repository layout

```text
src/portsentry_mcp/
  server.py             FastMCP tools and stdio entrypoint
  guardrails.py         pure classification and termination policy
  os_inspector.py       psutil socket/process inspection and termination
  docker_inspector.py   Docker SDK inspection and lifecycle
tests/
  test_guardrails.py    Invariants A, B, Docker proxy routing
  test_os_inspector.py  AccessDenied, UDP, TIME_WAIT, trees, PID reuse
  test_docker_inspector.py  Offline daemon, restart policies, cleanup
  test_server.py        Tool-layer routing and entrypoint safety
  test_stdio_integration.py  Real MCP handshake
demo_showcase/
  chaos_orchestrator.py Five live scenarios + telemetry API
  worker_app.py         Configurable target service
  dashboard.html        Zero-dependency dark dashboard
```

## Adding a tool

1. Keep the public surface focused; the project intentionally exposes five tools.
2. Return Markdown with a clear **AI guidance** section.
3. Route all destructive actions through `guardrails.check_termination_allowed` or the Docker API.
4. Add tests for the happy path, the blocked path, and degraded dependencies.

## Changing the protected lists

`PROTECTED_BINARIES`, `STATEFUL_BINARIES`, and `DEV_SUPERVISORS` are policy data. Unknown or custom binaries outside `DEV_SUPERVISORS` are blocked by default and require explicit opt-in confirmation (`confirm_custom_service=True` or `PORTSENTRY_CONFIRM_CUSTOM_SERVICE=1`), while `PROTECTED_BINARIES` remain hard-blocked and `STATEFUL_BINARIES` require `confirm_data_service=True`. Add a parametrized test for each new entry and confirm that protected entries cannot be terminated even with `force=True`, `confirm_data_service=True`, or `confirm_custom_service=True`.

## Release process

1. Update `CHANGELOG.md` with the release notes and date.
2. Align the version string across `pyproject.toml`, `src/portsentry_mcp/__init__.py`, and `server.json`.
3. Run `uv run pytest -v` and `uv build` on Windows to verify tests and package archives.
4. `.github/workflows/release.yml` is prepared for `windows-latest` CI/release execution (`workflow_dispatch` or `v*` tag push) to validate, build, and (on `v*` tags) publish via PyPI Trusted Publishing.

## Style

- Python 3.10+ syntax, type hints on public functions.
- Prefer dataclasses over untyped dictionaries for structured results.
- Catch specific exceptions (`psutil.NoSuchProcess`, `psutil.AccessDenied`, `docker.errors.APIError`); avoid bare `except`.
- Keep comments about *why*, not *what*.

## Reporting issues

Include:

- Windows version and build
- Python version and `portsentry-mcp` version
- The full Markdown output of `inspect_port` for the affected port
- Whether Docker was running
- The exact MCP client and configuration

Do not paste secrets, full environment dumps, or unrelated process command lines.
