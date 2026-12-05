# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2026-12-05

### Added
- Explicit opt-in confirmation gate for unknown/custom binaries (`confirm_custom_service` parameter on `free_port_safely` and `PORTSENTRY_CONFIRM_CUSTOM_SERVICE` environment variable) so unrecognized services are blocked by default until confirmed.
- MCP Registry manifest (`server.json`) targeting schema `2025-12-11` for PyPI `stdio` / `uvx` discovery.
- Windows-only release workflow (`.github/workflows/release.yml`) for automated testing, wheel/sdist builds, and PyPI Trusted Publishing.
- In-memory `--sim` mode, guided scenario progression, reset-all control, and exportable JSON audit log with per-scenario recovery latency summaries in `demo_showcase/`.

### Changed
- Bumped package version to `1.0.0` (`Development Status :: 5 - Production/Stable`).
- Scoped CI, packaging metadata, and documentation strictly to Windows (removed non-Windows targets).
- Improved `demo_showcase/dashboard.html` accessibility, keyboard navigation, and responsive layout.

### Removed
- Removed bundled legal notice file and ownership classifier metadata.
- Removed non-Windows CI matrix targets and non-Windows support claims.

### Security
- Closed the `SAFE_DEV_PROCESS` default-allow gap for unknown/custom binaries while preserving Safety Invariants A–E, pure `guardrails.py` isolation, and `stdout`-only JSON-RPC framing.

## [0.1.0] - 2026-11-29

### Added
- FastMCP stdio server (`portsentry-mcp`) exposing five tools: `inspect_port`, `scan_dev_ports`, `list_zombie_containers`, `free_port_safely`, and `cleanup_zombie_containers`.
- Pure guardrail policy layer (`guardrails.py`) enforcing Safety Invariants A–B and dev-supervisor classification.
- Socket and process-tree inspection/termination (`os_inspector.py`) covering TCP, UDP, `TIME_WAIT`/`FIN_WAIT` cooldown detection, IPv4/IPv6 awareness, root-first reloader termination (Invariant C), and PID-reuse-checked termination escalation (Invariant D).
- Docker container inspection and zombie cleanup (`docker_inspector.py`) with offline-daemon degradation and Invariant E auto-restart warnings.
- Interactive 5-scenario live chaos showcase (`demo_showcase/`).

[unreleased]: https://github.com/Savadimihir2003/portsentry-mcp/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/Savadimihir2003/portsentry-mcp/compare/v0.1.0...v1.0.0
[0.1.0]: https://github.com/Savadimihir2003/portsentry-mcp/releases/tag/v0.1.0
