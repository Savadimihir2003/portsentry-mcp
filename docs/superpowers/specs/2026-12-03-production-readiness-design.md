# Production Readiness Design — portsentry-mcp 0.1.0 → 1.0.0

**Status:** Proposed (awaiting your approval before any implementation)
**Branch:** `develop` → will ship to `main` as a release
**Track:** C — parallel: release hardening + UI/simulation polish
**Date:** 2026-12-03

---

## 1. Intent and the why

`portsentry-mcp` is an MCP server that lets AI coding assistants diagnose and fix local port conflicts safely, instead of guessing `lsof`/`netstat`/`taskkill`. It works today: 127 tests pass, it builds, and all five scenarios pass on Windows.

It is **not yet production-level for "anyone in the world"** because:

1. It is not on PyPI — `uvx portsentry-mcp` does not work; users must clone from GitHub.
2. Only Windows was field-verified. Cross-platform (macOS/Linux) and live Docker are headline claims but unverified.
3. Unknown binaries default to `SAFE_DEV_PROCESS`, so a custom production service not on the protected/stateful lists is killable — a real safety hole.
4. No `server.json` for MCP registry discovery, no versioning/release process, no audit persistence.

This design closes those gaps (release hardening track) while simultaneously improving the UI and simulation (demo track), because the dashboard is the public face of the safety story.

---

## 2. Goals, non-goals, anti-goals

### Goals
- Publish `portsentry-mcp` to PyPI so `uvx portsentry-mcp` works worldwide.
- Ship `server.json` MCP registry manifest.
- Verify macOS + Linux runtime and live Docker operations in CI (not just mocked).
- Close the SAFE_DEV_PROCESS hole: unknown/customer production services need explicit opt-in before termination.
- Align package version with code (`0.1.0` → `1.0.0`).
- Keep the five safety invariants A–E intact and tested throughout.
- Polish the chaos dashboard: accessibility, responsive layout, clearer scenario flow, and a "simulation mode" that runs without live ports.

### Non-goals
- Remote scanning / firewall / multi-host support (out of scope by design — local host only).
- Telemetry, persistence, or cloud features (deliberately none by design).
- Rewriting in another language or adding a GUI beyond the existing dashboard.

### Anti-goals (would make this a failure even if it technically works)
- Weakening any invariant silently (a kill that bypasses A–E).
- Breaking the stdio JSON-RPC framing (any `print()` to stdout).
- Publishing to PyPI without macOS/Linux + Docker CI passing first.

---

## 3. Constraints

- Python 3.10+, `uv`, FastMCP stdio transport (unchanged).
- `stdout` reserved for JSON-RPC; logging to stderr only.
- `guardrails.py` stays pure — no `psutil`/`docker` imports.
- Destructive actions route through `guardrails.check_termination_allowed` or Docker API only.
- Five tools maximum public surface (keep focused).
- All invariant changes require regression tests that prove the block/gate still holds.

---

## 4. Approaches considered (from earlier message)

| Approach | What it ships | Trade-off | Fit for "anyone in the world" |
|---|---|---|---|
| **A — Release-hardening first** | PyPI, `server.json`, version, CI on all OSes + live Docker, SAFE_DEV_PROCESS fix | Fastest to usable-by-world; defers UI/sim polish | High |
| **B — Demo/UI + sim first** | Accessible dashboard, responsive, sim mode, richer scenarios | Flashy but still not installable by the world | Low |
| **C — Parallel (chosen)** | Both tracks simultaneously, coordinated | More coordination; longer before anything ships, but best overall outcome | **Highest** |

**Chosen: C.** Hardening and UI/sim polish run in parallel with shared test gates, so the release and the public demo improve together. Release gating: PyPI publish is blocked until macOS/Linux + Docker CI pass.

---

## 5. The how — parts we decided (my calls, not your agreements)

These are my calls as implementer; you can correct any of them.

### Track 1 — Release hardening
1. **Version alignment:** `pyproject.toml` `version = "1.0.0"`, update `Development Status` classifier to `5 - Production/Stable`.
2. **PyPI publish:** add a `release` GitHub workflow (manual dispatch) that builds wheel + sdist and publishes to PyPI on a `release` tag. Requires all CI jobs green.
3. **`server.json`:** add an MCP registry manifest at repo root describing the server, command, and args for `uvx`/GitHub install.
4. **Cross-platform CI:** the existing matrix already defines ubuntu/macos/windows × 3.10/3.12/3.13 — make it actually run and block merge on failures (currently "not yet run" per validation doc).
5. **Live Docker CI job:** add a Docker service container to CI so `stop_container_safely`/`cleanup_zombies` are exercised live, not just mocked.
6. **SAFE_DEV_PROCESS hole:** add a `CONFIRM_CUSTOM_SERVICE` opt-in (env var or tool flag) so unknown production binaries require explicit confirmation before termination; default stays block-pending-review.
7. **Docs:** update README install section to point at PyPI once published; keep `--from git+` as fallback.

### Track 2 — UI & simulation polish
1. **Dashboard accessibility:** semantic HTML, ARIA labels, keyboard navigation, color contrast pass on the dark theme.
2. **Responsive layout:** mobile-friendly grid so the dashboard works on smaller screens.
3. **Scenario flow:** a guided "scenario wizard" (1→5) with clear entry/exit and a reset-all button.
4. **Simulation mode:** a `--sim` flag / dashboard toggle that runs scenarios against fake ports so the demo works without binding real ports or needing Docker.
5. **Audit feed polish:** exportable audit log (download as JSON) and per-scenario recovery latency summaries.
6. **Visual companion:** text mockups next to each UI change (offered per brainstorming rule; accept/decline).

### Shared
- One `CHANGELOG.md` (Keep a Changelog) tracking 0.1.0 → 1.0.0.
- `CONTRIBUTING.md` updated with the new release process and the SAFE_DEV_PROCESS confirm rule.
- Tests: every Track 1 change gets regression tests; every Track 2 UI change is verified via the stdio integration test + manual demo walkthrough.

---

## 6. What's left to the builder

- Exact PyPI account/publish credentials and whether to use Trusted Publishing (GitHub OIDC) vs API token — your call, needed before Track 1 can ship.
- Whether `CONFIRM_CUSTOM_SERVICE` is an env var, a new tool flag, or both — your call on UX.
- The dashboard visual mockups — if you want the browser visual companion, say so and I'll open it.
- Release timing: ship `main` tag + PyPI in one go, or a beta on `develop` first.

---

## 7. Calls I made (for you to check while reading)

| # | Call | Reason |
|---|------|--------|
| 1 | Chose track C (parallel) | Best overall outcome; release and demo improve together |
| 2 | Version `1.0.0` for the release | Signals production stability |
| 3 | PyPI publish gated on all-CI-green + live Docker | Prevents shipping unverified cross-platform claims |
| 4 | SAFE_DEV_PROCESS → confirm-before-kill opt-in | Closes the real safety hole without breaking existing behavior |
| 5 | Keep five tools, no new tools | Keeps public surface focused (project constraint) |

---

**Builder check:** I will dispatch a subagent to review this document before I hand it to you. Once that comes back and you approve, the next step is `writing-plans` to convert this into the executable plan (which we save in-session and continue from next time).

What's wrong or missing?