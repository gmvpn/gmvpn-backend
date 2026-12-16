# Backend sing-box-only execution

Status: sing-box is the sole authoritative Backend test core.

## Pinned implementation

- Shared engine repository: `gmvpn/gmvpn-engine`
- Shared engine commit: `5ea1e2af14c790e51344023c14c2e77622bd0190`
- sing-box server core: `1.14.9`
- Upstream source commit: `45705f2fd5aaece9b64ee55802b5ec04e658c6a0`
- Python reference adapter: `reference/python/gm_engine/singbox.py`

The Backend parses legacy share links with its input parser, normalizes them through the shared engine, and renders native sing-box configuration. Unsupported protocols and unrepresentable fields are rejected rather than silently dropped.

## Runtime behavior

- Every supported Backend config test runs through sing-box; there is no Xray execution, Xray fallback, shadow sampling, or dual-core verdict.
- sing-box performs config validation, starts the local SOCKS inbound, and is used for HTTPS health, the 8 KiB health transfer, and the 256 KiB speed measurement.
- A missing sing-box executable is INCONCLUSIVE; the Backend never falls back to another core.
- SSR remains explicitly unsupported by the sing-box renderer.
- The stored Backend core identity is `sing-box`. Probe queueing and subscription publication require a fresh sing-box PASS.
- Existing Xray-era database verdicts are not relabeled as sing-box results. They become eligible only after a new sing-box test records a PASS.

## CI guarantees

Backend CI:
1. Checks out the shared engine at the immutable commit above.
2. Verifies the pinned sing-box release tag and source commit.
3. Verifies the server archive SHA-256 before extraction.
4. Runs shared engine golden tests.
5. Renders each supported canonical protocol fixture and runs the pinned sing-box `check` command.
6. Runs Backend unit tests for the sing-box-only dispatch and existing scheduling, queue, and publication behavior.

The scheduled workflow installs the pinned sing-box binary only after the cooldown check reports that a Backend run is due. Queue cadence, worker count, timeouts, thresholds, Probe leases, SQLite schema, and publisher rules remain unchanged.
