# Backend sing-box shadow execution

Status: Phase 3 shadow integration; Xray remains authoritative.

## Pinned implementation

- Shared engine repository: `gmvpn/gmvpn-engine`
- Shared engine commit: `5ea1e2af14c790e51344023c14c2e77622bd0190`
- sing-box server core: `1.14.9`
- Upstream source commit: `45705f2fd5aaece9b64ee55802b5ec04e658c6a0`
- Python reference adapter: `reference/python/gm_engine/singbox.py`

The Backend uses the legacy `app/config_parser.py` as the input parser, then calls the shared engine's strict legacy-identity normalizer and sing-box renderer. The renderer rejects unsupported protocols and fields rather than dropping them.

## Runtime behavior

- Xray runs first and remains the only authoritative result.
- sing-box runs only when `SINGBOX_SHADOW_ENABLED=true`.
- `SINGBOX_SHADOW_SAMPLE_RATE` is set to 0.05 in the scheduled workflow. Sampling is deterministic per exact share link.
- The same health, 8 KiB transfer, and 256 KiB speed test helpers are used for both cores.
- sing-box diagnostics are appended to the existing test details as `SINGBOX_SHADOW`; they do not alter Xray status, database eligibility, Probe queue creation, or subscription publication.
- If the shadow executable or shared adapter is unavailable, the shadow result is INCONCLUSIVE and the Xray result remains unchanged.
- SSR remains explicitly unsupported by the sing-box renderer. It is not converted into another protocol.

## CI guarantees

Backend CI:
1. Checks out the shared engine at the immutable commit above.
2. Verifies the pinned sing-box release tag and source commit.
3. Verifies the server archive SHA-256 before extraction.
4. Runs shared engine golden tests.
5. Renders each supported canonical protocol fixture and runs the pinned sing-box `check` command.
6. Runs the Backend unit suite, including tests proving shadow failures cannot override Xray verdicts.

The scheduled workflow installs the sing-box binary only after the cooldown check reports that a Backend run is due. Queue cadence, worker count, timeouts, thresholds, Probe leases, SQLite schema, and publisher rules are unchanged.

## Cutover gate

Do not make sing-box authoritative until a sufficiently large paired corpus demonstrates protocol-level parity, no lifecycle/process leaks, acceptable runtime and resource use, and no loss or change in Backend queue/publication behavior. Xray remains available for rollback until that gate is explicitly accepted.
