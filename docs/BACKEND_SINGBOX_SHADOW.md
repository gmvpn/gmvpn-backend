# Backend dual-core execution

Status: the current Backend test runner contains both sing-box and Xray execution paths. This document supersedes the older sing-box-only description.

## Runtime selection

- The pinned sing-box executable is the primary test core for supported legacy share links and native sing-box configurations.
- Explicit native Xray configurations are routed to the Xray auxiliary core.
- If sing-box cannot represent a legacy descriptor because of an explicitly unsupported protocol/feature, the runner may attempt the Xray adapter.
- A native start failure, remote connection failure, DNS failure or download failure is not silently retried through another core. Fallback is for representation/capability rejection, not for hiding runtime failures.
- Unsupported protocol/feature or unavailable required core is INCONCLUSIVE. It must not be counted as a remote-server FAIL, increase a server fail streak, or be published as a bad endpoint.
- Both engines use the common local SOCKS test inlet and shared health, download-speed and cleanup pipeline. The result records the engine actually used (test_core).

## Pinned implementations

- sing-box: 1.14.9, installed by the Backend workflow.
- Xray: pinned executable/source configured by the Backend build/runtime.
- Shared parser and renderers: gm_engine.singbox and gm_engine.xray.

## CI and runtime guarantees

Backend CI must cover:
1. Sing-box primary dispatch for supported legacy and native sing-box fixtures.
2. Explicit native Xray dispatch.
3. Xray fallback only on sing-box capability/representation rejection.
4. No fallback after a native startup, DNS, connectivity or download failure.
5. INCONCLUSIVE outcomes do not increment remote endpoint failure counters.
6. The result persists the actual engine identity and test stage.
7. Queue cadence, worker limits, Probe leases, thresholds and publisher rules remain unchanged by engine selection.

CI schema validation is not a live-server connectivity test. Protocol-specific runtime support remains conditional on the pinned core accepting the generated native config and completing a proxied transfer.

## Canonical matrix

The cross-component protocol and evidence matrix is maintained in gmvpn/goatvpn/gm-engine/CAPABILITY_MATRIX.md. It is the source of truth for GoatVPN, Probe and Backend. Do not maintain a second independent protocol-support table here.
