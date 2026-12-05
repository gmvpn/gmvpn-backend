# GMVPN Android Probe — Architecture Design

Status: design proposal with core decision; no production behavior changed.
Target device: Xiaomi Redmi Note 9S, Android 12 / MIUI 14, IranCell mobile data.
Backend baseline: `main` at the time of this design.

## 1. Goals

1. Run the existing GMVPN proxy health and download tests from a real IranCell mobile connection in Iran.
2. Keep GitHub Actions as the control plane, scheduler, durable database, and subscription publisher.
3. Use the Android phone only as an execution Probe; no laptop or inbound public port is required.
4. Ensure Probe traffic is explicitly bound to the cellular `Network`, not the phone's default network or personal VPN.
5. Preserve the existing GitHub BASIC result independently from the new mobile DPI result.
6. Start with one Probe and one config at a time. Do not change subscription eligibility until the Probe has passed acceptance tests.

## 2. Source-of-truth audit

The current production workflow `.github/workflows/scheduled-backend.yml`:
- installs sing-box 1.14.4 and Xray 26.10.31;
- sets `TEST_CORE=sing-box`;
- sets `TEST_WORKERS=1` and `PROXY_TEST_WORKERS=1`;
- sets `PROXY_TEST_HARD_TIMEOUT=120`;
- runs the scheduled backend under a repository-wide concurrency group with cancellation disabled.

The current `app/tester.py` behavior relevant to the Android implementation:
- `ConfigTester` uses sing-box when `TEST_CORE=sing-box`.
- The selected core receives a local loopback SOCKS inbound and a single proxy outbound.
- The backend resolves proxy hostnames through Cloudflare DoH at `https://1.1.1.1/dns-query`, requests A and AAAA concurrently, and prefers the first A result when available.
- Direct-connectivity monitoring checks `https://www.gstatic.com/generate_204` and `https://cp.cloudflare.com/generate_204`; both failing means direct internet is unavailable and the test is cancelled/not persisted.
- Proxy health checks use those same two 204 endpoints through a `socks5h` proxy.
- Health then verifies an 8 KiB transfer from Cloudflare, falling back to CacheFly.
- Only a successful health stage is eligible for the speed stage. The backend runs health and speed as separate stage invocations; each invocation starts and stops its own core process.
- Speed tests download 256 KiB from Cloudflare, then CacheFly as fallback. Speed-download connect, TTFB, and body-read timeouts are currently 5 seconds each. A timed-out partial body uses a fixed 5-second measurement window for diagnostic speed.
- Health 204 requests use a 3-second connect and 5-second read timeout. DoH requests use a 2-second connect and 3-second read timeout.
- Core config validation and SOCKS startup each default to a 30-second timeout (with environment-configurable lower bounds).
- A complete download passes regardless of speed; speed is a ranking/diagnostic metric, not a minimum acceptance threshold.
- If speed testing fails after health passed, the health PASS is retained and the speed metric may be unavailable.
- Each isolated stage invocation has a 120-second hard timeout and produces INCONCLUSIVE after terminating the isolated worker/core process tree. A complete health-plus-speed sequence can therefore span two stage timeouts; it is not one shared 120-second wall-clock budget.
- The current database stores BASIC outcomes in `config_checks` and updates `raw_configs.last_status`. The current publisher selects `raw_configs.last_status='pass'`. These fields must not be reused for mobile DPI results.

Relevant audited source files:
- `app/tester.py`
- `app/config_parser.py`
- `app/db.py`
- `app/subscription_publisher.py`
- `run_scheduled.py`
- `.github/workflows/scheduled-backend.yml`

## 3. Android application

Create a separate native Kotlin application, provisional package `com.gmvpn.probe`.

Initial platform targets:
- minSdk 24 (the existing phone is Android 12 / API 31);
- arm64-v8a native runtime;
- target SDK aligned with the current Android toolchain and foreground-service requirements;
- one active test at a time.

Suggested modules:
- `ProbeApp`: application initialization and process-wide network policy.
- `CellularNetworkController`: discovers and tracks the cellular Network, verifies it is cellular and IranCell where the platform exposes operator information, and binds the Probe process to it.
- `ProbeForegroundService`: persistent user-visible service, notification, polling loop, and recovery.
- `JobClient`: GitHub queue polling, lease/claim, idempotency, and result submission.
- `ProbeJobStore`: Room-backed durable job state and pending result outbox.
- `SingBoxEngine`: exact-version libbox lifecycle, config validation, start, SOCKS readiness, and stop.
- `HealthTester`: 204 checks and 8 KiB health transfer.
- `SpeedTester`: 256 KiB download, fallback, partial throughput, and timeout semantics.
- `ProbeDiagnostics`: redacted logs and per-stage timing.

## 4. Core decision: Xray across all three environments

**Decision: standardize on Xray-core for GitHub testing, Android Probe, and the user-facing GoatVPN app.**

Reasons:
- GoatVPN already integrates `libXray.aar`; keeping Xray avoids replacing the production VPN engine and rewriting its lifecycle, traffic protection, and service integration.
- The backend already installs Xray, and its tester has a core-selection path. The current workflow selects sing-box, so the test path and config builder must be switched and verified.
- Xray is the native implementation for the Xray-specific transport ecosystem, including XHTTP and REALITY combinations documented by Project X. The upstream sing-box V2Ray transport list currently documents HTTP, WebSocket, QUIC, gRPC, and HTTPUpgrade, but not XHTTP.
- Using the same Xray core family in the tester and client reduces false positives caused by differences between two protocol implementations.

Version policy:
- Pin one exact Xray-core release for Linux CI and Android libXray; do not use floating `latest` versions.
- Pinned implementation baseline: Xray-core `26.10.31`, source commit `a4a3dff5b20c2faae567b742c172c7b95e75c083`, with Android libXray tag `v1.261031.0`. The backend and GoatVPN implementation branches now carry this same version contract; keep the two machine-readable pin files synchronized.
- Android must use the official `libXray` AAR/API already integrated by GoatVPN. Do not add libbox or a second Go-based core to the same process.
- The Probe app should reuse the same core adapter/lifecycle patterns as GoatVPN where safe, while keeping Probe's process/network policy isolated.

Compatibility trade-off:
- The backend parser currently recognizes `hysteria2` and `ssr`. Xray is not a drop-in engine for those protocols. They must be explicitly classified as unsupported and excluded from Xray test jobs and subscription eligibility; never report them as Xray PASS.
- Xray supports the main V2Ray-family types relevant to the app: VLESS, VMess, Trojan, and Shadowsocks. XHTTP/REALITY compatibility must be verified with real test vectors against the pinned release.
- If retaining Hysteria2 as a first-class published protocol is a hard requirement, this Xray-only decision must be reconsidered. Do not quietly run a second engine, because that would violate the one-core parity goal.

### Implementation status (2026-12-05)

The first implementation branch now builds a separate `:probe` APK using the same checked-in `app/libs/libXray.aar` as GoatVPN. It currently verifies the active data SIM's IranCell PLMN (`43235`), binds the Probe process to the cellular Network, starts a foreground service, and verifies that libXray loads. It does **not** yet poll GitHub jobs or execute Health/Speed config tests. Do not treat this foundation APK as a completed DPI Probe.

The Xray-only backend branch also records the core used for each new config result. Subscription queries require an Xray result, so old sing-box PASS history cannot qualify. If no Xray-verified configs remain, the publisher clears the public feed (but skips writes while direct internet is offline) rather than leaving a stale sing-box-only subscription active.

## 5. Strict cellular-only network policy

This is a fail-closed requirement.

1. Request cellular network availability with `ConnectivityManager` and a `NetworkRequest` requiring `TRANSPORT_CELLULAR`.
2. Verify the selected Network is still available immediately before each job.
3. Bind the Probe process to that Network with `ConnectivityManager.bindProcessToNetwork(network)` before creating any sockets or starting libXray.
4. Keep all Probe networking in the same dedicated app process: GitHub API, direct-connectivity monitor, DoH, native core sockets, and test HTTP clients.
5. Do not create a `VpnService` for the Probe. It must not replace or compete with the user's personal VPN.
6. Never silently fall back to Wi-Fi, the default network, or the personal VPN. If cellular binding fails, the cellular Network disappears, or route verification fails, stop the job and report `INCONCLUSIVE`.
7. Before running proxy tests, perform a direct egress verification using a controlled IP-echo endpoint. The observed egress must match the cellular route, and the same check must be repeated after the test. IP echo is a sanity check, not the sole proof of route binding.
8. Test while the user's personal VPN is enabled and disabled. Android's VPN policy can prevent bypass when the active VPN does not permit it; if the phone cannot establish a direct cellular-bound path, the Probe must remain NOT READY rather than route through the VPN.

Use Android's supported per-process network binding. Android documentation states that sockets created after `bindProcessToNetwork` and hostname resolution are bound to that Network. The VPN documentation also describes binding to a specific Network as the supported way for an app to select a network outside an active VPN, subject to the VPN's bypass policy.

## 6. Test parity contract

The Android test must mirror the audited backend behavior, not invent new acceptance thresholds. Port the existing test profile to Xray-native config generation; do not convert to sing-box JSON and then assume the Xray core can consume it.

| Item | V1 behavior |
|---|---|
| Core | Xray-core 26.10.31 / source commit a4a3dff5b20c2faae567b742c172c7b95e75c083; Android libXray v1.261031.0 |
| Proxy inbound | local SOCKS, loopback only |
| DNS | Cloudflare DoH, A + AAAA, A preferred, bound to IranCell |
| Direct monitor | gstatic 204 + Cloudflare 204; both failing cancels |
| Proxy health | same 204 endpoints through SOCKS |
| Health body | 8 KiB Cloudflare, CacheFly fallback |
| Speed body | 256 KiB Cloudflare, CacheFly fallback |
| Health 204 timeout | 3 seconds connect / 5 seconds read |
| DoH timeout | 2 seconds connect / 3 seconds read |
| Speed download connect timeout | 5 seconds |
| TTFB timeout | 5 seconds |
| Body inactivity timeout | 5 seconds |
| Partial-speed window | 5 seconds on body timeout |
| Acceptance | complete health transfer; complete speed transfer is a metric, not a new speed threshold |
| Core config-check timeout | 30 seconds by default |
| SOCKS startup timeout | 30 seconds by default |
| Hard timeout | 120 seconds per isolated stage invocation |
| Parallelism | 1 |

Health and speed must remain separate engine lifecycles, as in the current backend: start core → run one stage → stop core; then, only after Health PASS, start core again for Speed. The exact endpoint list, headers, redirect policy, byte counting, TTFB/body timing boundaries, and fallback order must be ported and covered by parity tests. In particular, preserve the current behavior where a speed-stage failure does not revoke an already confirmed health PASS.

The Android HTTP implementation must preserve the backend's remote-DNS behavior for proxy requests (`socks5h` semantics). Do not accidentally resolve proxy destination hostnames on the phone before passing them to SOCKS.

## 7. Background execution and MIUI

- Run a user-visible foreground service with a persistent notification while Probe is enabled.
- Start it from an explicit user action in the app; do not rely on an unrestricted background start.
- Use `START_STICKY` where appropriate, a boot receiver for recovery where Android permits it, and WorkManager only as a recovery/reconciliation mechanism—not as the real-time test loop.
- Provide an in-app setup checklist for MIUI Autostart and battery setting set to Unrestricted/No restrictions.
- Persist the active job and result outbox before execution. On process death, mark an interrupted job INCONCLUSIVE and resume polling after restart; never assume a partially completed test passed.
- A user force-stop, device shutdown, OEM task killer, loss of cellular service, or Android policy can still stop the app. Do not promise that Android can never terminate it.

## 8. GitHub control plane and queue

Prototype queue proposal: GitHub Issues in the private `gmvpn/gmvpn-backend` repository, using dedicated labels such as `probe:queued`, `probe:running`, `probe:result`, and `probe:done`.

- The scheduled backend creates one bounded job per eligible BASIC_PASS candidate, with a unique job ID, config hash, expiry, core/version, and immutable test profile version.
- The phone polls queued issues, claims one job, and writes a lease/claim marker before testing.
- The phone posts a structured, versioned result comment and marks the job complete.
- The backend ingests results into the SQLite database through a serialized workflow.
- The phone must not write the SQLite database or the `backend-data` branch directly.
- A stale lease expires and makes an unfinished job eligible for retry.
- Duplicate result delivery is idempotent by `job_id` and `result_id`.

Authentication:
- Never embed a GitHub token in the APK or source code.
- For the prototype, use a fine-grained token scoped only to this private repository with the minimum Issues read/write permission. Enter it locally in the app and store it encrypted with Android Keystore-backed storage.
- The token must not be pasted into chat, issue comments, logs, or diagnostics.
- Revisit GitHub App/OAuth broker authentication before distributing the APK to anyone else.

GitHub Actions permissions and workflow changes are not part of this design-only commit. They will be implemented only after the queue contract and threat model are approved.

## 9. Database separation and publication gate

Do not overwrite `raw_configs.last_status`, `config_checks`, or BASIC streaks with mobile outcomes.

Add separate durable entities, for example:
- `probe_devices`: probe ID, app version, core version, last seen, operator/network metadata.
- `probe_jobs`: job ID, link hash, profile version, status, lease timestamps, retry count.
- `probe_results`: job ID, probe ID, status (`pass`, `fail`, `inconclusive`, `error`), failure stage, timings, downloaded bytes, speed, observed operator/network, tested_at, result payload hash.

The publisher must eventually require both:
- latest BASIC status = PASS; and
- a recent, valid mobile Probe PASS for the selected target network.

A mobile FAIL must not erase a BASIC PASS; a BASIC FAIL must not be upgraded by a mobile PASS. INCONCLUSIVE is not FAIL and remains eligible for retry. Define a configurable freshness TTL and retest policy before enabling the publication gate.

## 10. Acceptance tests before production integration

1. Personal VPN OFF + Wi-Fi OFF + IranCell ON: direct monitor, DoH, core, and downloads use cellular.
2. Personal VPN ON + Wi-Fi OFF + IranCell ON: same cellular egress; no request may use the personal VPN.
3. Personal VPN ON + cellular unavailable: no test starts and no fallback occurs.
4. Wi-Fi ON + cellular ON: Probe remains bound to cellular, not Wi-Fi.
5. Cellular Network changes/disconnects mid-test: job becomes INCONCLUSIVE; no PASS is persisted.
6. Compare known test vectors against the Python backend for parsing/config JSON, HTTP status, bytes, timeout stage, fallback order, partial speed, and final status.
7. Kill the app/core during a job: no false PASS; service recovers when Android permits.
8. Reboot the phone: recovery behavior is verified after the user has enabled MIUI Autostart and battery exemptions.
9. Deliver the same result twice: only one database result is applied.
10. Run the existing backend test suite and verify that the current BASIC subscription pipeline is unchanged.

## 11. Rollout

Phase A: Android app shell, cellular binding diagnostics, and route verification only.
Phase B: pinned libXray integration and one known test config.
Phase C: parity implementation for health and speed, still no production queue.
Phase D: private GitHub issue queue and result ingestion.
Phase E: separate SQLite DPI tables and reporting.
Phase F: after acceptance, enable the subscription gate requiring a fresh mobile Probe PASS.

No current BASIC tester, SQLite schema, scheduler, or subscription publisher behavior is changed by this design document.
