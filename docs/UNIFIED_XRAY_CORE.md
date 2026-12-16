# GMVPN Unified Xray Core Version Contract

> Historical baseline: this document describes the pre-migration Xray contract. The Backend now has a bounded sing-box 1.14.9 shadow path through `gmvpn/gmvpn-engine`, while Xray remains authoritative. Do not interpret the legacy Xray-only rules below as the current migration target. See [Backend sing-box shadow execution](BACKEND_SINGBOX_SHADOW.md) and [the shared engine repository](https://github.com/gmvpn/gmvpn-engine).

Status: implementation branch; production `main` is unchanged.

## One core, one source revision

All GMVPN environments use the same Xray Core source revision:

| Component | Pin |
|---|---|
| Xray Core release | `26.10.31` |
| Xray Core Git commit | `a4a3dff5b20c2faae567b742c172c7b95e75c083` |
| Android libXray tag | `v1.261031.0` |
| Android libXray module | `github.com/xtls/libxray` |

The libXray tag's `go.mod` pins Xray Core to pseudo-version `v1.260327.1-0.20261031132019-a4a3dff5b20c`, whose source revision is the same Xray Core commit as the `v26.10.31` release tag. The official Xray release tag resolves to the same full commit above.

The authoritative machine-readable pin is `toolchain/xray-version.env`. Keep the corresponding file in `gmvpn/goatvpn` synchronized.

## Runtime policy

- GitHub Actions installs Xray `26.10.31` and sets `TEST_CORE=xray`.
- The backend tester defaults to Xray and rejects any non-Xray `TEST_CORE` value.
- Android Probe must use libXray built from tag `v1.261031.0`.
- GoatVPN must use the same libXray tag and the checked-in AAR provenance file at `app/libs/libXray.version`.
- No fallback or secondary proxy core is permitted.
- The release and Android package are different platform artifacts, but they must derive from the same Xray Core source commit.

## Protocol compatibility

An Xray-only policy means that protocols unsupported by the pinned Xray release or by GMVPN's Xray outbound builder cannot be reported as PASS. Hysteria2 share links are converted to Xray's native Hysteria v2 outbound; ShadowsocksR is explicitly unsupported and remains INCONCLUSIVE. Unsupported configs must never be tested by a secondary core.

Each config's current result records `last_test_core`. Pre-standardization rows default to `unknown`; both subscription queries require `last_test_core='xray'`. If no Xray-verified configs remain, the publisher clears the public subscription instead of leaving a stale feed active. Publication is skipped while direct internet is unavailable.

## Required verification

1. Confirm `xray version` reports `26.10.31` in GitHub Actions.
2. Confirm the Android libXray source tag and embedded Xray Core commit match this file.
3. Run backend tests with `TEST_CORE=xray`.
4. Run protocol/config test vectors through the backend tester, Android Probe, and GoatVPN adapter.
5. Preserve BASIC test semantics, but never let historical non-Xray PASS results satisfy Xray subscription eligibility; clear the public feed if no Xray-verified configs exist.
