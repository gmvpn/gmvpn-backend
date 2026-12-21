# Backend protocol support

The backend now mirrors the Probe's multi-format ingestion and dual-core test
path. This is an adapter-coverage statement, not a claim that every remote
server is reachable or that every optional field in every subscription dialect
is implemented.

## Runtime selection

1. Native sing-box JSON/YAML and supported URI / Clash conversions are sent to
   the pinned sing-box runtime first.
2. Native Xray JSON and the Xray-specific MASQUE URI are sent to the pinned
   Xray runtime.
3. A core's schema validator is authoritative. Parse success alone never
   yields PASS.
4. Unsupported protocol/feature or unavailable core is INCONCLUSIVE. It must
   not be counted as a remote-server FAIL or used to increase the server's
   fail streak.
5. The existing shared SOCKS, health, download-speed and cleanup path is used
   after native core startup. A native start or connection failure is not
   retried through another core.

## URI adapters

| Family | Backend adapter | Runtime |
|---|---|---|
| VLESS, VMess, Trojan, Shadowsocks | Existing canonical GM Engine adapter | sing-box; Xray fallback only when the descriptor cannot be represented |
| Hysteria2, including Gecko obfuscation, TLS options, port hopping and bandwidth hints | Extended native sing-box URI adapter | sing-box |
| TUIC, AnyTLS, ShadowTLS, Hysteria v1 | Extended native sing-box URI adapter | sing-box |
| SOCKS4/5, HTTP/HTTPS, SSH, NaiveProxy | Extended native sing-box URI adapter | sing-box |
| WireGuard wg:// / wireguard:// | Extended endpoint adapter | sing-box |
| WireGuard wg-quick .conf | Interface/Peer INI adapter | sing-box endpoint + selector |
| MASQUE URI | Xray-native adapter | Xray |

`shadowsocks://` is normalized to the standard `ss://` scheme without changing its encoded payload. Unknown URI query parameters and conflicting repeated values are rejected;
the adapter does not silently discard them. MASQUE WARP mode requires an ECDSA P-256 PKCS#8/SEC1 private key and a
matching PKIX public key; invalid WARP material is reported as INCONCLUSIVE
by the native core validator.

## Native config formats

- Full sing-box JSON/YAML, a single outbound object, and outbound arrays.
- Full Xray JSON/YAML, a single outbound object, and outbound arrays.
- Clash / Clash.Meta YAML common proxy subset: VLESS, VMess, Trojan,
  Shadowsocks, Hysteria, Hysteria2, TUIC, WireGuard, SOCKS5, HTTP and SSH.
- Multiple nested Clash `select` groups are represented as a selector graph. The root group is chosen deterministically (`GLOBAL` when present, otherwise the first unreferenced group).
- Ordered `DOMAIN`, `DOMAIN-SUFFIX`, `DOMAIN-KEYWORD`, `IP-CIDR`, `IP-CIDR6`, `SRC-IP-CIDR`, `NETWORK`, `DST-PORT`, `SRC-PORT`, and final `MATCH/FINAL` rules are converted to sing-box route rules.
- Unsupported group types and rule types (including GEOIP/GEOSITE/RULE-SET), providers, DNS, TUN, listeners, scripts and sub-rules are rejected rather than silently dropped.

For native sing-box configs, supplied DNS, route, rule-set and endpoint
sections are preserved. The backend replaces inbounds with its local SOCKS
test inlet and prepends an inbound-scoped route action. Endpoint-only configs
receive the same direct + selector wrapper used by Probe. Native Xray configs
retain their config sections and receive a local SOCKS inbound plus an
inbound-specific routing rule.

## Ingestion

Telegram messages, GitHub code-search files and configured GitHub subscription
feeds now recognize the additional URI schemes, including the Shadowsocks alias. The Telegram worker uses protocol-specific terms plus targeted `http proxy`, `https proxy`, `socks proxy`, `ssh proxy`, `sing-box`, `xray config`, `clash config` and WireGuard config searches; generic HTTP URLs are not ingested as proxy links unless they carry proxy credentials. Whole native JSON/YAML and
WireGuard wg-quick documents (including DNS routing) are retained as one candidate rather than split
into individual strings. Base64 and URL-safe Base64 subscription bodies are
decoded before candidate extraction.

## Xray transport fallback

The legacy VLESS descriptor adapter preserves XHTTP and KCP header/seed parameters. Sing-box 1.14.9 rejects these transport representations, so the backend routes them to the Xray 26.10.31 renderer when the exact descriptor is supported. KCP header types are allow-listed; unsupported header types fail closed. The shared native-core matrix validates XHTTP and KCP configs with the pinned Xray executable.

## Explicit exclusions and caveats

- SSR is not converted to Shadowsocks and remains unsupported by the pinned
  sing-box/Xray adapters.
- AmneziaWG is not supported by the stock runtime integration.
- The Clash converter intentionally rejects unimplemented proxy types and
  fields instead of silently dropping them.
- Optional features remain conditional on the pinned sing-box 1.14.9 / Xray
  26.10.31 binaries accepting the generated native schema. CI validates generated
  URI configs with the actual pinned core binaries without making network requests.
- CI schema validation is not a live-server connectivity test. Physical
  Probe-device acceptance remains a separate step.

The canonical cross-component matrix for GoatVPN, Probe and Backend is maintained at:
https://github.com/gmvpn/goatvpn/blob/main/gm-engine/CAPABILITY_MATRIX.md

That matrix is the source of truth for component-specific evidence levels and
known gaps. Do not infer full runtime support from this adapter table.
