# Backend Hiddify Core execution

Status: the Backend test dispatcher uses the pinned Hiddify Core bridge as its primary parser and runtime when `HIDDIFY_CORE_BRIDGE_BIN` is configured by the scheduled workflow.

## Primary engine

- Hiddify Core is pinned to `hiddify/hiddify-core@aabc19ac44a7137f9f809ca781a1a086116dd999`, matching the Core revision used by GoatVPN/Probe.
- The bridge calls the Core's official `Parse`, `StartService`, `OutboundsInfo` and `DownloadTest` RPCs. It does not reimplement the Hiddify parser or translate ordinary share links through the Backend's custom protocol parser.
- Speed measurement uses the Core's official Cloudflare DownloadTest API with `size=524288` (512 KiB) and `parallel=1`. The bridge waits for the final `download_speed` value in the outbound stream; the initial RPC acknowledgement is not treated as a speed result.
- Health acceptance remains independent: the bridge checks HTTPS 204 against the two existing independent endpoints and verifies a complete 8 KiB transfer through the Core's loopback mixed inbound. A direct-internet failure is still handled by the Backend's existing direct connectivity monitor.
- Each bridge invocation uses an isolated Core process and working directory with a dynamically allocated loopback mixed-inbound port. Clash API, TUN, TUN service, system proxy, TProxy, redirect and direct listener ports are disabled for the probe process.

## Capability fallback

- Hiddify Core is attempted first for every input, including native Xray JSON.
- sing-box is attempted only when the Hiddify parser explicitly rejects the config for a representation/protocol capability reason.
- Xray is attempted only when sing-box also explicitly rejects representation/capability.
- A Hiddify Core startup error, outbound dial timeout, DNS error, health failure, HTTP error or DownloadTest failure is a test outcome, not a reason to silently switch engines.
- The actual engine is returned as `test_core`; Hiddify results also include the exact Core revision. A bridge revision mismatch is an infrastructure error and never triggers fallback.

## Runtime build

- The scheduled workflow checks out the exact Core commit with recursive submodules and uses the Go version declared by that Core's `go.mod`.
- The bridge is compiled inside the Hiddify Core module so the upstream local replace directives and pinned sing-box fork are honored.
- Linux linking uses `-checklinkname=0` for the pinned upstream OOM-profile runtime hook; this does not change the pinned Core source revision.
- The CI workflow compiles the bridge and uploads a Linux amd64 artifact. Compile success is not a live proxy-connectivity test; the first scheduled Backend execution must validate runtime behavior.

## Preserved Backend behavior

The migration does not change the queue, database schema, worker limits, Probe leases, 40 KB/s subscription threshold, subscription publication rules, or the existing tri-state PASS/FAIL/INCONCLUSIVE policy. Xray and sing-box remain temporary capability-only auxiliaries until a later evidence-based removal.
