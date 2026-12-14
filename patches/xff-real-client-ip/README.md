# Real client IP behind Cloudflare (Trojan/WS) — diagnosis + patch

## What the node logs actually said

Node `5.75.200.188` (`cx33-nbg1-11`), single listener `*:443` (pid 297527):

```
344,316 × [Warning] common/protocol/http: received "X-Forwarded-For" from 172.71.12.198:10814
          but "sockopt.trustedXForwardedFor" is not configured; ignoring it and using the real remote address
          06:01:25 UTC → 20:07:42 UTC, continuous, journald suppressed=0
0       × [Error] ignored potentially forged "X-Forwarded-For"
5,190   distinct Cloudflare peers in 30 min (172.68.x, 172.71.x, 162.158.x)
0       × CheckLimit Reject in 24h
```

Read that as: **for every WS request in that window the trusted list was empty.**
If `trustedXForwardedFor` had been live we would see the `forged` error line instead
(that branch fires when the list is non-empty but the named header is missing), or silence.
Zero `forged` lines + 344k `not configured` lines = the core never had the field.

So the panel/DB path is fine (verified: `internal/model/node/server.go:154`,
`getServerConfigLogic.go:128`, node `api/panel/server.go:185` all use the same
`trustedXForwardedFor` key), and `mapSockopt` → `SocketSettings` is correct in the
repo. What is deployed does not match the repo: the binary carries the fork's
`ApplyTrustedXForwardedFor` (warning string present) but behaves as if the WS
listener never received `SocketSettings`. The listener-side wiring is
`transport/internet/websocket/hub.go:133` (`socketSettings: streamSettings.SocketSettings`),
which arrived with the fork pin bump in `00a496c` (2026-11-26).

**Action 1 (production fix): rebuild + redeploy the node, then re-check the warning count.**
The patch below does not fix a stale binary — it fixes the hole that opens once
XFF actually starts being applied.

## The hole this patch closes

`ApplyTrustedXForwardedFor` trusted `X-Forwarded-For[0]`:

```go
if idx := strings.IndexByte(value, ','); idx >= 0 { value = value[:idx] }  // first element
```

Cloudflare *appends* the real client after whatever the client sent, so
`X-Forwarded-For: 1.2.3.4` from a user arrives as `1.2.3.4, <real>` → index 0 is
attacker-controlled. `device_limit: 10` becomes self-serve.

Fix: prefer the **value** of a single-value client header (`CF-Connecting-IP`,
`True-Client-IP`, `X-Real-IP`) when it is named in `trustedXForwardedFor`.
Those are set by the proxy, not appendable by the client. `X-Forwarded-For`
handling is left byte-for-byte unchanged, so no existing behaviour or test moves.

## Apply

```bash
git clone https://github.com/wyx2685/xray-core && cd xray-core
git checkout 0061c59f331a            # the pin from archnet-node/go.mod
bash /path/to/patches/xff-real-client-ip/apply.sh "$PWD"
```

`apply.sh` rewrites `common/protocol/http/headers.go` (idempotent, exact-string
replace), drops in `xff_cdn_test.go`, then runs
`go test ./common/protocol/http/ -run 'XForwardedFor|XFF'`.

Then bump the pin in `archnet-node/go.mod` and rebuild.

## Verify on the node after redeploy

```bash
journalctl -u archnets --since "10 min ago" | grep -c "trustedXForwardedFor\" is not configured"   # must be 0
journalctl -u archnets --since "10 min ago" | grep -c "forged"                                     # must be 0
# panel → server → online users: IPs must be Iranian ISP space, not 172.68/172.71/162.158/104.167
```

## Phase 2 (not in this patch, needs a proto change)

Header *presence* is still the only trust gate — no check that the peer is actually
Cloudflare. Full hardening needs:

1. `transport/internet/config.proto`: `repeated string trusted_proxy_cidr = N;` on `SocketConfig`
   (+ `infra/conf/transport_sockopt.go` mapping, protoc regen).
2. `hub.go`: skip `ApplyTrustedXForwardedFor` unless `conn.RemoteAddr()` is inside that CIDR set.
3. Panel: `node.Sockopt.TrustedProxyCIDR []string` → `mapSockopt` passthrough, ship CF's
   published ranges (`cloudflare.com/ips-v4`, `ips-v6`).

With CIDRs in hand, the XFF fallback should also walk right-to-left skipping trusted
hops instead of taking index 0 — that handles CF + origin-nginx chains correctly.
