#!/usr/bin/env python3
"""Rewrite ApplyTrustedXForwardedFor in an xray-core checkout so a trusted
single-value client header (CF-Connecting-IP / True-Client-IP / X-Real-IP) wins
over the spoofable X-Forwarded-For[0].

Idempotent: re-running on an already patched file is a no-op.
Usage: patch_headers.py <path-to-xray-core-repo>
"""
import re
import sys
import pathlib

NEW = '''// singleValueClientIPHeaders are set to a single, proxy-authoritative value by the
// reverse proxy / CDN in front of us. A client cannot append to them the way it can
// append to X-Forwarded-For, so the value is safe to trust once the header name is
// listed in sockopt.trustedXForwardedFor.
var singleValueClientIPHeaders = []string{"CF-Connecting-IP", "True-Client-IP", "X-Real-IP"}

func isSingleValueClientIPHeader(name string) bool {
\tfor _, h := range singleValueClientIPHeaders {
\t\tif strings.EqualFold(h, name) {
\t\t\treturn true
\t\t}
\t}
\treturn false
}

// ApplyTrustedXForwardedFor returns remoteAddr overridden by the client IP reported by
// a trusted proxy. A trusted single-value header (CF-Connecting-IP, True-Client-IP,
// X-Real-IP) takes precedence over X-Forwarded-For, whose leading element is
// client-controlled and therefore spoofable.
func ApplyTrustedXForwardedFor(header http.Header, trusted []string, remoteAddr net.Addr) net.Addr {
\tfor _, t := range trusted {
\t\tif !isSingleValueClientIPHeader(t) {
\t\t\tcontinue
\t\t}
\t\tv := strings.TrimSpace(header.Get(t))
\t\tif v == "" {
\t\t\tcontinue
\t\t}
\t\tif addr := net.ParseAddress(v); addr.Family().IsIP() {
\t\t\treturn &net.TCPAddr{
\t\t\t\tIP:   addr.IP(),
\t\t\t\tPort: 0,
\t\t\t}
\t\t}
\t\t// The proxy header is present but unusable: never fall back to the spoofable
\t\t// X-Forwarded-For in that case.
\t\terrors.LogError(context.Background(), `ignored unparsable "`, t, `" from `, remoteAddr, `: `, v)
\t\treturn remoteAddr
\t}

\tvalue := header.Get("X-Forwarded-For")
\tif value == "" {
\t\treturn remoteAddr
\t}
\tfor _, t := range trusted {
\t\tif len(header.Values(t)) > 0 {
\t\t\tif idx := strings.IndexByte(value, ','); idx >= 0 {
\t\t\t\tvalue = value[:idx]
\t\t\t}
\t\t\tif addr := net.ParseAddress(value); addr.Family().IsIP() {
\t\t\t\treturn &net.TCPAddr{
\t\t\t\t\tIP:   addr.IP(),
\t\t\t\t\tPort: 0,
\t\t\t\t}
\t\t\t}
\t\t\treturn remoteAddr
\t\t}
\t}
\tif len(trusted) == 0 {
\t\terrors.LogWarning(context.Background(), `received "X-Forwarded-For" from `, remoteAddr, ` but "sockopt.trustedXForwardedFor" is not configured; ignoring it and using the real remote address`)
\t} else {
\t\terrors.LogError(context.Background(), `ignored potentially forged "X-Forwarded-For" from `, remoteAddr, `: `, value)
\t}
\treturn remoteAddr
}
'''


def main() -> int:
    repo = pathlib.Path(sys.argv[1]).resolve()
    target = repo / "common/protocol/http/headers.go"
    if not target.is_file():
        print(f"not an xray-core checkout: {target} missing", file=sys.stderr)
        return 2

    src = target.read_text()
    if "singleValueClientIPHeaders" in src:
        print("already patched, nothing to do")
        return 0

    pattern = re.compile(
        r"// ApplyTrustedXForwardedFor returns.*?\nfunc ApplyTrustedXForwardedFor\(.*?\n\}\n",
        re.DOTALL,
    )
    if not pattern.search(src):
        print("ApplyTrustedXForwardedFor not found — fork moved, patch by hand", file=sys.stderr)
        return 1

    patched = pattern.sub(NEW, src, count=1)
    target.write_text(patched)
    print(f"patched {target}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
