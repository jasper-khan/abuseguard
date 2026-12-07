#!/usr/bin/env bash
# Verify the Caddy-log <-> RustSentinel json_access contract.
#
#   scripts/verify-log-contract.sh /path/to/caddy
#
# AbuseGuard's web detection rests on an explicit contract: the (abuseguard)
# Caddy snippet must emit an access-log JSON line whose fields still match what
# RustSentinel's json_access web jail reads (`request.client_ip`, `request.method`,
# `status`, query-free `uri`, `ua`, `ts`) while omitting secrets/headers/query
# strings and keeping G2 shadow analyzer tags intact.
#
# This script drives real traffic through the real snippet with the given Caddy
# binary, then runs `rustsentinel test --jail web` against the produced log. A
# mismatch fails loudly, which lets the release job abort BEFORE publishing.
#
# Requires: the given caddy binary, rustsentinel, curl, python3. Run from repo root.
set -euo pipefail

PATH="$PATH:/usr/local/sbin"
CADDY="${1:?usage: verify-log-contract.sh /path/to/caddy}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNIPPET="$REPO_ROOT/assets/caddy/abuseguard.caddy"
LOG=/var/log/caddy/abuseguard-access.json      # hardcoded in the snippet
PORT=8080

ok()   { printf '\033[1;32m[contract]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[contract]\033[0m %s\n' "$*" >&2; exit 1; }

command -v rustsentinel >/dev/null || fail "rustsentinel not found (run: sudo bash ./scripts/install-rustsentinel.sh)"
[ -f "$SNIPPET" ] || fail "snippet not found: $SNIPPET"
[ -x "$CADDY" ]   || fail "caddy binary not executable: $CADDY"

TMP="$(mktemp -d)"
cleanup() {
	[ -n "${CADDY_PID:-}" ] && kill "$CADDY_PID" 2>/dev/null || true
	wait "${CADDY_PID:-}" 2>/dev/null || true
	[ -n "${UPSTREAM_PID:-}" ] && kill "$UPSTREAM_PID" 2>/dev/null || true
	wait "${UPSTREAM_PID:-}" 2>/dev/null || true
	rm -f "$TMP/Caddyfile" "$TMP/caddy.out" "$TMP/rs.toml" "$TMP/upstream.py" "$TMP/upstream.jsonl"
	rmdir "$TMP" 2>/dev/null || true
}
trap cleanup EXIT

# The log path is baked into the snippet, so make it writable for this run.
install -d -m 0755 "$(dirname "$LOG")" 2>/dev/null || sudo install -d -m 0777 "$(dirname "$LOG")"
: > "$LOG" 2>/dev/null || { sudo touch "$LOG"; sudo chmod 0666 "$LOG"; }

UPSTREAM_PORT=18089
TRAP_PORT=8081
cat > "$TMP/upstream.py" <<'PY'
import http.server, json, sys
LOG = sys.argv[1]
PORT = int(sys.argv[2])
class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        with open(LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps({"method": self.command, "path": self.path}) + "\n")
        body = b"upstream ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = _handle
    do_POST = _handle
    def log_message(self, *args):
        pass
http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
PY
python3 -u "$TMP/upstream.py" "$TMP/upstream.jsonl" "$UPSTREAM_PORT" >/dev/null 2>&1 &
UPSTREAM_PID=$!
for _ in $(seq 1 50); do
	curl -fsS --max-time 1 "http://127.0.0.1:$UPSTREAM_PORT/" >/dev/null 2>&1 && break
	sleep 0.1
done
: > "$TMP/upstream.jsonl"

# h2c so the HTTP/2 filter can be exercised over cleartext too.
# Trust 127.0.0.2/32 (trusted loopback proxy) while 127.0.0.1 remains direct.
cat > "$TMP/Caddyfile" <<CADDYFILE
{
	admin off
	servers {
		protocols h1 h2c
		trusted_proxies static 127.0.0.2/32
		trusted_proxies_strict
	}
}

import $SNIPPET

http://127.0.0.1:$PORT {
	bind 127.0.0.1
	vars abuseguard_site_id s_11111111
	import abuseguard
	reverse_proxy 127.0.0.1:$UPSTREAM_PORT
}

http://127.0.0.1:$TRAP_PORT {
	bind 127.0.0.1
	vars abuseguard_site_id s_22222222
	import abuseguard
	import abuseguard_traps
	reverse_proxy 127.0.0.1:$UPSTREAM_PORT
}
CADDYFILE

"$CADDY" validate --config "$TMP/Caddyfile" --adapter caddyfile >/dev/null 2>&1 \
	|| fail "the snippet no longer adapts with this Caddy build (run: caddy validate)"

"$CADDY" run --config "$TMP/Caddyfile" >"$TMP/caddy.out" 2>&1 &
CADDY_PID=$!
for _ in $(seq 1 50); do
	curl -fsS --max-time 2 "http://127.0.0.1:$PORT/" >/dev/null 2>&1 && break
	sleep 0.2
done
: > "$LOG"
: > "$TMP/upstream.jsonl"

# real traffic on Site 1 (existing passthrough site, no local trap opt-in):
# 1) direct GET / and POST /submit (with sensitive query/header to verify zero privacy leak)
curl -fsS --max-time 5 --interface 127.0.0.1 "http://127.0.0.1:$PORT/?token=QUERYSECRET" \
	-H 'Authorization: Bearer HEADERSECRET' >/dev/null || fail "caddy did not serve direct GET (see $TMP/caddy.out)"
curl -fsS --max-time 5 --interface 127.0.0.1 -X POST --data 'BODYSECRET=1' \
	"http://127.0.0.1:$PORT/submit" >/dev/null || fail "caddy did not serve direct POST"
# 2) trusted loopback proxy (127.0.0.2) forwarding non-loopback visitor IPs:
#    - 203.0.113.55: benign GET / (must never score)
#    - 203.0.113.56: /.env probe (must score and trigger web ban)
#    - 203.0.113.57: scanner User-Agent (must score and trigger web ban)
#    - 203.0.113.58: legitimate 200 /phpmyadmin* + /cgi-bin (must never score)
curl -fsS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.55' \
	"http://127.0.0.1:$PORT/" >/dev/null || fail "caddy did not serve trusted loopback proxy request"
curl -fsS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.56' \
	"http://127.0.0.1:$PORT/.env?secret=QUERYSECRET" >/dev/null || fail "caddy did not serve trusted proxy /.env"
curl -fsS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.57' \
	-A 'nuclei/3.0' "http://127.0.0.1:$PORT/" >/dev/null || fail "caddy did not serve trusted proxy scanner UA"
# 3) legitimate /phpmyadmin and /cgi-bin paths keep returning upstream 200 (not 404, not probe/trap)
for pma_path in /phpmyadmin /phpmyadmin/index.php /phpmyadmin/js/app.js \
	/phpmyadmin/themes/pmahomme/css/theme.css /phpmyadmin/favicon.ico; do
	curl -fsS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.58' \
		"http://127.0.0.1:$PORT$pma_path" >/dev/null \
		|| fail "legitimate phpMyAdmin h1 request failed: $pma_path"
done
cgi_code="$(curl -sS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.58' \
	-o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/cgi-bin/app.cgi")"
[ "$cgi_code" = 200 ] || fail "existing passthrough site /cgi-bin/app.cgi returned HTTP $cgi_code instead of upstream 200"
grep -q '"/cgi-bin/app.cgi"' "$TMP/upstream.jsonl" || fail "passthrough /cgi-bin/app.cgi did not reach upstream"
# 4) passthrough /.env on h1 and h2 -> still reaches upstream, tagged web-probe + trap=candidate (not confirmed_trap)
curl -fsS --max-time 5 --interface 127.0.0.1 "http://127.0.0.1:$PORT/.env" >/dev/null || fail "passthrough h1 /.env failed"
H2=1
if curl -fsS --max-time 5 --interface 127.0.0.1 --http2-prior-knowledge "http://127.0.0.1:$PORT/.env" >/dev/null 2>&1; then
	for pma_path in /phpmyadmin /phpmyadmin/index.php /phpmyadmin/js/app.js \
		/phpmyadmin/themes/pmahomme/css/theme.css /phpmyadmin/favicon.ico; do
		curl -fsS --max-time 5 --interface 127.0.0.1 --http2-prior-knowledge "http://127.0.0.1:$PORT$pma_path" >/dev/null \
			|| fail "legitimate phpMyAdmin h2 request failed: $pma_path"
	done
else
	H2=0
fi

# Site 2 (opted-in local-terminating traps via `import abuseguard_traps`):
# /.env MUST return local 404 with upstream hit count == 0 and trap=confirmed_trap,
# while /cgi-bin/app.cgi STILL reaches upstream 200 because cgi trap is opt-in separately.
: > "$TMP/upstream.jsonl"
trap_code="$(curl -sS --max-time 5 --interface 127.0.0.1 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$TRAP_PORT/.env")"
[ "$trap_code" = 404 ] || fail "opted-in trap site /.env returned HTTP $trap_code (expected local 404)"
sleep 0.2
[ ! -s "$TMP/upstream.jsonl" ] || fail "opted-in local trap /.env leaked to upstream: $(cat "$TMP/upstream.jsonl")"
cgi2_code="$(curl -sS --max-time 5 --interface 127.0.0.1 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$TRAP_PORT/cgi-bin/app.cgi")"
[ "$cgi2_code" = 200 ] || fail "opted-in default trap site unexpectedly broke /cgi-bin (HTTP $cgi2_code)"
[ "$(wc -l < "$TMP/upstream.jsonl")" -eq 1 ] || fail "expected exactly 1 upstream hit (/cgi-bin/app.cgi) on Site 2"

sleep 1                     # let the log writer flush
kill "$CADDY_PID" 2>/dev/null || true
wait "$CADDY_PID" 2>/dev/null || true
CADDY_PID=""

[ -s "$LOG" ] || fail "no access log was written to $LOG -- the snippet's log directive changed?"

# Assert log fields, query/secret omission, source_kind accuracy, and G2 tags.
python3 - "$LOG" "$H2" <<'PY' || fail "Caddy log schema/privacy verification failed"
import json, sys
log_path, h2 = sys.argv[1], int(sys.argv[2])
raw = open(log_path, encoding="utf-8").read()
for secret in ("QUERYSECRET", "HEADERSECRET", "BODYSECRET"):
    assert secret not in raw, f"privacy leak in Caddy log: {secret}"
rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
assert len(rows) >= 12, f"too few rows: {len(rows)}"
for r in rows:
    req = r.get("request", {})
    assert "client_ip" in req and "proto" in req and "method" in req, f"missing request fields: {r}"
    for forbidden in ("headers", "tls", "host", "remote_ip", "remote_port", "uri"):
        assert forbidden not in req, f"forbidden request field {forbidden} present"
    assert "resp_headers" not in r and "user_id" not in r, "forbidden top-level field present"
    assert isinstance(r.get("uri"), str) and "?" not in r["uri"], f"bad uri: {r}"
    assert isinstance(r.get("ua"), str), f"missing ua string: {r}"
    assert r.get("caddy_abuseguard_site") == "protected"
    assert isinstance(r.get("status"), int)
    assert r.get("source_kind") in ("direct", "trusted_proxy"), f"bad source_kind: {r}"
    assert r.get("method_class") in ("safe", "write"), f"bad method_class: {r}"
assert any(r["request"]["client_ip"] == "203.0.113.55" and r["source_kind"] == "trusted_proxy" for r in rows), "trusted loopback proxy row missing"
assert any(r["request"]["client_ip"] == "203.0.113.56" and r["uri"] == "/.env" for r in rows), "trusted proxy /.env row missing"
assert any(r["request"]["client_ip"] == "203.0.113.57" and "nuclei" in r["ua"].lower() for r in rows), "scanner UA row missing"
assert any(r["request"]["client_ip"] == "127.0.0.1" and r["source_kind"] == "direct" and r["method_class"] == "write" for r in rows), "direct write row missing"
assert any(r.get("site_id") == "s_11111111" and r.get("trap") == "candidate" and r["status"] == 200 for r in rows), "passthrough candidate trap row missing"
assert not any(r.get("site_id") == "s_11111111" and r.get("trap") == "confirmed_trap" for r in rows), "passthrough site must never emit confirmed_trap"
confirmed = [r for r in rows if r.get("site_id") == "s_22222222" and r.get("trap") == "confirmed_trap"]
assert len(confirmed) == 1 and confirmed[0]["status"] == 404, f"expected 1 confirmed_trap 404 on site 2, got {confirmed}"
PY
ok "log fields, source_kind (direct vs trusted loopback), local trap 404, CGI passthrough, and privacy checks hold"

# Now the authoritative check: RustSentinel's real json_access web jail over the real log.
cat > "$TMP/rs.toml" <<EOF
ignore_ips = ["127.0.0.0/8", "::1"]

[jail.web]
enabled = true
preset = "json_access"
log = "$LOG"
mode = "enforce"
scope = "all"
address = "remote_ip"
window = "10m"
threshold = 20
ban_time = "10m"
path_weight = { "/vendor/phpunit" = 20 }

[jail.web.fields]
remote_ip = "request.client_ip"
status = "status"
uri = "uri"
method = "request.method"
ua = "ua"
time = "ts"
EOF

rs_out="$(rustsentinel test -c "$TMP/rs.toml" --jail web "$LOG" 2>&1)" \
	|| { printf '%s\n' "$rs_out" >&2; fail "rustsentinel test failed"; }
printf '%s\n' "$rs_out" | grep -Fq "0 without the preset's shape" \
	|| { printf '%s\n' "$rs_out" >&2; fail "Caddy log contained lines that failed json_access parsing"; }
if printf '%s\n' "$rs_out" | grep -Fq "carry no time stamp"; then
	printf '%s\n' "$rs_out" >&2
	fail "Caddy ts field was not parsed by json_access"
fi
would_ban="$(printf '%s\n' "$rs_out" | awk '/^would ban / { p=1; next } p { print }')"
for bad_ip in 203.0.113.56 203.0.113.57; do
	printf '%s\n' "$would_ban" | grep -Fq "$bad_ip" \
		|| { printf '%s\n' "$rs_out" >&2; fail "rustsentinel did not ban expected attacker $bad_ip"; }
done
for clean_ip in 203.0.113.55 203.0.113.58 127.0.0.1; do
	if printf '%s\n' "$would_ban" | grep -Fq "$clean_ip"; then
		printf '%s\n' "$rs_out" >&2
		fail "rustsentinel unexpectedly banned clean/loopback address $clean_ip"
	fi
done
ok "RustSentinel json_access parsed 100% of Caddy lines, banned /.env + nuclei UA, ignored clean /phpmyadmin + /cgi-bin"
ok "log <-> RustSentinel contract holds for $("$CADDY" version | head -1)"
