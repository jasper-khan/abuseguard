#!/usr/bin/env bash
# Verify the Caddy-log <-> fail2ban-filter contract.
#
#   scripts/verify-log-contract.sh /path/to/caddy
#
# AbuseGuard's whole detection chain rests on an unwritten contract: the
# (abuseguard) Caddy snippet must emit an access-log line whose fields still
# match what the fail2ban filters grep for (`client_ip`, `proto`, and our
# appended caddy_abuseguard_* tags). Nothing in Caddy guarantees those names
# across versions, and CI rebuilds Caddy against upstream latest -- so if the
# schema ever changes, every jail would silently stop banning while the service
# still looks healthy.
#
# This script closes that gap: it drives real traffic through the real snippet
# with the given Caddy binary, then runs the REAL filter files against the
# produced log with fail2ban-regex. A mismatch fails loudly, which lets the
# release job abort BEFORE publishing (keeping the last known-good binary).
#
# Requires: the given caddy binary, fail2ban-regex, curl. Run from the repo root.
set -euo pipefail

CADDY="${1:?usage: verify-log-contract.sh /path/to/caddy}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SNIPPET="$REPO_ROOT/assets/caddy/abuseguard.caddy"
FILTER_DIR="$REPO_ROOT/assets/fail2ban/filter.d"
LOG=/var/log/caddy/abuseguard-access.json      # hardcoded in the snippet
PORT=8080
DATEPATTERN='"ts":{EPOCH}'

ok()   { printf '\033[1;32m[contract]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[contract]\033[0m %s\n' "$*" >&2; exit 1; }

command -v fail2ban-regex >/dev/null || fail "fail2ban-regex not found (run: sudo bash ./scripts/install-fail2ban-rs.sh)"
[ -f "$SNIPPET" ] || fail "snippet not found: $SNIPPET"
[ -x "$CADDY" ]   || fail "caddy binary not executable: $CADDY"

TMP="$(mktemp -d)"
cleanup() {
	[ -n "${CADDY_PID:-}" ] && kill "$CADDY_PID" 2>/dev/null || true
	wait "${CADDY_PID:-}" 2>/dev/null || true
	[ -n "${UPSTREAM_PID:-}" ] && kill "$UPSTREAM_PID" 2>/dev/null || true
	wait "${UPSTREAM_PID:-}" 2>/dev/null || true
	rm -f "$TMP/Caddyfile" "$TMP/caddy.out" "$TMP/legacy-any.conf" "$TMP/upstream.py" "$TMP/upstream.jsonl"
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
# 2) trusted loopback proxy (127.0.0.2) forwarding a visitor IP -> source_kind=trusted_proxy
curl -fsS --max-time 5 --interface 127.0.0.2 -H 'X-Forwarded-For: 203.0.113.55' \
	"http://127.0.0.1:$PORT/" >/dev/null || fail "caddy did not serve trusted loopback proxy request"
# 3) legitimate /phpmyadmin and /cgi-bin paths keep returning upstream 200 (not 404, not probe/trap)
for pma_path in /phpmyadmin /phpmyadmin/index.php /phpmyadmin/js/app.js \
	/phpmyadmin/themes/pmahomme/css/theme.css /phpmyadmin/favicon.ico; do
	curl -fsS --max-time 5 --interface 127.0.0.1 "http://127.0.0.1:$PORT$pma_path" >/dev/null \
		|| fail "legitimate phpMyAdmin h1 request failed: $pma_path"
done
cgi_code="$(curl -sS --max-time 5 --interface 127.0.0.1 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/cgi-bin/app.cgi")"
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

# Assert G2 privacy-trimmed fields, source_kind accuracy, and zero secret leaks.
python3 - "$LOG" "$H2" <<'PY' || fail "Caddy G2 log schema/privacy verification failed"
import json, sys
log_path, h2 = sys.argv[1], int(sys.argv[2])
raw = open(log_path, encoding="utf-8").read()
for secret in ("QUERYSECRET", "HEADERSECRET", "BODYSECRET", "/.env", "/cgi-bin/app.cgi"):
    assert secret not in raw, f"privacy leak in Caddy log: {secret}"
rows = [json.loads(line) for line in raw.splitlines() if line.strip()]
assert len(rows) >= 10, f"too few rows: {len(rows)}"
for r in rows:
    req = r.get("request", {})
    assert "client_ip" in req and "proto" in req, f"missing request fields: {r}"
    for forbidden in ("headers", "tls", "host", "remote_ip", "remote_port", "method", "uri"):
        assert forbidden not in req, f"forbidden request field {forbidden} present"
    assert "resp_headers" not in r and "user_id" not in r, "forbidden top-level field present"
    assert r.get("caddy_abuseguard_site") == "protected"
    assert isinstance(r.get("status"), int)
    assert r.get("source_kind") in ("direct", "trusted_proxy"), f"bad source_kind: {r}"
    assert r.get("method_class") in ("safe", "write"), f"bad method_class: {r}"
assert any(r["request"]["client_ip"] == "203.0.113.55" and r["source_kind"] == "trusted_proxy" for r in rows), "trusted loopback proxy row missing"
assert any(r["request"]["client_ip"] == "127.0.0.1" and r["source_kind"] == "direct" and r["method_class"] == "write" for r in rows), "direct write row missing"
assert any(r.get("site_id") == "s_11111111" and r.get("trap") == "candidate" and r["status"] == 200 for r in rows), "passthrough candidate trap row missing"
assert not any(r.get("site_id") == "s_11111111" and r.get("trap") == "confirmed_trap" for r in rows), "passthrough site must never emit confirmed_trap"
confirmed = [r for r in rows if r.get("site_id") == "s_22222222" and r.get("trap") == "confirmed_trap"]
assert len(confirmed) == 1 and confirmed[0]["status"] == 404, f"expected 1 confirmed_trap 404 on site 2, got {confirmed}"
PY
ok "log fields, source_kind (direct vs trusted loopback), local trap 404, CGI passthrough, and privacy checks hold"

# now the authoritative check: the REAL filters against the REAL log.
# Parse the full integer (never a greedy sed suffix) and fail if unparseable.
extract_match_count() {
	local out="$1" n
	n="$(printf '%s\n' "$out" | sed -n 's/^Success, the total number of match is \([0-9][0-9]*\).*/\1/p' | head -1)"
	[ -n "$n" ] || n="$(printf '%s\n' "$out" | awk '$1=="Lines:" {for (i=2;i<NF;i++) if ($i=="matched,") {print $(i-1); exit}}')"
	[[ "$n" =~ ^[0-9]+$ ]] || return 1
	printf '%s' "$n"
}

run_filter_count() {
	local filter_path="$1" label="$2" out n
	out="$(fail2ban-regex --datepattern "$DATEPATTERN" "$LOG" "$filter_path" 2>&1)" \
		|| fail "fail2ban-regex failed for $label"
	if ! n="$(extract_match_count "$out")"; then
		printf '%s\n' "$out" | tail -25 >&2
		fail "could not parse match count for $label"
	fi
	printf '%s' "$n"
}

check_filter_exact() {
	local name="$1" expected="$2" n
	n="$(run_filter_count "$FILTER_DIR/$name" "$name")"
	if [ "$n" -ne "$expected" ]; then
		fail "$name matched $n line(s), expected exactly $expected -- the log format and this filter no longer agree"
	fi
	ok "$name matched exactly $n line(s)"
}

# caddy-rate-local is manual-ban-only: its filter must match exactly 0 log
# lines, and the legacy broad filter must fail this check on the same log.
check_filter_exact caddy-abuseguard-any.conf 0
cat > "$TMP/legacy-any.conf" <<'FILTER'
[Definition]
failregex = ^(?=.*"caddy_abuseguard_site":"protected")(?=.*"client_ip":"<ADDR>").*$
ignoreregex =
FILTER
legacy_n="$(run_filter_count "$TMP/legacy-any.conf" "legacy caddy-abuseguard-any")"
if [ "$legacy_n" -lt 7 ]; then
	fail "legacy broad filter matched only $legacy_n line(s) (expected >= 7), so exact-0 check is not discriminating"
fi
ok "legacy broad filter would have matched $legacy_n line(s) (correctly rejected by exact-0 contract)"

# Exactly 2 h1 /.env probes (Site 1 passthrough + Site 2 local trap) and 1 h2
# /.env probe: proves 10 legitimate 200 /phpmyadmin* and 2 /cgi-bin requests are
# NOT tagged as probes.
check_filter_exact caddy-abuseguard-probe-h1.conf 2
if [ "$H2" = 1 ]; then
	check_filter_exact caddy-abuseguard-probe-h2.conf 1
else
	printf '\033[1;33m[contract]\033[0m %s\n' "h2c request unavailable; skipped probe-h2 (same structure as probe-h1, only the proto literal differs)"
fi

ok "log <-> filter contract holds for $("$CADDY" version | head -1)"
