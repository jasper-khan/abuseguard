#!/usr/bin/env bash
# Fetch, verify (SHA-256), and install RustSentinel from GitHub Releases (or a
# local binary via ABUSEGUARD_RUSTSENTINEL_BIN). Used by CI and contract tests.
set -euo pipefail

die() { printf '%s\n' "$*" >&2; exit 1; }

REPO="${ABUSEGUARD_RUSTSENTINEL_REPO:-jasper-khan/RustSentinel}"
VERSION="${ABUSEGUARD_RUSTSENTINEL_VERSION:-}"
ROOT="${DESTDIR:-}"

if [ -n "${ABUSEGUARD_RUSTSENTINEL_BIN:-}" ]; then
	[ -x "$ABUSEGUARD_RUSTSENTINEL_BIN" ] || die "not executable: $ABUSEGUARD_RUSTSENTINEL_BIN"
	install -D -m 0755 "$ABUSEGUARD_RUSTSENTINEL_BIN" "$ROOT/usr/local/sbin/rustsentinel"
	"$ROOT/usr/local/sbin/rustsentinel" --version
	exit 0
fi

case "$(uname -m)" in
	x86_64|amd64) TARGET="x86_64-unknown-linux-musl" ;;
	aarch64|arm64) TARGET="aarch64-unknown-linux-musl" ;;
	*) die "unsupported architecture: $(uname -m)" ;;
esac

if [ -z "$VERSION" ]; then
	url="$(curl -fsSL --connect-timeout 10 --max-time 30 --retry 3 --retry-delay 2 \
		-o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")" \
		|| die "failed to resolve latest RustSentinel release"
	case "$url" in
		*"https://github.com/$REPO/releases/tag/"*) ;;
		*) die "unexpected release redirect URL: $url" ;;
	esac
	tag="${url##*/}"
	[[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "unexpected RustSentinel tag: $tag"
	VERSION="${tag#v}"
else
	[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid ABUSEGUARD_RUSTSENTINEL_VERSION: $VERSION"
fi

NAME="rustsentinel-$VERSION-$TARGET"
BASE="https://github.com/$REPO/releases/download/v$VERSION"
WORK="$(mktemp -d)"
cleanup() {
	rm -f -- \
		"$WORK/SHA256SUMS" \
		"$WORK/$NAME.tar.gz" \
		"$WORK/$NAME/rustsentinel" \
		"$WORK/$NAME/rustsentinel.service"
	rmdir -- "$WORK/$NAME" "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

curl -fsSL --connect-timeout 10 --max-time 60 --retry 3 --retry-delay 2 -o "$WORK/SHA256SUMS" "$BASE/SHA256SUMS" \
	|| die "failed to download $BASE/SHA256SUMS"
curl -fsSL --connect-timeout 10 --retry 3 --retry-delay 2 -o "$WORK/$NAME.tar.gz" "$BASE/$NAME.tar.gz" \
	|| die "failed to download $BASE/$NAME.tar.gz"

expected="$(awk -v f="$NAME.tar.gz" '$2 == f { print $1; exit }' "$WORK/SHA256SUMS")"
[[ "$expected" =~ ^[[:xdigit:]]{64}$ ]] || die "SHA256SUMS missing $NAME.tar.gz"
printf '%s  %s\n' "$expected" "$WORK/$NAME.tar.gz" | sha256sum -c - >/dev/null \
	|| die "RustSentinel sha256 verification failed"

tar -xzf "$WORK/$NAME.tar.gz" -C "$WORK" "$NAME/rustsentinel" "$NAME/rustsentinel.service" \
	|| die "archive missing rustsentinel files"
install -D -m 0755 "$WORK/$NAME/rustsentinel" "$ROOT/usr/local/sbin/rustsentinel"
install -D -m 0644 "$WORK/$NAME/rustsentinel.service" "$ROOT/etc/systemd/system/rustsentinel.service"
"$ROOT/usr/local/sbin/rustsentinel" --version
