#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * The wire protocol is defined in eclipse-server (docs/PROTOCOL.md and
 * the event reference in docs/API.md). eclipse-agent keeps a copy of
 * PROTOCOL.md; this check fails when the copy differs from the server
 * version pinned in ci/pins.sh (SERVER_REF), or when agent and server
 * state different protocol versions.
 *
 *   ci/check-protocol.sh SERVER_CHECKOUT
 *
 * SERVER_CHECKOUT is the eclipse-server repository at SERVER_REF. To take
 * a protocol change: update SERVER_REF in ci/pins.sh, copy docs/PROTOCOL.md over and
 * change the agent in the same commit.
 */
HEADER
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: ci/check-protocol.sh SERVER_CHECKOUT" >&2; exit 2; }
root=$(cd "$(dirname "$0")/.." && pwd)
srv=$1

die() { echo "[protocol] FAIL: $*" >&2; exit 1; }

[ -f "$srv/docs/PROTOCOL.md" ] || die "no docs/PROTOCOL.md in $srv"
diff -u "$srv/docs/PROTOCOL.md" "$root/docs/PROTOCOL.md" \
  || die "docs/PROTOCOL.md differs from eclipse-server at $(sed -n 's/^SERVER_REF=//p' "$root/ci/pins.sh" 2>/dev/null || echo '?')"

agent=$(sed -n 's/.*kProtocolVersion *= *\([0-9]*\).*/\1/p' "$root/agent/src/version.hpp" | head -1)
server=$(sed -n 's/^const ProtocolVersion *= *\([0-9]*\).*/\1/p' "$srv/server/internal/version/version.go")
[ -n "$agent" ] && [ -n "$server" ] || die "could not read the protocol versions"
[ "$agent" = "$server" ] || die "agent speaks protocol $agent, server $server"
echo "[protocol] ok: PROTOCOL.md matches, both speak protocol $agent"
