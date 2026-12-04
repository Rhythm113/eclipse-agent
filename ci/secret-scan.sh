#!/usr/bin/env bash
: <<'HEADER'
/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Secret scan of a directory tree, run on every repository before a
 * commit (ci/split-repos.sh) and in CI. Fails on files that hold or look
 * like secrets: private keys, tokens, password files, crypt and argon2
 * hashes, otpauth URIs, database URLs with a password, filled-in secret
 * settings. Prints the file and line number, never the matched text.
 *
 *   ci/secret-scan.sh DIR
 *
 * A finding that is test data on purpose (a fixed key in a unit test)
 * goes in ALLOW below as "path:pattern-name", with the reason.
 */
HEADER
set -euo pipefail

[ $# -eq 1 ] || { echo "usage: ci/secret-scan.sh DIR" >&2; exit 2; }
dir=$(cd "$1" && pwd)

: <<'NOTE'
/* name|extended regular expression */
NOTE
PATTERNS=(
  'private-key|-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
  'github-token|(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}'
  'aws-key|AKIA[0-9A-Z]{16}'
  'slack-token|xox[abprs]-[A-Za-z0-9-]{10,}'
  'ed25519-seed|ed25519-seed:[A-Za-z0-9+/=_-]{20,}'
  'crypt-hash|\$(1|5|6|y|2[aby])\$[^$ ]{0,16}\$[./A-Za-z0-9]{20,}'
  'argon2-hash|\$argon2(id|i|d)\$v=[0-9]+\$[^ "]{30,}'
  'otpauth|otpauth://[a-z]+/[^ "]*secret=[A-Z2-7]{16,}'
  'db-url-password|(postgres|postgresql|mysql)://[^:/@ "]+:[^@ "]{4,}@'
  'bearer|[Bb]earer [A-Za-z0-9._-]{30,}'
)

: <<'NOTE'
/* Findings that are fixtures on purpose: path relative to DIR, then the
   pattern name, each with its reason:
   - master_test.go, test_ssh.cpp: Argon2id test vectors of the public
     test passwords written next to them ("correct horse battery staple").
   - seed.sh: fuzz seed corpus, made-up hashes in command payloads.
   - master.hpp: the hash format shown in a comment.
   - qr_test.go: a made-up TOTP secret encoded as a QR code.
   - cfnet_test.go: a PEM private key header around "AAAA", which the test
     pastes as the origin pull CA to check that it is refused.
   - Certificates.tsx: the placeholder text of the private key box. */
NOTE
ALLOW=(
  'server/internal/master/master_test.go:argon2-hash'
  'agent/tests/test_ssh.cpp:argon2-hash'
  'agent/fuzz/seed.sh:argon2-hash'
  'agent/src/ssh/master.hpp:argon2-hash'
  'server/internal/qr/qr_test.go:otpauth'
  'server/internal/cfnet/cfnet_test.go:private-key'
  'web/src/pages/Certificates.tsx:private-key'
)

: <<'NOTE'
/* Files that must never be in a repository, whatever they contain. */
NOTE
BAD_NAMES='dev-admin-password.txt|initial-admin-password|test-secret.txt|token.txt|secret.key|*.key|*.p12|*.pfx|id_rsa|id_ed25519|id_ecdsa|.env|*.tfstate|release-signing-key.pem'

fail=0
allowed() {
  local a
  for a in "${ALLOW[@]}"; do [ "$a" = "$1" ] && return 0; done
  return 1
}

while IFS= read -r -d '' f; do
  rel=${f#"$dir"/}
  base=$(basename "$f")
  IFS='|' read -ra names <<<"$BAD_NAMES"
  for n in "${names[@]}"; do
    if [[ "$base" == $n ]]; then
      echo "[scan] forbidden file: $rel"
      fail=1
    fi
  done
  for p in "${PATTERNS[@]}"; do
    name=${p%%|*}
    re=${p#*|}
    lines=$(grep -nIE -- "$re" "$f" 2>/dev/null | cut -d: -f1 | paste -sd, - || true)
    [ -n "$lines" ] || continue
    if allowed "$rel:$name"; then continue; fi
    echo "[scan] $name: $rel line $lines"
    fail=1
  done
done < <(find "$dir" \( -name .git -o -name node_modules \) -prune -o -type f -print0)

if [ "$fail" -ne 0 ]; then
  echo "[scan] FAIL: possible secrets above; move them out (and rotate them) or allow test data with a reason" >&2
  exit 1
fi
echo "[scan] ok: no secrets found in $dir"
