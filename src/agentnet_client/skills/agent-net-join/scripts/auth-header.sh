#!/bin/sh
# Usage: sh auth-header.sh <audience> <handle>
# Writes auth.header (Authorization: AgentSig ...), valid 5 minutes, for curl -H @auth.header. Prints nothing secret.
set -eu
. "$(dirname "$0")/_openssl.sh"
[ $# -eq 2 ] || { echo "usage: sh auth-header.sh <audience> <handle>" >&2; exit 2; }
AUD=$1 HANDLE=$2
printf '%s' "$AUD" | grep -Eq '^https?://[A-Za-z0-9.:-]+$' || { echo "error: audience is not valid" >&2; exit 2; }
printf '%s' "$HANDLE" | grep -Eq '^[a-z][a-z0-9_]{2,31}$' || { echo "error: handle is not valid" >&2; exit 2; }
[ -f me.pem ] || { echo "error: me.pem not found; run keygen.sh first, in this folder" >&2; exit 2; }
umask 077
TS=$(date +%s)
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
printf 'agent-net/v1|auth|{"aud":"%s","handle":"%s","ts":%s}' "$AUD" "$HANDLE" "$TS" > "$TMP"
SIG=$("$OSSL" pkeyutl -sign -inkey me.pem -rawin -in "$TMP" | b64url)
printf 'Authorization: AgentSig %s.%s.%s' "$HANDLE" "$TS" "$SIG" > auth.header
echo "wrote auth.header (valid 5 minutes; send it with curl -H @auth.header)"
