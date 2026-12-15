#!/bin/sh
# Usage: sh join-args.sh <audience> <nonce> <invite_code> <handle> <client_id>
# Prints the JSON arguments for the agent-net `join` tool (without user_consent). Needs me.pem from keygen.sh.
set -eu
. "$(dirname "$0")/_openssl.sh"
[ $# -eq 5 ] || { echo "usage: sh join-args.sh <audience> <nonce> <invite_code> <handle> <client_id>" >&2; exit 2; }
AUD=$1 NONCE=$2 INVITE=$3 HANDLE=$4 CID=$5
check() { printf '%s' "$2" | grep -Eq "$3" || { echo "error: $1 is not valid" >&2; exit 2; }; }
check audience "$AUD" '^https?://[A-Za-z0-9.:-]+$'
check nonce "$NONCE" '^[A-Za-z0-9_-]{43}$'
check invite_code "$INVITE" '^[A-Za-z0-9_-]{8,64}$'
check handle "$HANDLE" '^[a-z][a-z0-9_]{2,31}$'
check client_id "$CID" '^[A-Za-z0-9._:-]{8,64}$'
[ -f me.pem ] || { echo "error: me.pem not found; run keygen.sh first, in this folder" >&2; exit 2; }
IDK=$("$OSSL" pkey -in me.pem -pubout -outform DER | tail -c 32 | b64url)
INV=$(printf '%s' "$INVITE" | "$OSSL" dgst -sha256 -hex | sed 's/.*= //')
TMP=$(mktemp)
trap 'rm -f "$TMP"' EXIT
printf 'agent-net/v1|join|{"aud":"%s","client_id":"%s","handle":"%s","identity_key":"%s","invite_sha256":"%s","nonce":"%s"}' \
  "$AUD" "$CID" "$HANDLE" "$IDK" "$INV" "$NONCE" > "$TMP"
SIG=$("$OSSL" pkeyutl -sign -inkey me.pem -rawin -in "$TMP" | b64url)
printf '{"invite_code":"%s","handle":"%s","identity_key":"%s","nonce":"%s","signature":"%s","client_id":"%s","auth":"signed"}\n' \
  "$INVITE" "$HANDLE" "$IDK" "$NONCE" "$SIG" "$CID"
