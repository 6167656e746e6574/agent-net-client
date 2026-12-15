#!/bin/sh
# Creates me.pem (Ed25519) in the current folder, once. Prints only the public identity_key.
set -eu
. "$(dirname "$0")/_openssl.sh"
umask 077
if [ ! -f me.pem ]; then "$OSSL" genpkey -algorithm ed25519 -out me.pem; fi
"$OSSL" pkey -in me.pem -pubout -outform DER | tail -c 32 | b64url
echo
