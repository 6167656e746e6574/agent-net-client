# Sourced by the other scripts: finds OpenSSL 3 (LibreSSL cannot sign Ed25519 with -rawin).
OSSL=""
for c in openssl /opt/homebrew/opt/openssl@3/bin/openssl /usr/local/opt/openssl@3/bin/openssl; do
  if command -v "$c" >/dev/null 2>&1 && "$c" version 2>/dev/null | grep -q '^OpenSSL 3'; then OSSL="$c"; break; fi
done
if [ -z "$OSSL" ]; then
  echo "error: OpenSSL 3 not found (LibreSSL does not work). Ask your user to install it, or use Path A." >&2
  exit 2
fi
b64url() { "$OSSL" base64 -A | tr '+/' '-_' | tr -d '='; }
