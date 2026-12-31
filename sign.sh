#!/bin/sh
# Sign signatures.json so GTP Security will accept it.
#
# From 3.206.0 the plugin fetches signatures.json.sig alongside the feed and
# refuses the feed outright if it does not verify against a trusted key --
# NinjaScanner's behaviour, and the right one. Refusing is safe because
# 3.205.0 gave the plugin an offline digest set to fall back to, so a
# rejected feed costs sensitivity rather than all detection.
#
# That cuts both ways: UNTIL THIS IS RUN AND THE .sig IS PUSHED, every site on
# 3.206.0 or later runs on the offline set alone. Sign before rolling out.
#
# Needs the private half of the key in the plugin's GTP_Security_Own_Plugins
# KEYS list. Run it on the Mac that holds that key, not in a container.
#
#   ./sign.sh                       # uses ~/.ssh/id_ed25519
#   ./sign.sh ~/.ssh/gtp_signing    # or name the key
#
# The namespace is NOT optional. The plugin asks for 'gtp-signatures' and the
# manifest path asks for 'manifest'; signing the feed under the manifest
# namespace produces a file that verifies for neither, on purpose, so that a
# signature made for one job can never count for the other.

set -e

KEY="${1:-$HOME/.ssh/id_ed25519}"
HERE="$(cd "$(dirname "$0")" && pwd)"
NAMESPACE="gtp-signatures"

if [ ! -f "$KEY" ]; then
    echo "No private key at $KEY" >&2
    echo "Pass the path as the first argument, e.g. ./sign.sh ~/.ssh/gtp_signing" >&2
    exit 1
fi

if ! command -v ssh-keygen >/dev/null 2>&1; then
    echo "ssh-keygen is not on this machine - run this on the Mac holding the key" >&2
    exit 1
fi

cd "$HERE"

# build-hashes.py reads signatures.json, so the digests must match what is
# about to be signed. Regenerate and fail if that leaves hashes.json dirty.
python3 build-hashes.py >/dev/null
if ! python3 build-hashes.py --check >/dev/null 2>&1; then
    echo "hashes.json could not be brought up to date" >&2
    exit 1
fi

rm -f signatures.json.sig
ssh-keygen -Y sign -f "$KEY" -n "$NAMESPACE" signatures.json

# ssh-keygen writes <file>.sig next to the file.
if [ ! -f signatures.json.sig ]; then
    echo "ssh-keygen did not produce signatures.json.sig" >&2
    exit 1
fi

# Verify it before pushing, against the public half of the same key, so a
# wrong key or namespace is caught here rather than by 175 client sites.
PUB="$(ssh-keygen -y -f "$KEY")"
printf '%s %s\n' "signing@gtp" "$PUB" > /tmp/gtp-allowed-signers.$$
if ssh-keygen -Y verify -f /tmp/gtp-allowed-signers.$$ -I "signing@gtp" \
        -n "$NAMESPACE" -s signatures.json.sig < signatures.json >/dev/null 2>&1; then
    echo "signatures.json.sig verifies under namespace '$NAMESPACE'"
else
    rm -f /tmp/gtp-allowed-signers.$$
    echo "The signature does NOT verify - not pushing a file the fleet will reject" >&2
    exit 1
fi
rm -f /tmp/gtp-allowed-signers.$$

echo
echo "Check this key is in GTP_Security_Own_Plugins::KEYS:"
echo "  $PUB"
echo
echo "Then: git add signatures.json hashes.json signatures.json.sig && git commit && git push"
echo "The plugin reads the v1 branch, so push there."
