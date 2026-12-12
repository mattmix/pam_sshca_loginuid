#!/bin/bash
# Makes the certificates that the unit tests read. The private keys are thrown
# away, so running this replaces everything in tests/data.
set -eu
out="$(cd "$(dirname "$0")/.." && pwd)/tests/data"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

key() { ssh-keygen -q -N '' -C "$1" -f "$1" "${@:2}"; }
key ca -t ed25519
key rsa_ca -t rsa -b 3072
key ecdsa_ca -t ecdsa -b 256
key other_ca -t ed25519
key user -t ed25519

# cert FILE CA KEY_ID [OPTION...]
cert() {
    name=$1 ca=$2 id=$3
    shift 3
    cp user.pub "$name.pub"
    ssh-keygen -q -s "$ca" -I "$id" -z 7 -V 20260101:20260102 "$@" "$name.pub"
}
user() { cert "$@" -n root -O extension:loginuid@example.com=alice; }
user alice ca oidc-alice@example.com
user alice_rsa rsa_ca oidc-alice@example.com -t rsa-sha2-256
user alice_ecdsa ecdsa_ca oidc-alice@example.com
user forged other_ca oidc-alice@example.com
user bob ca oidc-bob@example.com

mkdir -p "$out"
cp ca.pub rsa_ca.pub ecdsa_ca.pub user.pub ./*-cert.pub "$out"
