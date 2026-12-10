#!/usr/bin/env bash
# Fetch the ISO/PAS 15118-202 ESDP ASN.1 schema into this directory as
# ESDPExtensions.asn. The file is not committed (it is ISO-hosted material);
# run this once after cloning. The codec in ../codec.py loads it at runtime.
#
# The download is verified against a pinned SHA-256 so a changed upstream file
# fails loudly instead of silently altering the wire format. See
# UPSTREAM_NOTE.md for provenance and the runtime adaptation.
#
# Requires: bash, curl, and sha256sum or shasum.
#
# Usage:
#   ./fetch_esdp_schema.sh
#   ESDP_ASN_SRC=/path/to/ESDPExtensions.asn ./fetch_esdp_schema.sh   # skip download
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ESDP_URL="https://standards.iso.org/iso/pas/15118/-202/ed-1/en/ESDPExtensions.asn"
EXPECTED_SHA256="bb58a78a277efd24da17a5e3e349f27bdf1d5315ea6464d6150f419c4fb9b759"
OUT="${SCRIPT_DIR}/ESDPExtensions.asn"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
TMP="${WORK}/ESDPExtensions.asn"

if [ -n "${ESDP_ASN_SRC:-}" ]; then
    cp -f "${ESDP_ASN_SRC}" "${TMP}"
else
    echo ">> fetching ${ESDP_URL}"
    curl -fSL --retry 3 --retry-delay 2 -o "${TMP}" "${ESDP_URL}"
fi

if command -v sha256sum >/dev/null 2>&1; then
    ACTUAL="$(sha256sum "${TMP}" | cut -d' ' -f1)"
else
    ACTUAL="$(shasum -a 256 "${TMP}" | cut -d' ' -f1)"
fi

if [ "${ACTUAL}" != "${EXPECTED_SHA256}" ]; then
    echo "ERROR: ESDPExtensions.asn SHA-256 mismatch" >&2
    echo "  expected ${EXPECTED_SHA256}" >&2
    echo "  actual   ${ACTUAL}" >&2
    echo "The upstream schema changed; review it before updating the pin." >&2
    exit 1
fi

cp -f "${TMP}" "${OUT}"
echo ">> wrote ${OUT}"
