# ESDP ASN.1 schema provenance

`ESDPExtensions.asn` is the ISO/PAS 15118-202:2025 (ed-1) ESDP schema, named in
clause 6.4. It is hosted by ISO and is **fetched, not committed**: run
`fetch_esdp_schema.sh` in this directory once after cloning.

- Upstream: https://standards.iso.org/iso/pas/15118/-202/ed-1/en/ESDPExtensions.asn
- The script verifies a pinned SHA-256 and refuses a changed file. The same
  digest is asserted by `tests/esdp/test_codec.py`.

The fetched file is used **unmodified**. `../codec.py` adapts only the outer
`ESDPExtension` envelope in memory at load time (ID and value become OCTET
STRINGs, because `asn1tools` cannot compile the open-type `EXTENSION` class) and
compiles every concrete extension type from the official text. Nothing derived
is written to disk.

If the upstream file changes, review the diff, update `EXPECTED_SHA256` in the
script and the digest in the test together.
