# ISO/PAS 15118-202 implementation tracker

## Goal

Implement ISO/PAS 15118-202:2025 as a standalone AcCCS capability. Work starts
with the Extensible SECC Discovery Protocol (ESDP) EVCC path and later expands
to the SECC path and Event Notification Protocol (ENP).

## Authority and scope

- The normative source is ISO/PAS 15118-202:2025 (en), especially clauses 6
  and 7. Where an ASN.1 table in the document differs from the official ASN.1
  schema, the schema controls per [V2G202-0040] and [V2G202-0322].
- `chgex-ext-switchev-iso15118` and EVerest are implementation references only;
  AcCCS does not inherit their provenance, fixtures, or implementation choices.
- ESDP and ENP are separate milestones. ESDP setup messages carry the
  `Multiplexed ENP` capability now; ENP message handling is deferred.
- Development is based on `upstream/development`, using the local `dash_202`
  branch. This avoids later integration churn from AcCCS's personality and
  session-lifecycle changes.

## Status

| Slice | Status | Notes |
| --- | --- | --- |
| 1. ESDP wire framing | Complete | Focused byte-level tests pass. |
| 2. ESDP ASN.1/COER codec | Complete | Codec and golden vectors pass. |
| 3. EVCC personality/configuration | Complete | Baseline and optional values are tested. |
| 4. EVCC UDP discovery lifecycle | Not started | Integrate with SDP and TCP/TLS. |
| 5. ESDP SECC support | Not started | Complementary discovery endpoint. |
| 6. ENP | Not started | Follow after ESDP is proven. |

## Slice 1: ESDP wire framing

### Completed

- [x] Add V2GTP payload types `0x2021` through `0x2024` for ISO 15118-2 and
  ISO 15118-20 payload handling.
- [x] Add the ESDP UDP port constant, `15202`.
- [x] Add typed ESDP parsing exceptions.
- [x] Implement ESDPSetupReq/Res framing from Table 2:
  - ESDP version
  - maximum V2GTP message size
  - multiplexed ENP capability
- [x] Implement ESDPReq/Res framing from Table 3:
  - ESDP version
  - extensions offset
  - preserved bytes before the extension payload
  - opaque extension bytes pending ASN.1 support
- [x] Accept future trailing setup fields while parsing the five fields this
  edition defines, per [V2G202-0012] and [V2G202-0028].
- [x] Default emitted extension offset to zero for this edition while parsing
  nonzero offsets for forward compatibility, per [V2G202-0007] and
  [V2G202-0008].
- [x] Add byte-level tests for framing, payload types, offsets, and invalid
  payloads.

### Verification

- [x] Python syntax compilation passes for the new implementation and tests.
- [x] `git diff --check` passes.
- [x] `.venv/bin/python -m pytest tests/esdp -q` passes: 11 tests.
- [x] The repository-wide EXI fixture loads lazily, so ESDP wire-framing tests
  do not require the unrelated EXPy dependency at collection time.

### Exit criteria

- The focused ESDP test suite passes.
- Existing AcCCS regression tests remain green.
- No UDP transport, session, ASN.1, or configuration behavior is introduced in
  this slice.

## Slice 2: ESDP ASN.1 and COER codec

### Completed

- [x] Fetch the exact official `ESDPExtensions.asn` schema named in clause
  6.4 with `app/shared/esdp/asn1/fetch_esdp_schema.sh` (not committed; SHA-256 `bb58a78a277efd24da17a5e3e349f27bdf1d5315ea6464d6150f419c4fb9b759`).
- [x] Add a role-neutral ESDP codec under `app/shared`.
- [x] Encode and decode extensions using COER via `asn1tools` OER support.
- [x] Preserve unknown extension UUID/value pairs so later extensions can
  still be processed, per [V2G202-0047].
- [x] Enforce the one-occurrence rule for known extensions, per [V2G202-0042].
- [x] Add AcCCS-owned golden vectors for all ten standard extension types.

### Runtime adaptation

`ESDPExtensions.asn` is kept unchanged. Its `EXTENSION` information object
class is a typed open value, which `asn1tools==0.167.0` parses but cannot
compile (`OpenType` is unsupported). At runtime, only the outer
`ESDPExtension` envelope is mechanically adapted so its ID and value are OCTET
STRINGs. Every concrete extension definition comes from the official schema
unchanged and is compiled by the same codec. This leaves UUID dispatch explicit
and retains unknown extensions without losing later entries.

A second adaptation corrects the `asn1tools` OER backend rather than the
schema. `asn1tools` treats `UTF8String` as a known-multiplier character string
and omits the length determinant when the SIZE is fixed, so the
`worldManufacturerIdentifier UTF8String (SIZE (3))` in the EV Characteristics
extension was emitted as three bare bytes. ITU-T X.696 clause 27 reserves the
fixed-size form for IA5String, NumericString, PrintableString and
VisibleString; a `UTF8String` is always length-prefixed. The codec compiles the
schema with a subclassed OER compiler that forces every `UTF8String` to the
length-determinant form, so the WMI is encoded and decoded as `03` followed by
the three identifier bytes.

### Initial extension coverage

- Charging Interface
- Electrical Charging System
- IPv6 Socket
- TLS 1.2 Info
- Charging Service
- EMSP Info
- AC Charging Parameters
- Conductive Charging Interface Limitations
- EV Characteristics
- EVSE Characteristics

### Exit criteria

- [x] Each supported extension has a fixed encode/decode test vector.
- [x] A complete EVCC ESDPReq and SECC ESDPRes decode into typed values.
- [x] Malformed COER and invalid UUID/value lengths produce typed errors.

## Slice 3: EVCC configuration

### Completed

- [x] Add a typed ESDP capability block to the EVCC personality model.
- [x] Map the personality values into `EVCCConfig` and build extensions without
  transport behavior.
- [x] Derive ESDP charging services from the shared protocol, authorization,
  energy-service, and TLS configuration rather than duplicate those values.
- [x] Validate ESDP enumerations, TLS root-key identifiers, and physical-value
  ranges at personality load.
- [x] Keep ESDP discovery values separate from ISO 15118 HLC message-field
  trees.

### Exit criteria

- [x] A baseline EVCC personality emits a complete, standards-valid ESDPReq.
- [x] Optional extensions are explicitly enabled or omitted by configuration.

## Slice 4: EVCC transport and discovery lifecycle

### Completed work

- [x] Add an ESDP UDP endpoint bound to port `15202`, separate from the
  existing SDP client socket.
- [x] Send ESDPSetupReq to `FF02::1`, then send ESDPReq unicast to the IPv6
  source address of ESDPSetupRes.
- [x] Apply the normative 50 ms retry interval, 250 ms setup deadline after
  SDPRes, and 500 ms ESDPReq deadline.
- [x] Enforce the SECC's negotiated maximum V2GTP message size before sending
  ESDPReq.
- [x] Decode IPv6 Socket data, select a compatible configured security profile,
  and start exactly one TCP/TLS session at the selected endpoint.
- [x] Fall back to the existing SDP endpoint when ESDP is absent, malformed,
  incompatible, times out, or its TCP/TLS connection attempt fails.
- [x] Carry the EVCC TLS 1.3 posture into ESDP ISO 15118-20 profile selection.

### Exit criteria

- [x] Focused discovery tests cover multicast setup, unicast request, TLS
  preference, incompatible profiles, and timeout fallback.
- [x] A legacy SDP-only SECC follows the existing AcCCS SDP path unchanged.
- [x] ESDP socket cleanup follows the existing UDP client lifecycle.
- [ ] EVCC/SECC virtual-interface interoperability awaits Slice 5 SECC ESDP
  support.

## Slice 5: SECC ESDP support

- [x] Listen for ESDPSetupReq and ESDPReq on a dedicated UDP port `15202`
  socket, alongside the legacy SDP socket.
- [x] Return ESDPSetupRes and ESDPRes to the request source address and port.
- [x] Derive charging-service protocol, authorization, energy-mode, and security
  profile tuples from the SECC's shared capability and TLS configuration.
- [x] Advertise the active TCP/TLS endpoint, charging interface, electrical
  system, physical limits, and EVSE characteristics in ESDPRes.
- [x] Enforce the EVCC maximum V2GTP size negotiated in ESDPSetupReq.
- [x] Add focused AcCCS EVCC-to-SECC ESDP protocol integration coverage.
- [ ] Add a host-network virtual-interface integration test once the full EVCC
  dependency set is available in the test environment.

### Linux host-network integration procedure

The repository's normal single-namespace veth demo is supported. Both roles
use UDP port `15202` for ESDP, and each socket is scoped to its role's veth
interface so the port bindings do not collide. Separate Linux network
namespaces remain useful for stronger process isolation but are not required.

Run these commands from the repository root on a Linux host. The activated
virtual environment must contain the complete `requirements.txt` dependency set
(including `expy`, `sslkeylog`, `python_nmap`, and `pytest`). The commands need
root because they create network namespaces and the emulators use raw sockets.

1. Start with the certificate-free personalities. They retain ESDP but advertise
   `tcpOnly`, removing PKI/TLS setup from the first transport test. Generate
   ISO-2 and ISO-20 PKI material later before testing TLS profiles.

```bash
python -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

2. Create the isolated veth topology. The interface names intentionally match
   the default role personalities.

```bash
sudo ip netns add acccs-secc-ns
sudo ip netns add acccs-evcc-ns
sudo ip link add acccs_secc type veth peer name acccs_evcc
sudo ip link set acccs_secc netns acccs-secc-ns
sudo ip link set acccs_evcc netns acccs-evcc-ns
sudo ip -n acccs-secc-ns link set lo up
sudo ip -n acccs-evcc-ns link set lo up
sudo ip -n acccs-secc-ns link set acccs_secc up
sudo ip -n acccs-evcc-ns link set acccs_evcc up
sudo ip -n acccs-secc-ns addr add fe80::1/64 dev acccs_secc
sudo ip -n acccs-evcc-ns addr add fe80::2/64 dev acccs_evcc
```

3. In one terminal, start a packet capture before starting either role. Keep it
   running until after SAP begins.

```bash
sudo ip netns exec acccs-secc-ns tcpdump -ni acccs_secc -s 0 -w /tmp/acccs-esdp.pcapng \
  'udp port 15118 or udp port 15202 or tcp'
```

4. In a second terminal, start the SECC. Use the absolute interpreter path so
   `sudo` cannot substitute the system Python for the project environment.

```bash
sudo ip netns exec acccs-secc-ns "$PWD/.venv/bin/python" \
  run_secc.py --config default-no-tls-secc --virtual
```

5. Once the SECC reports that its UDP listener is ready, start the EVCC in a
   third terminal.

```bash
sudo ip netns exec acccs-evcc-ns "$PWD/.venv/bin/python" \
  run_evcc.py --config default-no-tls-evcc --virtual
```

6. Confirm the capture contains, in order, an SDP request/response on UDP/15118
   followed by ESDP payload types `0x2021`, `0x2022`, `0x2023`, and `0x2024` on
   UDP/15202. After `0x2024`, the EVCC must open TCP to the IPv6 address and
   port contained in the ESDP IPv6 Socket extension, then send its Supported App
   Protocol request. Inspect the capture with Wireshark or:

```bash
tshark -r /tmp/acccs-esdp.pcapng -Y 'udp.port == 15202 or tcp' -V
```

7. Repeat with `default-secc` and `default-evcc` only after generating the
   needed certificates. Verify that the ESDP response advertises a TLS profile
   and that the selected endpoint performs a TLS handshake before SAP.

```bash
bash app/shared/pki/create_certs.sh -v iso-2
bash app/shared/pki/create_certs.sh -v iso-20
```

8. Tear down processes, capture, and namespaces after each run. Deleting a
   namespace also terminates any process left inside it.

```bash
sudo ip netns del acccs-secc-ns
sudo ip netns del acccs-evcc-ns
```

If setup fails, inspect the listening sockets from the relevant namespace:

```bash
sudo ip netns exec acccs-secc-ns ss -u -lpn | grep -E '15118|15202'
sudo ip netns exec acccs-evcc-ns ss -u -lpn | grep 15202
```

For a quick local session, `setup_veth.sh` may be used instead of the namespace
setup above; run the EVCC and SECC normally with their default role
personalities.

## Slice 6: ENP

- Add ENP message framing and ASN.1 codec from clause 7.
- Negotiate ENP behavior through the ESDP `Multiplexed ENP` field.
- Implement EV and EVSE notifications only after the ESDP transport and
  discovery behavior is stable.

## Development record

- 2026-07-22: Started standalone ISO/PAS 15118-202 implementation on
  `dash_202`, based on `upstream/development`.
- 2026-07-22: Completed Slice 1 implementation: ESDP V2GTP payload types,
  port, exceptions, wire models, and focused tests.
- 2026-07-22: Created the ignored Python 3.12 `.venv`; isolated ESDP tests
  pass without requiring the EXPy submodule.
- 2026-07-22: Downloaded and vendored the official ESDP ASN.1 schema; added a
  role-neutral COER codec and AcCCS-owned golden vectors for all standard
  extension types.
- 2026-07-22: Added the EVCC-only typed ESDP personality block, configuration
  mapping, and extension builder. Baseline and optional capability paths are
  covered without introducing transport behavior.
- 2026-07-22: Completed Slice 4 EVCC ESDP discovery: a dedicated UDP/15202
  endpoint, normative setup/request retries, compatible IPv6 endpoint
  selection, SDP fallback, and focused lifecycle tests.
- 2026-07-22: Completed Slice 5 AcCCS SECC ESDP support: dedicated UDP/15202
  listener, capability-derived ESDP responses, active endpoint advertisement,
  negotiated response-size enforcement, and EVCC-to-SECC protocol coverage.
- 2026-09-23: Fixed the ESDP COER encoding of `worldManufacturerIdentifier`:
  `asn1tools` dropped the length determinant for the fixed-size `UTF8String`,
  so the WMI now carries its `03` length byte per X.696 clause 27. Golden
  vector updated and a focused regression test added.
