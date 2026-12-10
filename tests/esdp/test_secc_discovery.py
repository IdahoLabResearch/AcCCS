"""SECC ESDP envelope, sequencing, and peer-state regression tests."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from app.shared.messages.enums import ISOV2PayloadTypes, Protocol
from app.shared.messages.esdp import (
    ESDPRequest,
    ESDPSetupRequest,
    ESDPSetupResponse,
    MultiplexedENP,
)
from app.shared.messages.v2gtp import V2GTPMessage


def _module():
    path = Path(__file__).parents[2] / "app/secc/esdp.py"
    spec = importlib.util.spec_from_file_location("esdp_test_secc_discovery", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _message(payload_type, payload: bytes) -> V2GTPMessage:
    return V2GTPMessage(Protocol.UNKNOWN, payload_type, payload)


def _setup(max_size: int = 1220, version: int = 0x0100) -> V2GTPMessage:
    request = ESDPSetupRequest(
        version,
        max_size,
        MultiplexedENP.NOT_SUPPORTED,
    )
    return _message(request.payload_type, request.to_payload())


def _request(version: int = 0x0100) -> V2GTPMessage:
    request = ESDPRequest(version, b"\x01")
    return _message(request.payload_type, request.to_payload())


def test_valid_setup_records_peer_and_advertises_secc_limit():
    module = _module()
    peers = module.ESDPPeerRegistry()
    response = module.accept_esdp_setup_request(
        _setup(1220),
        ("fe80::10", 15202, 11, 3),
        peers,
        4096,
        MultiplexedENP.NOT_SUPPORTED,
    )

    assert response is not None
    decoded = ESDPSetupResponse.from_payload(response.payload)
    assert decoded.max_v2gtp_message_size == 4096
    assert peers.max_message_size(("fe80::10", 15202, 0, 3)) == 1220


def test_peer_key_ignores_flow_info_but_preserves_scope():
    module = _module()
    peers = module.ESDPPeerRegistry()
    peers.record_setup(("fe80::10", 15202, 17, 3), 1220)

    assert peers.max_message_size(("fe80::10", 15202, 99, 3)) == 1220
    assert peers.max_message_size(("fe80::10", 15202, 17, 4)) is None
    assert peers.max_message_size(("fe80::11", 15202, 17, 3)) is None


def test_request_requires_setup_from_same_peer_and_allows_duplicates():
    module = _module()
    peers = module.ESDPPeerRegistry()
    peers.record_setup(("fe80::10", 15202, 0, 3), 1220)

    assert (
        module.accept_esdp_request(_request(), ("fe80::11", 15202, 0, 3), peers) is None
    )
    assert (
        module.accept_esdp_request(_request(), ("fe80::10", 15202, 0, 3), peers)
        is not None
    )
    assert (
        module.accept_esdp_request(_request(), ("fe80::10", 15202, 0, 3), peers)
        is not None
    )


def test_registry_clear_removes_setup_state():
    module = _module()
    peers = module.ESDPPeerRegistry()
    peers.record_setup(("fe80::10", 15202, 0, 3), 1220)
    peers.clear()

    assert len(peers) == 0
    assert (
        module.accept_esdp_request(_request(), ("fe80::10", 15202, 0, 3), peers) is None
    )


def test_registry_evicts_oldest_peer_at_capacity():
    module = _module()
    peers = module.ESDPPeerRegistry(capacity=2)
    peers.record_setup(("fe80::1", 15202, 0, 3), 1220)
    peers.record_setup(("fe80::2", 15202, 0, 3), 1221)
    peers.record_setup(("fe80::3", 15202, 0, 3), 1222)

    assert len(peers) == 2
    assert peers.max_message_size(("fe80::1", 15202, 0, 3)) is None
    assert peers.max_message_size(("fe80::2", 15202, 0, 3)) == 1221
    assert peers.max_message_size(("fe80::3", 15202, 0, 3)) == 1222


def test_envelope_rejects_wrong_port_oversize_and_length_mismatch():
    module = _module()
    wire = _setup().to_bytes()

    assert not module.validate_esdp_request_datagram(
        wire, ("fe80::10", 15118, 0, 3), 4096
    )
    assert not module.validate_esdp_request_datagram(
        wire, ("fe80::10", 15202, 0, 3), len(wire) - 1
    )
    malformed = bytearray(wire)
    malformed[7] = malformed[7] + 1
    assert not module.validate_esdp_request_datagram(
        malformed, ("fe80::10", 15202, 0, 3), 4096
    )


def test_envelope_requires_exact_setup_payload_length():
    module = _module()
    setup_with_trailing_parameter = _message(
        ISOV2PayloadTypes.ESDP_SETUP_REQUEST,
        _setup().payload + b"\x00",
    ).to_bytes()

    assert not module.validate_esdp_request_datagram(
        setup_with_trailing_parameter,
        ("fe80::10", 15202, 0, 3),
        4096,
    )


def test_secc_ignores_esdp_responses_and_enforces_peer_response_limit():
    module = _module()
    response = _message(ISOV2PayloadTypes.ESDP_RESPONSE, b"1234")

    assert module.is_esdp_response_payload_type(ISOV2PayloadTypes.ESDP_SETUP_RESPONSE)
    assert module.is_esdp_response_payload_type(ISOV2PayloadTypes.ESDP_RESPONSE)
    assert not module.is_esdp_response_payload_type(ISOV2PayloadTypes.ESDP_REQUEST)
    assert module.esdp_response_fits_peer_limit(response, len(response.to_bytes()))
    assert not module.esdp_response_fits_peer_limit(
        response, len(response.to_bytes()) - 1
    )


def test_malformed_and_unsupported_messages_do_not_change_peer_state():
    module = _module()
    peers = module.ESDPPeerRegistry()
    malformed = _message(ISOV2PayloadTypes.ESDP_SETUP_REQUEST, b"\x01\x00")

    assert (
        module.accept_esdp_setup_request(
            malformed,
            ("fe80::10", 15202, 0, 3),
            peers,
            4096,
            MultiplexedENP.NOT_SUPPORTED,
        )
        is None
    )
    assert (
        module.accept_esdp_setup_request(
            _setup(version=0x0200),
            ("fe80::10", 15202, 0, 3),
            peers,
            4096,
            MultiplexedENP.NOT_SUPPORTED,
        )
        is None
    )
    assert len(peers) == 0
