"""Byte-level tests for ISO/PAS 15118-202 ESDP message framing."""

from __future__ import annotations

import pytest

from app.shared.exceptions import (
    InvalidESDPRequestError,
    InvalidESDPResponseError,
    InvalidESDPSetupRequestError,
    InvalidESDPSetupResponseError,
)
from app.shared.messages.enums import ISOV20PayloadTypes, ISOV2PayloadTypes, Protocol
from app.shared.messages.esdp import (
    ESDP_VERSION_1_0,
    ESDPRequest,
    ESDPResponse,
    ESDPSetupRequest,
    ESDPSetupResponse,
    MultiplexedENP,
)
from app.shared.messages.v2gtp import V2GTPMessage
from app.shared.network import ESDP_SERVER_PORT


def test_esdp_payload_types_are_available_before_protocol_negotiation():
    request = ESDPSetupRequest(
        ESDP_VERSION_1_0, 1220, MultiplexedENP.NOT_SUPPORTED
    )
    message = V2GTPMessage(Protocol.UNKNOWN, request.payload_type, request.to_payload())

    assert message.to_bytes() == bytes.fromhex("01fe202100000005010004c400")
    decoded = V2GTPMessage.from_bytes(Protocol.UNKNOWN, message.to_bytes())
    assert decoded.payload_type is ISOV2PayloadTypes.ESDP_SETUP_REQUEST
    assert decoded.payload == request.to_payload()


def test_esdp_payload_types_are_available_for_iso_15118_20():
    message = V2GTPMessage(
        Protocol.ISO_15118_20_AC,
        ISOV20PayloadTypes.ESDP_RESPONSE,
        b"\x01\x00\x00\x00\x01",
    )

    assert message.to_bytes() == bytes.fromhex("01fe2024000000050100000001")


@pytest.mark.parametrize(
    ("message_cls", "error_cls"),
    [
        (ESDPSetupRequest, InvalidESDPSetupRequestError),
        (ESDPSetupResponse, InvalidESDPSetupResponseError),
    ],
)
def test_setup_messages_encode_and_ignore_future_trailing_fields(
    message_cls, error_cls
):
    message = message_cls(ESDP_VERSION_1_0, 0xFFFF, MultiplexedENP.SUPPORTED)

    assert message.to_payload() == bytes.fromhex("0100ffff01")
    assert len(message) == 5

    decoded = message_cls.from_payload(message.to_payload() + b"\xaa\xbb")
    assert decoded.esdp_version == ESDP_VERSION_1_0
    assert decoded.max_v2gtp_message_size == 0xFFFF
    assert decoded.multiplexed_enp is MultiplexedENP.SUPPORTED

    with pytest.raises(error_cls):
        message_cls.from_payload(b"\x01\x00\xff\xff")

    with pytest.raises(error_cls):
        message_cls.from_payload(bytes.fromhex("0100ffff02"))


@pytest.mark.parametrize(
    ("message_cls", "error_cls"),
    [
        (ESDPRequest, InvalidESDPRequestError),
        (ESDPResponse, InvalidESDPResponseError),
    ],
)
def test_request_response_zero_offset_payload(message_cls, error_cls):
    message = message_cls(ESDP_VERSION_1_0, b"\x00\x01\x02")

    assert message.to_payload() == bytes.fromhex("01000000000102")
    assert len(message) == 7

    decoded = message_cls.from_payload(message.to_payload())
    assert decoded.esdp_version == ESDP_VERSION_1_0
    assert decoded.extensions_offset == 0
    assert decoded.pre_extension_bytes == b""
    assert decoded.esdp_extensions == b"\x00\x01\x02"

    with pytest.raises(error_cls):
        message_cls.from_payload(b"\x01\x00\x00")

    with pytest.raises(error_cls):
        message_cls.from_payload(bytes.fromhex("01000000"))


@pytest.mark.parametrize("message_cls", [ESDPRequest, ESDPResponse])
def test_request_response_preserves_extension_offset_bytes(message_cls):
    message = message_cls(
        ESDP_VERSION_1_0,
        b"\xcc\xdd",
        extensions_offset=2,
        pre_extension_bytes=b"\xaa\xbb",
    )

    assert message.to_payload() == bytes.fromhex("01000002aabbccdd")

    decoded = message_cls.from_payload(message.to_payload())
    assert decoded.extensions_offset == 2
    assert decoded.pre_extension_bytes == b"\xaa\xbb"
    assert decoded.esdp_extensions == b"\xcc\xdd"


@pytest.mark.parametrize("message_cls", [ESDPRequest, ESDPResponse])
def test_request_response_rejects_invalid_extension_offset(message_cls):
    with pytest.raises(ValueError, match="pre_extension_bytes"):
        message_cls(
            ESDP_VERSION_1_0,
            b"\x01",
            extensions_offset=2,
            pre_extension_bytes=b"\xaa",
        )

    with pytest.raises(ValueError, match="at least one byte"):
        message_cls(ESDP_VERSION_1_0, b"")

    with pytest.raises((InvalidESDPRequestError, InvalidESDPResponseError)):
        message_cls.from_payload(bytes.fromhex("01000002aa"))


def test_esdp_port_matches_iso_15118_202():
    assert ESDP_SERVER_PORT == 15202
