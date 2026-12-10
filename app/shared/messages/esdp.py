"""ISO/PAS 15118-202 Extensible SECC Discovery Protocol wire messages.

This module intentionally handles only the fixed ESDP payload framing. The
ASN.1/COER extension codec and UDP discovery state machine are separate layers.
"""

from __future__ import annotations

from enum import IntEnum
from typing import ClassVar, Type, Union

from app.shared.exceptions import (
    InvalidESDPRequestError,
    InvalidESDPResponseError,
    InvalidESDPSetupRequestError,
    InvalidESDPSetupResponseError,
)
from app.shared.messages.enums import ISOV2PayloadTypes, ISOV20PayloadTypes


ESDP_VERSION_1_0 = 0x0100
ESDP_SETUP_PAYLOAD_LEN = 5
ESDP_FIXED_PAYLOAD_LEN = 4
MIN_V2GTP_MESSAGE_SIZE = 1220
MAX_V2GTP_MESSAGE_SIZE = 0xFFFF


class MultiplexedENP(IntEnum):
    """Whether ENP can use the V2G communication-session transport."""

    NOT_SUPPORTED = 0x00
    SUPPORTED = 0x01


PayloadType = Union[ISOV2PayloadTypes, ISOV20PayloadTypes]


def _require_uint16(value: int, field_name: str) -> None:
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"{field_name} must be in [0, 65535], got {value}")


class _ESDPSetupMessage:
    """Shared fixed payload for ESDPSetupReq and ESDPSetupRes (Table 2)."""

    payload_type: ClassVar[PayloadType]

    def __init__(
        self,
        esdp_version: int,
        max_v2gtp_message_size: int,
        multiplexed_enp: MultiplexedENP,
    ):
        _require_uint16(esdp_version, "esdp_version")
        if not (
            MIN_V2GTP_MESSAGE_SIZE
            <= max_v2gtp_message_size
            <= MAX_V2GTP_MESSAGE_SIZE
        ):
            raise ValueError(
                "max_v2gtp_message_size must be in "
                f"[{MIN_V2GTP_MESSAGE_SIZE}, {MAX_V2GTP_MESSAGE_SIZE}], "
                f"got {max_v2gtp_message_size}"
            )
        if not isinstance(multiplexed_enp, MultiplexedENP):
            raise ValueError(
                "multiplexed_enp must be a MultiplexedENP, "
                f"got {multiplexed_enp!r}"
            )

        self.esdp_version = esdp_version
        self.max_v2gtp_message_size = max_v2gtp_message_size
        self.multiplexed_enp = multiplexed_enp

    def to_payload(self) -> bytes:
        return (
            self.esdp_version.to_bytes(2, "big")
            + self.max_v2gtp_message_size.to_bytes(2, "big")
            + self.multiplexed_enp.to_bytes(1, "big")
        )

    def __len__(self) -> int:
        return ESDP_SETUP_PAYLOAD_LEN


class ESDPSetupRequest(_ESDPSetupMessage):
    """EVCC ESDP setup request (payload type 0x2021)."""

    payload_type = ISOV2PayloadTypes.ESDP_SETUP_REQUEST

    @classmethod
    def from_payload(cls, payload: bytes) -> "ESDPSetupRequest":
        return _parse_setup_payload(cls, payload, InvalidESDPSetupRequestError)


class ESDPSetupResponse(_ESDPSetupMessage):
    """SECC ESDP setup response (payload type 0x2022)."""

    payload_type = ISOV2PayloadTypes.ESDP_SETUP_RESPONSE

    @classmethod
    def from_payload(cls, payload: bytes) -> "ESDPSetupResponse":
        return _parse_setup_payload(cls, payload, InvalidESDPSetupResponseError)


def _parse_setup_payload(
    message_cls: Type[_ESDPSetupMessage], payload: bytes, error_cls: Type[Exception]
) -> _ESDPSetupMessage:
    """Parse supported setup fields and ignore future trailing parameters."""

    if len(payload) < ESDP_SETUP_PAYLOAD_LEN:
        raise error_cls(
            "ESDP setup payload must be at least 5 bytes. "
            f"Provided: {len(payload)} bytes ({payload.hex()})"
        )

    try:
        return message_cls(
            esdp_version=int.from_bytes(payload[:2], "big"),
            max_v2gtp_message_size=int.from_bytes(payload[2:4], "big"),
            multiplexed_enp=MultiplexedENP(payload[4]),
        )
    except ValueError as exc:
        raise error_cls(str(exc)) from exc


class _ESDPRequestResponse:
    """Shared ESDPReq/Res payload envelope (Table 3)."""

    payload_type: ClassVar[PayloadType]

    def __init__(
        self,
        esdp_version: int,
        esdp_extensions: bytes,
        extensions_offset: int = 0,
        pre_extension_bytes: bytes | None = None,
    ):
        _require_uint16(esdp_version, "esdp_version")
        _require_uint16(extensions_offset, "extensions_offset")
        if not esdp_extensions:
            raise ValueError("esdp_extensions must contain at least one byte")

        if pre_extension_bytes is None:
            pre_extension_bytes = bytes(extensions_offset)
        if len(pre_extension_bytes) != extensions_offset:
            raise ValueError(
                "pre_extension_bytes length must equal extensions_offset: "
                f"{len(pre_extension_bytes)} != {extensions_offset}"
            )

        self.esdp_version = esdp_version
        self.extensions_offset = extensions_offset
        self.pre_extension_bytes = pre_extension_bytes
        self.esdp_extensions = esdp_extensions

    def to_payload(self) -> bytes:
        return (
            self.esdp_version.to_bytes(2, "big")
            + self.extensions_offset.to_bytes(2, "big")
            + self.pre_extension_bytes
            + self.esdp_extensions
        )

    def __len__(self) -> int:
        return ESDP_FIXED_PAYLOAD_LEN + len(self.pre_extension_bytes) + len(
            self.esdp_extensions
        )


class ESDPRequest(_ESDPRequestResponse):
    """EVCC ESDP request (payload type 0x2023)."""

    payload_type = ISOV2PayloadTypes.ESDP_REQUEST

    @classmethod
    def from_payload(cls, payload: bytes) -> "ESDPRequest":
        return _parse_request_response_payload(cls, payload, InvalidESDPRequestError)


class ESDPResponse(_ESDPRequestResponse):
    """SECC ESDP response (payload type 0x2024)."""

    payload_type = ISOV2PayloadTypes.ESDP_RESPONSE

    @classmethod
    def from_payload(cls, payload: bytes) -> "ESDPResponse":
        return _parse_request_response_payload(cls, payload, InvalidESDPResponseError)


def _parse_request_response_payload(
    message_cls: Type[_ESDPRequestResponse], payload: bytes, error_cls: Type[Exception]
) -> _ESDPRequestResponse:
    if len(payload) < ESDP_FIXED_PAYLOAD_LEN:
        raise error_cls(
            "ESDP request/response payload must be at least 4 bytes. "
            f"Provided: {len(payload)} bytes ({payload.hex()})"
        )

    esdp_version = int.from_bytes(payload[:2], "big")
    extensions_offset = int.from_bytes(payload[2:4], "big")
    extensions_start = ESDP_FIXED_PAYLOAD_LEN + extensions_offset
    if extensions_start >= len(payload):
        raise error_cls(
            "ESDP extensions offset must identify at least one extension byte: "
            f"offset={extensions_offset}, payload={len(payload)} bytes"
        )

    try:
        return message_cls(
            esdp_version=esdp_version,
            extensions_offset=extensions_offset,
            pre_extension_bytes=payload[ESDP_FIXED_PAYLOAD_LEN:extensions_start],
            esdp_extensions=payload[extensions_start:],
        )
    except ValueError as exc:
        raise error_cls(str(exc)) from exc
