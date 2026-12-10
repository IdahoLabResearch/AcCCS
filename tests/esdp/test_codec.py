"""Golden COER vectors for ISO/PAS 15118-202 ESDP extensions."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from app.shared.esdp.codec import (
    ESDPExtension,
    ESDPExtensionID,
    decode_extensions,
    encode_extension,
    encode_extensions,
)
from app.shared.exceptions import InvalidESDPExtensionsError
from app.shared.messages.esdp import ESDP_VERSION_1_0, ESDPRequest, ESDPResponse


@pytest.mark.parametrize(
    ("extension_id", "value", "expected_value"),
    [
        (
            ESDPExtensionID.CHARGING_INTERFACE,
            {"chargingInterface": "iec-62196-3-ee", "interfaceType": "connector-plug"},
            "000c01",
        ),
        (
            ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM,
            {"electricalChargingSystemsList": ["iec61851-23-ed3"]},
            "0001010c",
        ),
        (
            ESDPExtensionID.IPV6_SOCKET,
            {
                "ipv6SocketTuplesList": [
                    {
                        "ipv6Address": bytes.fromhex("fe800000000000000000000000000001"),
                        "tcpPort": 15118,
                        "securityProfileList": ["iso-15118-2-2014"],
                    }
                ]
            },
            "00010100fe8000000000000000000000000000013b0e01010a",
        ),
        (
            ESDPExtensionID.TLS12_INFO,
            {
                "caRootKeyIdentifiersList": [
                    bytes.fromhex("00112233445566778899aabbccddeeff00112233")
                ]
            },
            "00010100112233445566778899aabbccddeeff00112233",
        ),
        (
            ESDPExtensionID.CHARGING_SERVICE,
            {
                "chargingServiceTuplesList": [
                    {
                        "hlcProtocol": "iso-15118-2-2014",
                        "securityProfileTupleList": [
                            {
                                "securityProfile": "iso-15118-2-2014",
                                "authorizationMethodList": ["eim"],
                                "energyTransferModeTupleList": [
                                    {
                                        "energyTransferMode": "dc",
                                        "controlMode": "ev-spontaneous",
                                    }
                                ],
                            }
                        ],
                    }
                ]
            },
            "000101000a0101000a0101000101000001",
        ),
        (
            ESDPExtensionID.EMSP_INFO,
            {
                "emspIdentifiersTuplesList": [
                    {
                        "emspIdentifiersList": ["DEABC"],
                        "authorizationMethodsList": ["pnc-2"],
                    }
                ]
            },
            "00010100010105444541424301010a",
        ),
        (
            ESDPExtensionID.AC_CHARGING_PARAMETERS,
            {"nominalVoltageList": [230], "gridFrequencyList": [50], "numberOfPhases": 3},
            "00010100e601013203",
        ),
        (
            ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS,
            {"maximumContactorCelsiusTemperature": 80},
            "000050",
        ),
        (
            ESDPExtensionID.EV_CHARACTERISTICS,
            {"worldManufacturerIdentifier": "1HG", "evccSoftwareVersion": "1.0"},
            "100331484703312e30",
        ),
        (
            ESDPExtensionID.EVSE_CHARACTERISTICS,
            {"evseID": "DE*ABC*E12345", "manufacturer": "AcCCS"},
            "200d44452a4142432a453132333435054163434353",
        ),
    ],
)
def test_supported_extensions_match_golden_coer_values(
    extension_id, value, expected_value
):
    extension = encode_extension(extension_id, value)

    assert extension.value.hex() == expected_value
    assert decode_extensions(encode_extensions([extension]))[0].decoded_value == value


def test_envelope_golden_vector_and_unknown_extension_are_preserved():
    known = encode_extension(
        ESDPExtensionID.CHARGING_INTERFACE,
        {"chargingInterface": "iec-62196-3-ee", "interfaceType": "connector-plug"},
    )
    unknown = ESDPExtension(bytes.fromhex("00112233445566778899aabbccddeeff"), b"\xaa\xbb")

    encoded = encode_extensions([known, unknown])

    assert encoded.hex() == (
        "000102003eae3dcbe9554a1d84c6b4eef86460f303000c01"
        "0000112233445566778899aabbccddeeff02aabb"
    )
    decoded = decode_extensions(encoded)
    assert decoded[0].decoded_value == known.decoded_value
    assert decoded[1] == unknown
    assert decoded[1].known_id is None


def test_known_extensions_must_not_occur_twice():
    extension = encode_extension(
        ESDPExtensionID.CHARGING_INTERFACE,
        {"chargingInterface": "iec-62196-3-ee", "interfaceType": "connector-plug"},
    )

    with pytest.raises(InvalidESDPExtensionsError, match="more than once"):
        encode_extensions([extension, extension])


@pytest.mark.parametrize(
    "extension_id, value", [(b"\x00" * 15, b"\x01"), (b"\x00" * 16, b"")]
)
def test_invalid_extension_id_and_value_lengths_are_rejected(extension_id, value):
    with pytest.raises(InvalidESDPExtensionsError):
        ESDPExtension(extension_id, value)


def test_world_manufacturer_identifier_carries_a_coer_length_determinant():
    """X.696 clause 27: a UTF8String is length-prefixed even with a fixed SIZE.

    ``asn1tools`` omits the determinant for ``UTF8String (SIZE (3))``; the codec
    restores it so the WMI is ``03`` + three bytes, like every other UTF8String.
    """

    extension = encode_extension(
        ESDPExtensionID.EV_CHARACTERISTICS, {"worldManufacturerIdentifier": "1HG"}
    )

    assert extension.value.hex() == "00" + "03" + "1HG".encode().hex()
    (decoded,) = decode_extensions(encode_extensions([extension]))
    assert decoded.decoded_value == {"worldManufacturerIdentifier": "1HG"}


def test_esdp_request_and_response_extensions_decode_to_typed_values():
    request_extension = encode_extension(
        ESDPExtensionID.EV_CHARACTERISTICS,
        {"worldManufacturerIdentifier": "1HG", "evccSoftwareVersion": "1.0"},
    )
    response_extension = encode_extension(
        ESDPExtensionID.IPV6_SOCKET,
        {
            "ipv6SocketTuplesList": [
                {
                    "ipv6Address": bytes.fromhex("fe800000000000000000000000000001"),
                    "tcpPort": 15118,
                    "securityProfileList": ["iso-15118-2-2014"],
                }
            ]
        },
    )

    request = ESDPRequest(ESDP_VERSION_1_0, encode_extensions([request_extension]))
    response = ESDPResponse(ESDP_VERSION_1_0, encode_extensions([response_extension]))

    decoded_request = decode_extensions(ESDPRequest.from_payload(request.to_payload()).esdp_extensions)
    decoded_response = decode_extensions(
        ESDPResponse.from_payload(response.to_payload()).esdp_extensions
    )
    assert decoded_request[0].decoded_value == request_extension.decoded_value
    assert decoded_response[0].decoded_value == response_extension.decoded_value


def test_malformed_coer_is_rejected():
    with pytest.raises(InvalidESDPExtensionsError, match="Malformed"):
        decode_extensions(b"\x00")


def test_official_schema_is_vendored_unchanged():
    schema_path = Path(__file__).parents[2] / "app/shared/esdp/asn1/ESDPExtensions.asn"
    with open(schema_path, "rb") as schema_file:
        digest = hashlib.file_digest(schema_file, "sha256").hexdigest()

    assert digest == "bb58a78a277efd24da17a5e3e349f27bdf1d5315ea6464d6150f419c4fb9b759"
