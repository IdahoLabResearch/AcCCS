"""COER codec for ISO/PAS 15118-202 ESDP extensions.

The official schema uses an ASN.1 information object set to associate each
extension UUID with its concrete type. ``asn1tools`` cannot compile that open
type. The codec therefore retains the official schema unchanged and makes a
mechanical runtime adaptation only for the outer envelope: UUID and encoded
extension value are handled as OCTET STRINGs. Concrete extension types are
compiled directly from the same official source.

One further adaptation targets the ``asn1tools`` OER backend rather than the
schema: ``asn1tools`` models ``UTF8String`` as a known-multiplier character
string and drops the length determinant when its SIZE constraint is fixed.
ITU-T X.696 clause 27 reserves that fixed-size form for IA5String,
NumericString, PrintableString and VisibleString; a ``UTF8String`` is always
length-prefixed. The only fixed-size ``UTF8String`` in ``ESDPExtensions.asn``
is ``worldManufacturerIdentifier UTF8String (SIZE (3))``, which must therefore
go on the wire as ``03`` followed by the three WMI bytes.
"""

from __future__ import annotations

import warnings
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping, Sequence

import asn1tools
from asn1tools.codecs import constraints_checker, oer, type_checker
from asn1tools.compiler import Specification

from app.shared.exceptions import InvalidESDPExtensionsError


class ESDPExtensionID(bytes, Enum):
    """Extension UUIDs defined by the official ESDPExtensions ASN.1 schema."""

    CHARGING_INTERFACE = bytes.fromhex("3EAE3DCBE9554A1D84C6B4EEF86460F3")
    ELECTRICAL_CHARGING_SYSTEM = bytes.fromhex("25992AFF1A58455FAFFDE58EB6F32600")
    IPV6_SOCKET = bytes.fromhex("A2398E1B3C79495D9CE1BD108DEC564E")
    TLS12_INFO = bytes.fromhex("7C704049C4DD4353967EDAF21C9D453A")
    CHARGING_SERVICE = bytes.fromhex("FAE82704EEBA4892ABCCFE8093B86312")
    EMSP_INFO = bytes.fromhex("AFF57F501E6E4868910C4D76BF35296B")
    AC_CHARGING_PARAMETERS = bytes.fromhex("F7F4265C3844447C8D7FBB3857A9B6AB")
    CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS = bytes.fromhex(
        "27D71E41EA8C4FB2BA431E1E7E60E360"
    )
    EV_CHARACTERISTICS = bytes.fromhex("5FD6334458DC4173B92608F63117D411")
    EVSE_CHARACTERISTICS = bytes.fromhex("F0E77C3ADC41477398C9F177F44775BB")


_TYPE_NAMES: Mapping[ESDPExtensionID, str] = {
    ESDPExtensionID.CHARGING_INTERFACE: "ChargingInterfaceExtension",
    ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM: "ElectricalChargingSystemExtension",
    ESDPExtensionID.IPV6_SOCKET: "IPv6SocketExtension",
    ESDPExtensionID.TLS12_INFO: "TLS12InfoExtension",
    ESDPExtensionID.CHARGING_SERVICE: "ChargingServiceExtension",
    ESDPExtensionID.EMSP_INFO: "EMSPInfoExtension",
    ESDPExtensionID.AC_CHARGING_PARAMETERS: "ACChargingParametersExtension",
    ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS: (
        "ConductiveChargingInterfaceLimitationsExtension"
    ),
    ESDPExtensionID.EV_CHARACTERISTICS: "EVCharacteristicsExtension",
    ESDPExtensionID.EVSE_CHARACTERISTICS: "EVSECharacteristicsExtension",
}


@dataclass(frozen=True)
class ESDPExtension:
    """One extension envelope and its decoded value when AcCCS knows its UUID."""

    extension_id: bytes
    value: bytes
    decoded_value: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if len(self.extension_id) != 16:
            raise InvalidESDPExtensionsError(
                "ESDP extension IDs must be exactly 16 bytes"
            )
        if not self.value:
            raise InvalidESDPExtensionsError(
                "ESDP extension values must contain at least one byte"
            )

    @property
    def known_id(self) -> ESDPExtensionID | None:
        try:
            return ESDPExtensionID(self.extension_id)
        except ValueError:
            return None


_SCHEMA_PATH = Path(__file__).with_name("asn1") / "ESDPExtensions.asn"
_RUNTIME_ENVELOPE = """ESDPExtensionsRuntime DEFINITIONS AUTOMATIC TAGS ::= BEGIN

ESDPExtensions ::= SEQUENCE {
  esdpExtensionsList SEQUENCE (SIZE (1..MAX)) OF ESDPExtension,
  ...
}

ESDPExtension ::= SEQUENCE {
  extensionID OCTET STRING (SIZE (16)),
  extensionValue OCTET STRING,
  ...
}

"""


class _COERCompiler(oer.Compiler):
    """OER compiler that always length-prefixes ``UTF8String`` values.

    ``asn1tools`` 0.167.0 omits the length determinant for a ``UTF8String``
    with a fixed SIZE. X.696 clause 27 permits that only for the
    known-multiplier types (IA5String, NumericString, PrintableString,
    VisibleString), so every ``UTF8String`` compiled here is forced back to the
    length-determinant form used for variable sizes.
    """

    def compile_type(self, name: str, type_descriptor: Any, module_name: str) -> Any:
        compiled = super().compile_type(name, type_descriptor, module_name)
        if isinstance(compiled, oer.UTF8String):
            compiled.number_of_bytes = None
        return compiled


def _compile_coer(schema_text: str) -> Specification:
    """Mirror ``asn1tools.compile_string(..., "oer")`` using ``_COERCompiler``."""

    parsed = asn1tools.parse_string(schema_text)
    return Specification(
        _COERCompiler(parsed).process(),
        oer.decode_full_length,
        type_checker.compile_dict(parsed),
        constraints_checker.compile_dict(parsed),
    )


@lru_cache(maxsize=1)
def _schema() -> Any:
    """Compile the official types with only the unsupported open type adapted."""

    if not _SCHEMA_PATH.is_file():
        raise RuntimeError(
            f"ESDP ASN.1 schema not found at {_SCHEMA_PATH}. It is not "
            "committed; run app/shared/esdp/asn1/fetch_esdp_schema.sh"
        )
    try:
        official = _SCHEMA_PATH.read_text(encoding="ascii")
        concrete_types = official.split("-- Charging Interface", maxsplit=1)[1]
        runtime_schema = _RUNTIME_ENVELOPE + "-- Charging Interface" + concrete_types
        with warnings.catch_warnings():
            warnings.filterwarnings("ignore", category=DeprecationWarning)
            return _compile_coer(runtime_schema)
    except (OSError, IndexError, asn1tools.errors.Error) as exc:
        raise RuntimeError(f"Unable to compile ESDP ASN.1 schema at {_SCHEMA_PATH}") from exc


def encode_extension(extension_id: ESDPExtensionID, value: Mapping[str, Any]) -> ESDPExtension:
    """COER-encode a supported extension value into its UUID envelope."""

    if not isinstance(extension_id, ESDPExtensionID):
        raise InvalidESDPExtensionsError("Unsupported ESDP extension ID")

    try:
        encoded = _schema().encode(_TYPE_NAMES[extension_id], dict(value))
    except (KeyError, asn1tools.errors.Error, ValueError, TypeError) as exc:
        raise InvalidESDPExtensionsError(
            f"Cannot encode {extension_id.name} extension: {exc}"
        ) from exc
    return ESDPExtension(bytes(extension_id), encoded, dict(value))


def encode_extensions(extensions: Sequence[ESDPExtension]) -> bytes:
    """COER-encode a nonempty ESDP extension sequence."""

    if not extensions:
        raise InvalidESDPExtensionsError("ESDP extensions must not be empty")

    seen: set[ESDPExtensionID] = set()
    encoded_extensions = []
    for extension in extensions:
        known_id = extension.known_id
        if known_id is not None:
            if known_id in seen:
                raise InvalidESDPExtensionsError(
                    f"Known ESDP extension {known_id.name} occurs more than once"
                )
            seen.add(known_id)
        encoded_extensions.append(
            {"extensionID": extension.extension_id, "extensionValue": extension.value}
        )

    try:
        return _schema().encode(
            "ESDPExtensions", {"esdpExtensionsList": encoded_extensions}
        )
    except (asn1tools.errors.Error, ValueError, TypeError) as exc:
        raise InvalidESDPExtensionsError("Cannot encode ESDP extension envelope") from exc


def decode_extensions(encoded: bytes) -> list[ESDPExtension]:
    """Decode a COER extension sequence, retaining unknown UUID/value pairs."""

    try:
        decoded = _schema().decode("ESDPExtensions", encoded)
    except (asn1tools.errors.Error, ValueError, TypeError) as exc:
        raise InvalidESDPExtensionsError("Malformed ESDP COER extension block") from exc

    result = []
    seen: set[ESDPExtensionID] = set()
    for item in decoded["esdpExtensionsList"]:
        extension_id = bytes(item["extensionID"])
        value = bytes(item["extensionValue"])
        try:
            known_id = ESDPExtensionID(extension_id)
        except ValueError:
            known_id = None

        typed_value = None
        if known_id is not None:
            if known_id in seen:
                raise InvalidESDPExtensionsError(
                    f"Known ESDP extension {known_id.name} occurs more than once"
                )
            seen.add(known_id)
            try:
                typed_value = _schema().decode(_TYPE_NAMES[known_id], value)
            except (asn1tools.errors.Error, ValueError, TypeError) as exc:
                raise InvalidESDPExtensionsError(
                    f"Malformed {known_id.name} extension value"
                ) from exc
        result.append(ESDPExtension(extension_id, value, typed_value))
    return result
