"""SECC ESDP response construction and request validation."""

from __future__ import annotations

import logging
from ipaddress import IPv6Address
from typing import TYPE_CHECKING, Optional, Sequence, Tuple

from app.shared.esdp.codec import ESDPExtensionID, encode_extension, encode_extensions
from app.shared.exceptions import InvalidESDPRequestError, InvalidESDPSetupRequestError
from app.shared.messages.enums import ISOV2PayloadTypes
from app.shared.messages.esdp import (
    ESDP_SETUP_PAYLOAD_LEN,
    ESDP_VERSION_1_0,
    ESDPRequest,
    ESDPResponse,
    ESDPSetupRequest,
    ESDPSetupResponse,
    MultiplexedENP,
)
from app.shared.messages.v2gtp import V2GTPMessage
from app.shared.network import ESDP_SERVER_PORT

if TYPE_CHECKING:
    from app.secc.secc_settings import Config


logger = logging.getLogger(__name__)

V2GTP_HEADER_LEN = 8
MAX_TRACKED_ESDP_PEERS = 64
ESDP_REQUEST_PAYLOAD_TYPES = frozenset(
    {
        int(ISOV2PayloadTypes.ESDP_SETUP_REQUEST),
        int(ISOV2PayloadTypes.ESDP_REQUEST),
    }
)
ESDP_RESPONSE_PAYLOAD_TYPES = frozenset(
    {
        int(ISOV2PayloadTypes.ESDP_SETUP_RESPONSE),
        int(ISOV2PayloadTypes.ESDP_RESPONSE),
    }
)
ESDPPeerKey = Tuple[str, int]


def is_esdp_response_payload_type(payload_type: int) -> bool:
    """Return whether a payload is an ESDP response that a SECC must ignore."""

    return int(payload_type) in ESDP_RESPONSE_PAYLOAD_TYPES


def esdp_response_fits_peer_limit(
    message: V2GTPMessage, max_v2gtp_message_size: int
) -> bool:
    """Check the complete encoded V2GTP message against the EVCC's limit."""

    return len(message.to_bytes()) <= max_v2gtp_message_size


def validate_esdp_request_datagram(
    data: bytes, addr: Sequence, max_v2gtp_message_size: int
) -> bool:
    """Validate the UDP/V2GTP envelope before decoding an ESDP request."""

    if len(data) < V2GTP_HEADER_LEN:
        return True  # The common V2GTP decoder will report the short header.

    payload_type = V2GTPMessage.get_payload_type(data[:V2GTP_HEADER_LEN])
    if payload_type not in ESDP_REQUEST_PAYLOAD_TYPES:
        return True

    if len(addr) < 2 or addr[1] != ESDP_SERVER_PORT:
        logger.warning("Ignoring ESDP request from unexpected UDP source port")
        return False
    if len(data) > max_v2gtp_message_size:
        logger.warning(
            "Ignoring ESDP request of %d bytes; SECC maximum is %d bytes",
            len(data),
            max_v2gtp_message_size,
        )
        return False

    payload_length = V2GTPMessage.get_payload_length(data[:V2GTP_HEADER_LEN])
    if payload_length != len(data) - V2GTP_HEADER_LEN:
        logger.warning(
            "Ignoring ESDP request with mismatched V2GTP payload length "
            "(declared %d, received %d)",
            payload_length,
            len(data) - V2GTP_HEADER_LEN,
        )
        return False
    if (
        payload_type == int(ISOV2PayloadTypes.ESDP_SETUP_REQUEST)
        and payload_length != ESDP_SETUP_PAYLOAD_LEN
    ):
        logger.warning(
            "Ignoring ESDPSetupReq with payload length %d; expected %d",
            payload_length,
            ESDP_SETUP_PAYLOAD_LEN,
        )
        return False
    return True


def normalize_esdp_peer(addr: Sequence) -> ESDPPeerKey:
    """Return a stable peer key, excluding UDP port and IPv6 flow info."""

    host = str(addr[0]).split("%", 1)[0]
    scope_id = int(addr[3]) if len(addr) > 3 else 0
    return str(IPv6Address(host)), scope_id


class ESDPPeerRegistry:
    """Track setup-negotiated EVCC limits by normalized link-local peer."""

    def __init__(self, capacity: int = MAX_TRACKED_ESDP_PEERS) -> None:
        if capacity < 1:
            raise ValueError("ESDP peer-registry capacity must be positive")
        self._capacity = capacity
        self._max_message_sizes: dict[ESDPPeerKey, int] = {}

    def record_setup(self, addr: Sequence, max_v2gtp_message_size: int) -> None:
        key = normalize_esdp_peer(addr)
        if key not in self._max_message_sizes and len(self) >= self._capacity:
            self._max_message_sizes.pop(next(iter(self._max_message_sizes)))
        self._max_message_sizes[key] = max_v2gtp_message_size

    def max_message_size(self, addr: Sequence) -> Optional[int]:
        return self._max_message_sizes.get(normalize_esdp_peer(addr))

    def clear(self) -> None:
        self._max_message_sizes.clear()

    def __len__(self) -> int:
        return len(self._max_message_sizes)


def accept_esdp_setup_request(
    message: V2GTPMessage,
    addr: Sequence,
    peers: ESDPPeerRegistry,
    secc_max_v2gtp_message_size: int,
    multiplexed_enp: MultiplexedENP,
) -> Optional[V2GTPMessage]:
    """Validate setup, record peer state, and build the setup response."""

    if message.payload_type != ISOV2PayloadTypes.ESDP_SETUP_REQUEST:
        return None
    try:
        request = ESDPSetupRequest.from_payload(message.payload)
    except InvalidESDPSetupRequestError:
        logger.warning("Ignoring malformed ESDPSetupReq")
        return None
    if request.esdp_version >> 8 > ESDP_VERSION_1_0 >> 8:
        logger.warning(
            "Ignoring unsupported ESDPSetupReq version %#04x",
            request.esdp_version,
        )
        return None

    peers.record_setup(addr, request.max_v2gtp_message_size)
    response = ESDPSetupResponse(
        ESDP_VERSION_1_0,
        secc_max_v2gtp_message_size,
        multiplexed_enp,
    )
    return V2GTPMessage(
        message.protocol,
        response.payload_type,
        response.to_payload(),
    )


def accept_esdp_request(
    message: V2GTPMessage,
    addr: Sequence,
    peers: ESDPPeerRegistry,
) -> Optional[Tuple[ESDPRequest, int]]:
    """Validate an ESDPReq and return it with the EVCC response-size limit."""

    if message.payload_type != ISOV2PayloadTypes.ESDP_REQUEST:
        return None
    try:
        request = ESDPRequest.from_payload(message.payload)
    except InvalidESDPRequestError:
        logger.warning("Ignoring malformed ESDPReq")
        return None
    if request.esdp_version >> 8 > ESDP_VERSION_1_0 >> 8:
        logger.warning(
            "Ignoring unsupported ESDPReq version %#04x",
            request.esdp_version,
        )
        return None

    peer_max_size = peers.max_message_size(addr)
    if peer_max_size is None:
        logger.warning("Ignoring ESDPReq without a preceding ESDPSetupReq")
        return None
    return request, peer_max_size


def build_esdp_response(
    config: "Config",
    host: IPv6Address,
    port: int,
    is_tls: bool,
    evse_id: str,
) -> ESDPResponse:
    """Build the SECC's ESDPRes from active transport and personality state."""

    extensions = [
        encode_extension(
            ESDPExtensionID.CHARGING_INTERFACE,
            {
                "chargingInterface": config.esdp.charging_interface.charging_interface,
                "interfaceType": config.esdp.charging_interface.interface_type,
            },
        ),
        encode_extension(
            ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM,
            {
                "electricalChargingSystemsList": config.esdp.electrical_charging_systems,
            },
        ),
        encode_extension(
            ESDPExtensionID.IPV6_SOCKET,
            {
                "ipv6SocketTuplesList": [
                    {
                        "ipv6Address": host.packed,
                        "tcpPort": port,
                        "securityProfileList": _socket_profiles(config, is_tls),
                    }
                ]
            },
        ),
        encode_extension(
            ESDPExtensionID.CHARGING_SERVICE,
            {"chargingServiceTuplesList": _charging_services(config, is_tls)},
        ),
    ]
    if config.esdp.ac_charging_parameters is not None:
        ac = config.esdp.ac_charging_parameters
        extensions.append(
            encode_extension(
                ESDPExtensionID.AC_CHARGING_PARAMETERS,
                {
                    "nominalVoltageList": ac.nominal_voltages_v,
                    "gridFrequencyList": ac.grid_frequencies_hz,
                    "numberOfPhases": ac.number_of_phases,
                },
            )
        )
    if config.esdp.emsp_info:
        extensions.append(
            encode_extension(
                ESDPExtensionID.EMSP_INFO,
                {
                    "emspIdentifiersTuplesList": [
                        {
                            "emspIdentifiersList": item.identifiers,
                            "authorizationMethodsList": item.authorization_methods,
                        }
                        for item in config.esdp.emsp_info
                    ]
                },
            )
        )
    extensions.extend(
        [
            encode_extension(
                ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS,
                {
                    "maximumContactorCelsiusTemperature": (
                        config.esdp.maximum_contactor_celsius_temperature
                    )
                },
            ),
            encode_extension(
                ESDPExtensionID.EVSE_CHARACTERISTICS,
                _evse_characteristics(config, evse_id),
            ),
        ]
    )
    return ESDPResponse(ESDP_VERSION_1_0, encode_extensions(extensions))


def _socket_profiles(config: "Config", is_tls: bool) -> list[str]:
    if not is_tls:
        return ["tcpOnly"]
    profiles = []
    if "ISO_15118_2" in (config.raw_supported_protocols or []):
        profiles.append("iso-15118-2-2014")
    if config.enable_tls_1_3 and any(
        protocol in {"ISO_15118_20_AC", "ISO_15118_20_DC"}
        for protocol in config.raw_supported_protocols or []
    ):
        profiles.append("iso-15118-20-2022")
    return profiles or ["tcpOnly"]


def _charging_services(config: "Config", is_tls: bool) -> list[dict]:
    protocol_map = {
        "DIN_SPEC_70121": "din-spec-70121-2014",
        "ISO_15118_2": "iso-15118-2-2014",
        "ISO_15118_20_AC": "iso-15118-20-2022",
        "ISO_15118_20_DC": "iso-15118-20-2022",
    }
    energy_map = {"DC": "dc", "AC": "ac", "DC_BPT": "dc-bpt", "AC_BPT": "ac-bpt"}
    modes = list(
        dict.fromkeys(
            energy_map[value]
            for value in config.raw_supported_energy_services or []
            if value in energy_map
        )
    )
    services = []
    seen = set()
    for raw_protocol in config.raw_supported_protocols or []:
        protocol = protocol_map.get(raw_protocol)
        if (
            protocol is None
            or protocol in seen
            or (raw_protocol == "DIN_SPEC_70121" and is_tls)
        ):
            continue
        seen.add(protocol)
        authorizations = _authorization_methods(config, protocol, is_tls)
        if not authorizations:
            continue
        profile = (
            "tcpOnly"
            if not is_tls
            else (
                "iso-15118-20-2022"
                if protocol == "iso-15118-20-2022"
                else "iso-15118-2-2014"
            )
        )
        services.append(
            {
                "hlcProtocol": protocol,
                "securityProfileTupleList": [
                    {
                        "securityProfile": profile,
                        "authorizationMethodList": authorizations,
                        "energyTransferModeTupleList": [
                            {
                                "energyTransferMode": mode,
                                "controlMode": "ev-spontaneous",
                            }
                            for mode in modes
                        ],
                    }
                ],
            }
        )
    if not services:
        raise ValueError(
            "ESDP could not derive a charging service from SECC capabilities"
        )
    return services


def _authorization_methods(config: "Config", protocol: str, is_tls: bool) -> list[str]:
    configured = set(config.raw_supported_auth_options or [])
    methods = ["eim"] if "EIM" in configured else []
    if is_tls and "PNC" in configured:
        if protocol == "iso-15118-2-2014":
            methods.append("pnc-2")
        elif protocol == "iso-15118-20-2022":
            methods.append("pnc-20")
    return methods


def _evse_characteristics(config: "Config", evse_id: str) -> dict:
    source = config.esdp.evse_characteristics
    values = {"evseID": evse_id}
    for wire_name, value in (
        ("chargePointOperator", source.charge_point_operator),
        ("manufacturer", source.manufacturer),
        ("model", source.model),
        ("serialNumber", source.serial_number),
        ("firmwareVersion", source.firmware_version),
    ):
        if value:
            values[wire_name] = value
    return values
