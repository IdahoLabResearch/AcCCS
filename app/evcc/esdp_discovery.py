"""EVCC ESDP discovery exchange and endpoint selection.

This module owns the ESDP UDP sequence only. It neither opens TCP/TLS nor
changes EVCC session state, allowing the SDP handler to retain a single
connection-start decision and a legacy fallback path.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from ipaddress import IPv6Address
from time import monotonic
from typing import TYPE_CHECKING, Optional, Tuple

from app.shared.esdp.codec import ESDPExtensionID, decode_extensions, encode_extensions
from app.shared.exceptions import (
    InvalidESDPResponseError,
    InvalidESDPSetupResponseError,
    InvalidESDPExtensionsError,
    InvalidV2GTPMessageError,
)
from app.shared.messages.enums import ISOV2PayloadTypes, Protocol
from app.shared.messages.esdp import (
    ESDP_VERSION_1_0,
    ESDPRequest,
    ESDPResponse,
    ESDPSetupRequest,
    ESDPSetupResponse,
    MultiplexedENP,
)
from app.shared.messages.v2gtp import V2GTPMessage
from app.shared.network import ESDP_SERVER_PORT, SDP_MULTICAST_GROUP

if TYPE_CHECKING:
    from app.evcc.evcc_config import EVCCConfig
    from app.evcc.transport.udp_client import UDPClient


logger = logging.getLogger(__name__)

ESDP_RETRY_INTERVAL = 0.050
ESDP_SETUP_DEADLINE = 0.250
ESDP_REQUEST_DEADLINE = 0.500


@dataclass(frozen=True)
class ESDPEndpoint:
    """A TCP/TLS endpoint selected from a valid ESDP response."""

    host: IPv6Address
    port: int
    is_tls: bool


class ESDPDiscovery:
    """Perform one EVCC ESDP discovery attempt after receiving an SDP response."""

    def __init__(self, config: "EVCCConfig", udp_client: "UDPClient"):
        self._config = config
        self._udp_client = udp_client

    async def discover(self) -> Optional[ESDPEndpoint]:
        """Return an ESDP endpoint, or ``None`` when SDP fallback is required."""

        setup_response, source_address = await self._exchange_setup()
        if setup_response is None or source_address is None:
            return None

        extensions = encode_extensions(self._config.build_esdp_extensions())
        request = ESDPRequest(ESDP_VERSION_1_0, extensions)
        message = V2GTPMessage(
            Protocol.UNKNOWN, request.payload_type, request.to_payload()
        )
        if len(message.to_bytes()) > setup_response.max_v2gtp_message_size:
            logger.warning(
                "ESDP request (%d bytes) exceeds SECC maximum V2GTP message size (%d)",
                len(message.to_bytes()),
                setup_response.max_v2gtp_message_size,
            )
            return None

        response = await self._exchange_response(
            message, (source_address, ESDP_SERVER_PORT)
        )
        if response is None:
            return None
        return self._select_endpoint(response)

    async def _exchange_setup(
        self,
    ) -> Tuple[Optional[ESDPSetupResponse], Optional[str]]:
        setup_request = ESDPSetupRequest(
            ESDP_VERSION_1_0,
            self._config.esdp.max_v2gtp_message_size,
            (
                MultiplexedENP.SUPPORTED
                if self._config.esdp.multiplexed_enp
                else MultiplexedENP.NOT_SUPPORTED
            ),
        )
        message = V2GTPMessage(
            Protocol.UNKNOWN, setup_request.payload_type, setup_request.to_payload()
        )
        deadline = monotonic() + ESDP_SETUP_DEADLINE
        while monotonic() < deadline:
            retry_deadline = min(
                deadline,
                monotonic() + ESDP_RETRY_INTERVAL,
            )
            self._udp_client.send(
                message,
                (SDP_MULTICAST_GROUP, ESDP_SERVER_PORT),
            )
            while monotonic() < retry_deadline:
                packet = await self._receive_once(retry_deadline)
                if packet is None:
                    break
                if packet.addr[1] != ESDP_SERVER_PORT:
                    logger.debug(
                        "Ignoring ESDPSetupRes candidate from UDP port %d",
                        packet.addr[1],
                    )
                    continue
                try:
                    v2gtp_message = V2GTPMessage.from_bytes(
                        Protocol.UNKNOWN, packet.data
                    )
                    if (
                        v2gtp_message.payload_type
                        != ISOV2PayloadTypes.ESDP_SETUP_RESPONSE
                    ):
                        continue
                    response = ESDPSetupResponse.from_payload(v2gtp_message.payload)
                except (InvalidV2GTPMessageError, InvalidESDPSetupResponseError):
                    logger.warning("Ignoring malformed ESDPSetupRes")
                    continue
                if response.esdp_version >> 8 > ESDP_VERSION_1_0 >> 8:
                    logger.warning(
                        "Ignoring unsupported ESDP major version %#04x",
                        response.esdp_version,
                    )
                    continue
                return response, packet.addr[0]
        logger.info(
            "No ESDPSetupRes received within %.0f ms",
            ESDP_SETUP_DEADLINE * 1000,
        )
        return None, None

    async def _exchange_response(
        self, message: V2GTPMessage, destination: Tuple[str, int]
    ) -> Optional[ESDPResponse]:
        deadline = monotonic() + ESDP_REQUEST_DEADLINE
        while monotonic() < deadline:
            retry_deadline = min(
                deadline,
                monotonic() + ESDP_RETRY_INTERVAL,
            )
            self._udp_client.send(message, destination)
            while monotonic() < retry_deadline:
                packet = await self._receive_once(retry_deadline)
                if packet is None:
                    break
                if packet.addr[1] != ESDP_SERVER_PORT:
                    logger.debug(
                        "Ignoring ESDPRes candidate from UDP port %d",
                        packet.addr[1],
                    )
                    continue
                try:
                    v2gtp_message = V2GTPMessage.from_bytes(
                        Protocol.UNKNOWN, packet.data
                    )
                    if v2gtp_message.payload_type != ISOV2PayloadTypes.ESDP_RESPONSE:
                        continue
                    response = ESDPResponse.from_payload(v2gtp_message.payload)
                    if response.esdp_version >> 8 > ESDP_VERSION_1_0 >> 8:
                        logger.warning(
                            "Ignoring unsupported ESDP major version %#04x",
                            response.esdp_version,
                        )
                        continue
                    return response
                except (InvalidV2GTPMessageError, InvalidESDPResponseError):
                    logger.warning("Ignoring malformed ESDPRes")
                    continue
        logger.info("No ESDPRes received within %.0f ms", ESDP_REQUEST_DEADLINE * 1000)
        return None

    async def _receive_once(self, deadline: float):
        timeout = deadline - monotonic()
        if timeout <= 0:
            return None
        try:
            return await self._udp_client.receive_packet(timeout)
        except asyncio.TimeoutError:
            return None

    def _select_endpoint(self, response: ESDPResponse) -> Optional[ESDPEndpoint]:
        try:
            extensions = decode_extensions(response.esdp_extensions)
        except InvalidESDPExtensionsError as exc:
            logger.warning("Ignoring malformed ESDP extension block: %s", exc)
            return None

        ipv6_extension = next(
            (
                extension.decoded_value
                for extension in extensions
                if extension.known_id is ESDPExtensionID.IPV6_SOCKET
            ),
            None,
        )
        if ipv6_extension is None:
            logger.warning("ESDPRes did not include an IPv6 Socket extension")
            return None

        for profile in self._security_preferences():
            for socket_tuple in ipv6_extension["ipv6SocketTuplesList"]:
                if profile in socket_tuple["securityProfileList"]:
                    return ESDPEndpoint(
                        host=IPv6Address(socket_tuple["ipv6Address"]),
                        port=socket_tuple["tcpPort"],
                        is_tls=profile != "tcpOnly",
                    )

        logger.warning("ESDPRes did not offer a compatible security profile")
        return None

    def _security_preferences(self) -> list[str]:
        preferences = []
        protocols = self._config.raw_supported_protocols or []
        wants_tls = self._config.use_tls or self._config.enforce_tls
        for protocol in protocols:
            if protocol == "ISO_15118_2" and self._config._uses_esdp_tls12():
                preferences.append("iso-15118-2-2014")
            elif (
                protocol in {"ISO_15118_20_AC", "ISO_15118_20_DC"}
                and self._config.enable_tls_1_3
                and wants_tls
            ):
                preferences.append("iso-15118-20-2022")
        if not self._config.enforce_tls:
            preferences.append("tcpOnly")
        return list(dict.fromkeys(preferences))
