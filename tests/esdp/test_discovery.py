"""Slice 4 EVCC ESDP discovery lifecycle tests."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from pathlib import Path

from app.shared.esdp.codec import ESDPExtensionID, encode_extension, encode_extensions
from app.shared.messages.enums import ISOV2PayloadTypes, Protocol
from app.shared.messages.esdp import (
    ESDP_VERSION_1_0,
    ESDPResponse,
    ESDPSetupResponse,
    MultiplexedENP,
)
from app.shared.messages.v2gtp import V2GTPMessage
from app.shared.network import ESDP_SERVER_PORT, SDP_MULTICAST_GROUP
from app.shared.notifications import UDPPacketNotification
from app.shared.personality.model import EVCCPersonality


def _load_module(module_name: str, relative_path: str):
    path = Path(__file__).parents[2] / relative_path
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _config():
    config_module = _load_module("esdp_test_evcc_config", "app/evcc/evcc_config.py")
    return config_module.EVCCConfig.from_personality(EVCCPersonality())


def _discovery_module():
    return _load_module("esdp_test_discovery", "app/evcc/esdp_discovery.py")


def _packet(payload_type, payload: bytes, address: str) -> UDPPacketNotification:
    return UDPPacketNotification(
        V2GTPMessage(Protocol.UNKNOWN, payload_type, payload).to_bytes(),
        (address, ESDP_SERVER_PORT),
    )


def _setup_response(
    address: str = "fe80::10", port: int = ESDP_SERVER_PORT
) -> UDPPacketNotification:
    response = ESDPSetupResponse(ESDP_VERSION_1_0, 1220, MultiplexedENP.NOT_SUPPORTED)
    packet = _packet(
        ISOV2PayloadTypes.ESDP_SETUP_RESPONSE,
        response.to_payload(),
        address,
    )
    packet.addr = (address, port)
    return packet


def _esdp_response(
    security_profiles: list[str], address: str = "fe80::10"
) -> UDPPacketNotification:
    extension = encode_extension(
        ESDPExtensionID.IPV6_SOCKET,
        {
            "ipv6SocketTuplesList": [
                {
                    "ipv6Address": bytes.fromhex("fe800000000000000000000000000020"),
                    "tcpPort": 15118,
                    "securityProfileList": security_profiles,
                }
            ]
        },
    )
    response = ESDPResponse(ESDP_VERSION_1_0, encode_extensions([extension]))
    return _packet(ISOV2PayloadTypes.ESDP_RESPONSE, response.to_payload(), address)


class _FakeUDPClient:
    def __init__(self, replies):
        self.replies = list(replies)
        self.calls = []

    def send(self, message, destination):
        self.calls.append((message, destination))

    async def receive_packet(self, timeout):
        reply = self.replies.pop(0) if self.replies else asyncio.TimeoutError()
        if isinstance(reply, Exception):
            await asyncio.sleep(timeout)
            raise reply
        return reply


async def test_discovery_uses_multicast_setup_then_unicast_request():
    discovery_module = _discovery_module()
    client = _FakeUDPClient([_setup_response(), _esdp_response(["tcpOnly"])])

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert str(endpoint.host) == "fe80::20"
    assert endpoint.port == 15118
    assert endpoint.is_tls is False
    assert client.calls[0][0].payload_type == ISOV2PayloadTypes.ESDP_SETUP_REQUEST
    assert client.calls[0][1] == (SDP_MULTICAST_GROUP, ESDP_SERVER_PORT)
    assert client.calls[1][0].payload_type == ISOV2PayloadTypes.ESDP_REQUEST
    assert client.calls[1][1] == ("fe80::10", ESDP_SERVER_PORT)


async def test_discovery_prefers_configured_tls_profile_over_plaintext():
    discovery_module = _discovery_module()
    client = _FakeUDPClient(
        [_setup_response(), _esdp_response(["tcpOnly", "iso-15118-20-2022"])]
    )

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint.is_tls is True


async def test_discovery_falls_back_when_no_setup_response_arrives(monkeypatch):
    discovery_module = _discovery_module()
    monkeypatch.setattr(discovery_module, "ESDP_RETRY_INTERVAL", 0.001)
    monkeypatch.setattr(discovery_module, "ESDP_SETUP_DEADLINE", 0.003)
    client = _FakeUDPClient([asyncio.TimeoutError()] * 3)

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint is None
    assert len(client.calls) >= 1


async def test_discovery_ignores_looped_back_setup_request_without_resending():
    discovery_module = _discovery_module()
    looped_request = _packet(
        ISOV2PayloadTypes.ESDP_SETUP_REQUEST,
        bytes.fromhex("010004c400"),
        "fe80::20",
    )
    client = _FakeUDPClient(
        [looped_request, _setup_response(), _esdp_response(["tcpOnly"])]
    )

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint is not None
    assert [call[0].payload_type for call in client.calls] == [
        ISOV2PayloadTypes.ESDP_SETUP_REQUEST,
        ISOV2PayloadTypes.ESDP_REQUEST,
    ]


async def test_discovery_ignores_setup_response_from_wrong_source_port():
    discovery_module = _discovery_module()
    client = _FakeUDPClient(
        [
            _setup_response(port=15118),
            _setup_response(),
            _esdp_response(["tcpOnly"]),
        ]
    )

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint is not None
    assert [
        call[0].payload_type for call in client.calls
    ] == [
        ISOV2PayloadTypes.ESDP_SETUP_REQUEST,
        ISOV2PayloadTypes.ESDP_REQUEST,
    ]


async def test_discovery_ignores_stale_setup_response_during_request_phase():
    discovery_module = _discovery_module()
    client = _FakeUDPClient(
        [
            _setup_response(),
            _setup_response(),
            _esdp_response(["tcpOnly"]),
        ]
    )

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint is not None
    assert [call[0].payload_type for call in client.calls] == [
        ISOV2PayloadTypes.ESDP_SETUP_REQUEST,
        ISOV2PayloadTypes.ESDP_REQUEST,
    ]


async def test_discovery_rejects_an_incompatible_security_profile():
    discovery_module = _discovery_module()
    client = _FakeUDPClient([_setup_response(), _esdp_response(["iso-15118-2-2026"])])

    endpoint = await discovery_module.ESDPDiscovery(_config(), client).discover()

    assert endpoint is None
