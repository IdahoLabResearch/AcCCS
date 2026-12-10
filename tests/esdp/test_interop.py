"""AcCCS EVCC-to-SECC ESDP protocol integration without host networking."""

from __future__ import annotations

import importlib.util
import sys
from ipaddress import IPv6Address
from pathlib import Path
from types import SimpleNamespace

from app.shared.messages.enums import ISOV2PayloadTypes, Protocol
from app.shared.messages.esdp import ESDPSetupRequest, ESDPSetupResponse, MultiplexedENP
from app.shared.messages.v2gtp import V2GTPMessage
from app.shared.network import ESDP_SERVER_PORT, SDP_MULTICAST_GROUP
from app.shared.notifications import UDPPacketNotification
from app.shared.personality.model import EVCCPersonality, SECCPersonality


def _load(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[2] / relative_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def _evcc_config():
    return _load("interop_evcc_config", "app/evcc/evcc_config.py").EVCCConfig.from_personality(EVCCPersonality())


def _secc_config():
    personality = SECCPersonality()
    return SimpleNamespace(
        esdp=personality.esdp,
        raw_supported_protocols=personality.capabilities.supported_protocols,
        raw_supported_auth_options=personality.capabilities.supported_auth_modes,
        raw_supported_energy_services=personality.capabilities.supported_energy_services,
        enable_tls_1_3=True,
    )


class _AcCCSSECCPeer:
    def __init__(self):
        self.destinations = []
        self.pending_message = None
        self._response_builder = _load("interop_secc", "app/secc/esdp.py").build_esdp_response

    def send(self, message, destination):
        self.destinations.append(destination)
        self.pending_message = message

    async def receive_packet(self, timeout):
        message = self.pending_message
        assert message is not None
        self.pending_message = None
        if message.payload_type == ISOV2PayloadTypes.ESDP_SETUP_REQUEST:
            ESDPSetupRequest.from_payload(message.payload)
            setup = ESDPSetupResponse(0x0100, 1220, MultiplexedENP.NOT_SUPPORTED)
            payload_type, payload = setup.payload_type, setup.to_payload()
        else:
            response = self._response_builder(
                _secc_config(), IPv6Address("fe80::10"), 49152, True, "DE*ACCCS*E123"
            )
            payload_type, payload = response.payload_type, response.to_payload()
        return UDPPacketNotification(
            V2GTPMessage(Protocol.UNKNOWN, payload_type, payload).to_bytes(),
            ("fe80::10", ESDP_SERVER_PORT),
        )


async def test_acccs_evcc_selects_acccs_secc_esdp_tls_endpoint():
    peer = _AcCCSSECCPeer()
    discovery = _load("interop_discovery", "app/evcc/esdp_discovery.py").ESDPDiscovery

    endpoint = await discovery(_evcc_config(), peer).discover()

    assert str(endpoint.host) == "fe80::10"
    assert endpoint.port == 49152
    assert endpoint.is_tls is True
    assert peer.destinations == [
        (SDP_MULTICAST_GROUP, ESDP_SERVER_PORT),
        ("fe80::10", ESDP_SERVER_PORT),
    ]
