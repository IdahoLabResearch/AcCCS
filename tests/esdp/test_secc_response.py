"""Slice 5 SECC ESDP response construction tests."""

from __future__ import annotations

import importlib.util
import sys
from ipaddress import IPv6Address
from pathlib import Path
from types import SimpleNamespace

from app.shared.esdp.codec import ESDPExtensionID, decode_extensions
from app.shared.personality.loader import load_personality
from app.shared.personality.model import SECCPersonality


def _module():
    path = Path(__file__).parents[2] / "app/secc/esdp.py"
    spec = importlib.util.spec_from_file_location("esdp_test_secc", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _config():
    personality = SECCPersonality()
    return SimpleNamespace(
        esdp=personality.esdp,
        raw_supported_protocols=personality.capabilities.supported_protocols,
        raw_supported_auth_options=personality.capabilities.supported_auth_modes,
        raw_supported_energy_services=personality.capabilities.supported_energy_services,
        enable_tls_1_3=True,
    )


def test_secc_response_advertises_active_tls_endpoint_and_evse_identity():
    response = _module().build_esdp_response(
        _config(), IPv6Address("fe80::10"), 15118, True, "DE*ACCCS*E123"
    )
    extensions = decode_extensions(response.esdp_extensions)
    decoded = {extension.known_id: extension.decoded_value for extension in extensions}

    assert decoded[ESDPExtensionID.IPV6_SOCKET]["ipv6SocketTuplesList"][0] == {
        "ipv6Address": IPv6Address("fe80::10").packed,
        "tcpPort": 15118,
        "securityProfileList": ["iso-15118-2-2014", "iso-15118-20-2022"],
    }
    assert decoded[ESDPExtensionID.EVSE_CHARACTERISTICS]["evseID"] == "DE*ACCCS*E123"
    assert ESDPExtensionID.EV_CHARACTERISTICS not in decoded


def test_iso2_eim_dc_profile_matches_acccs_evse_interop_identity():
    personality = load_personality("iso2_eim_dc-secc", role="secc")
    config = SimpleNamespace(
        esdp=personality.esdp,
        raw_supported_protocols=personality.capabilities.supported_protocols,
        raw_supported_auth_options=personality.capabilities.supported_auth_modes,
        raw_supported_energy_services=personality.capabilities.supported_energy_services,
        enable_tls_1_3=personality.residual.tls.enable_tls_1_3,
    )

    response = _module().build_esdp_response(
        config, IPv6Address("fe80::1"), 15118, False, "US*ACCCS*E0001"
    )
    decoded = {
        extension.known_id: extension.decoded_value
        for extension in decode_extensions(response.esdp_extensions)
    }

    assert personality.esdp.max_v2gtp_message_size == 8200
    assert personality.esdp.multiplexed_enp is False
    assert decoded[ESDPExtensionID.CHARGING_INTERFACE] == {
        "chargingInterface": "sae-j3400",
        "interfaceType": "connector-plug",
    }
    assert decoded[ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM] == {
        "electricalChargingSystemsList": ["sae-j3400-202409"]
    }
    assert decoded[ESDPExtensionID.IPV6_SOCKET]["ipv6SocketTuplesList"][0] == {
        "ipv6Address": IPv6Address("fe80::1").packed,
        "tcpPort": 15118,
        "securityProfileList": ["tcpOnly"],
    }
    assert decoded[ESDPExtensionID.CHARGING_SERVICE] == {
        "chargingServiceTuplesList": [
            {
                "hlcProtocol": "iso-15118-2-2014",
                "securityProfileTupleList": [
                    {
                        "securityProfile": "tcpOnly",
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
    }
    assert ESDPExtensionID.EMSP_INFO not in decoded
    assert decoded[ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS] == {
        "maximumContactorCelsiusTemperature": 85
    }
    assert decoded[ESDPExtensionID.EVSE_CHARACTERISTICS] == {
        "evseID": "US*ACCCS*E0001",
        "chargePointOperator": "AcCCS",
        "manufacturer": "AcCCS",
        "model": "AcCCS-SECC",
        "serialNumber": "ACCCS-SECC-0001",
        "firmwareVersion": "AcCCS-dev",
    }
