"""Slice 3 EVCC ESDP personality and configuration tests."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.shared.esdp.codec import ESDPExtensionID, decode_extensions, encode_extensions
from app.shared.messages.esdp import ESDP_VERSION_1_0, ESDPRequest
from app.shared.personality.loader import load_personality
from app.shared.personality.model import EVCCPersonality, SECCPersonality


def _evcc_config_class():
    """Load the config module without the package's transport-level imports."""

    path = Path(__file__).parents[2] / "app/evcc/evcc_config.py"
    spec = importlib.util.spec_from_file_location("esdp_evcc_config", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.EVCCConfig


def test_baseline_evcc_personality_builds_a_complete_esdp_request():
    config = _evcc_config_class().from_personality(EVCCPersonality())

    extensions = config.build_esdp_extensions()
    encoded = encode_extensions(extensions)
    request = ESDPRequest(ESDP_VERSION_1_0, encoded)
    decoded = decode_extensions(ESDPRequest.from_payload(request.to_payload()).esdp_extensions)

    assert config.esdp.max_v2gtp_message_size == 1220
    assert config.esdp.charging_interface.interface_type == "socket-inlet"
    assert [extension.known_id for extension in decoded] == [
        ESDPExtensionID.CHARGING_INTERFACE,
        ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM,
        ESDPExtensionID.CHARGING_SERVICE,
        ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS,
        ESDPExtensionID.EV_CHARACTERISTICS,
    ]
    assert decoded[-1].decoded_value == {"worldManufacturerIdentifier": "1HG"}


def test_personality_maps_optional_esdp_extensions_into_evcc_config():
    personality = EVCCPersonality.model_validate(
        {
            "esdp": {
                "tls12_ca_root_key_identifiers": [
                    "00112233445566778899aabbccddeeff00112233"
                ],
                "emsp_info": [
                    {"identifiers": ["DEABC"], "authorization_methods": ["pnc-2"]}
                ],
                "ac_charging_parameters": {
                    "nominal_voltages_v": [230],
                    "grid_frequencies_hz": [50],
                    "number_of_phases": 3,
                },
                "ev_characteristics": {"world_manufacturer_identifier": "WVW"},
            },
            "capabilities": {
                "supported_protocols": ["ISO_15118_2", "ISO_15118_20_AC"],
                "supported_auth_modes": ["EIM", "PNC"],
                "supported_energy_services": ["DC", "AC"],
            },
        }
    )
    config = _evcc_config_class().from_personality(personality)
    decoded = decode_extensions(encode_extensions(config.build_esdp_extensions()))

    assert config.esdp.ev_characteristics.world_manufacturer_identifier == "WVW"
    assert {extension.known_id for extension in decoded} == {
        ESDPExtensionID.CHARGING_INTERFACE,
        ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM,
        ESDPExtensionID.TLS12_INFO,
        ESDPExtensionID.CHARGING_SERVICE,
        ESDPExtensionID.EMSP_INFO,
        ESDPExtensionID.AC_CHARGING_PARAMETERS,
        ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS,
        ESDPExtensionID.EV_CHARACTERISTICS,
    }
    charging_service = next(
        extension.decoded_value
        for extension in decoded
        if extension.known_id is ESDPExtensionID.CHARGING_SERVICE
    )
    assert charging_service == {
        "chargingServiceTuplesList": [
            {
                "hlcProtocol": "iso-15118-2-2014",
                "securityProfileTupleList": [
                    {
                        "securityProfile": "iso-15118-2-2014",
                        "authorizationMethodList": ["eim", "pnc-2"],
                        "energyTransferModeTupleList": [
                            {"energyTransferMode": "dc", "controlMode": "ev-spontaneous"},
                            {"energyTransferMode": "ac", "controlMode": "ev-spontaneous"},
                        ],
                    }
                ],
            },
            {
                "hlcProtocol": "iso-15118-20-2022",
                "securityProfileTupleList": [
                    {
                        "securityProfile": "iso-15118-20-2022",
                        "authorizationMethodList": ["eim", "pnc-20"],
                        "energyTransferModeTupleList": [
                            {"energyTransferMode": "dc", "controlMode": "ev-spontaneous"},
                            {"energyTransferMode": "ac", "controlMode": "ev-spontaneous"},
                        ],
                    }
                ],
            },
        ]
    }


def test_esdp_validation_rejects_invalid_wire_values():
    with pytest.raises(ValidationError, match="tls12_ca_root_key_identifiers"):
        EVCCPersonality.model_validate(
            {
                "capabilities": {"supported_protocols": ["ISO_15118_2"]},
                "residual": {"tls": {"enforce_tls": True}},
            }
        )

    with pytest.raises(ValidationError):
        EVCCPersonality.model_validate(
            {"esdp": {"ac_charging_parameters": {"grid_frequencies_hz": [256]}}}
        )

    with pytest.raises(ValidationError):
        EVCCPersonality.model_validate(
            {"esdp": {"charging_interface": {"interface_type": "invalid"}}}
        )

    with pytest.raises(ValidationError, match="supported energy service"):
        EVCCPersonality.model_validate(
            {"capabilities": {"supported_energy_services": ["WPT"]}}
        )


def test_esdp_can_be_disabled_for_each_role():
    personality = EVCCPersonality.model_validate({"esdp": {"enabled": False}})
    config = _evcc_config_class().from_personality(personality)
    assert config.build_esdp_extensions() == []
    assert SECCPersonality.model_validate({"esdp": {"enabled": False}}).esdp.enabled is False


def test_esdp_example_personality_populates_every_optional_value():
    personality = load_personality("esdp-evcc-example", role="evcc")

    assert personality.esdp.control_pilot_bcb_toggle_support == [
        "slacValidation",
        "wakeup",
    ]
    assert personality.esdp.charging_interface.interface_type == "socket-inlet"
    assert personality.esdp.tls12_ca_root_key_identifiers
    assert personality.esdp.emsp_info[0].identifiers == ["DEABC", "DE*ABC"]
    assert personality.esdp.ac_charging_parameters.number_of_phases == 3
    assert personality.esdp.ev_characteristics.evcc_software_version == "0.1.0"


def test_iso2_eim_dc_personality_has_explicit_interoperable_esdp_values():
    personality = load_personality("iso2_eim_dc-evcc", role="evcc")
    config = _evcc_config_class().from_personality(personality)
    decoded = {
        extension.known_id: extension.decoded_value
        for extension in decode_extensions(
            encode_extensions(config.build_esdp_extensions())
        )
    }

    assert personality.esdp.max_v2gtp_message_size == 4096
    assert personality.esdp.multiplexed_enp is False
    assert personality.esdp.control_pilot_bcb_toggle_support == []
    assert decoded[ESDPExtensionID.CHARGING_INTERFACE] == {
        "chargingInterface": "iec-62196-3-ee",
        "interfaceType": "socket-inlet",
    }
    assert decoded[ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM] == {
        "electricalChargingSystemsList": ["iec61851-1-ed3", "iec61851-23-ed2"]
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
    assert decoded[ESDPExtensionID.EMSP_INFO] == {
        "emspIdentifiersTuplesList": [
            {
                "emspIdentifiersList": ["USINL", "US*INL"],
                "authorizationMethodsList": ["eim"],
            }
        ]
    }
    assert decoded[ESDPExtensionID.EV_CHARACTERISTICS] == {
        "worldManufacturerIdentifier": "INL",
        "vehicleDescriptorSection": "ACCCS1",
        "vehicleIndicatorSection": "00000001",
        "evccSoftwareVersion": "AcCCS-dev",
    }
