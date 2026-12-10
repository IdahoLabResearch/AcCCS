"""
    Copyright 2025, Ford Motor Company
    Copyright 2022, Switch
"""

import logging
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, field_validator

from app.shared.messages.enums import (
    UINT_16_MAX,
    AuthEnum,
    Protocol,
    ServiceV20,
)
from app.shared.personality.model import ESDPCapabilities, EVCCPersonality

logger = logging.getLogger(__name__)


class EVCCConfig(BaseModel):
    """Per-session EVCC capabilities and posture.

    This model is now built from an `EVCCPersonality`
    via `EVCCConfig.from_personality()`.
    """

    # The order in which the protocols are listed here determines the
    # priority (i.e. first list entry has higher priority than second
    # list entry).
    supported_protocols: Optional[List[Protocol]] = None
    supported_energy_services: Optional[List[ServiceV20]] = None
    supported_auth_modes: Optional[List[AuthEnum]] = None
    # The personality's raw capability strings, kept beside the resolved enums
    # because ESDP (pre-HLC discovery) needs the unresolved names, e.g. to tell
    # ISO_15118_20_AC from ISO_15118_20_DC. Mirrors SECCConfig.
    raw_supported_protocols: Optional[List[str]] = None
    raw_supported_energy_services: Optional[List[str]] = None
    raw_supported_auth_modes: Optional[List[str]] = None

    is_cert_install_needed: bool = False
    enable_tls_1_3: bool = True
    use_tls: Optional[bool] = True
    sdp_retry_cycles: Optional[int] = 1
    # ISO 15118-20 only.
    max_contract_certs: Optional[int] = 3
    enforce_tls: bool = False
    max_supporting_points: Optional[int] = 1024

    charge_loop_cycle: Optional[int] = 10
    charge_loop_delay_time: Optional[int] = 0

    # EV DC charge-ramp start seeds (ADR-0006 residual, relocated from the
    # retired `power.ev_dc` block in #102): the initial PreCharge / CurrentDemand
    # target voltage & current the EV requests before the runtime charge
    # controller (or a live-override) takes over the ramp, plus the EV-supplied
    # remaining-time estimates. Sourced from `personality.residual.charge_ramp`.
    # The announced DC/AC maxima and ISO-20 envelopes are no longer carried here
    # — they are wire-owned by the message field tree at each `*Req` build site
    # (#74/#97/#99/#101), so the simulator sources those from the message-model
    # skeletons the tree overrides, not from this config.
    ev_dc_target_voltage_v: float = 500.0
    ev_dc_target_current_a: float = 1.0
    ev_dc_remaining_time_to_full_soc_s: int = 100
    ev_dc_remaining_time_to_bulk_soc_s: int = 80

    # ISO/PAS 15118-202 ESDP discovery values. They are not an ISO 15118 HLC
    # message tree because discovery precedes application-protocol negotiation.
    esdp: ESDPCapabilities = Field(default_factory=ESDPCapabilities)

    # The [[message field tree]] (ADR-0006): per-message, per-field emitted wire
    # values, carried through from the personality so the EVCC DIN states can
    # apply construction-time substitution onto each outbound `*Req` (#74, the
    # vehicle-side mirror of the SECC's controller-held tree). Empty by default,
    # so a leaf set nowhere falls back to whatever the message builder computes.
    message_field_tree: Dict[str, Any] = Field(default_factory=dict)

    model_config = {"arbitrary_types_allowed": True}

    @classmethod
    def from_personality(cls, personality: EVCCPersonality) -> "EVCCConfig":
        caps = personality.capabilities
        tls = personality.residual.tls
        certs = personality.residual.certificates
        cp = personality.residual.charge_profile
        ramp = personality.residual.charge_ramp

        ev_config = cls(
            supported_protocols=caps.resolved_protocols(),
            supported_energy_services=caps.resolved_energy_services(),
            supported_auth_modes=caps.resolved_auth_modes(),
            raw_supported_protocols=list(caps.supported_protocols),
            raw_supported_energy_services=list(caps.supported_energy_services),
            raw_supported_auth_modes=list(caps.supported_auth_modes),
            is_cert_install_needed=caps.is_cert_install_needed,
            enable_tls_1_3=tls.enable_tls_1_3,
            use_tls=tls.use_tls,
            sdp_retry_cycles=tls.sdp_retry_cycles,
            enforce_tls=tls.enforce_tls,
            max_contract_certs=certs.max_contract_certs,
            max_supporting_points=caps.max_supporting_points,
            charge_loop_cycle=cp.cycle,
            charge_loop_delay_time=cp.delay_seconds,
            ev_dc_target_voltage_v=ramp.target_voltage_v,
            ev_dc_target_current_a=ramp.target_current_a,
            ev_dc_remaining_time_to_full_soc_s=ramp.remaining_time_to_full_soc_s,
            ev_dc_remaining_time_to_bulk_soc_s=ramp.remaining_time_to_bulk_soc_s,
            esdp=personality.esdp,
            message_field_tree=personality.message_field_tree,
        )

        logger.info("EVCC Settings (from personality):")
        for key, value in ev_config.model_dump().items():
            if key in (
                "supported_energy_services",
                "supported_protocols",
                "supported_auth_modes",
            ) and value:
                logger.info(f"{key:30}: {[item.name for item in value]}")
            elif key == "message_field_tree":
                # The tree can be a large nested dict (the full DIN baseline);
                # log only its message keys, not every leaf, to keep the
                # startup summary readable.
                logger.info(f"{key:30}: {sorted(value)}")
            else:
                logger.info(f"{key:30}: {value}")

        return ev_config

    def build_esdp_extensions(self):
        """Build the configured EVCC ESDP request extensions without transport."""

        from app.shared.esdp.codec import ESDPExtensionID, encode_extension

        if not self.esdp.enabled:
            return []

        extensions = [
            encode_extension(
                ESDPExtensionID.CHARGING_INTERFACE,
                {
                    "chargingInterface": self.esdp.charging_interface.charging_interface,
                    "interfaceType": self.esdp.charging_interface.interface_type,
                },
            ),
            encode_extension(
                ESDPExtensionID.ELECTRICAL_CHARGING_SYSTEM,
                {
                    "electricalChargingSystemsList": self.esdp.electrical_charging_systems,
                    **(
                        {
                            "controlPilotBCBToggleSupport": (
                                self.esdp.control_pilot_bcb_toggle_support
                            )
                        }
                        if self.esdp.control_pilot_bcb_toggle_support
                        else {}
                    ),
                },
            ),
        ]
        if self._uses_esdp_tls12():
            extensions.append(
                encode_extension(
                    ESDPExtensionID.TLS12_INFO,
                    {
                        "caRootKeyIdentifiersList": [
                            bytes.fromhex(value)
                            for value in self.esdp.tls12_ca_root_key_identifiers
                        ]
                    },
                )
            )

        charging_services = self._build_esdp_charging_services()
        extensions.append(
            encode_extension(
                ESDPExtensionID.CHARGING_SERVICE,
                {"chargingServiceTuplesList": charging_services},
            )
        )

        if self.esdp.emsp_info:
            extensions.append(
                encode_extension(
                    ESDPExtensionID.EMSP_INFO,
                    {
                        "emspIdentifiersTuplesList": [
                            {
                                "emspIdentifiersList": item.identifiers,
                                "authorizationMethodsList": item.authorization_methods,
                            }
                            for item in self.esdp.emsp_info
                        ]
                    },
                )
            )
        if self.esdp.ac_charging_parameters is not None:
            ac_parameters = self.esdp.ac_charging_parameters
            extensions.append(
                encode_extension(
                    ESDPExtensionID.AC_CHARGING_PARAMETERS,
                    {
                        "nominalVoltageList": ac_parameters.nominal_voltages_v,
                        "gridFrequencyList": ac_parameters.grid_frequencies_hz,
                        "numberOfPhases": ac_parameters.number_of_phases,
                    },
                )
            )
        extensions.extend(
            [
                encode_extension(
                    ESDPExtensionID.CONDUCTIVE_CHARGING_INTERFACE_LIMITATIONS,
                    {
                        "maximumContactorCelsiusTemperature": (
                            self.esdp.maximum_contactor_celsius_temperature
                        )
                    },
                ),
                encode_extension(
                    ESDPExtensionID.EV_CHARACTERISTICS,
                    {
                        "worldManufacturerIdentifier": (
                            self.esdp.ev_characteristics.world_manufacturer_identifier
                        ),
                        **(
                            {
                                "vehicleDescriptorSection": (
                                    self.esdp.ev_characteristics.vehicle_descriptor_section
                                )
                            }
                            if self.esdp.ev_characteristics.vehicle_descriptor_section
                            else {}
                        ),
                        **(
                            {
                                "vehicleIndicatorSection": (
                                    self.esdp.ev_characteristics.vehicle_indicator_section
                                )
                            }
                            if self.esdp.ev_characteristics.vehicle_indicator_section
                            else {}
                        ),
                        **(
                            {
                                "evccSoftwareVersion": (
                                    self.esdp.ev_characteristics.evcc_software_version
                                )
                            }
                            if self.esdp.ev_characteristics.evcc_software_version
                            else {}
                        ),
                    },
                ),
            ]
        )
        return extensions

    def _build_esdp_charging_services(self):
        """Derive ESDP services from the personality's shared capabilities."""

        protocol_to_hlc = {
            "DIN_SPEC_70121": "din-spec-70121-2014",
            "ISO_15118_2": "iso-15118-2-2014",
            "ISO_15118_20_AC": "iso-15118-20-2022",
            "ISO_15118_20_DC": "iso-15118-20-2022",
        }
        energy_service_to_mode = {
            "DC": "dc",
            "AC": "ac",
            "DC_BPT": "dc-bpt",
            "AC_BPT": "ac-bpt",
        }
        energy_transfer_modes = list(
            dict.fromkeys(
                energy_service_to_mode[service]
                for service in self.raw_supported_energy_services or []
                if service in energy_service_to_mode
            )
        )
        if not energy_transfer_modes:
            raise ValueError(
                "ESDP requires at least one supported AC, DC, or BPT energy service"
            )

        services = []
        seen_hlc_protocols = set()
        for protocol in self.raw_supported_protocols or []:
            hlc_protocol = protocol_to_hlc.get(protocol)
            if hlc_protocol is None or hlc_protocol in seen_hlc_protocols:
                continue
            seen_hlc_protocols.add(hlc_protocol)

            authorization_methods = self._esdp_authorization_methods(hlc_protocol)
            if not authorization_methods:
                continue
            services.append(
                {
                    "hlcProtocol": hlc_protocol,
                    "securityProfileTupleList": [
                        {
                            "securityProfile": self._esdp_security_profile(
                                hlc_protocol
                            ),
                            "authorizationMethodList": authorization_methods,
                            "energyTransferModeTupleList": [
                                {
                                    "energyTransferMode": energy_transfer_mode,
                                    "controlMode": "ev-spontaneous",
                                }
                                for energy_transfer_mode in energy_transfer_modes
                            ],
                        }
                    ],
                }
            )
        if not services:
            raise ValueError(
                "ESDP could not derive a charging service from configured capabilities"
            )
        return services

    def _esdp_authorization_methods(self, hlc_protocol: str):
        configured = set(self.raw_supported_auth_modes or [])
        methods = []
        if "EIM" in configured:
            methods.append("eim")
        if "PNC" in configured:
            if hlc_protocol == "iso-15118-2-2014":
                methods.append("pnc-2")
            elif hlc_protocol == "iso-15118-20-2022":
                methods.append("pnc-20")
        return methods

    def _esdp_security_profile(self, hlc_protocol: str) -> str:
        if (
            hlc_protocol == "iso-15118-20-2022"
            and self.enable_tls_1_3
            and (self.use_tls or self.enforce_tls)
        ):
            return "iso-15118-20-2022"
        if hlc_protocol == "iso-15118-2-2014" and self._uses_esdp_tls12():
            return "iso-15118-2-2014"
        return "tcpOnly"

    def _uses_esdp_tls12(self) -> bool:
        return bool(
            "ISO_15118_2" in (self.raw_supported_protocols or [])
            and (self.use_tls or self.enforce_tls)
            and self.esdp.tls12_ca_root_key_identifiers
        )

    @field_validator("max_supporting_points", mode="before")
    @classmethod
    def check_max_supporting_points(cls, value):
        if value is None:
            return value
        if not 0 <= value <= 1024:
            raise ValueError(
                "Wrong range for max_supporting_points. Should be in [0..1024]"
            )
        return value

    @field_validator("sdp_retry_cycles", mode="before")
    @classmethod
    def check_sdp_retry_cycle(cls, value):
        if value is None:
            return value
        if value < 0:
            raise ValueError("Wrong range for sdp_retry_cycles. Should be in [0..]")
        return value

    @field_validator("max_contract_certs", mode="before")
    @classmethod
    def check_max_contract_certs(cls, value):
        if value is None:
            return value
        if not 1 < value < UINT_16_MAX:
            raise ValueError(
                "Wrong range for max_contract_certs. Should be in [1..UINT_16_MAX]"
            )
        return value
