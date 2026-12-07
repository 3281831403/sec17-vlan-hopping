"""Tagged-frame admission guard for a switch trunk group"""

from .trunk import (
    ERROR,
    KINDS,
    PORT_MODES,
    STAGES,
    classify_tag,
    effective_vlan,
    parse_switch,
    profile,
    read_frame,
    run_frame,
    vlan_allowed,
)

__all__ = [
    "ERROR",
    "KINDS",
    "PORT_MODES",
    "STAGES",
    "classify_tag",
    "effective_vlan",
    "parse_switch",
    "profile",
    "read_frame",
    "run_frame",
    "vlan_allowed",
]
