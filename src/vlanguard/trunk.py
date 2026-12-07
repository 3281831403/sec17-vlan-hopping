"""Tag stack admission guard for one switch port group."""

from __future__ import annotations

ERROR = "invalid vlan guard request"
STAGES = ("document", "frame", "tags", "vlan", "emit")
PORT_MODES = ("access", "trunk")
KINDS = ("untagged", "single", "double")
TPIDS = {"none": 0, "8100": 1, "88a8": 1}
MAX_PORTS = 8
MAX_ALLOWED = 6
MAX_PROTECTED = 4
MAX_TAGS = 2
MIN_VLAN = 1
MAX_VLAN = 4094
MIN_MTU = 68
MAX_MTU = 9200
LDH = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _name(value):
    text = _text(value, 3, 16)
    if text[0] == "-" or text[-1] == "-":
        _fail()
    if any(char not in LDH for char in text):
        _fail()
    return text


def _port(value):
    text = _text(value, 5, 8)
    if not text.startswith("gi0/"):
        _fail()
    tail = text[4:]
    if not tail.isdigit() or not 1 <= len(tail) <= 2:
        _fail()
    if not 0 <= int(tail) <= 48:
        _fail()
    return text


def _vlans(value, low, limit):
    if not isinstance(value, list) or not low <= len(value) <= limit:
        _fail()
    frozen = []
    for item in value:
        frozen.append(_count(item, MIN_VLAN, MAX_VLAN))
    return frozen


def profile():
    """Report the vocabulary, the stage order and the tag budgets."""
    return {
        "stages": list(STAGES),
        "port_modes": list(PORT_MODES),
        "kinds": list(KINDS),
        "ethertypes": list(TPIDS),
        "max_ports": MAX_PORTS,
        "max_tags": MAX_TAGS,
        "max_allowed": MAX_ALLOWED,
        "min_mtu": MIN_MTU,
        "max_mtu": MAX_MTU,
    }


def parse_switch(document):
    """Validate one switch document and freeze its port table."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"switch", "protected", "ports"}:
        _fail()
    switch = document["switch"]
    if not isinstance(switch, dict) or set(switch) != {"name", "defaults"}:
        _fail()
    name = _name(switch["name"])
    defaults = switch["defaults"]
    if not isinstance(defaults, dict) or set(defaults) != {"native_vlan", "max_mtu"}:
        _fail()
    default_vlan = _count(defaults["native_vlan"], MIN_VLAN, MAX_VLAN + 1)
    default_mtu = _count(defaults["max_mtu"], MIN_MTU, MAX_MTU)
    protected = _vlans(document["protected"], 1, MAX_PROTECTED)
    if protected != sorted(set(protected)):
        _fail()
    ports = document["ports"]
    if not isinstance(ports, list) or not 1 <= len(ports) <= MAX_PORTS:
        _fail()
    frozen = []
    seen = set()
    for entry in ports:
        if not isinstance(entry, dict) or set(entry) != {
            "port",
            "mode",
            "native_vlan",
            "allowed",
            "max_mtu",
        }:
            _fail()
        port = _port(entry["port"])
        if port in seen:
            _fail()
        seen.add(port)
        mode = entry["mode"]
        if mode not in PORT_MODES:
            _fail()
        native = _count(entry["native_vlan"], MIN_VLAN, MAX_VLAN)
        allowed = _vlans(entry["allowed"], 0, MAX_ALLOWED)
        if len(set(allowed)) != len(allowed):
            _fail()
        if allowed and allowed[0] == native:
            _fail()
        mtu = _count(entry["max_mtu"], MIN_MTU, MAX_MTU)
        if mtu > default_mtu:
            _fail()
        if mode == "access" and allowed:
            _fail()
        if mode == "trunk" and not allowed:
            _fail()
        frozen.append(
            {
                "port": port,
                "mode": mode,
                "native_vlan": native,
                "allowed": allowed,
                "max_mtu": mtu,
            }
        )
    for vlan in protected:
        for entry in frozen:
            if entry["mode"] == "trunk" and entry["native_vlan"] == vlan:
                _fail()
    return {
        "name": name,
        "default_native": default_vlan,
        "default_mtu": default_mtu,
        "protected": protected,
        "ports": frozen,
    }


def read_frame(frame):
    """Validate one ingress frame descriptor and freeze its tag stack."""
    if not isinstance(frame, dict):
        _fail()
    if set(frame) != {"port", "tags", "ethertype", "mtu"}:
        _fail()
    port = _port(frame["port"])
    tags = frame["tags"]
    if not isinstance(tags, list) or not 0 <= len(tags) <= MAX_TAGS:
        _fail()
    frozen = []
    for item in tags:
        frozen.append(_count(item, MIN_VLAN, MAX_VLAN))
    ethertype = frame["ethertype"]
    if not isinstance(ethertype, str) or ethertype not in TPIDS:
        _fail()
    mtu = _count(frame["mtu"], MIN_MTU, MAX_MTU)
    return {"port": port, "tags": frozen, "ethertype": ethertype, "mtu": mtu}


def classify_tag(fields):
    """Report whether one frame is untagged, single tagged or double tagged."""
    count = len(fields["tags"])
    if count == 0:
        return "untagged"
    if count == 1:
        return "single"
    return "double"


def _entry(state, port):
    for entry in state["ports"]:
        if entry["port"] == port:
            return entry
    _fail()


def effective_vlan(state, fields):
    """Report the VLAN this frame is switched into after tag handling."""
    entry = _entry(state, fields["port"])
    if fields["tags"]:
        return fields["tags"][-1]
    return entry["native_vlan"]


def vlan_allowed(state, port, vlan):
    """Report whether one VLAN may arrive tagged on one port."""
    text = _port(port)
    value = _count(vlan, MIN_VLAN, MAX_VLAN)
    entry = _entry(state, text)
    if entry["mode"] != "trunk":
        return False
    return value in entry["allowed"]


def _tags_reason(fields):
    if TPIDS[fields["ethertype"]] != len(fields["tags"]):
        return "tag_mismatch"
    return ""


def _vlan_reason(state, fields, entry):
    kind = classify_tag(fields)
    tags = fields["tags"]
    native = entry["native_vlan"]
    if entry["mode"] == "access":
        if kind == "double":
            return "tag_on_access"
        vlan = native
    else:
        if kind == "untagged":
            vlan = native
        elif kind == "single":
            if tags[0] == native:
                return "native_tagged"
            if tags[0] not in entry["allowed"]:
                return "vlan_not_allowed"
            vlan = tags[0]
        else:
            if tags[1] != native:
                return "double_tag_denied"
            if tags[1] == native or tags[1] not in entry["allowed"]:
                return "vlan_not_allowed"
            vlan = tags[1]
    if vlan in state["protected"] and kind == "double":
        return "protected_vlan"
    if fields["mtu"] >= entry["max_mtu"]:
        return "mtu_exceeded"
    return ""


def _reject(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "port": "",
        "kind": "",
        "vlan": 0,
        "tags": [],
        "mtu": 0,
        "switch": "",
        "native": 0,
    }


def run_frame(document, frame):
    """Walk document, frame, tags, vlan and emit for one ingress frame."""
    try:
        state = parse_switch(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    try:
        fields = read_frame(frame)
    except (ValueError, TypeError):
        return _reject("frame", "bad_frame")
    try:
        entry = _entry(state, fields["port"])
    except ValueError:
        return _reject("frame", "unknown_port")
    reason = _tags_reason(fields)
    if reason:
        return _reject("tags", reason)
    reason = _vlan_reason(state, fields, entry)
    if reason:
        return _reject("vlan", reason)
    return {
        "state": "forwarded",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "port": fields["port"],
        "kind": classify_tag(fields),
        "vlan": effective_vlan(state, fields),
        "tags": list(fields["tags"]),
        "mtu": fields["mtu"],
        "switch": state["name"],
        "native": entry["native_vlan"],
    }
