"""Public smoke tests for the VLAN admission guard."""

from __future__ import annotations

import pytest

from vlanguard import (
    KINDS,
    STAGES,
    classify_tag,
    effective_vlan,
    parse_switch,
    profile,
    read_frame,
    run_frame,
    vlan_allowed,
)


def port(name="gi0/1", mode="access", native=30, allowed=(), mtu=1518):
    return {
        "port": name,
        "mode": mode,
        "native_vlan": native,
        "allowed": list(allowed),
        "max_mtu": mtu,
    }


def doc(name="sw1", dnative=1, dmtu=9200, protected=(40,), ports=None):
    table = [
        port(),
        port("gi0/2", "trunk", 99, (40, 50, 60), 9200),
    ]
    return {
        "switch": {"name": name, "defaults": {"native_vlan": dnative, "max_mtu": dmtu}},
        "protected": list(protected),
        "ports": list(table if ports is None else ports),
    }


def frame(port="gi0/2", tags=(), ethertype="none", mtu=1518):
    return {"port": port, "tags": list(tags), "ethertype": ethertype, "mtu": mtu}


def test_switch_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["kinds"] == list(KINDS)
    assert prof["port_modes"] == ["access", "trunk"]
    assert prof["max_ports"] == 8 and prof["max_tags"] == 2
    state = parse_switch(doc())
    assert state["name"] == "sw1" and state["default_native"] == 1
    assert state["default_mtu"] == 9200 and state["protected"] == [40]
    assert [entry["port"] for entry in state["ports"]] == ["gi0/1", "gi0/2"]
    assert state["ports"][1]["allowed"] == [40, 50, 60]
    assert parse_switch(doc(dnative=4094))["default_native"] == 4094
    for broken in (
        doc(name="SW1"),
        doc(name="ab"),
        doc(dnative=4095),
        doc(dmtu=67),
        doc(protected=(40, 30)),
        doc(protected=(40, 40)),
        doc(protected=(30,)),
        doc(ports=[port(allowed=(30, 40))]),
        doc(ports=[port(mode="hybrid")]),
        doc(ports=[port("gi0/2", "trunk", 99, (50, 40))]),
        doc(ports=[port("gi0/2", "trunk", 99, (50, 99))]),
        doc(ports=[port("gi0/2", "trunk", 99, ())]),
        doc(ports=[port("gi0/2", "trunk", 99, (40, 50, 60), 9217)]),
        doc(ports=[port(), port()]),
        dict(doc(), extra=1),
    ):
        with pytest.raises(ValueError):
            parse_switch(broken)


def test_frame_and_tag_encoding():
    assert read_frame(frame(tags=(50,), ethertype="8100"))["tags"] == [50]
    assert classify_tag(read_frame(frame(tags=(99, 50), ethertype="88a8"))) == "double"
    assert classify_tag(read_frame(frame())) == "untagged"
    for broken in (
        frame(tags=(99, 50, 40), ethertype="88a8"),
        frame(tags=(0,), ethertype="8100"),
        frame(tags=(4095,), ethertype="8100"),
        frame(tags=(True,), ethertype="8100"),
        frame(ethertype="9100"),
        frame(mtu=67),
        frame(mtu=9201),
        dict(frame(), extra=1),
    ):
        with pytest.raises(ValueError):
            read_frame(broken)
    for bad in (
        frame(tags=(50,), ethertype="88a8"),
        frame(tags=(99, 50), ethertype="8100"),
        frame(tags=(50,), ethertype="none"),
        frame(ethertype="88a8"),
    ):
        out = run_frame(doc(), bad)
        assert out["state"] == "dropped" and out["stage"] == "tags"
        assert out["reason"] == "tag_mismatch"


def test_access_port_rejects_any_tag():
    ok = run_frame(doc(), frame(port="gi0/1"))
    assert ok["state"] == "forwarded" and ok["vlan"] == 30
    assert ok["kind"] == "untagged" and ok["native"] == 30
    single = run_frame(doc(), frame(port="gi0/1", tags=(50,), ethertype="8100"))
    assert single["state"] == "dropped" and single["stage"] == "vlan"
    assert single["reason"] == "tag_on_access"
    double = run_frame(doc(), frame(port="gi0/1", tags=(30, 50), ethertype="88a8"))
    assert double["reason"] == "tag_on_access"
    unknown = run_frame(doc(), frame(port="gi0/7"))
    assert unknown["stage"] == "frame" and unknown["reason"] == "unknown_port"


def test_trunk_tag_policy():
    state = parse_switch(doc())
    assert vlan_allowed(state, "gi0/2", 50) is True
    assert vlan_allowed(state, "gi0/2", 30) is False
    assert vlan_allowed(state, "gi0/1", 50) is False
    assert effective_vlan(state, read_frame(frame(tags=(99, 50), ethertype="88a8"))) == 50
    assert effective_vlan(state, read_frame(frame(tags=(50,), ethertype="8100"))) == 50
    assert effective_vlan(state, read_frame(frame())) == 99
    forward = run_frame(doc(), frame(tags=(50,), ethertype="8100"))
    assert forward["state"] == "forwarded" and forward["vlan"] == 50
    assert forward["kind"] == "single"
    nested = run_frame(doc(), frame(tags=(99, 50), ethertype="88a8"))
    assert nested["state"] == "forwarded" and nested["vlan"] == 50
    assert nested["kind"] == "double"
    assert run_frame(doc(), frame(tags=(99,), ethertype="8100"))["reason"] == "native_tagged"
    assert run_frame(doc(), frame(tags=(30,), ethertype="8100"))["reason"] == "vlan_not_allowed"
    wrong = run_frame(doc(), frame(tags=(30, 50), ethertype="88a8"))
    assert wrong["reason"] == "double_tag_denied"
    assert run_frame(doc(), frame(tags=(50, 40), ethertype="88a8"))["reason"] == "double_tag_denied"
    assert run_frame(doc(), frame(tags=(40,), ethertype="8100"))["reason"] == "protected_vlan"


def test_mtu_boundary_emit_and_rollback():
    edge = doc(ports=[port(mode="access", native=30, mtu=1500)])
    assert run_frame(edge, frame(port="gi0/1", mtu=1500))["state"] == "forwarded"
    big = run_frame(edge, frame(port="gi0/1", mtu=1501))
    assert big["state"] == "dropped" and big["stage"] == "vlan"
    assert big["reason"] == "mtu_exceeded"
    out = run_frame(doc(), frame(tags=(99, 50), ethertype="88a8", mtu=2000))
    assert out["state"] == "forwarded" and out["stages"] == list(STAGES)
    assert out["port"] == "gi0/2" and out["vlan"] == 50 and out["tags"] == [99, 50]
    assert out["mtu"] == 2000 and out["switch"] == "sw1" and out["native"] == 99
    for broken, stage in (
        (dict(doc(), extra=1), "document"),
        (frame(tags=(0,), ethertype="8100"), "frame"),
        (frame(tags=(50,), ethertype="none"), "tags"),
        (frame(tags=(30,), ethertype="8100"), "vlan"),
    ):
        bad = run_frame(broken, frame()) if stage == "document" else run_frame(doc(), broken)
        assert bad["state"] == "dropped" and bad["stage"] == stage
        assert bad["stages"] == list(STAGES[: STAGES.index(stage) + 1])
        assert bad["port"] == "" and bad["kind"] == "" and bad["vlan"] == 0
        assert bad["tags"] == [] and bad["mtu"] == 0 and bad["switch"] == ""
        assert bad["native"] == 0
