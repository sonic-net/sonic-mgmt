"""
Re-enabling MACsec on a port must not attach the flow of a receive SC that
has no SAs.

When a peer restarts MKA, wpa_supplicant deletes the old receive SC's SAs
before the SC itself. A busy orchagent (many MACsec ports) can process a
pending port `enable` between the two. Attaching that SC's flow then leaves
it attached when the SC is deleted; the SAI then refuses to remove the flow
("Active SCs are present"). On some platforms the orphan flow shadows the
live flow on the port, so MACsec RX on the port stops.

Steps:
1. MACsec up on a port.
2. Add a receive SC without SAs to APPL_DB, standing in for the stale SC.
3. Flip MACSEC_PORT_TABLE enable false -> true.
4. The stale SC's flow must stay detached.
5. Delete the stale SC; its flow must be removed from ASIC_DB.
6. MACsec RX on the port must keep working.
"""

import base64
import logging

import pytest

from tests.common.macsec.macsec_helper import get_macsec_counters, getns_prefix
from tests.common.macsec.recovery_helpers import wait_for_mka_converged
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.macsec_required,
    pytest.mark.topology("t0", "t2", "t0-sonic", "any"),
]

# Locally administered, so it cannot collide with a real peer's SCI
STALE_SCI = "0200deadbeef0001"
FLOW_TIMEOUT = 30
ATTACH_HOLD = 5
# Long enough for LACP (slow rate, 30s) or BGP keepalives to cross the port
RX_TIMEOUT = 70

# One round trip instead of one sonic-db-cli per ACL entry
_ACL_FLOW_ACTIONS_LUA = (
    "local r = {} "
    "for _, k in ipairs(redis.call(\"KEYS\", \"ASIC_STATE:SAI_OBJECT_TYPE_ACL_ENTRY:*\")) do "
    "local v = redis.call(\"HGET\", k, \"SAI_ACL_ENTRY_ATTR_ACTION_MACSEC_FLOW\") "
    "if v then table.insert(r, k .. \"=\" .. v) end end "
    "return r"
)


def _db(duthost, port, db, *args):
    quoted = " ".join(f"'{a}'" for a in args)
    return duthost.shell(
        f"sonic-db-cli {getns_prefix(duthost, port)} {db} {quoted}")["stdout"].strip()


def _appl_db_write(duthost, port, ops):
    """Apply (table, key, fields-or-None) through ProducerStateTable, which
    notifies orchagent; a plain sonic-db-cli HSET would not. fields=None
    deletes the key."""
    ns = getns_prefix(duthost, port).strip().replace("-n ", "")
    script = (
        "from swsscommon.swsscommon import SonicDBConfig, DBConnector, ProducerStateTable, FieldValuePairs\n"
        f"ns = '{ns}'\n"
        "if ns and not SonicDBConfig.isGlobalInit():\n"
        "    SonicDBConfig.load_sonic_global_db_config()\n"
        "db = DBConnector('APPL_DB', 0, False, ns) if ns else DBConnector('APPL_DB', 0, True)\n"
    )
    for table, key, fields in ops:
        tbl = f"ProducerStateTable(db, '{table}')"
        if fields is None:
            script += f"{tbl}._del('{key}')\n"
        else:
            script += f"{tbl}.set('{key}', FieldValuePairs({list(fields.items())!r}))\n"
    b64 = base64.b64encode(script.encode()).decode()
    duthost.shell(f"echo '{b64}' | base64 -d | sudo python3")


def _set_enable(duthost, port, enable):
    _appl_db_write(duthost, port, [("MACSEC_PORT_TABLE", port, {"enable": str(enable).lower()})])


def _macsec_flows(duthost, port):
    keys = _db(duthost, port, "ASIC_DB", "KEYS", "ASIC_STATE:SAI_OBJECT_TYPE_MACSEC_FLOW:*")
    return {k.split("SAI_OBJECT_TYPE_MACSEC_FLOW:", 1)[1] for k in keys.split()}


def _acl_flow_actions(duthost, port):
    """{ACL entry key: ACTION_MACSEC_FLOW value} for every entry carrying one;
    the value is a flow oid when attached and 'disabled' when detached."""
    out = _db(duthost, port, "ASIC_DB", "EVAL", _ACL_FLOW_ACTIONS_LUA, "0")
    return dict(ln.split("=", 1) for ln in out.splitlines() if "=" in ln)


def _attached_to(duthost, port, flow_oid):
    return [k for k, v in _acl_flow_actions(duthost, port).items() if v == flow_oid]


def _flip_enable(duthost, port):
    """Flip enable false -> true and return once orchagent has processed both.

    The port's attached entries are the ones that go 'disabled' on false; they
    must all be re-attached before true counts as processed. Waiting on false
    first also stops the two writes from being merged into a no-op true."""
    attached = {k: v for k, v in _acl_flow_actions(duthost, port).items() if v != "disabled"}
    _set_enable(duthost, port, False)
    port_entries = []

    def _detached():
        now = _acl_flow_actions(duthost, port)
        port_entries[:] = [k for k in attached if now.get(k) == "disabled"]
        return bool(port_entries)
    assert wait_until(FLOW_TIMEOUT, 1, 0, _detached), \
        f"no MACsec flow on {port} was detached after enable=false"

    _set_enable(duthost, port, True)
    assert wait_until(
        FLOW_TIMEOUT, 1, 0,
        lambda: all(_acl_flow_actions(duthost, port).get(k) == attached[k] for k in port_entries)), \
        f"MACsec flows on {port} were not re-attached after enable=true"


def _in_pkts_ok(duthost, port):
    return get_macsec_counters(duthost, port)[1].get("SAI_MACSEC_SA_STAT_IN_PKTS_OK", 0)


@pytest.fixture
def stale_sc_setup(macsec_duthost, ctrl_links, policy, cipher_suite, send_sci):
    duthost = macsec_duthost
    port = sorted(ctrl_links.keys())[0]
    state = {}
    yield duthost, port, state

    logger.info("teardown: removing the stale SC from %s", port)
    stale_flow = state.get("stale_flow")
    if stale_flow and _attached_to(duthost, port, stale_flow):
        # Detach first, or the SAI refuses to remove the flow and RX on the
        # port stays broken for the rest of the module
        _set_enable(duthost, port, False)
        wait_until(FLOW_TIMEOUT, 1, 0, lambda: not _attached_to(duthost, port, stale_flow))
    _appl_db_write(duthost, port, [("MACSEC_INGRESS_SC_TABLE", f"{port}:{STALE_SCI}", None)])
    _set_enable(duthost, port, True)
    if stale_flow:
        assert wait_until(FLOW_TIMEOUT, 1, 0, lambda: stale_flow not in _macsec_flows(duthost, port)), \
            f"teardown left orphan MACsec flow {stale_flow} on {port}"
    assert wait_for_mka_converged(duthost, ctrl_links, policy, cipher_suite, send_sci), \
        f"MKA did not re-converge on {port} after the test"


def test_macsec_enable_skips_sc_without_sa(ctrl_links, policy, cipher_suite, send_sci,
                                           rekey_period, stale_sc_setup):
    duthost, port, state = stale_sc_setup

    logger.info("Step 1: MACsec up on %s", port)
    assert wait_for_mka_converged(duthost, ctrl_links, policy, cipher_suite, send_sci), \
        "MKA did not converge before the test"
    baseline = _macsec_flows(duthost, port)

    logger.info("Step 2: add receive SC %s without SAs on %s", STALE_SCI, port)
    _appl_db_write(duthost, port, [
        ("MACSEC_INGRESS_SC_TABLE", f"{port}:{STALE_SCI}", {"NULL": "NULL"})])
    assert wait_until(FLOW_TIMEOUT, 1, 0, lambda: _db(
        duthost, port, "STATE_DB", "EXISTS", f"MACSEC_INGRESS_SC_TABLE|{port}|{STALE_SCI}") == "1"), \
        f"stale receive SC was not created on {port}"
    new_flows = _macsec_flows(duthost, port) - baseline
    if not new_flows:
        pytest.skip("platform shares one ingress MACsec flow across SCs; no per-SC flow to orphan")
    assert len(new_flows) == 1, f"expected one new MACsec flow on {port}, got {new_flows}"
    stale_flow = state["stale_flow"] = new_flows.pop()
    assert not _attached_to(duthost, port, stale_flow), \
        f"flow {stale_flow} of an SC without SAs is attached before any enable flip"

    logger.info("Step 3: flip MACsec enable false -> true on %s", port)
    _flip_enable(duthost, port)

    logger.info("Step 4: the stale SC's flow %s must stay detached", stale_flow)
    # Same orchagent pass as the live re-attach, but SC order is not fixed:
    # hold a few seconds in case the stale attach lands just after
    assert not wait_until(ATTACH_HOLD, 1, 0, lambda: bool(_attached_to(duthost, port, stale_flow))), \
        (f"enable re-applied on {port} attached flow {stale_flow} of a receive SC with no SAs: "
         f"{_attached_to(duthost, port, stale_flow)}")

    logger.info("Step 5: delete the stale SC; its flow must be removed")
    _appl_db_write(duthost, port, [("MACSEC_INGRESS_SC_TABLE", f"{port}:{STALE_SCI}", None)])
    assert wait_until(FLOW_TIMEOUT, 1, 0, lambda: stale_flow not in _macsec_flows(duthost, port)), \
        (f"MACsec flow {stale_flow} of the deleted SC is still in ASIC_DB on {port}; "
         f"check syslog for 'Active SCs are present'")

    if rekey_period:
        logger.info("Step 6 skipped: a rekey can move RX to a new SA mid-window")
        return
    logger.info("Step 6: MACsec RX on %s must keep working", port)
    assert wait_for_mka_converged(duthost, ctrl_links, policy, cipher_suite, send_sci), \
        f"MKA did not re-converge on {port} after the stale SC was deleted"
    start = _in_pkts_ok(duthost, port)
    assert wait_until(RX_TIMEOUT, 5, 0, lambda: _in_pkts_ok(duthost, port) > start), \
        f"no MACsec frames decrypted on {port} for {RX_TIMEOUT}s after the stale SC was deleted"
