import jinja2
import logging
import requests
import ipaddress

from tests.common.utilities import wait_tcp_connection, wait_until
from tests.common.helpers.frr.bgp_config_translation import (
    DEFAULT_IPV4_PEER_GROUP,
    DEFAULT_IPV6_PEER_GROUP,
)


NEIGHBOR_SAVE_DEST_TMPL = "/tmp/neighbor_%s.j2"
BGP_SAVE_DEST_TMPL = "/tmp/bgp_%s.j2"


# ---------------------------------------------------------------------------
# Shared multi-ASIC helpers
#
# These helpers consolidate plumbing that was previously open-coded across
# tests/bgp/* and tests/common/helpers/bgp.py: resolving an ASIC index to a
# namespace, building namespace-scoped sonic-db-cli / sonic-cfggen / vtysh
# command strings, and fetching namespace-scoped config_facts.
#
# They accept an ``asic_index`` that may be ``None`` (default / single-ASIC),
# and degrade to non-namespaced commands in that case.
# ---------------------------------------------------------------------------


def get_asic_namespace(duthost, asic_index):
    """Return the Linux namespace name for the given ASIC index.

    Returns ``None`` (the default namespace) for single-ASIC DUTs or when
    ``asic_index`` is ``DEFAULT_ASIC_ID``.
    """
    return duthost.get_namespace_from_asic_id(asic_index)


def namespace_cli_arg(namespace):
    """Return the ``-n <namespace>`` argument shared by sonic-db-cli and sonic-cfggen.

    Returns an empty string for the default namespace so the resulting command
    works unchanged on single-ASIC DUTs.
    """
    return "-n {}".format(namespace) if namespace else ""


def get_db_cli_prefix(duthost, asic_index):
    """Return a fully-formed ``sonic-db-cli`` prefix for an ASIC.

    Example::

        sonic-db-cli -s               # single-ASIC / default namespace
        sonic-db-cli -n asic1         # multi-ASIC, namespace asic1
    """
    return get_db_cli_prefix_for_namespace(get_asic_namespace(duthost, asic_index))


def get_db_cli_prefix_for_namespace(namespace):
    """Like :func:`get_db_cli_prefix`, but for callers that already hold a
    resolved ``namespace`` (e.g. helpers that take a ``namespace`` parameter
    rather than an ``asic_index``).
    """
    return "sonic-db-cli {}".format(namespace_cli_arg(namespace) or "-s")


def get_asic_config_facts(duthost, asic_index):
    """Return ``ansible_facts`` from a namespace-scoped ``config_facts`` call."""
    namespace = get_asic_namespace(duthost, asic_index)
    return duthost.config_facts(
        host=duthost.hostname, source="running", namespace=namespace
    )["ansible_facts"]


def map_bgp_neighbor_to_interfaces(neighbor_name, dev_nbrs):
    """Map a BGP neighbor device name to local DUT member interfaces.

    ``dev_nbrs`` is the ASIC-scoped ``DEVICE_NEIGHBOR`` table from
    :func:`get_asic_config_facts`. Keys are physical ports (Ethernet*).
    LAG members appear as their own entries, so no PortChannel lookup is needed.
    """
    interfaces = {}
    for ifname, nbr_info in dev_nbrs.items():
        if nbr_info.get('name') == neighbor_name:
            interfaces[ifname] = nbr_info
    return interfaces


def get_vtysh_cmd_for_asic(duthost, asic_index, cmd):
    """Rewrite a ``vtysh ...`` command to target the given ASIC's namespace.

    On single-ASIC DUTs (``asic_index`` is the default), the command is
    returned unchanged.
    """
    namespace = get_asic_namespace(duthost, asic_index)
    return duthost.get_vtysh_cmd_for_namespace(cmd, namespace)


def flatten_bgp_neighbors(bgp_neighbors):
    """Return a flat ``{neighbor_ip: details}`` dict from ``config_facts['BGP_NEIGHBOR']``.

    In traditional (bgpcfgd) mode ``config_facts['BGP_NEIGHBOR']`` is already flat
    (``{'10.0.0.1': {...}}``). In frr_mgmt_framework (frrcfgd) mode it is VRF-keyed
    (``{'default': {'10.0.0.1': {...}}}``). Tests that iterate neighbors by IP must
    normalize both to the flat form, or they break in frr mode (a bare
    ``config_facts['BGP_NEIGHBOR']`` there yields VRF names, not IPs).

    This flattens across all VRFs; on the common single-``default``-VRF case that is
    exactly the traditional flat dict. The same shape difference applies to the other
    VRF-aware neighbor tables (``BGP_INTERNAL_NEIGHBOR``, ``BGP_VOQ_CHASSIS_NEIGHBOR``);
    callers that iterate those by IP in frr mode should flatten them the same way. Those
    tables only appear on multi-ASIC / VoQ-chassis DUTs, where the mode-switch fixture runs
    the DUT's native mode only, so the divergence is limited in practice.
    """
    if not bgp_neighbors:
        return {}
    # Structural check (no field-name sniffing): in the flat form each value is a
    # per-neighbor detail dict whose values are scalars (asn, name, ...); in the VRF-keyed
    # form each value is itself an {ip: details} mapping, i.e. at least one of its values is
    # a dict. Treat "no nested dict" as already-flat.
    sample = next(iter(bgp_neighbors.values()))
    if not isinstance(sample, dict) or not any(isinstance(v, dict) for v in sample.values()):
        return dict(bgp_neighbors)
    flat = {}
    for vrf_neighbors in bgp_neighbors.values():
        if isinstance(vrf_neighbors, dict):
            flat.update(vrf_neighbors)
    return flat


def _write_variable_from_j2_to_configdb(duthost, template_file, **kwargs):
    save_dest_path = kwargs.pop("save_dest_path", "/tmp/temp.j2")
    keep_dest_file = kwargs.pop("keep_dest_file", True)
    namespace = kwargs.pop("namespace")
    config_template = jinja2.Template(open(template_file).read())
    duthost.copy(content=config_template.render(**kwargs), dest=save_dest_path)
    duthost.asic_instance_from_namespace(namespace).write_to_config_db(save_dest_path)
    if not keep_dest_file:
        duthost.file(path=save_dest_path, state="absent")


def _config_bgp_neighbor_with_vtysh(duthost, peer_addr, peer_asn, dut_addr, dut_asn, namespace=None):
    """Configure BGP neighbor using vtysh command"""
    cmd = (
        "vtysh "
        "-c 'configure terminal' "
        "-c 'router bgp {dut_asn}' "
        "-c 'neighbor {peer_addr} remote-as {peer_asn}' "
        "-c 'neighbor {peer_addr} activate' "
    )
    cmd = cmd.format(peer_addr=peer_addr, peer_asn=peer_asn, dut_addr=dut_addr, dut_asn=dut_asn)
    duthost.shell(duthost.get_vtysh_cmd_for_namespace(cmd, namespace))


def _remove_bgp_neighbor_with_vtysh(duthost, peer_addr, dut_asn, namespace=None):
    """Remove BGP neighbor using vtysh command"""
    cmd = (
        "vtysh "
        "-c 'configure terminal' "
        "-c 'router bgp {dut_asn}' "
        "-c 'no neighbor {peer_addr}' "
    )
    cmd = cmd.format(peer_addr=peer_addr, dut_asn=dut_asn)
    duthost.shell(duthost.get_vtysh_cmd_for_namespace(cmd, namespace))


def _shutdown_bgp_neighbor_with_vtysh(duthost, peer_addr, dut_asn, namespace=None):
    """Shutdown BGP neighbor using vtysh command"""
    cmd = (
        "vtysh "
        "-c 'configure terminal' "
        "-c 'router bgp {dut_asn}' "
        "-c 'neighbor {peer_addr} shutdown' "
    )
    cmd = cmd.format(peer_addr=peer_addr, dut_asn=dut_asn)
    duthost.shell(duthost.get_vtysh_cmd_for_namespace(cmd, namespace))


def run_bgp_facts(duthost, enum_asic_index):
    """compare the bgp facts between observed states and target state"""

    bgp_facts = duthost.bgp_facts(instance_id=enum_asic_index)['ansible_facts']
    config_facts = get_asic_config_facts(duthost, enum_asic_index)
    sonic_db_cmd = get_db_cli_prefix(duthost, enum_asic_index)
    bgp_confed_asn = config_facts.get('BGP_DEVICE_GLOBAL', {}).get('CONFED', {}).get('asn', None)
    bgp_asn = int(config_facts['DEVICE_METADATA']['localhost']['bgp_asn'].encode().decode("utf-8"))
    for k, v in list(bgp_facts['bgp_neighbors'].items()):
        # Verify bgp sessions are established
        assert v['state'] == 'established', (
            "BGP session not established for neighbor. Expected 'established', got '{}'."
        ).format(v['state'])
        # Verify local ASNs in bgp sessions
        confed_peer = v.get('confed_peer', False)
        if bgp_confed_asn:
            if confed_peer:
                assert v['local AS'] == int(bgp_asn)
            else:
                assert v['local AS'] == int(bgp_confed_asn)
        else:
            assert v['local AS'] == bgp_asn
        # bgpmon's main loop updates NEIGH_STATE_TABLE from FRR periodically
        # (every ~15s) and so lags the FRR peer state, meaning STATE_DB can hold
        # a stale state or no state at all. Poll STATE_DB for up to 30s (~2 bgpmon
        # cycles) until it catches up.
        expected_peer_type = "i-BGP" if v['remote AS'] == v['local AS'] else "e-BGP"
        last_seen = {"state": None, "peer_type": None}

        def _neigh_get_state_db(k=k, expected_peer_type=expected_peer_type, last_seen=last_seen):
            state_fact = duthost.shell('{} STATE_DB HGET "NEIGH_STATE_TABLE|{}" "state"'
                                       .format(sonic_db_cmd, k),
                                       module_ignore_errors=True)['stdout_lines']
            peer_type = duthost.shell('{} STATE_DB HGET "NEIGH_STATE_TABLE|{}" "peerType"'
                                      .format(sonic_db_cmd, k),
                                      module_ignore_errors=True)['stdout_lines']
            last_seen["state"] = state_fact[0] if state_fact else None
            last_seen["peer_type"] = peer_type[0] if peer_type else None
            return last_seen["state"] == "Established" and last_seen["peer_type"] == expected_peer_type

        assert wait_until(30, 5, 0, _neigh_get_state_db), (
            "BGP neighbor {} not correctly reflected in STATE_DB NEIGH_STATE_TABLE. "
            "Expected state 'Established' and peerType '{}', last observed state '{}' and peerType '{}'."
        ).format(k, expected_peer_type, last_seen["state"], last_seen["peer_type"])

    # In multi-asic, would have 'BGP_INTERNAL_NEIGHBORS' and possibly no 'BGP_NEIGHBOR' (ebgp) neighbors.
    nbrs_in_cfg_facts = {}
    # BGP_NEIGHBOR is flat {ip: details} in traditional mode but VRF-keyed
    # {'default': {ip: details}} in frr_mgmt_framework mode; flatten so we iterate by ip.
    nbrs_in_cfg_facts.update(flatten_bgp_neighbors(config_facts.get('BGP_NEIGHBOR', {})))
    nbrs_in_cfg_facts.update(config_facts.get('BGP_INTERNAL_NEIGHBOR', {}))
    # In VoQ Chassis, we would have BGP_VOQ_CHASSIS_NEIGHBOR as well.
    nbrs_in_cfg_facts.update(config_facts.get('BGP_VOQ_CHASSIS_NEIGHBOR', {}))
    for k, v in list(nbrs_in_cfg_facts.items()):
        # Compare the bgp neighbors name with config db bgp neighbors name
        assert v['name'] == bgp_facts['bgp_neighbors'][k]['description'], (
            "BGP neighbor name mismatch for neighbor. "
            "Expected '{}', got '{}'."
        ).format(
            v['name'],
            bgp_facts['bgp_neighbors'][k]['description']
        )
        # Compare the bgp neighbors ASN with config db
        assert int(v['asn'].encode().decode("utf-8")) == bgp_facts['bgp_neighbors'][k]['remote AS'], (
            "BGP remote AS number mismatch for neighbor. "
            "Expected remote AS: '{}', got: '{}'."
        ).format(
            int(v['asn'].encode().decode("utf-8")),
            bgp_facts['bgp_neighbors'][k]['remote AS']
        )


class BGPNeighbor(object):

    def __init__(self, duthost, ptfhost, name,
                 neighbor_ip, neighbor_asn,
                 dut_ip, dut_asn, port, neigh_type=None,
                 namespace=None, is_multihop=False, is_passive=False, debug=False,
                 is_ipv6_only=False, router_id=None, confed_asn=None, use_vtysh=False):

        self.duthost = duthost
        self.ptfhost = ptfhost
        self.ptfip = ptfhost.mgmt_ip.split("/", 1)[0]
        self.name = name
        self.ip = neighbor_ip
        self.asn = neighbor_asn
        self.peer_ip = dut_ip
        self.peer_asn = dut_asn
        self.port = port
        http_host = self.ptfip
        if ":" in http_host and not http_host.startswith("["):
            http_host = "[{}]".format(http_host)
        self.http_api_url = "http://{}:{}".format(http_host, self.port)
        self.type = neigh_type
        self.namespace = namespace
        self.is_passive = is_passive
        self.is_multihop = not is_passive and is_multihop
        self.debug = debug
        self.is_ipv6_neighbor = is_ipv6_only or ipaddress.ip_address(self.ip).version == 6
        if not self.is_ipv6_neighbor:
            self.router_id = router_id or self.ip
        else:
            # Generate router ID by combining 20.0.0.0 base with last 3 bytes of IPv6 addr
            router_id_base = ipaddress.IPv4Address("20.0.0.0")
            ipv6_addr = ipaddress.IPv6Address(self.ip)
            self.router_id = router_id or str(ipaddress.IPv4Address(int(router_id_base) | int(ipv6_addr) & 0xFFFFFF))
        self.use_vtysh = use_vtysh
        self.confed_asn = confed_asn

    def _frr_mgmt_framework_mode(self):
        """Return True if the DUT programs FRR via the frr_mgmt_framework (frrcfgd)
        rather than the traditional per-feature daemons (bgpcfgd).

        The two modes consume different CONFIG_DB BGP schemas, so a test neighbor
        added here must be written in whichever schema the active daemon understands.
        """
        return self.duthost.get_frr_mgmt_framework_config()

    @property
    def _afi_safi(self):
        return "ipv6_unicast" if self.is_ipv6_neighbor else "ipv4_unicast"

    def _add_frr_mgmt_neighbor(self):
        """Add the test neighbor using the frr_mgmt_framework (frrcfgd) CONFIG_DB schema.

        frrcfgd does not consume bgpcfgd's flat ``BGP_NEIGHBOR|<ip>`` row. It keys
        neighbors by VRF (``BGP_NEIGHBOR|default|<ip>``) and only activates an address
        family when a companion ``BGP_NEIGHBOR_AF`` row exists.

        The neighbor joins the standard PEER_V4/PEER_V6 peer group (with its own
        remote-as) so it inherits the same inbound/outbound policy the topology
        neighbors use -- this mirrors how bgpcfgd places test neighbors in
        PEER_V4/PEER_V6 in traditional mode, so route propagation behaves the same in
        both modes. ``soft_reconfiguration_in`` is also set explicitly so that
        ``show bgp neighbors <n> received-routes`` works (tests such as
        test_bgp_update_timer inspect received-routes).
        """
        asichost = self.duthost.asic_instance_from_namespace(self.namespace)
        peer_group = DEFAULT_IPV6_PEER_GROUP if self.is_ipv6_neighbor else DEFAULT_IPV4_PEER_GROUP
        nbr_key = "BGP_NEIGHBOR|default|{}".format(self.ip)
        af_key = "BGP_NEIGHBOR_AF|default|{}|{}".format(self.ip, self._afi_safi)
        asichost.run_sonic_db_cli_cmd(
            "CONFIG_DB hset '{}' vrf_name default neighbor {} asn {} local_addr {} "
            "name {} admin_status up holdtime 10 keepalive 3 peer_group_name {}".format(
                nbr_key, self.ip, self.asn, self.peer_ip, self.name, peer_group))
        asichost.run_sonic_db_cli_cmd(
            "CONFIG_DB hset '{}' vrf_name default neighbor {} afi_safi {} "
            "admin_status up soft_reconfiguration_in true".format(af_key, self.ip, self._afi_safi))

    def start_session(self):
        """Start the BGP session."""
        logging.debug("start bgp session %s", self.name)

        if self.use_vtysh:
            _config_bgp_neighbor_with_vtysh(
                self.duthost,
                peer_addr=self.ip,
                peer_asn=self.asn,
                dut_addr=self.peer_ip,
                dut_asn=self.peer_asn,
                namespace=self.namespace,
            )
        elif not self.is_passive:
            _write_variable_from_j2_to_configdb(
                self.duthost,
                "bgp/templates/neighbor_metadata_template.j2",
                namespace=self.namespace,
                save_dest_path=NEIGHBOR_SAVE_DEST_TMPL % self.name,
                neighbor_name=self.name,
                neighbor_lo_addr=self.ip,
                neighbor_mgmt_addr=self.ip,
                neighbor_hwsku=None,
                neighbor_type=self.type
            )

            if self._frr_mgmt_framework_mode():
                self._add_frr_mgmt_neighbor()
            else:
                _write_variable_from_j2_to_configdb(
                    self.duthost,
                    "bgp/templates/bgp_template.j2",
                    namespace=self.namespace,
                    save_dest_path=BGP_SAVE_DEST_TMPL % self.name,
                    db_table_name="BGP_NEIGHBOR",
                    peer_addr=self.ip,
                    asn=self.asn,
                    local_addr=self.peer_ip,
                    peer_name=self.name
                )

        self.ptfhost.exabgp(
            name=self.name,
            state="restarted" if self.is_ipv6_neighbor else "started",
            local_ip=self.ip,
            router_id=self.router_id,
            peer_ip=self.peer_ip,
            local_asn=self.asn,
            peer_asn=self.confed_asn if self.confed_asn is not None else self.peer_asn,
            port=self.port,
            debug=self.debug
        )
        if not wait_tcp_connection(self.ptfhost, self.ptfip, self.port, timeout_s=60):
            raise RuntimeError("Failed to start BGP neighbor %s" % self.name)

        if self.is_multihop:
            allow_ebgp_multihop_cmd = (
                "vtysh "
                "-c 'configure terminal' "
                "-c 'router bgp %s' "
                "-c 'neighbor %s ebgp-multihop'"
            )
            allow_ebgp_multihop_cmd %= (self.peer_asn, self.ip)
            self.duthost.shell(allow_ebgp_multihop_cmd)

    def stop_session(self):
        """Stop the BGP session."""
        logging.debug("stop bgp session %s", self.name)

        if self.use_vtysh:
            _remove_bgp_neighbor_with_vtysh(
                self.duthost,
                peer_addr=self.ip,
                dut_asn=self.peer_asn,
                namespace=self.namespace,
            )
        elif not self.is_passive:
            asichost = self.duthost.asic_instance_from_namespace(self.namespace)
            if self._frr_mgmt_framework_mode():
                asichost.run_sonic_db_cli_cmd(
                    "CONFIG_DB del 'BGP_NEIGHBOR|default|{}'".format(self.ip), authenticate=True)
                asichost.run_sonic_db_cli_cmd(
                    "CONFIG_DB del 'BGP_NEIGHBOR_AF|default|{}|{}'".format(self.ip, self._afi_safi), authenticate=True)
            else:
                asichost.run_sonic_db_cli_cmd("CONFIG_DB del 'BGP_NEIGHBOR|{}'".format(self.ip), authenticate=True)
            asichost.run_sonic_db_cli_cmd(
                "CONFIG_DB del 'DEVICE_NEIGHBOR_METADATA|{}'".format(self.name), authenticate=True)

        self.ptfhost.exabgp(name=self.name, state="absent")

    def teardown_session(self):
        # error_subcode 3: Peer De-configured. References: RFC 4271
        msg = "neighbor {} teardown 3"
        msg = msg.format(self.peer_ip)
        logging.debug("teardown session: %s", msg)
        url = self.http_api_url
        resp = requests.post(url, data={"commands": msg}, proxies={"http": None, "https": None})
        logging.debug("teardown session return: %s" % resp)
        assert resp.status_code == 200, (
            "Expected HTTP 200 from exabgp API, but got {}."
        ).format(
            resp.status_code
        )

        self.ptfhost.exabgp(name=self.name, state="stopped")

        if self.use_vtysh:
            _shutdown_bgp_neighbor_with_vtysh(
                self.duthost,
                peer_addr=self.ip,
                dut_asn=self.peer_asn,
                namespace=self.namespace,
            )
        elif not self.is_passive:
            frr_mode = self._frr_mgmt_framework_mode()
            for asichost in self.duthost.asics:
                if asichost.namespace == self.namespace:
                    logging.debug("update CONFIG_DB admin_status to down on {}".format(asichost.namespace))
                    nbr_key = ("BGP_NEIGHBOR|default|{}".format(self.ip) if frr_mode
                               else "BGP_NEIGHBOR|{}".format(self.ip))
                    asichost.run_sonic_db_cli_cmd(
                        "CONFIG_DB hset '{}' admin_status down".format(nbr_key), authenticate=True)

    def announce_route(self, route):
        if "aspath" in route:
            msg = "announce route {prefix} next-hop {nexthop} as-path [ {aspath} ]"
        else:
            msg = "announce route {prefix} next-hop {nexthop}"
        msg = msg.format(**route)
        logging.debug("announce route: %s", msg)
        url = self.http_api_url
        resp = requests.post(url, data={"commands": msg}, proxies={"http": None, "https": None})
        logging.debug("announce return: %s", resp)
        assert resp.status_code == 200, (
            "Expected HTTP 200 from exabgp API, but got {}."
        ).format(
            resp.status_code
        )

    def withdraw_route(self, route):
        if "aspath" in route:
            msg = "withdraw route {prefix} next-hop {nexthop} as-path [ {aspath} ]"
        else:
            msg = "withdraw route {prefix} next-hop {nexthop}"
        msg = msg.format(**route)
        logging.debug("withdraw route: %s", msg)
        url = self.http_api_url
        resp = requests.post(url, data={"commands": msg}, proxies={"http": None, "https": None})
        logging.debug("withdraw return: %s", resp)
        assert resp.status_code == 200, (
            "Expected HTTP 200 from exabgp API, but got {}."
        ).format(
            resp.status_code
        )

    def announce_routes_batch(self, routes):
        commands = []
        for route in routes:
            cmd = "announce route {prefix} next-hop {nexthop}".format(
                prefix=route["prefix"],
                nexthop=route["nexthop"]
            )
            if "aspath" in route:
                cmd += " as-path [ {aspath} ]".format(
                    aspath=route["aspath"]
                )

            logging.debug(f"Queueing cmd '{cmd}' for batch announcement")
            commands.append(cmd)

        full_cmd = ";".join(commands)

        url = self.http_api_url
        resp = requests.post(url, data={"commands": full_cmd}, proxies={"http": None, "https": None})
        logging.debug("announce return: %s", resp)
        assert resp.status_code == 200, (
            "Expected HTTP 200 from exabgp API, but got {}."
        ).format(
            resp.status_code
        )

    def withdraw_routes_batch(self, routes):
        commands = []
        for route in routes:
            cmd = "withdraw route {prefix} next-hop {nexthop}".format(
                prefix=route["prefix"],
                nexthop=route["nexthop"]
            )
            if "aspath" in route:
                cmd += " as-path [ {aspath} ]".format(
                    aspath=route["aspath"]
                )

            logging.debug(f"Queueing cmd '{cmd}' for batch withdraw")
            commands.append(cmd)

        full_cmd = ";".join(commands)

        url = self.http_api_url
        resp = requests.post(url, data={"commands": full_cmd}, proxies={"http": None, "https": None})
        logging.debug("announce return: %s", resp)
        assert resp.status_code == 200, (
            "Expected HTTP 200 from exabgp API, but got {}."
        ).format(
            resp.status_code
        )
