import json
import logging
import re
from collections import defaultdict

import pytest
from ansible.errors import AnsibleError

from tests.common.devices.eos import EosHost
from tests.common.errors import UnsupportedAnsibleModule


logger = logging.getLogger(__name__)
_PROBE_ERRORS = (AnsibleError, UnsupportedAnsibleModule, OSError, KeyError)
_PEER_FIXTURE_ERRORS = _PROBE_ERRORS + (
    ValueError, pytest.FixtureLookupError, pytest.fail.Exception, pytest.skip.Exception,
)


def _commands(dut, tbinfo):
    facts = dut.get_extended_minigraph_facts(tbinfo)
    portchannels = facts["minigraph_portchannels"]
    neighbors = facts["minigraph_neighbors"]
    if len(portchannels) != 2:
        raise ValueError("Expected two PortChannels on the four-ASIC VS")

    dut_commands = {}
    peer_commands = defaultdict(dict)
    for lag, config in sorted(portchannels.items()):
        namespace = config["namespace"]
        asic = dut.asic_instance_from_namespace(namespace) if namespace else None
        members = config["members"]
        if asic is None or not re.fullmatch(r"PortChannel\d+", lag) or not 1 <= len(members) <= 2:
            raise ValueError("Unexpected VS PortChannel namespace, name, or member count")

        container = asic.get_docker_name("teamd")
        if not re.fullmatch(r"teamd\d+", container):
            raise ValueError("Expected a per-ASIC teamd container")
        dut_commands[f"{namespace}/{lag}"] = f"docker exec {container} teamdctl {lag} state dump"
        for member in members:
            neighbor = neighbors[member]
            peer, port = neighbor["name"], neighbor["port"]
            if not re.fullmatch(r"Ethernet\d+(?:/\d+)*", port):
                raise ValueError("Unexpected EOS member interface")
            label = f"{namespace}/{lag}/{member}->{peer}/{port}"
            # EosHost translates logical interface names for converged neighbors.
            peer_commands[peer][label] = f"show lacp interface {port} | json"
    return dut_commands, peer_commands


def _log_state(phase, endpoint, state):
    if isinstance(state, str):
        try:
            state = json.loads(state)
        except json.JSONDecodeError:
            logger.warning("VS_LACP phase=%s endpoint=%s invalid JSON", phase, endpoint)
            return
    if not isinstance(state, dict) or not state:
        logger.warning("VS_LACP phase=%s endpoint=%s no state returned", phase, endpoint)
        return
    payload = json.dumps(state, separators=(",", ":"))
    logger.info("VS_LACP phase=%s endpoint=%s state=%s%s", phase, endpoint, payload[:8192],
                " [truncated]" if len(payload) > 8192 else "")


class VsLacpDiagnostics:
    def __init__(self, dut, nbrhosts, dut_commands, peer_commands):
        self.dut = dut
        self.nbrhosts = nbrhosts
        self.dut_commands = dut_commands
        self.peer_commands = peer_commands
        self.failure_logged = False

    def _capture_dut(self, phase):
        result = self.dut.shell_cmds(cmds=list(self.dut_commands.values()), timeout=5, continue_on_fail=True,
                                     module_ignore_errors=True, verbose=False)
        rows = result.get("results")
        if not isinstance(rows, list):
            logger.warning("VS_LACP phase=%s dut=%s no teamd results", phase, self.dut.hostname)
            return
        if len(rows) != len(self.dut_commands):
            logger.warning("VS_LACP phase=%s dut=%s incomplete teamd results", phase, self.dut.hostname)
        for endpoint, row in zip(self.dut_commands, rows):
            if row.get("rc") != 0:
                logger.warning("VS_LACP phase=%s endpoint=%s teamdctl rc=%s", phase, endpoint, row.get("rc"))
            else:
                _log_state(phase, endpoint, row.get("stdout"))

    def _capture_peer(self, phase, host, commands):
        result = host.eos_command(commands=list(commands.values()), module_ignore_errors=True, verbose=False)
        if result.get("failed") or result.get("unreachable"):
            logger.warning("VS_LACP phase=%s peer=%s EOS LACP command failed", phase, host.hostname)
            return
        rows = result.get("stdout")
        if not isinstance(rows, list):
            logger.warning("VS_LACP phase=%s peer=%s no EOS LACP results", phase, host.hostname)
            return
        if len(rows) != len(commands):
            logger.warning("VS_LACP phase=%s peer=%s incomplete EOS LACP results", phase, host.hostname)
        for endpoint, row in zip(commands, rows):
            _log_state(phase, endpoint, row)

    def capture(self, phase):
        logger.info("VS_LACP phase=%s dut=%s", phase, self.dut.hostname)
        try:
            self._capture_dut(phase)
        except _PROBE_ERRORS as exc:
            logger.warning("VS_LACP phase=%s DUT probe failed: %s", phase, type(exc).__name__)
        for peer, commands in self.peer_commands.items():
            host = self.nbrhosts.get(peer, {}).get("host")
            if not isinstance(host, EosHost):
                logger.warning("VS_LACP phase=%s peer=%s no EOS handle", phase, peer)
                continue
            try:
                self._capture_peer(phase, host, commands)
            except _PROBE_ERRORS as exc:
                logger.warning("VS_LACP phase=%s peer=%s probe failed: %s", phase, peer, type(exc).__name__)

    def capture_failed_bgp(self, stage, failed_results):
        if not self.failure_logged and any(result.get("check_item") == "bgp" for result in failed_results):
            self.failure_logged = True
            self.capture(f"bgp_failed_{stage}")


def start_vs_lacp_diagnostics(request, duthosts, tbinfo):
    if not request.config.getoption("--vs_lacp_diagnostics", default=False):
        return None
    if tbinfo["topo"]["name"] != "t1-8-lag" or len(duthosts) != 1 or \
            duthosts[0].facts.get("asic_type") != "vs" or duthosts[0].num_asics() != 4:
        logger.warning("VS_LACP requires a single four-ASIC VS on t1-8-lag")
        return None

    dut = duthosts[0]
    try:
        dut_commands, peer_commands = _commands(dut, tbinfo)
    except (TypeError, ValueError) as exc:
        logger.warning("VS_LACP could not map PortChannels: %s", exc)
        return None
    except _PROBE_ERRORS as exc:
        logger.warning("VS_LACP could not map PortChannels: %s", type(exc).__name__)
        return None
    try:
        nbrhosts = request.getfixturevalue("nbrhosts")
    except _PEER_FIXTURE_ERRORS as exc:
        logger.warning("VS_LACP peer handles unavailable: %s", type(exc).__name__)
        nbrhosts = {}

    diagnostics = VsLacpDiagnostics(dut, nbrhosts, dut_commands, peer_commands)
    diagnostics.capture("before_test")
    return diagnostics
