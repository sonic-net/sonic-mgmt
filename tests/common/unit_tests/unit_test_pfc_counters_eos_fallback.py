"""Unit tests for PFC counter legacy-EOS transfer and bash fallback."""

import os
import sys
from unittest.mock import Mock, patch
import pytest


_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(_TEST_DIR))
)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.qos import test_pfc_counters as pfc_counters  # noqa: E402


def _build_dut_and_topology(fanout_name="fanout", peer_port="Ethernet1",
                            fanout_hwsku="Arista-7260CX3",
                            is_pfc=True, check_continuous_pfc=False):
    duthost = Mock()
    duthost.hostname = "dut-01"
    duthost.facts = {"asic_type": "mellanox"}
    asic = duthost.asic_instance.return_value
    asic.sonichost.facts = {"hwsku": "Mellanox-SN2700"}
    asic.show_interface.return_value = {
        "ansible_facts": {
            "int_status": {
                "Ethernet0": {"admin_state": "up", "oper_state": "up"},
            }
        }
    }

    if check_continuous_pfc:
        pfc_calls = []
        for prio in (3, 4):
            rx = ["0"] * pfc_counters.PRIO_COUNT
            rx[prio] = str(pfc_counters.PKT_COUNT)
            pfc_calls.append({"ansible_facts": {"Ethernet0": {"Rx": rx}}})

        def _pfc_side_effect(method):
            if method == "get":
                return pfc_calls.pop(0)
            return {}

        duthost.sonic_pfc_counters.side_effect = _pfc_side_effect
    else:
        rx = (
            [str(pfc_counters.PKT_COUNT)] * pfc_counters.PRIO_COUNT
            if is_pfc else ["0"] * pfc_counters.PRIO_COUNT
        )
        duthost.sonic_pfc_counters.return_value = {
            "ansible_facts": {"Ethernet0": {"Rx": rx}}
        }

    conn_graph = {
        "device_conn": {
            "dut-01": {
                "Ethernet0": {
                    "peerdevice": fanout_name,
                    "peerport": peer_port,
                }
            }
        }
    }
    fanout_graph = {
        fanout_name: {
            "device_info": {"HwSku": fanout_hwsku}
        }
    }
    return duthost, conn_graph, fanout_graph


def test_legacy_eos_setup_uses_sftp_copy():
    fanout = Mock()
    fanout.hostname = "fanout"
    fanout.get_fanout_os.return_value = "eos"
    fanout.has_compatible_ansible_python.return_value = False
    duthost = Mock()

    pfc_counters.setup_testbed({"fanout": fanout}, duthost, ["fanout"])

    expected_src = os.path.join(
        os.path.dirname(pfc_counters.__file__),
        pfc_counters.PFC_GEN_FILE_RELATIVE_PATH,
    )
    fanout.copy_file.assert_called_once_with(
        expected_src, pfc_counters.EOS_PFC_GEN_FILE_DEST)
    fanout.host.copy.assert_not_called()


@pytest.mark.parametrize(
    "is_pfc,check_continuous_pfc,expected_cmds",
    [
        (
            True,
            False,
            [
                "sudo python /mnt/flash/pfc_gen.py -i et1 -p %d -t 65535 -n 10"
                % (2 ** prio)
                for prio in range(pfc_counters.PRIO_COUNT)
            ],
        ),
        (
            False,
            False,
            ["sudo python /mnt/flash/pfc_gen.py -i et1 -g -t 65535 -n 10"],
        ),
        (
            True,
            True,
            [
                "sudo python /mnt/flash/pfc_gen.py -i et1 -p %d -t 65535 -n 10"
                % (2 ** prio)
                for prio in (3, 4)
            ],
        ),
    ],
)
def test_legacy_eos_run_test_executes_all_three_paths_via_eos_bash(
        is_pfc, check_continuous_pfc, expected_cmds):
    fanout = Mock()
    fanout.hostname = "str2-7260cx3-acs-fan-13"
    fanout.get_fanout_os.return_value = "eos"
    fanout.has_compatible_ansible_python.return_value = False
    fanout.run_bash_command.return_value = (0, "")

    duthost, conn_graph, fanout_graph = _build_dut_and_topology(
        fanout_name=fanout.hostname,
        peer_port="Ethernet40/1",
        fanout_hwsku="Arista-7260CX3",
        is_pfc=is_pfc,
        check_continuous_pfc=check_continuous_pfc,
    )

    with patch("tests.qos.test_pfc_counters.time.sleep"), patch(
            "tests.qos.test_pfc_counters.eos_to_linux_intf",
            return_value="et1"):
        pfc_counters.run_test(
            {fanout.hostname: fanout},
            duthost,
            conn_graph,
            fanout_graph,
            [fanout.hostname],
            is_pfc=is_pfc,
            check_continuous_pfc=check_continuous_pfc,
        )

    actual_cmds = [c.args[0] for c in fanout.run_bash_command.call_args_list]
    assert actual_cmds == expected_cmds
    fanout.host.copy.assert_not_called()
    fanout.host.command.assert_not_called()


@pytest.mark.parametrize(
    "is_pfc,check_continuous_pfc",
    [
        (True, False),
        (False, False),
        (True, True),
    ],
)
def test_legacy_eos_command_failure_propagates_across_all_three_paths(
        is_pfc, check_continuous_pfc):
    fanout = Mock()
    fanout.hostname = "str2-7260cx3-acs-fan-13"
    fanout.get_fanout_os.return_value = "eos"
    fanout.has_compatible_ansible_python.return_value = False
    fanout.run_bash_command.return_value = (1, "scapy error")

    duthost, conn_graph, fanout_graph = _build_dut_and_topology(
        fanout_name=fanout.hostname,
        peer_port="Ethernet40/1",
        fanout_hwsku="Arista-7260CX3",
        is_pfc=is_pfc,
        check_continuous_pfc=check_continuous_pfc,
    )

    expected_err = (
        "Failed to run command on str2-7260cx3-acs-fan-13: scapy error"
    )
    with patch("tests.qos.test_pfc_counters.time.sleep"), patch(
            "tests.qos.test_pfc_counters.eos_to_linux_intf",
            return_value="et1"):
        with pytest.raises(pytest.fail.Exception, match=expected_err):
            pfc_counters.run_test(
                {fanout.hostname: fanout},
                duthost,
                conn_graph,
                fanout_graph,
                [fanout.hostname],
                is_pfc=is_pfc,
                check_continuous_pfc=check_continuous_pfc,
            )


@pytest.mark.parametrize(
    "is_pfc,check_continuous_pfc,expected_cmds",
    [
        (
            True,
            False,
            [
                "sudo python ~/pfc_gen.py -i et1 -p %d -t 65535 -n 10"
                % (2 ** prio)
                for prio in range(pfc_counters.PRIO_COUNT)
            ],
        ),
        (
            False,
            False,
            ["sudo python ~/pfc_gen.py -i et1 -g -t 65535 -n 10"],
        ),
        (
            True,
            True,
            [
                "sudo python ~/pfc_gen.py -i et1 -p %d -t 65535 -n 10"
                % (2 ** prio)
                for prio in (3, 4)
            ],
        ),
    ],
)
def test_compatible_eos_preserves_original_copy_and_command_paths(
        is_pfc, check_continuous_pfc, expected_cmds):
    fanout = Mock()
    fanout.hostname = "str2-7260cx3-02"
    fanout.get_fanout_os.return_value = "eos"
    fanout.has_compatible_ansible_python.return_value = True

    duthost, conn_graph, fanout_graph = _build_dut_and_topology(
        fanout_name=fanout.hostname,
        peer_port="Ethernet1/1",
        fanout_hwsku="Arista-7260CX3",
        is_pfc=is_pfc,
        check_continuous_pfc=check_continuous_pfc,
    )

    with patch("tests.qos.test_pfc_counters.time.sleep"), patch(
            "tests.qos.test_pfc_counters.eos_to_linux_intf",
            return_value="et1"):
        pfc_counters.run_test(
            {fanout.hostname: fanout},
            duthost,
            conn_graph,
            fanout_graph,
            [fanout.hostname],
            is_pfc=is_pfc,
            check_continuous_pfc=check_continuous_pfc,
        )

    expected_src = os.path.join(
        os.path.dirname(pfc_counters.__file__),
        pfc_counters.PFC_GEN_FILE_RELATIVE_PATH,
    )
    fanout.host.copy.assert_called_once_with(
        src=expected_src, dest=pfc_counters.PFC_GEN_FILE_DEST, force=True)
    fanout.copy_file.assert_not_called()
    actual_cmds = [c.args[0] for c in fanout.host.command.call_args_list]
    assert actual_cmds == expected_cmds
    fanout.run_bash_command.assert_not_called()


@pytest.mark.parametrize(
    "fanout_os,fanout_hwsku,is_pfc,check_continuous_pfc",
    [
        ("sonic", "Force10-S6000", True, False),
        ("sonic", "Force10-S6000", False, False),
        ("sonic", "Force10-S6000", True, True),
        ("onyx", "MLNX-OS", True, False),
        ("onyx", "MLNX-OS", False, False),
        ("onyx", "MLNX-OS", True, True),
    ],
)
def test_non_eos_preserves_original_copy_and_command_paths(
        fanout_os, fanout_hwsku, is_pfc, check_continuous_pfc):
    fanout = Mock()
    fanout.hostname = "non-eos-fanout"
    fanout.get_fanout_os.return_value = fanout_os

    duthost, conn_graph, fanout_graph = _build_dut_and_topology(
        fanout_name=fanout.hostname,
        peer_port="Ethernet0",
        fanout_hwsku=fanout_hwsku,
        is_pfc=is_pfc,
        check_continuous_pfc=check_continuous_pfc,
    )

    with patch("tests.qos.test_pfc_counters.time.sleep"), patch(
            "tests.qos.test_pfc_counters.sonic_to_linux_intf",
            return_value="Ethernet0"), patch(
            "tests.qos.test_pfc_counters.eos_to_linux_intf",
            return_value="eth0"):
        pfc_counters.run_test(
            {fanout.hostname: fanout},
            duthost,
            conn_graph,
            fanout_graph,
            [fanout.hostname],
            is_pfc=is_pfc,
            check_continuous_pfc=check_continuous_pfc,
        )

    expected_src = os.path.join(
        os.path.dirname(pfc_counters.__file__),
        pfc_counters.PFC_GEN_FILE_RELATIVE_PATH,
    )
    fanout.host.copy.assert_called_once_with(
        src=expected_src, dest=pfc_counters.PFC_GEN_FILE_DEST, force=True)
    fanout.has_compatible_ansible_python.assert_not_called()
    fanout.copy_file.assert_not_called()
    fanout.run_bash_command.assert_not_called()
    if fanout_hwsku == "MLNX-OS":
        assert fanout.host.config.call_count > 0
        fanout.host.command.assert_not_called()
    else:
        assert fanout.host.command.call_count > 0
        fanout.host.config.assert_not_called()
