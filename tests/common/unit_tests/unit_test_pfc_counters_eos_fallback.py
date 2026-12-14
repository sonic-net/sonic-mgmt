"""Unit tests for legacy EOS (< Python 3.8) fallback in helpers.pfc_counters."""

import os
import sys
import types
from unittest.mock import Mock
import pytest

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_TEST_DIR)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

for mod_name, attrs in [
    ("tests.common.platform.device_utils", {
        "eos_to_linux_intf": lambda p, hwsku=None: p,
        "nxos_to_linux_intf": lambda p: p,
        "sonic_to_linux_intf": lambda p: p,
    }),
    ("tests.common.helpers.drop_counters.drop_counters", {
        "GET_L2_COUNTERS": "l2",
        "get_pkt_drops": lambda *a, **kw: {},
    }),
]:
    if mod_name not in sys.modules:
        stub = types.ModuleType(mod_name)
        for k, v in attrs.items():
            setattr(stub, k, v)
        sys.modules[mod_name] = stub

from tests.common.helpers import pfc_counters  # noqa: E402


def test_setup_testbed_uses_sftp_for_legacy_eos():
    legacy_eos = Mock()
    legacy_eos.get_fanout_os.return_value = "eos"
    legacy_eos.has_compatible_ansible_python.return_value = False

    modern_eos = Mock()
    modern_eos.get_fanout_os.return_value = "eos"
    modern_eos.has_compatible_ansible_python.return_value = True

    dut = Mock()
    pfc_counters.setup_testbed(
        {"f_legacy": legacy_eos, "f_modern": modern_eos},
        dut,
        ["f_legacy", "f_modern"],
    )

    legacy_eos.copy_file.assert_called_once_with(
        pfc_counters.PFC_GEN_FILE_PATH, pfc_counters.EOS_PFC_GEN_FILE_DEST
    )
    legacy_eos.host.copy.assert_not_called()
    modern_eos.host.copy.assert_called_once_with(
        src=pfc_counters.PFC_GEN_FILE_PATH,
        dest=pfc_counters.PFC_GEN_FILE_DEST,
        force=True,
    )


def test_send_pfc_frame_routes_legacy_eos_via_bash_command():
    legacy_eos = Mock()
    legacy_eos.hostname = "fanout-eos423"
    legacy_eos.get_fanout_os.return_value = "eos"
    legacy_eos.has_compatible_ansible_python.return_value = False
    legacy_eos.run_bash_command.return_value = (0, "")

    pfc_counters.send_pfc_frame(legacy_eos, "et1", "Arista-7060CX-32S", 3, 65535, 10)
    legacy_eos.run_bash_command.assert_called_once_with(
        "sudo python /mnt/flash/pfc_gen.py -i et1 -p 8 -t 65535 -n 10"
    )
    legacy_eos.host.command.assert_not_called()


def test_run_fanout_command_fails_test_on_nonzero_rc():
    legacy_eos = Mock()
    legacy_eos.hostname = "fanout-eos423"
    legacy_eos.get_fanout_os.return_value = "eos"
    legacy_eos.has_compatible_ansible_python.return_value = False
    legacy_eos.run_bash_command.return_value = (1, "permission denied")

    with pytest.raises(pytest.fail.Exception, match="Failed to run command on fanout-eos423"):
        pfc_counters._run_fanout_command(legacy_eos, "sudo python /mnt/flash/pfc_gen.py")
