import json
import pytest
import logging
import re
from collections import Counter

from tests.common.utilities import wait_until
from tests.common.macsec.macsec_helper import check_appl_db
from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.dut_utils import restart_service_with_startlimit_guard


logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.macsec_required,
    pytest.mark.topology('t2', 'lrh', 'urh')
]

MACSEC_PORT_CREATE_RE = re.compile(
    r"\|c\|SAI_OBJECT_TYPE_MACSEC_PORT:oid:\w+\|.*"
    r"SAI_MACSEC_PORT_ATTR_MACSEC_DIRECTION=(SAI_MACSEC_DIRECTION_\w+).*"
    r"SAI_MACSEC_PORT_ATTR_PORT_ID=(oid:\w+)")


def macsec_port_creates_since(duthost, start):
    """Count SAI MACSEC_PORT creates per (port name, direction) recorded at or after `start`."""
    # sairedis.rec rotates by size, so read every file written since `start`
    # and select records by their leading timestamp (DUT local time).
    lines = duthost.shell(
        "find /var/log/swss -name 'sairedis.rec*' -newermt '{mt}' -exec zcat -f {{}} + "
        "| grep -F 'c|SAI_OBJECT_TYPE_MACSEC_PORT' | awk -v s={start} 'substr($0, 1, 26) >= s'".format(
            mt=start.replace(".", " ", 1), start=start),
        module_ignore_errors=True)["stdout_lines"]
    out = duthost.shell("sonic-db-cli COUNTERS_DB HGETALL COUNTERS_PORT_NAME_MAP")["stdout"]
    names = {oid: name for name, oid in json.loads(out.replace("'", '"')).items()}
    creates = Counter()
    for line in lines:
        m = MACSEC_PORT_CREATE_RE.search(line)
        if m:
            creates[(names.get(m.group(2), m.group(2)), m.group(1))] += 1
    return creates


def test_restart_macsec_docker(duthosts, ctrl_links, policy, cipher_suite, send_sci,
                               enum_rand_one_per_hwsku_macsec_frontend_hostname):
    duthost = duthosts[enum_rand_one_per_hwsku_macsec_frontend_hostname]

    start = duthost.shell("date +%Y-%m-%d.%H:%M:%S.%6N")["stdout"]
    logger.info(duthost.shell(cmd="docker ps", module_ignore_errors=True)['stdout'])
    restart_service_with_startlimit_guard(duthost, "macsec", is_namespaced=duthost.is_multi_asic,
                                          backoff_seconds=35, verify_timeout=180)
    logger.info(duthost.shell(cmd="docker ps", module_ignore_errors=True)['stdout'])
    assert wait_until(300, 6, 12, check_appl_db, duthost, ctrl_links, policy, cipher_suite, send_sci)

    # A bring-up must create each port's MACSEC_PORT once per direction; a
    # remove and re-create in between flaps the link where creating one does.
    # Multi-asic DUTs keep a sairedis.rec per asic, which this does not read.
    if duthost.is_multi_asic:
        logger.warning("Skipping the MACSEC_PORT create-once check on multi-asic DUT %s", duthost.hostname)
        return
    creates = macsec_port_creates_since(duthost, start)
    logger.info("MACSEC_PORT creates since restart: %s", dict(creates))
    bad = {"{} {}".format(port, direction): creates[(port, direction)]
           for port in ctrl_links
           for direction in ("SAI_MACSEC_DIRECTION_EGRESS", "SAI_MACSEC_DIRECTION_INGRESS")
           if creates[(port, direction)] != 1}
    pytest_assert(not bad, "MACSEC_PORT not created exactly once per direction after macsec restart: {}".format(bad))
