import json
import logging
import math
import shlex

import pytest

from tests.common.constants import CounterpollConstants
from tests.common.helpers.counterpoll_helper import ConterpollHelper
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology("any"),
]

RATE_FIELDS = ("Q_PPS", "Q_BPS", "Q_bPS")
RATE_COLUMNS = ("Pkts/s", "Bytes/s", "Bits/s")
RATE_JSON_FIELDS = ("qpktsps", "qbytesps", "qbitsps")

RATE_PLUGIN = "/usr/share/swss/queue_ctr_rates.lua"

# Rates need two polls (9 seconds each), and the smoothing factor is only set up to 3 minutes after boot
RATES_WAIT_TIMEOUT = 240
RATES_WAIT_INTERVAL = 10

# Reads every queue in one call, because a large DUT has thousands of queues.
# Each line is <queue name>,<oid>,<1 if the queue has packet and byte counters>,<Q_PPS>,<Q_BPS>,<Q_bPS>
# Double quotes only, so that shell quoting stays simple
READ_QUEUE_RATES_LUA = (
    'local out = {} '
    'local map = redis.call("HGETALL", "COUNTERS_QUEUE_NAME_MAP") '
    'for i = 1, #map, 2 do '
    'local oid = map[i + 1] '
    'local stats = redis.call("HMGET", "COUNTERS:" .. oid, "SAI_QUEUE_STAT_PACKETS", "SAI_QUEUE_STAT_BYTES") '
    'local rates = redis.call("HMGET", "RATES:" .. oid, "Q_PPS", "Q_BPS", "Q_bPS") '
    'local counted = (stats[1] and stats[2]) and "1" or "0" '
    'out[#out + 1] = table.concat('
    '{ map[i], oid, counted, rates[1] or "", rates[2] or "", rates[3] or "" }, ",") '
    'end '
    'return out'
)


@pytest.fixture(scope="module", autouse=True)
def enable_queue_counterpoll(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Rates are only updated while queue counter polling is enabled."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    def get_status():
        return ConterpollHelper.get_parsed_counterpoll_show(ConterpollHelper.get_counterpoll_show_output(duthost))

    before = get_status()
    ConterpollHelper.enable_counterpoll(duthost, [CounterpollConstants.QUEUE])
    yield
    ConterpollHelper.restore_counterpoll_status(duthost, before, get_status())


def _skip_if_swss_lacks_queue_rates(duthost, asic):
    """
    Skip if the image does not ship the queue rate plugin.

    This checks the image rather than the DB, so that a plugin that is present but writes nothing fails.
    """
    container = asic.get_docker_name("swss")
    res = duthost.shell(f"docker exec {container} test -f {RATE_PLUGIN}", module_ignore_errors=True)
    if res["rc"] == 1 and not res["stderr"]:
        pytest.skip(f"{RATE_PLUGIN} is not in {container}: image lacks sonic-net/sonic-swss#5342")
    assert res["rc"] == 0, f"Failed to look for {RATE_PLUGIN} in {container}: {res}"


def _skip_if_queuestat_lacks_queue_rates(duthost):
    """Skip if the installed queuestat does not read the queue rates."""
    res = duthost.shell('grep -q Q_PPS "$(command -v queuestat)"', module_ignore_errors=True)
    if res["rc"] == 1:
        pytest.skip("queuestat does not read queue rates: image lacks sonic-net/sonic-utilities#4052")
    assert res["rc"] == 0, f"Failed to inspect queuestat: {res}"


def _get_queue_rates(asic):
    """
    Return {queue name: {"oid": oid, rate field: value or ""}} for the queues of an ASIC.
    Queues without packet and byte counters are left out, because swss does not compute rates for them.
    """
    cmd = f"COUNTERS_DB EVAL {shlex.quote(READ_QUEUE_RATES_LUA)} 0"

    queues = {}
    ignored = []
    for line in asic.run_sonic_db_cli_cmd(cmd)["stdout_lines"]:
        if not line.strip():
            continue
        name, oid, counted, *rates = line.strip().split(",")
        if counted == "1":
            queues[name] = {"oid": oid, **dict(zip(RATE_FIELDS, rates))}
        else:
            ignored.append(name)

    if ignored:
        logger.info("%s: ignoring %d queues without counters: %s", asic, len(ignored), ignored)
    return queues


def _wait_for_queue_rates(asic):
    """Wait until every queue with counters has all rate fields, then return the latest queue rates."""
    def all_present():
        queues = _get_queue_rates(asic)
        return bool(queues) and all(queue[field] for queue in queues.values() for field in RATE_FIELDS)

    wait_until(RATES_WAIT_TIMEOUT, RATES_WAIT_INTERVAL, 0, all_present)

    queues = _get_queue_rates(asic)
    assert queues, f"{asic}: no queue in COUNTERS_QUEUE_NAME_MAP has packet and byte counters"
    return queues


def _rate_error(value):
    """Return why a rate is invalid, or None if it is a finite number. Accepts 1.2e-05 and 1,234."""
    if value is None or value == "":
        return "is missing"
    try:
        number = float(str(value).replace(",", ""))
    except ValueError:
        return f"is not numeric: {value!r}"
    return None if math.isfinite(number) else f"is not finite: {value!r}"


def _find_rate_errors(records, fields):
    """Describe every missing or invalid rate field in {name: {field: value}}."""
    return [
        f"{name} {field} {_rate_error(record.get(field))}"
        for name, record in records.items()
        for field in fields
        if _rate_error(record.get(field))
    ]


def _run_queuestat(duthost, asic, port, options=""):
    """Run queuestat for one port in the namespace of its ASIC and return stdout."""
    cmd = f"queuestat -p {port} {asic.cli_ns_option} {options}"
    res = duthost.shell(cmd, module_ignore_errors=True)
    assert res["rc"] == 0, f"'{cmd}' failed: rc={res['rc']} stdout={res['stdout']} stderr={res['stderr']}"
    return res["stdout"]


def _run_queuestat_json(duthost, asic, port):
    """
    Return {queue: {field: value}} from the JSON output of queuestat, e.g. {"UC0": {"qpktsps": "0"}}.
    """
    raw = _run_queuestat(duthost, asic, port, "-j")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        pytest.fail(f"queuestat returned invalid JSON: {exc}. Output: {raw[:500]}")

    return {
        queue: record for queue, record in data.get(port, {}).items()
        # "time" and "cached_time" are not queues
        if isinstance(record, dict) and "N/A" not in (record["totalpacket"], record["totalbytes"])
    }


def test_rates_db_entries_parseable(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """Every queue with counters has numeric Q_PPS, Q_BPS and Q_bPS in RATES:<queue oid>, on every ASIC."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    # All ASICs run the same image, so one check covers them
    _skip_if_swss_lacks_queue_rates(duthost, duthost.asics[0])

    for asic in duthost.asics:
        queues = _wait_for_queue_rates(asic)
        errors = _find_rate_errors(
            {f"{name} (RATES:{queue['oid']})": queue for name, queue in queues.items()}, RATE_FIELDS)
        assert not errors, (
            f"{asic}: {len(errors)} invalid rate fields across {len(queues)} queues, first 20:\n"
            + "\n".join(errors[:20])
        )


def test_queuestat_rates_columns_present(duthosts, enum_rand_one_per_hwsku_frontend_hostname):
    """queuestat shows the rate columns, and a numeric rate for every queue of one port on each ASIC."""
    duthost = duthosts[enum_rand_one_per_hwsku_frontend_hostname]

    _skip_if_swss_lacks_queue_rates(duthost, duthost.asics[0])
    _skip_if_queuestat_lacks_queue_rates(duthost)

    for asic in duthost.asics:
        # Queue names look like Ethernet0:3
        port = next(iter(_wait_for_queue_rates(asic))).rsplit(":", 1)[0]

        table = _run_queuestat(duthost, asic, port)
        missing = [column for column in RATE_COLUMNS if column not in table]
        assert not missing, f"{asic}: queuestat -p {port} is missing columns {missing}:\n{table}"

        records = _run_queuestat_json(duthost, asic, port)
        assert records, f"{asic}: queuestat -p {port} -j returned no queues with counters"

        errors = _find_rate_errors(records, RATE_JSON_FIELDS)
        assert not errors, f"{asic}: invalid rates in queuestat -p {port} -j:\n" + "\n".join(errors)
