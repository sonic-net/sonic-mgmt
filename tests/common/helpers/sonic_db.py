import logging
import json
import six
import ast
import shlex
from tests.common.helpers.constants import DEFAULT_NAMESPACE
from tests.common.devices.sonic_asic import SonicAsic

logger = logging.getLogger(__name__)


def get_chassis_db_address_from_dut(host):
    """Return chassis DB / supervisor midplane IP configured on the DUT."""
    paths = [
        "/etc/sonic/chassisdb_address",
        "/usr/share/sonic/device/{}/chassisdb.conf".format(host.facts["platform"]),
    ]
    for path in paths:
        result = host.command("grep -m1 '^chassis_db_address=' {}".format(path),
                              module_ignore_errors=True)
        stdout = result.get("stdout", "").strip()
        if stdout and "=" in stdout:
            return stdout.split("=", 1)[1].strip()

    raise RuntimeError("chassis_db_address not found on {}".format(host.hostname))


class SonicDbCli(object):
    """Base class for interface to SonicDb using sonic-db-cli command.

        Attributes:
            host: a SonicHost or SonicAsic.  Commands will be run on this shell.
            database: database number.
        """

    USE_TCP = False

    def __init__(self, host, database='APPL_DB'):
        """Initializes base class with defaults"""
        self.host = host
        self.database = database

    def _cli_prefix(self):
        """Builds opening of sonic-db-cli command for other methods."""
        return " {db} ".format(db=self.database)

    def _run_cli(self, cmd):
        if self.USE_TCP:
            return self.host.run_sonic_db_cli_cmd(cmd, use_tcp=True)
        return self.host.run_sonic_db_cli_cmd(cmd)

    def _run_and_check(self, cmd):
        """
        Executes a sonic-db CLI command and checks the output for empty string.

        Args:
            cmd: Full CLI command to run.

        Returns:
            Ansible CLI output dictionary with stdout and stdout_lines keys on success.
            Empty dictionary on error.

        """
        logger.debug("SONIC-DB-CLI: %s", cmd)
        result = self._run_cli(cmd)

        if len(result["stdout_lines"]) == 0:
            logger.error("No command response: %s" % cmd)
            return {}

        return result

    def _run_and_raise(self, cmd):
        """
        Executes a sonic-db CLI command and checks the output for empty string.

        Args:
            cmd: Full CLI command to run.

        Returns:
            Ansible CLI output dictionary with stdout and stdout_lines keys on success.

        Raises:
            Exception: If the command had no output.

        """
        logger.debug("SONIC-DB-CLI: %s", cmd)
        result = self._run_cli(cmd)

        if len(result["stdout_lines"]) == 0:
            logger.warning("No command response: %s" % cmd)
            raise SonicDbNoCommandOutput("Command: %s returned no response." % cmd)

        return result

    def hget_key_value(self, key, field):
        """
        Executes a sonic-db-cli hget command.

        Args:
            key: full name of the key to get.
            field: Name of the hash field to get.

        Returns:
            The corresponding value of the key.
        Raises:
            SonicDbKeyNotFound: If the key or field has no value or is not present.


        """
        cmd = self._cli_prefix() + "hget {} {}".format(key, field)
        result = self._run_and_check(cmd)
        if result == {}:
            raise SonicDbKeyNotFound("Key: %s, field: %s not found in sonic-db cmd: %s" % (key, field, cmd))
        else:
            if six.PY2:
                return result['stdout'].decode('unicode-escape')
            else:
                return result['stdout']

    def hget_all(self, key):
        """
        Executes a sonic-db-cli HGETALL command.
        Args:
            key: full name of the key to get.
        Returns:
            The corresponding value of the key.
        Raises:
            SonicDbKeyNotFound: If the key is not found.
        """

        cmd = self._cli_prefix() + "HGETALL {}".format(key)
        result = self._run_and_check(cmd)
        if result == {}:
            raise SonicDbKeyNotFound("Key: %s not found in sonic-db cmd: %s" % (key, cmd))
        else:
            v = None
            if six.PY2:
                v = result['stdout'].decode('unicode-escape')
            else:
                v = result['stdout']
            v_sanitized = v.replace('\n', '\\n')
            v_dict = ast.literal_eval(v_sanitized)
            return v_dict

    def get_and_check_key_value(self, key, value, field=None):
        """
        Executes a sonic-db CLI get or hget and validates the response against a provided field.

        Args:
            key: full name of the key to get.
            value: expected value to test against.
            field: Optional; Name of the hash field to use with hget.

        Returns:
            True if the validation succeeds.

        Raises:
            SonicDbKeyNotFound: If the key or field has no value or is not present.
            AssertionError: If the fetched value from sonic-db does not match the provided value.

        """
        if field is None:
            raise SonicDbKeyNotFound("Can't do a get_and_check_key_value for key {} with field as None".format(key))
        else:
            result = self.hget_key_value(key, field)

        if str(result).lower() == str(value).lower():
            logger.info("Value {val} matches output {out}".format(val=value, out=result))
            return True
        else:
            raise AssertionError("sonic-db value error: %s != %s key was: %s" % (result, value, key))

    def get_keys(self, table, raise_error_when_not_found=True):
        """
        Gets the list of keys in a table.

        Args:
            table: full name of the table for which to get the keys.

            Returns:
                list of keys retrieved

            Raises:
                SonicDbKeyNotFound: If the key or field has no value or is not present.

        """
        cmd = self._cli_prefix() + " keys {}".format(table)
        result = self._run_and_check(cmd)
        if result == {}:
            if raise_error_when_not_found:
                raise SonicDbKeyNotFound("No keys for %s found in sonic-db cmd: %s" % (table, cmd))
            return []
        else:
            if six.PY2:
                return result['stdout'].decode('unicode-escape').splitlines()
            else:
                return result['stdout'].splitlines()

    def dump(self, table):
        """
        Dumps and entire table with sonic-db-dump.

        Args:
            table: The table to dump.

        Returns:
            Dictionary containing the parsed json output of the sonic-db-dump.

        """
        cli = "sonic-db-dump"
        cmd_str = ""

        transport = 'tcp' if self.USE_TCP else 'unix_socket'
        cmd_str += "-t {transport} -n {db} -y -k *{t}*".format(transport=transport, db=self.database, t=table)

        # We are on an asic, it could be single asic card, or multiasic and need a namespace.
        if isinstance(self.host, SonicAsic):
            if self.host.namespace != DEFAULT_NAMESPACE:
                cmd = "sudo ip netns exec {} {} {}".format(self.host.namespace, cli, cmd_str)
                output = self.host.sonichost.command(cmd)
            # for single asic platform
            else:
                cmd = cli + " " + cmd_str
                output = self.host.sonichost.command(cmd)
        else:
            # We are on a sonichost, no namespace required.
            cmd = cli + " " + cmd_str
            output = self.host.sonichost.command(cmd)

        parsed = json.loads(output["stdout"])
        return parsed


# ---------------------------------------------------------------------------
# Functional sonic-db-cli helpers
# ---------------------------------------------------------------------------
# Lightweight `sonic-db-cli` wrappers for callers that need miss-tolerant
# semantics (return '' / {} / [] instead of raising) and direct HSET / DEL /
# KEYS access without instantiating a SonicDbCli object.
# ---------------------------------------------------------------------------

# sonic-db-cli database name constants
APPL_DB = 'APPL_DB'
CONFIG_DB = 'CONFIG_DB'
STATE_DB = 'STATE_DB'


def _run_sonic_db_cli(duthost, command, authenticate=False):
    """Run local DBs on their ASIC socket and chassis DBs over TCP"""
    database = command.split(None, 1)[0]
    if database in ('CHASSIS_APP_DB', 'CHASSIS_STATE_DB'):
        cli = 'sonic-db-cli'
    else:
        cli = duthost.sonic_db_cli if isinstance(duthost, SonicAsic) else 'sonic-db-cli -s'
        if authenticate:
            cli += ' --authenticate'
    return duthost.shell(
        "{} {}".format(cli, command),
        module_ignore_errors=True
    )


def redis_hget(duthost, db, key, field):
    """Return HGET value (stripped str) or '' if absent."""
    r = _run_sonic_db_cli(
        duthost,
        "{db} HGET '{key}' {field}".format(db=db, key=key, field=field)
    )
    return (r.get('stdout', '') or '').strip()


def redis_hgetall(duthost, db, key):
    """Return HGETALL as dict; empty dict on miss."""
    r = _run_sonic_db_cli(
        duthost,
        "{db} HGETALL '{key}'".format(db=db, key=key)
    )
    out = (r.get('stdout', '') or '').strip()
    if not out:
        return {}
    # sonic-db-cli HGETALL returns Python-dict repr; fall back to line pairs
    # for back-compat with raw redis-cli style output.
    if out.startswith('{') and out.endswith('}'):
        try:
            parsed = ast.literal_eval(out)
            if isinstance(parsed, dict):
                return {str(k): str(v) for k, v in parsed.items()}
        except (ValueError, SyntaxError):
            # Not a Python literal — fall through to the line-pair parser below
            # for raw redis-cli style output.
            pass
    lines = out.split('\n')
    return {lines[i]: lines[i + 1] for i in range(0, len(lines), 2) if i + 1 < len(lines)}


def redis_hset(duthost, db, key, **fields):
    """HSET one or more field=value pairs."""
    if not fields:
        return None
    parts = ' '.join(
        "{key} {value}".format(
            key=shlex.quote(str(field_name)),
            value=shlex.quote(str(field_value)),
        )
        for field_name, field_value in fields.items()
    )
    return _run_sonic_db_cli(
        duthost,
        "{db} -- HSET {key} {parts}".format(
            db=db,
            key=shlex.quote(str(key)),
            parts=parts,
        ),
        authenticate=True,
    )


def redis_hdel(duthost, db, key, *fields):
    """HDEL one or more fields from a hash."""
    if not fields:
        return None
    return _run_sonic_db_cli(
        duthost,
        "{db} -- HDEL {key} {fields}".format(
            db=db,
            key=shlex.quote(str(key)),
            fields=' '.join(shlex.quote(str(field)) for field in fields),
        ),
        authenticate=True,
    )


def redis_del(duthost, db, *keys):
    """DEL one or more keys."""
    results = []
    for k in keys:
        results.append(
            _run_sonic_db_cli(
                duthost,
                "{db} -- DEL {key}".format(
                    db=db,
                    key=shlex.quote(str(k)),
                ),
                authenticate=True,
            )
        )
    return results


def redis_keys(duthost, db, pattern):
    """KEYS pattern → list of key names."""
    r = _run_sonic_db_cli(
        duthost,
        "{db} KEYS '{pattern}'".format(db=db, pattern=pattern)
    )
    out = (r.get('stdout', '') or '').strip()
    return out.split('\n') if out else []


class AsicDbCli(SonicDbCli):
    """
    Class to interface with the ASICDB on a host.

    Attributes:
        host: a SonicHost or SonicAsic.  Commands will be run on this shell.

    """
    ASIC_SWITCH_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_SWITCH"
    ASIC_SYSPORT_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_SYSTEM_PORT"
    ASIC_PORT_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_PORT"
    ASIC_HOSTIF_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_HOSTIF"
    ASIC_LAG_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_LAG"
    ASIC_LAG_MEMBER_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_LAG_MEMBER"
    ASIC_ROUTERINTF_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_ROUTER_INTERFACE"
    ASIC_NEIGH_ENTRY_TABLE = "ASIC_STATE:SAI_OBJECT_TYPE_NEIGHBOR_ENTRY"

    def __init__(self, host):
        """
        Initializes a connection to the ASIC DB (database 1)
        """
        super(AsicDbCli, self).__init__(host, 'ASIC_DB')
        # cache this to improve speed
        self.hostif_portidlist = []
        self.hostif_table = []
        self.system_port_key_list = []
        self.port_key_list = []
        self.lagid_key_list = []

    def get_switch_key(self):
        """Returns a list of keys in the switch table"""
        cmd = self._cli_prefix() + "KEYS %s*" % AsicDbCli.ASIC_SWITCH_TABLE
        return self._run_and_raise(cmd)["stdout_lines"][0]

    def get_system_port_key_list(self, refresh=False):
        """Returns a list of keys in the system port table"""
        if self.system_port_key_list != [] and refresh is False:
            return self.system_port_key_list

        cmd = self._cli_prefix() + "KEYS %s*" % AsicDbCli.ASIC_SYSPORT_TABLE
        self.system_port_key_list = self._run_and_raise(cmd)["stdout_lines"]
        return self.system_port_key_list

    def get_port_key_list(self, refresh=False):
        """Returns a list of keys in the local port table"""

        if self.port_key_list != [] and refresh is False:
            return self.port_key_list

        cmd = self._cli_prefix() + "KEYS %s*" % AsicDbCli.ASIC_PORT_TABLE
        self.port_key_list = self._run_and_raise(cmd)["stdout_lines"]
        return self.port_key_list

    def get_hostif_list(self):
        """Returns a list of keys in the host interface table"""
        cmd = self._cli_prefix() + "KEYS %s:*" % AsicDbCli.ASIC_HOSTIF_TABLE
        return self._run_and_raise(cmd)["stdout_lines"]

    def get_asic_db_lag_list(self, refresh=False):
        """Returns a list of keys in the lag table"""
        if self.lagid_key_list != [] and refresh is False:
            return self.lagid_key_list

        cmd = self._cli_prefix() + "KEYS %s:*" % AsicDbCli.ASIC_LAG_TABLE
        self.lagid_key_list = self._run_and_raise(cmd)["stdout_lines"]
        return self.lagid_key_list

    def get_asic_db_lag_member_list(self):
        """Returns a list of keys in the lag member table"""
        cmd = self._cli_prefix() + "KEYS %s:*" % AsicDbCli.ASIC_LAG_MEMBER_TABLE
        return self._run_and_raise(cmd)["stdout_lines"]

    def get_router_if_list(self):
        """Returns a list of keys in the router interface table"""
        cmd = self._cli_prefix() + "KEYS %s:*" % AsicDbCli.ASIC_ROUTERINTF_TABLE
        return self._run_and_raise(cmd)["stdout_lines"]

    def get_neighbor_list(self):
        """Returns a list of keys in the neighbor table"""
        cmd = self._cli_prefix() + "KEYS %s:*" % AsicDbCli.ASIC_NEIGH_ENTRY_TABLE
        return self._run_and_raise(cmd)["stdout_lines"]

    def get_neighbor_key_by_ip(self, ipaddr):
        """Returns the key in the neighbor table that is for a specific IP neighbor

        Args:
            ipaddr: The IP address to search for in the neighbor table.

        """
        result = self._run_and_raise(self._cli_prefix() + "KEYS %s*%s*" % (AsicDbCli.ASIC_NEIGH_ENTRY_TABLE, ipaddr))
        match_str = '"ip":"%s"' % ipaddr
        for key in result["stdout_lines"]:
            if match_str in key:
                neighbor_key = key
                break
        else:
            raise SonicDbKeyNotFound("Did not find key: %s*%s* in asicdb" % (AsicDbCli.ASIC_NEIGH_ENTRY_TABLE, ipaddr))

        return neighbor_key

    def get_neighbor_value(self, neighbor_key, field):
        """
        Returns a value of a field in the neighbor table.

        Note:
            The structure of the keys in this table cause the command() method to fail, so this function uses shell() to
            retrieve the command output.

        Args:
            neighbor_key: The full key of the neighbor table.
            field: The field to get in the neighbor hash table.
        """
        cmd = "%s ASIC_DB HGET '%s' %s" % (self.host.sonic_db_cli, neighbor_key, field)

        result = self.host.sonichost.shell(cmd)
        return result['stdout']

    def get_hostif_table(self, refresh=False):
        """
        Returns a fresh hostif table if refresh is true, else returns the entry from cache.  Initializes instance
        table on first run.

        Args:
            refresh: If True, get a fresh copy from the DUT.

        Returns:
            The table dump of ASIC_HOSTIF_TABLE

        """

        if self.hostif_table != [] and refresh is False:
            hostif_table = self.hostif_table
        else:
            hostif_table = self.dump("%s:" % AsicDbCli.ASIC_HOSTIF_TABLE)
            self.hostif_table = hostif_table

        return hostif_table

    def get_hostif_portid_oidlist(self, refresh=False):
        """
        Returns a list of portids associated with the hostif entries on the asics.

        Walks through the HOSTIF table getting each port ID from the cache and returns the list.  The list
        is saved so it can be returned directly in subsequent calls.

        Args:
            refresh: Forces the DB to be queried after the first time.


        """
        if self.hostif_portidlist != [] and refresh is False:
            return self.hostif_portidlist

        hostif_table = self.get_hostif_table(refresh)

        return_list = []
        for hostif_key in list(hostif_table.keys()):
            hostif_portid = hostif_table[hostif_key]['value']['SAI_HOSTIF_ATTR_OBJ_ID']
            return_list.append(hostif_portid)
        self.hostif_portidlist = return_list
        return return_list

    def find_hostif_by_portid(self, portid, refresh=False):
        """
        Returns an HOSTIF table key for the port specified.

        Args:
            portid: A port OID (oid:0x1000000000004)
            refresh: Forces the DB to be queried after the first time.

        Raises:
            SonicDbKeyNotFound: If no hostif exists with the portid provided.
        """
        hostif_table = self.get_hostif_table(refresh)

        for hostif_key in hostif_table:
            hostif_portid = hostif_table[hostif_key]['value']['SAI_HOSTIF_ATTR_OBJ_ID']
            if hostif_portid == portid:
                return hostif_key

        raise SonicDbKeyNotFound("Can't find hostif in asicdb with portid: %s", portid)

    def get_rif_porttype(self, portid, refresh=False):
        """
        Determines whether a specific port OID referenced in a router interface entry is a local port or a system port.

        Args:
            portid: the port oid from SAI_ROUTER_INTERFACE_ATTR_PORT_ID (oid:0x6000000000c4d)
            refresh: Forces the DB to be queried after the first time.

        Returns:
            "hostif" if the port ID has a host interface
            "sysport" if it is a system port.
            "port" if the port ID is in local port table but has no hostif (inband)
            "lag" if the portid is a portchannel.
            "other" if it is not found in any port table
        """

        port_key_list = self.get_port_key_list(refresh=refresh)
        system_port_keylist = self.get_system_port_key_list(refresh=refresh)
        lag_keylist = self.get_asic_db_lag_list(refresh=refresh)

        # could be a frontpanel port
        if "%s:%s" % (
                AsicDbCli.ASIC_PORT_TABLE,
                portid) in port_key_list and portid in self.get_hostif_portid_oidlist():
            return "hostif"
        # could be a system port
        elif "%s:%s" % (AsicDbCli.ASIC_SYSPORT_TABLE, portid) in system_port_keylist:
            return "sysport"
        # could be a lag
        elif "%s:%s" % (AsicDbCli.ASIC_LAG_TABLE, portid) in lag_keylist:
            return "lag"
        # could be something else
        elif "%s:%s" % (AsicDbCli.ASIC_PORT_TABLE, portid) in port_key_list:
            return "port"
        else:
            return "other"

    def dump_neighbor_table(self):
        """
        Dumps out the ASIC neighbor table and returns the parsed dictionary.
        """
        return self.dump(AsicDbCli.ASIC_NEIGH_ENTRY_TABLE)


class AppDbCli(SonicDbCli):
    """
    Class to interface with the APPDB on a host.

    Attributes:
        host: a SonicHost or SonicAsic.  Commands will be run on this shell.

    """
    APP_NEIGH_TABLE = "NEIGH_TABLE"
    APP_LAG_TABLE = "LAG_TABLE"
    APP_LAG_MEMBER_TABLE = "LAG_MEMBER_TABLE"

    def __init__(self, host):
        super(AppDbCli, self).__init__(host, 'APPL_DB')

    def get_neighbor_key_by_ip(self, ipaddr):
        """Returns the key in the neighbor table that is for a specific IP neighbor

        Args:
            ipaddr: The IP address to search for in the neighbor table.

        """
        result = self._run_and_raise(self._cli_prefix() + "KEYS %s:*%s" % (AppDbCli.APP_NEIGH_TABLE, ipaddr))
        neighbor_key = None
        for key in result["stdout_lines"]:
            if key.endswith(ipaddr):
                neighbor_key = key
                break

        return neighbor_key

    def get_app_db_lag_list(self):
        """
        Retuns lag list in app db
        """
        result = self._run_and_raise(self._cli_prefix() + "KEYS *%s*" % AppDbCli.APP_LAG_TABLE)
        return result["stdout_lines"]

    def get_app_db_lag_member_list(self):
        """
        return lag member list in app db
        """
        result = self._run_and_raise(self._cli_prefix() + "KEYS *{}:*".format(AppDbCli.APP_LAG_MEMBER_TABLE))
        return result["stdout_lines"]

    def dump_neighbor_table(self):
        """
        Dumps out the APP DB neighbor table and returns the parsed dictionary.
        """
        return self.dump(AppDbCli.APP_NEIGH_TABLE)


class VoqDbCli(SonicDbCli):
    """
    Class to interface with the Chassis VOQ DB on a supervisor.

    Attributes:
        host: a SonicHost instance for a supervisor card.  Commands will be run on this shell.

    """
    USE_TCP = True

    SYSTEM_LAG_TABLE = "SYSTEM_LAG_TABLE"
    SYSTEM_LAG_MEMBER_TABLE = "SYSTEM_LAG_MEMBER_TABLE"
    SYSTEM_NEIGHBOR_TABLE = "SYSTEM_NEIGH"

    def __init__(self, host):
        """Initializes the class with the database parameters and finds the IP address of the database"""
        super(VoqDbCli, self).__init__(host, 'CHASSIS_APP_DB')
        self.ip = get_chassis_db_address_from_dut(host)

    def get_neighbor_key_by_ip(self, ipaddr):
        """Returns the key in the neighbor table that is for a specific IP neighbor

        Args:
            ipaddr: The IP address to search for in the neighbor table.

        """
        cmd = self._cli_prefix() + 'KEYS "%s|*%s"' % (VoqDbCli.SYSTEM_NEIGHBOR_TABLE, ipaddr)
        result = self._run_and_raise(cmd)
        neighbor_key = None
        for key in result["stdout_lines"]:
            if key.endswith(ipaddr):
                neighbor_key = key
                break

        return neighbor_key

    def get_router_interface_id(self, slot, asic, port):
        """Returns the router OID stored in the router interface table entry for the provided entry.

        Args:
            slot: slot of the router interface in either numeric or text. (3 or Slot3)
            asic: ASIC number of the router interface in either numeric or text (0 or Asic0)
            port: Full text of port (Ethernet17)


        """
        slot = str(slot)
        if slot.isdigit():
            slot_str = "Linecard" + slot
        else:
            slot_str = slot

        asic = str(asic)
        if asic.isdigit():
            asic_str = "Asic" + asic
        else:
            asic_str = asic

        key = "SYSTEM_INTERFACE|{}|{}|{}".format(slot_str, asic_str, port)
        return self.hget_key_value(key, "rif_id")

    def get_lag_list(self):
        """Returns a list of keys in the system lag table"""
        cmd = self._cli_prefix() + "KEYS *{}*".format(VoqDbCli.SYSTEM_LAG_TABLE)
        return self._run_and_raise(cmd)["stdout_lines"]

    def get_lag_member_list(self):
        """Returns a list of keys in the ststem lag member table"""
        cmd = self._cli_prefix() + "KEYS *{}*".format(VoqDbCli.SYSTEM_LAG_MEMBER_TABLE)
        return self._run_and_raise(cmd)["stdout_lines"]

    def dump_neighbor_table(self):
        """
        Dumps out the Chassis APP DB neighbor table and returns the parsed dictionary.
        """
        return self.dump(VoqDbCli.SYSTEM_NEIGHBOR_TABLE)


class SonicDbKeyNotFound(KeyError):
    """
    Raised when requested keys or fields are not found in the db.
    """
    pass


class SonicDbNoCommandOutput(Exception):
    """
    Raised when no output is generated by the sonic-db-cli command.
    """
    pass


def redis_get_keys(duthost, db_id, pattern):
    """
    Get all keys for a given pattern in given redis database
    :param duthost: DUT host object
    :param db_id: ID of redis database
    :param pattern: Redis key pattern
    :return: A list of key name in string
    """
    cmd = 'sonic-db-cli -s {} KEYS \"{}\"'.format(db_id, pattern)
    logger.debug('Getting keys from redis by command: {}'.format(cmd))
    output = duthost.shell(cmd)
    content = output['stdout'].strip()
    return content.split('\n') if content else None


def redis_get_keys_all_asics(duthost, db_id, pattern):
    """
    Get all keys for a given pattern in given redis database across all ASICs
    :param duthost: DUT host object
    :param db_id: ID of redis database
    :param pattern: Redis key pattern
    :return: A list of key names aggregated from all ASICs
    """
    totalOutput = []

    def run_cmd_store_output(cmd):
        logger.debug('Getting keys from redis by command: {}'.format(cmd))
        output = duthost.shell(cmd)['stdout'].strip()
        if output:
            totalOutput.extend(output.split('\n'))

    if duthost.is_multi_asic:
        # Search the namespaces as well on LCs
        for asic in duthost.frontend_asics:
            cmd = 'sonic-db-cli -n {} {} KEYS \"{}\"'.format(asic.namespace, db_id, pattern)
            run_cmd_store_output(cmd)

    cmd = 'sonic-db-cli {} KEYS \"{}\"'.format(db_id, pattern)
    run_cmd_store_output(cmd)
    return totalOutput


def redis_hgetall_all_asics(duthost, db_id, key):
    """
    Get all field name and values for a given key in given redis database across all ASICs
    :param duthost: DUT host object
    :param db_id: ID of redis database
    :param key: Redis Key
    :return: A dictionary with field names and values from the first ASIC that has the key
    """
    def run_cmd(cmd):
        output = duthost.shell(cmd)['stdout'].strip()
        if not output:
            return {}
        # fix to make literal_eval() work with nested dictionaries
        content = output.replace('\x00', '').replace("'{", '"{').replace("}'", '}"')
        return ast.literal_eval(content)

    if duthost.is_multi_asic:
        # Search the namespaces as well on LCs
        for asic in duthost.frontend_asics:
            cmd = 'sonic-db-cli -n {} {} HGETALL \"{}\"'.format(asic.namespace, db_id, key)
            output = run_cmd(cmd)
            if output:
                return output

    cmd = 'sonic-db-cli {} HGETALL \"{}\"'.format(db_id, key)
    output = run_cmd(cmd)
    if output:
        return output
    return {}
