"""Verify native FRR state: CONFIG_DB rollback alone cannot prove cleanup."""

import json
from pathlib import Path
import re
import shlex
import subprocess
import sys


def _require(value, tag):
    if not value:
        raise RuntimeError(tag)


def _read(args):
    # Bound native command duration and output before parsing.
    result = subprocess.run(args, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=60)
    _require(result.returncode == 0 and len(result.stdout) <= 16 * 1024 ** 2,
             'native_read_failed')
    return result.stdout.decode()


def parse_native_af(text):
    """Retain BGP router identity and EVPN advertisement commands only."""
    lines = text.splitlines()
    _require(lines and next((line.strip() for line in reversed(lines)
                             if line.strip()), None) == 'end',
             'incomplete_bgp_output')
    rows, router, evpn = {}, None, False
    for line in lines:
        command = line.strip()
        if line.startswith('router bgp '):
            _require(command not in rows, 'duplicate_bgp_context')
            rows[command] = []
            router, evpn = command, False
        elif command and not line[0].isspace():
            router, evpn = None, False
        elif router is not None:
            if command.startswith('address-family '):
                evpn = command == 'address-family l2vpn evpn'
            elif command == 'exit-address-family':
                evpn = False
            elif evpn and (command.split()[:3] in (
                    ['advertise', 'ipv4', 'unicast'],
                    ['advertise', 'ipv6', 'unicast'])):
                rows[router].append(' '.join(command.split()))
    _require(any(re.fullmatch(r'router bgp [0-9.]+(?: as-notation \S+)?', key)
                 for key in rows), 'default_bgp_context_missing')
    return {key: sorted(value) for key, value in rows.items()}


def parse_native_vrfs(text, names):
    """Retain complete native blocks for only the requested service VRFs."""
    _require(isinstance(names, (list, tuple)) and names and
             all(isinstance(name, str) and name != 'default' and
                 re.fullmatch(r'[A-Za-z0-9_.:-]{1,36}', name) is not None
                 for name in names)
             and len(names) == len(set(names)), 'invalid_vrf_names')
    lines = text.splitlines()
    _require(lines and next((line.rstrip() for line in reversed(lines)
                             if line.strip()), None) == 'end',
             'incomplete_vrf_output')
    rows, current, block = {name: None for name in names}, None, []
    for line in lines:
        command = line.strip()
        if command.startswith('vrf ') and command[4:] in rows:
            _require(line.startswith('vrf '), 'incomplete_vrf_output')
        if current is not None:
            if command == 'exit-vrf':
                rows[current] = block + [line.rstrip()]
                current, block = None, []
            else:
                _require(not command or line[0].isspace() or command == '!',
                         'incomplete_vrf_output')
                if command and command != '!':
                    block.append(line.rstrip())
        elif line.startswith('vrf ') and command[4:] in rows:
            current = command[4:]
            _require(rows[current] is None, 'duplicate_vrf_context')
            block = [line.rstrip()]
    _require(current is None, 'incomplete_vrf_output')
    return rows


def _native_running_config():
    status = subprocess.run(['docker', 'exec', 'bgp', 'supervisorctl', 'status'],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60)
    # supervisorctl returns 3 for stopped/exited startup tasks. Only the
    # configured routing daemons below must all be RUNNING.
    _require(status.returncode in (0, 3) and len(status.stdout) <= 16 * 1024 ** 2,
             'native_vrf_daemons_unverified')
    expected = set()
    for line in status.stdout.decode().splitlines():
        fields = line.split()
        _require(len(fields) >= 2, 'native_vrf_daemons_unverified')
        name = fields[0].rsplit(':', 1)[-1]
        if name in ('bgpd', 'zebra', 'mgmtd'):
            _require(fields[1] == 'RUNNING' and name not in expected,
                     'native_vrf_daemons_unverified')
            expected.add(name)
    _require({'bgpd', 'zebra'}.issubset(expected), 'native_vrf_daemons_unverified')
    # Combined config can omit disconnected daemons while still printing end.
    # Check source coverage before and after the read in the same CLI session.
    lines = _read(['docker', 'exec', 'bgp', 'vtysh', '-c', 'show daemons',
                   '-c', 'show running-config no-header', '-c', 'show daemons']).splitlines()
    _require(len(lines) >= 3, 'native_vrf_daemons_unverified')
    before, after = lines[0].split(), lines[-1].split()
    _require(all(re.fullmatch(r'[a-z][a-z0-9_]*', name) is not None
                 for name in before + after) and
             len(before) == len(set(before)) and len(after) == len(set(after)),
             'native_vrf_daemons_unverified')
    before, after = set(before), set(after)
    _require(before == after and expected.issubset(before), 'native_vrf_daemons_unverified')
    text = '\n'.join(lines[1:-1])
    _require(text.splitlines() and text.splitlines()[-1].strip() == 'end',
             'incomplete_native_output')
    return text, sorted(before)


def _native_vrfs(names):
    text, daemons = _native_running_config()
    return {'vrfs': parse_native_vrfs(text, names),
            'connected_daemons': daemons}


def parse_native_objects(text, headers):
    """Capture exact fixture-owned native blocks, including empty objects."""
    _require(isinstance(headers, list) and headers and len(set(headers)) == len(headers)
             and all(isinstance(header, str) and re.fullmatch(
                 r'interface Vlan[0-9]+|route-map EVPN_MH_REMOTE_PERMIT permit 10',
                 header) for header in headers), 'invalid_native_object_headers')
    _require(text.splitlines() and text.splitlines()[-1].strip() == 'end',
             'incomplete_native_output')
    rows, current = dict.fromkeys(headers), None
    for line in text.splitlines():
        command = line.strip()
        if not command or command == '!':
            continue
        if not line[0].isspace():
            current = command if command in rows else None
            if current is not None:
                _require(rows[current] is None, 'duplicate_native_object')
                rows[current] = [command]
        elif current is not None:
            rows[current].append(command)
    return rows


def _native_objects(headers):
    text, daemons = _native_running_config()
    return {'objects': parse_native_objects(text, headers),
            'connected_daemons': daemons}


def _restore_empty_native_objects(baseline):
    """Remove newly created empty shells only after their model parents retire."""
    headers = sorted(baseline['objects'])
    text, daemons = _native_running_config()
    _require(daemons == baseline['connected_daemons'], 'native_object_daemons_changed')
    current = parse_native_objects(text, headers)
    config = json.loads(_read(['sonic-cfggen', '-d', '--print-data']))
    commands = []
    for header in headers:
        original, observed = baseline['objects'][header], current[header]
        if observed == original:
            continue
        # FRR may render its default link-detect setting on a newly created
        # SVI. Keep that exact representation distinct in snapshots, but
        # allow its removal after proving the model and kernel parents absent.
        default_only_svi = (header.startswith('interface Vlan')
                            and observed == [header, 'no link-detect'])
        _require(original is None and (observed == [header] or default_only_svi),
                 'nonempty_or_preexisting_native_object_changed')
        if header.startswith('interface '):
            alias = header.split()[1]
            _require(not Path('/sys/class/net', alias).exists() and not any(
                key == alias or key.startswith(alias + '|')
                for table in ('VLAN', 'VLAN_INTERFACE')
                for key in config.get(table, {})), 'native_interface_parent_present')
        else:
            name = header.split()[1]
            _require(not any(name in line.split() and line.strip() != header
                             for line in text.splitlines()), 'native_route_map_referenced')
        commands.append('no ' + header)
    if commands:
        args = ['docker', 'exec', 'bgp', 'vtysh', '-c', 'configure terminal']
        for command in commands:
            args.extend(['-c', command])
        args.extend(['-c', 'end'])
        _read(args)
    _require(_native_objects(headers) == baseline, 'native_objects_not_restored')
    return baseline


def _native_af():
    return parse_native_af(_read(['docker', 'exec', 'bgp', 'vtysh', '-c',
                                  'show running-config bgpd no-header']))


def _remote(dut, request):
    # Run the same parser on the DUT and require a bounded structured reply.
    driver = r'''
try:
    request = json.loads(sys.argv[1])
    if request['action'] == 'capture':
        result = _native_af()
    elif request['action'] == 'capture_vrfs':
        result = _native_vrfs(request['vrfs'])
    elif request['action'] == 'capture_objects':
        result = _native_objects(request['headers'])
    elif request['action'] == 'restore_empty_objects':
        result = _restore_empty_native_objects(request['baseline'])
    else:
        raise RuntimeError('invalid_snapshot_action')
    print(json.dumps({'ok': True, 'result': result}))
except RuntimeError as error:
    print(json.dumps({'ok': False, 'reason': str(error)}))
    raise SystemExit(2)
'''
    command = 'sudo python3 -c {} {}'.format(
        shlex.quote(Path(__file__).read_text() + '\n' + driver),
        shlex.quote(json.dumps(request)))
    outcome = dut.shell(command, module_ignore_errors=True)
    output = outcome.get('stdout', '')
    _require(isinstance(output, str) and len(output) <= 256 * 1024,
             'Native checkpoint snapshot reply exceeded its bound')
    try:
        row = json.loads(output)
    except (TypeError, ValueError):
        raise RuntimeError('Native checkpoint snapshot reply is unverified') from None
    _require(outcome.get('rc', 1) == 0 and isinstance(row, dict) and
             row.get('ok') is True and isinstance(row.get('result'), dict),
             'Native checkpoint snapshot failed')
    return row['result']


# Capture native state as well as CONFIG_DB before the fixture changes it.
def snapshot_native_af(dut):
    return _remote(dut, {'action': 'capture'})


def snapshot_native_vrfs(dut, vrfs):
    return _remote(dut, {'action': 'capture_vrfs', 'vrfs': list(vrfs)})


def snapshot_native_objects(dut, vlans):
    headers = ['interface Vlan{}'.format(int(vlan)) for vlan in sorted(set(vlans))]
    headers.append('route-map EVPN_MH_REMOTE_PERMIT permit 10')
    return _remote(dut, {'action': 'capture_objects', 'headers': headers})


def restore_empty_native_objects(dut, baseline):
    return _remote(dut, {'action': 'restore_empty_objects', 'baseline': baseline})


# Keep restoration failed until native routing state matches the snapshot.
def verify_native_af_restored(dut, baseline):
    _require(snapshot_native_af(dut) == baseline,
             'Native EVPN advertisement state differs after checkpoint restoration')
    return True


def verify_native_vrfs_restored(dut, baseline):
    _require(snapshot_native_vrfs(dut, sorted(baseline['vrfs'])) == baseline,
             'Native service VRF state differs after checkpoint restoration')
    return True
