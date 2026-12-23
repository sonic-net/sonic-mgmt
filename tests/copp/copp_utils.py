"""
    Helpful utilities for writing tests for the COPP feature.

    Todo:
        Refactor ptfadapter so it can be leveraged in these test cases.
"""
import atexit
import re
import logging
import json
import ipaddress
import ast
import os
import random
import shutil
import subprocess
import tempfile

from tests.common.config_reload import config_reload
from tests.common.utilities import wait_until

DEFAULT_NN_TARGET_PORT = 3

_REMOVE_IP_SCRIPT = "scripts/remove_ip.sh"
_ADD_IP_SCRIPT = "scripts/add_ip.sh"
_ADD_IP_BACKEND_SCRIPT = "scripts/add_ip_backend.sh"
_UPDATE_COPP_SCRIPT = "copp/scripts/update_copp_config.py"

_PTF_COMMIT = "9d41838d634c479fc24fac7a527ec5ee2d0ce8eb"
_PTF_NN_AGENT_URL = (
    "https://raw.githubusercontent.com/p4lang/ptf"
    "/{}/ptf_nn/ptf_nn_agent.py".format(_PTF_COMMIT))
_PTF_AFPACKET_URL = (
    "https://raw.githubusercontent.com/p4lang/ptf"
    "/{}/src/ptf/afpacket.py".format(_PTF_COMMIT))

_NN_AGENT_BUNDLE_BUILDER = os.path.join(
    os.path.dirname(__file__), "files", "build_nn_agent_bundle.sh")
_NN_AGENT_BUNDLE_DUT = "/tmp/copp-nn-agent-bundle.tar.gz"
# Docker cp into a container's mounted /tmp writes outside the runtime-visible
# mount, which can also be noexec. Stage at the root and extract under /opt.
_NN_AGENT_BUNDLE_SYNCD = "/copp-nn-agent-bundle.tar.gz"
_NN_AGENT_BUNDLE_DIR = "/opt/copp-nn-agent-bundle"
_NN_AGENT_BUNDLE_CACHE = {}
_NN_AGENT_BUNDLE_WORKDIR = None

_BASE_COPP_CONFIG = "/tmp/base_copp_config.json"
_APP_DB_COPP_CONFIG = ":/etc/swss/config.d/00-copp.config.json"
_CONFIG_DB_COPP_CONFIG = "/etc/sonic/copp_cfg.json"
_TEMP_COPP_CONFIG = "/tmp/copp_config.json"
_TEMP_COPP_TEMPLATE = "/tmp/copp.json.j2"
_COPP_TEMPLATE_PATH = "/usr/share/sonic/templates/copp.json.j2"
_SWSS_COPP_TEMPLATE = ":" + _COPP_TEMPLATE_PATH
_DEFAULT_COPP_TEMPLATE = "/usr/share/sonic/templates/copp_cfg.j2"
_BASE_COPP_TEMPLATE = "/home/admin/copp_cfg_base.j2"

_PTF_NN_TEMPLATE = "templates/ptf_nn_agent.conf.ptf.j2"
_PTF_NN_DEST = "/etc/supervisor/conf.d/ptf_nn_agent.conf"

_SYNCD_NN_TEMPLATE = "templates/ptf_nn_agent.conf.dut.j2"
_SYNCD_NN_DEST = "/tmp/ptf_nn_agent.conf"
_SYNCD_NN_FILE = "ptf_nn_agent.conf"

_CONFIG_DB = "/etc/sonic/config_db.json"
_TEMP_CONFIG_DB = "/home/admin/config_db_copp_backup.json"


def limit_policer(dut, pps_limit, nn_target_namespace, neighbor_miss_trap_supported, isolate_macsec=False):
    """
        Updates the COPP configuration in the SWSS container to respect a given rate limit.

        Note:
            The SWSS container must be restarted for the config change to take effect.

        Args:
            dut (SonicHost): The target device.
            pps_limit (int): The rate limit for COPP to enforce on the rate-limited trap groups.
            nn_target_namespace (str): The namespace of the target interface.
            neighbor_miss_trap_supported (bool): Keep the neighbor_miss group at its stock rate.
            isolate_macsec (bool): Keep the EAPOL trap at its stock rate in a group of its own.
    """

    asichost = dut.asic_instance_from_namespace(nn_target_namespace)

    swss_docker_name = asichost.get_docker_name("swss")

    if "201811" in dut.os_version or "201911" in dut.os_version:
        dut.command("docker cp {} {}".format(swss_docker_name + _APP_DB_COPP_CONFIG, _BASE_COPP_CONFIG))
        config_format = "app_db"
    else:
        dut.command("cp {} {}".format(_DEFAULT_COPP_TEMPLATE, _BASE_COPP_TEMPLATE))
        dut.command("cp {} {}".format(_CONFIG_DB_COPP_CONFIG, _BASE_COPP_CONFIG))
        config_format = "config_db"

    dut.script(
        cmd="{} {} {} {} --config-format {} --asic-type '{}'{}{}".format(
            _UPDATE_COPP_SCRIPT,
            pps_limit,
            _BASE_COPP_CONFIG,
            _TEMP_COPP_CONFIG,
            config_format,
            dut.facts["asic_type"],
            " --neighbor-miss-trap-supported" if neighbor_miss_trap_supported else "",
            " --isolate-macsec" if isolate_macsec else "")
    )

    if config_format == "app_db":
        dut.command("docker cp {} {}".format(_TEMP_COPP_CONFIG, swss_docker_name + _APP_DB_COPP_CONFIG))

        # As copp config is regenerated each time swss starts need to replace the template with
        # config updated above. But before doing that need store the original template in a
        # temporary file for restore after test.
        dut.command("docker cp {} {}".format(swss_docker_name + _SWSS_COPP_TEMPLATE, _TEMP_COPP_TEMPLATE))
        dut.command("docker cp {} {}".format(_TEMP_COPP_CONFIG, swss_docker_name + _SWSS_COPP_TEMPLATE))
    else:
        dut.command("cp {} {}".format(_TEMP_COPP_CONFIG, _DEFAULT_COPP_TEMPLATE))


def restore_policer(dut, nn_target_namespace):
    """
        Reloads the default COPP configuration in the SWSS container.

        Notes:
            This method should only be used after limit_policer.

            The SWSS container must be restarted for the config change to take effect.
    """
    asichost = dut.asic_instance_from_namespace(nn_target_namespace)

    swss_docker_name = asichost.get_docker_name("swss")

    # Restore the copp template in swss
    if "201811" in dut.os_version or "201911" in dut.os_version:
        dut.command("docker cp {} {}".format(_BASE_COPP_CONFIG, swss_docker_name + _APP_DB_COPP_CONFIG))
        dut.command("docker cp {} {}".format(_TEMP_COPP_TEMPLATE, swss_docker_name + _SWSS_COPP_TEMPLATE))
    else:
        dut.command("cp {} {}".format(_BASE_COPP_TEMPLATE, _DEFAULT_COPP_TEMPLATE))


def configure_ptf(ptf, test_params, is_backend_topology=False):
    """
        Configures the PTF to run the NN agent on the specified port.

        Args:
            ptf (PTFHost): The target PTF.
            test_params (_COPPTestParameters): test parameters set.
            is_backend_topology (bool): Whether it's a backend topology testbed.
    """

    ptf.script(cmd=_REMOVE_IP_SCRIPT)
    if is_backend_topology:
        ip_command = "ip address add %s/31 dev \"eth%s.%s\"" % (test_params.myip,
                                                                test_params.nn_target_port,
                                                                test_params.nn_target_vlanid)
    else:
        ip_command = "ip address add %s/31 dev eth%s" % (test_params.myip, test_params.nn_target_port)

    logging.debug("ip_command is: %s" % ip_command)
    ptf.command(ip_command)

    facts = {
        "nn_target_port": test_params.nn_target_port,
        "nn_target_vlanid": test_params.nn_target_vlanid
    }
    ptf.host.options["variable_manager"].extra_vars.update(facts)
    ptf.template(src=_PTF_NN_TEMPLATE, dest=_PTF_NN_DEST)

    ptf.supervisorctl(name="ptf_nn_agent", state="restarted")


def restore_ptf(ptf):
    """
        Restores the PTF and the NN agent to default settings.

        Args:
            ptf (PTFHost): The target PTF.
    """

    ptf.script(cmd=_REMOVE_IP_SCRIPT)

    facts = {
        "nn_target_port": DEFAULT_NN_TARGET_PORT,
        "nn_target_vlanid": None
    }
    ptf.host.options["variable_manager"].extra_vars.update(facts)

    ptf.template(src=_PTF_NN_TEMPLATE, dest=_PTF_NN_DEST)

    ptf.supervisorctl(name="ptf_nn_agent", state="restarted")


def configure_syncd(dut, nn_target_port, nn_target_interface, nn_target_namespace, nn_target_vlanid, swap_syncd, creds):
    """
        Configures syncd to run the NN agent on the specified port.

        Note:
            The DUT must be running an RPC syncd image in order for the
            NN agent to be available.

        Args:
            dut (SonicHost): The target device.
            nn_target_port (int): The port to run NN agent on.
            nn_target_interface (str): The Interface remote NN agents listen to
            nn_target_namespace (str): The namespace remote NN agents listens
            nn_target_vlanid (str): The vlan id of the port to run NN agent on
            creds (dict): Credential information according to the dut inventory
    """

    facts = {
        "nn_target_port": nn_target_port,
        "nn_target_interface": nn_target_interface,
        "nn_target_vlanid": nn_target_vlanid
    }

    asichost = dut.asic_instance_from_namespace(nn_target_namespace)

    syncd_docker_name = asichost.get_docker_name("syncd")

    if not swap_syncd:
        _install_nano(dut, creds, syncd_docker_name)

    facts["nn_agent_python"] = _get_nn_agent_python(dut, syncd_docker_name)
    dut.host.options["variable_manager"].extra_vars.update(facts)
    dut.template(src=_SYNCD_NN_TEMPLATE, dest=_SYNCD_NN_DEST)

    dut.command("docker cp {} {}:/etc/supervisor/conf.d/".format(_SYNCD_NN_DEST, syncd_docker_name))

    dut.command("docker exec {} supervisorctl reread".format(syncd_docker_name))
    dut.command("docker exec {} supervisorctl update".format(syncd_docker_name))

    if not wait_until(300, 10, 10, is_ptf_nn_agent_running, dut, nn_target_namespace):
        raise RuntimeError(
                    "The ptf_nn_agent is not running for namespace: {}".format(
                        nn_target_namespace)
                        )


def is_ptf_nn_agent_running(dut, nn_target_namespace):
    """
    Check if ptf_nn_agent is already running inside the syncd container.

    On platforms where Docker state is stored in RAM (e.g., Arista 7060CX with
    docker_inram=on), the syncd container is recreated on every cold reboot, losing
    ptf_nn_agent. This helper is used to detect that case before attempting reinstall.

    Args:
        dut (SonicHost): The target device.
        nn_target_namespace (str): The namespace for the syncd instance.

    Returns:
        bool: True if ptf_nn_agent is running, False otherwise.
    """
    asichost = dut.asic_instance_from_namespace(nn_target_namespace)
    syncd_docker_name = asichost.get_docker_name("syncd")
    result = dut.command(
        "docker exec {} supervisorctl status ptf_nn_agent".format(syncd_docker_name),
        module_ignore_errors=True
    )
    return result["rc"] == 0 and "RUNNING" in result["stdout"]


def restore_syncd(dut, nn_target_namespace):
    asichost = dut.asic_instance_from_namespace(nn_target_namespace)
    syncd_docker_name = asichost.get_docker_name("syncd")
    asichost.stop_service("syncd")
    asichost.delete_container(syncd_docker_name)


def _get_nn_agent_python(dut, syncd_docker_name):
    """Return an interpreter that can run the installed DUT-side NN agent."""
    cmd = (
        "docker exec {} bash -c '"
        "for candidate in python3 python python2; do "
        "interpreter=$(command -v $candidate 2>/dev/null) || continue; "
        "$interpreter -c \"import nnpy; nnpy.Socket(nnpy.AF_SP, nnpy.PAIR)\" "
        ">/dev/null 2>&1 || continue; "
        "$interpreter /opt/ptf_nn_agent.py --help >/dev/null 2>&1 || continue; "
        "echo $interpreter; exit 0; "
        "done; exit 1'"
    ).format(syncd_docker_name)
    result = dut.command(cmd, module_ignore_errors=True)
    if result["rc"] != 0 or not result["stdout"].strip():
        raise RuntimeError(
            "No Python interpreter can run the DUT-side PTF NN agent in {}"
            .format(syncd_docker_name)
        )
    return result["stdout"].strip().splitlines()[0]


def _nn_agent_runtime_ready(dut, syncd_docker_name):
    """Return whether syncd already has a usable Python 3 NN-agent runtime."""
    cmd = (
        "docker exec {} bash -c '"
        "python3 -c \"import nnpy; nnpy.Socket(nnpy.AF_SP, nnpy.PAIR)\" "
        "&& test -f /opt/ptf_nn_agent.py "
        "&& test -f /opt/ptf/afpacket.py'"
    ).format(syncd_docker_name)
    return dut.command(cmd, module_ignore_errors=True)["rc"] == 0


def _get_nn_agent_bundle_target(dut, syncd_docker_name, codename):
    architecture = dut.command(
        "docker exec {} dpkg --print-architecture".format(syncd_docker_name)
    )["stdout"].strip()
    python_abi = dut.command(
        (
            "docker exec {} python3 -c 'import sys; "
            "print(\"cp{{}}{{}}\".format(sys.version_info.major, "
            "sys.version_info.minor))'"
        ).format(syncd_docker_name)
    )["stdout"].strip()
    if architecture != "amd64":
        return None
    return codename, architecture, python_abi


def _cleanup_nn_agent_bundle_workdir():
    if _NN_AGENT_BUNDLE_WORKDIR:
        shutil.rmtree(_NN_AGENT_BUNDLE_WORKDIR, ignore_errors=True)


def _build_nn_agent_bundle(codename, architecture, python_abi):
    """Build and cache an NN-agent bundle in a matching Debian container."""
    global _NN_AGENT_BUNDLE_WORKDIR

    target = (codename, architecture, python_abi)
    if target in _NN_AGENT_BUNDLE_CACHE:
        return _NN_AGENT_BUNDLE_CACHE[target]

    if _NN_AGENT_BUNDLE_WORKDIR is None:
        _NN_AGENT_BUNDLE_WORKDIR = tempfile.mkdtemp(
            prefix="copp-nn-agent-bundles-")
        atexit.register(_cleanup_nn_agent_bundle_workdir)

    bundle = os.path.join(
        _NN_AGENT_BUNDLE_WORKDIR,
        "copp-nn-agent-bundle-{}-{}-{}.tar.gz".format(
            codename, architecture, python_abi),
    )
    try:
        subprocess.check_call([
            _NN_AGENT_BUNDLE_BUILDER,
            codename,
            architecture,
            python_abi,
            bundle,
        ])
    except (OSError, subprocess.CalledProcessError) as error:
        raise RuntimeError(
            "Failed to build CoPP NN-agent bundle for {}/{}/{}: {}".format(
                codename, architecture, python_abi, error)
        )

    _NN_AGENT_BUNDLE_CACHE[target] = bundle
    return bundle


def _install_offline_nn_agent_bundle(dut, syncd_docker_name, bundle):
    """Stage a locally built NN-agent runtime without syncd network access."""
    dut.copy(src=bundle, dest=_NN_AGENT_BUNDLE_DUT)
    try:
        dut.command("docker cp {} {}:{}".format(
            _NN_AGENT_BUNDLE_DUT, syncd_docker_name, _NN_AGENT_BUNDLE_SYNCD))
        dut.command(
            "docker exec {} bash -c 'test -s {} "
            "&& rm -rf {} "
            "&& tar -xzf {} -C /opt "
            "&& {}/install.sh'".format(
                syncd_docker_name,
                _NN_AGENT_BUNDLE_SYNCD,
                _NN_AGENT_BUNDLE_DIR,
                _NN_AGENT_BUNDLE_SYNCD,
                _NN_AGENT_BUNDLE_DIR,
            )
        )
    finally:
        dut.command(
            "rm -f {}".format(_NN_AGENT_BUNDLE_DUT),
            module_ignore_errors=True,
        )
        dut.command(
            "docker exec {} rm -rf {} {}".format(
                syncd_docker_name,
                _NN_AGENT_BUNDLE_SYNCD,
                _NN_AGENT_BUNDLE_DIR,
            ),
            module_ignore_errors=True,
        )

    if not _nn_agent_runtime_ready(dut, syncd_docker_name):
        raise RuntimeError(
            "Offline CoPP NN-agent installation did not produce a usable "
            "runtime"
        )


def _install_nano_bookworm(dut, creds, syncd_docker_name, codename):
    if _nn_agent_runtime_ready(dut, syncd_docker_name):
        return

    target = _get_nn_agent_bundle_target(dut, syncd_docker_name, codename)
    if target:
        try:
            bundle = _build_nn_agent_bundle(*target)
        except RuntimeError as error:
            logging.warning(
                "%s; falling back to the legacy syncd network installer",
                error,
            )
        else:
            _install_offline_nn_agent_bundle(
                dut, syncd_docker_name, bundle)
            return
    else:
        logging.warning(
            "The CoPP NN-agent builder does not support this syncd "
            "architecture; falling back to the legacy network installer"
        )
    http_proxy = creds.get('proxy_env', {}).get('http_proxy', '')
    https_proxy = creds.get('proxy_env', {}).get('https_proxy', '')
    # Skip libssl-dev on FIPS trixie images, where it conflicts with the pre-installed "+fips" libssl3t64.
    libssl3_fips = dut.command(
        "docker exec {} bash -c \"dpkg -s libssl3t64 2>/dev/null | grep -q '+fips' && echo fips || echo plain\""
        .format(syncd_docker_name))["stdout"].strip() == "fips"
    ssl_pkgs = "" if libssl3_fips else "libssl-dev "
    # Change the permission of /tmp to 1777 to workaround issue sonic-net/sonic-buildimage#16034
    cmd = '''docker exec -e http_proxy={0} -e https_proxy={1} {2} bash -c " \
            mkdir -p /var/tmp_build \
            && rm -rf /var/lib/apt/lists/* \
            && apt-get update \
            && apt-get install -y python3-pip build-essential {5}libffi-dev \
            python3-dev python3-setuptools wget libnanomsg-dev python-is-python3 \
            && TMPDIR=/var/tmp_build pip3 install --no-cache-dir cffi \
            && TMPDIR=/var/tmp_build pip3 install --no-cache-dir nnpy \
            && rm -rf /var/tmp_build \
            && mkdir -p /opt && cd /opt && wget {3} \
            && mkdir ptf && cd ptf && wget {4} && touch __init__.py \
            && apt-get -y purge build-essential {5}libffi-dev python3-dev \
            python3-setuptools wget \
            " '''.format(http_proxy, https_proxy, syncd_docker_name,
                         _PTF_NN_AGENT_URL, _PTF_AFPACKET_URL, ssl_pkgs)
    dut.command(cmd)


def _install_nano(dut, creds,  syncd_docker_name):
    """
        Install nanomsg package to syncd container.

        Args:
            dut (SonicHost): The target device.
            creds (dict): Credential information according to the dut inventory
    """

    codename = dut.shell("docker exec {} grep VERSION_CODENAME /etc/os-release"
                         .format(syncd_docker_name))['stdout'].lower()
    if "bookworm" in codename or "trixie" in codename:
        codename = codename.split("=", 1)[-1].strip().strip('"')
        _install_nano_bookworm(dut, creds, syncd_docker_name, codename)
        return

    if dut.facts["asic_type"] in ("cisco", "cisco-8000"):
        output = dut.command("docker exec {} bash -c '[ -d /usr/local/include/nanomsg ] || \
            echo copp'".format(syncd_docker_name))
    else:
        output = dut.command("docker exec {} bash -c '[ -d /usr/local/include/nanomsg ] && [ -d /opt/ptf ] || \
            echo copp'".format(syncd_docker_name))

    if output["stdout"] == "copp":
        http_proxy = creds.get('proxy_env', {}).get('http_proxy', '')
        https_proxy = creds.get('proxy_env', {}).get('https_proxy', '')
        check_cmd = "docker exec -i {} bash -c 'cat /etc/os-release'".format(syncd_docker_name)
        # Change the permission of /tmp to 1777 to workaround issue sonic-net/sonic-buildimage#16034
        if "bullseye" in dut.shell(check_cmd)['stdout'].lower():
            cmd = '''docker exec -e http_proxy={0} -e https_proxy={1} {2} bash -c " \
                    chmod 1777 /tmp \
                    && rm -rf /var/lib/apt/lists/* \
                    && apt-get update \
                    && apt-get install -y python3-pip build-essential libssl-dev libffi-dev \
                    python3-dev python-setuptools wget cmake python-is-python3 \
                    && wget https://github.com/nanomsg/nanomsg/archive/1.0.0.tar.gz \
                    && tar xzf 1.0.0.tar.gz && cd nanomsg-1.0.0 \
                    && mkdir -p build && cmake . && make install && ldconfig && cd .. && rm -rf nanomsg-1.0.0 \
                    && rm -f 1.0.0.tar.gz && pip3 install cffi && pip3 install --upgrade cffi && pip3 install nnpy \
                    && mkdir -p /opt && cd /opt && wget {3} \
                    && mkdir ptf && cd ptf && wget {4} && touch __init__.py \
                    " '''.format(http_proxy, https_proxy, syncd_docker_name,
                                 _PTF_NN_AGENT_URL, _PTF_AFPACKET_URL)
        else:
            cmd = '''docker exec -e http_proxy={0} -e https_proxy={1} {2} bash -c " \
                    chmod 1777 /tmp \
                    && rm -rf /var/lib/apt/lists/* \
                    && apt-get update \
                    && apt-get install -y python-pip build-essential libssl-dev libffi-dev \
                    python-dev python-setuptools wget cmake \
                    && wget https://github.com/nanomsg/nanomsg/archive/1.0.0.tar.gz \
                    && tar xzf 1.0.0.tar.gz && cd nanomsg-1.0.0 \
                    && mkdir -p build && cmake . && make install && ldconfig && cd .. && rm -rf nanomsg-1.0.0 \
                    && rm -f 1.0.0.tar.gz && pip2 install cffi==1.7.0 && pip2 install --upgrade \
                    cffi==1.7.0 && pip2 install nnpy \
                    && mkdir -p /opt && cd /opt && wget {3} \
                    && mkdir ptf && cd ptf && wget {4} && touch __init__.py \
                    " '''.format(http_proxy, https_proxy, syncd_docker_name,
                                 _PTF_NN_AGENT_URL, _PTF_AFPACKET_URL)
        dut.command(cmd)


def _map_port_number_to_interface(dut, nn_target_port):
    """
        Retrieves the correct interface for a given port number.
    """

    interfaces = dut.command("portstat")["stdout_lines"][2:]
    return interfaces[nn_target_port].split()[0]


def _get_http_and_https_proxy_ip(creds):
    """
       Get the http and https proxy ip.

       Args:
           creds (dict): Credential information according to the dut inventory
    """

    return (re.findall(r'[0-9]+(?:\.[0-9]+){3}', creds.get('proxy_env', {}).get('http_proxy', ''))[0],
            re.findall(r'[0-9]+(?:\.[0-9]+){3}', creds.get('proxy_env', {}).get('https_proxy', ''))[0])


def configure_always_enabled_for_trap(dut, trap_id, always_enabled):
    """
    Configure the always_enabled to true or false for the specified trap id.
    Args:
        dut (SonicHost): The target device
        trap_id (str): The trap id (e.g. bgp)
        always_enabled (str): true or false
    """
    copp_trap_config_json = "/tmp/copp_{}.json".format(trap_id)
    cmd_copp_trap_always_enabled_config = """
cat << EOF >  %s
{
   "COPP_TRAP": {
       "%s": {
       "always_enabled": "%s"
       }
    }
}
EOF
""" % (copp_trap_config_json, trap_id, always_enabled)

    dut.shell(cmd_copp_trap_always_enabled_config)
    dut.command("sudo config load {} -y".format(copp_trap_config_json))


def get_config_db_json_obj(dut):
    """
    Get config_db content from dut
    Args:
        dut (SonicHost): The target device
    """
    config_db_json = dut.shell("sudo sonic-cfggen -d --print-data")["stdout"]
    return json.loads(config_db_json)


def remove_feature_entry(dut, feature_name):
    """
    Remove feature entry from dut
    Args:
        dut (SonicHost): The target device
        feature_name (str): feature name (e.g bgp)
    """
    dut.command('redis-cli -n 4 del "FEATURE|{}"'.format(feature_name))


def disable_feature_entry(dut, feature_name):
    """
    Disable feature entry on dut
    Args:
        dut (SonicHost): The target device
        feature_name (str): feature name (e.g bgp)
    """
    dut.command(' sudo config feature state {} disabled'.format(feature_name))


def enable_feature_entry(dut, feature_name):
    """
    Enabled feature entry dut
    Args:
        dut (SonicHost): The target device
        feature_name (str): feature name (e.g bgp)
    """
    dut.command(' sudo config feature state {} enabled'.format(feature_name))


def backup_config_db(dut):
    """
    Backup config db to /home/admin/
    Args:
        dut (SonicHost): The target device
    """
    dut.command("sudo cp {} {}".format(_CONFIG_DB, _TEMP_CONFIG_DB))


def restore_config_db(dut):
    """
    Restore config db
    Args:
        dut (SonicHost): The target device
    """
    dut.command("sudo cp {} {}".format(_TEMP_CONFIG_DB, _CONFIG_DB))
    dut.command("sudo rm -f {}".format(_TEMP_CONFIG_DB))
    config_reload(dut, safe_reload=True, check_intf_up_ports=True)


def uninstall_trap(dut, feature_name, trap_id):
    """
    Uninstall trap by disabling feature and set always_enable to false

    Args:
        dut (SonicHost): The target device
        feature_name (str): feature name corresponding to the trap
        trap_id (str): trap id
    """
    feature_list, _ = dut.get_feature_status()
    if feature_name in feature_list.keys():
        disable_feature_entry(dut, feature_name)

    configure_always_enabled_for_trap(dut, trap_id, "false")


def verify_always_enable_value(dut, trap_id, always_enable_value):
    """
    Verify the value of always_enable for the specified trap is expected one

    Args:
        dut (SonicHost): The target device
        trap_id (str): trap id
        always_enable_value (str): true or false
    """
    config_db_json = get_config_db_json_obj(dut)
    assert config_db_json["COPP_TRAP"][trap_id]["always_enabled"] == always_enable_value, \
        "The value of always_enable not match. The expected value is:{}, the actual value is :{}".format(
            always_enable_value, config_db_json["COPP_TRAP"][trap_id]["always_enabled"])


def install_trap(dut, feature_name):
    """
    Install trap by enabling feature status
    Args:
        dut (SonicHost): The target device
        feature_name (str): feature name
    """
    enable_feature_entry(dut, feature_name)


def get_vlan_ip(duthost, ip_version):
    """
    @Summary: Get an IP on the Vlan subnet
    @param duthost: Ansible host instance of the device
    @return: Return a vlan IP, e.g., "192.168.0.2"
    """

    mg_facts = duthost.minigraph_facts(
        host=duthost.hostname)['ansible_facts']
    mg_vlans = mg_facts['minigraph_vlans']

    if not mg_vlans:
        return None

    mg_vlan_intfs = mg_facts['minigraph_vlan_interfaces']

    if ip_version == "4":
        vlan_subnet = ipaddress.ip_network(mg_vlan_intfs[0]['subnet'])
    else:
        vlan_subnet = ipaddress.ip_network(mg_vlan_intfs[-1]['subnet'])

    ip_addr = str(vlan_subnet[2])
    return ip_addr


def get_lo_ipv4(duthost):

    loopback_ip = None
    mg_facts = duthost.minigraph_facts(
        host=duthost.hostname)['ansible_facts']

    for intf in mg_facts["minigraph_lo_interfaces"]:
        if ipaddress.ip_address(intf["addr"]).version == 4:
            loopback_ip = intf["addr"]
            break

    return loopback_ip


def get_copp_trap_capabilities(duthost):
    """
    Fetches supported trap IDs from COPP_TRAP_CAPABILITY_TABLE in STATE_DB and returns them as a list.
    Args:
        duthost (SonicHost): The target device.
    Returns:
        list: A list of supported trap IDs.
    """

    trap_ids = duthost.shell("sonic-db-cli STATE_DB HGET 'COPP_TRAP_CAPABILITY_TABLE|traps' trap_ids")['stdout']
    return trap_ids.split(",")


def parse_show_copp_configuration(duthost, namespace):
    """
    Parses the output of the `show copp configuration` command into a structured dictionary.
    Args:
        duthost (SonicHost): The target device.
    Returns:
        dict: A dictionary mapping trap IDs to their configuration details.
    """
    command = "show copp configuration"
    if namespace is not None:
        command = namespace.ns_arg + ' ' + command
    copp_config_output = duthost.shell(command)["stdout"]
    copp_config_lines = copp_config_output.splitlines()

    # Parse the command output into a structured format
    copp_config_data = {}
    for line in copp_config_lines[1:]:  # Skip the header line
        fields = line.split()
        if len(fields) >= 8:
            trap_id = fields[0]
            copp_config_data[trap_id] = {
                "trap_group": fields[1],
                "trap_action": fields[2],
                "cbs": fields[3],
                "cir": fields[4],
                "meter_type": fields[5],
                "mode": fields[6],
                "hw_status": fields[7]
            }

    return copp_config_data


def is_trap_installed(duthost, trap_id, namespace=None):
    """
    Checks if a specific trap is installed by parsing the output of `show copp configuration`.
    Args:
        dut (SonicHost): The target device
        trap_id: The trap ID to check.
    Returns:
        bool: True if the trap is installed, False otherwise.
    """

    output = parse_show_copp_configuration(duthost, namespace)
    assert trap_id in output, "Trap {} not found in the configuration".format(trap_id)
    assert "hw_status" in output[trap_id], f"hw_status not found for trap {trap_id}"

    return output[trap_id]["hw_status"] == "installed"


def is_trap_uninstalled(duthost, trap_id):
    """
    Checks if a specific trap is uninstalled by parsing the output of `show copp configuration`.
    Args:
        dut (SonicHost): The target device
        trap_id: The trap ID to check.
    Returns:
        bool: True if the trap is uninstalled, False otherwise.
    """
    return not is_trap_installed(duthost, trap_id)


def get_trap_hw_status(duthost, namespace):
    """
    Retrieves the hw_status for traps from the STATE_DB.
    Args:
        dut (SonicHost): The target device
    Returns:
        dict: A dictionary mapping trap IDs to their hw_status.
    """
    if namespace is None:
        state_db_cmd = "sonic-db-cli STATE_DB KEYS 'COPP_TRAP_TABLE|*'"
        trap_data_cmd = "sonic-db-cli STATE_DB HGETALL "
    else:
        state_db_cmd = "sonic-db-cli -n {} STATE_DB KEYS 'COPP_TRAP_TABLE|*'".format(namespace.namespace)
        trap_data_cmd = "sonic-db-cli -n {} STATE_DB HGETALL ".format(namespace.namespace)
    state_db_data = duthost.shell(state_db_cmd)["stdout"]
    state_db_data = state_db_data.splitlines()
    hw_status = {}

    for key in state_db_data:
        trap_id = key.split("|")[-1]
        trap_data = duthost.shell(trap_data_cmd + f"'{key}'")["stdout"]
        trap_data_dict = ast.literal_eval(trap_data)
        hw_status[trap_id] = trap_data_dict.get("hw_status", "not-installed")

    return hw_status


def get_random_copp_trap_config(duthost):
    """
    Retrieves a random CoPP trap config from /etc/sonic/copp_cfg.json on the DUT.
    Returns the trap ID, its group, and related config details from COPP_TRAP and COPP_GROUP sections
    Args:
        duthost (SonicHost): The target device.
    Returns:
        tuple: A tuple containing the following elements:
            - str: The first trap ID associated with the selected trap.
            - str: The trap group associated with the selected trap.
            - dict: The configuration details of the selected trap group from the `COPP_GROUP` section.
    """

    copp_cfg = json.loads(duthost.shell("cat /etc/sonic/copp_cfg.json")["stdout"])

    # Get all traps from COPP_TRAP
    copp_trap_cfg = copp_cfg.get("COPP_TRAP", {})
    traps = list(copp_trap_cfg.keys())
    assert traps, "No traps found in copp_cfg.json"

    # Randomly select one trap
    selected_trap = random.choice(traps)
    trap_data = copp_cfg["COPP_TRAP"][selected_trap]
    trap_ids = trap_data.get("trap_ids", "").split(",")
    trap_group = trap_data.get("trap_group", "")
    return trap_ids[0], trap_group, copp_cfg["COPP_GROUP"][trap_group]


def get_feature_name_from_trap_id(duthost, trap_id):
    """
    Get the feature name corresponding to the given trap ID.
    Args:
        duthost (SonicHost): The target device.
        trap_id (str): The trap ID to look up.
    Returns:
        bool: True if the trap ID is always enabled, False otherwise.
        str: The feature name associated with the trap ID.
    """

    copp_cfg = json.loads(duthost.shell("cat /etc/sonic/copp_cfg.json")["stdout"])
    copp_trap_cfg = copp_cfg.get("COPP_TRAP", {})

    for feature_name, feature_data in copp_trap_cfg.items():
        trap_ids = feature_data.get("trap_ids", "").split(",")
        if trap_id in trap_ids:
            always_enabled = feature_data.get("always_enabled", "false")
            return always_enabled.lower() == "true", feature_name if always_enabled.lower() == "true" else feature_name

    return False, None
