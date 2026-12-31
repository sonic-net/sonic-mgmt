"""A Kubernetes master on the test server, which DUTs can join."""
import logging
import pytest
import time

from contextlib import ExitStack, contextmanager
from datetime import datetime
from tests.common.helpers.assertions import pytest_assert

logger = logging.getLogger(__name__)

MINIKUBE_VERSION = "v1.34.0"
MINIKUBE_PATH = "/usr/local/bin/minikube"
MINIKUBE_VIP = "control-plane.minikube.internal"
MINIKUBE_DEFAULT_IP = "192.168.49.2"
NO_PROXY = f"NO_PROXY={MINIKUBE_DEFAULT_IP}"
MINIKUBE_SETUP_MAX_SECOND = 600
MINIKUBE_DOWNLOAD_TIMEOUT_SECOND = 360
MINIKUBE_SETUP_CHECK_INTERVAL = 10
KUBERNETES_VERSION = "v1.22.2"
KUBELET_CONFIGMAP = "kubelet-config-1.22"
KUBELET_DEFAULT_CONFIG = "/etc/default/kubelet"
KUBELET_DEFAULT_CONFIG_BAK = f"{KUBELET_DEFAULT_CONFIG}.bak"
VMHOST_PARAM_DEFAULT = None
DUT_CERT_DIR = "/etc/sonic/credentials"
DUT_CERT_BAK = f"{DUT_CERT_DIR}.bak"
DUT_HOSTS_FILE = "/etc/hosts"
BRIDGE_NF_SYSCTLS = (
    "net.bridge.bridge-nf-call-arptables",
    "net.bridge.bridge-nf-call-iptables",
    "net.bridge.bridge-nf-call-ip6tables",
)


def check_dut_k8s_version_supported(duthost):
    logger.info("Check if the k8s version is supported")
    k8s_version = duthost.shell("kubeadm version -o short")["stdout"]
    if k8s_version != KUBERNETES_VERSION:
        log_msg = f"Need to update this kubesonic test plan, sonic k8s version is upgraded to {k8s_version}"
        pytest.skip(log_msg)
    logger.info(f"K8s version {k8s_version} is supported")


def download_minikube(vmhost, creds):
    logger.info("Start to download minikube")
    minikube_url = f"https://github.com/kubernetes/minikube/releases/download/{MINIKUBE_VERSION}/minikube-linux-amd64"
    tmp_location = "/tmp/minikube-linux-amd64"
    http_proxy = creds.get("proxy_env", {}).get("http_proxy", "")
    proxy_param = f"-x '{http_proxy}'" if http_proxy != "" else ""
    time_out_param = f"--max-time {MINIKUBE_DOWNLOAD_TIMEOUT_SECOND}"
    vmhost.shell(f"curl -L {minikube_url} -o {tmp_location} {proxy_param} {time_out_param}")
    vmhost.shell(f"install {tmp_location} {MINIKUBE_PATH} && rm -f {tmp_location}")
    logger.info("Minikube is downloaded")


def remove_minikube(vmhost):
    logger.info("Start to remove minikube")
    vmhost.shell(f"rm -f {MINIKUBE_PATH}")
    logger.info("Minikube is removed")


def get_bridge_nf_sysctls(vmhost):
    """Snapshot effective pre-minikube bridge netfilter sysctl values.

    If br_netfilter is not yet loaded, /proc/sys/net/bridge/bridge-nf-call-*
    does not exist and bridged frames bypass netfilter (effective value "0").
    """
    values = {}
    for key in BRIDGE_NF_SYSCTLS:
        res = vmhost.shell(f"sysctl -n {key}", module_ignore_errors=True)
        val = res.get("stdout", "").strip() if res.get("rc") == 0 else ""
        values[key] = val if val in ("0", "1") else "0"
    return values


def restore_bridge_nf_sysctls(vmhost, bridge_nf_values):
    """Restore bridge netfilter sysctls if minikube loaded or flipped br_netfilter.

    Starting minikube can dynamically load br_netfilter, which initializes
    net.bridge.bridge-nf-call-* to 1 even when /etc/sysctl.conf sets them to 0.
    On VM hosts where Docker sets ip6tables FORWARD policy to DROP,
    bridge-nf-call-ip6tables=1 drops bridged IPv6 BGP/NDP traffic across all
    testbeds sharing the host.
    """
    updates = []
    for key, val in bridge_nf_values.items():
        res = vmhost.shell(f"sysctl -n {key}", module_ignore_errors=True)
        if res.get("rc") == 0 and res.get("stdout", "").strip() != val:
            updates.append(f"{key}={val}")
    if updates:
        logger.info(f"Restoring vmhost bridge netfilter sysctls: {' '.join(updates)}")
        vmhost.shell(f"sysctl -w {' '.join(updates)}")


def setup_k8s_master(vmhost, creds):
    logger.info("Start to setup k8s master on vmhost")
    bridge_nf_before = get_bridge_nf_sysctls(vmhost)
    http_proxy = creds.get("proxy_env", {}).get("http_proxy", "")
    https_proxy = creds.get("proxy_env", {}).get("https_proxy", "")
    http_proxy_param = f"http_proxy={http_proxy}" if http_proxy else ""
    https_proxy_param = f"https_proxy={https_proxy}" if https_proxy else ""
    k8s_master_setup_cmd = f'''
        {http_proxy_param} {https_proxy_param} \
        minikube start \
        --listen-address=0.0.0.0 \
        --apiserver-port=6443 \
        --ports=6443:6443 \
        --extra-config=kubeadm.skip-phases=addon/kube-proxy,addon/coredns \
        --install-addons=false \
        --kubernetes-version={KUBERNETES_VERSION} \
        --apiserver-ips={vmhost.mgmt_ip} \
        --force \
    '''
    setup_failed = False
    try:
        vmhost.shell(k8s_master_setup_cmd)
    except Exception:
        setup_failed = True
        raise
    finally:
        try:
            restore_bridge_nf_sysctls(vmhost, bridge_nf_before)
        except Exception:
            if setup_failed:
                logger.exception("Failed to restore vmhost bridge netfilter sysctls after minikube start error")
            else:
                raise
    logger.info("K8s master setup is done")


def remove_k8s_master(vmhost):
    logger.info("Start to remove k8s master on vmhost")
    # The program is missing if its download failed.
    vmhost.shell(f"[ ! -x {MINIKUBE_PATH} ] || minikube delete --all --purge")
    vmhost.shell("rm -f /tmp/juju-mk*")
    vmhost.shell("rm -f /tmp/minikube*")
    logger.info("K8s master is removed")


# Minikube's default pki ca path is /var/lib/minikube/certs/ca.crt
# But DUT's default pki ca path is /etc/kubernetes/pki/ca.crt, so need update
def update_kubelet_config(vmhost, creds):
    logger.info("Start to update kubelet config")
    http_proxy = creds.get("proxy_env", {}).get("http_proxy", "")
    https_proxy = creds.get("proxy_env", {}).get("https_proxy", "")
    http_proxy_param = f"http_proxy={http_proxy}" if http_proxy else ""
    https_proxy_param = f"https_proxy={https_proxy}" if https_proxy else ""
    proxy_param = f"{http_proxy_param} {https_proxy_param} {NO_PROXY}"
    tmp_kubelet_config = "/tmp/kubelet-config.yaml"
    get_kubelet_config_cmd = f"{proxy_param} minikube kubectl -- get cm {KUBELET_CONFIGMAP} -n kube-system -o yaml"
    vmhost.shell(f"{get_kubelet_config_cmd} > {tmp_kubelet_config}")
    vmhost.shell(f"sed 's|/var/lib/minikube/certs/ca.crt|/etc/kubernetes/pki/ca.crt|' -i {tmp_kubelet_config}")
    vmhost.shell(f"{NO_PROXY} minikube kubectl -- apply -f {tmp_kubelet_config}")
    vmhost.shell(f"rm -f {tmp_kubelet_config}")
    logger.info("Kubelet config is updated")


# Minikube kubectl needs to update the kernel param
def update_vmhost_param(vmhost):
    logger.info("Start to update vmhost param")
    global VMHOST_PARAM_DEFAULT
    param_default_value = vmhost.shell("sysctl fs.protected_regular", module_ignore_errors=True)["stdout"]
    if param_default_value:
        VMHOST_PARAM_DEFAULT = param_default_value.replace(" ", "")
    vmhost.shell("sysctl fs.protected_regular=0")
    logger.info("Vmhost param are updated")


def restore_vmhost_param(vmhost):
    logger.info("Start to restore vmhost param")
    if VMHOST_PARAM_DEFAULT:
        vmhost.shell(f"sysctl {VMHOST_PARAM_DEFAULT}")
    logger.info("VMhost param are restored")


def check_k8s_state_db(duthost):
    logger.info("Start to check k8s state db")
    get_update_time_cmd = "sonic-db-cli STATE_DB hget 'KUBERNETES_MASTER|SERVER' update_time"
    update_time = duthost.shell(f"{get_update_time_cmd}", module_ignore_errors=True)["stdout"]
    ctrmgrd_status = duthost.shell("systemctl status ctrmgrd", module_ignore_errors=True)["stdout"]
    logger.info(f"Ctrmgrd status: {ctrmgrd_status}")
    if not update_time:
        duthost.shell("sonic-db-cli STATE_DB hset 'KUBERNETES_MASTER|SERVER' update_time '2024-12-24 01:01:01'")
        duthost.shell("systemctl restart ctrmgrd")
        logger.info("Ctrmgrd service is restarted")
    logger.info("Checking k8s state db is done")


def prepare_cert(duthost, vmhost):
    logger.info("Start to prepare cert for duthost join")
    # If the DUT has no certificates, the backup is an empty directory. Keep the backup of an interrupted run.
    duthost.shell(f"[ -d {DUT_CERT_BAK} ] || (mkdir -p {DUT_CERT_DIR} && mv {DUT_CERT_DIR} {DUT_CERT_BAK})")
    duthost.shell(f"mkdir -p {DUT_CERT_DIR}")
    for suffix in ("crt", "key"):
        # Keep the private key out of the logs.
        content = vmhost.shell(f"docker exec minikube cat /var/lib/minikube/certs/apiserver.{suffix}", verbose=False)
        duthost.copy(content=content["stdout"], dest=f"{DUT_CERT_DIR}/restapiserver.{suffix}", mode="0600",
                     verbose=False)
    logger.info("Cert is ready")


def restore_cert(duthost):
    logger.info("Start to restore the cert")
    duthost.shell(f"if [ -d {DUT_CERT_BAK} ]; then rm -rf {DUT_CERT_DIR} && mv {DUT_CERT_BAK} {DUT_CERT_DIR} && "
                  f"rmdir --ignore-fail-on-non-empty {DUT_CERT_DIR}; fi")
    logger.info("Cert is restored")


def get_minikube_vip_dns_item(vmhost):
    return f"{vmhost.mgmt_ip} {MINIKUBE_VIP}"


def prepare_minikube_vip_dns(duthost, vmhost):
    logger.info("Start to prepare dns for minikube vip")
    vip_dns_item = get_minikube_vip_dns_item(vmhost)
    duthost.shell(f"grep '{vip_dns_item}' {DUT_HOSTS_FILE} || echo '{vip_dns_item}' |sudo tee -a {DUT_HOSTS_FILE}")
    logger.info("Minikube vip dns is ready")


def remove_minikube_vip_dns(duthost, vmhost):
    logger.info("Start to remove minikube vip dns")
    vip_dns_item = get_minikube_vip_dns_item(vmhost)
    duthost.shell(f"sudo sed -i '/^{vip_dns_item}$/d' {DUT_HOSTS_FILE}")
    logger.info("Minikube vip dns is removed")


def remove_node_ip_param(duthost):
    """Pin kubelet's node IP to the DUT's IPv4 management IP.

    The kubelet default config ships '--node-ip=::' (auto-detect, prefer IPv6). The minikube control
    plane created by this test is IPv4-only (see setup_k8s_master: --listen-address=0.0.0.0, IPv4
    apiserver IPs/hosts and 'config kube server ip', MINIKUBE_DEFAULT_IP=192.168.49.2). When the DUT
    eth0 has a usable global IPv6, kubelet registers an IPv6 InternalIP that the IPv4 master cannot
    reach, so the join times out. To stay consistent with the IPv4-only master, force the node IP to
    the DUT IPv4 management address for every SKU.

    Creates a backup of the original file once (if not already present) so it can be restored.
    """
    logger.info("Forcing kubelet '--node-ip' to the DUT IPv4 management IP to match the IPv4-only minikube master")
    duthost.shell(f"[ -e {KUBELET_DEFAULT_CONFIG_BAK} ] || "
                  f"sudo cp {KUBELET_DEFAULT_CONFIG} {KUBELET_DEFAULT_CONFIG_BAK}", module_ignore_errors=True)
    duthost.shell(f"sudo sed -i 's/--node-ip=::/--node-ip={duthost.mgmt_ip}/g' {KUBELET_DEFAULT_CONFIG}")
    duthost.shell("sudo systemctl daemon-reload")
    logger.info("Kubelet config '--node-ip' pinned to IPv4")


def restore_node_ip_param(duthost):
    """Restore kubelet config from backup if one was taken."""
    logger.info("Restoring kubelet config to original state if backup exists")
    restore_cmd = (
        f"if [ -f {KUBELET_DEFAULT_CONFIG_BAK} ]; then "
        f"sudo mv {KUBELET_DEFAULT_CONFIG_BAK} {KUBELET_DEFAULT_CONFIG}; "
        f"fi"
    )
    duthost.shell(restore_cmd)
    duthost.shell("sudo systemctl daemon-reload")
    logger.info("Kubelet config node ip param restore completed")


def check_minikube_ready(vmhost):
    logger.info("Check if minikube is ready")
    get_minikube_node_cmd = f"{NO_PROXY} minikube kubectl -- get node minikube --no-headers"
    minikube_status = vmhost.shell(get_minikube_node_cmd, module_ignore_errors=True)
    status_stdout = minikube_status["stdout"]
    status_stdout_list = status_stdout.split()
    if status_stdout != "" and len(status_stdout_list) == 5 and status_stdout_list[1] == "Ready":
        logger.info("Minikube master is ready")
        return True
    else:
        logger.info("Minikube master is not ready")
        return False


def mark_minikube_started(vmhost):
    logger.info("Mark minikube as started")
    vmhost.shell("mkdir -p /run/minikube && touch /run/minikube/started")
    logger.info("Minikube is marked as started")


def mark_minikube_completed(vmhost):
    logger.info("Mark minikube as completed")
    vmhost.shell("rm -f /run/minikube/started")
    logger.info("Minikube is marked as completed")


def check_minikube_setup_started(vmhost):
    logger.info("Check if minikube setup is started")
    # Check the file creation time
    minikube_setup_started = vmhost.shell("stat -c %z /run/minikube/started", module_ignore_errors=True)
    if minikube_setup_started["stdout"] == "":
        logger.info("Minikube setup is not started")
        return False, None
    else:
        time_format = '%Y-%m-%d %H:%M:%S'
        creation_time = datetime.strptime(minikube_setup_started["stdout"].strip().split('.')[0], time_format)
        logger.info(f"Minikube setup is started, creation time is {creation_time}")
        return True, creation_time


def clean_up_and_setup_minikube(vmhost, creds):
    # Mark the minikube as started
    mark_minikube_started(vmhost)
    # Clean up the previous minikube
    remove_minikube(vmhost)
    # Download minikube
    download_minikube(vmhost, creds)
    # Clean up the setup env
    remove_k8s_master(vmhost)
    # Setup k8s master
    setup_k8s_master(vmhost, creds)
    # Mark the minikube as completed
    mark_minikube_completed(vmhost)


def clean_configdb_k8s_table(duthost):
    logger.info("Start to clean k8s table in configdb")
    duthost.shell("sonic-db-cli CONFIG_DB DEL 'KUBERNETES_MASTER|SERVER'")
    logger.info("K8s table in configdb is cleaned")


def disable_k8s_join(duthost):
    # Disable ctrmgrd k8s retry loop after a failed join. Without this,
    # ctrmgrd retries indefinitely in the background and emits ERR log lines
    # into subsequent tests' LogAnalyzer windows, causing false failures
    # (e.g., test_snmp_queues sees match:2, expected:0 in teardown).
    # This is idempotent: calling 'disable on' when already disjoined is a no-op.
    duthost.shell("sudo config kube server disable on", module_ignore_errors=True)
    time.sleep(5)


@contextmanager
def minikube_for_dut(duthost, vmhost, creds):
    """Start the master if necessary, and prepare the DUT to join it. Afterwards, restore the DUT and the server."""
    check_dut_k8s_version_supported(duthost)
    logger.info("Start to setup test environment")

    # Get duthost asic type
    asic_type = duthost.facts["asic_type"]
    logger.info(f"DUT ASIC type is {asic_type}")

    # The undo of each step is registered before the step. All of them run in the reverse order, even if one of them or
    # the preparation fails.
    with ExitStack() as cleanup:
        # Capture initial iptables. /tmp does not survive a reboot of the DUT. Without "-t", tables that are not in
        # use yet would be missing, and the rules that Kubernetes adds to them would stay.
        for tool in ("iptables", "ip6tables"):
            rules = f"/var/tmp/{tool}_rules_before"
            duthost.shell(f"for table in raw mangle nat filter; do sudo {tool}-save -t $table; done > {rules}")
            cleanup.callback(duthost.shell, f"sudo {tool}-restore < {rules} && rm -f {rules}")

        if asic_type == "vs":
            cleanup.callback(remove_minikube, vmhost)
            cleanup.callback(remove_k8s_master, vmhost)
            cleanup.callback(restore_vmhost_param, vmhost)
            clean_up_and_setup_minikube(vmhost, creds)
        else:
            while not check_minikube_ready(vmhost):
                setup_started, creation_time = check_minikube_setup_started(vmhost)
                if not setup_started:
                    clean_up_and_setup_minikube(vmhost, creds)
                    break
                else:
                    # Generally, the setup process should be completed within 2 minutes
                    time_now = datetime.now()
                    logger.info(f"Current time is {time_now}")
                    time_diff = time_now - creation_time
                    time_diff_seconds = time_diff.total_seconds()
                    logger.info(f"Minikube setup has started for {time_diff_seconds} seconds")
                    if time_diff_seconds > MINIKUBE_SETUP_MAX_SECOND:
                        logger.info("Minikube setup timeout, need to re-setup")
                        clean_up_and_setup_minikube(vmhost, creds)
                        break
                    else:
                        logger.info(f"Minikube setup is progress, wait for {MINIKUBE_SETUP_CHECK_INTERVAL} seconds")
                        time.sleep(MINIKUBE_SETUP_CHECK_INTERVAL)

        # Update vmhost param
        update_vmhost_param(vmhost)

        # Update kubelet config
        update_kubelet_config(vmhost, creds)

        # Check k8s state db
        check_k8s_state_db(duthost)

        # Prepare certs for duthost join
        cleanup.callback(restore_cert, duthost)
        prepare_cert(duthost, vmhost)

        # Prepare dns for minikube vip
        cleanup.callback(remove_minikube_vip_dns, duthost, vmhost)
        prepare_minikube_vip_dns(duthost, vmhost)

        # Remove node-ip param if the sku is needed
        cleanup.callback(restore_node_ip_param, duthost)
        remove_node_ip_param(duthost)

        # The DUT joins later
        cleanup.callback(clean_configdb_k8s_table, duthost)
        cleanup.callback(disable_k8s_join, duthost)

        yield


def get_k8s_node_name(duthost):
    # SONiC joins with its configured hostname, which can differ from the name in the inventory. Kubelet registers node
    # names in lowercase per RFC-1123, regardless of the DUT's actual hostname case.
    hostname = duthost.command("sonic-db-cli CONFIG_DB HGET DEVICE_METADATA|localhost hostname")["stdout"]
    return hostname.strip().lower()


def trigger_join_and_check(duthost, vmhost):
    logger.info("Start to join duthost to k8s cluster and check the status")
    k8s_node_name = get_k8s_node_name(duthost)
    duthost.shell(f"sudo config kube server ip {vmhost.mgmt_ip}")
    duthost.shell("sudo config kube server disable off")
    for _ in range(12):
        time.sleep(10)
        nodes = vmhost.shell(f"{NO_PROXY} minikube kubectl -- get nodes {k8s_node_name}", module_ignore_errors=True)
        if k8s_node_name in nodes["stdout"] and "NotReady" not in nodes["stdout"]:
            logger.info("Duthost is successfully joined to k8s cluster")
            return
    pytest_assert(False, "Failed to join duthost to k8s cluster")


def trigger_disjoin_and_check(duthost, vmhost):
    logger.info("Start to disjoin duthost from k8s cluster and check the status")
    k8s_node_name = get_k8s_node_name(duthost)
    duthost.shell("sudo config kube server disable on")
    time.sleep(20)
    nodes = vmhost.shell(f"{NO_PROXY} minikube kubectl -- get nodes {k8s_node_name}", module_ignore_errors=True)
    pytest_assert(k8s_node_name not in nodes["stdout"], "Failed to disjoin duthost from k8s cluster")
    pytest_assert("Error from server (NotFound)" in nodes["stderr"], "Failed to disjoin duthost from k8s cluster")
    logger.info(f"Successfully disjoined duthost {duthost.hostname} from k8s cluster")
