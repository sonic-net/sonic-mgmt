import logging
import pytest

from tests.common.helpers.assertions import pytest_assert
from tests.common.helpers.minikube_utils import NO_PROXY, minikube_for_dut, trigger_disjoin_and_check, \
    trigger_join_and_check
from tests.common.utilities import get_image_type
from tests.common.utilities import wait_until

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.topology('any'),
    pytest.mark.disable_loganalyzer
]

DAEMONSET_NODE_LABEL = "deployDaemonset"
DAEMONSET_POD_LABEL = "test-ds-pod"
DAEMONSET_CONTAINER_NAME = "mock-ds-container"
DAEMONSET_POD_TIMEOUT_SECOND = 120
DAEMONSET_POD_CHECK_INTERVAL = 5
DUT_PAUSE_IMAGE = "k8s.gcr.io/pause:3.5"


def check_image_type_supported(duthost):
    logger.info("Check if the image type is supported")
    image_type = get_image_type(duthost)
    if image_type == "public":
        pytest.skip("Kubesonic test cases are not supported on public image")
    logger.info(f"Image type {image_type} is supported")


def deploy_test_daemonset(vmhost):
    logger.info("Start to deploy daemonset and check the status")
    daemonset_yaml = "/tmp/daemonset.yaml"
    daemonset_content = f'''
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: test-daemonset
spec:
  selector:
    matchLabels:
      group: {DAEMONSET_POD_LABEL}
  template:
    metadata:
      labels:
        group: {DAEMONSET_POD_LABEL}
    spec:
      nodeSelector:
        {DAEMONSET_NODE_LABEL}: "true"
      hostNetwork: true
      containers:
      - image: {DUT_PAUSE_IMAGE}
        imagePullPolicy: Never
        name: {DAEMONSET_CONTAINER_NAME}
    '''

    vmhost.shell(f"echo -n '{daemonset_content}' > {daemonset_yaml}")
    vmhost.shell(f"{NO_PROXY} minikube kubectl -- apply -f {daemonset_yaml}")
    logger.info("Daemonset is deployed")


@pytest.fixture()
def setup_and_teardown(duthost, vmhost, creds):
    check_image_type_supported(duthost)
    with minikube_for_dut(duthost, vmhost, creds):
        deploy_test_daemonset(vmhost)
        yield


def _get_daemonset_pod_status(duthost, vmhost):
    # Kubelet registers node names in lowercase per RFC-1123, regardless of the DUT's actual hostname case.
    k8s_node_name = duthost.hostname.lower()
    return vmhost.shell(
        f"{NO_PROXY} minikube kubectl -- get pods -l group={DAEMONSET_POD_LABEL} "
        f"--field-selector spec.nodeName={k8s_node_name}",
        module_ignore_errors=True)


def _is_daemonset_pod_running(duthost, vmhost):
    status = _get_daemonset_pod_status(duthost, vmhost)
    return "1/1" in status["stdout"] and "Running" in status["stdout"]


def _is_daemonset_container_present(duthost):
    result = duthost.shell(f"docker ps | grep {DAEMONSET_CONTAINER_NAME}", module_ignore_errors=True)
    return result["stdout"].strip() != ""


def _is_daemonset_pod_deleted(duthost, vmhost):
    status = _get_daemonset_pod_status(duthost, vmhost)
    return "No resources found" in status["stderr"]


def _is_daemonset_container_absent(duthost):
    result = duthost.shell(f"docker ps | grep {DAEMONSET_CONTAINER_NAME}", module_ignore_errors=True)
    return result["stdout"].strip() == ""


def deploy_daemonset_pod_and_check(duthost, vmhost):
    logger.info("Start to label node and check if the daemonset pod is deployed")
    # Kubelet registers node names in lowercase per RFC-1123, regardless of the DUT's actual hostname case.
    k8s_node_name = duthost.hostname.lower()
    vmhost.shell(f"{NO_PROXY} minikube kubectl -- label node {k8s_node_name} {DAEMONSET_NODE_LABEL}=true")
    pytest_assert(
        wait_until(DAEMONSET_POD_TIMEOUT_SECOND, DAEMONSET_POD_CHECK_INTERVAL, 0,
                   _is_daemonset_pod_running, duthost, vmhost),
        "Failed to find daemonset pod from k8s")
    pytest_assert(
        wait_until(DAEMONSET_POD_TIMEOUT_SECOND, DAEMONSET_POD_CHECK_INTERVAL, 0,
                   _is_daemonset_container_present, duthost),
        "Failed to find daemonset pod from duthost")
    logger.info("Successfully deployed daemonset pod")


def delete_daemonset_pod_and_check(duthost, vmhost):
    logger.info("Start to unlabel node and check if the daemonset pod is deleted")
    # Kubelet registers node names in lowercase per RFC-1123, regardless of the DUT's actual hostname case.
    k8s_node_name = duthost.hostname.lower()
    vmhost.shell(f"{NO_PROXY} minikube kubectl -- label node {k8s_node_name} {DAEMONSET_NODE_LABEL}-")
    pytest_assert(
        wait_until(DAEMONSET_POD_TIMEOUT_SECOND, DAEMONSET_POD_CHECK_INTERVAL, 0,
                   _is_daemonset_pod_deleted, duthost, vmhost),
        "Failed to delete daemonset")
    pytest_assert(
        wait_until(DAEMONSET_POD_TIMEOUT_SECOND, DAEMONSET_POD_CHECK_INTERVAL, 0,
                   _is_daemonset_container_absent, duthost),
        "Failed to delete daemonset pod")
    logger.info("Successfully deleted daemonset pod")


def test_kubesonic_join_and_disjoin(setup_and_teardown, duthost, vmhost):
    trigger_join_and_check(duthost, vmhost)
    deploy_daemonset_pod_and_check(duthost, vmhost)
    delete_daemonset_pod_and_check(duthost, vmhost)
    trigger_disjoin_and_check(duthost, vmhost)
