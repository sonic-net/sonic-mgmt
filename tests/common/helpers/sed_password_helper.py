import logging
import random
import shlex
import string

import pytest

from tests.common.helpers.assertions import pytest_assert

logger = logging.getLogger(__name__)

REDACTED = '<redacted>'
SED_CONFIG_PATH = '/etc/sonic/sed_config.conf'
SED_RECOVERY_SERVICE = 'sed-pw-tpm-recovery.service'
CLI_TIMEOUT = 120

# Exit codes of the DUT-side default password check
DEFAULT_PASS_CHECK_ERRORS = {
    11: "the default SED password cannot be read",
    12: "the primary TPM bank does not hold the default SED password",
    13: "the secondary TPM bank does not hold the default SED password",
    14: "the default SED password does not unlock the disk",
}

CHANGE_PASS_SCRIPT = """
import sys
import pexpect

password = {password!r}
child = pexpect.spawn("config sed change-password", encoding="utf-8", timeout={timeout})
try:
    for prompt in ("New SED password", "Repeat for confirmation"):
        child.expect(prompt)
        child.sendline(password)
    child.expect(pexpect.EOF)
except (pexpect.EOF, pexpect.TIMEOUT):
    print(child.before)
    sys.exit(2)
print(child.before)
"""


def redact(text, *secrets):
    """Return text with every non-empty secret replaced, so it is safe to log or put in an assertion message."""
    text = text or ""
    for secret in secrets:
        if secret:
            text = text.replace(secret, REDACTED)
    return text


def run_as_root(duthost, script):
    """
    Run a bash script as root in a single DUT-side command.
    Command substitutions in the script are expanded inside the root shell, so their values do not reach the
    sudo command line. The output is not logged.
    """
    return duthost.shell(f"sudo bash -c {shlex.quote(script)}", module_ignore_errors=True, verbose=False)


SED_MGMT_PROBE = (
    "from sonic_platform import platform\n"
    "sed_mgmt = platform.Platform().get_chassis().get_sed_mgmt()\n"
    "print('none' if sed_mgmt is None else 'present')\n"
)


def get_sed_mgmt_support(duthost):
    """
    Probe the platform API the same way `config sed` does.

    Returns 'none' when chassis.get_sed_mgmt() is None (the CLI prints
    "Error: SED management not supported on this platform"), 'present' when it returns an object,
    or 'unavailable' when the chassis cannot be built (the CLI fails before it checks SED support).
    """
    result = duthost.shell(f"sudo python3 -c {shlex.quote(SED_MGMT_PROBE)}", module_ignore_errors=True)
    lines = (result.get('stdout') or '').strip().splitlines()
    if result['rc'] != 0 or not lines or lines[-1] not in ('none', 'present'):
        return 'unavailable'
    return lines[-1]


def snapshot_sed_platform_state(duthost):
    """
    Capture SED config and TPM persistent handles so a CLI call can be checked for side effects.
    Does not unseal any password.
    """
    cfg = duthost.shell(f"cat {SED_CONFIG_PATH}", module_ignore_errors=True)
    tpm = duthost.shell("tpm2_getcap handles-persistent", module_ignore_errors=True)
    return (
        cfg.get('rc'),
        cfg.get('stdout') or '',
        tpm.get('rc'),
        tpm.get('stdout') or '',
    )


class SED_Change_Password_General:
    """
    Base class for vendor-specific SED password change implementations.

    SED passwords, including the persistent default one, must never reach logs, assertion messages or Allure
    steps: every shell call that carries or returns a password uses verbose=False, and the default password
    is only handled by DUT-side scripts.
    """

    def __init__(self):
        self._sed_config = None
        self._pass_len_limits = None

    def get_sed_config(self, duthost):
        """
        Return the key=value pairs of /etc/sonic/sed_config.conf, the file the platform scripts read the TPM banks from.
        """
        if self._sed_config is None:
            result = duthost.shell(f"cat {SED_CONFIG_PATH}", module_ignore_errors=True)
            pytest_assert(result['rc'] == 0, f"Failed to read {SED_CONFIG_PATH}: {result['stderr']}")
            config = {}
            for line in result['stdout_lines']:
                key, sep, value = line.strip().partition('=')
                if sep:
                    config[key] = value.strip()
            for key in ('tpm_bank_a', 'tpm_bank_b'):
                pytest_assert(config.get(key), f"{key} is missing in {SED_CONFIG_PATH}")
            self._sed_config = config
        return self._sed_config

    def get_disk_name(self, duthost):
        """
        Return the first OPAL 2 disk from sedutil-cli --scan.

        The product SED helper only accepts OPAL 2. Taking the first /dev/
        path can pick a USB stick listed ahead of the NVMe drive.
        """
        result = duthost.shell("sudo sedutil-cli --scan", module_ignore_errors=True)
        pytest_assert(result['rc'] == 0, f"Failed to scan for SED disks: {result['stderr']}")

        for line in result['stdout'].splitlines():
            parts = line.split()
            if len(parts) < 2 or not parts[0].startswith("/dev/"):
                continue
            if parts[1] != "2":
                continue
            return parts[0]

        pytest_assert(False, "Cannot find OPAL 2 SED-enabled disk device")

    def verify_sed_pass_works(self, duthost, password):
        """
        Verify that the given SED password works by listing locking ranges.
        Returns True if password works, False otherwise.
        """
        disk_name = self.get_disk_name(duthost)

        logger.info(f"Verifying SED password works on disk {disk_name}")
        cmd = f"sudo sedutil-cli --listLockingRanges '{password}' '{disk_name}'"
        result = duthost.shell(cmd, module_ignore_errors=True, verbose=False)

        if result['rc'] == 0:
            logger.info("SED password verification successful")
            return True

        logger.warning(f"SED password verification failed: {redact(result['stderr'], password)}")
        return False

    def set_disk_sed_password(self, duthost, old_pass, new_pass):
        """
        Set the disk Admin1 password with sedutil-cli, without going through the SONiC CLI.
        Used to reproduce the TPM/disk split that a password change interrupted after the
        first bank write (and optionally after the disk write) would leave.
        """
        disk_name = self.get_disk_name(duthost)
        script = (
            f"sedutil-cli --setadmin1pwd {shlex.quote(old_pass)} "
            f"{shlex.quote(new_pass)} {shlex.quote(disk_name)}"
        )
        result = run_as_root(duthost, script)
        pytest_assert(
            result['rc'] == 0,
            f"Failed to set the disk SED password on {disk_name}: "
            f"{redact(result.get('stderr'), old_pass, new_pass)}"
        )

    def change_sed_pass_via_cli(self, duthost, new_pass, expect_success=True):
        """
        Change the SED password using the SONiC CLI command.

        Args:
            duthost: DUT host object
            new_pass: The new SED password to set
        """
        logger.info(f"Changing SED password to a {len(new_pass)}-character password")
        script = CHANGE_PASS_SCRIPT.format(password=new_pass, timeout=CLI_TIMEOUT)
        result = duthost.shell(f"sudo python3 -c {shlex.quote(script)}", module_ignore_errors=True, verbose=False)
        output = ((result.get("stdout") or "") + (result.get("stderr") or "")).lower()
        success = result.get("rc") == 0 and "error" not in output
        if expect_success:
            pytest_assert(success, f"Failed to change SED password: {redact(result.get('stdout'), new_pass)}")

        return success

    def reset_sed_pass_via_cli(self, duthost):
        """
        Reset the SED password to default using the SONiC CLI command.
        """
        logger.info("Resetting SED password to default")
        result = duthost.shell("sudo config sed reset-password & wait", module_ignore_errors=True)
        pytest_assert('error' not in result['stdout'].lower(), f"Failed to reset SED password: {result['stdout']}")

        self.verify_default_pass(duthost)

    def generate_pass_with_len(self, min_len, max_len, exclude_passwords=None):
        if exclude_passwords is None:
            exclude_passwords = []
        characters = string.ascii_letters + string.digits
        while True:
            rand_len = random.randint(min_len, max_len)
            new_pass = "".join(random.choices(characters, k=rand_len))
            if new_pass not in exclude_passwords:
                return new_pass

    def verify_default_pass(self, duthost):
        """
        Verify that the default SED password is set correctly.
        The check runs on the DUT and returns only its exit status, so the default password never leaves the DUT.
        On a TPM bank or SED mismatch, run the TPM recovery service to repair the banks, then fail.
        """
        auth_pass = self.get_tpm_auth_pass()
        unseal_primary = self.get_tpm_unseal_cmd(self.get_primary_sed_tpm_bank(duthost), auth_pass)
        unseal_secondary = self.get_tpm_unseal_cmd(self.get_secondary_sed_tpm_bank(duthost), auth_pass)
        script = "\n".join([
            f"default_pass=$({self.get_default_sed_pass_cmd()} 2>/dev/null)",
            '[ -n "$default_pass" ] || exit 11',
            'test "$(' + unseal_primary + ' 2>/dev/null)" = "$default_pass" || exit 12',
            'test "$(' + unseal_secondary + ' 2>/dev/null)" = "$default_pass" || exit 13',
            f"sedutil-cli --listLockingRanges \"$default_pass\" '{self.get_disk_name(duthost)}' > /dev/null 2>&1 "
            "|| exit 14",
        ])
        result = run_as_root(duthost, script)
        if result['rc'] != 0:
            reason = DEFAULT_PASS_CHECK_ERRORS.get(result['rc'], f"the check exited with {result['rc']}")
            logger.warning(f"TPM banks/SED password mismatch with the default SED password: {reason}. "
                           f"Running {SED_RECOVERY_SERVICE} to recover.")
            duthost.shell(f"sudo systemctl start {SED_RECOVERY_SERVICE}", module_ignore_errors=True)
            raise Exception(f"TPM banks/SED password mismatch with the default SED password: {reason}")

    def verify_sed_pass_change_feature_enabled(self, duthost):
        """
        Verify SED password change feature is enabled on the device by checking:
        1. LockingEnabled=Y
        2. Both TPM banks configured
        """
        logger.info("Check LockingEnabled=Y")
        disk = self.get_disk_name(duthost)
        locking = duthost.shell(f"sedutil-cli --query {disk} | grep 'LockingEnabled = Y'",
                                module_ignore_errors=True)
        if locking['rc'] != 0:
            pytest.skip("SED LockingEnabled is not Y")

        logger.info("Check both TPM banks configured")
        tpm = duthost.shell("tpm2_getcap handles-persistent", module_ignore_errors=True)
        if tpm['rc'] != 0:
            pytest.skip("Failed to query TPM handles")

        primary_bank = self.get_primary_sed_tpm_bank(duthost)
        secondary_bank = self.get_secondary_sed_tpm_bank(duthost)

        if primary_bank not in tpm['stdout'] or secondary_bank not in tpm['stdout']:
            pytest.skip("Required TPM banks not configured")

    def get_sed_pass_from_tpm_bank(self, duthost, tpm_bank, tpm_auth_pass=None):
        """
        Retrieve the SED password from the specified TPM bank.
        """
        result = run_as_root(duthost, self.get_tpm_unseal_cmd(tpm_bank, tpm_auth_pass))
        if result['rc'] == 0:
            return result['stdout'].strip()
        logger.warning(
            f"Failed to get SED password from TPM bank {tpm_bank}: {result['stderr']}"
        )
        return None

    def is_pass_saved(self, duthost, expected_pass):
        """
        Return True if both TPM banks (primary and secondary) hold the expected password, False otherwise.
        A bank that cannot be unsealed counts as a mismatch.
        """
        logger.info("Checking that both TPM banks hold the expected SED password")
        saved = True
        for bank_role, tpm_bank in (("Primary", self.get_primary_sed_tpm_bank(duthost)),
                                    ("Secondary", self.get_secondary_sed_tpm_bank(duthost))):
            password = self.get_sed_pass_from_tpm_bank(duthost, tpm_bank)
            if password is None:
                logger.warning(f"{bank_role} TPM bank {tpm_bank} could not be unsealed")
                saved = False
            elif password != expected_pass:
                logger.warning(f"{bank_role} TPM bank {tpm_bank} does not hold the expected SED password")
                saved = False
        return saved

    def verify_pass_saved(self, duthost, expected_pass):
        """
        Assert that both TPM banks (primary and secondary) hold the expected password.
        """
        pytest_assert(
            self.is_pass_saved(duthost, expected_pass),
            "TPM primary/secondary bank does not hold the expected SED password, see the warnings above"
        )

    def set_sed_pass_in_tpm_bank(self, duthost, tpm_bank, password, tpm_auth_pass=None):
        """
        Store a new SED password in the specified TPM bank.
        The new sealed object is created and loaded first. The old object is then evicted and the new one
        persisted in the same DUT-side command, so a failure in between cannot leave the bank undefined.
        """
        tpm_auth_arg = f'-p "{tpm_auth_pass}"' if tpm_auth_pass else ""
        logger.info(f"Setting SED password in TPM bank {tpm_bank}")
        tpm_create_cmd = (
            f'printf "%s" "{password}" | tpm2_create -g sha256 -u seal.pub -r seal.priv '
            f'-C prim.ctx {tpm_auth_arg} -i - > /dev/null 2>&1'
        )
        commands = [
            'set -e',
            'rm -f seal.* prim.ctx',
            'tpm2_createprimary -C o --key-algorithm=rsa --key-context=prim.ctx > /dev/null 2>&1',
            tpm_create_cmd,
            'tpm2_load -C prim.ctx -u seal.pub -r seal.priv -n seal.name -c seal.ctx',
            'if tpm2_getcap handles-persistent | grep -qi "' + tpm_bank + '"; then',
            f'    tpm2_evictcontrol -C o -c "{tpm_bank}" > /dev/null 2>&1',
            'fi',
            f'tpm2_evictcontrol -C o -c seal.ctx "{tpm_bank}"',
            'rm -f seal.* prim.ctx',
        ]
        result = run_as_root(duthost, "\n".join(commands))
        pytest_assert(
            result['rc'] == 0,
            f"Failed to store the SED password in TPM bank {tpm_bank}\n"
            f"Error: {redact(result['stderr'], password)}"
        )

    def get_tpm_unseal_cmd(self, tpm_bank, tpm_auth_pass=None):
        tpm_auth_arg = f'-p "{tpm_auth_pass}"' if tpm_auth_pass else ""
        return f"tpm2_unseal -c '{tpm_bank}' {tpm_auth_arg}"

    def get_tpm_auth_pass(self):
        return None

    def get_default_sed_pass_cmd(self):
        """
        Get a DUT-side shell command that prints the default SED password.
        """
        pytest.skip("TODO: Implement for each vendor")

    def get_primary_sed_tpm_bank(self, duthost):
        return self.get_sed_config(duthost)['tpm_bank_a']

    def get_secondary_sed_tpm_bank(self, duthost):
        return self.get_sed_config(duthost)['tpm_bank_b']

    def get_min_and_max_pass_len(self, duthost):
        """
        Get the minimal and maximum password length from the platform SedMgmt object.
        """
        if self._pass_len_limits is None:
            cmd = ("sudo python3 -c 'from sonic_platform import platform; "
                   "sed_mgmt = platform.Platform().get_chassis().get_sed_mgmt(); "
                   "print(sed_mgmt.get_min_sed_password_len(), sed_mgmt.get_max_sed_password_len())'")
            result = duthost.shell(cmd, module_ignore_errors=True)
            pytest_assert(result['rc'] == 0, f"Failed to read the SED password length limits: {result['stderr']}")
            min_len, max_len = (int(value) for value in result['stdout'].split())
            self._pass_len_limits = (min_len, max_len)
        return self._pass_len_limits

    def get_syslog_line_count(self, duthost):
        return int(duthost.shell("sudo wc -l < /var/log/syslog")['stdout'].strip())

    def syslog_has_message(self, duthost, message, start_line):
        """
        Return True if the message appears in /var/log/syslog after the line number start_line.
        """
        cmd = (f"sudo tail -n +{start_line + 1} /var/log/syslog | grep -v 'Invoked with _raw_params' "
               f"| grep -c -F {shlex.quote(message)}")
        result = duthost.shell(cmd, module_ignore_errors=True)
        return result['rc'] == 0 and int(result['stdout'].strip() or 0) > 0

    def is_recovery_service_done(self, duthost):
        """
        Return True once the oneshot TPM recovery service has run in this boot and exited with success.
        """
        result = duthost.shell(
            f"systemctl show {SED_RECOVERY_SERVICE} -p Result -p ExecMainExitTimestampMonotonic",
            module_ignore_errors=True)
        props = dict(line.split('=', 1) for line in result['stdout_lines'] if '=' in line)
        return props.get('Result') == 'success' and props.get('ExecMainExitTimestampMonotonic', '0') != '0'

    def recovery_service_logged(self, duthost, message):
        """
        Return True if the TPM recovery service logged the message in this boot.
        """
        cmd = (f"sudo journalctl -b --no-pager | grep -v 'Invoked with _raw_params' "
               f"| grep -c -F {shlex.quote(message)}")
        result = duthost.shell(cmd, module_ignore_errors=True)
        return result['rc'] == 0 and int(result['stdout'].strip() or 0) > 0


class SED_Change_Password_Mellanox(SED_Change_Password_General):
    THIRD_SED_TPM_BANK = '0x81010003'
    TPM_AUTH_PASS = (
        "$(dd if=/sys/firmware/efi/efivars/TpmSealCtx-36bfcbde-d710-4903-ba2e-c03ec245dcee "
        "bs=1 skip=4 2>/dev/null | base64 -d)"
    )

    def set_sed_pass_in_tpm_bank(self, duthost, tpm_bank, password, tpm_auth_pass=None):
        """
        Store a new SED password in the specified TPM bank.
        """
        super().set_sed_pass_in_tpm_bank(duthost, tpm_bank, password, self.TPM_AUTH_PASS)

    def get_third_sed_tpm_bank(self):
        return self.THIRD_SED_TPM_BANK

    def get_sed_pass_from_tpm_bank(self, duthost, tpm_bank, tpm_auth_pass=None):
        return super().get_sed_pass_from_tpm_bank(duthost, tpm_bank, self.TPM_AUTH_PASS)

    def get_tpm_auth_pass(self):
        return self.TPM_AUTH_PASS

    def get_default_sed_pass_cmd(self):
        """
        Get a DUT-side shell command that prints the default SED password.
        """
        return self.get_tpm_unseal_cmd(self.THIRD_SED_TPM_BANK, self.TPM_AUTH_PASS)

    def verify_sed_pass_change_feature_enabled(self, duthost):
        """Verify SED password change feature is enabled.
            1. Check SED-enabled NVME disk exists
            2. Check LockingEnabled=Y
            3. Check third TPM bank is configured
            Skips test if not.
        """
        logger.info("Check SED-enabled NVME disk exists")
        scan = duthost.shell("sedutil-cli --scan | grep -qE '^/dev/nvme[0-9]+ +2 '", module_ignore_errors=True)
        if scan['rc'] != 0:
            pytest.skip("No OPAL 2 SED-enabled NVME disk found")

        super().verify_sed_pass_change_feature_enabled(duthost)

        logger.info("Check third TPM bank configured")
        tpm = duthost.shell("tpm2_getcap handles-persistent", module_ignore_errors=True)
        if tpm['rc'] != 0:
            pytest.skip("Failed to query TPM handles")

        if self.THIRD_SED_TPM_BANK not in tpm['stdout']:
            pytest.skip("Required third TPM bank not configured")
