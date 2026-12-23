#!/usr/bin/python

import shlex

from ansible.module_utils.basic import AnsibleModule


DOCUMENTATION = '''
---
module: secure_boot_facts
short_description: Gather Secure Boot database facts from a SONiC device.
description:
    - Retrieve Secure Boot variable and DB.auth certificate facts from a SONiC device.
options:
    fact:
        description:
            - Secure Boot fact to gather.
        required: true
        choices:
            - firmware_db_fingerprints
            - firmware_db_state
            - firmware_authority_fingerprints
            - db_auth_fingerprints
            - db_auth_signer_fingerprints
            - db_auth_cert_chains_to_firmware_authority
            - persisted_db_auth_state
            - matching_persisted_db_auth
        type: str
    auth_path:
        description:
            - DB.auth file path for DB.auth-specific facts.
        required: false
        type: str
'''


FACTS_REQUIRING_AUTH_PATH = (
    "db_auth_fingerprints",
    "db_auth_signer_fingerprints",
    "db_auth_cert_chains_to_firmware_authority",
    "matching_persisted_db_auth",
)

PKCS7_EXTRACTION_SCRIPT = r"""
sudo python3 - "$auth" "$work/auth.p7b" <<'PY'
import sys


def der_length(length):
    if length < 128:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def der_value_offset(value):
    if len(value) < 2 or value[0] != 0x30:
        return None
    length_size = value[1] & 0x7f
    if value[1] < 0x80:
        return 2
    if not length_size or len(value) < 2 + length_size:
        return None
    return 2 + length_size


auth = open(sys.argv[1], "rb").read()
if len(auth) < 40:
    raise SystemExit("authenticated update header is truncated")
certificate_length = int.from_bytes(auth[16:20], "little")
signed_data = auth[40:16 + certificate_length]
if not signed_data:
    raise SystemExit("authenticated update has no PKCS#7 signed data")
signed_data_oid = bytes.fromhex("06092a864886f70d010702")
value_offset = der_value_offset(signed_data)
if value_offset is not None and signed_data[value_offset:].startswith(signed_data_oid):
    content_info = signed_data
else:
    explicit_signed_data = b"\xa0" + der_length(len(signed_data)) + signed_data
    content = signed_data_oid + explicit_signed_data
    content_info = b"\x30" + der_length(len(content)) + content
open(sys.argv[2], "wb").write(content_info)
PY
"""


def _run_shell(module, command, error_message):
    rc, stdout, stderr = module.run_command(
        command,
        executable="/bin/bash",
        use_unsafe_shell=True,
    )
    if rc != 0:
        module.fail_json(
            msg="{} (rc={}): {}".format(error_message, rc, stderr.strip())
        )
    return stdout


def _get_firmware_db_fingerprints(module):
    command = r"""
set -euo pipefail
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
sudo efi-readvar -v db -o "$work/db.esl" >/dev/null
sudo sig-list-to-certs "$work/db.esl" "$work/db" >/dev/null
for cert in "$work"/db-*.der; do
    [ -e "$cert" ] || continue
    sudo openssl x509 -inform DER -in "$cert" -noout -fingerprint -sha256 |
        sed 's/^.*=//; s/://g' |
        tr '[:upper:]' '[:lower:]'
done
"""
    stdout = _run_shell(module, command, "Failed to read UEFI db fingerprints")
    return sorted(stdout.splitlines())


def _get_firmware_db_state(module):
    stdout = _run_shell(
        module,
        "sudo efi-readvar -v db",
        "Failed to read the UEFI db variable",
    )
    return stdout.strip()


def _get_firmware_authority_fingerprints(module):
    command = r"""
set -euo pipefail
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
for variable in PK KEK; do
    sudo efi-readvar -v "$variable" -o "$work/$variable.esl" >/dev/null
    sig-list-to-certs "$work/$variable.esl" "$work/$variable" >/dev/null
    for cert in "$work"/"$variable"-*.der; do
        [ -e "$cert" ] || continue
        openssl x509 -inform DER -in "$cert" -noout -fingerprint -sha256 |
            sed 's/^.*=//; s/://g' |
            tr '[:upper:]' '[:lower:]'
    done
done | sort -u
"""
    stdout = _run_shell(
        module,
        command,
        "Failed to read UEFI PK/KEK fingerprints",
    )
    return sorted(stdout.splitlines())


def _get_db_auth_fingerprints(module, auth_path):
    command = r"""
set -euo pipefail
auth={auth}
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
set -- $(sudo dd if="$auth" bs=1 skip=16 count=4 2>/dev/null | od -An -tu1)
[ "$#" -eq 4 ]
header_length=$((16 + $1 + ($2 * 256) + ($3 * 65536) + ($4 * 16777216)))
sudo dd if="$auth" of="$work/db.esl" bs=1 skip="$header_length" 2>/dev/null
test -s "$work/db.esl"
sudo sig-list-to-certs "$work/db.esl" "$work/db" >/dev/null
for cert in "$work"/db-*.der; do
    [ -e "$cert" ] || continue
    sudo openssl x509 -inform DER -in "$cert" -noout -fingerprint -sha256 |
        sed 's/^.*=//; s/://g' |
        tr '[:upper:]' '[:lower:]'
done | sort -u
""".format(auth=shlex.quote(auth_path))
    stdout = _run_shell(
        module,
        command,
        "Failed to read DB.auth fingerprints from {}".format(auth_path),
    )
    return sorted(stdout.splitlines())


def _get_db_auth_signer_fingerprints(module, auth_path):
    command = (
        r"""
set -euo pipefail
auth={auth}
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
""".format(auth=shlex.quote(auth_path))
        + PKCS7_EXTRACTION_SCRIPT
        + r"""
openssl pkcs7 -inform DER -in "$work/auth.p7b" -print_certs -out "$work/certs.pem"
awk '
    /-----BEGIN CERTIFICATE-----/ { output=sprintf("%s/cert-%d.pem", dir, ++count) }
    output { print > output }
    /-----END CERTIFICATE-----/ { close(output); output="" }
' dir="$work" "$work/certs.pem"
for cert in "$work"/cert-*.pem; do
    [ -e "$cert" ] || continue
    openssl x509 -in "$cert" -noout -fingerprint -sha256 |
        sed 's/^.*=//; s/://g' |
        tr '[:upper:]' '[:lower:]'
done | sort -u
"""
    )
    stdout = _run_shell(
        module,
        command,
        "Failed to read DB.auth signer fingerprints from {}".format(auth_path),
    )
    return sorted(stdout.splitlines())


def _db_auth_cert_chains_to_firmware_authority(module, auth_path):
    command = (
        r"""
set -euo pipefail
auth={auth}
work=$(mktemp -d)
trap 'sudo rm -rf "$work"' EXIT
for variable in PK KEK; do
    sudo efi-readvar -v "$variable" -o "$work/$variable.esl" >/dev/null
    sig-list-to-certs "$work/$variable.esl" "$work/$variable" >/dev/null
    for cert in "$work"/"$variable"-*.der; do
        [ -e "$cert" ] || continue
        openssl x509 -inform DER -in "$cert" >> "$work/trusted.pem"
    done
done
test -s "$work/trusted.pem"
""".format(auth=shlex.quote(auth_path))
        + PKCS7_EXTRACTION_SCRIPT
        + r"""
openssl pkcs7 -inform DER -in "$work/auth.p7b" -print_certs -out "$work/certs.pem"
awk '
    /-----BEGIN CERTIFICATE-----/ { output=sprintf("%s/cert-%d.pem", dir, ++count) }
    output { print > output }
    /-----END CERTIFICATE-----/ { close(output); output="" }
' dir="$work" "$work/certs.pem"
for cert in "$work"/cert-*.pem; do
    [ -e "$cert" ] || continue
    if openssl verify -purpose any -partial_chain \
        -CAfile "$work/trusted.pem" -untrusted "$work/certs.pem" \
        "$cert" >/dev/null 2>&1; then
        printf '%s\n' authorized
        exit 0
    fi
done
printf '%s\n' unauthorized
"""
    )
    stdout = _run_shell(
        module,
        command,
        "Failed to validate DB.auth certificate chain from {}".format(auth_path),
    )
    return "authorized" in stdout.splitlines()


def _get_persisted_db_auth_state(module):
    command = (
        "set -euo pipefail; "
        "sudo find /host/db-auth -maxdepth 1 -type f -name 'DB-*.auth' "
        "-exec sha256sum {} + | sort"
    )
    stdout = _run_shell(module, command, "Failed to read persisted DB.auth state")
    return stdout.strip()


def _get_matching_persisted_db_auth(module, auth_path):
    command = r"""
set -euo pipefail
for persisted_auth in /host/db-auth/DB-*.auth; do
    [ -e "$persisted_auth" ] || continue
    if sudo cmp -s {auth_path} "$persisted_auth"; then
        printf '%s\n' "$persisted_auth"
    fi
done
""".format(auth_path=shlex.quote(auth_path))
    stdout = _run_shell(
        module,
        command,
        "Failed to find persisted copies of {}".format(auth_path),
    )
    return stdout.splitlines()


def main():
    module = AnsibleModule(
        argument_spec=dict(
            fact=dict(
                type="str",
                required=True,
                choices=[
                    "firmware_db_fingerprints",
                    "firmware_db_state",
                    "firmware_authority_fingerprints",
                    "db_auth_fingerprints",
                    "db_auth_signer_fingerprints",
                    "db_auth_cert_chains_to_firmware_authority",
                    "persisted_db_auth_state",
                    "matching_persisted_db_auth",
                ],
            ),
            auth_path=dict(type="str", required=False),
        ),
        supports_check_mode=True,
    )

    fact = module.params["fact"]
    auth_path = module.params["auth_path"]
    if fact in FACTS_REQUIRING_AUTH_PATH and not auth_path:
        module.fail_json(msg="auth_path is required for {}".format(fact))

    fact_getters = {
        "firmware_db_fingerprints": lambda: _get_firmware_db_fingerprints(module),
        "firmware_db_state": lambda: _get_firmware_db_state(module),
        "firmware_authority_fingerprints": lambda: _get_firmware_authority_fingerprints(module),
        "db_auth_fingerprints": lambda: _get_db_auth_fingerprints(module, auth_path),
        "db_auth_signer_fingerprints": lambda: _get_db_auth_signer_fingerprints(
            module,
            auth_path,
        ),
        "db_auth_cert_chains_to_firmware_authority": lambda: _db_auth_cert_chains_to_firmware_authority(
            module,
            auth_path,
        ),
        "persisted_db_auth_state": lambda: _get_persisted_db_auth_state(module),
        "matching_persisted_db_auth": lambda: _get_matching_persisted_db_auth(
            module,
            auth_path,
        ),
    }
    module.exit_json(
        changed=False,
        ansible_facts={"secure_boot_facts": {fact: fact_getters[fact]()}},
    )


if __name__ == "__main__":
    main()
