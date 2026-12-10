import hashlib
import logging
import re
import time
from contextlib import contextmanager

import pytest
from tests.common.connections.ssh_console_conn import SSHConsoleConn
from tests.common.helpers.assertions import pytest_assert

logger = logging.getLogger(__name__)

pytestmark = [
    pytest.mark.disable_loganalyzer,
    pytest.mark.topology('any'),
    pytest.mark.disable_memory_utilization
]

# Shell prompt terminator so send_command waits for the prompt, not a garbled serial base prompt.
PROMPT_PATTERN = r"[#$]\s*$"

# A 100 KB command line pasted in one go outruns the console: the shell echoes every character
# back while readline redisplays the line, input is dropped, and the command never runs. Send the
# payload in chunks that each complete against a prompt instead.
INPUT_CHUNK_SIZE = 1000
INPUT_FILE = "/tmp/console_stress_input.txt"


def is_telnet_console(duthost_console):
    """A netmiko telnet connection wraps a Telnet object exposing the socket as `sock`."""
    if getattr(duthost_console, 'protocol', None) == 'telnet':
        return True
    return hasattr(getattr(duthost_console, 'remote_conn', None), 'sock')


@contextmanager
def console_write_timeout(duthost_console, timeout):
    """Extend the write timeout for telnet consoles during the chunked input test."""
    sock = duthost_console.remote_conn.sock
    original_timeout = sock.gettimeout()
    logger.info("Telnet console detected, raising write timeout from %s to %s seconds",
                original_timeout, timeout)
    sock.settimeout(timeout)
    try:
        yield
    finally:
        sock.settimeout(original_timeout)


@pytest.fixture(autouse=True)
def recover_console_prompt(duthost_console):
    """Leave the shell at PS1 whatever the test did.
    A partially delivered command strands bash inside an unterminated quote at a PS2 prompt, where
    `exit` is only more quoted text; Ctrl-C is what aborts it. Without this the console stays
    unusable and the next test fails to connect.
    """
    yield

    try:
        # The pending payload is still queued on the socket, so give the recovery bytes time to land.
        sock = getattr(duthost_console.remote_conn, 'sock', duthost_console.remote_conn)
        sock.settimeout(120)
        duthost_console.write_channel("\x03")
        duthost_console.write_channel("\r\n")
        time.sleep(2)
        output = duthost_console.read_channel()
        if not re.search(PROMPT_PATTERN, output.strip()):
            logger.error("Console not back at a shell prompt, got: %r", output[-80:])
    except Exception as exc:
        logger.error("Console recovery failed: %s", exc)


def test_console_stress_output(duthost_console):
    """
    Test console stability by reading large output from the DUT through the console.

    This test executes commands that generate large output, forcing the console
    to read and process substantial amounts of data coming FROM the DUT.

    Args:
        duthost_console: Console connection fixture (from tests/conftest.py)

    The test verifies:
    - Console can read large command outputs without hanging
    - Console can process commands that output substantial data
    - Console remains responsive after reading large outputs
    - Output data integrity is preserved through the console (exact content verification)
    """
    # Generate large output using Python script with verifiable structure
    # Each line: "LINE_XXXX: " + 10 blocks of '0123456789' (110 chars per line)
    # Generate 1000 lines = 110,000 chars total
    num_lines = 1000
    # Disable echo verification because the serial echo wraps across lines.
    output = duthost_console.send_command(
        f"python3 -c \"import time; time.sleep(0.1); [print(f'LINE_{{i:04d}}: ' + '0123456789' * 10) or time.sleep(0.05) for i in range({num_lines})]\"",  # noqa: E231
        read_timeout=360,
        expect_string=PROMPT_PATTERN,
        cmd_verify=False,
    )

    # Parse output into lines
    lines = output.split('\n')

    # Filter to only lines that match our expected pattern
    pattern_lines = [line.strip() for line in lines if line.strip().startswith('LINE_')]

    # Verify we got the expected number of lines
    pytest_assert(len(pattern_lines) == num_lines,
                  f"Expected {num_lines} lines, got {len(pattern_lines)} lines")

    # Verify exact content of each line
    for line_idx, line in enumerate(pattern_lines):
        expected_line = f"LINE_{line_idx:04d}: " + '0123456789' * 10  # noqa: E231
        pytest_assert(line == expected_line,
                      f"Line {line_idx}: Content mismatch\n"
                      f"Expected: '{expected_line}'\n"
                      f"Got:      '{line}'")

    # Verify console is still responsive
    response = duthost_console.send_command("echo test_responsive", expect_string=PROMPT_PATTERN)
    pytest_assert("test_responsive" in response, "Console not responsive after large output")


def test_console_stress_input(duthost_console):
    """
    Test console stability by sending large input to the DUT through the console.

    This test sends a large string via echo command to verify the console
    can handle large input without data loss.

    Args:
        duthost_console: Console connection fixture (from tests/conftest.py)

    The test verifies:
    - Console can accept large command inputs without hanging
    - All input characters are successfully received, verified with a DUT-side hash
    - Console remains responsive after large input
    """
    # Generate a large string to send as input
    # Use 100,000 characters: 10,000 repetitions of '0123456789'
    large_string = '0123456789' * 10000  # 100,000 chars

    expected_hash = hashlib.md5(large_string.encode()).hexdigest()
    stress_timeout = 300

    is_ssh_console = isinstance(duthost_console, SSHConsoleConn)
    if is_ssh_console:
        # Netmiko's read_timeout does not apply while Paramiko is writing. A serial
        # console can drain 100 KB more slowly than Paramiko's default 20-second
        # channel timeout, so extend the write timeout for this operation.
        original_write_timeout = duthost_console.remote_conn.gettimeout()
        duthost_console.remote_conn.settimeout(stress_timeout)
        try:
            output = duthost_console.send_command_timing(
                f"echo -n '{large_string}' | md5sum",
                read_timeout=stress_timeout,
                last_read=2.0
            )
        finally:
            duthost_console.remote_conn.settimeout(original_write_timeout)
    elif is_telnet_console(duthost_console):
        with console_write_timeout(duthost_console, stress_timeout):
            duthost_console.send_command(f"rm -f {INPUT_FILE}", expect_string=PROMPT_PATTERN,
                                          cmd_verify=False)

            for offset in range(0, len(large_string), INPUT_CHUNK_SIZE):
                chunk = large_string[offset:offset + INPUT_CHUNK_SIZE]
                duthost_console.send_command(
                    f"printf '%s' '{chunk}' >> {INPUT_FILE}",
                    read_timeout=stress_timeout,
                    expect_string=PROMPT_PATTERN,
                    cmd_verify=False,
                )

            output = duthost_console.send_command(
                f"md5sum {INPUT_FILE}",
                read_timeout=stress_timeout,
                expect_string=PROMPT_PATTERN,
                cmd_verify=False,
            )

        duthost_console.send_command(f"rm -f {INPUT_FILE}", expect_string=PROMPT_PATTERN,
                                    cmd_verify=False)
    else:
        pytest.fail("Unsupported console type for input stress test")

    pytest_assert(expected_hash in output,
                  f"Input integrity check failed: md5sum of received 100K chars "
                  f"expected {expected_hash}, console returned: {output!r}")

    # Verify console is still responsive
    response = duthost_console.send_command("echo test_responsive", expect_string=PROMPT_PATTERN,
                                            cmd_verify=False)
    pytest_assert("test_responsive" in response,
                  "Console not responsive after large input")
