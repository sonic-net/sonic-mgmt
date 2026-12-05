import errno
import time
import re
from .base_console_conn import (
    CONSOLE_SSH_DIGI_CONFIG,
    CONSOLE_SSH_RARITAN_CONFIG,
    BaseConsoleConn,
    CONSOLE_SSH,
    CONSOLE_SSH_TO_PORT,
    CONSOLE_SSH_CISCO_CONFIG,
    CONSOLE_SSH_SONIC_CONFIG,
    DEFAULT_FAST_CLI,
    DutLoginFailed,
    NetMikoAuthenticationException,
)
from netmiko.exceptions import ReadException, ReadTimeout, WriteException


# Bootloader / autoboot prompts seen on the serial console across SONiC platforms.
# Sending a Ctrl-C (or any interrupt key) while the console shows one of these traps
# the DUT in the bootloader and aborts autoboot, so SONiC never boots and the device
# becomes permanently unreachable -- e.g. Arista Aboot's "Press Control-C now to enter
# Aboot shell", plus GRUB, U-Boot and ONIE equivalents. The console must never write
# control characters while in this state.
#
# The tokens are deliberately specific to avoid false positives on ordinary SONiC
# shell output: the real Aboot states are the autoboot prompt ("Press Control-C ...")
# and the shell prompt ("Aboot#") -- a bare "Aboot" word is NOT used because image
# filenames like "sonic-aboot-broadcom.swi" would match it (the hyphens form word
# boundaries) and wrongly suppress the leftover-shell Ctrl-C recovery. The generic
# boot-in-progress verbs are line-anchored (re.M) and the "Loading" verb is scoped to
# kernel/ramdisk loads so shell strings like "reloading"/"Loading configuration" do
# not match.
BOOTLOADER_BANNER_RE = re.compile(
    r"Press\s+Control[-\s]?C\s+now|"              # Arista Aboot autoboot window ("...now to enter Aboot shell")
    r"Aboot#|"                                    # Arista Aboot shell prompt
    r"GNU\s+GRUB|grub\s*>|grub\s+rescue\s*>|"     # GRUB menu / shell
    r"Hit\s+any\s+key\s+to\s+stop\s+autoboot|"    # U-Boot autoboot window
    r"autoboot\s+in\b|stop\s+autoboot|"           # autoboot countdown ("autoboot in N"),
                                                  # "... stop autoboot". NOT a bare "autoboot"
                                                  # word: that false-positives on shell/log
                                                  # text (e.g. "fw_printenv | grep autoboot").
    r"ONIE:|"                                     # ONIE installer / rescue (anchored;
                                                  # bare \bONIE\b matches "ONIE Version")
    r"^\s*Booting\b|"                             # boot-in-progress (line-anchored)
    r"^\s*Loading\s+(?:Linux|initrd|initial\s+ramdisk|kernel|vmlinuz)|"  # kernel/ramdisk load
    r"^\s*##\s+(?:Loading|Booting)\b|"           # U-Boot image load ("## Loading kernel from FIT Image")
    r"\bbytes\s+read\s+in\s+\d+\s+ms\b|"         # U-Boot file load ("... bytes read in 14747 ms")
    r"^\s*Starting\s+kernel\s+\.\.\.|"           # U-Boot hands over to the kernel
    r"^\s*>\s*Boot\d+:.*\s-\s+run\s|"            # U-Boot boot menu ("> Boot1: SONiC-OS-... - run ...")
    r"^\s*(?:Marvell>>|=>)\s*$",                  # U-Boot prompt: autoboot was stopped
    flags=re.I | re.M,
)

RARITAN_BANNER_PATTERN = r"(You are now master for the port|Escape Sequence is:)"
RARITAN_LOGIN_PROMPT_PATTERN = r"(?:user:|username|login|user name)"
SONIC_SHELL_PROMPT_PATTERNS = (
    r'admin@.*:.*[\$#]',
    r'root@.*:.*#',
    r'.*@sonic.*[\$#]',
)
LOGIN_FAILURE_PATTERN = r".*incorrect"
# Prompts login_stage_2() looks for: logged in (# or $), username and password.
LOGIN_PRI_PROMPT_TERMINATOR = r".*# "
LOGIN_ALT_PROMPT_TERMINATOR = r".*\$ "
LOGIN_USERNAME_PATTERN = r"(?:user:|username|login:|user name)"
LOGIN_PWD_PATTERN = r"assword"
# SSH version of Cisco IOS console servers, e.g. "SSH-2.0-Cisco-1.25". They refuse a busy line at
# the SSH login (see base_console_conn._parse_disconnect), so an open session means the line is ours.
CISCO_SSH_VERSION_PATTERN = r"^SSH-[\d.]+-Cisco-"
# How the connect workflow uses the waits and limits below. Once the SSH login to the
# console server succeeds, netmiko's constructor runs session_preparation() on the DUT
# line. Most waits are multiplied by the delay_factor argument, which defaults to the
# constructor's global_delay_factor (DEFAULT_DELAY_FACTOR by default).
#   a. Read the line without writing, READ_INTERVAL_S between reads, until anything
#      arrives or max_reads reads pass (DEFAULT_INITIAL_READ_MAX_READS by default). A
#      busy notice ends the connect: the line watch raises (BaseConsoleConn.read_channel()).
#      attach_only then waits for the line with _wait_for_line(), reading without writing
#      every ATTACH_READ_INTERVAL_S, until the console server says the line is ours, at once
#      on a Cisco console server, or after ATTACH_WAIT_S, and stops.
#   b. *_config types: set the prompt and clear the buffer as in h, then stop.
#   c. Raritan: send a CR and wait up to RARITAN_LOGIN_PROMPT_TIMEOUT_S for a login prompt.
#   d. Menu port: select the line and log in to it with login_stage_2(), as in g.
#   e. Check for the boot stage with _check_boot_stage(): look for bootloader or boot output
#      in a's read, then in a watch of the line that writes nothing: PROBE_READ_COUNT reads,
#      READ_INTERVAL_S apart (with wait_for_boot, until anything arrives or BOOT_SILENCE_S
#      pass). Boot output fails the login before any key is sent; with wait_for_boot, the
#      line is read every READ_INTERVAL_S until a login prompt; a DUT stopped at a
#      bootloader prompt is left as it is.
#   f. Recover, up to max_attempts times (DEFAULT_RECOVER_MAX_ATTEMPTS by default), from
#      what e read; later attempts first read PROBE_READ_COUNT times. A silent line gets
#      one CR and PROBE_READ_COUNT more reads; a leftover shell gets Ctrl-C and,
#      READ_INTERVAL_S later, "exit", then a RESPONSE_WAIT_S pause for the login prompt.
#      Boot output in what recovery reads is handled as in e.
#   g. Log in with login_stage_2(), up to max_loops rounds (DEFAULT_LOGIN_MAX_LOOPS by
#      default): pause RESPONSE_WAIT_S at the start, after sending the username and after
#      a failed login. Each round reads the line, sends a CR until the username goes out,
#      and pauses READ_INTERVAL_S; until the username goes out, boot output goes to the
#      boot stage handling before anything else is looked for, as U-Boot output such as
#      "## Loading" looks like a "# " prompt; a login prompt after it means the DUT has
#      booted. After a rejected password, _resync_to_login_prompt() sends
#      a CR every READ_INTERVAL_S, up to its max_loops times (DEFAULT_RESYNC_MAX_LOOPS by
#      default), until a fresh login prompt appears.
#   h. Set the prompt, pause FINALISE_WAIT_S, then clear the read buffer.
# On disconnect, cleanup() looks for a SONiC prompt: PROBE_READ_COUNT reads, then
# PROBE_READ_COUNT CRs, READ_INTERVAL_S apart.
READ_INTERVAL_S = 0.5
RESPONSE_WAIT_S = 1
FINALISE_WAIT_S = 0.3
RARITAN_LOGIN_PROMPT_TIMEOUT_S = 60
PROBE_READ_COUNT = 4
# Some console servers send their banner first and refuse a busy line a second or two later.
ATTACH_READ_INTERVAL_S = 0.1
ATTACH_WAIT_S = 3
# With wait_for_boot, the boot check watches a silent line this long before the login's
# first key: a booting DUT prints within it, a booted one stays silent until woken.
BOOT_SILENCE_S = 10
# Default of the constructor's global_delay_factor. Sets the minimum delay factor. It can
# be overridden to be larger, but not smaller. With fast_cli on, there is no minimum.
DEFAULT_DELAY_FACTOR = 1
DEFAULT_INITIAL_READ_MAX_READS = 6
DEFAULT_RECOVER_MAX_ATTEMPTS = 4
DEFAULT_RESYNC_MAX_LOOPS = 20
DEFAULT_LOGIN_MAX_LOOPS = 20


class SSHConsoleConn(BaseConsoleConn):
    def __init__(self, **kwargs):
        self.menu_port = None

        # Attach to the console line only: no DUT login and no write to the line.
        self.attach_only = kwargs.pop("attach_only", False)
        # At bootloader or boot output, wait for the DUT's login prompt instead of failing.
        self.wait_for_boot = kwargs.pop("wait_for_boot", False)

        if "console_username" not in kwargs \
                or "console_password" not in kwargs:
            raise ValueError("Either console_username or console_password is not set")

        # Console via SSH connection need two groups of user/passwd
        self.sonic_username = kwargs['sonic_username']
        self.sonic_password = kwargs['sonic_password']

        # Store console type for later use
        self.console_type = kwargs['console_type']

        if self.console_type == CONSOLE_SSH:
            # Login requires port to be provided
            kwargs['username'] = kwargs['console_username'] + r':' + str(kwargs['console_port'])
        elif self.console_type == CONSOLE_SSH_TO_PORT:
            # Login to the per-line SSH/TCP port
            kwargs["username"] = kwargs["console_username"]
            direct_ssh_port = kwargs.get("direct_ssh_port")
            if not direct_ssh_port:
                raise ValueError(
                    "console_ssh_to_port requires direct_ssh_port to be set "
                    "(console_host={})".format(kwargs.get("console_host"))
                )
            kwargs["port"] = direct_ssh_port
        elif self.console_type in (
            CONSOLE_SSH_DIGI_CONFIG,
            CONSOLE_SSH_RARITAN_CONFIG,
            CONSOLE_SSH_SONIC_CONFIG,
            CONSOLE_SSH_CISCO_CONFIG,
        ):
            # Login to config menu only requires username
            kwargs["username"] = kwargs["console_username"]
        else:
            # Login requires menu port
            kwargs['username'] = kwargs['console_username']
            self.menu_port = kwargs['console_port']
        kwargs['password'] = kwargs['console_password']
        kwargs['host'] = kwargs['console_host']
        kwargs['device_type'] = "_ssh"
        kwargs.setdefault('global_delay_factor', DEFAULT_DELAY_FACTOR)
        if not kwargs.get('fast_cli', DEFAULT_FAST_CLI):
            kwargs['global_delay_factor'] = max(kwargs['global_delay_factor'], DEFAULT_DELAY_FACTOR)
        super(SSHConsoleConn, self).__init__(**kwargs)

    def _build_ssh_client(self):
        # Override of netmiko's _build_ssh_client(). Wraps the client's connect() so that its TCP
        # connect comes from _open_socket() (passed in as sock) instead of paramiko's own, so
        # disconnect(graceful=False) can shut it down at any time. Nothing else changes: the TCP
        # connect keeps paramiko's rules, and the client, everything after the TCP connect and
        # netmiko's errors are the same (connect() still runs inside netmiko's error handling).
        client = super(SSHConsoleConn, self)._build_ssh_client()
        connect = client.connect

        def connect_over_open_socket(**params):
            # paramiko moves to the next address only after these errors.
            params["sock"] = self._open_socket(params["hostname"], params["port"], params["timeout"],
                                               next_address_errnos=(errno.ECONNREFUSED, errno.EHOSTUNREACH))
            return connect(**params)

        client.connect = connect_over_open_socket
        return client

    def read_channel(self):
        """
        Read as BaseConsoleConn does. Different: once the console server has closed the session
        and everything it sent before closing has been read, raise ReadException, as netmiko's
        own read means to. paramiko hands out "" for a closed channel instead, so a reader would
        never know the session is gone.
        """
        # Checked before reading, so this read holds everything the server sent before closing.
        closed = self.remote_conn is not None and self.remote_conn.closed
        output = super(SSHConsoleConn, self).read_channel()
        if closed and not output:
            raise ReadException("Channel stream closed by remote device.")
        return output

    def _try_session_preparation(self, force_data=False):
        """Suppress netmiko's pre-session priming CR (bootloader-safe).

        netmiko's BaseConnection._open() calls _try_session_preparation() with
        force_data=True, which writes a bare RETURN to the channel BEFORE
        session_preparation() runs, to guarantee there is data to read. On a
        serial console whose DUT may be sitting in a bootloader "hit any key to
        stop autoboot" window at connect time, that unguarded CR counts as a
        keypress, aborts autoboot and traps the DUT -- the exact failure this
        class defends against everywhere else, but happening before any of our
        bootloader classification can run. session_preparation() already reads
        the initial banner passively via _read_initial_console() (which tolerates
        a silent channel), so the priming CR is unnecessary. Force it off so no
        byte reaches the DUT until the bootloader guards below have run.

        The inherited ``force_data`` argument (netmiko's _open() passes ``True``) is
        intentionally IGNORED, not removed: the override must keep the parameter to
        accept netmiko's call signature, but we never honour it. Do not "fix" this by
        threading the value through -- doing so re-introduces the priming CR.
        """
        return super(SSHConsoleConn, self)._try_session_preparation(force_data=False)

    def _read_initial_console(self, max_reads=DEFAULT_INITIAL_READ_MAX_READS, delay_factor=None):
        """Passively read the initial console output WITHOUT writing anything.

        session_preparation() must inspect the first console output (a console
        server "port is in use" notice, or a bootloader "hit any key to stop
        autoboot" banner) BEFORE it has classified the console state. Netmiko's
        inherited _test_channel_read() is unsafe here: when its first read
        returns empty it writes RETURN (an "any key" press) to coax data out,
        and on a quiet bootloader autoboot window that CR aborts autoboot and
        traps the DUT in the bootloader. This helper mirrors that
        read-until-data behaviour but never writes a byte, so no key can reach
        the DUT before the bootloader guards below run. It follows the same
        passive "read first, classify, only then maybe nudge" idiom used by
        _recover_to_login_prompt() and _is_at_sonic_prompt().

        The wait is deliberately short (max_reads * READ_INTERVAL_S). Because we suppress
        netmiko's priming CR (see _try_session_preparation), a genuinely SILENT
        console now returns nothing here; stopping early is safe because a silent
        console is by definition NOT in an active autoboot window (autoboot prints
        a continuous countdown that arrives within the first read or two), and a
        console server's busy notice, which may come a second or two after its banner,
        is caught by the line watch in whichever later read sees it.
        Bounding the wait keeps session_preparation() well inside the reboot
        console-log collector's ~10s budget (reboot.py collect_console_log); the
        later guarded steps elicit the login prompt when needed.
        """
        delay_factor = self.select_delay_factor(delay_factor)
        output = ""
        for _ in range(max_reads):
            output += self.read_channel()
            if output:
                break
            time.sleep(READ_INTERVAL_S * delay_factor)
        return output

    def _wait_for_line(self, first_read, delay_factor=None):
        """
        attach_only: wait, writing nothing, until it is known that the console server gave us
        the line. Some console servers send their banner first and refuse a busy line a second
        or two later, so an attach that returned after the first read would hold a session about
        to close. Reads every ATTACH_READ_INTERVAL_S: the line watch raises PortInUseException on
        a busy notice, and read_channel() raises ReadException once the server has closed the
        session. The line is ours once the console server says so (the line watch's
        line_connected), at once on a Cisco console server, which refuses a busy line at the SSH
        login instead, and otherwise after ATTACH_WAIT_S. Everything read, first_read (what
        session_preparation() read first) included, is put back for the caller's first read.
        """
        output = first_read
        if not re.search(CISCO_SSH_VERSION_PATTERN, self.remote_conn_pre.get_transport().remote_version):
            deadline = time.time() + ATTACH_WAIT_S * self.select_delay_factor(delay_factor)
            while not self.line_watch.line_connected and time.time() < deadline:
                time.sleep(ATTACH_READ_INTERVAL_S)
                output += self.read_channel()
        self._read_buffer = output + self._read_buffer

    def session_preparation(self):
        # Read the initial banner PASSIVELY -- never write to the channel before
        # the console state is classified below. The inherited netmiko
        # _test_channel_read() would write a RETURN on an empty read, which on a
        # quiet autoboot window aborts autoboot and traps the DUT (see
        # _read_initial_console).
        session_init_msg = self._read_initial_console()
        self.logger.debug(session_init_msg)

        if self.attach_only:
            # Attached to the DUT console line; do not log in or write anything to it.
            if self.menu_port:
                # Selecting the port on the console server menu attaches to the DUT console line.
                self.write_and_poll("menu ports", "Selection:")
                self.write_channel(str(self.menu_port) + self.RETURN)
            self._wait_for_line(session_init_msg)
            return

        if self.console_type.endswith("config"):
            # We can skip stage 2 login for config menu connections
            self.session_preparation_finalise()
            return

        # Raritan and similar console servers show a "You are now master for the port" banner before
        # handing off to the DUT serial line. Send a newline to trigger the DUT login prompt, then wait
        # for it — don't use a fixed sleep, because console servers can buffer large amounts of
        # prior serial output and replay it at baud rate, which can take much longer than any
        # reasonable fixed delay before the login prompt appears.
        if self.console_type == CONSOLE_SSH_TO_PORT and re.search(
            RARITAN_BANNER_PATTERN, session_init_msg, flags=re.M
        ):
            self.logger.debug("Detected Raritan console server, sending newline to trigger login prompt")
            self.write_channel(self.RETURN)
            try:
                response = self.read_until_pattern(
                    pattern=RARITAN_LOGIN_PROMPT_PATTERN,
                    read_timeout=RARITAN_LOGIN_PROMPT_TIMEOUT_S
                )
                self.logger.debug(f"Got login prompt after newline: {response[-200:]}")
            except ReadTimeout as e:
                self.logger.warning(f"No login prompt within {RARITAN_LOGIN_PROMPT_TIMEOUT_S}s: {e}")

        if (self.menu_port):
            # For devices logining via menu port, 2 additional login are needed
            # Since we have attempted all passwords in __init__ of base class until successful login
            # So self.username and self.password must be the correct ones
            self.login_stage_2(username=self.username,
                               password=self.password,
                               menu_port=self.menu_port,
                               pri_prompt_terminator=r".*login")
        # Check for the boot stage before the login sends its first key. The first read goes
        # with it, as it may hold a one-shot boot banner the line will not show again.
        watched = self._check_boot_stage(session_init_msg)
        # Exit any leftover shell from a previous test so we start at a clean login prompt.
        self._recover_to_login_prompt(watched)
        # Attempt all sonic password. A wrong password must not prevent a
        # subsequent correct password in the list from succeeding, so we
        # re-synchronise the terminal back to a fresh "login:" prompt between
        # attempts (the failed attempt leaves a "Login incorrect" banner in the
        # buffer that would otherwise desync the next login).
        for i in range(0, len(self.sonic_password)):
            password = self.sonic_password[i]
            try:
                self.login_stage_2(username=self.sonic_username,
                                   password=password)
            except DutLoginFailed:
                # The boot stage handling failed the login and closed the line: no retry on it.
                raise
            except NetMikoAuthenticationException as e:
                if i == len(self.sonic_password) - 1:
                    raise DutLoginFailed(str(e)) from e
                # Drain any leftover "Login incorrect" output and wait until the
                # getty presents a clean login prompt before trying the next
                # password in the list.
                self._resync_to_login_prompt()
            else:
                break

        self.session_preparation_finalise()

    def session_preparation_finalise(self, delay_factor=None):
        """
        Helper function to handle final stages of session preparation.
        """
        # > as prompt terminator
        if self.console_type in [CONSOLE_SSH_DIGI_CONFIG, CONSOLE_SSH_RARITAN_CONFIG]:
            self.set_base_prompt(">", delay_factor=delay_factor)
        elif self.console_type == CONSOLE_SSH_CISCO_CONFIG:
            # Cisco IOS lands at '>' after login but may already be at '#'
            # (leftover privileged session). set_base_prompt() only supports
            # a single fixed terminator, so detect either here; elevation to
            # '#' happens later in duthost_clear_console_port() if needed.
            prompt = self.find_prompt(delay_factor=delay_factor, pattern=r"(?:>|\#|\$)")
            self.base_prompt = prompt[:-1] if len(prompt) > 1 else prompt
        else:
            self.set_base_prompt(delay_factor=delay_factor)

        # Clear the read buffer
        time.sleep(FINALISE_WAIT_S * self.select_delay_factor(delay_factor))
        self.clear_buffer()

    def _check_boot_stage(self, first_read, delay_factor=None):
        """
        The boot check before the login sends its first key. Looks for bootloader or boot
        output (BOOTLOADER_BANNER_RE) in first_read, what session_preparation() read first,
        then in a watch of the line that writes nothing: PROBE_READ_COUNT reads,
        READ_INTERVAL_S apart, or with wait_for_boot until anything arrives or BOOT_SILENCE_S
        pass. A silent watch is taken as no boot stage: an autoboot countdown repaints
        itself, and a banner printed once shows in first_read. Boot output fails the login,
        _fail_at_boot(), or with wait_for_boot is waited out, _wait_out_boot().

        Returns what the watch read, or after a waited-out boot what the wait read, for
        _recover_to_login_prompt().
        """
        delay_factor = self.select_delay_factor(delay_factor)
        output = first_read
        if not BOOTLOADER_BANNER_RE.search(output):
            reads = int(BOOT_SILENCE_S / READ_INTERVAL_S) if self.wait_for_boot else PROBE_READ_COUNT
            output = ""
            try:
                for _ in range(reads):
                    time.sleep(READ_INTERVAL_S * delay_factor)
                    output += self.read_channel()
                    if self.wait_for_boot and output.strip():
                        break
            except (OSError, EOFError, ReadException, WriteException) as e:
                # Only a dropped channel ends the watch; a busy line goes to the caller.
                self.logger.warning(f"Error watching the console: {e}")
            if not BOOTLOADER_BANNER_RE.search(output):
                return output
        # In the boot stage (seen in the first read or while watching the line): go to boot stage handling.
        if not self.wait_for_boot:
            self._fail_at_boot()
        return self._wait_out_boot(output, delay_factor)

    def _fail_at_boot(self):
        """
        The line shows bootloader or boot output (BOOTLOADER_BANNER_RE), and nothing has been
        written to it. A login expects a booted DUT, so fail without writing: any key could
        stop autoboot. Close the connection at once: a graceful disconnect probes the line
        with CRs.
        """
        self.disconnect(graceful=False)
        raise DutLoginFailed("DUT {} is in its bootloader or booting".format(self.host))

    def _wait_out_boot(self, boot_text, delay_factor=None):
        """
        With wait_for_boot: the line shows bootloader or boot output (BOOTLOADER_BANNER_RE),
        and nothing has been written to it. Read the line, writing nothing, until the DUT
        shows its login prompt; connect()'s timeout_s bounds the wait. A DUT stopped at a
        bootloader prompt is left as it is, and the wait ends with the timeout. Returns what
        it read, up to the login prompt.

        boot_text: what the caller read from the line when it saw the boot stage. The wait
        starts from its last boot output, so it ignores a login prompt from before the boot.
        """
        delay_factor = self.select_delay_factor(delay_factor)
        # Only what follows the last boot output counts: an older login prompt may be buffered.
        output = boot_text[list(BOOTLOADER_BANNER_RE.finditer(boot_text))[-1].start():]
        while not re.search(r"login:\s*$", output, flags=re.I | re.M):
            time.sleep(READ_INTERVAL_S * delay_factor)
            output += self.read_channel()
        return output

    def _recover_to_login_prompt(self, watched, max_attempts=DEFAULT_RECOVER_MAX_ATTEMPTS, delay_factor=None):
        """
        Ensure the console is at a fresh "login:" prompt before logging in.

        If a previous console session was left logged in (its cleanup did not
        run or could not log out), the serial line still has an authenticated
        shell and a new connection lands on the shell prompt instead of
        "login:". In that case the username sent below is interpreted as a
        shell command and the login never happens. Detect a leftover shell
        prompt and send "exit" to return to a clean login prompt so each
        console test is independent of the previous one's teardown.

        Control characters (Ctrl-C / "exit") are only ever sent once a leftover
        SONiC shell prompt has been positively identified. Boot output in what it reads
        goes to the boot stage handling, as the DUT may reset while it recovers.

        watched: what _check_boot_stage() read from the line; the first attempt starts from it.
        """
        delay_factor = self.select_delay_factor(delay_factor)
        output = watched
        for attempt in range(max_attempts):
            # What this attempt reads; _check_boot_stage() already looked at watched.
            read = ""
            try:
                if attempt:
                    # Read the console again, without sending anything yet.
                    for _ in range(PROBE_READ_COUNT):
                        time.sleep(READ_INTERVAL_S * delay_factor)
                        read += self.read_channel()
                    output = read
                # Only if the console stayed silent, nudge it with a bare CR (never Ctrl-C)
                # to coax a login prompt to echo.
                if not output.strip():
                    self.write_channel(self.RETURN)
                    for _ in range(PROBE_READ_COUNT):
                        time.sleep(READ_INTERVAL_S * delay_factor)
                        read += self.read_channel()
                    output = read
            except (OSError, EOFError, ReadException, WriteException) as e:
                # Only a dropped channel ends the probe; a busy line goes to the caller.
                self.logger.warning(f"Error probing console state: {e}")
                return
            if BOOTLOADER_BANNER_RE.search(read):
                # In the boot stage (e.g. the DUT reset while recovering): go to boot stage handling.
                if not self.wait_for_boot:
                    self._fail_at_boot()
                output = self._wait_out_boot(read, delay_factor)
            # Already at a login prompt -> nothing to recover.
            if re.search(r"login:\s*$", output, flags=re.I | re.M):
                return
            # Logged-in shell left over from a previous session -> abort any pending
            # command with Ctrl-C, then log out to return to a clean login prompt.
            if any(re.search(p, output) for p in SONIC_SHELL_PROMPT_PATTERNS):
                self.logger.warning(
                    "Console is at a leftover shell prompt; sending Ctrl-C + 'exit' "
                    "to return to the login prompt")
                try:
                    self.write_channel("\x03")
                    time.sleep(READ_INTERVAL_S * delay_factor)
                    self.write_channel("exit" + self.RETURN)
                    time.sleep(RESPONSE_WAIT_S * delay_factor)
                except Exception as e:
                    self.logger.warning(f"Error sending exit during recovery: {e}")
                    return
                continue
            # Unknown / transient state: try once more.
        # Best effort: clear whatever is pending so the login starts clean.
        self.clear_buffer()

    def _resync_to_login_prompt(self, max_loops=DEFAULT_RESYNC_MAX_LOOPS, delay_factor=None):
        """
        Re-synchronise the console to a fresh "login:" prompt.

        After a failed password attempt the getty prints a "Login incorrect"
        banner followed by a new login prompt. Drain that stale output and wait
        for a clean login prompt so the next credential in the list starts from
        a known state (otherwise the leftover banner desyncs the next attempt).
        """
        delay_factor = self.select_delay_factor(delay_factor)
        # Drop any pending "Login incorrect" / banner output.
        self.clear_buffer()
        i = 1
        while i <= max_loops:
            try:
                self.write_channel(self.RETURN)
                time.sleep(READ_INTERVAL_S * delay_factor)
                output = self.read_channel()
                # A fresh prompt ends with "login:" (with the colon); this does
                # not match the "Login incorrect" failure banner.
                if re.search(r"login:\s*$", output, flags=re.I | re.M):
                    self.clear_buffer()
                    return
            except EOFError:
                self.remote_conn.close()
                raise DutLoginFailed(
                    "Login failed: {}".format(self.host))
            i += 1
        # Best effort: leave the buffer clean for the next attempt.
        self.clear_buffer()

    def login_stage_2(self,
                      username,
                      password,
                      menu_port=None,
                      pri_prompt_terminator=LOGIN_PRI_PROMPT_TERMINATOR,
                      alt_prompt_terminator=LOGIN_ALT_PROMPT_TERMINATOR,
                      username_pattern=LOGIN_USERNAME_PATTERN,
                      pwd_pattern=LOGIN_PWD_PATTERN,
                      delay_factor=None,
                      max_loops=DEFAULT_LOGIN_MAX_LOOPS
                      ):
        """
        Perform a stage_2 login
        """
        delay_factor = self.select_delay_factor(delay_factor)
        time.sleep(RESPONSE_WAIT_S * delay_factor)

        output = ""
        return_msg = ""
        i = 1
        menu_port_sent = False
        user_sent = False
        password_sent = False
        while i <= max_loops:
            try:
                if menu_port and not menu_port_sent:
                    self.write_and_poll("menu ports", "Selection:")
                    self.write_channel(str(self.menu_port) + self.RETURN)
                    menu_port_sent = True

                output = self.read_channel()
                return_msg += output

                # Before anything else: U-Boot output such as "## Loading" looks like a "# " prompt.
                # A login prompt after the last boot output means the DUT has booted: log in as usual.
                boot = list(BOOTLOADER_BANNER_RE.finditer(output))
                if not user_sent and boot and not re.search(username_pattern, output[boot[-1].end():], flags=re.I):
                    # In the boot stage (e.g. the DUT reset after the earlier checks): go to boot stage handling.
                    if not self.wait_for_boot:
                        self._fail_at_boot()
                    self._wait_out_boot(output, delay_factor)
                    continue

                # Search for username pattern / send username
                if not user_sent and re.search(username_pattern, output, flags=re.I):
                    self.write_channel(username + self.RETURN)
                    time.sleep(RESPONSE_WAIT_S * delay_factor)
                    output = self.read_channel()
                    return_msg += output
                    user_sent = True

                # Search for password pattern / send password
                # Use return_msg (accumulated) instead of output to handle cases where
                # 'Password:' prompt is split across multiple TCP reads (e.g. 'Pa' + 'ssword:')
                if user_sent and not password_sent and re.search(pwd_pattern, return_msg, flags=re.I):
                    self.write_channel(password + self.RETURN)
                    time.sleep(READ_INTERVAL_S * delay_factor)
                    output = self.read_channel()
                    return_msg += output
                    password_sent = True
                    if re.search(
                            pri_prompt_terminator, output, flags=re.M
                    ) or re.search(alt_prompt_terminator, output, flags=re.M):
                        return return_msg

                # Check if proper data received
                if re.search(pri_prompt_terminator, output, flags=re.M) or re.search(
                        alt_prompt_terminator, output, flags=re.M
                ):
                    return return_msg

                # Check if login failed (the pattern is only for SONiC)
                if re.search(LOGIN_FAILURE_PATTERN, output, flags=re.M):
                    # Wait a short time or the next login will be refused
                    time.sleep(RESPONSE_WAIT_S * delay_factor)
                    msg = "Login failed: {}".format(self.host)
                    raise NetMikoAuthenticationException(msg)

                # Only send blank CR to wake up terminal when still waiting for username prompt;
                # once username has been sent, stop sending CRs so no empty password arrives before 'Password:' prompt
                if not user_sent:
                    self.write_channel(self.RETURN)
                time.sleep(READ_INTERVAL_S * delay_factor)
                i += 1
            except EOFError:
                self.remote_conn.close()
                msg = "Login failed: {}".format(self.host)
                raise NetMikoAuthenticationException(msg)

        # Last try to see if we already logged in
        self.write_channel(self.RETURN)
        time.sleep(READ_INTERVAL_S * delay_factor)
        output = self.read_channel()
        return_msg += output
        if re.search(pri_prompt_terminator, output, flags=re.M) or re.search(
                alt_prompt_terminator, output, flags=re.M
        ):
            return return_msg

        self.remote_conn.close()
        msg = "Login failed: {}".format(self.host)
        raise NetMikoAuthenticationException(msg)

    def _is_at_sonic_prompt(self, delay_factor=None):
        """
        Check if we're at a SONiC shell prompt by examining the last line in the buffer.

        Returns:
            bool: True if at SONiC prompt, False otherwise (including GRUB, ONIE, boot stages, etc.)
        """
        delay_factor = self.select_delay_factor(delay_factor)
        try:
            # Passively read the console FIRST -- never send a key before we know the
            # state. If the DUT is in a bootloader/boot stage (e.g. a reboot autoboot
            # window while cleanup() runs), a CR here counts as "hit any key to stop
            # autoboot" and would trap the DUT, so classify from passive output and bail.
            output = ""
            for i in range(PROBE_READ_COUNT):
                if i:
                    time.sleep(READ_INTERVAL_S * delay_factor)
                output += self.read_channel()
            if BOOTLOADER_BANNER_RE.search(output):
                self.logger.warning(
                    "Console is in a bootloader/boot stage; not at a SONiC prompt")
                return False
            # Not a bootloader -> elicit the prompt (empty after login) with a CR.
            for _ in range(PROBE_READ_COUNT):
                self.write_channel(self.RETURN)
                time.sleep(READ_INTERVAL_S * delay_factor)
                output += self.read_channel()
        except Exception as e:
            self.logger.warning(f"Error reading channel: {e}, assuming not at SONiC prompt")
            return False

        if not output:
            self.logger.warning("Console buffer is empty, cannot determine prompt state")
            return False

        # Get the last line (most recent output, likely the current prompt)
        # Split by common line endings and get the last non-empty line
        lines = output.replace('\r\n', '\n').replace('\r', '\n').split('\n')
        last_line = ''
        for line in reversed(lines):
            if line.strip():
                last_line = line
                break
        else:
            self.logger.debug("No non-empty lines in buffer")
            return False

        # Check if the last line matches a SONiC prompt (admin@sonic:~$, root@sonic:~#, etc.)
        for pattern in SONIC_SHELL_PROMPT_PATTERNS:
            if re.search(pattern, last_line):
                self.logger.debug(f"Matched SONiC prompt pattern: {pattern}")
                return True

        self.logger.debug(f"Last line does not match SONiC prompt: {last_line}")
        return False

    def cleanup(self):
        """
        Cleanup console connection.
        Only send 'exit' if we're certain the DUT is at a SONiC prompt.
        This prevents issues during reboot when DUT might be in GRUB or other boot stages.
        """
        # Close an attached-only session without probing: _is_at_sonic_prompt() writes
        # to the line.
        if self.attach_only:
            pass
        # Otherwise, if we are in SONiC and the session is ready, exit to logout.
        elif self._is_at_sonic_prompt():
            self.logger.warning("At SONiC prompt, sending exit to logout")
            try:
                self.send_command(command_string="exit", expect_string="login:")
            except Exception as e:
                self.logger.warning(f"Failed to send exit command during cleanup: {e}")

        # remote_conn must be closed, or the SSH session will be kept on Digi,
        # and any other login is prevented
        self.remote_conn.close()
        del self.remote_conn
