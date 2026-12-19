"""Bound read-only DF observations independently of a rebooting DUT."""

from contextlib import suppress
import logging
import multiprocessing
import os
import signal
import time

import psutil

from .state import command_json, ethernet_segment, segment_is_df


logger = logging.getLogger(__name__)
DF_QUERY_TIMEOUT = 5


class QueryCleanupError(RuntimeError):
    """Owned query processes were not proved stopped; observation must fail."""


def _query_connection(dut):
    """Keep a query-owned SSH master from being shared by another task."""
    options = getattr(getattr(dut, "host", None), "options", None)
    if options is None:
        return
    from ansible import constants
    from ansible.plugins.loader import connection_loader

    inventory = options["inventory_manager"]
    variables = options["variable_manager"]
    host_vars = variables.get_vars(host=inventory.get_host(dut.hostname))
    if host_vars.get("ansible_connection", "ssh") not in ("ssh", "ansible.builtin.ssh"):
        return
    connection_loader.get("ssh", class_only=True)
    ssh_args = constants.config.get_config_value(
        "ssh_args", plugin_type="connection", plugin_name="ssh", variables=host_vars)
    if not isinstance(ssh_args, str):
        raise RuntimeError("cannot determine effective SSH args for DF query")
    # First-option wins in OpenSSH: isolate this fork's connection without
    # changing the caller's arguments or sharing its existing SSH master.
    variables.extra_vars.update({"ansible_ssh_args": (
        "-o ControlMaster=no -o ControlPersist=no -o ControlPath=none " + ssh_args)})


def _peer_df_query(dut, esi, result, release):
    """The child owns its session; only a successfully parsed DF is true."""
    try:
        os.setsid()
        _query_connection(dut)
        observed = ethernet_segment(
            command_json(dut, "show evpn es json"), esi)
        result.send((True, observed is not None and segment_is_df(observed)))
    except Exception as error:
        result.send((False, "{}: {}".format(type(error).__name__, error)[:2048]))
    finally:
        result.close()
        # Keep the ownership root alive until cleanup identifies descendants,
        # including SSH workers that created a separate session.
        release.wait()


def _release_query(worker):
    """Stop only this child and its descendants, including separate sessions."""
    owned = []
    cleanup_errors = []
    try:
        root = psutil.Process(worker.pid)
        owned = [root]
        # Freeze parents before enumeration so late forks remain owned.
        root.suspend()
        for _attempt in range(3):
            descendants = root.children(recursive=True)
            added = [process for process in descendants if process not in owned]
            for process in added:
                with suppress(psutil.NoSuchProcess):
                    process.suspend()
            owned.extend(added)
            if not added:
                break
        else:
            cleanup_errors.append("descendant tree did not quiesce")
        # Captured identities also cover Ansible workers in separate sessions.
    except psutil.NoSuchProcess:
        pass
    except Exception as error:
        cleanup_errors.append(str(error))
    finally:
        # Signal only the child's owned session and saved process identities.
        if owned:
            try:
                with suppress(ProcessLookupError):
                    if os.getsid(worker.pid) == worker.pid:
                        os.killpg(worker.pid, signal.SIGKILL)
            except Exception as error:
                cleanup_errors.append(str(error))
        for process in reversed(owned):
            try:
                with suppress(psutil.NoSuchProcess):
                    process.kill()
            except Exception as error:
                cleanup_errors.append(str(error))
        worker.join(timeout=1)
    # The child was joined above; descendants need an identity/liveness check,
    # not an exit status. Avoid Process.wait()'s pidfd race on psutil 7.2.2
    # (https://github.com/giampaolo/psutil/issues/2715). Never treat a failed
    # wait syscall as proof that a process stopped.
    deadline = time.monotonic() + 1
    while True:
        live = []
        for process in owned:
            try:
                if process.is_running() and process.status() != psutil.STATUS_ZOMBIE:
                    live.append(process.pid)
            except psutil.NoSuchProcess:
                pass
        remaining = deadline - time.monotonic()
        if not live or remaining <= 0:
            break
        time.sleep(min(0.01, remaining))
    if worker.is_alive() or live or cleanup_errors:
        raise QueryCleanupError("DF query cleanup failed: live={} errors={}".format(
            live, cleanup_errors))


def bounded_peer_is_df(dut, esi, timeout=DF_QUERY_TIMEOUT):
    """Bound the whole host call, including SSH setup and native command."""
    from tests.common.helpers.parallel import fix_logging_handler_fork_lock

    # Register fork-safe logging handlers; run Ansible signal setup in the
    # child main thread rather than the observer thread.
    fix_logging_handler_fork_lock()
    context = multiprocessing.get_context("fork")
    receive, send = context.Pipe(duplex=False)
    release = context.Event()
    worker = context.Process(target=_peer_df_query, args=(dut, esi, send, release))
    primary = None
    try:
        worker.start()
        send.close()
        if not receive.poll(timeout):
            raise RuntimeError("DF query on {} exceeded {}s".format(
                dut.hostname, timeout))
        try:
            success, value = receive.recv()
        except EOFError as error:
            raise RuntimeError("DF query on {} exited without a reply".format(
                dut.hostname)) from error
        if not success:
            raise RuntimeError("DF query on {} failed: {}".format(
                dut.hostname, value))
        return value is True
    except BaseException as error:
        primary = error
        raise
    finally:
        send.close()
        receive.close()
        if worker.pid is not None:
            try:
                _release_query(worker)
                worker.close()
            except Exception as error:
                if primary is not None:
                    raise QueryCleanupError("{}; additionally, {}".format(
                        primary, error)) from primary
                raise QueryCleanupError(str(error)) from error


def observe_peer_df(peer, dut, esi, stop, gate, observed_roles, errors, fatal_errors):
    """Sample only the selected survivor, after the reboot observation gate."""
    while not stop.is_set():
        if not gate.wait(timeout=0.1):
            continue
        if stop.is_set():
            return
        try:
            if bounded_peer_is_df(dut, esi):
                observed_roles.append(peer)
        except QueryCleanupError as error:
            detail = "{:.3f}: {}".format(time.monotonic(), error)
            errors.append(detail)
            fatal_errors.append(detail)
            logger.exception("Peer DF observer cleanup failed: %s", detail)
            return
        except Exception as error:
            detail = "{:.3f}: {}".format(time.monotonic(), error)
            errors.append(detail)
            logger.warning("Peer DF observation failed: %s", detail)
        if stop.wait(timeout=2):
            return
