"""Offline regressions for the CACL restart convergence check."""

import ast
from pathlib import Path
from types import SimpleNamespace

import pytest


@pytest.fixture
def restart():
    # Load the restart checks without importing integration-test fixtures.
    path = Path(__file__).resolve().parents[2] / "cacl" / "test_cacl_application.py"
    names = {"_get_caclmgrd_service_props", "_get_caclmgrd_startup_messages", "_caclmgrd_rules_quiescent"}
    tree = ast.parse(path.read_text(encoding="utf-8"))
    functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    helpers = {}
    exec(compile(ast.Module(body=functions, type_ignores=[]), str(path), "exec"), helpers)

    state = SimpleNamespace(
        tag="caclmgrd[123]",
        wchan="ep_poll",
        trailing_log="",
        has_ipv6_nat=True,
        reduce_duplicate_headers=False,
    )
    batch = "Issuing the following iptables commands:"

    def result(stdout="", rc=0):
        return {"stdout": stdout, "stdout_lines": stdout.splitlines(), "rc": rc}

    def rule_query(cmdstr, new_format=False):
        # Match SonicAsic.command's signature so unexpected Ansible kwargs fail here too.
        rules = {
            "iptables -S": "-A INPUT -p tcp -m ttl --ttl-lt 2 -m tcp --dport 1025:65535 -j ACCEPT",
            "ip6tables -S": "-A INPUT -p tcp -m hl --hl-lt 2 -m tcp --dport 1025:65535 -j ACCEPT",
            "iptables -t nat -S": "-A POSTROUTING -j SNAT --to-source 192.0.2.1",
            "ip6tables -t nat -S": "-A POSTROUTING -j SNAT --to-source 2001:db8::1" if state.has_ipv6_nat else "",
        }
        return result(rules[cmdstr])

    def host_command(cmdstr, **kwargs):
        if cmdstr.startswith("systemctl show caclmgrd"):
            return result("ActiveState=active\nSubState=running\nMainPID=123\nExecMainStartTimestampMonotonic=20")
        if cmdstr == "sudo cat /proc/123/wchan":
            return result(state.wchan)
        if cmdstr == "pgrep -P 123":
            return result(rc=1)
        if cmdstr == "sudo tail -n +2 /var/log/syslog":
            messages = ["Starting up ...", batch, "  iptables -P INPUT ACCEPT", batch]
            if dut.is_multi_asic:
                if state.reduce_duplicate_headers:
                    messages.extend([
                        "message repeated 1 time: [ Issuing the following iptables commands:]",
                        "  ip netns exec asic0 iptables -P INPUT ACCEPT",
                        batch,
                    ])
                else:
                    messages.extend([batch, "  ip netns exec asic0 iptables -P INPUT ACCEPT", batch])
            log = "\n".join(f"2026 Dec 17 10:00:00.001 dut INFO {state.tag}: {msg}" for msg in messages)
            return result(log + state.trailing_log)
        return rule_query(cmdstr)

    def get_host_or_asic(asic_id):
        return dut if asic_id is None else asic

    asic = SimpleNamespace(command=rule_query)
    dut = SimpleNamespace(
        command=host_command, shell=host_command, is_multi_asic=False,
        get_frontend_asic_ids=lambda: [0], get_frontend_asic_namespace_list=lambda: ["asic0"],
        get_asic_or_sonic_host=get_host_or_asic,
    )
    state.dut = dut
    state.converged = lambda: helpers["_caclmgrd_rules_quiescent"](dut, "10", 2)
    return state


@pytest.mark.parametrize("tag", ["caclmgrd", "caclmgrd[123]"])
def test_unrelated_startup_does_not_hide_caclmgrd_messages(restart, tag):
    restart.tag = tag
    restart.trailing_log = "\n2026 Dec 17 10:00:00.002 dut INFO procdockerstatsd: Starting up ..."
    assert restart.converged()


def test_caclmgrd_messages_with_a_different_pid_do_not_count(restart):
    restart.tag = "caclmgrd[321]"
    assert not restart.converged()


def test_old_rules_and_no_children_do_not_prove_startup_completed(restart):
    restart.wchan = "0"
    assert not restart.converged()
    restart.wchan = "do_epoll_wait"
    assert restart.converged()


def test_frontend_asic_queries_require_both_nat_families(restart):
    restart.dut.is_multi_asic = True
    restart.has_ipv6_nat = False
    assert not restart.converged()
    restart.has_ipv6_nat = True
    assert restart.converged()


def test_rsyslog_duplicate_header_reduction_does_not_timeout(restart):
    restart.dut.is_multi_asic = True
    restart.reduce_duplicate_headers = True
    assert restart.converged()
