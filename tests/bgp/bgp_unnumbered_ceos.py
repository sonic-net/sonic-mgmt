"""Run EOS commands through a cEOS container on its inventory server."""
import ipaddress
import json
import re

from tests.common.helpers.assertions import pytest_assert


class CeosDockerHost:
    def __init__(self, server, vm_set, vm_name, allow_config=False):
        pytest_assert(
            isinstance(vm_set, str) and re.fullmatch(r"[a-zA-Z0-9_.-]+", vm_set),
            "cEOS Docker transport requires a valid testbed group-name",
        )
        pytest_assert(re.fullmatch(r"VM\d+", vm_name), "Invalid cEOS VM name")
        self.server = server
        self.container = "ceos_{}_{}".format(vm_set, vm_name)
        self.allow_config = allow_config

    def _run(self, cli, require_output=True):
        result = self.server.command(
            argv=["docker", "exec", self.container, "FastCli", "-p", "15", "-c", cli],
            module_ignore_errors=True,
        )
        text = result.get("stdout", "")
        error = result.get("stderr", "") or next(
            (line for line in text.splitlines() if line.lstrip().startswith("%")), ""
        )
        pytest_assert(
            result.get("rc") == 0 and not error and (text.strip() or not require_output),
            "cEOS CLI failed on {} / {} (rc={}): {}".format(
                self.server.hostname, self.container, result.get("rc"), error,
            ),
        )
        return text

    def eos_command(self, commands):
        outputs = []
        for item in commands:
            command, output = (item, "text") if isinstance(item, str) else (item["command"], item["output"])
            pytest_assert(
                (re.fullmatch(r"(?:show|ping) [^\r\n;|\x00]+(?: \| section router bgp)?", command)
                 or self.allow_config and output == "text" and re.fullmatch(
                     r"(?:copy running-config |dir )flash:sonic-mgmt-bgp-unnumbered-[0-9a-f]{32}\.cfg", command,
                 ))
                and output in ("text", "json"),
                "cEOS Docker transport accepts only show, ping or explicitly enabled snapshot commands",
            )
            cli = command + (" | json" if output == "json" else "")
            text = self._run(cli)
            if output == "json":
                try:
                    decoded = json.loads(text)
                except ValueError as exc:
                    raise ValueError("Invalid cEOS JSON from {} for {!r}".format(self.container, command)) from exc
                pytest_assert(isinstance(decoded, dict), "Expected a cEOS JSON object for {!r}".format(command))
                outputs.append(decoded)
            else:
                outputs.append(text)
        return {"stdout": outputs}

    def eos_config(self, lines, parents=None):
        pytest_assert(self.allow_config, "cEOS Docker configuration requires explicit opt-in")
        parents = [parents] if isinstance(parents, str) else parents or []
        pytest_assert(
            all(re.fullmatch(r"[^\r\n;|\x00]+", line) for line in [*parents, *lines]),
            "Expected individual cEOS configuration lines",
        )
        for line in lines:
            self._run("\n".join(["configure terminal", *parents, line]), require_output=False)
        return {}

    def eos_session_commands(self, commands):
        pytest_assert(self.allow_config, "cEOS candidate validation requires explicit opt-in")
        pytest_assert(
            commands and re.fullmatch(r"configure session SM_CHECK_[0-9a-f]{16}(?: abort)?", commands[0])
            and all(re.fullmatch(r"[^\x00-\x1f\x7f;|]+", line) for line in commands)
            and all(not re.match(r"\s*commit(?:\s|$)", line, re.IGNORECASE) for line in commands),
            "Expected uncommitted cEOS candidate session commands",
        )
        self._run("\n".join(commands), require_output=False)

    def get_route(self, prefix):
        network = ipaddress.ip_network(prefix)
        command = "show {} bgp {}".format("ip" if network.version == 4 else "ipv6", network)
        return self.eos_command([{"command": command, "output": "json"}])["stdout"][0]
