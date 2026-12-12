# IPv6 management DNS

`ip/test_mgmt_ipv6_only.py::test_dns_ipv6_only` runs on frontend DUTs in
the existing IPv6-only management suite with `--device_type=physical`
and `--ipv6_only_mgmt`. Provision IPv6-only management and ensure the
runner can reach it before running the case. The DNS case does not use
the shared conversion fixture. It works on single-ASIC switches and
multi-ASIC line cards and skips supervisors.

Opt in with `ipv6_dns_probe`, a test setting rather than a DNS server
list or a SONiC `CONFIG_DB` field. The test reads it from the matching
`conf-name` entry in the YAML passed to `--testbed_file` (normally
`ansible/testbed.yaml`). For [issue #18167](https://github.com/sonic-net/sonic-mgmt/issues/18167),
add this alongside `topo` in the chassis entry to require a lookup
**inside the affected container** on each frontend line card:

```yaml
ipv6_dns_probe:
  container: acms
```

Use `ipv6_dns_probe: {}` to opt into host-only coverage. It does not
cover the ACMS scenario. A missing or stopped required container fails
the test without falling back to the host. The workload must share the
DUT management network namespace and expose its upstream unicast IPv6
nameservers. A private container interface named
`eth0` is not proof of line-card management connectivity. A stub-only or
translated path requires a different first-hop observation.

Eligibility does not depend on inventory DNS variables or on what the DUT
currently reports: IPv4 management or a missing IPv6 nameserver on a
designated lane must **fail**, not skip.
The default query is the standard RFC 7050 `ipv4only.arpa.` A record.
Isolated labs can instead declare their own directly served A RRset:

```yaml
ipv6_dns_probe:
  name: dns-probe.example.test.
  answers: [192.0.2.42]
```

In the selected context, the case checks that management `eth0` has IPv6
and no IPv4. It requires **both** a correct native application lookup and a
matching DNS answer from at least one configured IPv6 resolver. The
directed query binds its UDP and TCP sockets to `eth0` and verifies the
selected source. The code checks transaction ID, question, response code
and A RRset. It uses TCP directly for `use-vc` in `resolv.conf` or
`RES_OPTIONS`, or retries a truncated UDP answer over TCP. An A record
specifies the data being looked up, not the transport used. The native
lookup by itself does not identify the upstream server and may be cached.

The DNS probe itself does not change addresses or resolver settings,
reload the DUT, or restart services. Shared runner setup and sanity
checks still apply. For a focused run, pass `-a False` to `run_tests.sh`
(or omit `--allow_recover` when invoking pytest directly) to disable
automatic sanity recovery. A dual-stack transport diagnostic is not a
pass of this IPv6-only case.
