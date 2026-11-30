# IPv6 management DNS

`ip/test_mgmt_ipv6_only.py::test_dns_ipv6_only` runs on frontend DUTs in
the existing IPv6-only management suite. It works on single-ASIC switches
and multi-ASIC line cards; it does not assume that every ASIC namespace
hosts a DNS client.

`ipv6_dns_probe` is an optional test setting, not a DNS server list or a
SONiC `CONFIG_DB` field. The test reads it from `tbinfo`: the matching
`conf-name` entry in the YAML passed to `--testbed_file` (normally
`ansible/testbed.yaml`). For [issue #18167](https://github.com/sonic-net/sonic-mgmt/issues/18167),
add this alongside `topo` in the chassis entry to require a lookup
**inside the affected container** on each frontend line card:

```yaml
ipv6_dns_probe:
  container: acms
```

The host is used only when no workload is specified. A missing or stopped
required container fails the test; there is no fallback to the host. The
workload must share the DUT management network namespace and expose its
upstream unicast IPv6 nameservers. A private container interface named
`eth0` is not proof of line-card management connectivity. A stub-only or
translated path requires a different first-hop observation.

The case is eligible when the lab inventory's `dns_servers` declares an
IPv6 server, or when the testbed provides an `ipv6_dns_probe` mapping.
On a pre-provisioned `--ipv6_only_mgmt` lane, the case uses the deployment's
`dns_servers_ipv6` override, falling back to `dns_servers` only when the
override is absent. It uses the DUT as-is and fails if IPv4 management is
still present; the connection flag alone is not proof of IPv6-only operation.
Eligibility does not depend on what the DUT currently reports: losing
the IPv6 nameserver on a designated lane must **fail**, not skip.
The default query is the standard RFC 7050 `ipv4only.arpa.` A record.
Isolated labs can instead declare their own directly served A RRset:

```yaml
ipv6_dns_probe:
  name: dns-probe.example.test.
  answers: [192.0.2.42]
  # Optional: container (the required workload) and interface (default: eth0)
```

In the selected context, the case checks that management has IPv6 and no
IPv4, then requires **both** a correct native application lookup and a
matching DNS answer from at least one configured IPv6 resolver on the
management route. The directed query binds its IPv6 management source;
the code checks transaction ID, question, response code and A RRset, and
retries a truncated UDP answer over TCP. An A record specifies the data
being looked up, not the transport used. The native lookup by itself
does not identify the upstream server and may be cached.

The DNS probe never changes resolver settings or restarts services. The
suite's shared IPv6-only fixture can change management addresses and
reload **all DUTs on the selected bed**. For focused verification, hold
the whole bed, verify recovery access, and check baseline health after
teardown. A dual-stack transport diagnostic is useful but is not a pass
of this IPv6-only case.
