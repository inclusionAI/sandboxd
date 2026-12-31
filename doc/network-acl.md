# Per-sandbox network ACL

Sandboxd can enforce an IPv4 packet policy and a DNS name policy for each
sandbox. Packet ACL and NAT enforcement use the same selected backend:
native netfilter for `iptables`, or TC eBPF for `bpfnat`. The managed DNS
proxy is shared by both backends.

This feature is disabled by default. Enable it on a drained node:

```toml
[plugin.network]
enable_network_acl = true
dns_proxy_concurrency_limit = 256
dns_proxy_per_sandbox_concurrency_limit = 16
```

Enabling it initializes the selected packet backend and a DNS proxy on `sandbox0:53`. For runtimes that support network ACLs, sandboxd manages each sandbox's `/etc/resolv.conf` so policies can be added later without restarting the sandbox. A sandbox with no policy has no ACL hooks and its traffic remains unrestricted. `SetNetworkPolicy` can install a policy at any time after that sandbox reaches the running state.

Runc retains its private network namespace and ephemeral veth. Both packet backends bind the host end, never the peer in the guest. With ACLs enabled the daemon registers the endpoint before launch even for an empty policy. Drain existing runc sandboxes before upgrading an ACL-enabled node, since earlier daemons did not register these owners.

Without a policy runc still uses direct DNS. Sandboxd binds a private read-only copy of the direct resolver, switches its contents to managed DNS for a nonempty policy, and restores direct DNS on clear. A failed replacement rolls back the file. Startup reconciles the file with persisted ACL state. Applications that cache resolver settings may need to reload them. If a caller owns the resolver mount, direct DNS is retained and a subsequent nonempty policy is rejected.

The private resolver is a snapshot. Changes to the host file take effect on the next policy reconciliation or daemon recovery. Existing applications that cache resolver settings must reload them. Sandboxd writes managed DNS before enabling the ACL and restores direct DNS after clearing it. A missing or non-regular resolver source fails the update before policy changes. If restoring direct DNS fails during a clear, sandboxd returns INTERNAL and rolls back the kernel and stored policy. A rollback failure is included in the error. Check the effective policy in that case and retry after restoring filesystem health.

Recovery skips stale runc metadata only if the ACL owner is gone and a successful runtime inventory also confirms absence. A live or ambiguous instance with missing ACL state or an externally removed host veth still blocks recovery. Drain the affected runtime and reconcile its recorded network resources before restarting. Never reuse the address while ownership is uncertain.

When ACLs are disabled, all runtimes use direct DNS. These sandboxes use `plugin.runtime.direct_resolv_conf_path` when set, otherwise `plugin.runtime.resolv_conf_path`, unless an existing runtime or explicit mount owns the resolver destination. The direct override does not change the managed DNS proxy's upstream or generated resolver files. See [Resolver sources](runtime.md#resolver-sources) for precedence, namespace reachability, and update limitations.

Do not enable the feature while the node has existing sandboxes. Their stored
ACL bindings do not exist yet, so sandboxd deliberately fails startup instead
of silently treating them as unrestricted. Drain the node first, enable the
configuration, and then start new sandboxes.

## Host requirements

Both backends require an unused TCP and UDP port 53 on the `sandbox0` address
and at least one usable `nameserver` in sandboxd's configured
`resolv_conf_path` (or `/etc/resolv.conf` by default).

The `iptables` backend additionally requires:

- the `iptables`, `ip6tables`, and `ipset` userspace commands;
- the IPv4/IPv6 filter-table, `br_netfilter`, `xt_physdev`, conntrack and
  conntrack-netlink, connmark/CONNMARK, and timeout-capable `hash:ip` ipset
  kernel facilities;
- both `net.bridge.bridge-nf-call-iptables=1` and
  `net.bridge.bridge-nf-call-ip6tables=1` in sandboxd's network namespace; and
- permission to manage filter chains and delete conntrack entries for policy
  replacement, including the `connmark` match and `CONNMARK` target.

Initialization probes the IPv4 anti-spoof and IPv6 physdev rules plus the
required ipset type, so a node with missing kernel support fails readiness
before accepting sandboxes.

The `bpfnat` backend instead requires:

- Linux 5.17 or newer for `bpf_loop`, with eBPF `SCHED_CLS`, hash, LRU hash,
  and TC `clsact` support;
- a writable, mounted bpffs at `/sys/fs/bpf`, or permission for sandboxd to
  mount it there; and
- permission for sandboxd to load BPF programs, pin maps, and manage TC
  filters on sandbox host endpoints.

The selected NAT backend keeps its own prerequisites. In particular, a
`bpfnat` host setup must provide `net.ipv4.ip_forward=1` and, when local DNAT
is enabled, `net.ipv4.conf.all.rp_filter=0`. Sandboxd sets
`net.ipv4.conf.sandbox0.rp_filter=0` and
`net.ipv4.conf.sandbox0.accept_local=1` when it creates the bridge; it does not
silently change the two host-wide settings. See
[the bpfnat notes](../bpf/bpfnat/README.md) for the complete backend setup.

For an ACL-enabled sandbox, a request-provided mount that owns `/etc/resolv.conf` is rejected because it could bypass managed DNS. Search domains and resolver options from the host resolver file are retained.

## API

`StartRequest.network_policy` installs the initial policy. The
`SetNetworkPolicy` RPC atomically replaces the complete policy of a running
sandbox:

```protobuf
SetNetworkPolicyRequest {
  sandbox_id: "example"
  network_policy: {
    schema_version: 2
    traffic: {
      ingress_default_action: NETWORK_POLICY_ACTION_ALLOW
      egress_default_action: NETWORK_POLICY_ACTION_DENY
      mode: TRAFFIC_POLICY_MODE_STATEFUL
      rules: {
        action: NETWORK_POLICY_ACTION_ALLOW
        direction: NETWORK_DIRECTION_EGRESS
        protocol: NETWORK_PROTOCOL_TCP
        peer: {
          domain: "*.example.com"
          port_range: { first: 443 last: 443 }
        }
        priority: 200
      }
    }
  }
}
```

For schema v1/v2, sending no `network_policy` in `SetNetworkPolicyRequest` clears the current
policy. It also removes the sandbox's ACL filters, returning it to the
unrestricted fast path while preserving its registration for future updates.

Schema v2 traffic rules match direction and protocol plus optional
remote-peer and sandbox-side endpoints. An omitted `peer` matches any remote
address and port. A peer may select one canonical IPv4 CIDR, one exact or
leading-wildcard domain, and an inclusive peer port range. Domain peers are
valid only on egress. `sandbox_port_range` is the destination interval on
ingress and the source interval on egress. Port ranges are valid only for TCP
or UDP. At most 256 traffic rules are accepted.

Use egress default `DENY` with `ALLOW` rules for an allowlist, or default
`ALLOW` with `DENY` rules for a denylist. Ingress has its own default. Higher
priority wins when several rules match, and `DENY` wins an equal-priority tie.
Priority zero selects the user default of 100. Integrations reserve priority
`UINT32_MAX` for platform control and published-port rules; public AKernel
clients therefore limit user priorities to `UINT32_MAX - 1`.

`TRAFFIC_POLICY_MODE_STATEFUL` admits reply traffic for an allowed TCP, UDP,
or ICMP flow and the related ICMP errors required for diagnostics and path
MTU discovery. `TRAFFIC_POLICY_MODE_STATELESS` evaluates every direction
independently. Schema v2 defaults an unspecified mode to stateful. The legacy
schema retains stateless-by-default behavior and its exact `address`, `port`,
`sandbox_port`, shared `default_action`, and deny-wins matching semantics.

The current packet-policy scope is IPv4. IPv6 is dropped while either a traffic
or DNS policy is active; this prevents an IPv6 resolver from bypassing DNS
enforcement. ARP remains allowed. Arbitrary non-IP Ethernet protocols are
outside the portable ACL contract; the TC eBPF backend drops them, while an
iptables deployment must provide any required raw-L2 isolation separately.
IPv4 header options and fragments are supported. With bpfnat, the first
fragment records the ACL and NAT decision and later fragments reuse it; an
out-of-order fragment with no recorded first fragment is dropped. A fragment
authorization derived from DNS in ordinary ACL mode never outlives that DNS
grant. Selective TCP follows the flow lifetime described below. Native netfilter supplies the equivalent fragment and
connection tracking in iptables mode. Its policy hooks match the sandbox's
assigned IPv4 address on both routed and bridged paths. Companion hooks bound
to the physical bridge port drop packets whose source or destination address
does not match that endpoint, so address spoofing cannot bypass the
per-sandbox policy. v1 supports exact IP addresses, not CIDRs or port ranges.

## Selective delivery (schema v2, opt-in)

For runsc or runc with IPv4, choose `nat_backend = "bpfnat"` or `nat_backend = "iptables"` and set `enable_network_acl = true` and `selective_egress_port = 15080` in the network plugin. Zero disables delivery. The node requires nftables with IPv4 TPROXY, iproute2 with `ss --inet-sockopt`, and a trusted, separately deployed TCP listener on `0.0.0.0:15080` with `IP_TRANSPARENT` in the bridge namespace. Protect that listener from ordinary host and remote access. Reserve mark bits 24–26, routing table 31901, priorities 10901–10902 and the `ip sd_delivery` table. Drain before changing the port, replacing the bridge or rolling back to an older daemon.

For bridge-only listeners, set `bridge_control_port = 19003` and bind the authenticated runtime control service to the actual bridge IPv4 and this port. This requires ACL and nftables even with selective delivery disabled. The dedicated `ip sd_control` input guard permits registered sandbox source IPs arriving on the original bridge. Application authentication is still required. With selective delivery enabled, the exact control endpoint joins the trusted list, subject to ACL. Bind the transparent listener to the same IPv4 at `selective_egress_port`. Direct connections to this listener are dropped. TPROXY preserves the original destination, including external services using either port. A wildcard listener cannot advertise readiness in this mode.

The guard persists across daemon shutdown while the control service may still be running. Drain and stop the listeners before changing modes. Start sandboxd once with `bridge_control_port = 0` to remove its guard before downgrading. Zero is the default and retains wildcard delivery.

At manager startup sandboxd installs one IPv4 nftables delivery table and policy routes per node network namespace. Neither backend requires CONFIG_NFT_BRIDGE_META or bridge broute. The daemon recognizes its old bridge table for cleanup only. Drain selective sandboxes before upgrading from the bridge-based implementation or changing NAT backends.

- With bpfnat, the existing TC ACL program marks and redirects authorized IPv4 packets for selective endpoints. Map updates still select DIRECT, PROXY or reply delivery. Ordinary ACLs retain their existing path.
- With iptables, use matching iptables and ip6tables save/restore tools, br_netfilter, ipset and conntrack. Selective endpoints also need TC clsact, flower, skbedit and mirred (`sch_ingress`, `cls_flower`, `act_skbedit`, `act_mirred`). Reserve ingress priority 31901 on their host ports, connmark bit 2 alongside the ACL role bits and packet mark bits 24–26 across the namespace. The iptables backend loads no eBPF programs. Ordinary ACLs need no TC filter.

For each selective endpoint, IPv4 traffic enters the bridge master directly at L3. This preserves the transparent socket across PREROUTING and prevents L2 switching between sandboxes. The IPv4 FORWARD hook blocks marked packets routed back to that bridge. With iptables, flower matches the host port and source IPv4 address, skbedit sets PACKET_HOST and mirred redirects to the master ingress. Packets that miss the redirect and arrive via br_netfilter are dropped for the enrolled source. The mangle PREROUTING chain matches TCP SYNs against CIDRs, ports and separate delivery ipsets. Only the filter chains use timed ipsets for DNS authorization. TPROXY runs at mangle priority plus one. Its mark selects a socket without granting permission. INPUT or FORWARD still evaluates the original destination, and OUTPUT or FORWARD validates replies. Managed DNS and trusted services remain subject to their existing restrictions.

TC redirects skip normal bridge MAC learning. Sandboxd pins the assigned guest MAC to its bridge port while selective delivery is active and releases it on policy removal or teardown. When switching away from PROXY, sandboxd records the pending removal with the replacement policy so that recovery can finish it on the same port and guest MAC. Both delivery policy rules are scoped to the sandbox bridge. For nodes testing an earlier iptables preview with unscoped routes, drain and disable delivery with the previous binary before upgrading. Foreign or mismatched routing rules block startup.

On iptables, a changed selective policy temporarily blocks **both directions** for that sandbox while scanning the node's IPv4 conntrack table. Larger tables can cause a longer pause and retransmissions even on surviving control or SSE streams. Schedule frequent policy changes accordingly. Unchanged selective policies repair the selector without this scan. The bpfnat path uses endpoint generations without that node-wide scan.

The listener check requires one transparent IPv4 socket at the configured address. Device-qualified, IPv6-only and multiple reuse-port listeners are outside this contract. The bridge control guard is monitored even when selective delivery is off.

On DNS changes the iptables backend retains selective TCP conntrack entries. A policy replacement checks affected TCP tuples against the new rules, unexpired grants and retained delivery addresses while the filter dispatchers block traffic. Revocation or a different path requires a fresh SYN. Removing the last PROXY rule blocks tracked proxy tuples in the ordinary ACL. Restore retires application flows. For the same sandbox, IP, port name and interface index, an existing DIRECT control connection to a trusted node endpoint can survive if the restored ACL still authorizes it. Teardown purges all endpoint connections before address reuse. Linux reassembles IPv4 fragments before the TCP decision, so incomplete datagrams cannot open a stream. Fragment queuing and timeouts follow Linux conntrack.

Startup records ownership in the node store before changing routes. Keep this store across restarts. A retry reconciles interrupted installs. After draining, restart with port zero to remove owned routes and the table, even if it is already missing. A node that never enabled delivery needs no additional tools. Startup failure preserves recovered leases, TAPs and the bridge for retry; the daemon's DNS proxy is unavailable while it is down.

Removing the last PROXY rule does not transfer cached permissions into the ordinary ACL. While a proxy flow is tracked, its old packets cannot switch to DIRECT without a new SYN. Clearing a policy reports TC detach errors and attempts to restore the previous policy and filters; retry the clear after correcting the error.

Every five seconds the node checks the listener, bridge, rules and routing. It also repairs missing TC attachments for live selective endpoints using their current binding. Admission reads the cached result. A conflict or failed repair makes selective delivery unavailable until a successful check. With iptables, a missing redirect blocks the affected source until repair. Removing the last PROXY rule detaches the flower filter and removes a sandboxd-created clsact only if both directions are empty. Keep host TC under sandboxd control. With bpfnat, removing an ACL program externally can leave traffic unclassified until repair. A marked proxy flow cannot fall back to direct delivery.

Use the existing schema v2. Without PROXY, the existing defaults, stateless mode, DNS-only policies and ordinary replacement semantics are unchanged. No per-sandbox enrollment is needed.

Before sending PROXY in either `StartRequest.network_policy` or `SetNetworkPolicy`, call `ListAvailableRuntimes({})` on the target daemon and require `selective_egress_v1 = true` on the requested runtime entry. Refresh discovery on reconnect or node change. An older daemon may silently ignore the new field and interpret the rule as an ordinary ALLOW. If the capability is absent or false, do not send the policy or strip delivery. The new daemon rejects unsupported PROXY requests with `FAILED_PRECONDITION`. Removing the last PROXY remains possible if the listener is unavailable. Use a distinct sandbox ID for each run.

Example network policy (protobuf text format):

```textproto
schema_version: 2
traffic {
  ingress_default_action: NETWORK_POLICY_ACTION_DENY
  egress_default_action: NETWORK_POLICY_ACTION_DENY
  rules {
    action: NETWORK_POLICY_ACTION_ALLOW
    direction: NETWORK_DIRECTION_EGRESS
    protocol: NETWORK_PROTOCOL_TCP
    peer { domain: "api.example.test" port_range { first: 443 last: 443 } }
    delivery: PROXY
  }
  rules {
    action: NETWORK_POLICY_ACTION_ALLOW
    direction: NETWORK_DIRECTION_EGRESS
    protocol: NETWORK_PROTOCOL_TCP
    peer { domain: "cdn.example.test" port_range { first: 443 last: 443 } }
    delivery: DIRECT
  }
}
```

PROXY requires stateful mode and accepts either egress default. Under default ALLOW, a caller may add a priority 1 ALLOW + PROXY for a fixed endpoint: every explicit DENY has at least this priority and wins a tie. Do not omit priority (zero normalizes to 100) or synthesize such an allowance under default DENY. Selective mode still restricts bridge and local services as described below. Only outbound TCP ALLOW rules can specify delivery. PROXY requires a domain or CIDR and a peer port interval, without a local port constraint. The normal ACL priority and DENY tie-break apply first. Among matching rules for an allowed endpoint, any active PROXY requirement wins, even if a higher-priority DIRECT rule also matches. DIRECT (default) does not force a bypass. DNS authorization and TTLs stay local. Egress must separately validate the request and original destination, including ordinary domains sharing a proxied IP. Sandboxd performs no HTTP/TLS processing, credential injection or cross-connection binding.

A domain PROXY rule remembers the IPv4 addresses learned for that sandbox. When an answer expires or a new answer replaces it, the old address loses its DNS authorization immediately. If the current ACL independently allows a new TCP connection to that address and port, sandboxd still routes it to the proxy. A client can therefore reconnect using its cached address. The same behavior applies to other services sharing or reusing that address and port. A denied connection stays denied.

Live grants and delivery history share the existing limit of 4096 (query name, IPv4 address, rule) entries per sandbox. Relearning the same address refreshes its position. When space is needed, sandboxd evicts delivery-only entries in order of their last successful DNS observation. TCP traffic does not refresh that order. Live grants retain priority, and a DNS update that exceeds the limit with live grants alone still fails. Unobserved or evicted addresses may go DIRECT under default ALLOW. Use complete, stable CIDR coverage when proxying is mandatory.

The bpfnat backend shares `DOMAIN_V3_MAP` across the node. At capacity, sandboxd rolls back the failed insert and checks whether it can cover the entire shortfall before reclaiming any keys. It considers the requesting sandbox first, then other idle sandboxes. Within each sandbox the oldest delivery-only peers go first. A single unexpired rule protects the entire peer. Policy replacement and restore account for both generations, including records that expired before the last sweep could run. If there is insufficient history, the update fails and the previous routes remain in place. Otherwise sandboxd retries once, persists the affected owners in one batch and rolls back changes on failure. An unrelated DNS question leaves the sandbox record untouched. A matching empty answer still retires the grant.

At startup, sandboxd reads the pinned domain keys once and groups them by interface, including keys left by interrupted updates. Successful inserts and deletes maintain this in-memory index. Retiring a generation or removing an endpoint visits only that interface's domain keys. Failed deletes stay indexed for retry.

With `[plugin.node_resource]` enabled, the node collector samples occupied keys and capacity as `node.bpf.map.entries` and `node.bpf.map.max_entries` directly from the kernel map. The cumulative counters `node.bpf.map.history.evictions` and `node.bpf.map.update.failures` count committed peer evictions and failed kernel writes, including recovered attempts. Group by `host.name` and `map_name`. The failure reason is `capacity` or `other`. Nodes using iptables have no series for this map.

On bpfnat, TC classifies outbound packets and replies separately. Proxy packets enter the bridge master's receive path directly so bridge netfilter cannot consume the transparent socket assignment early. PREROUTING selects the socket without rewriting the destination; only successful assignments receive the local route. A lower-priority prohibit rule blocks fallback to the main table. Selective mode blocks lateral bridge forwarding and arbitrary local services. Managed DNS remains local. Other IP protocols are not proxied.

For node control services, configure `trusted_local_endpoints = ["10.88.0.1:19003"]` under `[plugin.network]`. Use exact node IPv4 addresses and TCP ports, not wildcards, DNS port 53 or the transparent listener. Drain before changing the list. When managed GuestPull is enabled, sandboxd automatically includes its bridge IPv4 address on TCP 15272 for both registry and snapshot requests. The list applies to the whole node, not a tenant: services must authenticate callers. It only admits ACL-authorized DIRECT packets from the bridge to those local sockets. A conflicting PROXY selection is dropped, not silently forwarded or converted to DIRECT. The trusted list grants no extra ACL permission.

On bpfnat, a live policy replacement preserves the current selective TCP registration. On recovery, the existing cleanup pass retires the previous pinned TCP incarnation for that interface together with the old policy generation.

For a live selective-to-selective TC update, sandboxd stages the changed selectors and their observed domain addresses, then publishes the new generation without blocking traffic for a connection-table walk. A SYN always uses the published policy. On the first subsequent packet of an established flow, TC keeps an unaffected decision or checks the new rules. A denial or a change of path requires a new connection. Natural DNS expiry alone does not revoke an established connection.

The existing cleanup pass after publication records continuity for idle connections without writing back live TCP entries. If an idle flow spans several updates and continuity cannot be established (for example, after eviction), it must reconnect. Regranting access does not revive a revoked flow. The cleanup pass still contributes to the API latency as the node fills up; its duration is not an endpoint-wide traffic pause.

With bpfnat, IPv4 TCP fragments use the existing fragment tracker in both directions. The first fragment must include the fixed TCP header and pass normal authorization. TC stores its delivery path (DIRECT, PROXY or reply), DNS epoch and deadline under the existing key: policy generation, endpoint ifindex, source and destination IPv4 addresses, IP ID, protocol and direction. Later fragments have no ports. They repeat the same marking and redirect decision without refreshing state. Linux reassembles proxy traffic before TPROXY socket selection; the proxy receives a TCP stream. Managed DNS remains local.

The entry lasts at most 30 seconds. Missing first fragments, eviction, timeout and policy generation changes drop subsequent fragments. DNS updates do not split selective TCP datagrams across paths. TC does not queue out-of-order fragments or switch an in-flight datagram to DIRECT. Ordinary ACLs retain their existing fragment checks. The separate bpfnat NAT fragment map does not change.

### Updating a policy

`SetNetworkPolicy` takes the sandbox ID and a complete replacement policy. Success returns the original empty response. The caller must serialize updates for the same sandbox, including retries and changes of controller ownership. After a timeout, reconcile the latest desired policy rather than replaying an obsolete request. The local per-sandbox lock serializes execution, not business intent.

To change an existing allowed endpoint from DIRECT to PROXY, submit the complete v2 policy with `delivery: PROXY` on that rule. To reverse it, omit delivery on the rule. When either policy contains PROXY, sandboxd re-evaluates the same sandbox's unexpired DNS observations under the new rules, without extending TTLs. Delivery history survives rule reordering and daemon recovery for the same sandbox. It is removed on teardown, when the DNS policy blocks the question, or when the matching domain pattern, PROXY delivery or port range is removed or changed. Adding a selector cannot revive an expired observation. Previously unobserved domains require a new DNS query. Ordinary replacements without PROXY on either side continue to clear learned grants.

Example: revoke all external access. Keep a v2 traffic policy with both defaults DENY and no rules. Clearing the whole policy removes ACL enforcement; it is not a deny-all operation.

```textproto
sandbox_id: "sandbox-001"
network_policy {
  schema_version: 2
  traffic {
    ingress_default_action: NETWORK_POLICY_ACTION_DENY
    egress_default_action: NETWORK_POLICY_ACTION_DENY
  }
}
```

The generation is internal to sandboxd. It scopes kernel state and can advance on recovery. Reapplying an identical active PROXY policy leaves it unchanged; ordinary replacements still advance it. Neither the request, the response nor `List` exposes a generation. Do not reuse a sandbox ID while stale writes can still arrive. Egress must acknowledge its own policy and revoke queued operations and sessions independently.

For selective TCP, a new SYN uses the current ACL and unexpired DNS grants for permission. Retained addresses can only select the delivery path. DNS learning, rotation and expiry leave the path of an established connection intact, including a DIRECT connection that predates the DNS answer. During a live selective policy update, sandboxd preserves the previous decision if the rules affecting that tuple have not changed. A relevant change checks permission and path before traffic resumes. Revocation or a path change requires a new SYN. This packet filter cannot cancel work already accepted upstream.

Separately, to distinguish unrelated domains on the same port during policy updates, sandboxd remembers up to 4096 distinct name and address pairs for the live registration. This in-memory history only identifies potentially affected flows. It never authorizes a connection or renews a grant. Shared addresses can make multiple names relevant. If the bound is exceeded, any changed domain rule matching the direction and ports is treated as potentially relevant.

The bpfnat backend applies the same conservative check for one policy generation if the shared `TCP_DOMAINS` map fills during staging. It discards the partial peer masks and checks all matching directions and ports against the new policy. An established connection may need to reconnect if its permission or path cannot be confirmed. The next update tries precise matching again. The policy delta in `TCP_CHANGES` remains mandatory.

## DNS policy

A DNS denylist for `github.com` and all of its subdomains looks like:

```protobuf
DNSPolicy {
  default_action: NETWORK_POLICY_ACTION_ALLOW
  rules: {
    action: NETWORK_POLICY_ACTION_DENY
    pattern: "github.com"
  }
  rules: {
    action: NETWORK_POLICY_ACTION_DENY
    pattern: "*.github.com"
  }
}
```

Names are matched case-insensitively. A leading `*.` matches descendants but
not the suffix itself, so the two rules above are intentionally separate.
Only exact names and a leading `*.` suffix pattern are supported. International
names are normalized to ASCII punycode. Underscores are accepted in generic
DNS owner names, including service-discovery names such as
`_grpc._tcp.example.com`. A multi-question DNS request is refused if any
question is denied, and `DENY` wins over overlapping `ALLOW` rules.

The proxy supports UDP and TCP DNS and returns `REFUSED` for a blocked query.
For a schema v2 domain traffic rule, the original allowed query authorizes
IPv4 answers reached through its complete CNAME chain. Sandboxd installs
generation-scoped address grants with the answer TTL, clamped to 1..3600
seconds. Resolving that original name again with an A or ANY query atomically
replaces its previous IPv4 grants; parallel AAAA and other non-IPv4 queries do
not revoke them. Except for live selective TCP, expiration or replacement deletes connection state that
depended on the changed grant. A query not covered by a domain traffic rule may
still resolve when the DNS policy allows it, but its answer creates no packet
authorization. A domain traffic rule activates the managed DNS path even when
the policy has no separate `dns` section.

Domain traffic rules ultimately enforce at IPv4 and transport layers. During a
grant's lifetime, another virtual host sharing the same address and allowed
port is not distinguishable by this ACL; use an application proxy when
hostname-level isolation is required.

The proxy does not otherwise cache answers. Before allocating a handler
goroutine or an upstream socket, it enforces the configured global and
per-sandbox concurrency limits. Zero-valued limits use the safe defaults
shown above. Excess UDP requests receive `SERVFAIL`, while excess TCP
connections are closed immediately; work is never queued without a bound.
When managed DNS is active, the packet backend permits DNS only to
`sandbox0:53`, preventing plain DNS bypass through a different resolver.
DNS-over-HTTPS and direct connections to a previously known IP are outside
DNS-policy scope; combine a DNS policy with a traffic policy when those paths
must also be restricted.

## Lifecycle and recovery

Operations on different sandbox endpoints run concurrently. Registration, policy replacement, DNS observations and removal serialize per endpoint; ID, IP and interface ownership remain reserved until kernel cleanup and durable deletion finish. Orphan reclamation claims only the selected incarnation while it remains orphaned. Concurrent deletes of one endpoint join the same result. Service policy updates and deletion also share a per-sandbox lifecycle lock, keeping the checked instance alive until its policy write finishes. Recovery and shutdown drain in-flight endpoint operations. The service tracks starting ACL owners in memory and includes them in the retained set during recovery. Registration, runtime startup and rollback run outside the service recovery barrier; the ACL manager still serializes its own mutations with reconciliation. The per-sandbox lifecycle lock protects metadata publication and its handoff from the starting-owner set against deletion and ID reuse. Only the in-memory owner-set mutations take the shared recovery barrier; metadata I/O stays outside it. Recovery sees either a retained owner or its published metadata. Failed starts retain their owner through rollback and remove it before releasing their sandbox ID. Runtime deletion and filesystem teardown also remain outside the recovery barrier. Recovery queues for exclusive access at both the service and ACL-manager layers within the inventory deadline. Later readers wait behind the queued recovery instead of indefinitely postponing it. Cancellation removes the queued wait and releases any outer service lock, so healthy operations can continue even while an older manager operation is still running. Once ACL reconciliation begins, its kernel and durable changes finish together.

The production bbolt store keeps one database handle and persists ACL entries as independent records in `networkACLEntries.v1`. Record writes wait for durable commit and collect for up to 1 ms, with at most 128 pending batch participants. Legacy whole-table ACL state migrates atomically, and its format marker prevents older readers from creating a separate state history. If rollback is required, drain the node and take a compatible metadata backup before upgrading; an older binary cannot use the migrated ACL database. Custom stores without record support retain serialized whole-table persistence.

When runsc inventory is temporarily unavailable during service startup, its retained ACL owners are quarantined instead of aborting all-backend initialization. Their persisted policy, generation, endpoint state and interface leases remain owned, without activation or orphan cleanup. Healthy backends complete their normal strict ACL restore. Policy updates for a quarantined runsc owner return Unavailable until it has been verified. Runsc remains unadvertised and closed to new start/restore admission until the shared bounded inventory lane completes inventory, orphan cleanup and ACL recovery; a successful list alone is insufficient. Retry touches only the affected backend, so existing policies on healthy runtimes are not regenerated. A successful inventory that still reports live, absent or ambiguous state continues to require valid endpoint metadata and managed ACL state.

Policy state is persisted in sandboxd's store. Rules for a new generation are
staged before the dataplane switches to it. Policy replacement invalidates the previous authorization immediately. Selective TCP keeps the original path but must pass the new generation's ACL before forwarding another packet. The iptables backend
uses fail-closed, generation-scoped dispatcher chains and one sandboxd-owned
connmark namespace (`0xa5c1xxxx`) for authorized stateful flows. One conntrack
entry can cross two managed sandbox endpoints, so source and destination
authorization use independent low-order role bits. ORIGINAL and REPLY packets
consume the bit owned by that endpoint's direction. Thus one sandbox cannot
authorize state on behalf of another sandbox that denied the NEW flow. Policy
replacement removes the affected sandbox's conntrack entries before the next
generation becomes reachable.

For iptables, sandboxd checks renewal eligibility per address across all its effective rules. A live address with unchanged memberships can renew in place even when another address rotates or expires. Cached DNS replies count down in whole seconds, so a deadline can move backwards by less than a second. The backend installs the new timeout without adding a grace period. A reduction of one second or more, an expired grant or a membership change requires guarded reconciliation for that address.

The backend checks both dispatchers and batches live updates with `ipset restore` using `add ... timeout ... -exist`. A partial write or crossing an old or new deadline during the import requires guarded reconciliation for all changed addresses. A zero timeout is never written to a timed ACL set.

On a healthy generation, temporary DROP rules precede stateful accepts in both directions for the changed peers only. They match packet addresses directly. The conntrack matches for the original destination and translated reply source also require the sandbox as the original source. This keeps a DNS answer containing the sandbox’s own address from blocking node-initiated connections to Execd. One `iptables-restore --wait --noflush` transaction guards both directions before the first ipset swap. Another removes the guards after the replacement sets and dependent flows have been reconciled. The backend fills each temporary set in one import and discards incomplete sets before publication.

On both backends, a DNS answer can include the bridge gateway used for node control. For a selective policy, the temporary gateway guard covers the interval from the lowest to the highest TCP peer port across all domain rules, including gaps. Other TCP ports continue through the normal ACL. An unrestricted TCP domain rule keeps the full peer guard. The optimization leaves non-TCP traffic, TC fragments, iptables DNAT and related tuples, and full repair barriers guarded.

If an update fails, sandboxd attempts to block both directions until the reverse update completes. Blocking and activation each replace both endpoint dispatchers in a single filter commit. If a barrier transaction fails, sandboxd inserts an emergency DROP in each affected dispatcher before removing its jumps and generated peer guards. An unknown conditional rule stops repair with the emergency DROP in place. On the individual command path the guards reside in the generation chains. If blocking itself fails, the guards stay in place. A retry checks both chains for leftover guards and rebuilds them behind a full barrier before activation.

DNS cleanup requests IPv4 conntrack entries filtered by the sandbox's original source and rechecks the endpoint and changed peer before deleting a flow. Selective endpoints retain TCP delivery state across DNS changes. Kernels that do not support the filter can return the full table. The kernel may walk unrelated buckets even with filtering. Cleanup remains synchronous for the affected peers. Endpoint teardown and policy replacement keep their existing conntrack behavior.

With bpfnat, renewing a still-valid DNS answer without changing any effective rule or shortening any deadline updates only the affected domain entries. It does not pause the endpoint or scan connection and fragment maps. This includes all rules sharing the same address. Renewal does not extend cached connection or fragment deadlines.

For address changes, shorter deadlines and expiry gaps, sandboxd stages the affected addresses in `UPDATING_PEERS`. A single policy update blocks traffic to and from that set while sandboxd replaces the grants. Related ICMP errors also check the address in the quoted packet. Other peers continue forwarding. A failed replacement keeps the endpoint closed until the reverse update repairs it.

Only traffic policies with domain rules need peer cookies. DNS query filtering alone does not affect connection or fragment state. Ordinary stateful connections and fragments under a domain traffic policy share a cookie per interface, policy generation and peer IP. Removing the cookie in `PEER_EPOCHS` invalidates old decisions immediately, including after an address disappears and returns. The next packet needs a fresh decision. Cookie eviction has the same effect. Both maps are local to the loaded programs. Stale connection and fragment entries are overwritten, evicted by the bounded LRUs or collected on policy retirement and endpoint removal. DNS updates never walk these node-wide tables. Selective TCP keeps its established path across DNS expiry and evaluates the current rules on a new SYN.

With bpfnat, TC filters belong to the host endpoint, not to a policy generation. Registration with a policy attaches both directions. On a delivery-enabled node the same pair handles ordinary ACLs and PROXY, selected by map contents. Adding the first PROXY rule to an existing ACL or removing the last one changes only BPF maps in the dataplane, as do other nonempty replacements and their rollbacks. Persistence, rollback and internal generation handling still apply. The node rules and TC programs are not reinstalled. Switching between ordinary and selective TCP state can require clients to reconnect. A deny-all traffic policy keeps the filters. As before, clearing the entire ACL detaches them; installing the first ACL on a previously unrestricted endpoint attaches them.

With bpfnat, eBPF maps are pinned under
`/sys/fs/bpf/sandboxd/networkacl`, and TC keeps program references across an
unexpected sandboxd exit. On restart, sandboxd reopens the maps, reconciles
each active sandbox with its current host endpoint, and replaces the filters.
Map ABI versions are independent of the public policy schema. The four V3 pins (`POLICY_V3_MAP`, `DOMAIN_V3_MAP`, `CONN_V3_MAP`, `FRAGMENT_V3_MAP`) replace the old set. The fragment key stays 24 bytes; the value grows from 8 to 16 bytes, so the new classifier cannot reuse the old `FRAGMENT_MAP` pin. The V3 policy layout (`policy_v3_value` / `policyV3Value`) uses byte 28 for the domain traffic rule flag and reserves the following three bytes, followed by the TCP incarnation at 32 and rules at 40. Policy and connection values grew; domain rules use one previously reserved byte for proxy delivery. Even though domain values are the same size, a separate pin keeps old and new classifiers from sharing rules with different semantics.

On upgrade the old TC programs retain their V2 maps while sandboxd rebuilds policy and unexpired DNS grants from persisted v1/v2 state in a fresh generation. It then replaces the endpoint filters. Old connection and fragment entries are not copied into V3. A datagram spanning the handoff may need retransmission. Budget for both sets of pins until the ACL manager closes with no remaining entries and unpins them. Active TCP sessions may need to reconnect during daemon replacement. Selective TCP keys use the registration incarnation; values hold the policy generation, DNS epoch, path, idle and authorization deadlines.
The iptables backend rebuilds its per-sandbox chains from the same persisted
policy before making them active. Both paths avoid a fail-open recovery
window.
Normal sandbox deletion removes its policy, rules, and hooks. Once all
sandboxes are gone, normal sandboxd shutdown also removes the bpfnat pinned
maps or the iptables chains owned by sandboxd.
Failed cleanup remains persisted as orphan state so startup recovery can retry
it. Sandboxd persists that orphan cleanup intent before changing policy maps,
rules, domain sets, or TC filters. Kernel cleanup is idempotent and targets
only sandboxd's map keys, rule keys, and reserved TC filter identifiers. If
removing the orphan from durable state fails, the cleanup intent remains and
recovery retries it.
Recovery resolves active sandbox ownership first and refuses orphan cleanup
when an active sandbox owns the same ifindex. A pooled TAP involved in a failed
Start rollback is destroyed instead of being returned to the interface pool;
if destruction also fails, the lease remains quarantined and cannot be
allocated to another sandbox.

## Verification

`TestIPTablesLoadedDNS` creates a private network namespace and seeds 0, 10k, 50k and 100k unrelated UDP conntrack records over loopback. It runs the same unrelated ping and TCP echo probes through first resolution, renewal, rotation, shorter TTL and natural expiry. It reports the total table count; this is not a count of simultaneous clients.

`TestSelectiveFragments` routes a 1,100-byte TCP echo over a 600-byte MTU hop before TC. It checks complete payloads, the original destination at the transparent listener, and both DIRECT and PROXY entries in the fragment map. `TestSelectiveCache` checks the classifier on first and later fragments, including replies and expiration. `TestIntegrationUpgradeV2PinsToV3` checks coexistence, isolation and cleanup of old and new pins.

Unit tests run with the normal test suite. The privileged ACL target runs the
same backend-neutral conformance scenarios through iptables and bpfnat in
isolated network namespaces. It covers rule precedence and wildcarding,
stateful and stateless TCP, UDP and ICMP, CIDRs, port ranges, priorities,
domain grants, published sandbox ports, related ICMP errors, IPv4 fragments,
fail-closed IPv6 handling, DNS endpoint enforcement, TTL expiry, live policy
replacement, independently enforced managed endpoints, restart recovery, and
policy removal. Backend-specific TC,
ip6tables, ipset, pinned-map,
failure-recovery, and DNS proxy tests run in the same target:

```sh
make networkacl-test
```

This target also exercises the service's `Start` path with real pooled TAPs, ACL backends and durable metadata, using controlled Kata and Firecracker handlers. It verifies runsc recovery during overlapping starts, retention through slow rollback, failed publication cleanup and ID reuse. The host must provide `tun` and `/dev/net/tun` in addition to the ACL backend prerequisites.

The independent bpfnat NAT and garbage-collection suite runs with:

```sh
make bpfnat-test
```
