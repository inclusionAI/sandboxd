// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Ant Group Corporation.

#include <uapi.h>
#include <linux/if_packet.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "GPL";

#define ACL_ALLOW 1
#define ACL_DENY 2

#define ACL_INGRESS 1
#define ACL_EGRESS 2

#define POLICY_STATEFUL 2

#define PATH_MASK 0x07000000U
#define PATH_DIRECT 0x01000000U
#define PATH_PROXY 0x02000000U
#define PATH_REPLY 0x03000000U

#define RULE_MATCH_PEER_ANY 0x01
#define RULE_MATCH_VALID 0x80

#define MAX_POLICY_RULES 256

#define IPV4_FRAGMENT_OFFSET_MASK 0x1fff
#define IPV4_MORE_FRAGMENTS 0x2000

#define PROTOCOL_ICMP 1
#define PROTOCOL_TCP 6
#define PROTOCOL_UDP 17

#define ICMP_ECHOREPLY 0
#define ICMP_DEST_UNREACH 3
#define ICMP_ECHO 8
#define ICMP_TIME_EXCEEDED 11
#define ICMP_PARAMETERPROB 12

struct acl_icmphdr {
    __u8 type;
    __u8 code;
    __sum16 checksum;
    union {
        struct {
            __be16 id;
            __be16 sequence;
        } echo;
        __be32 gateway;
        struct {
            __be16 unused;
            __be16 mtu;
        } frag;
    } un;
};

struct acl_ports {
    __be16 source;
    __be16 destination;
};

#define NSEC_PER_SEC 1000000000ULL
#define TCP_TIMEOUT_NS (24ULL * 60 * 60 * NSEC_PER_SEC)
#define TCP_CLOSING_TIMEOUT_NS (30ULL * NSEC_PER_SEC)
#define UDP_TIMEOUT_NS (180ULL * NSEC_PER_SEC)
#define ICMP_TIMEOUT_NS (30ULL * NSEC_PER_SEC)
#define FRAGMENT_TIMEOUT_NS (30ULL * NSEC_PER_SEC)

struct policy_value {
    __u64 generation;
    __be32 sandbox_ip;
    __u8 traffic_enabled;
    __u8 traffic_default;
    __u8 dns_enabled;
    __u8 mode;
};

struct policy_v3_rule {
    __be32 peer_ip;
    __u32 priority;
    __u16 peer_port_first;
    __u16 peer_port_last;
    __u16 sandbox_port_first;
    __u16 sandbox_port_last;
    __u8 peer_prefix;
    __u8 action;
    __u8 directions;
    __u8 protocol;
    __u8 match_flags;
    __u8 proxy;
    __u8 reserved[2];
};

struct policy_v3_value {
    __u64 generation;
    __be32 sandbox_ip;
    __u16 rule_count;
    __u8 traffic_enabled;
    __u8 ingress_default;
    __u8 egress_default;
    __u8 dns_enabled;
    __u8 mode;
    __u8 update_barrier;
    /* Nonzero only for selective policies. */
    __u32 dns_epoch;
    __u32 bridge_ifindex;
    __u8 has_domain_rules;
    __u8 reserved[3];
    __u64 tcp_incarnation;
    struct policy_v3_rule rules[MAX_POLICY_RULES];
};

struct domain_policy_key {
    __u64 generation;
    __u32 ifindex;
    __be32 peer_ip;
};

struct domain_policy_rule {
    __u64 expires_at;
    __u32 priority;
    __u16 peer_port_first;
    __u16 peer_port_last;
    __u16 sandbox_port_first;
    __u16 sandbox_port_last;
    __u8 action;
    __u8 protocol;
    __u8 proxy;
    __u8 reserved;
};

struct domain_policy_value {
    __u16 rule_count;
    __u8 reserved[6];
    struct domain_policy_rule rules[MAX_POLICY_RULES];
};

/* Keep this structure 24 bytes and retain the legacy field offsets. */
struct rule_key {
    __u64 generation;
    __u32 ifindex;
    __be32 peer_ip;
    __be16 peer_port;
    __u8 direction;
    __u8 protocol;
    __be16 sandbox_port;
    __u8 match_flags;
    __u8 reserved;
};

struct connection_key {
    __u64 generation;
    __u32 ifindex;
    __be32 peer_ip;
    __be16 peer_port;
    __be16 sandbox_port;
    __u8 protocol;
    __u8 reserved[3];
};

struct connection_value {
    __u64 expires_at;
    /* Zero for static rules, otherwise the DNS-derived grant deadline. */
    __u64 authorization_expires_at;
    __u32 path;
    __u32 dns_epoch;
    union {
        __u64 policy_generation; /* selective TCP */
        __u64 peer_epoch;        /* ordinary ACL */
    };
};

struct fragment_key {
    __u64 generation;
    __u32 ifindex;
    __be32 source_ip;
    __be32 destination_ip;
    __be16 identification;
    __u8 protocol;
    __u8 direction;
};

struct fragment_value {
    __u64 expires_at;
    union {
        struct {
            __u32 path;
            __u32 dns_epoch;
        };
        __u64 peer_epoch;
    };
};

/* One cookie per active ordinary peer, shared by both directions and fragments.
 * Deletion or eviction forces a fresh decision, even across add/remove cycles. */
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct domain_policy_key);
    __type(value, __u64);
} PEER_EPOCHS SEC(".maps");

/* Stage all affected peers before switching the active policy to this set. */
#define BARRIER_PEERS 2
struct peer_guard {
    __u16 first;
    __u16 last;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct domain_policy_key);
    __type(value, struct peer_guard);
} UPDATING_PEERS SEC(".maps");

static __always_inline bool peer_blocked(struct policy_v3_value *policy, __u32 ifindex, __be32 ip,
                                         __u16 tcp_port)
{
    if (!policy->update_barrier)
        return false;
    if (policy->update_barrier != BARRIER_PEERS)
        return true;
    struct domain_policy_key key = {
        .generation = policy->generation, .ifindex = ifindex, .peer_ip = ip};
    struct peer_guard *guard = bpf_map_lookup_elem(&UPDATING_PEERS, &key);
    return guard &&
           (!tcp_port || !guard->first || (tcp_port >= guard->first && tcp_port <= guard->last));
}

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct policy_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} POLICY_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 65536);
    __type(key, struct rule_key);
    __type(value, __u8);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} RULE_MAP SEC(".maps");

/* Pin the policy, domain and connection maps as one ABI generation.
 * The public policy schema remains v2. */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct policy_v3_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} POLICY_V3_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct domain_policy_key);
    __type(value, struct domain_policy_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} DOMAIN_V3_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct connection_key);
    __type(value, struct connection_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
    /* Record the original TCP path and decision epoch. */
} CONN_V3_MAP SEC(".maps");

/* Only used on selective TCP generation misses. A change describes where
 * to recheck the current policy, never a permission to start a new flow. */
#define MAX_CHANGES (2 * MAX_POLICY_RULES)
struct tcp_change {
    __be32 network;
    __u16 peer_first, peer_last, local_first, local_last;
    __u8 prefix, directions, domain, reserved;
};

struct tcp_delta {
    __u32 count;
    __u8 defaults;
    __u8 reserved[3];
    struct tcp_change rules[MAX_CHANGES];
};

struct tcp_domains {
    __u64 bits[MAX_CHANGES / 64];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct domain_policy_key);
    __type(value, struct tcp_delta);
} TCP_CHANGES SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 262144);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct domain_policy_key);
    __type(value, struct tcp_domains);
} TCP_DOMAINS SEC(".maps");

/* GC can certify an idle tuple across multiple updates. Never write a
 * connection back from userspace: a SYN may already have reused its key. */
struct tcp_carry {
    __u64 from, through;
    __u32 path, reserved;
};
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 131072);
    __type(key, struct connection_key);
    __type(value, struct tcp_carry);
} TCP_CARRY SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct fragment_key);
    __type(value, struct fragment_value);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} FRAGMENT_V3_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __be32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} CONFIG_MAP SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} DELIVERY_DROPS SEC(".maps");

struct action_result {
    __u64 expires_at;
    bool proxy;
    __u32 priority;
    __u8 action;
    bool matched;
};

static __always_inline bool port_matches(__u16 port, __u16 first, __u16 last)
{
    return first == 0 || (port >= first && port <= last);
}

static __always_inline bool cidr_matches(__be32 peer_ip, __be32 network, __u8 prefix)
{
    __u32 host_peer;
    __u32 host_network;
    __u32 mask;

    if (prefix >= 32)
        return peer_ip == network;
    if (prefix == 0)
        return true;
    host_peer = bpf_ntohl(peer_ip);
    host_network = bpf_ntohl(network);
    mask = 0xffffffffU << (32 - prefix);
    return (host_peer & mask) == (host_network & mask);
}

static __always_inline void consider_action(struct action_result *result, __u8 action,
                                            __u32 priority, __u64 expires_at)
{
    if (!result->matched || priority > result->priority ||
        (priority == result->priority && action == ACL_DENY)) {
        result->matched = true;
        result->priority = priority;
        result->action = action;
        result->expires_at = expires_at;
    }
}

struct static_rule_context {
    struct policy_v3_value *policy;
    struct action_result result;
    __be32 peer_ip;
    __u16 peer_port;
    __u16 sandbox_port;
    __u8 direction;
    __u8 protocol;
};

static long inspect_static_rule(__u32 index, void *opaque)
{
    struct static_rule_context *context = opaque;
    struct policy_v3_rule *rule;
    volatile __u8 bounded_index;

    if (index >= MAX_POLICY_RULES)
        return 1;
    bounded_index = (__u8)index;
    if (bounded_index >= context->policy->rule_count)
        return 1;
    rule = &context->policy->rules[bounded_index];
    if (!(rule->directions & context->direction))
        return 0;
    if (rule->protocol != 0 && rule->protocol != context->protocol)
        return 0;
    if (!(rule->match_flags & RULE_MATCH_PEER_ANY) &&
        !cidr_matches(context->peer_ip, rule->peer_ip, rule->peer_prefix))
        return 0;
    if (!port_matches(context->peer_port, rule->peer_port_first, rule->peer_port_last) ||
        !port_matches(context->sandbox_port, rule->sandbox_port_first, rule->sandbox_port_last))
        return 0;
    context->result.proxy |= rule->proxy && rule->action == ACL_ALLOW;
    consider_action(&context->result, rule->action, rule->priority, 0);
    return 0;
}

static __always_inline void inspect_static_rules(struct policy_v3_value *policy, __u8 direction,
                                                 __u8 protocol, __be32 peer_ip, __u16 peer_port,
                                                 __u16 sandbox_port, struct action_result *result)
{
    struct static_rule_context context = {
        .policy = policy,
        .result = *result,
        .peer_ip = peer_ip,
        .peer_port = peer_port,
        .sandbox_port = sandbox_port,
        .direction = direction,
        .protocol = protocol,
    };

    bpf_loop(MAX_POLICY_RULES, inspect_static_rule, &context, 0);
    *result = context.result;
}

struct domain_rule_context {
    struct domain_policy_value *policy;
    struct action_result result;
    __u64 now;
    __u16 peer_port;
    __u16 sandbox_port;
    __u8 protocol;
};

static long inspect_domain_rule(__u32 index, void *opaque)
{
    struct domain_rule_context *context = opaque;
    struct domain_policy_rule *rule;
    volatile __u8 bounded_index;

    if (index >= MAX_POLICY_RULES)
        return 1;
    bounded_index = (__u8)index;
    if (bounded_index >= context->policy->rule_count)
        return 1;
    rule = &context->policy->rules[bounded_index];
    if (rule->protocol != 0 && rule->protocol != context->protocol)
        return 0;
    if (!port_matches(context->peer_port, rule->peer_port_first, rule->peer_port_last) ||
        !port_matches(context->sandbox_port, rule->sandbox_port_first, rule->sandbox_port_last))
        return 0;
    context->result.proxy |= rule->proxy && rule->action == ACL_ALLOW;
    /* Cached addresses still select delivery. Only live answers affect ACL permissions. */
    if (rule->expires_at > context->now)
        consider_action(&context->result, rule->action, rule->priority, rule->expires_at);
    return 0;
}

/* Verify the domain scan once, independently of the packet/conntrack branches. */
__noinline int inspect_domain_rules(struct domain_policy_key *key, struct action_result *result,
                                    __u64 now, __u32 ports, __u8 protocol)
{
    struct domain_policy_value *value;
    if (!key || !result)
        return 0;
    value = bpf_map_lookup_elem(&DOMAIN_V3_MAP, key);
    struct domain_rule_context context;

    if (!value)
        return 0;
    context.policy = value;
    context.result = *result;
    context.now = now;
    context.peer_port = ports >> 16;
    context.sandbox_port = (__u16)ports;
    context.protocol = protocol;
    bpf_loop(MAX_POLICY_RULES, inspect_domain_rule, &context, 0);
    *result = context.result;
    return 0;
}

static __always_inline struct action_result
rule_action(struct policy_v3_value *policy, __u32 ifindex, __u8 direction, __u8 protocol,
            __be32 peer_ip, __be16 peer_port, __be16 sandbox_port, __u64 now)
{
    struct action_result result = {};
    __u16 host_peer_port = bpf_ntohs(peer_port);
    __u16 host_sandbox_port = bpf_ntohs(sandbox_port);

    inspect_static_rules(policy, direction, protocol, peer_ip, host_peer_port, host_sandbox_port,
                         &result);
    if (direction == ACL_EGRESS) {
        struct domain_policy_key key = {
            .generation = policy->generation,
            .ifindex = ifindex,
            .peer_ip = peer_ip,
        };
        inspect_domain_rules(&key, &result, now, ((__u32)host_peer_port << 16) | host_sandbox_port,
                             protocol);
    }
    if (!result.matched)
        result.action = direction == ACL_INGRESS ? policy->ingress_default : policy->egress_default;
    return result;
}

static __always_inline struct connection_key connection_key(struct policy_v3_value *policy,
                                                            __u32 ifindex, __be32 peer_ip,
                                                            __be16 peer_port, __be16 sandbox_port,
                                                            __u8 protocol)
{
    struct connection_key key = {
        .generation = (policy->dns_epoch && protocol == PROTOCOL_TCP) ? policy->tcp_incarnation
                                                                      : policy->generation,
        .ifindex = ifindex,
        .peer_ip = peer_ip,
        .peer_port = peer_port,
        .sandbox_port = sandbox_port,
        .protocol = protocol,
    };
    return key;
}

static __always_inline __u64 peer_epoch(struct policy_v3_value *policy, __u32 ifindex,
                                        __be32 peer_ip)
{
    struct domain_policy_key key = {
        .generation = policy->generation, .ifindex = ifindex, .peer_ip = peer_ip};
    __u64 *current = bpf_map_lookup_elem(&PEER_EPOCHS, &key);
    if (current)
        return *current;

    __u64 epoch = bpf_ktime_get_ns();
    if (!bpf_map_update_elem(&PEER_EPOCHS, &key, &epoch, BPF_NOEXIST))
        return epoch;
    current = bpf_map_lookup_elem(&PEER_EPOCHS, &key);
    return current ? *current : 0;
}

static __always_inline bool connection_allowed(struct connection_key *key, __u64 now, __u64 refresh,
                                               __u64 *allowed_until, __u64 epoch)
{
    struct connection_value *value = bpf_map_lookup_elem(&CONN_V3_MAP, key);
    struct connection_value next;

    if (!value || value->expires_at < now || (!value->path && value->peer_epoch != epoch))
        return false;
    if (refresh != 0) {
        next = *value;
        next.expires_at = now + refresh;
        if (next.authorization_expires_at != 0 && next.authorization_expires_at < next.expires_at)
            next.expires_at = next.authorization_expires_at;
        bpf_map_update_elem(&CONN_V3_MAP, key, &next, BPF_ANY);
        *allowed_until = next.expires_at;
    } else {
        *allowed_until = value->expires_at;
    }
    return true;
}

static __always_inline void remember_connection(struct connection_key *key, __u64 expires_at,
                                                __u64 authorization_expires_at, __u64 epoch)
{
    struct connection_value value = {
        .peer_epoch = epoch,
        .expires_at = expires_at,
        .authorization_expires_at = authorization_expires_at,
    };
    bpf_map_update_elem(&CONN_V3_MAP, key, &value, BPF_ANY);
}

static __always_inline struct fragment_key
fragment_key(struct policy_v3_value *policy, __u32 ifindex, struct iphdr *iph, __u8 direction)
{
    struct fragment_key key = {
        .generation = policy->generation,
        .ifindex = ifindex,
        .source_ip = iph->saddr,
        .destination_ip = iph->daddr,
        .identification = iph->id,
        .protocol = iph->protocol,
        .direction = direction,
    };
    return key;
}

static __always_inline int deliver_path(struct __sk_buff *skb, __u8 direction,
                                        struct policy_v3_value *policy, __u32 path)
{
    if (direction != ACL_EGRESS || !policy->dns_epoch)
        return TC_ACT_OK;

    /* All selected IPv4 traffic enters L3 on the master. This preserves the
     * TPROXY socket and makes the same-bridge FORWARD guard cover DIRECT and
     * replies too, without a separate bridge-family forwarding hook. */
    skb->mark = (skb->mark & ~PATH_MASK) | path;
    if (!policy->bridge_ifindex || bpf_skb_change_type(skb, PACKET_HOST))
        return TC_ACT_SHOT;
    return bpf_redirect(policy->bridge_ifindex, BPF_F_INGRESS);
}

static __always_inline int deliver_fragment(struct __sk_buff *skb, struct policy_v3_value *policy,
                                            struct fragment_key *key, __u64 now, __u64 epoch)
{
    struct fragment_value *value = bpf_map_lookup_elem(&FRAGMENT_V3_MAP, key);
    if (!value)
        return TC_ACT_SHOT;
    struct fragment_value saved = *value;
    if (!policy->dns_epoch || key->protocol != PROTOCOL_TCP)
        return saved.peer_epoch == epoch && saved.expires_at >= now
                   ? deliver_path(skb, key->direction, policy, PATH_DIRECT)
                   : TC_ACT_SHOT;
    /* Generation is part of the key. DNS changes cannot reroute a datagram. */
    if (!saved.path || !saved.dns_epoch || saved.expires_at <= now)
        return TC_ACT_SHOT;
    return deliver_path(skb, key->direction, policy, saved.path);
}

static __always_inline int remember_fragment(struct fragment_key *key, __u64 now,
                                             __u64 allowed_until, __u32 path, __u64 epoch)
{
    struct fragment_value value = {.expires_at = now + FRAGMENT_TIMEOUT_NS, .peer_epoch = epoch};
    if (path) {
        value.path = path;
        value.dns_epoch = (__u32)epoch;
    }

    if (allowed_until != 0 && allowed_until < value.expires_at)
        value.expires_at = allowed_until;
    return bpf_map_update_elem(&FRAGMENT_V3_MAP, key, &value, BPF_ANY);
}

static __always_inline bool related_icmp(void *l4, void *data_end, struct policy_v3_value *policy,
                                         __u32 ifindex, __u8 direction, __u64 now,
                                         __u64 *allowed_until)
{
    struct acl_icmphdr *icmp = l4;
    struct iphdr *inner;
    void *inner_l4;
    __be32 peer_ip;
    __be16 peer_port = 0;
    __be16 sandbox_port = 0;
    struct connection_key key;

    if ((void *)(icmp + 1) > data_end)
        return false;
    if (icmp->type != ICMP_DEST_UNREACH && icmp->type != ICMP_TIME_EXCEEDED &&
        icmp->type != ICMP_PARAMETERPROB)
        return false;
    inner = (void *)(icmp + 1);
    if ((void *)(inner + 1) > data_end || inner->version != 4 || inner->ihl < 5)
        return false;
    inner_l4 = (void *)inner + ((__u32)inner->ihl * 4);
    if (inner_l4 > data_end)
        return false;

    if (direction == ACL_INGRESS) {
        if (inner->saddr != policy->sandbox_ip)
            return false;
        peer_ip = inner->daddr;
        if (inner->protocol == PROTOCOL_TCP || inner->protocol == PROTOCOL_UDP) {
            struct acl_ports *ports = inner_l4;
            if ((void *)(ports + 1) > data_end)
                return false;
            sandbox_port = ports->source;
            peer_port = ports->destination;
        } else {
            return false;
        }
    } else {
        if (inner->daddr != policy->sandbox_ip)
            return false;
        peer_ip = inner->saddr;
        if (inner->protocol == PROTOCOL_TCP || inner->protocol == PROTOCOL_UDP) {
            struct acl_ports *ports = inner_l4;
            if ((void *)(ports + 1) > data_end)
                return false;
            peer_port = ports->source;
            sandbox_port = ports->destination;
        } else {
            return false;
        }
    }
    if (peer_blocked(policy, ifindex, peer_ip, 0))
        return false;
    key = connection_key(policy, ifindex, peer_ip, peer_port, sandbox_port, inner->protocol);
    __u64 epoch = policy->has_domain_rules ? peer_epoch(policy, ifindex, peer_ip) : 0;
    if (policy->has_domain_rules && !epoch)
        return false;
    return connection_allowed(&key, now, 0, allowed_until, epoch);
}

struct change_context {
    struct tcp_delta *delta;
    struct tcp_domains *domains;
    __be32 peer;
    __u16 port, local;
    __u8 direction, changed;
};

static long check_change(__u32 i, void *opaque)
{
    struct change_context *ctx = opaque;
    volatile __u16 index = i;
    if (i >= MAX_CHANGES)
        return 1;
    /* Keep the bound visible to the verifier after Clang's 32-bit compare. */
    i = index & (MAX_CHANGES - 1);
    if (i >= ctx->delta->count)
        return 1;
    struct tcp_change *s = &ctx->delta->rules[i];
    if (!(s->directions & ctx->direction) ||
        !port_matches(ctx->port, s->peer_first, s->peer_last) ||
        !port_matches(ctx->local, s->local_first, s->local_last) ||
        !cidr_matches(ctx->peer, s->network, s->prefix))
        return 0;
    if (s->domain && (!ctx->domains || !(ctx->domains->bits[i >> 6] & (1ULL << (i & 63)))))
        return 0;
    ctx->changed = 1;
    return 1;
}

/* A flow that slept through a withdrawal cannot be revived by a later grant. */
static __noinline int tcp_changed(struct connection_key *key, struct connection_value *flow,
                                  __u64 generation, __u8 direction)
{
    struct domain_policy_key id = {.ifindex = key->ifindex, .generation = generation};
    struct tcp_delta *delta = bpf_map_lookup_elem(&TCP_CHANGES, &id);
    if (!delta || flow->policy_generation >= generation)
        return -1;
    struct tcp_carry *carry = bpf_map_lookup_elem(&TCP_CARRY, key);
    __u64 through = flow->policy_generation;
    if (carry && carry->from == through && carry->path == flow->path)
        through = carry->through;
    /* GC may already have checked this policy while DNS was still valid. */
    if (through == generation)
        return 0;
    if (through != generation - 1)
        return -1;
    if (delta->defaults & direction)
        return 1;
    id.peer_ip = key->peer_ip;
    struct change_context ctx = {
        .delta = delta,
        .domains = bpf_map_lookup_elem(&TCP_DOMAINS, &id),
        .peer = key->peer_ip,
        .port = bpf_ntohs(key->peer_port),
        .local = bpf_ntohs(key->sandbox_port),
        .direction = direction,
    };
    bpf_loop(MAX_CHANGES, check_change, &ctx, 0);
    return ctx.changed;
}

static __always_inline int deliver_tcp(struct __sk_buff *skb, __u8 direction,
                                       struct policy_v3_value *policy, struct connection_key *key,
                                       bool syn, __u64 now, __u64 refresh,
                                       struct fragment_key *frag)
{
    struct connection_value *cached;
    struct connection_value next = {};
    struct action_result result;
    __u8 origin = direction;

    /* SYN starts a fresh decision even if the tuple is still in the LRU. */
    if (!syn) {
        cached = bpf_map_lookup_elem(&CONN_V3_MAP, key);
        if (!cached)
            return TC_ACT_SHOT;
        next = *cached;
        if (next.expires_at <= now || !next.path)
            return TC_ACT_SHOT;
        origin = next.path == PATH_REPLY ? ACL_INGRESS : ACL_EGRESS;
    }

    /* DNS selects a path at connect time. Only explicit policy replacement
     * revalidates a live flow; it may continue on the same path, never switch. */
    if (!syn && next.policy_generation != policy->generation) {
        int changed = tcp_changed(key, &next, policy->generation, origin);
        if (changed < 0)
            return TC_ACT_SHOT;
        if (!changed)
            next.policy_generation = policy->generation;
    }
    if (syn || next.policy_generation != policy->generation) {
        __u32 path;
        result = rule_action(policy, key->ifindex, origin, PROTOCOL_TCP, key->peer_ip,
                             key->peer_port, key->sandbox_port, now);
        path = origin == ACL_INGRESS ? PATH_REPLY : (result.proxy ? PATH_PROXY : PATH_DIRECT);
        if (result.action != ACL_ALLOW || (!syn && next.path != path)) {
            bpf_map_delete_elem(&CONN_V3_MAP, key);
            return TC_ACT_SHOT;
        }
        next.path = path;
        next.policy_generation = policy->generation;
        next.dns_epoch = policy->dns_epoch;
        next.authorization_expires_at = 0;
    }
    next.expires_at = now + refresh;
    if (bpf_map_update_elem(&CONN_V3_MAP, key, &next, syn ? BPF_ANY : BPF_EXIST)) {
        __u32 zero = 0;
        __u64 *drops = bpf_map_lookup_elem(&DELIVERY_DROPS, &zero);
        if (drops)
            (*drops)++;
        return TC_ACT_SHOT;
    }
    if (frag && remember_fragment(frag, now, 0, next.path, next.dns_epoch))
        return TC_ACT_SHOT;
    return deliver_path(skb, direction, policy, next.path);
}

static __always_inline int enforce(struct __sk_buff *skb, __u8 direction, bool managed)
{
    __u32 ifindex = skb->ifindex;
    struct policy_v3_value *policy = bpf_map_lookup_elem(&POLICY_V3_MAP, &ifindex);
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    struct iphdr *iph;
    void *l4;
    struct fragment_key frag_key;
    struct connection_key conn_key;
    __be32 peer_ip;
    __be16 peer_port = 0;
    __be16 sandbox_port = 0;
    __u8 protocol;
    __u16 fragment;
    __u64 now = bpf_ktime_get_ns();
    __u64 refresh = 0;
    __u64 allowed_until = 0;
    __u32 config_key = 0;
    __be32 *bridge_ip;
    bool first_fragment;
    bool create_connection = false;
    struct action_result decision;

    /* The same attachment serves ordinary ACLs and dynamic PROXY rules. */
    if (managed && !policy)
        return TC_ACT_SHOT;
    if (!policy || (!policy->traffic_enabled && !policy->dns_enabled))
        return TC_ACT_OK;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_SHOT;
    if (eth->h_proto == bpf_htons(ETH_P_ARP))
        return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_SHOT;

    iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end || iph->version != 4 || iph->ihl < 5)
        return TC_ACT_SHOT;
    l4 = (void *)iph + ((__u32)iph->ihl * 4);
    if (l4 > data_end)
        return TC_ACT_SHOT;

    if (direction == ACL_EGRESS) {
        if (iph->saddr != policy->sandbox_ip)
            return TC_ACT_SHOT;
        peer_ip = iph->daddr;
    } else {
        if (iph->daddr != policy->sandbox_ip)
            return TC_ACT_SHOT;
        peer_ip = iph->saddr;
    }
    protocol = iph->protocol;
    fragment = bpf_ntohs(iph->frag_off);
    bool selective = policy->dns_epoch && protocol == PROTOCOL_TCP;
    if (policy->update_barrier) {
        __u16 port = 0;
        if (selective && !(fragment & (IPV4_MORE_FRAGMENTS | IPV4_FRAGMENT_OFFSET_MASK))) {
            struct tcphdr *tcp = l4;
            if ((void *)(tcp + 1) > data_end)
                return TC_ACT_SHOT;
            port = bpf_ntohs(direction == ACL_EGRESS ? tcp->dest : tcp->source);
        }
        if (peer_blocked(policy, ifindex, peer_ip, port))
            return TC_ACT_SHOT;
    }
    __u32 fragment_path = selective ? PATH_DIRECT : 0;
    __u64 epoch = selective ? policy->dns_epoch : 0;
    if (policy->has_domain_rules && !selective &&
        (policy->mode == POLICY_STATEFUL ||
         (fragment & (IPV4_MORE_FRAGMENTS | IPV4_FRAGMENT_OFFSET_MASK)))) {
        epoch = peer_epoch(policy, ifindex, peer_ip);
        if (!epoch)
            return TC_ACT_SHOT;
    }
    frag_key = fragment_key(policy, ifindex, iph, direction);
    if ((fragment & IPV4_FRAGMENT_OFFSET_MASK) != 0)
        return deliver_fragment(skb, policy, &frag_key, now, epoch);
    first_fragment = (fragment & IPV4_MORE_FRAGMENTS) != 0;
    /* A new first fragment supersedes any earlier use of this IPv4 ID, even on deny. */
    if (first_fragment && selective)
        bpf_map_delete_elem(&FRAGMENT_V3_MAP, &frag_key);

    if (protocol == PROTOCOL_TCP) {
        struct tcphdr *tcp = l4;
        if ((void *)(tcp + 1) > data_end)
            return TC_ACT_SHOT;
        peer_port = direction == ACL_EGRESS ? tcp->dest : tcp->source;
        sandbox_port = direction == ACL_EGRESS ? tcp->source : tcp->dest;
        refresh = (tcp->fin || tcp->rst) ? TCP_CLOSING_TIMEOUT_NS : TCP_TIMEOUT_NS;
        create_connection = tcp->syn && !tcp->ack;
    } else if (protocol == PROTOCOL_UDP) {
        struct udphdr *udp = l4;
        if ((void *)(udp + 1) > data_end)
            return TC_ACT_SHOT;
        peer_port = direction == ACL_EGRESS ? udp->dest : udp->source;
        sandbox_port = direction == ACL_EGRESS ? udp->source : udp->dest;
        refresh = UDP_TIMEOUT_NS;
        create_connection = true;
    } else if (protocol == PROTOCOL_ICMP) {
        struct acl_icmphdr *icmp = l4;
        if ((void *)(icmp + 1) > data_end)
            return TC_ACT_SHOT;
        if (policy->mode == POLICY_STATEFUL &&
            related_icmp(l4, data_end, policy, ifindex, direction, now, &allowed_until)) {
            if (first_fragment)
                remember_fragment(&frag_key, now, allowed_until, fragment_path, epoch);
            return deliver_path(skb, direction, policy, PATH_DIRECT);
        }
        if (icmp->type == ICMP_ECHO || icmp->type == ICMP_ECHOREPLY) {
            peer_port = icmp->un.echo.id;
            refresh = ICMP_TIMEOUT_NS;
            create_connection = icmp->type == ICMP_ECHO;
        }
    }

    if (policy->dns_enabled && (protocol == PROTOCOL_TCP || protocol == PROTOCOL_UDP) &&
        peer_port == bpf_htons(53)) {
        bridge_ip = bpf_map_lookup_elem(&CONFIG_MAP, &config_key);
        if (!bridge_ip || peer_ip != *bridge_ip)
            return TC_ACT_SHOT;
        if (first_fragment)
            remember_fragment(&frag_key, now, 0, fragment_path, epoch);
        return deliver_path(skb, direction, policy, PATH_DIRECT);
    }

    /* Removing the last PROXY rule restores the ordinary generation-scoped
     * ACL. Consult the old registration only to retire its proxy tuples:
     * never import an old allow decision into the ordinary ACL cache. */
    conn_key = connection_key(policy, ifindex, peer_ip, peer_port, sandbox_port, protocol);
    if (protocol == PROTOCOL_TCP && !policy->dns_epoch && policy->tcp_incarnation) {
        struct connection_key old = conn_key;
        old.generation = policy->tcp_incarnation;
        if (create_connection) {
            bpf_map_delete_elem(&CONN_V3_MAP, &old);
        } else {
            struct connection_value *flow = bpf_map_lookup_elem(&CONN_V3_MAP, &old);
            if (flow && flow->path == PATH_PROXY && flow->expires_at > now)
                return TC_ACT_SHOT;
        }
    }

    if (!policy->traffic_enabled) {
        if (first_fragment)
            remember_fragment(&frag_key, now, 0, fragment_path, epoch);
        return deliver_path(skb, direction, policy, PATH_DIRECT);
    }

    if (selective)
        return deliver_tcp(skb, direction, policy, &conn_key, create_connection, now, refresh,
                           first_fragment ? &frag_key : NULL);
    if (policy->mode == POLICY_STATEFUL && refresh != 0 &&
        connection_allowed(&conn_key, now, refresh, &allowed_until, epoch)) {
        if (first_fragment)
            remember_fragment(&frag_key, now, allowed_until, fragment_path, epoch);
        return deliver_path(skb, direction, policy, PATH_DIRECT);
    }

    /* ICMP identifiers are state only; ICMP policy rules do not match ports. */
    decision = rule_action(policy, ifindex, direction, protocol, peer_ip,
                           protocol == PROTOCOL_ICMP ? 0 : peer_port, sandbox_port, now);
    if (decision.action != ACL_ALLOW)
        return TC_ACT_SHOT;

    if (policy->mode == POLICY_STATEFUL && create_connection && refresh != 0) {
        __u64 expires_at = now + refresh;

        if (decision.expires_at != 0 && decision.expires_at < expires_at)
            expires_at = decision.expires_at;
        remember_connection(&conn_key, expires_at, decision.expires_at, epoch);
    }
    if (first_fragment)
        remember_fragment(&frag_key, now, decision.expires_at, fragment_path, epoch);
    return deliver_path(skb, direction, policy, PATH_DIRECT);
}

SEC("tc/sandboxd_acl_egress")
int sandboxd_acl_egress(struct __sk_buff *skb) { return enforce(skb, ACL_EGRESS, false); }

SEC("tc/sandboxd_acl_ingress")
int sandboxd_acl_ingress(struct __sk_buff *skb) { return enforce(skb, ACL_INGRESS, false); }

SEC("tc/managed_out")
int managed_out(struct __sk_buff *skb) { return enforce(skb, ACL_EGRESS, true); }

SEC("tc/managed_in")
int managed_in(struct __sk_buff *skb) { return enforce(skb, ACL_INGRESS, true); }
