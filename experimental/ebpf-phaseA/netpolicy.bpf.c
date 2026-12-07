// Phase A — per-container-veth network-policy program for the eBPF
// network isolation design (see docs/security/NETWORK-ISOLATION-DESIGN.md).
//
// Attach point: each container's host-side veth, TC_INGRESS. Per the Phase 0
// findings, the veth ingress hook sees the container's ENTIRE outbound — the
// sender side of every flow — which is the only reliable observation/enforcement
// point for bridge-forwarded inter-container traffic.
//
// Phase A is OBSERVATION ONLY (log_only): the program evaluates each flow
// against the sender's tenant policy and, for flows that WOULD be denied,
// emits a perf event (and bumps a would-deny counter) — but always returns
// TC_ACT_OK. Nothing is dropped. Phase B flips would-deny to TC_ACT_SHOT when
// the per-veth mode is ENFORCE.
//
// The sender hook judges what a box OPENS. Its answers to flows that peers
// opened toward it are recognised through the inbound_flows map, which the
// egress hook (packets toward the box) seeds from validated sources (#2618);
// a box may only send with its own address (source validation, same issue).
//
// Build (the multiarch -I lets clang's bpf target find <asm/types.h>):
//   clang -O2 -g -target bpf -mcpu=v3 -I/usr/include/$(uname -m)-linux-gnu \
//       -c netpolicy.bpf.c -o netpolicy.bpf.o
//
// Requires kernel ≥ 5.12 (LPM_TRIE + perf_event_output, and the BPF_ATOMIC_FETCH
// the connection-rate cap uses: a __sync_fetch_and_add whose result is read
// compiles only with -mcpu=v3, which every build line below passes). Ubuntu 24.04
// is fine.

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Mode values — mirror pb.NetworkPolicyMode (config.proto). Phase A only ever
// loads LOG_ONLY here; ENFORCE is wired but the drop path is Phase B.
#define MODE_LOG_ONLY 1
#define MODE_ENFORCE  2

// Deny reasons carried in deny_event.reason — mirror netbpf.DenyReason* in Go.
// An older loader that reads only the first 19 bytes ignores it; the byte reuses
// the struct's former pad, so the wire size is unchanged.
#define DENY_REASON_POLICY        0  // failed allow-list / intra-tenant / metadata
#define DENY_REASON_VIRTUAL_PATCH 1  // matched an explicit virtual-patch deny rule (#660)
#define DENY_REASON_SIGNATURE     2  // matched a cleartext exploit signature (#661, Tier 2)
#define DENY_REASON_SPOOFED_SOURCE 3 // the box sent with a source address that is not its own (#2618)
#define DENY_REASON_CONN_CAP      4  // the box exceeded its outbound connection-rate cap (#3709)

// Verdict carried in deny_event.verdict — mirror netbpf.DenyVerdict* in Go. The
// verdict the program actually applied: with a separate egress_mode an
// allow-list miss can be logged while the tenant's mode is ENFORCE (and the
// reverse), so the consumer must not infer it from the tenant-wide mode. 0 is
// what an older object leaves in the former pad, so it means "not reported".
#define DENY_VERDICT_UNKNOWN 0
#define DENY_VERDICT_LOGGED  1
#define DENY_VERDICT_DROPPED 2

// Per-veth policy config, keyed by the veth's host ifindex. The loader writes
// one entry per managed container veth.
struct policy_cfg {
    __u32 tenant_id;     // the owning tenant (sender side)
    __u8  mode;          // MODE_LOG_ONLY | MODE_ENFORCE
    __u8  allow_intra;   // 1 = same-tenant container↔container allowed
    __u8  allow_metadata; // 1 = may reach 169.254.169.254 (default 0 = denied)
    __u8  egress_mode;   // mode of the egress allow-list decision ONLY; 0 = follow
                         // `mode` (the former pad byte, so an older loader that
                         // writes 0 here keeps today's behaviour). `mode` keeps
                         // governing the cross-tenant, intra-tenant, metadata,
                         // virtual-patch and signature checks.
    __u32 box_ip;        // the box's own IPv4, network byte order (#2618), from a
                         // HOST-authoritative source (the NIC's ipv4.address or the
                         // bridge's DHCP lease), never the guest's own report.
                         // APPENDED: an object built before it has an 8-byte value
                         // and the loader fits the value to the map. 0 = unknown:
                         // this veth validates nothing, so frames from it never seed
                         // an inbound flow (they are SEEN but not VALIDATED).
    __u8  flags;         // POLICY_FLAG_* (#2618). APPENDED after box_ip.
    __u8  conn_cap_mode; // mode of the connection-rate cap ONLY (#3709);
                         // MODE_LOG_ONLY | MODE_ENFORCE. Former pad byte: a loader
                         // that writes 0 here (and in conn_cap_per_sec) leaves the
                         // cap off, and the struct stays 16 bytes.
    __u16 conn_cap_per_sec; // max new outbound TCP connections per second this box
                         // may open to a public address (private ones never count); 0 = no
                         // cap. Former pad bytes (offset 14, naturally aligned).
};

// POLICY_FLAG_VALIDATE_ONLY: the veth belongs to an instance the daemon does not
// police (the control plane, an instance with no tenant). Its sender hook only
// marks frames (SEEN, and VALIDATED when the source is its box_ip) and passes —
// no accounting, no policy, no events, never a drop. Every Incus instance on the
// bridge gets at least this entry, so a frame WITHOUT the SEEN mark can only
// have come from the host itself or from outside the bridge.
#define POLICY_FLAG_VALIDATE_ONLY 1

// skb->mark bits the sender hook sets on every frame from a managed veth (#2618).
// The egress hook reads them to decide whether a frame may seed an inbound flow:
// SEEN without VALIDATED is a container frame whose source did not match its
// veth's box_ip (a forgery, or an unknown address) and is never trusted —
// whatever that container's mode, and however the frame reached the box (bridged
// or routed through the host). A frame with neither bit did not pass any managed
// veth's hook: the host's own traffic, or traffic routed in from outside.
//
// A box cannot forge these bits: the mark is host-side skb metadata, and the
// kernel scrubs it when a packet crosses a netns (veth xmit). The two top bits
// are used so that a firewall mark an operator sets in the low bits is left
// alone; the bits are preserved across bridge forwarding and host routing within
// the host netns. Writing skb->mark from a TC classifier needs no particular
// kernel; the attach path (TCX) already needs 6.6.
#define NETPOLICY_MARK_SEEN      0x40000000u
#define NETPOLICY_MARK_VALIDATED 0x80000000u
// Set only on a frame the WAF steering diverts to the host's own IP stack
// (#4084); the one nft TPROXY rule and the fwmark rule match it. A box cannot set
// it: the kernel scrubs the mark on the netns crossing.
#define NETPOLICY_MARK_WAF_STEER 0x20000000u

// Cloud metadata service IP (169.254.169.254). Compared against the packet's
// network-byte-order daddr via bpf_htonl. #315 Phase D.
#define METADATA_IPV4 0xA9FEA9FE

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);                 // host veth ifindex
    __type(value, struct policy_cfg);
    __uint(max_entries, 4096);
} veth_policy SEC(".maps");

// Egress allow-list as an LPM trie, scoped per tenant: the key carries the
// tenant_id in its high bits followed by the destination prefix, so a lookup
// only matches CIDRs the sender's tenant is allowed to reach. prefixlen counts
// the full tenant_id (32 bits) + the IPv4 prefix bits.
struct egress_key {
    __u32 prefixlen;     // 32 + cidr_bits
    __u32 tenant_id;     // big-endian-irrelevant: exact-matched, 32 prefix bits
    __u32 addr;          // network byte order, masked to cidr_bits
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct egress_key);
    __type(value, __u8);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} egress_cidr SEC(".maps");

// Virtual-patch deny rules (#660). Same tenant-scoped LPM key as egress_cidr,
// but a richer value so a rule can be scoped to a destination port/proto: a CVE
// in a service on a known port can be blocked without blackholing the whole
// host. Evaluated BEFORE the allow logic — deny beats allow. The LPM key is
// CIDR-only (port/proto live in the value), so there is at most ONE deny entry
// per (tenant, CIDR); to block two ports on the same host, deny the host
// outright (port 0 = any) — a documented Tier-1 limitation.
struct deny_val {
    __u16 port;   // host byte order; 0 = any port
    __u8  proto;  // IP protocol number; 0 = any proto
    __u8  flags;  // reserved (0)
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __type(key, struct egress_key);
    __type(value, struct deny_val);
    __uint(max_entries, 65536);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} deny_cidr SEC(".maps");

// Destination-IP → tenant_id for intra-backend traffic. The loader populates
// this from every managed container's IP, so the program can tell "dst is
// another container of tenant T" from "dst is external".
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);                 // dst IPv4 (network byte order)
    __type(value, __u32);               // tenant_id
    __uint(max_entries, 4096);
} ip_tenant SEC(".maps");

// Core services (postgres, caddy, ...) are tagged in ip_tenant with this
// reserved id (#2082), which no tenant is ever given, so a box reaching one is
// a cross-tenant deny unless the destination port is listed in core_ports.
// Mirrored by netbpf.PlatformTenantID.
#define PLATFORM_TENANT_ID 0xFFFFFFFFu

struct core_port_key {
    __u32 addr;          // core service IPv4 (network byte order)
    __u16 port;          // destination port, host byte order
    __u8  proto;         // IP protocol number
    __u8  pad;           // 0
};

// The ports of platform-tagged addresses that every box may reach. The loader
// fills it from the core guard table before it tags the address.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct core_port_key);
    __type(value, __u8);
    __uint(max_entries, 256);
} core_ports SEC(".maps");

// Stats counters the validator reads (like Phase 0). 0=seen, 1=would_deny,
// 2=inbound_reseed (#2618: a TCP inbound-flow entry re-created from a validated
// MID-STREAM segment, i.e. after an LRU eviction or an idle expiry healed itself;
// a box cannot inflate it, since only inbound packets write the map — the
// daemon logs its growth each reconcile pass as the LRU-pressure signal).
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 3);
} stats SEC(".maps");

#define STAT_SEEN           0
#define STAT_WOULD_DENY     1
#define STAT_INBOUND_RESEED 2

static __always_inline void bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

// Per-flow accounting (issue #627). Every observed flow on a managed veth gets a
// cumulative bytes/packets tally here, keyed by its 5-tuple, so the daemon can
// populate the traffic view (src/dst IP + byte counts) straight from eBPF —
// independent of conntrack accounting and the IP→container cache. Attribution is
// exact: the ifindex in the key maps 1:1 to a container. Recorded for ALLOWED and
// would-deny flows alike (it's usage accounting, not a policy decision).
//
// The veth ingress hook sees the container's outbound (sender) side, so the
// packets/bytes counts are the container's EGRESS. The reply direction
// (peer→container) is captured by a second program on the veth's TC_EGRESS hook
// (#631), tallied into rx_packets/rx_bytes on the SAME flow entry (the egress
// program rebuilds the request-oriented key by swapping the reply's tuple), so a
// flow carries both directions.
//
// LRU_HASH so a burst of short-lived flows self-evicts under pressure rather than
// filling the map; the daemon reads it on a poll and ages out idle entries.
// Outbound connection-rate cap (#3709). One fixed one-second window per box,
// keyed by the veth's host ifindex. A DDoS or scraping tool shows up as a burst
// of new connections to many outside addresses, which no allow-list sees. The
// count is bumped with an atomic add, but the window rollover is a plain store,
// so two CPUs racing at the boundary can let a few extra connections through:
// the cap is a rate limiter, not an exact counter. LRU, so a deleted veth's
// slot ages out on its own.
struct conn_bucket {
    __u64 window_ns;
    __u32 count;
    __u32 pad;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, __u32);                 // veth ifindex
    __type(value, struct conn_bucket);
    __uint(max_entries, 4096);
} conn_rate SEC(".maps");

#define CONN_CAP_WINDOW_NS 1000000000ULL

// conn_bucket_bump counts one more new connection from ifindex in the current
// window and returns the window's count including this one.
static __always_inline __u32 conn_bucket_bump(__u32 ifindex) {
    struct conn_bucket *b = bpf_map_lookup_elem(&conn_rate, &ifindex);
    if (!b) {
        struct conn_bucket nb = {};
        nb.window_ns = bpf_ktime_get_ns();
        nb.count = 1;
        bpf_map_update_elem(&conn_rate, &ifindex, &nb, BPF_ANY);
        return 1;
    }
    // Read the window stamp BEFORE the clock: another CPU may roll the window
    // between the two reads, which would make the stamp newer than `now`; the
    // `now > start` guard keeps that from underflowing into a spurious reset.
    __u64 start = b->window_ns;
    __u64 now = bpf_ktime_get_ns();
    if (now > start && now - start >= CONN_CAP_WINDOW_NS) {
        b->window_ns = now;
        b->count = 1;
        return 1;
    }
    return __sync_fetch_and_add(&b->count, 1) + 1;
}

// dst_is_private: RFC 1918, loopback and link-local destinations. A connection
// to the bridge gateway, a core service or another private host is not outside
// traffic and never counts toward the cap.
static __always_inline int dst_is_private(__u32 daddr_be) {
    __u32 a = bpf_ntohl(daddr_be);
    return (a >> 24) == 10 ||          // 10.0.0.0/8
           (a >> 20) == 0xAC1 ||       // 172.16.0.0/12
           (a >> 16) == 0xC0A8 ||      // 192.168.0.0/16
           (a >> 24) == 127 ||         // 127.0.0.0/8
           (a >> 16) == 0xA9FE;        // 169.254.0.0/16
}

struct flow_key {
    __u32 ifindex;   // host veth — attribution handle (1:1 with a container)
    __u32 saddr;     // source IPv4, network byte order
    __u32 daddr;     // destination IPv4, network byte order
    __u16 sport;     // host byte order
    __u16 dport;     // host byte order
    __u8  proto;     // IP protocol number
    __u8  pad[3];
};

// flow_stat: tx_* (packets/bytes) are the container's egress, observed on the
// veth ingress hook; rx_* are the reply direction, observed on the veth egress
// hook (#631). rx fields are APPENDED so an older 32-byte value (pre-#631) still
// decodes — the Go reader treats missing rx as 0.
struct flow_stat {
    __u64 packets;     // tx: container → peer
    __u64 bytes;
    __u64 first_ns;    // bpf_ktime_get_ns at first packet (monotonic)
    __u64 last_ns;     // bpf_ktime_get_ns at most recent packet (monotonic)
    __u64 rx_packets;  // reply: peer → container (#631)
    __u64 rx_bytes;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct flow_key);
    __type(value, struct flow_stat);
    __uint(max_entries, 65536);
} flows SEC(".maps");

// --- #2618: replies to connections opened TOWARD the box -----------------------
//
// The sender hook judges every packet a box sends and keeps no connection
// state, so a box's SYN-ACK, data or echo reply to a peer that connected IN is
// judged as if the box had opened a new flow — and dropped under enforce with
// an empty allow-list. An egress policy says what a box may OPEN, not whether
// it may answer; this map records the flows peers open toward the box so the
// sender hook can recognise the answers.
//
// Soundness rules (the naive "judge only a fresh SYN" is an exfil channel: a
// box is root in its netns and can send ACK-flagged segments with a payload to
// anyone, which #3070's forged-ACK guard pins):
//   - written ONLY on the egress hook (packets toward the box), so nothing the
//     box sends creates or keeps an entry; the trust is in the inbound
//     direction. A validated TCP segment of any shape, a UDP datagram or an ICMP
//     echo request creates or refreshes the entry: re-creating a TCP entry from
//     a mid-stream segment is exactly as sound as from a SYN (the same peer
//     could send a SYN), and it makes an LRU eviction self-healing — the peer's
//     next segment restores the entry instead of the connection dying;
//   - ONLY when the packet's source is validated, which the frame's skb->mark
//     says (NETPOLICY_MARK_*): a frame that passed a managed veth's sender hook
//     carries SEEN, and VALIDATED only when its source was that veth's own
//     box_ip. SEEN without VALIDATED is never trusted — a neighbour cannot forge
//     a SYN "from" an external address P and so open the target's egress to P,
//     whatever the neighbour's own mode (its hook drops the forgery only under
//     enforce, but it always withholds VALIDATED) and whether the frame was
//     bridged or routed through the host. A frame with neither bit is trusted
//     ONLY if it is the host's own (ingress_ifindex 0) or came in on a known
//     uplink (trusted_iif); every other unmarked frame fails closed;
//   - consulted on the sender hook AFTER the virtual-patch and metadata
//     checks (both still win, fail closed), with a reply-only shape per
//     protocol (see inbound_reply) and a per-protocol idle timeout;
//   - a packet with IP options or any fragmentation is neither a seed nor a
//     reply (its "ports" would be sender-chosen bytes); it falls through to the
//     ordinary checks.
struct inbound_key {
    __u32 ifindex;    // the box's host veth (1:1 with a box)
    __u32 box_ip;     // network byte order
    __u32 peer_ip;    // network byte order
    __u16 box_port;   // host byte order; 0 for ICMP
    __u16 peer_port;  // host byte order; the echo id for ICMP
    __u8  proto;
    __u8  pad[3];
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct inbound_key);
    __type(value, __u64);               // last inbound packet, bpf_ktime_get_ns
    __uint(max_entries, 65536);
} inbound_flows SEC(".maps");

// Host interfaces whose UNMARKED frames may seed an inbound flow (#2618): the
// host's uplinks (default-route interfaces), written by the daemon. An unmarked
// frame with ingress_ifindex 0 is the host's own; one from an interface in this
// map was routed in from outside the bridge, where the host's rp_filter and the
// cloud firewall are the source guards. Any other unmarked frame — a veth the
// daemon has not configured yet (a new instance before its first reconcile), a
// non-Incus namespace attached to the bridge, or a frame whose mark something
// rewrote — is NOT trusted (fail closed).
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);                 // host ifindex
    __type(value, __u8);
    __uint(max_entries, 64);
} trusted_iif SEC(".maps");

// Idle timeouts, checked on lookup. Inbound packets alone refresh an entry, so a
// box can only keep answering a peer while that peer keeps talking to it: on a
// TCP connection the peer's ACKs do that for as long as the box sends. Because
// any validated inbound TCP segment re-creates a lapsed entry, an idle shell
// still works when the peer types again; what a lapse costs is only a server
// push after a silence longer than this. 4h keeps stale residency in the
// shared LRU short. UDP and ICMP echo follow conntrack's order of magnitude.
#define INBOUND_IDLE_TCP_NS  (14400ULL * 1000000000ULL) // 4h
#define INBOUND_IDLE_UDP_NS  (120ULL * 1000000000ULL)   // 120s
#define INBOUND_IDLE_ICMP_NS (30ULL * 1000000000ULL)    // 30s

static __always_inline __u64 inbound_idle_ns(__u8 proto) {
    if (proto == IPPROTO_TCP)
        return INBOUND_IDLE_TCP_NS;
    if (proto == IPPROTO_UDP)
        return INBOUND_IDLE_UDP_NS;
    return INBOUND_IDLE_ICMP_NS;
}

// The ICMP echo header. <linux/icmp.h> is not usable from the bpf target (it
// pulls <linux/if.h> and with it glibc's <sys/socket.h>), so the 8 header bytes
// the program needs are declared here; the layout is RFC 792's.
struct icmp_echo_hdr {
    __u8   type;
    __u8   code;
    __be16 checksum;
    __be16 id;
    __be16 sequence;
};
#define ICMP_ECHOREPLY 0
#define ICMP_ECHO      8

// l4_info is the L4 header both hooks parse once. ok=0 means the L4 header is
// not where a plain packet keeps it — the IP header carries options (ihl != 5),
// the packet is a fragment (MF set or a non-zero offset), or the header is not
// in the packet. Such a packet never counts as a reply and never seeds a flow
// (its bytes at the port offsets are whatever the sender put there); ports stay
// 0 and it falls through to the ordinary checks. The virtual-patch deny and the
// flow accounting share the same guard (#3166): a port-scoped deny treats an
// unknown TCP/UDP port as matching (fails closed), and the accounting skips
// fragments and tallies an options-bearing packet under ports 0.
struct l4_info {
    __u16 sport;     // host byte order (TCP/UDP), else 0
    __u16 dport;
    __u16 icmp_id;   // host byte order, echo request/reply only
    __u8  ok;
    __u8  tcp_syn;
    __u8  tcp_ack;
    __u8  icmp_type;
    __u8  icmp_echo; // 1 = type is echo request or echo reply (icmp_id valid)
};

// IP_FRAG_MASK covers the MF flag and the 13-bit fragment offset (DF is fine).
#define IP_FRAG_MASK 0x3FFF

static __always_inline int ip_is_fragment(const struct iphdr *ip) {
    return (bpf_ntohs(ip->frag_off) & IP_FRAG_MASK) != 0;
}

static __always_inline void parse_l4(struct iphdr *ip, void *data_end, struct l4_info *l4) {
    if (ip->ihl != 5 || ip_is_fragment(ip))
        return; // options or a fragment: not parsed, fails closed
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + sizeof(*ip);
        if ((void *)(tcp + 1) <= data_end) {
            l4->ok = 1;
            l4->sport = bpf_ntohs(tcp->source);
            l4->dport = bpf_ntohs(tcp->dest);
            l4->tcp_syn = tcp->syn;
            l4->tcp_ack = tcp->ack;
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + sizeof(*ip);
        if ((void *)(udp + 1) <= data_end) {
            l4->ok = 1;
            l4->sport = bpf_ntohs(udp->source);
            l4->dport = bpf_ntohs(udp->dest);
        }
    } else if (ip->protocol == IPPROTO_ICMP) {
        struct icmp_echo_hdr *icmp = (void *)ip + sizeof(*ip);
        if ((void *)(icmp + 1) <= data_end) {
            l4->ok = 1;
            l4->icmp_type = icmp->type;
            if (icmp->type == ICMP_ECHO || icmp->type == ICMP_ECHOREPLY) {
                l4->icmp_echo = 1;
                l4->icmp_id = bpf_ntohs(icmp->id);
            }
        }
    }
}

// track_inbound runs on the egress hook for a packet toward the box (src=peer,
// dst=box): creates or refreshes the flow's entry — only when the source is
// validated (see the rules above).
static __always_inline void track_inbound(struct __sk_buff *skb, __u32 ifindex,
                                          __u32 peer_ip, __u32 box_ip,
                                          __u8 proto, const struct l4_info *l4) {
    if (!l4->ok)
        return;
    // Source validation, carried from the sender hook in the mark: a frame from
    // a managed veth (SEEN) is trusted only if that hook validated its source
    // (VALIDATED). An unmarked frame is trusted only when it is the host's own
    // (ingress_ifindex 0) or entered on a known uplink; anything else unmarked
    // — an unconfigured veth, a foreign namespace on the bridge, a rewritten
    // mark — fails closed.
    __u32 mark = skb->mark;
    if (mark & NETPOLICY_MARK_SEEN) {
        if (!(mark & NETPOLICY_MARK_VALIDATED))
            return;
    } else {
        __u32 iif = skb->ingress_ifindex;
        if (iif != 0 && !bpf_map_lookup_elem(&trusted_iif, &iif))
            return;
    }

    struct inbound_key k = {};
    k.ifindex = ifindex;
    k.box_ip = box_ip;
    k.peer_ip = peer_ip;
    k.proto = proto;
    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
        k.box_port = l4->dport;
        k.peer_port = l4->sport;
    } else if (proto == IPPROTO_ICMP) {
        if (!l4->icmp_echo || l4->icmp_type != ICMP_ECHO)
            return; // only an echo request creates or refreshes; errors never do
        k.peer_port = l4->icmp_id;
    } else {
        return;
    }

    __u64 now = bpf_ktime_get_ns();
    __u64 *seen = bpf_map_lookup_elem(&inbound_flows, &k);
    if (seen) {
        *seen = now;
        return;
    }
    // A TCP entry created by anything but a fresh SYN is a re-seed: the flow
    // existed and its entry was evicted or idled out. Count it (see stats).
    if (proto == IPPROTO_TCP && !(l4->tcp_syn && !l4->tcp_ack))
        bump(STAT_INBOUND_RESEED);
    bpf_map_update_elem(&inbound_flows, &k, &now, BPF_ANY);
}

// inbound_reply runs on the sender hook for a packet the box sends (src=box,
// dst=peer) and reports whether it answers a flow a validated peer opened: the
// reverse tuple is in inbound_flows, within its idle timeout, and the packet has
// a reply shape — TCP: anything but a SYN without ACK; UDP: the same 5-tuple;
// ICMP: an echo reply carrying the request's id (ICMP errors stay judged). Never
// writes the map.
static __always_inline int inbound_reply(__u32 ifindex, __u32 box_ip, __u32 peer_ip,
                                         __u8 proto, const struct l4_info *l4) {
    if (!l4->ok)
        return 0;
    struct inbound_key k = {};
    k.ifindex = ifindex;
    k.box_ip = box_ip;
    k.peer_ip = peer_ip;
    k.proto = proto;
    if (proto == IPPROTO_TCP) {
        if (l4->tcp_syn && !l4->tcp_ack)
            return 0; // a fresh SYN opens a flow; it is never a reply
        k.box_port = l4->sport;
        k.peer_port = l4->dport;
    } else if (proto == IPPROTO_UDP) {
        k.box_port = l4->sport;
        k.peer_port = l4->dport;
    } else if (proto == IPPROTO_ICMP) {
        if (!l4->icmp_echo || l4->icmp_type != ICMP_ECHOREPLY)
            return 0;
        k.peer_port = l4->icmp_id;
    } else {
        return 0;
    }
    __u64 *seen = bpf_map_lookup_elem(&inbound_flows, &k);
    if (!seen)
        return 0;
    // Read the stamp before the clock: a refresh on another CPU between the two
    // reads could otherwise make now - last underflow and drop a valid reply.
    __u64 last = *seen;
    __u64 now = bpf_ktime_get_ns();
    if (now > last && now - last > inbound_idle_ns(proto))
        return 0; // idled out; the peer's next packet re-creates it
    return 1;
}

// Perf event ring for denied flows; the daemon's consumer turns each into an
// audit row (action=net_deny).
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
    __uint(key_size, sizeof(__u32));
    __uint(value_size, sizeof(__u32));
} events SEC(".maps");

// Wire shape of a denied-flow event. Kept in lockstep with the Go decoder in
// loader.go (denyEvent).
struct deny_event {
    __u32 ifindex;
    __u32 tenant_id;
    __u32 saddr;         // network byte order
    __u32 daddr;
    __u16 dport;         // host byte order
    __u8  proto;
    __u8  reason;        // DENY_REASON_* (was pad; size unchanged) #660
    __u16 sig_id;        // matched signature id when reason==SIGNATURE, else 0 (#661)
    __u8  verdict;       // DENY_VERDICT_* actually applied (was pad2's low byte; size unchanged) #2970
    __u8  pad2;
};

// --- Tier 2 (#661): cleartext exploit-signature scanning --------------------
//
// The container's INBOUND direction (host→container, seen on the veth TC_EGRESS
// hook) is scanned for a small set of operator-curated cleartext signatures, to
// virtually patch a vulnerable service in the container (a WAF-style block of
// e.g. a Log4Shell `${jndi:` request) before the vendor fix ships.
//
// The verifier-feasible shape (proved out in sigscan-proto.bpf.c): one bpf_loop
// over the flattened (signature × offset) space with only the pattern-compare
// loop unrolled, the payload window in a per-CPU scratch map re-looked-up inside
// the callback, and tiered CONSTANT-size payload loads (a variable length gets
// re-derived from skb arithmetic past every guard and rejected). Best-effort by
// construction: single packet (no reassembly), cleartext only (TLS is opaque),
// first SCAN_WINDOW bytes only.
#define SIG_MAX_LEN   32   // bytes per signature pattern
#define SIG_MAX_COUNT 32   // signature slots scanned per packet
#define SCAN_WINDOW   256  // payload bytes scanned (power of two for index masking)
#define SIG_SCAN_MIN  32   // don't bother scanning a payload shorter than this

struct signature {
    __u8  len;                 // active bytes in pat, 1..SIG_MAX_LEN (0 = empty slot)
    __u8  enabled;             // 1 = scan this slot
    __u16 id;                  // signature id (>0), echoed on a match
    __u8  pat[SIG_MAX_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct signature);
    __uint(max_entries, SIG_MAX_COUNT);
} signatures SEC(".maps");

// Per-CPU scratch for the copied payload window (per-CPU so concurrent packets on
// different CPUs don't clobber it; one entry suffices).
struct scan_scratch {
    __u8 buf[SCAN_WINDOW];
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, __u32);
    __type(value, struct scan_scratch);
    __uint(max_entries, 1);
} scan_buf SEC(".maps");

// sig_config[0] gates the whole scan: 0 = skip it entirely (the default, so the
// bpf_loop cost is never paid on hosts that haven't opted into Tier 2). The
// loader sets it to 1 only once signatures are populated.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} sig_config SEC(".maps");

static __always_inline int sig_scan_enabled(void) {
    __u32 zero = 0;
    __u32 *on = bpf_map_lookup_elem(&sig_config, &zero);
    return on && *on;
}

struct sig_scan_ctx {
    __u32 n;        // valid bytes in the window
    __u32 match_id; // out: matched signature id, or 0
};

// sig_match_at is the bpf_loop callback over the flattened (signature, offset)
// space. The verifier checks it ONCE regardless of trip count, so there is no
// back-edge to mistake for an infinite loop.
static long sig_match_at(__u32 idx, void *vctx) {
    struct sig_scan_ctx *c = vctx;
    if (c->match_id)
        return 1; // already matched — stop

    __u32 si = idx / SCAN_WINDOW;        // signature slot
    __u32 i  = idx & (SCAN_WINDOW - 1);  // start offset in the window

    struct signature *s = bpf_map_lookup_elem(&signatures, &si);
    if (!s || !s->enabled)
        return 0;
    __u32 slen = s->len;
    if (slen == 0 || slen > SIG_MAX_LEN || i + slen > c->n)
        return 0;

    __u32 zero = 0;
    struct scan_scratch *sc = bpf_map_lookup_elem(&scan_buf, &zero);
    if (!sc)
        return 1;

    int miss = 0;
#pragma clang loop unroll(full)
    for (__u32 j = 0; j < SIG_MAX_LEN; j++) {
        if (j < slen) {
            __u32 k = (i + j) & (SCAN_WINDOW - 1); // static bound; i+slen<=n<=WINDOW so never wraps a real compare
            if (sc->buf[k] != s->pat[j])
                miss = 1;
        }
    }
    if (!miss) {
        c->match_id = s->id;
        return 1;
    }
    return 0;
}

// scan_inbound copies up to SCAN_WINDOW payload bytes (largest fitting power-of-
// two via tiered constant loads) and searches for any enabled signature. Returns
// the matched id, or 0.
static __always_inline __u32 scan_inbound(struct __sk_buff *skb, __u32 off, __u32 avail) {
    __u32 zero = 0;
    struct scan_scratch *sc = bpf_map_lookup_elem(&scan_buf, &zero);
    if (!sc)
        return 0;
    __u32 n;
    // Each load size is a literal constant (a variable size is rejected — see the
    // prototype notes). Largest window that fits the payload wins.
    if (avail >= 256) {
        if (bpf_skb_load_bytes(skb, off, sc->buf, 256) < 0)
            return 0;
        n = 256;
    } else if (avail >= 128) {
        if (bpf_skb_load_bytes(skb, off, sc->buf, 128) < 0)
            return 0;
        n = 128;
    } else if (avail >= 64) {
        if (bpf_skb_load_bytes(skb, off, sc->buf, 64) < 0)
            return 0;
        n = 64;
    } else if (avail >= SIG_SCAN_MIN) {
        if (bpf_skb_load_bytes(skb, off, sc->buf, SIG_SCAN_MIN) < 0)
            return 0;
        n = SIG_SCAN_MIN;
    } else {
        return 0; // too short to be worth scanning
    }
    struct sig_scan_ctx ctx = {.n = n, .match_id = 0};
    bpf_loop(SIG_MAX_COUNT * SCAN_WINDOW, sig_match_at, &ctx, 0);
    return ctx.match_id;
}

// account_flow tallies one packet against its 5-tuple in the flows map (#627).
// First packet of a flow creates the entry; subsequent packets bump the
// cumulative byte/packet counters and the last-seen timestamp.
static __always_inline void account_flow(struct __sk_buff *skb, __u32 ifindex,
                                         __u32 saddr, __u32 daddr,
                                         __u16 sport, __u16 dport, __u8 proto) {
    struct flow_key fk = {};
    fk.ifindex = ifindex;
    fk.saddr = saddr;
    fk.daddr = daddr;
    fk.sport = sport;
    fk.dport = dport;
    fk.proto = proto;

    __u64 now = bpf_ktime_get_ns();
    __u64 len = skb->len; // full L2+ length of this packet

    struct flow_stat *fs = bpf_map_lookup_elem(&flows, &fk);
    if (fs) {
        __sync_fetch_and_add(&fs->packets, 1);
        __sync_fetch_and_add(&fs->bytes, len);
        fs->last_ns = now;
        return;
    }
    struct flow_stat nfs = {};
    nfs.packets = 1;
    nfs.bytes = len;
    nfs.first_ns = now;
    nfs.last_ns = now;
    bpf_map_update_elem(&flows, &fk, &nfs, BPF_ANY);
}

// account_reply tallies one reply packet (peer → container, seen on the veth
// TC_EGRESS hook) into the rx_* counters of its flow (#631). The caller passes
// the key already rebuilt in REQUEST orientation (src=container, dst=peer), so
// the reply lands on the same entry the ingress hook created for the request.
// If the request entry doesn't exist yet (reply observed first), create it with
// only the rx counters set.
static __always_inline void account_reply(struct __sk_buff *skb, __u32 ifindex,
                                          __u32 saddr, __u32 daddr,
                                          __u16 sport, __u16 dport, __u8 proto) {
    struct flow_key fk = {};
    fk.ifindex = ifindex;
    fk.saddr = saddr;
    fk.daddr = daddr;
    fk.sport = sport;
    fk.dport = dport;
    fk.proto = proto;

    __u64 now = bpf_ktime_get_ns();
    __u64 len = skb->len;

    struct flow_stat *fs = bpf_map_lookup_elem(&flows, &fk);
    if (fs) {
        __sync_fetch_and_add(&fs->rx_packets, 1);
        __sync_fetch_and_add(&fs->rx_bytes, len);
        fs->last_ns = now;
        return;
    }
    struct flow_stat nfs = {};
    nfs.rx_packets = 1;
    nfs.rx_bytes = len;
    nfs.first_ns = now;
    nfs.last_ns = now;
    bpf_map_update_elem(&flows, &fk, &nfs, BPF_ANY);
}

// --- #4084: in-host WAF steering (Tier 3, #662) -------------------------------
//
// A TCP connection a box opens to a flagged port of another box of the SAME
// tenant is diverted to the in-host WAF process (`containarium waf serve`): the
// frame gets NETPOLICY_MARK_WAF_STEER and the bridge's own MAC as destination,
// and is redirected to the bridge device's ingress, where a static nft rule
// TPROXYs it. Redirect, not "let the bridge pass it up": the latter is not
// delivered with bridge netfilter on (#4062). A redirect ends the TCX chain,
// which is why this lives in netpolicy_ingress, after its verdict: a packet the
// policy drops is never steered.
//
// The daemon writes waf_on, waf_steer and waf_sender; the WAF process writes
// waf_heartbeat (the loader replaces it with the pinned map the process opens).
#define WAF_FLAG_BLOCK       1 // effective mode is block: refuse what dodges the WAF
#define WAF_FLAG_FAIL_CLOSED 2 // drop new connections that cannot be steered
// A heartbeat older than this means the process is down or hung. The process
// beats every second. Mirrored by netbpf.WAFHeartbeatStale.
#define WAF_HEARTBEAT_STALE_NS (5ULL * 1000000000ULL)

struct waf_steer_key {
    __u32 daddr;     // network byte order
    __u16 dport;     // host byte order; 0 = the entry for packets with unreadable ports
    __u16 pad;
};

struct waf_steer_val {
    __u32 tenant_id; // only this tenant's boxes are steered
    __u8  flags;     // WAF_FLAG_*
    __u8  pad[3];
};

// How a box's frames reach the host: its bridge, and the MAC the box is
// configured with (the daemon keeps a static FDB entry for it, since a
// redirected frame never enters the bridge port and so teaches it nothing).
struct waf_via {
    __u32 bridge_ifindex;
    __u8  bridge_mac[ETH_ALEN];
    __u8  box_mac[ETH_ALEN];
};

struct waf_flow_key {
    __u32 ifindex;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;     // host byte order
    __u16 dport;     // host byte order
};

// 0 until the daemon first steers anything: a host with no in-host WAF policy
// pays this one lookup and nothing else.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u32);
    __uint(max_entries, 1);
} waf_on SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct waf_steer_key);
    __type(value, struct waf_steer_val);
    __uint(max_entries, 16384);
} waf_steer SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, __u32);                 // sender's host veth ifindex
    __type(value, struct waf_via);
    __uint(max_entries, 4096);
} waf_sender SEC(".maps");

// Connections whose SYN was steered. Only they stay steered, so switching the
// WAF on or off resets nothing already established. One LRU for the whole host:
// a box opening many connections can push out other tenants' entries, whose
// packets then go to the destination directly, which resets them.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, struct waf_flow_key);
    __type(value, struct waf_via);
    __uint(max_entries, 65536);
} waf_flows SEC(".maps");

// CLOCK_MONOTONIC ns of the WAF process's last healthy beat; 0 = stopped.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} waf_heartbeat SEC(".maps");

#define WAF_STAT_STEERED  0 // new connections sent to the WAF
#define WAF_STAT_BYPASSED 1 // new connections to a flagged port that went direct
#define WAF_STAT_DROPPED  2 // packets to a flagged destination that were dropped
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 3);
} waf_stats SEC(".maps");

static __always_inline void waf_bump(__u32 idx) {
    __u64 *v = bpf_map_lookup_elem(&waf_stats, &idx);
    if (v)
        __sync_fetch_and_add(v, 1);
}

static __always_inline int waf_alive(void) {
    __u32 zero = 0;
    __u64 *hb = bpf_map_lookup_elem(&waf_heartbeat, &zero);
    if (!hb)
        return 0;
    __u64 last = *hb;              // read before the clock, as in conn_bucket_bump
    __u64 now = bpf_ktime_get_ns();
    if (!last)
        return 0;
    return now < last || now - last <= WAF_HEARTBEAT_STALE_NS;
}

static __always_inline int waf_divert(struct __sk_buff *skb, const struct waf_via *via) {
    skb->mark |= NETPOLICY_MARK_WAF_STEER;
    if (bpf_skb_store_bytes(skb, 0, via->bridge_mac, ETH_ALEN, 0))
        return TC_ACT_SHOT;
    return bpf_redirect(via->bridge_ifindex, BPF_F_INGRESS);
}

static __always_inline int waf_same_mac(const __u8 *a, const __u8 *b) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] &&
           a[3] == b[3] && a[4] == b[4] && a[5] == b[5];
}

// waf_classify is the last word on a packet the network policy lets through.
static __always_inline int waf_classify(struct __sk_buff *skb, struct ethhdr *eth,
                                        struct iphdr *ip, const struct l4_info *l4,
                                        const struct policy_cfg *cfg) {
    __u32 zero = 0;
    __u32 *on = bpf_map_lookup_elem(&waf_on, &zero);
    if (!on || !*on || ip->protocol != IPPROTO_TCP)
        return TC_ACT_OK;

    __u32 ifindex = skb->ingress_ifindex;
    __u32 daddr = ip->daddr;
    int opening = l4->ok && l4->tcp_syn && !l4->tcp_ack;

    struct waf_flow_key fk = {};
    fk.ifindex = ifindex;
    fk.saddr = ip->saddr;
    fk.daddr = daddr;
    fk.sport = l4->sport;
    fk.dport = l4->dport;

    if (l4->ok && !opening) {
        // Whatever waf_steer says now: an established connection stays where
        // its SYN went.
        struct waf_via *via = bpf_map_lookup_elem(&waf_flows, &fk);
        if (!via || !(skb->mark & NETPOLICY_MARK_VALIDATED))
            return TC_ACT_OK;
        return waf_divert(skb, via);
    }
    if (opening)
        bpf_map_delete_elem(&waf_flows, &fk); // a new connection is judged afresh

    struct waf_steer_key k = {};
    k.daddr = daddr;
    k.dport = l4->ok ? l4->dport : 0;
    struct waf_steer_val *v = bpf_map_lookup_elem(&waf_steer, &k);
    if (!v || v->tenant_id != cfg->tenant_id)
        return TC_ACT_OK;
    // Same tenant only: the WAF connects onwards from the host, which tenant
    // isolation admits, so steering anyone else would walk them past it. An
    // untagged destination is one the host no longer knows the address of
    // (#4093): never steered, and refused if the tenant fails closed.
    __u32 *dst_tenant = bpf_map_lookup_elem(&ip_tenant, &daddr);
    if (!dst_tenant) {
        if (v->flags & WAF_FLAG_FAIL_CLOSED) {
            waf_bump(WAF_STAT_DROPPED);
            return TC_ACT_SHOT;
        }
        return TC_ACT_OK;
    }
    if (*dst_tenant != cfg->tenant_id)
        return TC_ACT_OK;

    // A packet the WAF could not be handed because of what the box itself did
    // (IP options or fragments hiding the port, a source address or MAC that
    // is not its own) is refused by a blocking tenant, whatever its failure
    // mode: failure modes are for the WAF failing, not for a client dodging it.
    // "Not its own" includes a box whose address the host does not know
    // (#4093): root in a box can bring that about, by releasing its lease and
    // keeping the address.
    struct waf_via *via = bpf_map_lookup_elem(&waf_sender, &ifindex);
    int dodging = !l4->ok ||
                  !(skb->mark & NETPOLICY_MARK_VALIDATED) ||
                  (via && !waf_same_mac(eth->h_source, via->box_mac));
    if (dodging) {
        if (v->flags & WAF_FLAG_BLOCK) {
            waf_bump(WAF_STAT_DROPPED);
            return TC_ACT_SHOT;
        }
        waf_bump(WAF_STAT_BYPASSED);
        return TC_ACT_OK;
    }

    if (via && waf_alive()) {
        // Copied: via points into waf_sender, which the daemon rewrites.
        struct waf_via use = *via;
        bpf_map_update_elem(&waf_flows, &fk, &use, BPF_ANY);
        waf_bump(WAF_STAT_STEERED);
        return waf_divert(skb, &use);
    }
    if (v->flags & WAF_FLAG_FAIL_CLOSED) {
        waf_bump(WAF_STAT_DROPPED);
        return TC_ACT_SHOT;
    }
    waf_bump(WAF_STAT_BYPASSED);
    return TC_ACT_OK;
}

SEC("classifier/netpolicy")
int netpolicy_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // Only manage IPv4 for Phase A. Anything else passes untouched.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    // Which container is this? Look up the veth's policy by ingress ifindex.
    __u32 ifindex = skb->ingress_ifindex;
    struct policy_cfg *cfg = bpf_map_lookup_elem(&veth_policy, &ifindex);
    if (!cfg)
        return TC_ACT_OK; // unmanaged veth — not ours to police.

    __u32 saddr = ip->saddr;
    __u32 daddr = ip->daddr;

    // Source validation (#2618), first and for EVERY managed veth whatever its
    // mode or flags: stamp the frame so the receiving veth's egress hook can tell
    // a validated container frame from a forged one. SEEN says "a managed veth
    // sent this"; VALIDATED says "with its own host-assigned address". A veth
    // with no known address never validates. The mark is cleared of VALIDATED
    // first so nothing upstream could have pre-set it (the kernel scrubs the
    // mark on the netns crossing, so the box itself cannot).
    __u32 mark = (skb->mark & ~NETPOLICY_MARK_VALIDATED) |
                 NETPOLICY_MARK_SEEN;
    if (cfg->box_ip && saddr == cfg->box_ip)
        mark |= NETPOLICY_MARK_VALIDATED;
    skb->mark = mark;

    // A validate-only veth (control plane, untenanted instance): marked above,
    // and nothing else — not accounted, not judged, never dropped.
    if (cfg->flags & POLICY_FLAG_VALIDATE_ONLY)
        return TC_ACT_OK;

    bump(STAT_SEEN);

    // Parse L4 once (ports in host byte order, TCP flags, ICMP echo id),
    // bounds-checked for the verifier. Used for per-flow accounting (#627), the
    // reply check (#2618), the virtual-patch port match (#3166) and the deny
    // audit event below. ICMP and other L4 protocols carry 0 ports; so does a
    // packet with IP options or a fragment (parse_l4 leaves it unparsed rather
    // than read sender-chosen bytes as ports).
    struct l4_info l4 = {};
    parse_l4(ip, data_end, &l4);
    __u16 sport = l4.sport, dport = l4.dport;

    // Usage accounting for the traffic view (#627): tally every flow, allowed or
    // not. Done before the policy decision so a would-deny flow is still counted.
    // Fragments are skipped (#3166): a later fragment has no L4 header, and
    // tallying fragments under ports 0 would split one flow's bytes across two
    // entries. An options-bearing non-fragment is tallied under ports 0.
    if (!ip_is_fragment(ip))
        account_flow(skb, ifindex, saddr, daddr, sport, dport, ip->protocol);

    // A managed box may only send with its own address. A forged source is never
    // allowed by anything below — not the allow-list, not a reply — because a
    // neighbour forging another box's or an external address is how the
    // inbound-flow map could be seeded with lies. 0.0.0.0 is exempt from the
    // DENY (DHCP discover/request before the box has an address) but is not
    // VALIDATED above. Only when the loader told us the address; `mode` decides
    // the verdict (the mark above is withheld either way).
    int spoofed = cfg->box_ip && saddr != cfg->box_ip && saddr != 0;

    // Virtual-patch deny rules (#660) override EVERYTHING: a destination that
    // matches a tenant's deny rule (optionally scoped to dport/proto) is blocked
    // regardless of the allow-list or metadata opt-in. Checked first so neither
    // an allow CIDR nor allow_metadata can win against an explicit virtual patch.
    //
    // The port match shares parse_l4's guard (#3166): a TCP/UDP packet whose
    // ports cannot be read (IP options, a fragment, a truncated header) matches
    // a port-scoped rule on its address and proto alone — it fails closed, so
    // an IP option or fragmentation cannot evade the rule. The proto scope is
    // the IP header's own field and always applies.
    __u8 deny_reason = DENY_REASON_POLICY;
    int vpatch_deny = 0;
    int port_unknown = !l4.ok &&
        (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP);
    {
        struct egress_key dk = {};
        dk.prefixlen = 32 + 32; // full tenant match + /32 dst (LPM shortens to the rule's prefix)
        dk.tenant_id = cfg->tenant_id;
        dk.addr = daddr;
        struct deny_val *dv = bpf_map_lookup_elem(&deny_cidr, &dk);
        if (dv &&
            (dv->port == 0 || port_unknown || dv->port == dport) &&
            (dv->proto == 0 || dv->proto == ip->protocol)) {
            vpatch_deny = 1;
            deny_reason = DENY_REASON_VIRTUAL_PATCH;
        }
    }

    // Outbound connection-rate cap (#3709). Counts a box's NEW TCP connections
    // (SYN without ACK) to a PUBLIC address outside the managed set; a spoofed
    // packet is left to the spoofing check below so a forged source cannot burn
    // the real box's budget. A TCP packet whose header could not be parsed (IP
    // options, a first fragment, a truncated header) counts as a connection
    // attempt too: otherwise an IP option or a fragmented SYN would walk around
    // the cap, the same fail-closed stance the virtual-patch deny takes (#3166).
    // Over the cap: ENFORCE drops the SYN, LOG_ONLY counts and passes. One event
    // per window (when the count first passes the cap), so a sustained burst
    // cannot flood the perf buffer; ENFORCE keeps dropping every SYN over the cap
    // without emitting more.
    int cap_attempt = l4.ok ? (l4.tcp_syn && !l4.tcp_ack)
                            : (ip->protocol == IPPROTO_TCP && (bpf_ntohs(ip->frag_off) & 0x1FFF) == 0);
    if (cfg->conn_cap_per_sec && !spoofed && cap_attempt && !dst_is_private(daddr) &&
        !bpf_map_lookup_elem(&ip_tenant, &daddr)) {
        __u32 n = conn_bucket_bump(ifindex);
        if (n > cfg->conn_cap_per_sec) {
            if (n == (__u32)cfg->conn_cap_per_sec + 1) {
                struct deny_event cev = {};
                cev.ifindex = ifindex;
                cev.tenant_id = cfg->tenant_id;
                cev.saddr = saddr;
                cev.daddr = daddr;
                cev.proto = ip->protocol;
                cev.dport = dport;
                cev.reason = DENY_REASON_CONN_CAP;
                cev.verdict = (cfg->conn_cap_mode == MODE_ENFORCE) ? DENY_VERDICT_DROPPED : DENY_VERDICT_LOGGED;
                bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &cev, sizeof(cev));
            }
            if (cfg->conn_cap_mode == MODE_ENFORCE)
                return TC_ACT_SHOT;
        }
    }

    // Decide whether this flow is allowed under the sender's policy.
    int allowed = 0;
    // Which mode decides a would-deny: `mode` for every check except a miss on
    // the egress allow-list, which uses egress_mode (falling back to `mode`).
    __u8 deny_mode = cfg->mode;

    if (spoofed) {
        allowed = 0; // forged source — nothing below may allow it (#2618).
        deny_reason = DENY_REASON_SPOOFED_SOURCE;
    } else if (vpatch_deny) {
        allowed = 0; // explicit virtual-patch deny — skip the allow checks entirely.
    } else
    // Cloud metadata service is deny-by-default and overrides the egress
    // allow-list: even a broad allow CIDR must not expose 169.254.169.254
    // unless the tenant explicitly opted in (#315 Phase D). Checked first so an
    // allow can't win.
    if (daddr == bpf_htonl(METADATA_IPV4)) {
        allowed = cfg->allow_metadata ? 1 : 0;
    } else if (inbound_reply(ifindex, saddr, daddr, ip->protocol, &l4)) {
        // An answer on a flow a validated peer opened toward the box (#2618):
        // SYN-ACK, data, FIN, RST, a UDP answer, an echo reply. After the
        // virtual-patch and metadata checks (they win), before the cross-tenant,
        // intra-tenant and allow-list checks (which judge what the box OPENS).
        allowed = 1;
    } else {
        __u32 *dst_tenant = bpf_map_lookup_elem(&ip_tenant, &daddr);
        if (dst_tenant && *dst_tenant == PLATFORM_TENANT_ID) {
            // A core service (#2082): only its listed ports, whatever the box's
            // egress allow-list says. A packet whose port cannot be read
            // (options, a fragment) is not listed, so it fails closed.
            struct core_port_key ck = {};
            ck.addr = daddr;
            ck.port = dport;
            ck.proto = ip->protocol;
            if (l4.ok && bpf_map_lookup_elem(&core_ports, &ck))
                allowed = 1;
        } else if (dst_tenant) {
            // Intra-backend: destination is another managed container. Allowed
            // only if it's the same tenant and intra-tenant traffic is permitted.
            if (*dst_tenant == cfg->tenant_id && cfg->allow_intra)
                allowed = 1;
        } else {
            // External destination: allowed iff it matches the tenant's egress
            // allow-list.
            struct egress_key k = {};
            k.prefixlen = 32 + 32; // full tenant match + full /32 dst (LPM shortens)
            k.tenant_id = cfg->tenant_id;
            k.addr = daddr;
            if (bpf_map_lookup_elem(&egress_cidr, &k))
                allowed = 1;
            else if (cfg->egress_mode)
                deny_mode = cfg->egress_mode; // allow-list miss: its own mode
        }
    }

    if (allowed)
        return waf_classify(skb, eth, ip, &l4, cfg);

    // Would-deny. Record + emit, but only drop in ENFORCE (Phase B).
    bump(STAT_WOULD_DENY);

    struct deny_event ev = {};
    ev.ifindex = ifindex;
    ev.tenant_id = cfg->tenant_id;
    ev.saddr = saddr;
    ev.daddr = daddr;
    ev.proto = ip->protocol;
    ev.dport = dport; // parsed once above
    ev.reason = deny_reason; // policy miss vs. explicit virtual-patch deny (#660)
    // The verdict applied below, so a split mode/egress_mode is audited from
    // the packet's real fate rather than the tenant-wide mode (#2970).
    ev.verdict = (deny_mode == MODE_ENFORCE) ? DENY_VERDICT_DROPPED : DENY_VERDICT_LOGGED;

    bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));

    if (deny_mode == MODE_ENFORCE)
        return TC_ACT_SHOT; // Phase B path; Phase A never sets ENFORCE here.
    // A would-deny that passes is traffic like any other to the WAF.
    return waf_classify(skb, eth, ip, &l4, cfg);
}

// netpolicy_egress runs on the container veth's TC_EGRESS hook — packets the
// host transmits TOWARD the container, i.e. the container's RECEIVE direction
// (#631). It does accounting, the Tier 2 signature scan (#661) and the
// inbound-flow bookkeeping (#2618); enforcement of what the box sends happens on
// the sender's hook above. It passes everything but a signature match.
//
// The reply packet's tuple is the mirror of the request: src=peer, dst=container.
// To land the rx bytes on the same flow entry the request created, rebuild the
// request-oriented key by swapping — saddr=ip->daddr (container), daddr=ip->saddr
// (peer), sport=reply dport, dport=reply sport.
SEC("classifier/netpolicy_egress")
int netpolicy_egress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;

    // On the egress hook the veth is the transmit interface: skb->ifindex
    // (ingress_ifindex is 0 here). Only manage known veths.
    __u32 ifindex = skb->ifindex;
    struct policy_cfg *cfg = bpf_map_lookup_elem(&veth_policy, &ifindex);
    if (!cfg)
        return TC_ACT_OK;
    if (cfg->flags & POLICY_FLAG_VALIDATE_ONLY)
        return TC_ACT_OK; // not policed: no accounting, scan or inbound tracking

    struct l4_info l4 = {};
    parse_l4(ip, data_end, &l4);
    __u16 sport = l4.sport, dport = l4.dport;

    // Swap to request orientation: container is the reply's destination.
    // Fragments are skipped, as on the sender hook (#3166).
    if (!ip_is_fragment(ip))
        account_reply(skb, ifindex,
                      ip->daddr,  // saddr (request) = reply dst = container
                      ip->saddr,  // daddr (request) = reply src = peer
                      dport,      // sport (request) = reply dport = container port
                      sport,      // dport (request) = reply sport = peer port
                      ip->protocol);

    // Tier 2 (#661): scan the INBOUND payload (peer→container) for cleartext
    // exploit signatures and virtually-patch the container's service. TCP only,
    // and only when the operator has enabled scanning (gates the bpf_loop cost).
    if (ip->protocol == IPPROTO_TCP && sig_scan_enabled()) {
        struct tcphdr *tcp = (void *)ip + sizeof(*ip);
        if ((void *)(tcp + 1) <= data_end) {
            __u32 tcp_hlen = tcp->doff * 4;
            __u32 payload_off = sizeof(*eth) + sizeof(*ip) + tcp_hlen;
            __u32 skb_len = skb->len;
            if (tcp_hlen >= sizeof(*tcp) && payload_off < skb_len) {
                __u32 sig = scan_inbound(skb, payload_off, skb_len - payload_off);
                if (sig) {
                    bump(STAT_WOULD_DENY);
                    struct deny_event ev = {};
                    ev.ifindex = ifindex;
                    ev.tenant_id = cfg->tenant_id;
                    ev.saddr = ip->saddr; // peer (the attacker)
                    ev.daddr = ip->daddr; // the container
                    ev.proto = ip->protocol;
                    ev.dport = dport; // the container's service port (tcp->dest)
                    ev.reason = DENY_REASON_SIGNATURE;
                    ev.sig_id = (__u16)sig;
                    ev.verdict = (cfg->mode == MODE_ENFORCE) ? DENY_VERDICT_DROPPED : DENY_VERDICT_LOGGED;
                    bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
                    if (cfg->mode == MODE_ENFORCE)
                        return TC_ACT_SHOT; // drop the exploit before it reaches the service
                }
            }
        }
    }

    // #2618: remember the flow this packet opens or continues toward the box, so
    // the sender hook can recognise the box's answers. After the signature scan:
    // a dropped exploit does not count as the peer still talking.
    track_inbound(skb, ifindex,
                  ip->saddr,  // peer
                  ip->daddr,  // the box
                  ip->protocol, &l4);
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Dual MIT/GPL";
