// SPDX-License-Identifier: GPL-2.0
//
// TEST-ONLY classifier for the WAF steering go/no-go (#4062, slice S7 of #662).
// Nothing in the product loads it. It does only the "divert" step of the
// accepted design, for TCP packets whose (destination, port) is in waf_steer:
// set the steer mark bit, rewrite the destination MAC to the bridge's, and get
// the frame into the host IP stack instead of switching it to the peer.
//
// Two ways of getting it there are compiled in, picked by waf_steer_cfg.redirect:
//   0: mark the packet type as host and let the bridge pass the frame up;
//   1: redirect it to the bridge device's own ingress, so it never goes through
//      the bridge port's receive handler. A redirect ends the TCX chain, so this
//      mode stamps netpolicy's mark bits itself: the product would steer from
//      inside netpolicy_ingress, where they are already set.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>

#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>

// Next to NETPOLICY_MARK_SEEN / _VALIDATED (0x40000000 / 0x80000000) in
// experimental/ebpf-phaseA/netpolicy.bpf.c.
#define WAF_STEER_MARK 0x20000000u
#define NETPOLICY_MARK_SEEN      0x40000000u
#define NETPOLICY_MARK_VALIDATED 0x80000000u

struct steer_key {
    __u32 daddr; // network byte order
    __u16 dport; // network byte order
    __u16 pad;
};

struct steer_cfg {
    __u8  bridge_mac[ETH_ALEN];
    __u16 pad;
    __u32 bridge_ifindex;
    __u32 redirect;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct steer_key);
    __type(value, __u8);
    __uint(max_entries, 16);
} waf_steer SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, struct steer_cfg);
    __uint(max_entries, 1);
} waf_steer_cfg SEC(".maps");

// Number of packets diverted.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __type(key, __u32);
    __type(value, __u64);
    __uint(max_entries, 1);
} waf_steer_count SEC(".maps");

SEC("classifier/waf_steer")
int waf_steer_ingress(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // TC_ACT_UNSPEC is TCX_NEXT: whatever is attached after this still runs.
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end || eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_UNSPEC;
    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end || ip->ihl != 5 || ip->protocol != IPPROTO_TCP)
        return TC_ACT_UNSPEC;
    struct tcphdr *tcp = (void *)(ip + 1);
    if ((void *)(tcp + 1) > data_end)
        return TC_ACT_UNSPEC;

    struct steer_key key = {.daddr = ip->daddr, .dport = tcp->dest};
    if (!bpf_map_lookup_elem(&waf_steer, &key))
        return TC_ACT_UNSPEC;

    __u32 zero = 0;
    struct steer_cfg *cfg = bpf_map_lookup_elem(&waf_steer_cfg, &zero);
    if (!cfg)
        return TC_ACT_SHOT;

    skb->mark |= WAF_STEER_MARK;
    if (bpf_skb_store_bytes(skb, 0, cfg->bridge_mac, ETH_ALEN, 0))
        return TC_ACT_SHOT;

    __u64 *n = bpf_map_lookup_elem(&waf_steer_count, &zero);
    if (n)
        __sync_fetch_and_add(n, 1);

    if (cfg->redirect) {
        skb->mark |= NETPOLICY_MARK_SEEN | NETPOLICY_MARK_VALIDATED;
        return bpf_redirect(cfg->bridge_ifindex, BPF_F_INGRESS);
    }

    if (bpf_skb_change_type(skb, PACKET_HOST))
        return TC_ACT_SHOT;
    return TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "GPL";
