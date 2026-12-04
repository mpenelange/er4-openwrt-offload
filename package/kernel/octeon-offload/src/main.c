// SPDX-License-Identifier: GPL-2.0-only
/*
 * Octeon packet forwarding offload.
 *
 * Gets its flows from nf_flowtable hardware offload (fw4's flow_offloading_hw)
 * through the indirect flow block API, and sees received packets through the
 * Octeon ethernet driver's offload hook (asm/octeon/octeon-ethernet-offload.h).
 * A packet that matches a flow has its headers rewritten in its receive buffer
 * and goes straight back out through PKO, without an skb going through the
 * stack: the same fast path as Cavium's ipfwd offload, fed by nf_flowtable
 * instead of its own flow learning.
 *
 * Offloaded: IPv4 and IPv6 TCP/UDP flows between Octeon ports, with IPv4 NAT,
 * untagged or with one 802.1Q tag on either side (VLAN subinterfaces, VLAN
 * filtering bridges), and over PPPoE (in one tag or none) on either side;
 * and GRE (version 0, so not PPTP) passing through without NAT. In and
 * out of bonds of Octeon ports too (balance-xor and 802.3ad, with the
 * layer2, layer2+3 or layer3+4 hash), with the slave picked as the bond
 * would.
 * Refused, so they stay in the software flowtable: stacked VLANs, tunnels,
 * IPv6 NAT, flows out of other devices, other bond modes.
 *
 * With esp_fastpath=1, received IPsec ESP for this router's tunnel mode SAs
 * is decrypted here too, and flows that come out of the tunnel (received on
 * an xfrm interface, as nf_flowtable sees them) are forwarded as above. With
 * esp_fastpath_out=1, flows that nf_flowtable sends out of an xfrm interface
 * are encrypted here and leave as ESP. See esp.c.
 *
 * Safe on several cores at once (octeon_ethernet.receive_group_order): the
 * counters are per CPU or atomic, flows are looked up under RCU, and the
 * driver sends under the same per-queue lock as its own xmit.
 *
 * The driver hook comes from OpenWrt's octeon patch 703; a stock kernel without
 * it has the same vermagic, so this package installs there too. The hook is
 * therefore looked up at load time: without it the module still loads, says
 * so, and offloads nothing.
 *
 * Counters are in /proc/octeon_offload.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/if_pppox.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/rhashtable.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/ppp_defs.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/unaligned.h>
#include <net/bonding.h>
#include <net/checksum.h>
#include <net/flow_offload.h>
#include <net/ip.h>
#include <net/netfilter/nf_flow_table.h>
#include <net/pkt_cls.h>
#include <asm/octeon/octeon.h>
#include <asm/octeon/cvmx-config.h>
#include <asm/octeon/cvmx-pip-defs.h>
#include <asm/octeon/cvmx-wqe.h>
#include <asm/octeon/octeon-ethernet-offload.h>
#include "esp.h"
#include "pooldbg.h"

static unsigned int max_flows = 16384;
module_param(max_flows, uint, 0644);
MODULE_PARM_DESC(max_flows, "Most flows (one per direction) offloaded at once");

static bool pppoe_rx_spread;
module_param(pppoe_rx_spread, bool, 0444);
MODULE_PARM_DESC(pppoe_rx_spread, "Spread PPPoE input over the receive groups (cores) by its inner addresses and ports");

/* The driver's offload hook (patch 703), looked up at load time */
static struct {
	typeof(cvm_oct_offload_register) *reg;
	typeof(cvm_oct_offload_unregister) *unreg;
	typeof(cvm_oct_is_offload_port) *is_port;
	typeof(cvm_oct_offload_xmit) *xmit;
} oo_drv;
static bool oo_active;

static void oo_put_driver(void)
{
	if (oo_drv.reg)
		symbol_put(cvm_oct_offload_register);
	if (oo_drv.unreg)
		symbol_put(cvm_oct_offload_unregister);
	if (oo_drv.is_port)
		symbol_put(cvm_oct_is_offload_port);
	if (oo_drv.xmit)
		symbol_put(cvm_oct_offload_xmit);
	memset(&oo_drv, 0, sizeof(oo_drv));
}

static bool oo_get_driver(void)
{
	oo_drv.reg = symbol_get(cvm_oct_offload_register);
	oo_drv.unreg = symbol_get(cvm_oct_offload_unregister);
	oo_drv.is_port = symbol_get(cvm_oct_is_offload_port);
	oo_drv.xmit = symbol_get(cvm_oct_offload_xmit);
	if (oo_drv.reg && oo_drv.unreg && oo_drv.is_port && oo_drv.xmit)
		return true;
	oo_put_driver();
	return false;
}

/* --- counters --- */

struct oo_pcpu_stats {
	u64 rx_seen;		/* packets the driver showed us */
	u64 hits;		/* forwarded here */
	u64 misses;		/* candidates with no flow */
	u64 bypassed;		/* flow found, but sent to the stack (MTU) */
	u64 tx_errors;		/* forwarded here, but PKO refused them */
	u64 malformed;		/* PPPoE whose headers don't check out */
};
static DEFINE_PER_CPU(struct oo_pcpu_stats, oo_pcpu);

static atomic64_t oo_binds = ATOMIC64_INIT(0);
static atomic64_t oo_unbinds = ATOMIC64_INIT(0);
static atomic64_t oo_offered = ATOMIC64_INIT(0);
static atomic64_t oo_added = ATOMIC64_INIT(0);
static atomic64_t oo_refused = ATOMIC64_INIT(0);
static atomic64_t oo_removed = ATOMIC64_INIT(0);
/*
 * nf_flowtable offers a flow again whenever one of its packets takes the
 * software path (flow_offload_refresh(), at most once a second per flow):
 * not a new flow, and not refused either.
 */
static atomic64_t oo_reoffered = ATOMIC64_INIT(0);

/* Why a flow was refused: one counter each, in /proc/octeon_offload */
enum oo_refusal {
	OO_OK,
	OO_R_FULL,		/* max_flows reached */
	OO_R_NOMEM,
	OO_R_MATCH,		/* matches on more than we handle: stacked VLAN, tunnel */
	OO_R_PROTO,		/* not TCP, UDP or GRE */
	OO_R_L3,		/* neither IPv4 nor IPv6 */
	OO_R_VLAN,		/* not a single 802.1Q tag, or popped/pushed oddly */
	OO_R_ETH,		/* MAC address rewrite we can't read */
	OO_R_NAT,		/* IPv4 NAT rewrite we can't read */
	OO_R_IPV6_NAT,
	OO_R_OUT_DEV,		/* leaves through something other than an Octeon port or bond */
	OO_R_ACTION,		/* other actions: tunnels */
	OO_R_INCOMPLETE,	/* no way out, or not both MAC addresses */
	OO_R_DUP_KEY,		/* another flow already has the same match */
	OO_R_PPPOE,		/* PPPoE we don't handle: two sessions, tag inside */
	OO_R_COOKIE,		/* the cookie isn't the tuple the rule was built from */
	OO_R_BOND,		/* out of a bond we can't follow: mode, policy, slaves */
	OO_R_ESP_OFF,		/* in or out of an xfrm interface, without esp_fastpath[_out] */
	OO_R_ESP_OUT,		/* out of an xfrm interface, but not IPv4 TCP/UDP from a port */
	OO_R_MAX
};

static const char * const oo_refusal_names[OO_R_MAX] = {
	[OO_R_FULL] = "full",
	[OO_R_NOMEM] = "nomem",
	[OO_R_MATCH] = "match",
	[OO_R_PROTO] = "proto",
	[OO_R_L3] = "l3",
	[OO_R_VLAN] = "vlan",
	[OO_R_ETH] = "eth",
	[OO_R_NAT] = "nat",
	[OO_R_IPV6_NAT] = "ipv6_nat",
	[OO_R_OUT_DEV] = "out_dev",
	[OO_R_ACTION] = "action",
	[OO_R_INCOMPLETE] = "incomplete",
	[OO_R_DUP_KEY] = "dup_key",
	[OO_R_PPPOE] = "pppoe",
	[OO_R_COOKIE] = "cookie",
	[OO_R_BOND] = "bond",
	[OO_R_ESP_OFF] = "esp_off",
	[OO_R_ESP_OUT] = "esp_out",
};

static atomic64_t oo_refused_by[OO_R_MAX];

/* --- flows --- */

/*
 * What a received packet is matched on. IPv4 addresses go in src[0] and
 * dst[0]; the rest stays zero. A multiple of 4 bytes, for jhash2.
 */
struct oo_key {
	__be32 src[4];
	__be32 dst[4];
	__be16 sport;
	__be16 dport;
	int iif;
	u8 l3;			/* 4 or 6 */
	u8 proto;		/* IPPROTO_TCP, _UDP or _GRE (ports 0) */
	u16 vlan;		/* OO_TAGGED | VLAN ID, or 0 if untagged */
	u32 pppoe;		/* OO_PPPOE | session ID, or 0 if not PPPoE */
};

#define OO_TAGGED	0x8000
#define OO_PPPOE	0x10000
#define OO_PPPOE_SID(v)	((v) & 0xffff)

/* One direction of an nf_flowtable flow */
struct oo_flow {
	struct rhash_head node;		/* oo_flows, by key */
	struct rhash_head cookie_node;	/* oo_cookies, by cookie */
	unsigned long cookie;		/* nf_flowtable's tuple */
	struct oo_block_priv *owner;	/* the flowtable binding that added it */
	struct oo_key key;

	/* What the packet leaves with */
	u8 eth[2 * ETH_ALEN];		/* destination and source MAC */
	__be32 src;			/* IPv4 NAT: addresses and ports after it */
	__be32 dst;
	__be16 sport;
	__be16 dport;
	bool nat;
	u16 out_vlan;			/* OO_TAGGED | VLAN ID, or 0 */
	u16 out_tci;			/* the tag it leaves with */
	u32 out_pppoe;			/* OO_PPPOE | session ID, or 0 */
	u16 mtu;			/* of the route out (ppp0's for PPPoE), or 0 */
	struct net_device *out;		/* an Octeon port, or a bond of them */
	netdevice_tracker out_tracker;
	/*
	 * Or an xfrm interface: the packet leaves as ESP, through whatever
	 * port the SA's peer is behind (esp.c). eth[] and the out_ fields
	 * are unused then.
	 */
	bool esp_out;
	struct oo_esp_out_flow esp;
	/* Out of a bond: its slave for this flow, as bond_xmit_hash() picks */
	bool bond;
	u8 bond_mode;
	u8 bond_policy;
	u32 bond_hash;

	/* Counted in the receive path, reported to nf_flowtable as deltas */
	atomic64_t packets;
	atomic64_t bytes;
	unsigned long lastused;
	u64 reported_packets;
	u64 reported_bytes;

	struct rcu_head rcu;
};

static const struct rhashtable_params oo_flow_params = {
	.head_offset = offsetof(struct oo_flow, node),
	.key_offset = offsetof(struct oo_flow, key),
	.key_len = sizeof(struct oo_key),
	.automatic_shrinking = true,
};

static const struct rhashtable_params oo_cookie_params = {
	.head_offset = offsetof(struct oo_flow, cookie_node),
	.key_offset = offsetof(struct oo_flow, cookie),
	.key_len = sizeof(unsigned long),
	.automatic_shrinking = true,
};

static struct rhashtable oo_flows;	/* receive path, under RCU */
static struct rhashtable oo_cookies;	/* control path, under oo_lock */
static DEFINE_MUTEX(oo_lock);		/* adding and removing flows */
static atomic_t oo_nflows = ATOMIC_INIT(0);
static atomic_t oo_npppoe = ATOMIC_INIT(0);	/* flows received over PPPoE */

/* --- spreading PPPoE over the receive groups --- */

/*
 * With several receive groups (octeon_ethernet.receive_group_order), PIP picks
 * a packet's group from its tag, and the driver's tuple tag hashes IP
 * packets' addresses and ports. PIP doesn't parse IP inside PPPoE, so every
 * PPPoE packet gets the same non-IP tag and lands on one core. With
 * pppoe_rx_spread, a port that forwards PPPoE switches to tag mode
 * IP_OR_MASK (IP packets: the tuple tag as before; others: a hash of the
 * bytes a tag mask picks) with a mask that picks the session ID and, inside
 * it, the IPv4 addresses and ports, or 12 bytes of the IPv6 source address.
 * Every one of those bytes is the same for all packets of a flow, so a flow
 * still stays on one core, in order. Mask 1 is for PPPoE straight on the
 * port, mask 2 for PPPoE in one VLAN tag. The driver uses neither (its ports
 * have tag_mode 0, which ignores the masks).
 */
#define OO_PIP_TAG_MODE_IP_OR_MASK	2
#define OO_PIP_MASK_UNTAGGED		1
#define OO_PIP_MASK_TAGGED		2
#define OO_PIP_PORTS			64

static DECLARE_BITMAP(oo_pip_ports, OO_PIP_PORTS);	/* port looked at */
static u64 oo_pip_saved_tag[OO_PIP_PORTS], oo_pip_saved_cfg[OO_PIP_PORTS];
static DECLARE_BITMAP(oo_pip_changed, OO_PIP_PORTS);	/* and changed */
static DECLARE_BITMAP(oo_pip_tagged, OO_PIP_PORTS);	/* to mask 2 */
static DECLARE_BITMAP(oo_pip_mixed, OO_PIP_PORTS);	/* and put back */

static void oo_pip_mask_set(unsigned int mask, unsigned int offset,
			    unsigned int len)
{
	for (; len--; offset++) {
		u64 reg = CVMX_PIP_TAG_INCX(mask * 16 + offset / 8);

		cvmx_write_csr(reg, cvmx_read_csr(reg) | (0x80 >> (offset & 7)));
	}
}

static void oo_pip_masks(bool set)
{
	unsigned int i, vlan;

	for (i = OO_PIP_MASK_UNTAGGED * 16; i < (OO_PIP_MASK_TAGGED + 1) * 16; i++)
		cvmx_write_csr(CVMX_PIP_TAG_INCX(i), 0);
	if (!set)
		return;
	for (vlan = 0; vlan <= VLAN_HLEN; vlan += VLAN_HLEN) {
		unsigned int mask = vlan ? OO_PIP_MASK_TAGGED : OO_PIP_MASK_UNTAGGED;
		unsigned int ppp = ETH_HLEN + vlan;	/* PPPoE header */
		unsigned int ip = ppp + PPPOE_SES_HLEN;

		/* The session ID */
		oo_pip_mask_set(mask, ppp + 2, 2);
		/*
		 * IPv4 addresses and ports; in IPv6, bytes 4-15 of the source
		 * address. Not IPv4's checksum or IPv6's ports: in the other
		 * protocol those bytes change from packet to packet.
		 */
		oo_pip_mask_set(mask, ip + offsetof(struct iphdr, saddr), 12);
	}
}

/* In the receive path, the first time a port forwards a PPPoE flow */
static void oo_pip_spread(struct cvmx_wqe *work, bool tagged)
{
	union cvmx_pip_prt_tagx tag;
	union cvmx_pip_prt_cfgx cfg;
	int port = cvmx_wqe_get_port(work);

	if (port < 0 || port >= OO_PIP_PORTS)
		return;
	if (test_bit(port, oo_pip_ports)) {
		/*
		 * A mask only fits one layout: in the other, it picks bytes
		 * that change from packet to packet (PPPoE length, IPv4
		 * checksum, TCP sequence) and would spread a flow over the
		 * cores. Tagged and untagged PPPoE on one port: put its
		 * setting back (all PPPoE on one core again).
		 */
		if (test_bit(port, oo_pip_changed) &&
		    tagged != test_bit(port, oo_pip_tagged) &&
		    !test_and_set_bit(port, oo_pip_mixed)) {
			cvmx_write_csr(CVMX_PIP_PRT_TAGX(port), oo_pip_saved_tag[port]);
			cvmx_write_csr(CVMX_PIP_PRT_CFGX(port), oo_pip_saved_cfg[port]);
			pr_info("PIP port %d has PPPoE with and without a tag: not spreading it\n",
				port);
		}
		return;
	}
	if (test_and_set_bit(port, oo_pip_ports))
		return;
	tag.u64 = cvmx_read_csr(CVMX_PIP_PRT_TAGX(port));
	cfg.u64 = cvmx_read_csr(CVMX_PIP_PRT_CFGX(port));
	/* One receive group (nothing to spread over), or set up otherwise */
	if (!tag.s.grptag || tag.s.tag_mode || cfg.s.skip)
		return;
	oo_pip_saved_tag[port] = tag.u64;
	oo_pip_saved_cfg[port] = cfg.u64;
	if (tagged)
		set_bit(port, oo_pip_tagged);
	set_bit(port, oo_pip_changed);
	cfg.s.tag_inc = tagged ? OO_PIP_MASK_TAGGED : OO_PIP_MASK_UNTAGGED;
	cvmx_write_csr(CVMX_PIP_PRT_CFGX(port), cfg.u64);
	tag.s.tag_mode = OO_PIP_TAG_MODE_IP_OR_MASK;
	cvmx_write_csr(CVMX_PIP_PRT_TAGX(port), tag.u64);
	pr_info("spreading PPPoE input on PIP port %d over the receive groups\n",
		port);
}

/* Module exit, after the receive path is gone */
static void oo_pip_restore(void)
{
	int port;

	for_each_set_bit(port, oo_pip_changed, OO_PIP_PORTS) {
		cvmx_write_csr(CVMX_PIP_PRT_TAGX(port), oo_pip_saved_tag[port]);
		cvmx_write_csr(CVMX_PIP_PRT_CFGX(port), oo_pip_saved_cfg[port]);
	}
	oo_pip_masks(false);
}

/* --- receive path --- */

/*
 * A PPPoE session header at @p, @end the end of the frame: check it and
 * return where the IP packet starts, or NULL. Sets the session in @key and
 * the packet's ethertype in @proto (0 for pppd's LCP, IPCP and so on: not
 * malformed, just not ours), and in *@max how long it can be.
 */
static u8 *oo_pppoe_pull(u8 *p, const u8 *end, struct oo_key *key,
			 __be16 *proto, unsigned int *max)
{
	unsigned int len;

	if (end - p < PPPOE_SES_HLEN + sizeof(struct iphdr))
		return NULL;
	/* Version 1, type 1, code 0 (session data) */
	if (p[0] != 0x11 || p[1] != 0)
		return NULL;
	len = get_unaligned_be16(p + 4);	/* PPP protocol and payload */
	if (len < 2 || len > end - p - 6)
		return NULL;
	switch (get_unaligned_be16(p + 6)) {
	case PPP_IP:
		*proto = htons(ETH_P_IP);
		break;
	case PPP_IPV6:
		*proto = htons(ETH_P_IPV6);
		break;
	default:
		*proto = 0;		/* LCP, IPCP and so on: pppd's */
		return NULL;
	}
	key->pppoe = OO_PPPOE | get_unaligned_be16(p + 2);
	*max = len - 2;
	return p + PPPOE_SES_HLEN;
}

/*
 * PIP checked the IP and L4 headers of a packet it parsed as IP. One inside
 * PPPoE it didn't: check what forwarding relies on. The L4 checksum needs no
 * checking, because a NAT'd one is updated in place, not recomputed (see
 * oo_nat_l4_csum()).
 */
static bool oo_ip_ok(const u8 *l3, u8 l3proto, unsigned int max)
{
	unsigned int len, l4min;
	u8 proto;

	if (l3proto == 4) {
		const struct iphdr *iph = (const struct iphdr *)l3;

		if (iph->version != 4 || iph->ihl != 5 ||
		    ip_fast_csum(iph, iph->ihl))
			return false;
		len = ntohs(iph->tot_len);
		l4min = sizeof(*iph);
		proto = iph->protocol;
	} else {
		const struct ipv6hdr *ip6h = (const struct ipv6hdr *)l3;

		if (max < sizeof(*ip6h) || ip6h->version != 6)
			return false;
		len = ntohs(ip6h->payload_len) + sizeof(*ip6h);
		l4min = sizeof(*ip6h);
		proto = ip6h->nexthdr;
	}
	if (proto == IPPROTO_TCP)
		l4min += sizeof(struct tcphdr);
	else if (proto == IPPROTO_UDP)
		l4min += sizeof(struct udphdr);
	else if (proto == IPPROTO_GRE)
		l4min += 4;		/* flags, version and protocol */
	return len >= l4min && len <= max;
}

/* IPv4 NAT, for a packet whose L4 checksum PIP didn't check */
static void oo_nat_l4_csum(const struct oo_flow *flow, u8 *l4,
			   __be32 saddr, __be32 daddr,
			   __be16 sport, __be16 dport)
{
	__sum16 *sum;

	if (flow->key.proto == IPPROTO_TCP) {
		sum = &((struct tcphdr *)l4)->check;
	} else {
		sum = &((struct udphdr *)l4)->check;
		if (!*sum)	/* none */
			return;
	}
	csum_replace4(sum, saddr, flow->src);
	csum_replace4(sum, daddr, flow->dst);
	csum_replace2(sum, sport, flow->sport);
	csum_replace2(sum, dport, flow->dport);
	if (flow->key.proto == IPPROTO_UDP && !*sum)
		*sum = CSUM_MANGLED_0;
}

/*
 * The slave of a bond (balance-xor or 802.3ad) a flow leaves through: the one
 * bond_xmit_3ad_xor_slave_get() would pick, from the slaves the bond sends
 * on now, so this follows link changes and failover. NULL if there's none,
 * or the bond's setup changed since the flow was added.
 */
static struct net_device *oo_bond_slave(const struct oo_flow *flow)
{
	struct bonding *bond = netdev_priv(flow->out);
	struct bond_up_slave *slaves;
	struct net_device *dev;
	unsigned int count;

	if (READ_ONCE(bond->params.mode) != flow->bond_mode ||
	    READ_ONCE(bond->params.xmit_policy) != flow->bond_policy)
		return NULL;
	slaves = rcu_dereference(bond->usable_slaves);
	count = slaves ? READ_ONCE(slaves->count) : 0;
	if (!count)
		return NULL;
	dev = slaves->arr[flow->bond_hash % count]->dev;
	return oo_drv.is_port(dev) ? dev : NULL;
}

static enum cvm_oct_rx_result oo_rx(struct net_device *dev,
				    struct cvmx_wqe *work, struct sk_buff *skb)
{
	struct oo_pcpu_stats *st = this_cpu_ptr(&oo_pcpu);
	struct oo_key key = {};
	struct oo_esp_pkt esp = {};
	struct oo_esp_out eo;
	bool esp_out;
	struct oo_flow *flow;
	struct net_device *out;
	unsigned int len, mtu, max = ~0U, l3_offset = 0, encap;
	__be16 *ports, proto = skb->protocol;
	/* The frame as received: oo_esp_rx() moves the skb's headers */
	u8 *l3 = skb->data, *l4, *mac = skb_mac_header(skb), *new_mac, *p;
	const u8 *end = skb_tail_pointer(skb);
	/*
	 * unchecked: PIP didn't parse this IP packet (it is inside PPPoE or
	 * came out of ESP), so its headers are checked here (oo_ip_ok()) and
	 * its L4 checksum is neither known good nor PKO's to fill in.
	 */
	bool pppoe_in = false, unchecked = false, esp_try;
	u64 addr;
	void *dbg_start = NULL;
	int err;

	st->rx_seen++;
	/* Diagnostic build: is the pool skb intact? (pooldbg.c) */
	if (work->word2.s.bufs == 1 && oo_dbg_rx_enabled()) {
		enum oo_dbg_result r;

		dbg_start = oo_dbg_buf_start(work->packet_ptr.u64);
		r = oo_dbg_check(dbg_start, skb);
		if (unlikely(r != OO_DBG_OK)) {
			oo_dbg_report(OO_DBG_RX, r, dev->name, dbg_start, skb,
				      work, 0);
			return CVM_OCT_RX_PASS;
		}
	}
	esp_try = oo_esp_enabled();
	if (!atomic_read(&oo_nflows) && !esp_try)
		return CVM_OCT_RX_PASS;

	/*
	 * PIP has parsed the packet: only unfragmented IP with good checksums
	 * (TCP/UDP: tcp_or_udp, below) and at most one VLAN tag, in one buffer
	 * (the skb is that buffer, so rewriting it rewrites what PKO sends),
	 * addressed to us. PPPoE isn't IP to PIP: oo_ip_ok() checks it instead.
	 */
	if (work->word2.s.bufs != 1 || work->word2.s.vlan_stacked ||
	    skb->pkt_type != PACKET_HOST)
		return CVM_OCT_RX_PASS;
	if (work->word2.snoip.not_IP) {
		if (!atomic_read(&oo_npppoe))
			return CVM_OCT_RX_PASS;
	} else if (work->word2.s.IP_exc || work->word2.s.L4_error ||
		   work->word2.s.is_frag) {
		return CVM_OCT_RX_PASS;
	}

	key.iif = dev->ifindex;
	if (netif_is_bond_slave(dev)) {
		/*
		 * nf_flowtable's flow comes in on the bond. Only from a slave
		 * the bond takes input from (bond_handle_frame() drops the rest)
		 */
		struct net_device *master = netdev_master_upper_dev_get_rcu(dev);
		struct slave *slave = bond_slave_get_rcu(dev);

		if (!master || !slave || bond_is_slave_inactive(slave))
			return CVM_OCT_RX_PASS;
		key.iif = master->ifindex;
	}
	if (work->word2.s.vlan_valid) {
		/* The driver leaves the tag in: skb->data is at the TCI */
		if (proto != htons(ETH_P_8021Q))
			return CVM_OCT_RX_PASS;
		key.vlan = OO_TAGGED | (get_unaligned_be16(l3) & VLAN_VID_MASK);
		proto = get_unaligned((__be16 *)(l3 + 2));
		l3 += VLAN_HLEN;
	}
	if (work->word2.snoip.not_IP) {
		if (proto != htons(ETH_P_PPP_SES))
			return CVM_OCT_RX_PASS;
		l3 = oo_pppoe_pull(l3, end, &key, &proto, &max);
		if (!l3 && !proto)
			return CVM_OCT_RX_PASS;
		if (!l3 || !oo_ip_ok(l3, proto == htons(ETH_P_IP) ? 4 : 6, max)) {
			st->malformed++;
			return CVM_OCT_RX_PASS;
		}
		pppoe_in = true;
		unchecked = true;
		esp_try = false;	/* not ESP inside PPPoE */
	}

	/*
	 * Twice for a packet oo_esp_rx() decrypts: from here on, a packet
	 * not forwarded leaves through the "pass" label.
	 */
again:
	if (proto == htons(ETH_P_IP)) {
		struct iphdr *iph = (struct iphdr *)l3;

		if (iph->ihl != 5 || iph->ttl <= 1 || ip_is_fragment(iph))
			goto pass;
		key.l3 = 4;
		key.proto = iph->protocol;
		key.src[0] = iph->saddr;
		key.dst[0] = iph->daddr;
		len = ntohs(iph->tot_len);
		l4 = (u8 *)(iph + 1);
	} else if (proto == htons(ETH_P_IPV6)) {
		struct ipv6hdr *ip6h = (struct ipv6hdr *)l3;

		if (ip6h->hop_limit <= 1)
			goto pass;
		key.l3 = 6;
		key.proto = ip6h->nexthdr;	/* no extension headers */
		memcpy(key.src, &ip6h->saddr, sizeof(key.src));
		memcpy(key.dst, &ip6h->daddr, sizeof(key.dst));
		len = ntohs(ip6h->payload_len) + sizeof(*ip6h);
		l4 = (u8 *)(ip6h + 1);
	} else {
		goto pass;
	}

	ports = (__be16 *)l4;
	switch (key.proto) {
	case IPPROTO_TCP:
		/* Connection tracking sees connections start and end */
		if (((struct tcphdr *)l4)->syn || ((struct tcphdr *)l4)->fin ||
		    ((struct tcphdr *)l4)->rst)
			goto pass;
		fallthrough;
	case IPPROTO_UDP:
		/* PIP checked the L4 checksum only if it saw TCP/UDP */
		if (!unchecked && !work->word2.s.tcp_or_udp)
			goto pass;
		key.sport = ports[0];
		key.dport = ports[1];
		break;
	case IPPROTO_GRE:
		/*
		 * Matched on addresses only; never NAT'd (see oo_flow_parse()).
		 * PIP doesn't parse GRE: as nf_flow_tuple_ip(), only version 0
		 * (PPTP's version 1 between the same hosts isn't this flow)
		 * with its 4-byte header there.
		 */
		if (len < (l4 - l3) + 4 || (get_unaligned_be16(l4) & 7))
			goto pass;
		break;
	case IPPROTO_ESP:
		/* Never a flow (ports 0): only looked up to end up below */
		if (!esp_try || key.l3 != 4)
			goto pass;
		break;
	default:
		goto pass;
	}

	/* The driver calls us under rcu_read_lock() */
	flow = rhashtable_lookup(&oo_flows, &key, oo_flow_params);
	if (!flow) {
		/*
		 * ESP for this router, perhaps: only now, as a flow (UDP port
		 * 4500 forwarded to a host behind it) means it isn't.
		 */
		if (esp_try && key.l3 == 4 &&
		    (key.proto == IPPROTO_ESP ||
		     (key.proto == IPPROTO_UDP &&
		      key.dport == htons(OO_ESP_NATT_PORT)))) {
			esp_try = false;
			switch (oo_esp_rx(dev, skb, (struct iphdr *)l3, end,
					  &esp)) {
			case OO_ESP_PUNT:
				break;
			case OO_ESP_DROPPED:
				return CVM_OCT_RX_TAKEN_SKB;
			case OO_ESP_INNER:
				/*
				 * Decrypted: the inner packet, as received on
				 * the SA's xfrm interface. It can't go back to
				 * the stack as it came any more.
				 */
				l3 = esp.l3;
				max = esp.len;
				if (!esp.v4_ok || !oo_ip_ok(l3, 4, max))
					goto pass;
				memset(&key, 0, sizeof(key));
				key.iif = esp.dev->ifindex;
				proto = htons(ETH_P_IP);
				unchecked = true;
				goto again;
			}
		}
		st->misses++;
		goto pass;
	}
	/*
	 * Too big for the way out: the stack fragments or sends the ICMP.
	 * Out over PPPoE, the port's MTU less the PPPoE header, and the
	 * route's (ppp0's) if that's smaller.
	 */
	out = flow->out;
	if (flow->bond) {
		out = oo_bond_slave(flow);
		if (unlikely(!out)) {
			st->bypassed++;
			goto pass;
		}
	}
	mtu = READ_ONCE(flow->out->mtu) - (flow->out_pppoe ? PPPOE_SES_HLEN : 0);
	if (flow->mtu && flow->mtu < mtu)
		mtu = flow->mtu;
	if (unlikely(len > mtu)) {
		st->bypassed++;
		goto pass;
	}

	/*
	 * Into an IPsec tunnel: is this a packet to encrypt here, and what
	 * goes around it? The flow's way out is the xfrm interface; the port
	 * is the one the outer packet leaves by. (Never a packet out of a
	 * tunnel: oo_flow_parse() refuses such flows.)
	 */
	esp_out = flow->esp_out;
	encap = (flow->out_vlan ? VLAN_HLEN : 0) +
		(flow->out_pppoe ? PPPOE_SES_HLEN : 0);
	if (esp_out) {
		if (unlikely(!oo_esp_out_enabled() || esp.x)) {
			oo_esp_out_off();
			goto pass;
		}
		if (!oo_esp_out_check(&flow->esp, flow->out,
				      (struct iphdr *)l3, len, skb->mark, &eo))
			goto pass;
		out = eo.port;
		encap = eo.hlen;
	}

	/*
	 * The frame now starts where its new Ethernet header, tag and PPPoE
	 * header end at the IP header: later for a tag or PPPoE header taken
	 * off, earlier (into the buffer's headroom,
	 * CVMX_HELPER_FIRST_MBUFF_SKIP) for one put on, or for the headers
	 * of a tunnel.
	 */
	new_mac = l3 - ETH_HLEN - encap;
	addr = work->packet_ptr.s.addr + (new_mac - mac);
	/* back counts the 128-byte lines from addr to the buffer's start */
	if (unlikely((addr >> 7) <
		     (work->packet_ptr.s.addr >> 7) - work->packet_ptr.s.back)) {
		if (esp_out)
			oo_esp_out_no_room();
		else
			st->bypassed++;
		goto pass;
	}
	if (esp_out) {
		/*
		 * The ESP trailer and ICV go behind the packet, over whatever
		 * followed it in the frame, and must end inside the pool
		 * buffer: behind that is the skb's shared info. The buffer
		 * starts on the line back counts to, which is as far from
		 * the frame in memory as it is in physical addresses.
		 */
		const u8 *buf = mac - (work->packet_ptr.s.addr -
				       (((work->packet_ptr.s.addr >> 7) -
					 work->packet_ptr.s.back) << 7));

		if (unlikely(l3 + len + eo.tlen > buf + CVMX_FPA_PACKET_POOL_SIZE ||
			     l3 + len + eo.tlen > skb_end_pointer(skb) ||
			     new_mac < buf)) {
			oo_esp_out_no_room();
			goto pass;
		}
		/*
		 * Last: the SA's lock, and a sequence number. With it the
		 * packet is no longer the stack's to send.
		 */
		if (!oo_esp_out_take(&eo, len))
			goto pass;
	}
	/*
	 * Out of an IPsec tunnel: only what its policy lets through. Last
	 * before the packet is rewritten: refused, it is dropped; allowed, it
	 * is no longer the stack's to have.
	 */
	if (esp.x && !oo_esp_forward_ok(skb, &esp))
		return CVM_OCT_RX_TAKEN_SKB;
	/* Built back to front from the IP header: [PPPoE], type, [tag], MACs */
	p = l3;
	if (esp_out) {
		/* Later, around the outer packet: see below */
	} else if (flow->out_pppoe) {
		p -= PPPOE_SES_HLEN;
		p[0] = 0x11;
		p[1] = 0;
		put_unaligned_be16(OO_PPPOE_SID(flow->out_pppoe), p + 2);
		put_unaligned_be16(len + 2, p + 4);
		put_unaligned_be16(key.l3 == 4 ? PPP_IP : PPP_IPV6, p + 6);
		put_unaligned(htons(ETH_P_PPP_SES), (__be16 *)(p - 2));
	} else {
		put_unaligned(proto, (__be16 *)(p - 2));
	}
	if (!esp_out)
		memcpy(new_mac, flow->eth, sizeof(flow->eth));
	if (flow->out_vlan) {
		put_unaligned(htons(ETH_P_8021Q), (__be16 *)(new_mac + 12));
		put_unaligned_be16(flow->out_tci, new_mac + 14);
	}
	if (new_mac != mac) {
		work->packet_ptr.s.back += (addr >> 7) -
					   (work->packet_ptr.s.addr >> 7);
		work->packet_ptr.s.addr = addr;
		work->word1.len -= new_mac - mac;
	}
	if (esp.dev) {
		/*
		 * The frame ends with the inner packet, not with the ESP
		 * trailer and ICV behind it. They are still there, and more
		 * of the buffer behind them, to pad a short frame over.
		 */
		unsigned int flen = (l3 - new_mac) + len;

		if (flen < ETH_ZLEN) {
			memset(new_mac + flen, 0, ETH_ZLEN - flen);
			flen = ETH_ZLEN;
		}
		work->word1.len = flen;
	}

	if (key.l3 == 4) {
		struct iphdr *iph = (struct iphdr *)l3;

		iph->ttl--;
		if (flow->nat) {
			if (unchecked || esp_out) {
				/*
				 * PIP didn't check it, so don't recompute it;
				 * or PKO can't: it will be ciphertext.
				 */
				oo_nat_l4_csum(flow, l4, iph->saddr, iph->daddr,
					       ports[0], ports[1]);
			} else {
				/* PKO fills in the TCP/UDP checksum */
				l3_offset = l3 - new_mac;
			}
			iph->saddr = flow->src;
			iph->daddr = flow->dst;
			ports[0] = flow->sport;
			ports[1] = flow->dport;
		}
		ip_send_check(iph);
	} else {
		/* The hop limit isn't in any checksum */
		((struct ipv6hdr *)l3)->hop_limit--;
	}

	if (pppoe_in && unlikely(pppoe_rx_spread))
		oo_pip_spread(work, key.vlan);

	if (esp_out) {
		/*
		 * The packet is as it leaves: now the outer packet around
		 * it, and that one's Ethernet header. The frame is at least
		 * the 44 bytes of tunnel headers longer than the shortest.
		 */
		unsigned int olen = oo_esp_out_build(&eo, flow->out, skb, l3, len);

		if (unlikely(!olen))
			return CVM_OCT_RX_TAKEN_SKB;
		memcpy(new_mac, eo.eth, sizeof(eo.eth));
		put_unaligned(htons(ETH_P_IP), (__be16 *)(new_mac + 2 * ETH_ALEN));
		work->word1.len = ETH_HLEN + olen;
	}

	atomic64_inc(&flow->packets);
	atomic64_add(len, &flow->bytes);
	if (READ_ONCE(flow->lastused) != jiffies)
		WRITE_ONCE(flow->lastused, jiffies);

	/* Diagnostic build: PKO must free the buffer the packet came in */
	if (dbg_start &&
	    unlikely(oo_dbg_buf_start(work->packet_ptr.u64) != dbg_start))
		oo_dbg_report(OO_DBG_TX, OO_DBG_TXFREE, out->name, dbg_start,
			      skb, work, work->packet_ptr.u64);

	/* Frees the work and its buffers if it can't send them */
	err = oo_drv.xmit(out, work, 0, l3_offset);
	if (unlikely(err))
		st->tx_errors++;
	else
		st->hits++;
	if (esp_out)
		oo_esp_out_sent(flow->out, len, err);
	return CVM_OCT_RX_TAKEN_WORK;

pass:
	/* Decrypted: the skb is the inner packet, from the xfrm interface */
	if (esp.x)
		oo_esp_to_stack(skb, &esp);
	return CVM_OCT_RX_PASS;
}

static const struct cvm_oct_offload_ops oo_ops = {
	.owner = THIS_MODULE,
	.rx = oo_rx,
};

/* --- flows from nf_flowtable --- */

/*
 * One per port and flowtable. A port can be bound to two flowtables at once:
 * when fw4 reloads, nftables binds the new flowtable before it unbinds the
 * old one.
 *
 * Keyed on the flowtable (the setup call's data), not bo->block: when this
 * module registers while a flowtable exists, the kernel replays its binding
 * with a zeroed bo (existing_qdiscs_register()), so bo->block is NULL then.
 * Keyed on the block, that binding never matched the flowtable's unbind,
 * outlived the flowtable, and module unload ran nf_flowtable's cleanup on
 * the freed flowtable.
 */
struct oo_block_priv {
	struct list_head list;
	struct net_device *dev;
	void *flowtable;
	/*
	 * Set under oo_lock at unbind, before its flows are purged: a
	 * REPLACE already in oo_flow_add() (nf_flowtable doesn't hold its
	 * block lock against an indirect unbind) mustn't add one after.
	 */
	bool dying;
};

/*
 * oo_block_priv_list: bind and unbind run under flow_indr_block_lock, but
 * oo_block_release() under a flowtable's own lock.
 */
static DEFINE_MUTEX(oo_block_lock);

static LIST_HEAD(oo_block_priv_list);
static LIST_HEAD(oo_block_cb_list);

#define OO_ETH_DST_HI	BIT(0)
#define OO_ETH_DST_LO	BIT(1)
#define OO_ETH_SRC_HI	BIT(2)
#define OO_ETH_SRC_LO	BIT(3)
#define OO_ETH_ALL	(OO_ETH_DST_HI | OO_ETH_DST_LO | OO_ETH_SRC_HI | \
			 OO_ETH_SRC_LO)

/*
 * nf_flowtable sets the MAC addresses with four 32-bit mangles built from
 * memcpy()s and shifts in CPU byte order (flow_offload_eth_src() and
 * _dst()), which only lay the bytes out in place on a little-endian CPU.
 * Octeon is big-endian, so undo that construction instead of applying the
 * mangles as masks: this gives the right bytes either way.
 */
static int oo_parse_eth(const struct flow_action_entry *act, u8 *eth,
			unsigned int *seen)
{
	u32 val = act->mangle.val;
	u16 v16;

	switch (act->mangle.offset) {
	case 0:			/* destination bytes 0-3 */
		if (act->mangle.mask)
			return -EOPNOTSUPP;
		memcpy(eth, &val, 4);
		*seen |= OO_ETH_DST_HI;
		return 0;
	case 4:
		if (act->mangle.mask == ~0x0000ffffU) {
			/* destination bytes 4-5 */
			v16 = val;
			memcpy(eth + 4, &v16, 2);
			*seen |= OO_ETH_DST_LO;
			return 0;
		}
		if (act->mangle.mask == ~0xffff0000U) {
			/* source bytes 0-1 */
			v16 = val >> 16;
			memcpy(eth + ETH_ALEN, &v16, 2);
			*seen |= OO_ETH_SRC_HI;
			return 0;
		}
		return -EOPNOTSUPP;
	case 8:			/* source bytes 2-5 */
		if (act->mangle.mask)
			return -EOPNOTSUPP;
		memcpy(eth + ETH_ALEN + 2, &val, 4);
		*seen |= OO_ETH_SRC_LO;
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* IPv4 address and port mangles are in network byte order */
static int oo_parse_nat(const struct flow_action_entry *act,
			struct oo_flow *flow)
{
	u32 mask = ntohl((__force __be32)act->mangle.mask);
	u32 val = ntohl((__force __be32)act->mangle.val);

	switch (act->mangle.htype) {
	case FLOW_ACT_MANGLE_HDR_TYPE_IP4:
		if (mask)
			return -EOPNOTSUPP;
		if (act->mangle.offset == offsetof(struct iphdr, saddr))
			flow->src = htonl(val);
		else if (act->mangle.offset == offsetof(struct iphdr, daddr))
			flow->dst = htonl(val);
		else
			return -EOPNOTSUPP;
		break;
	case FLOW_ACT_MANGLE_HDR_TYPE_TCP:
	case FLOW_ACT_MANGLE_HDR_TYPE_UDP:
		if (act->mangle.offset)
			return -EOPNOTSUPP;
		if (mask == 0x0000ffff)
			flow->sport = htons(val >> 16);
		else if (mask == 0xffff0000)
			flow->dport = htons(val & 0xffff);
		else
			return -EOPNOTSUPP;
		break;
	default:
		return -EOPNOTSUPP;
	}
	flow->nat = true;
	return 0;
}

#define OO_KEYS (BIT_ULL(FLOW_DISSECTOR_KEY_META) |		\
		 BIT_ULL(FLOW_DISSECTOR_KEY_CONTROL) |		\
		 BIT_ULL(FLOW_DISSECTOR_KEY_BASIC) |		\
		 BIT_ULL(FLOW_DISSECTOR_KEY_IPV4_ADDRS) |	\
		 BIT_ULL(FLOW_DISSECTOR_KEY_IPV6_ADDRS) |	\
		 BIT_ULL(FLOW_DISSECTOR_KEY_TCP) |		\
		 BIT_ULL(FLOW_DISSECTOR_KEY_PORTS) |		\
		 BIT_ULL(FLOW_DISSECTOR_KEY_VLAN))

/* The port a rule's packets come in on, or 0 */
static int oo_rule_iif(struct flow_rule *rule)
{
	struct flow_match_meta meta;

	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_META))
		return 0;
	flow_rule_match_meta(rule, &meta);
	return meta.key->ingress_ifindex;
}

/*
 * What the rule doesn't say: whether the flow comes in over PPPoE (the rule
 * has no PPPoE match and no pop action), and the route's MTU. nf_flowtable's
 * cookie is the flow's tuple for this direction (nf_flow_offload_init(): the
 * address of flow->tuplehash[dir].tuple), which stays valid while the
 * FLOW_CLS_REPLACE call runs. Only read it then, never keep it. Its encap[]
 * lists the tags and PPPoE session the flow is received with, outermost
 * first.
 */
static enum oo_refusal oo_parse_tuple(const struct flow_offload_tuple *t,
				      struct oo_flow *flow)
{
	u32 matched = flow->key.vlan;	/* from the rule, if it shows one */
	int i, tags = 0;

	/* Check it's what the rule was built from */
	if (t->l3proto != (flow->key.l3 == 4 ? AF_INET : AF_INET6) ||
	    t->l4proto != flow->key.proto ||
	    memcmp(&t->src_v6, flow->key.src,
		   flow->key.l3 == 4 ? 4 : sizeof(flow->key.src)) ||
	    memcmp(&t->dst_v6, flow->key.dst,
		   flow->key.l3 == 4 ? 4 : sizeof(flow->key.dst)))
		return OO_R_COOKIE;

	for (i = 0; i < t->encap_num; i++) {
		/* A bridge's VLAN filtering tag: no frame tag to pop */
		if (t->in_vlan_ingress & BIT(i))
			return OO_R_VLAN;
		switch (t->encap[i].proto) {
		case htons(ETH_P_8021Q):
			/* Nothing inside PPPoE */
			if (flow->key.pppoe)
				return OO_R_PPPOE;
			/*
			 * The tag the frame comes in with. nf_flow_rule_match()
			 * fills in the rule's VLAN key but never sets its bit in
			 * used_keys, so the rule doesn't show it; the tuple does.
			 */
			if (tags++ || (matched &&
				       matched != (OO_TAGGED | t->encap[i].id)))
				return OO_R_VLAN;	/* two tags */
			flow->key.vlan = OO_TAGGED | t->encap[i].id;
			break;
		case htons(ETH_P_PPP_SES):
			if (flow->key.pppoe)
				return OO_R_PPPOE;
			flow->key.pppoe = OO_PPPOE | t->encap[i].id;
			break;
		default:
			return OO_R_VLAN;	/* 802.1ad */
		}
	}
	flow->mtu = t->mtu;
	return OO_OK;
}

/*
 * bond_xmit_hash() of the packets of @flow, as they leave (bond_eth_hash(),
 * bond_flow_ip() and bond_ip_hash() for the layer2, layer2+3 and layer3+4
 * policies). The bond sees a tag on top of it as skb metadata, not in the
 * frame, so it isn't hashed; PPPoE isn't IP to it, so only its MACs are.
 */
static u32 oo_bond_hash(const struct oo_flow *flow, u8 policy)
{
	__be16 type = flow->out_pppoe ? htons(ETH_P_PPP_SES) :
		      flow->key.l3 == 4 ? htons(ETH_P_IP) : htons(ETH_P_IPV6);
	u32 eth = flow->eth[ETH_ALEN - 1] ^ flow->eth[2 * ETH_ALEN - 1] ^
		  be16_to_cpu(type);
	__be32 src, dst, ports;
	u32 hash;

	if (policy == BOND_XMIT_POLICY_LAYER2 || flow->out_pppoe)
		return eth;
	if (flow->key.l3 == 4) {
		src = flow->src;
		dst = flow->dst;
	} else {
		src = (__force __be32)ipv6_addr_hash((const struct in6_addr *)flow->key.src);
		dst = (__force __be32)ipv6_addr_hash((const struct in6_addr *)flow->key.dst);
	}
	if (policy == BOND_XMIT_POLICY_LAYER23) {
		hash = eth;
	} else {
		/* The ports as one word, as __skb_flow_get_ports() reads them */
		ports = 0;
		if (flow->key.proto != IPPROTO_GRE) {
			memcpy(&ports, &flow->sport, 2);
			memcpy((u8 *)&ports + 2, &flow->dport, 2);
		}
		hash = (__force u32)ports;
	}
	hash ^= (__force u32)dst ^ (__force u32)src;
	hash ^= hash >> 16;
	hash ^= hash >> 8;
	return policy == BOND_XMIT_POLICY_LAYER34 ? hash >> 1 : hash;
}

/*
 * Out of a bond: only one whose slaves are all Octeon ports, in a mode that
 * picks the slave by hash (balance-xor, 802.3ad), with a hash we copy.
 * Other modes (active-backup, round robin, alb/tlb) and the encap and
 * vlan+srcmac policies stay in the software path.
 */
static enum oo_refusal oo_bond_parse(struct oo_flow *flow)
{
	struct bonding *bond = netdev_priv(flow->out);
	struct bond_up_slave *slaves;
	enum oo_refusal why = OO_OK;
	unsigned int i;

	flow->bond_mode = READ_ONCE(bond->params.mode);
	flow->bond_policy = READ_ONCE(bond->params.xmit_policy);
	if (flow->bond_mode != BOND_MODE_XOR &&
	    flow->bond_mode != BOND_MODE_8023AD)
		return OO_R_BOND;
	if (flow->bond_policy != BOND_XMIT_POLICY_LAYER2 &&
	    flow->bond_policy != BOND_XMIT_POLICY_LAYER23 &&
	    flow->bond_policy != BOND_XMIT_POLICY_LAYER34)
		return OO_R_BOND;

	rcu_read_lock();
	slaves = rcu_dereference(bond->all_slaves);
	if (!slaves || !slaves->count)
		why = OO_R_BOND;
	for (i = 0; slaves && i < slaves->count; i++)
		if (!oo_drv.is_port(slaves->arr[i]->dev))
			why = OO_R_BOND;
	rcu_read_unlock();
	if (why != OO_OK)
		return why;

	flow->bond_hash = oo_bond_hash(flow, flow->bond_policy);
	return OO_OK;
}

/*
 * Fill @flow from an nf_flowtable rule (and its tuple @t) for a flow
 * received on @in. Returns OO_OK, or why the flow can't be offloaded.
 */
static enum oo_refusal oo_flow_parse(struct flow_rule *rule,
				     const struct flow_offload_tuple *t,
				     struct net_device *in,
				     struct oo_flow *flow)
{
	enum oo_refusal why;
	struct flow_dissector *dissector = rule->match.dissector;
	struct flow_match_control control;
	struct flow_match_basic basic;
	struct flow_match_ports ports;
	struct flow_action_entry *act;
	unsigned int eth_seen = 0;
	bool popped = false;
	int i;

	/* Not stacked VLAN or tunnel matches */
	if (dissector->used_keys & ~OO_KEYS)
		return OO_R_MATCH;
	if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_CONTROL) ||
	    !flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_BASIC))
		return OO_R_MATCH;
	flow->key.iif = in->ifindex;

	flow_rule_match_basic(rule, &basic);
	switch (basic.key->ip_proto) {
	case IPPROTO_TCP:
	case IPPROTO_UDP:
		if (!flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
			return OO_R_MATCH;
		break;
	case IPPROTO_GRE:
		/*
		 * GRE version 0 without NAT (nft_flow_offload_eval()), matched
		 * on addresses and protocol only: ports stay 0
		 */
		if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_PORTS))
			return OO_R_MATCH;
		break;
	default:
		return OO_R_PROTO;
	}
	flow->key.proto = basic.key->ip_proto;

	flow_rule_match_control(rule, &control);
	if (control.key->addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS) {
		struct flow_match_ipv4_addrs addrs;

		flow_rule_match_ipv4_addrs(rule, &addrs);
		flow->key.l3 = 4;
		flow->key.src[0] = addrs.key->src;
		flow->key.dst[0] = addrs.key->dst;
	} else if (control.key->addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS) {
		struct flow_match_ipv6_addrs addrs;

		flow_rule_match_ipv6_addrs(rule, &addrs);
		flow->key.l3 = 6;
		memcpy(flow->key.src, &addrs.key->src, sizeof(flow->key.src));
		memcpy(flow->key.dst, &addrs.key->dst, sizeof(flow->key.dst));
	} else {
		return OO_R_L3;
	}

	if (flow_rule_match_key(rule, FLOW_DISSECTOR_KEY_VLAN)) {
		struct flow_match_vlan vlan;

		flow_rule_match_vlan(rule, &vlan);
		if (vlan.key->vlan_tpid != htons(ETH_P_8021Q) ||
		    vlan.mask->vlan_id != VLAN_VID_MASK)
			return OO_R_VLAN;
		flow->key.vlan = OO_TAGGED | vlan.key->vlan_id;
	}

	if (flow->key.proto != IPPROTO_GRE) {
		flow_rule_match_ports(rule, &ports);
		flow->key.sport = ports.key->src;
		flow->key.dport = ports.key->dst;
	}

	why = oo_parse_tuple(t, flow);
	if (why != OO_OK)
		return why;

	/* Without NAT, the packet leaves with what it came in with */
	flow->src = flow->key.src[0];
	flow->dst = flow->key.dst[0];
	flow->sport = flow->key.sport;
	flow->dport = flow->key.dport;

	flow_action_for_each(i, act, &rule->action) {
		switch (act->id) {
		case FLOW_ACTION_MANGLE:
			if (act->mangle.htype == FLOW_ACT_MANGLE_HDR_TYPE_ETH) {
				if (oo_parse_eth(act, flow->eth, &eth_seen))
					return OO_R_ETH;
			} else if (flow->key.l3 == 4) {
				if (oo_parse_nat(act, flow))
					return OO_R_NAT;
			} else {
				return OO_R_IPV6_NAT;
			}
			break;
		case FLOW_ACTION_CSUM:
			/* The receive path fixes the checksums */
			break;
		case FLOW_ACTION_REDIRECT:
			if (flow->out)
				return OO_R_ACTION;
			if (!act->dev)
				return OO_R_OUT_DEV;
			if (netif_is_bond_master(act->dev))
				flow->bond = true;
			else if (oo_esp_is_xfrmi(act->dev))
				flow->esp_out = true;	/* see below */
			else if (!oo_drv.is_port(act->dev))
				return OO_R_OUT_DEV;
			flow->out = act->dev;
			break;
		case FLOW_ACTION_VLAN_POP:
			/* The tag it was matched on */
			if (!flow->key.vlan || popped)
				return OO_R_VLAN;
			popped = true;
			break;
		case FLOW_ACTION_VLAN_PUSH:
			if (flow->out_vlan || act->vlan.proto != htons(ETH_P_8021Q))
				return OO_R_VLAN;
			flow->out_vlan = OO_TAGGED | act->vlan.vid;
			flow->out_tci = act->vlan.vid |
					(act->vlan.prio << VLAN_PRIO_SHIFT);
			break;
		case FLOW_ACTION_PPPOE_PUSH:
			/*
			 * Out through ppp0: the redirect is to the port under
			 * it, and the destination MAC the PPPoE server's
			 * (nft_dev_path_info()). nf_flowtable may list the
			 * push before or after the tag's; the frame is always
			 * [tag] PPPoE IP.
			 */
			if (flow->out_pppoe)
				return OO_R_PPPOE;
			flow->out_pppoe = OO_PPPOE | act->pppoe.sid;
			break;
		default:
			/* Tunnels */
			return OO_R_ACTION;
		}
	}

	if (popped != !!flow->key.vlan)
		return OO_R_VLAN;
	/* GRE has no ports to rewrite, and its NAT needs PPTP's call IDs */
	if (flow->nat && flow->key.proto == IPPROTO_GRE)
		return OO_R_NAT;
	if (flow->esp_out) {
		/*
		 * Out of an xfrm interface: nf_flowtable knows no more than
		 * that (the MAC addresses in its rule are the interface's
		 * and its neighbour entry's, all zero). The receive path
		 * finds the SA and the outer packet's way out. Only what
		 * oo_esp_out_check() and xfrmi_xmit() agree on: IPv4 TCP or
		 * UDP, received on a port (not decrypted here first), sent
		 * to the interface by a route (xmit_type NEIGH: the tuple
		 * then holds it) and with nothing else put on.
		 */
		if (!oo_esp_out_enabled())
			return OO_R_ESP_OFF;
		if (flow->key.l3 != 4 || flow->key.proto == IPPROTO_GRE ||
		    oo_esp_is_xfrmi(in) || flow->out_vlan || flow->out_pppoe ||
		    t->xmit_type != FLOW_OFFLOAD_XMIT_NEIGH ||
		    !oo_esp_out_flow_init(&flow->esp, flow->out, t->dst_cache,
					  flow->src, flow->dst, flow->sport,
					  flow->dport, flow->key.proto))
			return OO_R_ESP_OUT;
		return OO_OK;
	}
	if (!flow->out || eth_seen != OO_ETH_ALL)
		return OO_R_INCOMPLETE;
	if (flow->bond)
		return oo_bond_parse(flow);
	return OO_OK;
}

/* A flow not added after all: what oo_flow_parse() took for it */
static void oo_flow_discard(struct oo_flow *flow)
{
	if (flow->esp_out && flow->esp.rt)
		oo_esp_out_flow_release(&flow->esp);
	kfree(flow);
}

/* The receive path no longer sees the flow: nothing gives it a bundle now */
static void oo_flow_free_rcu(struct rcu_head *rcu)
{
	oo_flow_discard(container_of(rcu, struct oo_flow, rcu));
}

/* Under oo_lock */
static void oo_flow_remove(struct oo_flow *flow)
{
	rhashtable_remove_fast(&oo_flows, &flow->node, oo_flow_params);
	rhashtable_remove_fast(&oo_cookies, &flow->cookie_node,
			       oo_cookie_params);
	atomic_dec(&oo_nflows);
	if (flow->key.pppoe)
		atomic_dec(&oo_npppoe);
	atomic64_inc(&oo_removed);
	netdev_put(flow->out, &flow->out_tracker);
	/* The receive path may still be forwarding with it */
	call_rcu(&flow->rcu, oo_flow_free_rcu);
}

/* Module exit: the receive path is gone, no RCU grace period needed */
static void oo_flow_free(void *ptr, void *arg)
{
	struct oo_flow *flow = ptr;

	netdev_put(flow->out, &flow->out_tracker);
	oo_flow_discard(flow);
}

static bool oo_have_cookie(unsigned long cookie)
{
	bool have;

	mutex_lock(&oo_lock);
	have = rhashtable_lookup_fast(&oo_cookies, &cookie, oo_cookie_params);
	mutex_unlock(&oo_lock);
	return have;
}

static int oo_flow_refuse(enum oo_refusal why, int err)
{
	atomic64_inc(&oo_refused);
	atomic64_inc(&oo_refused_by[why]);
	return err;
}

static int oo_flow_add(struct oo_block_priv *priv, struct flow_cls_offload *f)
{
	enum oo_refusal why;
	struct oo_flow *flow;
	int err;

	/*
	 * Offered again (see oo_reoffered): already offloaded, keep it.
	 * nf_flowtable tears a flow down and offers a new one when its way
	 * out changes, so a flow it offers again is the same flow.
	 */
	if (oo_have_cookie(f->cookie)) {
		atomic64_inc(&oo_reoffered);
		return 0;
	}

	atomic64_inc(&oo_offered);
	/*
	 * Out of an IPsec tunnel: its packets only get here decrypted by
	 * oo_esp_rx(). Offered again once that is on (see oo_reoffered), as
	 * is a flow into a tunnel that oo_flow_parse() refuses for the same.
	 */
	if (oo_esp_is_xfrmi(priv->dev) && !oo_esp_enabled())
		return oo_flow_refuse(OO_R_ESP_OFF, -EOPNOTSUPP);
	if (atomic_read(&oo_nflows) >= READ_ONCE(max_flows))
		return oo_flow_refuse(OO_R_FULL, -ENOSPC);

	flow = kzalloc(sizeof(*flow), GFP_KERNEL);
	if (!flow)
		return oo_flow_refuse(OO_R_NOMEM, -ENOMEM);
	flow->cookie = f->cookie;
	flow->owner = priv;
	flow->lastused = jiffies;

	why = oo_flow_parse(flow_cls_offload_flow_rule(f),
			    (const struct flow_offload_tuple *)f->cookie,
			    priv->dev, flow);
	if (why != OO_OK) {
		oo_flow_discard(flow);
		return oo_flow_refuse(why, -EOPNOTSUPP);
	}

	mutex_lock(&oo_lock);
	if (priv->dying) {
		mutex_unlock(&oo_lock);
		oo_flow_discard(flow);
		atomic64_dec(&oo_offered);
		return -EOPNOTSUPP;
	}
	err = rhashtable_lookup_insert_fast(&oo_cookies, &flow->cookie_node,
					    oo_cookie_params);
	if (err == -EEXIST) {
		/* Offered again while we were parsing it */
		mutex_unlock(&oo_lock);
		oo_flow_discard(flow);
		atomic64_dec(&oo_offered);
		atomic64_inc(&oo_reoffered);
		return 0;
	}
	if (err) {
		why = OO_R_NOMEM;
		goto err_unlock;
	}
	err = rhashtable_lookup_insert_fast(&oo_flows, &flow->node,
					    oo_flow_params);
	if (err) {
		rhashtable_remove_fast(&oo_cookies, &flow->cookie_node,
				       oo_cookie_params);
		why = err == -EEXIST ? OO_R_DUP_KEY : OO_R_NOMEM;
		goto err_unlock;
	}
	netdev_hold(flow->out, &flow->out_tracker, GFP_KERNEL);
	if (flow->key.pppoe)
		atomic_inc(&oo_npppoe);
	atomic_inc(&oo_nflows);
	mutex_unlock(&oo_lock);

	atomic64_inc(&oo_added);
	return 0;

err_unlock:
	mutex_unlock(&oo_lock);
	oo_flow_discard(flow);
	return oo_flow_refuse(why, err);
}

/*
 * nf_flowtable calls every port's callback for every flow, so each flow is
 * handled only by the callback of the port it is received on.
 */
static struct oo_flow *oo_flow_find(struct oo_block_priv *priv,
				    unsigned long cookie)
{
	struct oo_flow *flow;

	flow = rhashtable_lookup_fast(&oo_cookies, &cookie, oo_cookie_params);
	if (flow && flow->owner != priv)
		return NULL;
	return flow;
}

static void oo_flow_destroy(struct oo_block_priv *priv,
			    struct flow_cls_offload *f)
{
	struct oo_flow *flow;

	mutex_lock(&oo_lock);
	flow = oo_flow_find(priv, f->cookie);
	if (flow)
		oo_flow_remove(flow);
	mutex_unlock(&oo_lock);
}

static void oo_flow_stats(struct oo_block_priv *priv,
			  struct flow_cls_offload *f)
{
	struct oo_flow *flow;
	u64 packets, bytes;

	mutex_lock(&oo_lock);
	flow = oo_flow_find(priv, f->cookie);
	if (flow) {
		packets = atomic64_read(&flow->packets);
		bytes = atomic64_read(&flow->bytes);
		/*
		 * lastused only with new packets: nf_flowtable sets the flow's
		 * timeout from it, and an old one would cut short a flow whose
		 * packets take the software path now (too big, no slave).
		 */
		flow_stats_update(&f->stats, bytes - flow->reported_bytes,
				  packets - flow->reported_packets, 0,
				  packets != flow->reported_packets ?
				  READ_ONCE(flow->lastused) : 0,
				  FLOW_ACTION_HW_STATS_IMMEDIATE);
		flow->reported_packets = packets;
		flow->reported_bytes = bytes;
	}
	mutex_unlock(&oo_lock);
}

static int oo_flow_cb(enum tc_setup_type type, void *type_data, void *cb_priv)
{
	struct oo_block_priv *priv = cb_priv;
	struct flow_cls_offload *f = type_data;

	if (type != TC_SETUP_CLSFLOWER)
		return -EOPNOTSUPP;

	switch (f->command) {
	case FLOW_CLS_REPLACE:
		/* Another port's flow (see oo_flow_find()) */
		if (oo_rule_iif(flow_cls_offload_flow_rule(f)) !=
		    priv->dev->ifindex)
			return -EOPNOTSUPP;
		return oo_flow_add(priv, f);
	case FLOW_CLS_DESTROY:
		oo_flow_destroy(priv, f);
		return 0;
	case FLOW_CLS_STATS:
		oo_flow_stats(priv, f);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Remove the flows @match() picks */
static void oo_flows_purge(bool (*match)(const struct oo_flow *flow,
					 const void *arg),
			   const void *arg)
{
	struct rhashtable_iter iter;
	struct oo_flow *flow;
	unsigned int tries = 0;
	bool resized;

	mutex_lock(&oo_lock);
	do {
		/* Removing flows can shrink the table, and a walk across a
		 * resize may miss some: walk again until one doesn't cross one.
		 *
		 * The resize is finished by a work item, usually queued on
		 * this CPU, and every walk crosses it until then: sleep before
		 * walking again so it can run (without that this loop never
		 * ended on a kernel that doesn't preempt), and give up after a
		 * few seconds rather than hang whoever is waiting for us.
		 */
		if (tries++) {
			if (tries > 200) {
				pr_warn_once("flow table still resizing after %u walks; some flows may outlive their port until they expire\n",
					     tries - 1);
				break;
			}
			schedule_timeout_uninterruptible(msecs_to_jiffies(20));
		}
		resized = false;
		rhashtable_walk_enter(&oo_cookies, &iter);
		rhashtable_walk_start(&iter);
		while ((flow = rhashtable_walk_next(&iter))) {
			if (IS_ERR(flow)) {
				resized = true;		/* -EAGAIN */
				continue;
			}
			if (match(flow, arg))
				oo_flow_remove(flow);
		}
		rhashtable_walk_stop(&iter);
		rhashtable_walk_exit(&iter);
	} while (resized);
	mutex_unlock(&oo_lock);
}

/* The flows one flowtable binding added */
static bool oo_match_owner(const struct oo_flow *flow, const void *owner)
{
	return flow->owner == owner;
}

/* The flows into or out of a port, or only one VLAN of it */
struct oo_port_vlan {
	const struct net_device *dev;
	u16 vlan;		/* OO_TAGGED | VLAN ID, or 0 for all */
};

static bool oo_match_port(const struct oo_flow *flow, const void *arg)
{
	const struct oo_port_vlan *pv = arg;

	return (flow->out == pv->dev &&
		(!pv->vlan || flow->out_vlan == pv->vlan)) ||
	       (flow->key.iif == pv->dev->ifindex &&
		(!pv->vlan || flow->key.vlan == pv->vlan));
}

static void oo_flows_purge_port(const struct net_device *dev, u16 vlan)
{
	struct oo_port_vlan pv = { .dev = dev, .vlan = vlan };

	oo_flows_purge(oo_match_port, &pv);
}

/*
 * A port goes down or away: the bundles of the flows into tunnels may hold
 * routes out of it (and so the port). Stale now, they are only replaced by
 * a flow's next packet; drop them all here. Other flows' are looked up again.
 */
static void oo_esp_out_flush(void)
{
	struct rhashtable_iter iter;
	struct oo_flow *flow;

	mutex_lock(&oo_lock);
	rhashtable_walk_enter(&oo_cookies, &iter);
	rhashtable_walk_start(&iter);
	while ((flow = rhashtable_walk_next(&iter))) {
		/* -EAGAIN, a resize: each flow is still seen at least once */
		if (!IS_ERR(flow) && flow->esp_out)
			oo_esp_out_flow_flush(&flow->esp);
	}
	rhashtable_walk_stop(&iter);
	rhashtable_walk_exit(&iter);
	mutex_unlock(&oo_lock);
}

/* The flows over PPPoE, in or out */
static bool oo_match_pppoe(const struct oo_flow *flow, const void *arg)
{
	return flow->key.pppoe || flow->out_pppoe;
}

static struct oo_block_priv *oo_block_priv_lookup(struct net_device *dev,
						  void *flowtable)
{
	struct oo_block_priv *priv;

	list_for_each_entry(priv, &oo_block_priv_list, list)
		if (priv->dev == dev && priv->flowtable == flowtable)
			return priv;
	return NULL;
}

/* How many flowtables @dev is bound to: two while fw4 swaps its ruleset */
static unsigned int oo_block_count(const struct net_device *dev)
{
	struct oo_block_priv *priv;
	unsigned int n = 0;

	mutex_lock(&oo_block_lock);
	list_for_each_entry(priv, &oo_block_priv_list, list)
		n += priv->dev == dev;
	mutex_unlock(&oo_block_lock);
	return n;
}

static void oo_block_release(void *cb_priv)
{
	struct oo_block_priv *priv = cb_priv;

	mutex_lock(&oo_block_lock);
	list_del(&priv->list);
	mutex_unlock(&oo_block_lock);
	kfree(priv);
}

static int oo_setup_block(struct net_device *dev, struct Qdisc *sch,
			  struct flow_block_offload *bo, void *data,
			  void (*cleanup)(struct flow_block_cb *block_cb))
{
	struct oo_block_priv *priv;
	struct flow_block_cb *block_cb;

	if (bo->binder_type != FLOW_BLOCK_BINDER_TYPE_CLSACT_INGRESS)
		return -EOPNOTSUPP;

	switch (bo->command) {
	case FLOW_BLOCK_BIND:
		priv = kzalloc(sizeof(*priv), GFP_KERNEL);
		if (!priv)
			return -ENOMEM;
		priv->dev = dev;
		priv->flowtable = data;
		mutex_lock(&oo_block_lock);
		if (oo_block_priv_lookup(dev, data)) {
			mutex_unlock(&oo_block_lock);
			kfree(priv);
			return -EBUSY;
		}
		list_add(&priv->list, &oo_block_priv_list);
		mutex_unlock(&oo_block_lock);

		block_cb = flow_indr_block_cb_alloc(oo_flow_cb, priv, priv,
						    oo_block_release, bo, dev,
						    sch, data, NULL, cleanup);
		if (IS_ERR(block_cb)) {
			mutex_lock(&oo_block_lock);
			list_del(&priv->list);
			mutex_unlock(&oo_block_lock);
			kfree(priv);
			return PTR_ERR(block_cb);
		}
		flow_block_cb_add(block_cb, bo);
		list_add_tail(&block_cb->driver_list, &oo_block_cb_list);
		atomic64_inc(&oo_binds);
		pr_info("%s: bound to flowtable %p (now bound to %u)\n",
			dev->name, data, oo_block_count(dev));
		return 0;
	case FLOW_BLOCK_UNBIND:
		mutex_lock(&oo_block_lock);
		priv = oo_block_priv_lookup(dev, data);
		mutex_unlock(&oo_block_lock);
		if (!priv)
			return -ENOENT;
		block_cb = flow_block_cb_lookup(bo->block, oo_flow_cb, priv);
		if (!block_cb)
			return -ENOENT;
		/* No flow added after the purge (see oo_block_priv.dying) */
		mutex_lock(&oo_lock);
		priv->dying = true;
		mutex_unlock(&oo_lock);
		/* Only this flowtable's flows: another may be bound already */
		oo_flows_purge(oo_match_owner, priv);
		/*
		 * flow_indr_block_cb_remove() moves the block_cb off the
		 * flowtable's cb_list, which nf_flow_offload_tuple() walks
		 * under flow_block_lock (read) in its offload workers. Without
		 * the lock, a worker standing on it followed its next pointer
		 * into bo's list head and called a NULL cb (an oops on fw4
		 * reloads under load). For TC_SETUP_FT, data is the flowtable;
		 * nothing on the unbind path holds its lock yet
		 * (nf_flow_table_offload_setup() takes it after we return).
		 */
		down_write(&((struct nf_flowtable *)data)->flow_block_lock);
		flow_indr_block_cb_remove(block_cb, bo);
		up_write(&((struct nf_flowtable *)data)->flow_block_lock);
		list_del(&block_cb->driver_list);
		atomic64_inc(&oo_unbinds);
		/* Its priv goes with the block_cb (oo_block_release()) */
		pr_info("%s: unbound from flowtable %p (still bound to %u)\n",
			dev->name, data, oo_block_count(dev) - 1);
		return 0;
	default:
		return -EOPNOTSUPP;
	}
}

/* Called for every device a flowtable (or tc block) is offloaded on */
static int oo_indr_setup(struct net_device *dev, struct Qdisc *sch,
			 void *cb_priv, enum tc_setup_type type,
			 void *type_data, void *data,
			 void (*cleanup)(struct flow_block_cb *block_cb))
{
	/*
	 * A bond too (its slaves' packets are matched on it, see oo_rx()):
	 * fw4 puts it in the flowtable itself, and refusing it would make the
	 * flowtable's hardware offload fail on every port. And an xfrm
	 * interface, for the flows out of its tunnels (oo_esp_rx()).
	 */
	if (!dev || (!oo_drv.is_port(dev) && !netif_is_bond_master(dev) &&
		     !oo_esp_is_xfrmi(dev)))
		return -EOPNOTSUPP;
	if (type != TC_SETUP_FT)
		return -EOPNOTSUPP;
	return oo_setup_block(dev, sch, type_data, data, cleanup);
}

/*
 * A flow holds its way out (and the MAC address it leaves with): drop the
 * flows through a port or VLAN subinterface that goes down, changes address
 * or goes away. Their packets then take the software flowtable.
 */
static int oo_netdev_event(struct notifier_block *nb, unsigned long event,
			   void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct netdev_notifier_changeupper_info *cu = ptr;
	struct net_device *master;

	oo_esp_netdev_event(event, dev);
	switch (event) {
	case NETDEV_CHANGEUPPER:
		/* A port joins or leaves a bond */
		if (netif_is_bond_master(cu->upper_dev))
			oo_flows_purge_port(cu->upper_dev, 0);
		break;
	case NETDEV_BONDING_INFO:
		/* A slave's state changes (802.3ad) */
		master = netdev_master_upper_dev_get(dev);
		if (master && netif_is_bond_master(master))
			oo_flows_purge_port(master, 0);
		break;
	case NETDEV_BONDING_FAILOVER:
	case NETDEV_CHANGEINFODATA:	/* a bond option changes */
		if (netif_is_bond_master(dev))
			oo_flows_purge_port(dev, 0);
		break;
	case NETDEV_DOWN:
	case NETDEV_CHANGEADDR:
	case NETDEV_CHANGEMTU:
	case NETDEV_UNREGISTER:
		if (oo_drv.is_port(dev) && atomic_read(&oo_nflows))
			oo_esp_out_flush();
		if (oo_drv.is_port(dev) || netif_is_bond_master(dev) ||
		    oo_esp_is_xfrmi(dev))
			oo_flows_purge_port(dev, 0);
		else if (is_vlan_dev(dev) &&
			 (oo_drv.is_port(vlan_dev_priv(dev)->real_dev) ||
			  netif_is_bond_master(vlan_dev_priv(dev)->real_dev)))
			oo_flows_purge_port(vlan_dev_priv(dev)->real_dev,
					    OO_TAGGED | vlan_dev_priv(dev)->vlan_id);
		else if (dev->type == ARPHRD_PPP && atomic_read(&oo_nflows))
			/*
			 * A PPPoE session ends (or ppp0's MTU changes): its
			 * flows know the session only by its ID, so drop all
			 * PPPoE flows. Those of other sessions come back on
			 * their next packet in the software path.
			 */
			oo_flows_purge(oo_match_pppoe, NULL);
		break;
	}
	return NOTIFY_DONE;
}

static struct notifier_block oo_netdev_nb = {
	.notifier_call = oo_netdev_event,
};

/* --- /proc/octeon_offload --- */

static int oo_proc_show(struct seq_file *m, void *v)
{
	struct oo_pcpu_stats sum = {};
	int cpu, i;

	for_each_possible_cpu(cpu) {
		const struct oo_pcpu_stats *st = per_cpu_ptr(&oo_pcpu, cpu);

		sum.rx_seen += READ_ONCE(st->rx_seen);
		sum.hits += READ_ONCE(st->hits);
		sum.misses += READ_ONCE(st->misses);
		sum.bypassed += READ_ONCE(st->bypassed);
		sum.tx_errors += READ_ONCE(st->tx_errors);
		sum.malformed += READ_ONCE(st->malformed);
	}

	seq_printf(m, "driver_hooks %s\n", oo_active ? "yes" :
		   "no (kernel lacks the octeon offload patch, nothing offloaded)");
	seq_printf(m, "flows %d\n", atomic_read(&oo_nflows));
	seq_printf(m, "max_flows %u\n", READ_ONCE(max_flows));
	seq_printf(m, "rx_packets_seen %llu\n", sum.rx_seen);
	seq_printf(m, "forwarded %llu\n", sum.hits);
	seq_printf(m, "no_flow %llu\n", sum.misses);
	seq_printf(m, "to_stack_mtu %llu\n", sum.bypassed);
	seq_printf(m, "tx_errors %llu\n", sum.tx_errors);
	seq_printf(m, "to_stack_malformed %llu\n", sum.malformed);
	seq_printf(m, "pppoe_flows %d\n", atomic_read(&oo_npppoe));
	seq_printf(m, "flowtable_binds %lld\n", atomic64_read(&oo_binds));
	seq_printf(m, "flowtable_unbinds %lld\n", atomic64_read(&oo_unbinds));
	seq_printf(m, "flows_offered %lld\n", atomic64_read(&oo_offered));
	seq_printf(m, "flows_added %lld\n", atomic64_read(&oo_added));
	seq_printf(m, "flows_refused %lld\n", atomic64_read(&oo_refused));
	seq_printf(m, "flows_reoffered %lld\n", atomic64_read(&oo_reoffered));
	seq_printf(m, "flows_removed %lld\n", atomic64_read(&oo_removed));
	for (i = OO_OK + 1; i < OO_R_MAX; i++)
		seq_printf(m, "refused_%s %lld\n", oo_refusal_names[i],
			   atomic64_read(&oo_refused_by[i]));
	if (oo_active) {
		struct oo_block_priv *priv;

		/* One line per device and flowtable it is bound to now */
		mutex_lock(&oo_block_lock);
		list_for_each_entry(priv, &oo_block_priv_list, list)
			seq_printf(m, "bound %s %p\n", priv->dev->name,
				   priv->flowtable);
		mutex_unlock(&oo_block_lock);
		oo_esp_show(m);
		oo_dbg_show(m);
	}
	return 0;
}

static struct proc_dir_entry *oo_proc;

static int __init oo_init(void)
{
	int err;

	oo_proc = proc_create_single("octeon_offload", 0444, NULL, oo_proc_show);
	if (!oo_proc)
		return -ENOMEM;

	if (!oo_get_driver()) {
		pr_warn("kernel has no Octeon offload hooks (OpenWrt octeon patch 703); not offloading\n");
		return 0;
	}

	err = rhashtable_init(&oo_flows, &oo_flow_params);
	if (err)
		goto err_driver;
	err = rhashtable_init(&oo_cookies, &oo_cookie_params);
	if (err)
		goto err_flows;

	err = oo_esp_init(oo_drv.is_port);
	if (err)
		goto err_cookies;
	err = register_netdevice_notifier(&oo_netdev_nb);
	if (err)
		goto err_esp;

	err = flow_indr_dev_register(oo_indr_setup, NULL);
	if (err)
		goto err_notifier;

	if (pppoe_rx_spread)
		oo_pip_masks(true);
	err = oo_drv.reg(&oo_ops);
	if (err)
		goto err_indr;

	oo_active = true;
	if (oo_dbg_init())
		pr_warn("POOLDBG: no memory for the pool audit\n");
	pr_info("loaded\n");
	return 0;

err_indr:
	if (pppoe_rx_spread)
		oo_pip_masks(false);
	flow_indr_dev_unregister(oo_indr_setup, NULL, oo_block_release);
err_notifier:
	unregister_netdevice_notifier(&oo_netdev_nb);
err_esp:
	rcu_barrier();	/* kfree_rcu() of the notifier's xfrm interfaces */
	oo_esp_exit();
err_cookies:
	rhashtable_destroy(&oo_cookies);
err_flows:
	rhashtable_destroy(&oo_flows);
err_driver:
	oo_put_driver();
	proc_remove(oo_proc);
	return err;
}

static void __exit oo_exit(void)
{
	if (oo_active) {
		oo_dbg_exit();
		/* No receive callback runs after this */
		oo_drv.unreg(&oo_ops);
		flow_indr_dev_unregister(oo_indr_setup, NULL, oo_block_release);
		unregister_netdevice_notifier(&oo_netdev_nb);
		/* Nothing adds or looks up flows any more */
		rhashtable_destroy(&oo_flows);
		rhashtable_free_and_destroy(&oo_cookies, oo_flow_free, NULL);
		rcu_barrier();	/* kfree_rcu() of flows removed before */
		oo_esp_exit();
		if (pppoe_rx_spread)
			oo_pip_restore();
		oo_put_driver();
	}
	proc_remove(oo_proc);
}

module_init(oo_init);
module_exit(oo_exit);
MODULE_DESCRIPTION("Octeon packet forwarding offload");
MODULE_LICENSE("GPL");
