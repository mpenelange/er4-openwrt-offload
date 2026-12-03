// SPDX-License-Identifier: GPL-2.0-only
/*
 * IPsec ESP fast path: tunnel mode decapsulation in the Octeon receive path
 * (module parameter esp_fastpath, off by default), and encapsulation of
 * packets the forwarding offload sends into a tunnel (esp_fastpath_out, off
 * by default; the second half of this file).
 *
 * An ESP packet for one of this router's SAs normally goes up the stack as a
 * UDP packet to a local socket (ip_rcv, conntrack, the firewall's input
 * chain, udp_rcv, xfrm4_udp_encap_rcv), through xfrm_input() and esp_input(),
 * and comes back in on the SA's xfrm interface through a gro_cell before the
 * flowtable forwards it. Here the packet is decrypted in its receive buffer
 * with the SA's own AEAD transform, and the inner packet then takes the
 * forwarding offload as if it had been received on the xfrm interface: it
 * leaves through PKO if nf_flowtable offloaded its flow, and goes to the
 * stack as a packet from the xfrm interface if not.
 *
 * What xfrm_input() does for such a packet is done here in the same order
 * (state checks, replay check, lifetime, decryption, replay window, byte and
 * packet counts), on the same xfrm_state and under its lock, so both paths
 * can take packets of one SA at the same time. Whatever this code doesn't do
 * exactly as the stack would, it leaves to the stack: every reason to do so
 * is found before the packet is decrypted (decryption is in place, so there
 * is no way back after it), and the packet goes up untouched. After
 * decryption a packet is either accepted or dropped.
 *
 * Handled: IPv4, ESP in UDP (to port 4500) or plain ESP, to a local address;
 * tunnel mode SAs with rfc4106(gcm(aes)) and a 16 byte ICV on a synchronous
 * transform, without ESN, with the 32-bit replay window, bound to an xfrm
 * interface (if_id) in the same network namespace.
 *
 * Policy: a packet that goes to the stack carries its SA in a secpath, as
 * from xfrm_input(), and the stack checks its inbound or forward policy as
 * always. A packet the offload forwards never gets there, so
 * oo_esp_forward_ok() runs the stack's own forward policy check
 * (__xfrm_policy_check(), as ip_forward() does) on it first.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <crypto/aead.h>
#include <linux/etherdevice.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/percpu.h>
#include <linux/rculist.h>
#include <linux/scatterlist.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/udp.h>
#include <linux/unaligned.h>
#include <net/arp.h>
#include <net/dst.h>
#include <net/esp.h>
#include <net/flow.h>
#include <net/inet_ecn.h>
#include <net/ip.h>
#include <net/l3mdev.h>
#include <net/neighbour.h>
#include <net/route.h>
#include <net/rtnetlink.h>
#include <net/xfrm.h>
#include "esp.h"

bool oo_esp_fastpath;
module_param_named(esp_fastpath, oo_esp_fastpath, bool, 0644);
MODULE_PARM_DESC(esp_fastpath, "Decrypt received tunnel mode ESP (AES-GCM) in the receive path");

bool oo_esp_fastpath_out;
module_param_named(esp_fastpath_out, oo_esp_fastpath_out, bool, 0644);
MODULE_PARM_DESC(esp_fastpath_out, "Encrypt forwarded packets into tunnel mode ESP (AES-GCM, in UDP) in the receive path");

#define OO_ESP_IVLEN	8	/* seqiv's, after the ESP header */
#define OO_ESP_ICVLEN	16
/* What tunnel mode ESP in UDP puts in front of a packet: outer IPv4, UDP, ESP, IV */
#define OO_ESP_OUT_HLEN	(sizeof(struct iphdr) + sizeof(struct udphdr) + \
			 sizeof(struct ip_esp_hdr) + OO_ESP_IVLEN)

/* --- counters, in /proc/octeon_offload --- */

enum oo_esp_stat {
	OO_ESP_SEEN,		/* ESP, or UDP to port 4500, to this host */
	OO_ESP_FAST,		/* decrypted here */
	OO_ESP_OFFLOADED,	/* and forwarded by the offload */
	OO_ESP_TO_STACK,	/* or handed to the stack, decrypted */
	OO_ESP_INNER_BAD,	/* of those: not a valid IPv4 packet inside */
	/* Left to the stack, untouched */
	OO_ESP_P_NOT_ESP,	/* IKE, a keepalive, or malformed */
	OO_ESP_P_NOT_LOCAL,	/* not to an address of this host */
	OO_ESP_P_NO_STATE,	/* no SA with this SPI */
	OO_ESP_P_STATE,		/* SA not valid, or not an inbound one */
	OO_ESP_P_MODE,		/* not IPv4 tunnel mode */
	OO_ESP_P_ENCAP,		/* UDP encapsulation, or its peer, not the SA's */
	OO_ESP_P_ALGO,		/* not rfc4106(gcm(aes)) with a 16 byte ICV */
	OO_ESP_P_ASYNC,		/* an asynchronous transform */
	OO_ESP_P_REQSIZE,	/* a request that doesn't fit ours */
	OO_ESP_P_REPLAY_MODE,	/* ESN, or a replay window over 32 */
	OO_ESP_P_FLAGS,		/* marks, DSCP copying, device offload */
	OO_ESP_P_AEVENT,	/* someone listens for replay events */
	OO_ESP_P_NO_DEV,	/* no xfrm interface for the SA's if_id */
	OO_ESP_P_NOPOLICY,	/* that interface has disable_policy set */
	OO_ESP_P_EXPIRED,	/* lifetime over */
	/* Dropped */
	OO_ESP_REPLAY,
	OO_ESP_AUTH_FAIL,
	OO_ESP_CRYPTO_ERR,
	OO_ESP_BAD_TRAILER,
	OO_ESP_DUMMY,		/* next header 59: traffic flow padding */
	OO_ESP_NOMEM,
	OO_ESP_POLICY,		/* refused by the forward policy check */

	/* Sent into a tunnel: encrypted here */
	OO_ESP_OUT_FAST,
	/* Left to the stack, untouched */
	OO_ESP_OUT_P_OFF,	/* esp_fastpath_out is off (the flow is from before) */
	OO_ESP_OUT_P_RT_STALE,	/* the flow's route to the xfrm interface is stale */
	OO_ESP_OUT_P_NO_BUNDLE,	/* no policy, no SA yet, or blocked: whatever the lookup says */
	OO_ESP_OUT_P_DEV,	/* the xfrm interface, or the SA's if_id, isn't plain */
	OO_ESP_OUT_P_STATE,	/* SA not valid, or not an outbound one */
	OO_ESP_OUT_P_MODE,	/* not one IPv4 tunnel mode SA */
	OO_ESP_OUT_P_ENCAP,	/* not ESP in UDP */
	OO_ESP_OUT_P_ALGO,	/* as for receive; these three stay in this order */
	OO_ESP_OUT_P_ASYNC,
	OO_ESP_OUT_P_REQSIZE,
	OO_ESP_OUT_P_REPLAY_MODE,	/* ESN */
	OO_ESP_OUT_P_FLAGS,	/* marks, padding (TFC), device offload */
	OO_ESP_OUT_P_AEVENT,	/* someone listens for replay events */
	OO_ESP_OUT_P_ROUTE,	/* the outer packet doesn't leave straight through an Octeon port */
	OO_ESP_OUT_P_NEIGH,	/* its next hop's MAC address isn't known */
	OO_ESP_OUT_P_ROOM,	/* no room in the buffer for the headers or the trailer */
	OO_ESP_OUT_P_EXPIRED,	/* lifetime over */
	OO_ESP_OUT_P_SEQ,	/* sequence numbers about to run out */
	OO_ESP_OUT_MTU,		/* too big for the tunnel or the way out */
	OO_ESP_OUT_NOMEM,
	/* Dropped */
	OO_ESP_OUT_CRYPTO_ERR,
	OO_ESP_OUT_TX_ERR,	/* PKO refused it */
	OO_ESP_STAT_MAX
};

static const char * const oo_esp_stat_names[OO_ESP_STAT_MAX] = {
	[OO_ESP_SEEN] = "seen",
	[OO_ESP_FAST] = "fast",
	[OO_ESP_OFFLOADED] = "offloaded",
	[OO_ESP_TO_STACK] = "to_stack",
	[OO_ESP_INNER_BAD] = "inner_bad",
	[OO_ESP_P_NOT_ESP] = "punt_not_esp",
	[OO_ESP_P_NOT_LOCAL] = "punt_not_local",
	[OO_ESP_P_NO_STATE] = "punt_no_state",
	[OO_ESP_P_STATE] = "punt_state",
	[OO_ESP_P_MODE] = "punt_mode",
	[OO_ESP_P_ENCAP] = "punt_encap",
	[OO_ESP_P_ALGO] = "punt_algo",
	[OO_ESP_P_ASYNC] = "punt_async",
	[OO_ESP_P_REQSIZE] = "punt_reqsize",
	[OO_ESP_P_REPLAY_MODE] = "punt_replay_mode",
	[OO_ESP_P_FLAGS] = "punt_flags",
	[OO_ESP_P_AEVENT] = "punt_aevent",
	[OO_ESP_P_NO_DEV] = "punt_no_dev",
	[OO_ESP_P_NOPOLICY] = "punt_nopolicy",
	[OO_ESP_P_EXPIRED] = "punt_expired",
	[OO_ESP_REPLAY] = "replay",
	[OO_ESP_AUTH_FAIL] = "auth_fail",
	[OO_ESP_CRYPTO_ERR] = "crypto_err",
	[OO_ESP_BAD_TRAILER] = "bad_trailer",
	[OO_ESP_DUMMY] = "dummy",
	[OO_ESP_NOMEM] = "nomem",
	[OO_ESP_POLICY] = "policy_drop",
	[OO_ESP_OUT_FAST] = "out_fast",
	[OO_ESP_OUT_P_OFF] = "out_punt_off",
	[OO_ESP_OUT_P_RT_STALE] = "out_punt_rt_stale",
	[OO_ESP_OUT_P_NO_BUNDLE] = "out_punt_no_bundle",
	[OO_ESP_OUT_P_DEV] = "out_punt_dev",
	[OO_ESP_OUT_P_STATE] = "out_punt_state",
	[OO_ESP_OUT_P_MODE] = "out_punt_mode",
	[OO_ESP_OUT_P_ENCAP] = "out_punt_encap",
	[OO_ESP_OUT_P_ALGO] = "out_punt_algo",
	[OO_ESP_OUT_P_ASYNC] = "out_punt_async",
	[OO_ESP_OUT_P_REQSIZE] = "out_punt_reqsize",
	[OO_ESP_OUT_P_REPLAY_MODE] = "out_punt_replay_mode",
	[OO_ESP_OUT_P_FLAGS] = "out_punt_flags",
	[OO_ESP_OUT_P_AEVENT] = "out_punt_aevent",
	[OO_ESP_OUT_P_ROUTE] = "out_punt_route",
	[OO_ESP_OUT_P_NEIGH] = "out_punt_neigh",
	[OO_ESP_OUT_P_ROOM] = "out_punt_room",
	[OO_ESP_OUT_P_EXPIRED] = "out_punt_expired",
	[OO_ESP_OUT_P_SEQ] = "out_punt_seq",
	[OO_ESP_OUT_MTU] = "out_mtu",
	[OO_ESP_OUT_NOMEM] = "out_nomem",
	[OO_ESP_OUT_CRYPTO_ERR] = "out_crypto_err",
	[OO_ESP_OUT_TX_ERR] = "out_tx_err",
};

struct oo_esp_stats {
	u64 n[OO_ESP_STAT_MAX];
};
static DEFINE_PER_CPU(struct oo_esp_stats, oo_esp_stats);

/* --- the AEAD request --- */

/*
 * One request per CPU, allocated at load time, so that nothing can fail
 * between the replay check and the decryption. The receive path runs in
 * softirq context and the transform is synchronous, so a CPU needs only one.
 * An SA whose transform wants a bigger request is left to the stack.
 */
#define OO_ESP_REQSIZE	2048
#define OO_ESP_IV_ALIGN	16

struct oo_esp_ctx {
	struct scatterlist sg;
	/* seqiv copies it from the packet (in), or makes it from this (out) */
	u8 iv[16] __aligned(OO_ESP_IV_ALIGN);
	struct aead_request req;		/* and OO_ESP_REQSIZE for its context */
};
static DEFINE_PER_CPU(struct oo_esp_ctx *, oo_esp_ctx);

/* A transform went asynchronous although it said it wouldn't: all off */
static atomic_t oo_esp_broken = ATOMIC_INIT(0);

static void oo_esp_async_done(void *data, int err)
{
}

/* --- xfrm interfaces --- */

/*
 * The xfrm interfaces there are: an SA's if_id is looked up here, as
 * xfrm_interface keeps its own table to itself. Changed under RTNL (the
 * netdevice notifier), read under RCU. No reference on the devices: one is
 * taken off the list when it unregisters, and unregistering waits for the
 * receive path's RCU read side before the device goes.
 */
struct oo_esp_xfrmi {
	struct list_head list;
	struct net_device *dev;
	struct rcu_head rcu;
};
static LIST_HEAD(oo_esp_xfrmis);

bool oo_esp_is_xfrmi(const struct net_device *dev)
{
	/* xfrmi_link_ops: netdev_priv() is a struct xfrm_if */
	return dev->rtnl_link_ops && !strcmp(dev->rtnl_link_ops->kind, "xfrm");
}

/* From the netdevice notifier, under RTNL */
void oo_esp_netdev_event(unsigned long event, struct net_device *dev)
{
	struct oo_esp_xfrmi *xi;

	if (event != NETDEV_REGISTER && event != NETDEV_UNREGISTER)
		return;
	if (!oo_esp_is_xfrmi(dev))
		return;
	list_for_each_entry(xi, &oo_esp_xfrmis, list) {
		if (xi->dev != dev)
			continue;
		if (event == NETDEV_UNREGISTER) {
			list_del_rcu(&xi->list);
			kfree_rcu(xi, rcu);
		}
		return;
	}
	if (event != NETDEV_REGISTER)
		return;
	xi = kzalloc(sizeof(*xi), GFP_KERNEL);
	if (!xi)
		return;		/* its SAs stay with the stack (punt_no_dev) */
	xi->dev = dev;
	list_add_rcu(&xi->list, &oo_esp_xfrmis);
}

/*
 * The xfrm interface the stack would deliver @if_id's packets on, as
 * xfrmi_lookup() finds it. Only a plain one: not one that collects metadata,
 * crosses network namespaces, or sits in a VRF.
 */
static struct net_device *oo_esp_dev(struct net *net, u32 if_id)
{
	struct oo_esp_xfrmi *e;

	if (!if_id)
		return NULL;
	list_for_each_entry_rcu(e, &oo_esp_xfrmis, list) {
		struct net_device *dev = e->dev;
		const struct xfrm_if *xi = netdev_priv(dev);

		if (READ_ONCE(xi->p.if_id) != if_id || xi->p.collect_md ||
		    !net_eq(dev_net(dev), net))
			continue;
		if (!(dev->flags & IFF_UP) || !net_eq(xi->net, net) ||
		    netif_is_l3_slave(dev))
			return NULL;
		return dev;
	}
	return NULL;
}

/* --- what both directions ask of an SA --- */

/*
 * The transform: rfc4106(gcm(aes)) with a 16 byte ICV under seqiv,
 * synchronous, and with a request that fits this CPU's. 0, or 1, 2 or 3
 * for the algo, async and reqsize counters.
 */
static int oo_esp_algo_ok(const struct xfrm_state *x)
{
	struct crypto_aead *aead;

	/* esp_init_aead(): x->data is the geniv(aead) transform */
	if (!x->type || x->type->proto != IPPROTO_ESP || !x->aead ||
	    x->ealg || x->aalg || x->calg ||
	    strcmp(x->aead->alg_name, "rfc4106(gcm(aes))") ||
	    x->aead->alg_icv_len != OO_ESP_ICVLEN * 8 ||
	    !x->geniv || strcmp(x->geniv, "seqiv"))
		return 1;
	aead = x->data;
	if (!aead || crypto_aead_ivsize(aead) != OO_ESP_IVLEN ||
	    crypto_aead_authsize(aead) != OO_ESP_ICVLEN)
		return 1;
	if (crypto_aead_alg(aead)->base.cra_flags & CRYPTO_ALG_ASYNC)
		return 2;
	if (crypto_aead_reqsize(aead) > OO_ESP_REQSIZE ||
	    crypto_aead_alignmask(aead) >= OO_ESP_IV_ALIGN)
		return 3;
	return 0;
}

/* --- receive --- */

/*
 * What of the SA can be checked without its lock: is it one this path
 * handles exactly as xfrm_input() and esp_input() would? Returns the reason
 * it isn't (a counter), or -1 and the SA's xfrm interface in *@vpn.
 */
static int oo_esp_state_ok(struct xfrm_state *x, const struct iphdr *iph,
			   const struct udphdr *uh, struct net *net,
			   struct net_device **vpn)
{
	const struct xfrm_encap_tmpl *encap = x->encap;
	const struct in_device *in_dev;
	int why;

	/* Larval (ACQ) states have a SPI too, but no type or transform yet */
	if (READ_ONCE(x->km.state) != XFRM_STATE_VALID ||
	    (x->dir && x->dir != XFRM_SA_DIR_IN))
		return OO_ESP_P_STATE;
	if (x->props.mode != XFRM_MODE_TUNNEL || x->props.family != AF_INET)
		return OO_ESP_P_MODE;
	if (uh) {
		/*
		 * A packet from another address or port than the SA knows
		 * (the peer's NAT mapping changed): esp_input_done2() tells
		 * the key manager (km_new_mapping()).
		 */
		if (!encap || encap->encap_type != UDP_ENCAP_ESPINUDP ||
		    encap->encap_sport != uh->source ||
		    encap->encap_dport != uh->dest ||
		    x->props.saddr.a4 != iph->saddr)
			return OO_ESP_P_ENCAP;
	} else if (encap) {
		return OO_ESP_P_ENCAP;
	}
	why = oo_esp_algo_ok(x);
	if (why)
		return OO_ESP_P_ALGO + why - 1;
	/* Only xfrm_replay_check_legacy() and its advance are copied here */
	if ((x->props.flags & XFRM_STATE_ESN) || x->replay_esn ||
	    x->repl_mode != XFRM_REPLAY_MODE_LEGACY ||
	    x->props.replay_window > 32)
		return OO_ESP_P_REPLAY_MODE;
	/*
	 * Marks: the stack looks the SA up with the mark the firewall's
	 * prerouting chains gave the packet, which isn't known here, and
	 * sets the SA's output mark on the inner packet.
	 */
	if ((x->props.flags & XFRM_STATE_DECAP_DSCP) ||
	    x->mark.m || x->mark.v || x->props.smark.m || x->props.smark.v ||
	    x->xso.dev || x->type_offload || x->security)
		return OO_ESP_P_FLAGS;
	/* xfrm_replay_advance() then sends events (xfrm_replay_notify()) */
	if (xfrm_aevent_is_on(net))
		return OO_ESP_P_AEVENT;

	*vpn = oo_esp_dev(net, x->if_id);
	if (!*vpn)
		return OO_ESP_P_NO_DEV;
	/*
	 * disable_policy on the interface: the stack then skips the policy
	 * check (IPSKB_NOPOLICY). Rather than skip it here too, leave it.
	 */
	in_dev = __in_dev_get_rcu(*vpn);
	if (!in_dev || IN_DEV_ORCONF(in_dev, NOPOLICY))
		return OO_ESP_P_NOPOLICY;
	return -1;
}

/* xfrm_replay_check_legacy(), which isn't exported. Under x->lock. */
static int oo_esp_replay_check(struct xfrm_state *x, __be32 net_seq)
{
	u32 diff, seq = ntohl(net_seq);

	if (!x->props.replay_window)
		return 0;
	if (unlikely(seq == 0))
		return -EINVAL;
	if (likely(seq > x->replay.seq))
		return 0;
	diff = x->replay.seq - seq;
	if (diff >= x->props.replay_window) {
		x->stats.replay_window++;
		return -EINVAL;
	}
	if (x->replay.bitmap & (1U << diff)) {
		x->stats.replay++;
		return -EINVAL;
	}
	return 0;
}

/*
 * xfrm_replay_advance() for the legacy mode. Its xfrm_replay_notify() is
 * left out: nobody listens (oo_esp_state_ok()). Under x->lock.
 */
static void oo_esp_replay_advance(struct xfrm_state *x, __be32 net_seq)
{
	u32 diff, seq = ntohl(net_seq);

	if (!x->props.replay_window)
		return;
	if (seq > x->replay.seq) {
		diff = seq - x->replay.seq;
		if (diff < x->props.replay_window)
			x->replay.bitmap = (x->replay.bitmap << diff) | 1;
		else
			x->replay.bitmap = 1;
		x->replay.seq = seq;
	} else {
		diff = x->replay.seq - seq;
		x->replay.bitmap |= 1U << diff;
	}
}

/* Drop a packet of @x: counted on the xfrm interface as xfrmi_rcv_cb() does */
static enum oo_esp_result oo_esp_drop(enum oo_esp_stat why,
				      struct xfrm_state *x,
				      struct net_device *vpn,
				      struct sk_buff *skb)
{
	this_cpu_ptr(&oo_esp_stats)->n[why]++;
	DEV_STATS_INC(vpn, rx_errors);
	DEV_STATS_INC(vpn, rx_dropped);
	xfrm_state_put(x);
	kfree_skb(skb);
	return OO_ESP_DROPPED;
}

/*
 * The transform returned -EINPROGRESS (or -EBUSY): it is still working on
 * the packet's buffer with this CPU's request, and may be for as long as it
 * likes. Give up both, the skb (which owns the buffer; the driver refills
 * the pool) and the SA reference, and never try again: a few leaked
 * kilobytes instead of a use after free.
 */
static noinline enum oo_esp_result oo_esp_went_async(int err)
{
	this_cpu_write(oo_esp_ctx, NULL);
	if (!atomic_xchg(&oo_esp_broken, 1)) {
		__module_get(THIS_MODULE);	/* oo_esp_async_done() stays */
		pr_err("ESP: a synchronous transform returned %d; fast path off until reboot\n",
		       err);
	}
	return OO_ESP_DROPPED;
}

/*
 * Make @skb the packet at @inner as the stack gets it from xfrm_input() on
 * the xfrm interface @vpn: the SA in its secpath (the policy checks look
 * for it there), and what xfrm4_remove_tunnel_encap() and xfrmi_rcv_cb()
 * set. False if there is no memory for the secpath.
 */
static bool oo_esp_skb_inner(struct sk_buff *skb, struct xfrm_state *x,
			     struct net_device *vpn, u8 *inner,
			     unsigned int len, __be16 proto)
{
	const u8 *mac = skb_mac_header(skb);
	struct sec_path *sp;
	struct ethhdr *eth;

	sp = secpath_set(skb);
	if (!sp)
		return false;
	xfrm_state_hold(x);
	sp->xvec[sp->len++] = x;
	sp->olen = 0;

	skb->data = inner;
	skb->len = len;
	skb_set_tail_pointer(skb, len);
	skb->protocol = proto;
	skb_reset_network_header(skb);
	skb_reset_transport_header(skb);
	/* skb_mac_header_rebuild(): the Ethernet header moves up to the packet */
	eth = (struct ethhdr *)(inner - ETH_HLEN);
	memmove(eth, mac, 2 * ETH_ALEN);
	eth->h_proto = proto;
	skb_set_mac_header(skb, -ETH_HLEN);
	skb->mac_len = ETH_HLEN;

	skb->dev = vpn;
	skb->pkt_type = PACKET_HOST;
	skb->ip_summed = CHECKSUM_NONE;	/* PIP checked the outer packet's */
	skb->skb_iif = 0;
	skb_clear_hash(skb);
	memset(skb->cb, 0, sizeof(skb->cb));
	return true;
}

/*
 * @skb, received on @dev, is an IPv4 packet (header @iph: no options, not a
 * fragment, checked by PIP) that is ESP or UDP to OO_ESP_NATT_PORT, and no
 * flow of the offload's. If it is for an SA handled here, decrypt it and
 * fill in @pkt.
 */
enum oo_esp_result oo_esp_rx(struct net_device *dev, struct sk_buff *skb,
			     struct iphdr *iph, const u8 *end,
			     struct oo_esp_pkt *pkt)
{
	u64 *st = this_cpu_ptr(&oo_esp_stats)->n;
	struct net *net = dev_net(dev);
	const struct udphdr *uh = NULL;
	unsigned int len = ntohs(iph->tot_len), elen, ilen;
	u8 *l4 = (u8 *)(iph + 1), *inner, tos = iph->tos;
	const struct ip_esp_hdr *esph;
	struct net_device *vpn = NULL;
	struct oo_esp_ctx *ctx;
	struct aead_request *req;
	struct xfrm_state *x;
	u8 padlen, nexthdr;
	__be32 spi, seq;
	int why, err;

	st[OO_ESP_SEEN]++;
	why = OO_ESP_P_NOT_ESP;
	if (len < sizeof(*iph) || len > end - (const u8 *)iph)
		goto punt;
	len -= sizeof(*iph);
	if (iph->protocol == IPPROTO_UDP) {
		uh = (const struct udphdr *)l4;
		if (len < sizeof(*uh) || ntohs(uh->len) != len)
			goto punt;
		l4 += sizeof(*uh);
		len -= sizeof(*uh);
		/*
		 * As xfrm4_udp_encap_rcv(): a NAT keepalive is one byte, and
		 * IKE starts with four zero bytes where ESP has its SPI.
		 */
		if (len <= sizeof(*esph) || !get_unaligned((__be32 *)l4))
			goto punt;
	}
	/* Header, IV, ICV and the least an encrypted trailer takes */
	if (len < sizeof(*esph) + OO_ESP_IVLEN + OO_ESP_ICVLEN + 4)
		goto punt;
	esph = (const struct ip_esp_hdr *)l4;
	spi = get_unaligned(&esph->spi);
	seq = get_unaligned(&esph->seq_no);

	/*
	 * The stack only gets to xfrm_input() with a packet to a local
	 * address. An SA's SPI and destination alone don't say that: the
	 * outbound SAs are in the same table.
	 */
	why = OO_ESP_P_NOT_LOCAL;
	if (!__ip_dev_find(net, iph->daddr, false))
		goto punt;

	why = OO_ESP_P_NO_STATE;
	x = xfrm_state_lookup(net, skb->mark, (const xfrm_address_t *)&iph->daddr,
			      spi, IPPROTO_ESP, AF_INET);
	if (!x)
		goto punt;

	why = oo_esp_state_ok(x, iph, uh, net, &vpn);
	if (why >= 0)
		goto punt_put;
	why = OO_ESP_P_REQSIZE;
	ctx = __this_cpu_read(oo_esp_ctx);
	if (unlikely(!ctx || atomic_read(&oo_esp_broken)))
		goto punt_put;

	/* As xfrm_input() from its "lock" label on */
	spin_lock(&x->lock);
	if (unlikely(x->km.state != XFRM_STATE_VALID)) {
		spin_unlock(&x->lock);
		why = OO_ESP_P_STATE;
		goto punt_put;
	}
	if (oo_esp_replay_check(x, seq)) {
		spin_unlock(&x->lock);
		return oo_esp_drop(OO_ESP_REPLAY, x, vpn, skb);
	}
	if (xfrm_state_check_expire(x)) {
		/* Expired now: the stack drops the packet and counts it */
		spin_unlock(&x->lock);
		why = OO_ESP_P_EXPIRED;
		goto punt_put;
	}
	spin_unlock(&x->lock);

	/*
	 * As esp_input(), for a linear packet without ESN: the ESP header is
	 * the associated data, and seqiv takes the IV from behind it.
	 * Nothing may stop the packet short of being decrypted from here on.
	 */
	req = &ctx->req;
	sg_init_one(&ctx->sg, esph, len);
	aead_request_set_tfm(req, x->data);
	aead_request_set_callback(req, 0, oo_esp_async_done, NULL);
	aead_request_set_crypt(req, &ctx->sg, &ctx->sg, len - sizeof(*esph),
			       ctx->iv);
	aead_request_set_ad(req, sizeof(*esph));
	err = crypto_aead_decrypt(req);
	if (unlikely(err == -EINPROGRESS || err == -EBUSY))
		return oo_esp_went_async(err);
	if (unlikely(err)) {
		spin_lock(&x->lock);
		if (err == -EBADMSG)
			x->stats.integrity_failed++;
		spin_unlock(&x->lock);
		return oo_esp_drop(err == -EBADMSG ? OO_ESP_AUTH_FAIL :
				   OO_ESP_CRYPTO_ERR, x, vpn, skb);
	}

	/* esp_remove_trailer(): [padding] pad length, next header, ICV */
	elen = len - sizeof(*esph) - OO_ESP_IVLEN;
	padlen = l4[len - OO_ESP_ICVLEN - 2];
	nexthdr = l4[len - OO_ESP_ICVLEN - 1];
	if (padlen + 2 + OO_ESP_ICVLEN >= elen)
		return oo_esp_drop(OO_ESP_BAD_TRAILER, x, vpn, skb);
	/* A dummy packet (RFC 4303): dropped before the replay window moves */
	if (nexthdr == IPPROTO_NONE)
		return oo_esp_drop(OO_ESP_DUMMY, x, vpn, skb);
	ilen = elen - OO_ESP_ICVLEN - padlen - 2;
	inner = l4 + sizeof(*esph) + OO_ESP_IVLEN;

	/* xfrm_input() again, from "resume" */
	spin_lock(&x->lock);
	if (oo_esp_replay_check(x, seq)) {
		spin_unlock(&x->lock);
		return oo_esp_drop(OO_ESP_REPLAY, x, vpn, skb);
	}
	oo_esp_replay_advance(x, seq);
	x->curlft.bytes += ilen;
	x->curlft.packets++;
	x->lastused = ktime_get_real_seconds();
	spin_unlock(&x->lock);

	/* xfrm_inner_mode_encap_remove(): IPv4 or IPv6 inside, nothing else */
	if (nexthdr != IPPROTO_IPIP && nexthdr != IPPROTO_IPV6)
		return oo_esp_drop(OO_ESP_BAD_TRAILER, x, vpn, skb);
	if (!oo_esp_skb_inner(skb, x, vpn, inner, ilen,
			      nexthdr == IPPROTO_IPIP ? htons(ETH_P_IP) :
			      htons(ETH_P_IPV6)))
		return oo_esp_drop(OO_ESP_NOMEM, x, vpn, skb);
	st[OO_ESP_FAST]++;

	/*
	 * The inner header. A bad one isn't dropped here: the stack does
	 * that, and counts it. Congestion experienced on the outer header
	 * carries over, as ipip_ecn_decapsulate() and ipip6_ecn_decapsulate().
	 */
	pkt->v4_ok = false;
	if (nexthdr == IPPROTO_IPIP) {
		struct iphdr *in = (struct iphdr *)inner;

		if (ilen >= sizeof(*in) && in->version == 4 && in->ihl >= 5 &&
		    in->ihl * 4 <= ilen && ntohs(in->tot_len) >= in->ihl * 4 &&
		    ntohs(in->tot_len) <= ilen && !ip_fast_csum(in, in->ihl)) {
			if (!(x->props.flags & XFRM_STATE_NOECN) &&
			    INET_ECN_is_ce(tos))
				IP_ECN_set_ce(in);
			pkt->v4_ok = true;
		} else {
			st[OO_ESP_INNER_BAD]++;
		}
	} else if (ilen >= sizeof(struct ipv6hdr) &&
		   !(x->props.flags & XFRM_STATE_NOECN) && INET_ECN_is_ce(tos)) {
		IP6_ECN_set_ce(skb, (struct ipv6hdr *)inner);
	}

	pkt->x = x;
	pkt->dev = vpn;
	pkt->l3 = inner;
	pkt->len = ilen;
	return OO_ESP_INNER;

punt_put:
	xfrm_state_put(x);
punt:
	st[why]++;
	return OO_ESP_PUNT;
}

/* The decrypted packet goes to the stack: return CVM_OCT_RX_PASS */
void oo_esp_to_stack(struct sk_buff *skb, struct oo_esp_pkt *pkt)
{
	this_cpu_ptr(&oo_esp_stats)->n[OO_ESP_TO_STACK]++;
	dev_sw_netstats_rx_add(pkt->dev, skb->len);
	/* The secpath has its own reference */
	xfrm_state_put(pkt->x);
	pkt->x = NULL;
}

/*
 * The offload has a flow for the decrypted packet and is about to forward
 * it: may it? ip_forward()'s policy check, on the packet as it came out of
 * the tunnel (nothing is rewritten yet): the forward policy for the xfrm
 * interface's if_id must want this SA (its templates), and the SA's selector
 * must match. False: dropped, and the skb freed (CVM_OCT_RX_TAKEN_SKB).
 * True: the skb is no longer the stack's, and stays with its buffer.
 */
bool oo_esp_forward_ok(struct sk_buff *skb, struct oo_esp_pkt *pkt)
{
	u64 *st = this_cpu_ptr(&oo_esp_stats)->n;
	bool ok;

	dev_sw_netstats_rx_add(pkt->dev, skb->len);
	ok = __xfrm_policy_check(NULL, XFRM_POLICY_FWD, skb, AF_INET);
	xfrm_state_put(pkt->x);
	pkt->x = NULL;
	if (!ok) {
		st[OO_ESP_POLICY]++;
		kfree_skb(skb);
		return false;
	}
	/*
	 * The buffer goes back to the pool through PKO with this skb still
	 * in front of it: leave nothing on it the driver doesn't set again
	 * for the buffer's next packet.
	 */
	skb_ext_reset(skb);
	skb->transport_header = (typeof(skb->transport_header))~0U;
	st[OO_ESP_OFFLOADED]++;
	return true;
}

/* --- send --- */

/*
 * Encapsulation, for a flow of the forwarding offload that nf_flowtable
 * sends out of an xfrm interface. Through the stack such a packet goes
 * neigh_xmit() on the xfrm interface, xfrmi_xmit() (policy lookup, which
 * gives the bundle: the SA and the outer packet's route), xfrm_output_one()
 * (state, lifetime, sequence number and counts under the SA's lock),
 * xfrm4_tunnel_encap_add(), esp_output(), and ip_output() on the outer route.
 * The same is done here on the same policies and states, in three steps the
 * receive path calls in this order:
 *
 * oo_esp_out_check()	everything that needs no lock: the bundle, whether its
 *			SA and route are ones handled here, sizes, next hop
 * oo_esp_out_take()	under the SA's lock: state, lifetime, and the sequence
 *			number, taken from x->replay.oseq as the stack takes it
 * oo_esp_out_build()	the outer headers, the trailer, and the encryption
 *
 * A packet is the stack's to send, untouched, until oo_esp_out_take() has
 * returned true; from then on it is sent or dropped. Both paths number an
 * SA's packets from the one counter under the one lock, so a number is never
 * used twice, and seqiv derives the IV from that number in both: this code
 * hands the SA's own geniv transform the same request esp_output_tail() does.
 *
 * The bundle is looked up as xfrmi_xmit() does, but once and then kept, as a
 * socket keeps its route: dst_check() on it (xfrm_bundle_ok()) fails once the
 * SA is deleted, expired or replaced by a newer one (its genid), the policy
 * changes, or either route goes stale, and the lookup is then done again.
 */

/*
 * A flow's bundle, or why it isn't one handled here (so that isn't found out
 * again for every packet). Replaced as a whole, freed after a grace period:
 * the receive path reads it under RCU without a reference. That is enough
 * for the SA and its transform too: the bundle holds the SA, and bundles are
 * destroyed after a grace period of their own (dst_release()).
 */
struct oo_esp_bundle {
	struct dst_entry *dst;	/* held: from xfrm_lookup_with_ifid() */
	int why;		/* a counter, or -1: handled */
	/*
	 * What it was looked up with: the packet's DSCP and mark, and the
	 * interface's if_id and link, which can be changed (xfrmi_update())
	 * without anything going stale.
	 */
	u32 if_id;
	int link;
	u32 mark;
	u8 tos;
	struct rcu_head rcu;
};

/* After a lookup that found nothing, none for this long */
#define OO_ESP_OUT_RETRY	(HZ / 10)
/* The stack gets the last sequence numbers, and the error after them */
#define OO_ESP_OUT_SEQ_MAX	0xffff0000U

static bool (*oo_esp_is_port)(const struct net_device *dev);

static void oo_esp_out_punt(enum oo_esp_stat why)
{
	this_cpu_ptr(&oo_esp_stats)->n[why]++;
}

/* The flow is there, the buffer has no room: the receive path found out */
void oo_esp_out_no_room(void)
{
	oo_esp_out_punt(OO_ESP_OUT_P_ROOM);
}

void oo_esp_out_off(void)
{
	oo_esp_out_punt(OO_ESP_OUT_P_OFF);
}

/*
 * A new flow out of the xfrm interface @vpn: @rt is nf_flowtable's route to
 * it for the flow (what xfrmi_xmit() finds in the skb), the rest the packet
 * as it leaves, after NAT. False if the route isn't one to @vpn.
 */
bool oo_esp_out_flow_init(struct oo_esp_out_flow *ef,
			  const struct net_device *vpn, struct dst_entry *rt,
			  __be32 saddr, __be32 daddr, __be16 sport,
			  __be16 dport, u8 proto)
{
	if (!rt || rt->ops->family != AF_INET || rt->xfrm || rt->dev != vpn)
		return false;
	if (!dst_hold_safe(rt))
		return false;
	ef->rt = rt;
	RCU_INIT_POINTER(ef->bundle, NULL);
	ef->retry = jiffies;
	ef->saddr = saddr;
	ef->daddr = daddr;
	ef->sport = sport;
	ef->dport = dport;
	ef->proto = proto;
	return true;
}

static void oo_esp_bundle_free(struct oo_esp_bundle *b)
{
	if (!b)
		return;
	dst_release(b->dst);	/* destroyed after a grace period */
	kfree_rcu(b, rcu);
}

/* Forget the bundle: the next packet looks it up again. Any time. */
void oo_esp_out_flow_flush(struct oo_esp_out_flow *ef)
{
	oo_esp_bundle_free(unrcu_pointer(xchg(&ef->bundle, NULL)));
}

/*
 * The flow is gone and the receive path can't see it any more (after a grace
 * period, or with the receive path unregistered): nothing puts a bundle back.
 */
void oo_esp_out_flow_release(struct oo_esp_out_flow *ef)
{
	oo_esp_out_flow_flush(ef);
	dst_release(ef->rt);
	ef->rt = NULL;
}

/*
 * The xfrm interface as xfrmi_xmit() would use it: its if_id, or 0 if it
 * isn't a plain one (see oo_esp_dev()).
 */
static u32 oo_esp_out_if_id(const struct net_device *vpn, int *link)
{
	const struct xfrm_if *xi = netdev_priv(vpn);

	if (xi->p.collect_md || !net_eq(xi->net, dev_net(vpn)) ||
	    netif_is_l3_slave(vpn))
		return 0;
	*link = READ_ONCE(xi->p.link);
	return READ_ONCE(xi->p.if_id);
}

/*
 * Is the bundle @dst, for the interface's @if_id, one this path sends
 * exactly as the stack would? What can't change while the bundle is valid.
 * Returns the reason it isn't (a counter), or -1.
 */
static int oo_esp_out_bundle_ok(const struct dst_entry *dst, u32 if_id)
{
	const struct xfrm_state *x = dst->xfrm;
	const struct dst_entry *child;
	struct crypto_aead *aead;
	int why;

	/* No policy wants the flow transformed: xfrmi_xmit2() drops it */
	if (!x)
		return OO_ESP_OUT_P_NO_BUNDLE;
	/* xfrmi_xmit2() */
	if (x->if_id != if_id)
		return OO_ESP_OUT_P_DEV;
	if (READ_ONCE(x->km.state) != XFRM_STATE_VALID ||
	    (x->dir && x->dir != XFRM_SA_DIR_OUT))
		return OO_ESP_OUT_P_STATE;
	/* One transform, and behind it the route of the outer packet */
	child = xfrm_dst_child(dst);
	if (dst->ops->family != AF_INET || !child || child->xfrm ||
	    child != xfrm_dst_path(dst) || child->ops->family != AF_INET ||
	    x->props.mode != XFRM_MODE_TUNNEL || x->props.family != AF_INET ||
	    x->outer_mode.family != AF_INET)
		return OO_ESP_OUT_P_MODE;
	/* The ports are read under the SA's lock, in oo_esp_out_take() */
	if (!x->encap || x->encap->encap_type != UDP_ENCAP_ESPINUDP)
		return OO_ESP_OUT_P_ENCAP;
	why = oo_esp_algo_ok(x);
	if (why)
		return OO_ESP_OUT_P_ALGO + why - 1;
	/* esp_output() pads to this, and esp_init_state() counted this */
	aead = x->data;
	if (ALIGN(crypto_aead_blocksize(aead), 4) != 4 ||
	    x->props.header_len != OO_ESP_OUT_HLEN)
		return OO_ESP_OUT_P_ALGO;
	/* Only __xfrm_replay_overflow() is copied here */
	if ((x->props.flags & XFRM_STATE_ESN) || x->replay_esn ||
	    x->repl_mode != XFRM_REPLAY_MODE_LEGACY ||
	    !(x->type->flags & XFRM_TYPE_REPLAY_PROT))
		return OO_ESP_OUT_P_REPLAY_MODE;
	/*
	 * Marks: the SA's output mark would go on the packet and into the
	 * outer route. Traffic flow padding, device offload.
	 */
	if (x->mark.m || x->mark.v || x->props.smark.m || x->props.smark.v ||
	    x->tfcpad || x->xso.dev || x->type_offload || x->security)
		return OO_ESP_OUT_P_FLAGS;
	return -1;
}

/*
 * Look the flow's bundle up as xfrmi_xmit() does for each packet, for a
 * packet with @tos and @mark, and keep it. NULL, counted, if there is none.
 */
static struct oo_esp_bundle *oo_esp_out_lookup(struct oo_esp_out_flow *ef,
					       const struct net_device *vpn,
					       u8 tos, u32 mark)
{
	struct oo_esp_bundle *b;
	struct dst_entry *dst;
	struct flowi fl = {};
	int link = 0;
	u32 if_id;

	if (time_before(jiffies, READ_ONCE(ef->retry))) {
		oo_esp_out_punt(OO_ESP_OUT_P_NO_BUNDLE);
		return NULL;
	}

	if_id = oo_esp_out_if_id(vpn, &link);
	if (!if_id) {
		oo_esp_out_punt(OO_ESP_OUT_P_DEV);
		return NULL;
	}
	b = kmalloc(sizeof(*b), GFP_ATOMIC);
	if (!b) {
		oo_esp_out_punt(OO_ESP_OUT_NOMEM);
		return NULL;
	}

	/* decode_session4() and __xfrm_decode_session(), then xfrmi_xmit() */
	fl.u.ip4.saddr = ef->saddr;
	fl.u.ip4.daddr = ef->daddr;
	fl.u.ip4.fl4_sport = ef->sport;
	fl.u.ip4.fl4_dport = ef->dport;
	fl.u.ip4.flowi4_proto = ef->proto;
	fl.u.ip4.flowi4_tos = tos;
	fl.flowi_mark = mark;
	fl.flowi_oif = link;

	/* Takes over the reference on the route, whatever it returns */
	dst_hold(ef->rt);
	dst = xfrm_lookup_with_ifid(dev_net(vpn), ef->rt, &fl, NULL, 0, if_id);
	if (IS_ERR(dst)) {
		/* No SA yet (the lookup asked for one), or a block policy */
		kfree(b);
		WRITE_ONCE(ef->retry, jiffies + OO_ESP_OUT_RETRY);
		oo_esp_out_punt(OO_ESP_OUT_P_NO_BUNDLE);
		return NULL;
	}
	b->dst = dst;
	b->if_id = if_id;
	b->link = link;
	b->mark = mark;
	b->tos = tos;
	b->why = oo_esp_out_bundle_ok(dst, if_id);
	oo_esp_bundle_free(unrcu_pointer(xchg(&ef->bundle, RCU_INITIALIZER(b))));
	return b;
}

/*
 * Step 1. @iph is the packet as received (before NAT, which changes neither
 * its length nor its TOS), @len its length, @mark the skb's. False: the
 * packet is the stack's.
 */
bool oo_esp_out_check(struct oo_esp_out_flow *ef, const struct net_device *vpn,
		      const struct iphdr *iph, unsigned int len, u32 mark,
		      struct oo_esp_out *eo)
{
	/* As decode_session4() */
	u8 tos = iph->tos & ~INET_ECN_MASK;
	const struct xfrm_if *xi = netdev_priv(vpn);
	struct oo_esp_bundle *b;
	struct dst_entry *dst, *child;
	const struct rtable *rt;
	struct net_device *port;
	struct neighbour *n;
	struct xfrm_state *x;
	unsigned int olen;
	__be32 nexthop;

	if (unlikely(atomic_read(&oo_esp_broken) || !__this_cpu_read(oo_esp_ctx))) {
		oo_esp_out_punt(OO_ESP_OUT_P_REQSIZE);
		return false;
	}
	/*
	 * nf_flowtable's own route to the xfrm interface: stale, the software
	 * path this packet now takes tears the flow down (nf_flow_dst_check()).
	 */
	if (unlikely(!dst_check(ef->rt, 0))) {
		oo_esp_out_punt(OO_ESP_OUT_P_RT_STALE);
		return false;
	}
	b = rcu_dereference(ef->bundle);
	if (unlikely(!b || b->tos != tos || b->mark != mark ||
		     b->if_id != READ_ONCE(xi->p.if_id) ||
		     b->link != READ_ONCE(xi->p.link) ||
		     !dst_check(b->dst, 0))) {
		b = oo_esp_out_lookup(ef, vpn, tos, mark);
		if (!b)
			return false;
	}
	if (unlikely(b->why >= 0)) {
		oo_esp_out_punt(b->why);
		return false;
	}
	dst = b->dst;
	x = dst->xfrm;
	child = xfrm_dst_child(dst);

	/* __xfrm_replay_overflow() then sends events (xfrm_replay_notify()) */
	if (unlikely(xfrm_aevent_is_on(xs_net(x)))) {
		oo_esp_out_punt(OO_ESP_OUT_P_AEVENT);
		return false;
	}

	/*
	 * The outer packet's way out, as ip_finish_output2() would take it:
	 * a unicast route straight out of an Octeon port, to a neighbour
	 * whose address is known. Anything on top of the port (a VLAN, PPPoE,
	 * a bridge, a bond) is the stack's.
	 */
	rt = dst_rtable(child);
	port = child->dev;
	if (unlikely(rt->rt_type != RTN_UNICAST || child->lwtstate ||
		     (rt->rt_flags & (RTCF_BROADCAST | RTCF_MULTICAST |
				      RTCF_LOCAL)) ||
		     (rt->rt_gw_family && rt->rt_gw_family != AF_INET) ||
		     !port || port == vpn || !oo_esp_is_port(port) ||
		     port->addr_len != ETH_ALEN ||
		     netif_is_bond_slave(port) || netif_is_bridge_port(port) ||
		     !(port->flags & IFF_UP))) {
		oo_esp_out_punt(OO_ESP_OUT_P_ROUTE);
		return false;
	}

	/*
	 * xfrmi_xmit2() checks the packet against the bundle's MTU and sends
	 * the ICMP; without DF the stack fragments the outer packet. Neither
	 * is done here. esp_output(): the trailer pads to 4 bytes.
	 */
	eo->clen = ALIGN(len + 2, 4);
	olen = OO_ESP_OUT_HLEN + eo->clen + OO_ESP_ICVLEN;
	if (unlikely(len > dst_mtu(dst) || olen > dst_mtu(child) ||
		     olen > READ_ONCE(port->mtu))) {
		oo_esp_out_punt(OO_ESP_OUT_MTU);
		return false;
	}

	nexthop = rt_nexthop(rt, x->id.daddr.a4);
	n = __ipv4_neigh_lookup_noref(port, (__force u32)nexthop);
	if (unlikely(!n || !(READ_ONCE(n->nud_state) & NUD_VALID))) {
		/* The stack resolves it, and sends the packet when it has */
		oo_esp_out_punt(OO_ESP_OUT_P_NEIGH);
		return false;
	}
	neigh_ha_snapshot(eo->eth, n, port);
	ether_addr_copy(eo->eth + ETH_ALEN, port->dev_addr);
	/*
	 * As the neighbour's own output would for a stale entry: have it
	 * confirmed again (and note it is in use), or it is never refreshed
	 * while all the traffic to it comes from here.
	 */
	neigh_event_send(n, NULL);

	eo->b = b;
	eo->x = x;
	eo->port = port;
	eo->hlen = OO_ESP_OUT_HLEN;
	eo->tlen = eo->clen - len + OO_ESP_ICVLEN;
	return true;
}

/*
 * Step 2, with nothing left that could stop the packet: xfrm_output_one()
 * under the SA's lock, with __xfrm_replay_overflow() for the sequence
 * number. False: the packet is the stack's, and no number was taken.
 */
bool oo_esp_out_take(struct oo_esp_out *eo, unsigned int len)
{
	struct xfrm_state *x = eo->x;
	const struct xfrm_dst *xdst = (const struct xfrm_dst *)eo->b->dst;
	enum oo_esp_stat why;
	time64_t now;
	int i;

	spin_lock(&x->lock);
	why = OO_ESP_OUT_P_STATE;
	if (unlikely(x->km.state != XFRM_STATE_VALID))
		goto punt;
	/* esp_output_encap() reads these under the lock too */
	why = OO_ESP_OUT_P_ENCAP;
	if (unlikely(x->encap->encap_type != UDP_ENCAP_ESPINUDP))
		goto punt;
	/*
	 * The last numbers before the counter wraps are the stack's to give
	 * out, with the error and the audit record that follow them.
	 */
	why = OO_ESP_OUT_P_SEQ;
	if (unlikely(x->replay.oseq >= OO_ESP_OUT_SEQ_MAX))
		goto punt;
	/* Expired now: the stack drops the packet and counts it */
	why = OO_ESP_OUT_P_EXPIRED;
	if (unlikely(xfrm_state_check_expire(x)))
		goto punt;

	eo->seq = ++x->replay.oseq;
	eo->sport = x->encap->encap_sport;
	eo->dport = x->encap->encap_dport;
	x->curlft.bytes += len;
	x->curlft.packets++;
	now = ktime_get_real_seconds();
	x->lastused = now;
	spin_unlock(&x->lock);

	/* xfrm_lookup_with_ifid() notes the policies' use with every packet */
	for (i = 0; i < xdst->num_pols; i++)
		if (READ_ONCE(xdst->pols[i]->curlft.use_time) != now)
			WRITE_ONCE(xdst->pols[i]->curlft.use_time, now);
	return true;

punt:
	spin_unlock(&x->lock);
	oo_esp_out_punt(why);
	return false;
}

/*
 * Step 3. The packet at @l3, @len long and ready to leave (after NAT, TTL
 * and checksums), becomes the outer packet that starts eo->hlen before it
 * and ends eo->tlen behind it: the caller has checked that the buffer has
 * both. Returns the outer packet's length, or 0: the packet is dropped,
 * and the skb with it (CVM_OCT_RX_TAKEN_SKB).
 */
unsigned int oo_esp_out_build(struct oo_esp_out *eo, struct net_device *vpn,
			      struct sk_buff *skb, u8 *l3, unsigned int len)
{
	const struct iphdr *in = (const struct iphdr *)l3;
	struct iphdr *top = (struct iphdr *)(l3 - OO_ESP_OUT_HLEN);
	struct udphdr *uh = (struct udphdr *)(top + 1);
	struct ip_esp_hdr *esph = (struct ip_esp_hdr *)(uh + 1);
	struct oo_esp_ctx *ctx = __this_cpu_read(oo_esp_ctx);
	struct dst_entry *dst = eo->b->dst;
	struct xfrm_state *x = eo->x;
	unsigned int plen = eo->clen - len, elen, i;
	struct aead_request *req = &ctx->req;
	u8 *tail = l3 + len;
	__be64 seqno;
	int flags, err;

	/* esp_output_fill_trailer(): padding 1, 2, ..., its length, IPv4 inside */
	for (i = 0; i < plen - 2; i++)
		tail[i] = i + 1;
	tail[plen - 2] = plen - 2;
	tail[plen - 1] = IPPROTO_IPIP;

	/* xfrm4_tunnel_encap_add() */
	elen = sizeof(*esph) + OO_ESP_IVLEN + eo->clen + OO_ESP_ICVLEN;
	flags = x->props.flags;
	top->version = 4;
	top->ihl = 5;
	if (x->props.extra_flags & XFRM_SA_XFLAG_DONT_ENCAP_DSCP)
		top->tos = 0;
	else
		top->tos = in->tos;
	top->tos = INET_ECN_encapsulate(top->tos, in->tos);
	if (flags & XFRM_STATE_NOECN)
		IP_ECN_clear(top);
	top->tot_len = htons(sizeof(*top) + sizeof(*uh) + elen);
	top->frag_off = (flags & XFRM_STATE_NOPMTUDISC) ?
			0 : (in->frag_off & htons(IP_DF));
	top->ttl = ip4_dst_hoplimit(xfrm_dst_child(dst));
	top->saddr = x->props.saddr.a4;
	top->daddr = x->id.daddr.a4;
	/*
	 * ip_select_ident(), without a socket: 0 with DF, else from the
	 * generator, which the stack asks while the protocol still says IPIP.
	 */
	top->protocol = IPPROTO_IPIP;
	top->id = 0;
	if (!(top->frag_off & htons(IP_DF)))
		__ip_select_ident(dev_net(dst->dev), top, 1);
	top->protocol = IPPROTO_UDP;
	ip_send_check(top);

	/* esp_output_udp_encap() */
	uh->source = eo->sport;
	uh->dest = eo->dport;
	uh->len = htons(sizeof(*uh) + elen);
	uh->check = 0;

	/*
	 * esp_output() and esp_output_tail(), for a linear packet without
	 * ESN: the ESP header is the associated data, and seqiv makes the IV
	 * behind it out of the sequence number it is given here.
	 */
	esph->spi = x->id.spi;
	esph->seq_no = htonl(eo->seq);
	seqno = cpu_to_be64(eo->seq);
	sg_init_one(&ctx->sg, esph, elen);
	aead_request_set_tfm(req, x->data);
	aead_request_set_callback(req, 0, oo_esp_async_done, NULL);
	aead_request_set_crypt(req, &ctx->sg, &ctx->sg,
			       OO_ESP_IVLEN + eo->clen, ctx->iv);
	aead_request_set_ad(req, sizeof(*esph));
	memset(ctx->iv, 0, sizeof(ctx->iv));
	memcpy(ctx->iv, &seqno, OO_ESP_IVLEN);
	err = crypto_aead_encrypt(req);
	if (unlikely(err == -EINPROGRESS || err == -EBUSY)) {
		oo_esp_went_async(err);
		return 0;
	}
	if (unlikely(err)) {
		/* As xfrmi_xmit2() counts an error from the output path */
		oo_esp_out_punt(OO_ESP_OUT_CRYPTO_ERR);
		DEV_STATS_INC(vpn, tx_errors);
		DEV_STATS_INC(vpn, tx_aborted_errors);
		kfree_skb(skb);
		return 0;
	}
	return sizeof(*top) + sizeof(*uh) + elen;
}

/* The outer packet went to PKO: @len the inner packet's, @err what PKO said */
void oo_esp_out_sent(struct net_device *vpn, unsigned int len, int err)
{
	if (unlikely(err)) {
		oo_esp_out_punt(OO_ESP_OUT_TX_ERR);
		DEV_STATS_INC(vpn, tx_errors);
		DEV_STATS_INC(vpn, tx_aborted_errors);
		return;
	}
	oo_esp_out_punt(OO_ESP_OUT_FAST);
	dev_sw_netstats_tx_add(vpn, 1, len);
}

void oo_esp_show(struct seq_file *m)
{
	u64 sum[OO_ESP_STAT_MAX] = {};
	int cpu, i;

	for_each_possible_cpu(cpu)
		for (i = 0; i < OO_ESP_STAT_MAX; i++)
			sum[i] += READ_ONCE(per_cpu_ptr(&oo_esp_stats, cpu)->n[i]);
	seq_printf(m, "esp_fastpath %s\n", atomic_read(&oo_esp_broken) ? "broken" :
		   READ_ONCE(oo_esp_fastpath) ? "on" : "off");
	seq_printf(m, "esp_fastpath_out %s\n",
		   atomic_read(&oo_esp_broken) ? "broken" :
		   READ_ONCE(oo_esp_fastpath_out) ? "on" : "off");
	for (i = 0; i < OO_ESP_STAT_MAX; i++)
		seq_printf(m, "esp_%s %llu\n", oo_esp_stat_names[i], sum[i]);
}

int oo_esp_init(bool (*is_port)(const struct net_device *dev))
{
	int cpu;

	BUILD_BUG_ON(OO_ESP_OUT_P_ASYNC != OO_ESP_OUT_P_ALGO + 1 ||
		     OO_ESP_OUT_P_REQSIZE != OO_ESP_OUT_P_ALGO + 2 ||
		     OO_ESP_P_ASYNC != OO_ESP_P_ALGO + 1 ||
		     OO_ESP_P_REQSIZE != OO_ESP_P_ALGO + 2);
	oo_esp_is_port = is_port;
	for_each_possible_cpu(cpu) {
		struct oo_esp_ctx *ctx;

		ctx = kzalloc_node(sizeof(*ctx) + OO_ESP_REQSIZE, GFP_KERNEL,
				   cpu_to_node(cpu));
		if (!ctx) {
			oo_esp_exit();
			return -ENOMEM;
		}
		per_cpu(oo_esp_ctx, cpu) = ctx;
	}
	return 0;
}

/* The receive path and the netdevice notifier are gone */
void oo_esp_exit(void)
{
	struct oo_esp_xfrmi *xi, *next;
	int cpu;

	list_for_each_entry_safe(xi, next, &oo_esp_xfrmis, list) {
		list_del(&xi->list);
		kfree(xi);
	}
	for_each_possible_cpu(cpu) {
		kfree(per_cpu(oo_esp_ctx, cpu));
		per_cpu(oo_esp_ctx, cpu) = NULL;
	}
}
