// SPDX-License-Identifier: GPL-2.0-only
/*
 * IPsec ESP receive fast path: tunnel mode decapsulation in the Octeon
 * receive path (module parameter esp_fastpath, off by default).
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
#include <net/esp.h>
#include <net/inet_ecn.h>
#include <net/ip.h>
#include <net/l3mdev.h>
#include <net/rtnetlink.h>
#include <net/xfrm.h>
#include "esp.h"

bool oo_esp_fastpath;
module_param_named(esp_fastpath, oo_esp_fastpath, bool, 0644);
MODULE_PARM_DESC(esp_fastpath, "Decrypt received tunnel mode ESP (AES-GCM) in the receive path");

#define OO_ESP_IVLEN	8	/* seqiv's, after the ESP header */
#define OO_ESP_ICVLEN	16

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
	u8 iv[16] __aligned(OO_ESP_IV_ALIGN);	/* seqiv copies it from the packet */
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
	struct crypto_aead *aead;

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
	/* esp_init_aead(): x->data is the geniv(aead) transform */
	if (!x->type || x->type->proto != IPPROTO_ESP || !x->aead ||
	    x->ealg || x->aalg || x->calg ||
	    strcmp(x->aead->alg_name, "rfc4106(gcm(aes))") ||
	    x->aead->alg_icv_len != OO_ESP_ICVLEN * 8 ||
	    !x->geniv || strcmp(x->geniv, "seqiv"))
		return OO_ESP_P_ALGO;
	aead = x->data;
	if (!aead || crypto_aead_ivsize(aead) != OO_ESP_IVLEN ||
	    crypto_aead_authsize(aead) != OO_ESP_ICVLEN)
		return OO_ESP_P_ALGO;
	if (crypto_aead_alg(aead)->base.cra_flags & CRYPTO_ALG_ASYNC)
		return OO_ESP_P_ASYNC;
	if (crypto_aead_reqsize(aead) > OO_ESP_REQSIZE ||
	    crypto_aead_alignmask(aead) >= OO_ESP_IV_ALIGN)
		return OO_ESP_P_REQSIZE;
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

void oo_esp_show(struct seq_file *m)
{
	u64 sum[OO_ESP_STAT_MAX] = {};
	int cpu, i;

	for_each_possible_cpu(cpu)
		for (i = 0; i < OO_ESP_STAT_MAX; i++)
			sum[i] += READ_ONCE(per_cpu_ptr(&oo_esp_stats, cpu)->n[i]);
	seq_printf(m, "esp_fastpath %s\n", atomic_read(&oo_esp_broken) ? "broken" :
		   READ_ONCE(oo_esp_fastpath) ? "on" : "off");
	for (i = 0; i < OO_ESP_STAT_MAX; i++)
		seq_printf(m, "esp_%s %llu\n", oo_esp_stat_names[i], sum[i]);
}

int oo_esp_init(void)
{
	int cpu;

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
