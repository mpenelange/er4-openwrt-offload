/* SPDX-License-Identifier: GPL-2.0-only */
/* IPsec ESP fast path (tunnel mode, both directions), see esp.c */
#ifndef OO_ESP_H
#define OO_ESP_H

#include <linux/compiler.h>
#include <linux/types.h>

struct dst_entry;
struct iphdr;
struct net_device;
struct oo_esp_bundle;
struct seq_file;
struct sk_buff;
struct xfrm_state;

/* ESP in UDP (NAT traversal) is only looked for on IKE's port */
#define OO_ESP_NATT_PORT	4500

enum oo_esp_result {
	/* Not ours, or the stack's to handle: the packet is untouched */
	OO_ESP_PUNT,
	/* Dropped, and the skb with it: return CVM_OCT_RX_TAKEN_SKB */
	OO_ESP_DROPPED,
	/* Decrypted: the skb is now the inner packet, see struct oo_esp_pkt */
	OO_ESP_INNER,
};

/*
 * A packet oo_esp_rx() decrypted. Its skb is set up as the stack expects the
 * inner packet from the xfrm interface, so it can be passed on as it is
 * (oo_esp_to_stack()), or forwarded from its buffer once oo_esp_forward_ok()
 * agrees. One of the two must be called.
 */
struct oo_esp_pkt {
	struct xfrm_state *x;		/* held */
	struct net_device *dev;		/* the SA's xfrm interface */
	u8 *l3;				/* the inner packet */
	unsigned int len;		/* and what is left of the ESP payload */
	bool v4_ok;			/* IPv4, with a header that checks out */
};

extern bool oo_esp_fastpath;

static inline bool oo_esp_enabled(void)
{
	return unlikely(READ_ONCE(oo_esp_fastpath));
}

/*
 * Sending into a tunnel. What a flow out of an xfrm interface keeps: its
 * route there, the bundle (SA and outer route) the policy lookup gave for
 * it, and the packet as that lookup sees it.
 */
struct oo_esp_out_flow {
	struct dst_entry *rt;			/* held */
	struct oo_esp_bundle __rcu *bundle;
	unsigned long retry;			/* no lookup before (jiffies) */
	__be32 saddr;
	__be32 daddr;
	__be16 sport;
	__be16 dport;
	u8 proto;
};

/* One packet on its way into a tunnel, between oo_esp_out_check() and the send */
struct oo_esp_out {
	struct oo_esp_bundle *b;	/* under RCU */
	struct xfrm_state *x;		/* its SA */
	struct net_device *port;	/* the Octeon port the outer packet leaves by */
	u8 eth[12];			/* and its MAC addresses */
	unsigned int hlen;		/* what goes in front of the packet */
	unsigned int tlen;		/* and behind it */
	unsigned int clen;		/* the packet with its padded trailer */
	u32 seq;
	__be16 sport;			/* of the UDP encapsulation */
	__be16 dport;
};

extern bool oo_esp_fastpath_out;

static inline bool oo_esp_out_enabled(void)
{
	return READ_ONCE(oo_esp_fastpath_out);
}

bool oo_esp_out_flow_init(struct oo_esp_out_flow *ef,
			  const struct net_device *vpn, struct dst_entry *rt,
			  __be32 saddr, __be32 daddr, __be16 sport,
			  __be16 dport, u8 proto);
void oo_esp_out_flow_flush(struct oo_esp_out_flow *ef);
void oo_esp_out_flow_release(struct oo_esp_out_flow *ef);
bool oo_esp_out_check(struct oo_esp_out_flow *ef, const struct net_device *vpn,
		      const struct iphdr *iph, unsigned int len, u32 mark,
		      struct oo_esp_out *eo);
bool oo_esp_out_take(struct oo_esp_out *eo, unsigned int len);
unsigned int oo_esp_out_build(struct oo_esp_out *eo, struct net_device *vpn,
			      struct sk_buff *skb, u8 *l3, unsigned int len);
void oo_esp_out_sent(struct net_device *vpn, unsigned int len, int err);
void oo_esp_out_no_room(void);
void oo_esp_out_off(void);

bool oo_esp_is_xfrmi(const struct net_device *dev);
enum oo_esp_result oo_esp_rx(struct net_device *dev, struct sk_buff *skb,
			     struct iphdr *iph, const u8 *end,
			     struct oo_esp_pkt *pkt);
void oo_esp_to_stack(struct sk_buff *skb, struct oo_esp_pkt *pkt);
bool oo_esp_forward_ok(struct sk_buff *skb, struct oo_esp_pkt *pkt);
void oo_esp_netdev_event(unsigned long event, struct net_device *dev);
void oo_esp_show(struct seq_file *m);
int oo_esp_init(bool (*is_port)(const struct net_device *dev));
void oo_esp_exit(void);

#endif
