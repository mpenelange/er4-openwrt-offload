/* SPDX-License-Identifier: GPL-2.0-only */
/* IPsec ESP receive fast path (tunnel mode decapsulation), see esp.c */
#ifndef OO_ESP_H
#define OO_ESP_H

#include <linux/compiler.h>
#include <linux/types.h>

struct iphdr;
struct net_device;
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

bool oo_esp_is_xfrmi(const struct net_device *dev);
enum oo_esp_result oo_esp_rx(struct net_device *dev, struct sk_buff *skb,
			     struct iphdr *iph, const u8 *end,
			     struct oo_esp_pkt *pkt);
void oo_esp_to_stack(struct sk_buff *skb, struct oo_esp_pkt *pkt);
bool oo_esp_forward_ok(struct sk_buff *skb, struct oo_esp_pkt *pkt);
void oo_esp_netdev_event(unsigned long event, struct net_device *dev);
void oo_esp_show(struct seq_file *m);
int oo_esp_init(void);
void oo_esp_exit(void);

#endif
