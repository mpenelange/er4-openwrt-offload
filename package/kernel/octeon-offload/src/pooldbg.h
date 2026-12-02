/* SPDX-License-Identifier: GPL-2.0-only */
/* Packet pool ownership checks (diagnostic build), see pooldbg.c */
#ifndef OO_POOLDBG_H
#define OO_POOLDBG_H

#include <linux/types.h>

struct seq_file;
struct sk_buff;
struct cvmx_wqe;

enum oo_dbg_result {
	OO_DBG_OK,
	OO_DBG_ALIGN,
	OO_DBG_SKBPTR,
	OO_DBG_HEAD,
	OO_DBG_END,
	OO_DBG_USERS,
	OO_DBG_CLONED,
	OO_DBG_DATALEN,
	OO_DBG_FRAGS,
	OO_DBG_DESTR,
	OO_DBG_TXFREE,
	OO_DBG_DUP,
	OO_DBG_MAX
};

enum oo_dbg_where { OO_DBG_RX, OO_DBG_TX, OO_DBG_AUDIT, OO_DBG_WHERE_MAX };

bool oo_dbg_rx_enabled(void);
void *oo_dbg_buf_start(u64 packet_ptr);
enum oo_dbg_result oo_dbg_check(void *start, const struct sk_buff *skb);
void oo_dbg_report(enum oo_dbg_where where, enum oo_dbg_result r,
		   const char *dev, void *start, const struct sk_buff *skb,
		   const struct cvmx_wqe *work, u64 extra);
void oo_dbg_show(struct seq_file *m);
int oo_dbg_init(void);
void oo_dbg_exit(void);

#endif
