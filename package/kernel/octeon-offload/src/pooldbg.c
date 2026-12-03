// SPDX-License-Identifier: GPL-2.0-only
/*
 * Packet pool ownership checks (diagnostic build, 2026-12-01).
 *
 * Under heavy forwarding the router twice froze PKO output and once hit
 * BUG() in eth_type_trans() on a pool skb whose data_len held packet bytes:
 * a receive buffer seems to end up owned by the FPA packet pool and by the
 * kernel at once. Every buffer in the pool has the skb the driver allocated
 * it with in the 8 bytes before it (cvm_oct_fill_hw_skbuff()), and that skb
 * is untouched while the buffer is in the pool. These checks look for the
 * first buffer where that stops being true:
 *
 * - each received single-buffer packet, before the offload looks at it;
 * - each forwarded packet, that PKO will free the buffer it came in on;
 * - every pool_audit_ms, the whole pool: drained, checked for duplicates
 *   (a buffer freed to it twice) and bad skbs, and refilled. A duplicate is
 *   freed back once, and up to OO_DBG_QUARANTINE bad buffers are kept out,
 *   so the audit also takes what it finds out of circulation.
 *
 * Findings go to the kernel log (oo_dbg_report) and /proc/octeon_offload.
 */
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/sort.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>
#include <asm/octeon/octeon.h>
#include <asm/octeon/cvmx-config.h>
#include <asm/octeon/cvmx-fpa.h>
#include <asm/octeon/cvmx-wqe.h>
#include "pooldbg.h"

static bool pool_check;
module_param(pool_check, bool, 0644);
MODULE_PARM_DESC(pool_check, "Check the pool skb of every received and forwarded packet");

static unsigned int pool_audit_ms;
module_param(pool_audit_ms, uint, 0644);
MODULE_PARM_DESC(pool_audit_ms, "Drain and check the packet pool this often (0: never)");

/* Most buffers the audit takes out (the pool holds num_packet_buffers, 1024) */
#define OO_DBG_AUDIT_MAX	8192
/* Most bad buffers the audit keeps out of the pool, in case a check is wrong */
#define OO_DBG_QUARANTINE	64
/* Most findings logged in full; after that, only counted */
#define OO_DBG_LOG_MAX		40

static const char * const oo_dbg_names[OO_DBG_MAX] = {
	[OO_DBG_OK] = "ok",
	[OO_DBG_ALIGN] = "buffer_unaligned",
	[OO_DBG_SKBPTR] = "skb_pointer",
	[OO_DBG_HEAD] = "skb_head",
	[OO_DBG_END] = "skb_end",
	[OO_DBG_USERS] = "skb_users",
	[OO_DBG_CLONED] = "skb_cloned",
	[OO_DBG_DATALEN] = "skb_data_len",
	[OO_DBG_FRAGS] = "skb_frags",
	[OO_DBG_DESTR] = "skb_destructor",
	[OO_DBG_TXFREE] = "tx_free_address",
	[OO_DBG_DUP] = "pool_duplicate",
};

static atomic64_t oo_dbg_count[OO_DBG_WHERE_MAX][OO_DBG_MAX];
static atomic_t oo_dbg_logged = ATOMIC_INIT(0);
static atomic64_t oo_dbg_audits = ATOMIC64_INIT(0);
static atomic64_t oo_dbg_quarantined = ATOMIC64_INIT(0);
static unsigned int oo_dbg_audit_last_n, oo_dbg_audit_min_n = UINT_MAX;
static unsigned int oo_dbg_audit_max_us;

static const char * const oo_dbg_where_names[OO_DBG_WHERE_MAX] = {
	[OO_DBG_RX] = "rx", [OO_DBG_TX] = "tx", [OO_DBG_AUDIT] = "audit",
};

static void **oo_dbg_bufs;
static void *oo_dbg_quarantine[OO_DBG_QUARANTINE];
static struct delayed_work oo_dbg_work;

bool oo_dbg_rx_enabled(void)
{
	return READ_ONCE(pool_check);
}

/* The start of the pool buffer @ptr (a packet_ptr) points into */
void *oo_dbg_buf_start(u64 ptr)
{
	union cvmx_buf_ptr p = { .u64 = ptr };

	return cvmx_phys_to_ptr(((p.s.addr >> 7) - p.s.back) << 7);
}

/* Is @skb what the driver left in front of the pool buffer at @start? */
enum oo_dbg_result oo_dbg_check(void *start, const struct sk_buff *skb)
{
	const u8 *s = start;

	if ((unsigned long)s & 0x7f)
		return OO_DBG_ALIGN;
	if (((unsigned long)skb & 7) || !virt_addr_valid(skb))
		return OO_DBG_SKBPTR;
	/*
	 * dev_alloc_skb(size + 256), then skb_reserve() to the next 128-byte
	 * line at least 129 bytes on: the buffer starts 256..384 bytes past
	 * head (NET_SKB_PAD is 128 here); allow some slack.
	 */
	if (!virt_addr_valid(skb->head) || skb->head > s - sizeof(void *) ||
	    s - skb->head > 512)
		return OO_DBG_HEAD;
	/* Before shinfo is read: it sits at end */
	if (skb_end_pointer(skb) < s + CVMX_FPA_PACKET_POOL_SIZE ||
	    skb_end_pointer(skb) > s + 2 * CVMX_FPA_PACKET_POOL_SIZE)
		return OO_DBG_END;
	if (refcount_read(&skb->users) != 1)
		return OO_DBG_USERS;
	if (skb->cloned)
		return OO_DBG_CLONED;
	if (skb->data_len)
		return OO_DBG_DATALEN;
	if (skb_shinfo(skb)->nr_frags || skb_shinfo(skb)->frag_list)
		return OO_DBG_FRAGS;
	if (skb->destructor)
		return OO_DBG_DESTR;
	return OO_DBG_OK;
}

void oo_dbg_report(enum oo_dbg_where where, enum oo_dbg_result r,
		   const char *dev, void *start, const struct sk_buff *skb,
		   const struct cvmx_wqe *work, u64 extra)
{
	atomic64_inc(&oo_dbg_count[where][r]);
	if (atomic_inc_return(&oo_dbg_logged) > OO_DBG_LOG_MAX)
		return;
	pr_err("POOLDBG %s %s dev=%s buf=%px skb=%px extra=%llx\n",
	       oo_dbg_where_names[where], oo_dbg_names[r], dev ?: "-", start,
	       skb, extra);
	if (work)
		pr_err("POOLDBG   work=%px w0=%016llx w1=%016llx w2=%016llx packet_ptr=%016llx\n",
		       work, work->word0.u64, work->word1.u64, work->word2.u64,
		       work->packet_ptr.u64);
	if (r == OO_DBG_SKBPTR || r == OO_DBG_ALIGN || r == OO_DBG_DUP)
		return;
	if (r == OO_DBG_HEAD || r == OO_DBG_END) {
		/* shinfo may be anywhere: only the skb itself */
		pr_err("POOLDBG   head=%px data=%px end=%px len=%u data_len=%u users=%u\n",
		       skb->head, skb->data, skb_end_pointer(skb), skb->len,
		       skb->data_len, refcount_read(&skb->users));
		print_hex_dump(KERN_ERR, "octeon_offload: POOLDBG   skb ",
			       DUMP_PREFIX_OFFSET, 32, 8, skb, 256, false);
		return;
	}
	pr_err("POOLDBG   head=%px data=%px end=%px len=%u data_len=%u users=%u cloned=%u truesize=%u nr_frags=%u frag_list=%px destructor=%ps\n",
	       skb->head, skb->data, skb_end_pointer(skb), skb->len,
	       skb->data_len, refcount_read(&skb->users), skb->cloned,
	       skb->truesize, skb_shinfo(skb)->nr_frags,
	       skb_shinfo(skb)->frag_list, skb->destructor);
	print_hex_dump(KERN_ERR, "octeon_offload: POOLDBG   skb ",
		       DUMP_PREFIX_OFFSET, 32, 8, skb, 256, false);
}

static int oo_dbg_cmp(const void *a, const void *b)
{
	unsigned long x = *(const unsigned long *)a;
	unsigned long y = *(const unsigned long *)b;

	return x < y ? -1 : x > y;
}

/* Findings of one audit, reported once the pool is refilled */
#define OO_DBG_FOUND_MAX	16
static struct {
	void *start;
	struct sk_buff *skb;
	enum oo_dbg_result r;
} oo_dbg_found[OO_DBG_FOUND_MAX];

static void oo_dbg_audit(struct work_struct *w)
{
	unsigned int n = 0, i, nfound = 0, ms = READ_ONCE(pool_audit_ms);
	u64 t0, us;
	void *p;

	if (!ms)
		goto again;

	/*
	 * Take every buffer out: input that arrives meanwhile is dropped
	 * for want of a buffer. Nothing is printed until they are back.
	 */
	local_bh_disable();
	t0 = ktime_get_ns();
	while (n < OO_DBG_AUDIT_MAX &&
	       (p = cvmx_fpa_alloc(CVMX_FPA_PACKET_POOL)))
		oo_dbg_bufs[n++] = p;

	sort(oo_dbg_bufs, n, sizeof(void *), oo_dbg_cmp, NULL);
	for (i = 0; i < n; i++) {
		void *start = oo_dbg_bufs[i];
		struct sk_buff *skb = NULL;
		enum oo_dbg_result r;
		bool keep = false;

		if (i && start == oo_dbg_bufs[i - 1]) {
			/* Freed to the pool twice: give it back once */
			r = OO_DBG_DUP;
			keep = true;
		} else {
			skb = *(struct sk_buff **)(start - sizeof(void *));
			r = oo_dbg_check(start, skb);
			if (r != OO_DBG_OK &&
			    atomic64_read(&oo_dbg_quarantined) < OO_DBG_QUARANTINE) {
				oo_dbg_quarantine[atomic64_read(&oo_dbg_quarantined)] = start;
				atomic64_inc(&oo_dbg_quarantined);
				keep = true;
			}
		}
		if (r != OO_DBG_OK) {
			atomic64_inc(&oo_dbg_count[OO_DBG_AUDIT][r]);
			if (nfound < OO_DBG_FOUND_MAX) {
				oo_dbg_found[nfound].start = start;
				oo_dbg_found[nfound].skb = skb;
				oo_dbg_found[nfound].r = r;
				nfound++;
			}
		}
		if (!keep)
			cvmx_fpa_free(start, CVMX_FPA_PACKET_POOL, 0);
	}
	us = div_u64(ktime_get_ns() - t0, NSEC_PER_USEC);
	local_bh_enable();

	for (i = 0; i < nfound; i++) {
		/* Counted above already */
		atomic64_dec(&oo_dbg_count[OO_DBG_AUDIT][oo_dbg_found[i].r]);
		oo_dbg_report(OO_DBG_AUDIT, oo_dbg_found[i].r, NULL,
			      oo_dbg_found[i].start, oo_dbg_found[i].skb, NULL, n);
	}

	atomic64_inc(&oo_dbg_audits);
	WRITE_ONCE(oo_dbg_audit_last_n, n);
	if (n < oo_dbg_audit_min_n)
		WRITE_ONCE(oo_dbg_audit_min_n, n);
	if (us > oo_dbg_audit_max_us)
		WRITE_ONCE(oo_dbg_audit_max_us, us);
again:
	schedule_delayed_work(&oo_dbg_work, msecs_to_jiffies(ms ?: 1000));
}

void oo_dbg_show(struct seq_file *m)
{
	int w, r;

	seq_printf(m, "pooldbg_check %d\n", READ_ONCE(pool_check));
	seq_printf(m, "pooldbg_audit_ms %u\n", READ_ONCE(pool_audit_ms));
	seq_printf(m, "pooldbg_audits %lld\n", atomic64_read(&oo_dbg_audits));
	seq_printf(m, "pooldbg_audit_last_buffers %u\n", READ_ONCE(oo_dbg_audit_last_n));
	seq_printf(m, "pooldbg_audit_min_buffers %u\n", READ_ONCE(oo_dbg_audit_min_n));
	seq_printf(m, "pooldbg_audit_max_us %u\n", READ_ONCE(oo_dbg_audit_max_us));
	seq_printf(m, "pooldbg_quarantined %lld\n", atomic64_read(&oo_dbg_quarantined));
	for (w = 0; w < OO_DBG_WHERE_MAX; w++)
		for (r = OO_DBG_OK + 1; r < OO_DBG_MAX; r++)
			if (atomic64_read(&oo_dbg_count[w][r]))
				seq_printf(m, "pooldbg_%s_%s %lld\n",
					   oo_dbg_where_names[w], oo_dbg_names[r],
					   atomic64_read(&oo_dbg_count[w][r]));
}

int oo_dbg_init(void)
{
	oo_dbg_bufs = vmalloc(OO_DBG_AUDIT_MAX * sizeof(void *));
	if (!oo_dbg_bufs)
		return -ENOMEM;
	INIT_DELAYED_WORK(&oo_dbg_work, oo_dbg_audit);
	schedule_delayed_work(&oo_dbg_work, msecs_to_jiffies(5000));
	if (READ_ONCE(pool_check) || READ_ONCE(pool_audit_ms))
		pr_info("POOLDBG: pool ownership checks on (pool_check, pool_audit_ms)\n");
	return 0;
}

void oo_dbg_exit(void)
{
	long i;

	cancel_delayed_work_sync(&oo_dbg_work);
	/* Quarantined buffers go back: the pool's skbs are the driver's to free */
	for (i = 0; i < atomic64_read(&oo_dbg_quarantined); i++)
		cvmx_fpa_free(oo_dbg_quarantine[i], CVMX_FPA_PACKET_POOL, 0);
	vfree(oo_dbg_bufs);
}
