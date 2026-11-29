// SPDX-License-Identifier: GPL-2.0-only
/*
 * On-target test for octeon-crypto-aes.
 *
 * OpenWrt builds the kernel with CONFIG_CRYPTO_MANAGER_DISABLE_TESTS=y, so
 * nothing checks a driver at registration ("selftest: passed" in
 * /proc/crypto then only means the test was skipped). Loading this module
 * runs, through the crypto API by algorithm name so that the highest
 * priority driver is the one exercised:
 *  - the known-answer vectors in octeon-crypto-aes-vectors.h, each in place
 *    on one buffer and out of place on misaligned buffers split into
 *    several scatterlist entries, encrypt and decrypt (and a corrupted tag
 *    for the AEADs), checking the output IV of cbc/ctr too;
 *  - fuzz_iters random cases per mode against the generic C drivers
 *    (aes-generic under the cbc, ctr, gcm_base and rfc4106 templates),
 *    when those are available: random keys, lengths, AAD, tag sizes and
 *    scatterlist splits;
 *  - with bench=1, a throughput comparison against the same generic
 *    drivers.
 * It reports in dmesg and fails to load (-EINVAL) if anything failed, so
 * the insmod exit status is the result. On success it stays loaded and does
 * nothing; rmmod it.
 */

#include <crypto/aead.h>
#include <crypto/algapi.h>
#include <crypto/internal/cipher.h>
#include <crypto/skcipher.h>
#include <linux/hex.h>
#include <linux/ktime.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>

#include "octeon-crypto-aes-vectors.h"

static unsigned int fuzz_iters = 500;
module_param(fuzz_iters, uint, 0444);
MODULE_PARM_DESC(fuzz_iters, "Random cases per mode against the generic drivers (0: none)");

static bool bench;
module_param(bench, bool, 0444);
MODULE_PARM_DESC(bench, "Also compare throughput with the generic drivers");

/* Data up to 4 KiB plus AAD and tag, and room to misalign. */
#define TBUF_SIZE	(4096 + 64 + 16 + 16)
#define MAX_SG		5

enum kind { K_CBC, K_CTR, K_GCM, K_RFC4106 };

struct tctx {
	u8 *a, *b, *c;		/* TBUF_SIZE each */
	struct scatterlist sga[MAX_SG], sgb[MAX_SG];
	struct crypto_wait wait;
	unsigned int passed, failed;
};

/* Decoded vector. */
struct tvec {
	u8 key[36], iv[16], assoc[32], ptext[64], ctext[80];
	unsigned int klen, ivlen, alen, plen, clen;
};

static void report(struct tctx *t, bool ok, const char *alg, const char *name,
		   const char *what)
{
	if (ok) {
		t->passed++;
		return;
	}
	t->failed++;
	pr_err("octeon-crypto-aes-test: FAIL %s %s: %s\n", alg, name, what);
}

static unsigned int unhex(const char *s, u8 *out, size_t max)
{
	size_t n = s ? strlen(s) / 2 : 0;

	if (n > max || hex2bin(out, s, n))
		return UINT_MAX;
	return n;
}

static int decode(const struct oct_kat *v, struct tvec *d)
{
	d->klen = unhex(v->key, d->key, sizeof(d->key));
	d->ivlen = unhex(v->iv, d->iv, sizeof(d->iv));
	d->alen = unhex(v->assoc, d->assoc, sizeof(d->assoc));
	d->plen = unhex(v->ptext, d->ptext, sizeof(d->ptext));
	d->clen = unhex(v->ctext, d->ctext, sizeof(d->ctext));
	if ((d->klen | d->ivlen | d->alen | d->plen | d->clen) == UINT_MAX)
		return -EINVAL;
	return 0;
}

/*
 * Point sg at buf[0..len) in up to MAX_SG pieces, the first ones of the
 * given sizes (0 = whole buffer in one entry).
 */
static void split_sg(struct scatterlist *sg, u8 *buf, unsigned int len,
		     const unsigned int *pieces, unsigned int npieces)
{
	unsigned int off[MAX_SG], sz[MAX_SG];
	unsigned int n = 0, pos = 0, i;

	for (i = 0; i < npieces && n < MAX_SG - 1 && pos < len; i++) {
		unsigned int l = min(pieces[i], len - pos);

		if (!l)
			continue;
		off[n] = pos;
		sz[n++] = l;
		pos += l;
	}
	if (pos < len || !n) {
		off[n] = pos;
		sz[n++] = len - pos;
	}
	sg_init_table(sg, n);
	for (i = 0; i < n; i++)
		sg_set_buf(&sg[i], buf + off[i], sz[i]);
}

static void random_pieces(unsigned int *p, unsigned int n, unsigned int len)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		p[i] = get_random_u32_below(len + 1);
}

static const char *drv_name(struct crypto_tfm *tfm)
{
	return crypto_tfm_alg_driver_name(tfm);
}

static void check_driver(struct tctx *t, const char *alg, const char *drv)
{
	static const char *const ours[][2] = {
		{ "aes", "aes-octeon" },
		{ "cbc(aes)", "cbc-aes-octeon" },
		{ "ctr(aes)", "ctr-aes-octeon" },
		{ "gcm(aes)", "gcm-aes-octeon" },
		{ "rfc4106(gcm(aes))", "rfc4106(gcm-aes-octeon)" },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ours); i++) {
		if (strcmp(alg, ours[i][0]))
			continue;
		pr_info("octeon-crypto-aes-test: %s -> %s\n", alg, drv);
		report(t, !strcmp(drv, ours[i][1]), alg, drv,
		       "not the octeon driver");
		return;
	}
}

/* Known answers ------------------------------------------------------- */

static void kat_cipher(struct tctx *t, const struct oct_kat *v,
		       const struct tvec *d)
{
	struct crypto_cipher *tfm = crypto_alloc_cipher(v->alg, 0, 0);
	u8 out[16];

	if (IS_ERR(tfm)) {
		report(t, false, v->alg, v->name, "alloc");
		return;
	}
	check_driver(t, v->alg, drv_name(crypto_cipher_tfm(tfm)));
	if (crypto_cipher_setkey(tfm, d->key, d->klen)) {
		report(t, false, v->alg, v->name, "setkey");
		goto out;
	}
	crypto_cipher_encrypt_one(tfm, out, d->ptext);
	report(t, !memcmp(out, d->ctext, 16), v->alg, v->name, "encrypt");
	crypto_cipher_decrypt_one(tfm, out, d->ctext);
	report(t, !memcmp(out, d->ptext, 16), v->alg, v->name, "decrypt");
out:
	crypto_free_cipher(tfm);
}

static int run_skcipher(struct tctx *t, struct crypto_skcipher *tfm,
			struct scatterlist *src, struct scatterlist *dst,
			unsigned int len, u8 *iv, bool enc)
{
	struct skcipher_request *req;
	int err;

	req = skcipher_request_alloc(tfm, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	skcipher_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP |
				      CRYPTO_TFM_REQ_MAY_BACKLOG,
				      crypto_req_done, &t->wait);
	skcipher_request_set_crypt(req, src, dst, len, iv);
	err = crypto_wait_req(enc ? crypto_skcipher_encrypt(req) :
			      crypto_skcipher_decrypt(req), &t->wait);
	skcipher_request_free(req);
	return err;
}

static void kat_skcipher(struct tctx *t, const struct oct_kat *v,
			 const struct tvec *d)
{
	static const unsigned int pieces[] = { 1, 15, 17, 3 };
	struct crypto_skcipher *tfm = crypto_alloc_skcipher(v->alg, 0, 0);
	bool cbc = !strcmp(v->alg, "cbc(aes)");
	unsigned int cfg, len = d->plen, i;
	u8 iv[16], want_iv[16];

	if (IS_ERR(tfm)) {
		report(t, false, v->alg, v->name, "alloc");
		return;
	}
	check_driver(t, v->alg, drv_name(crypto_skcipher_tfm(tfm)));
	if (crypto_skcipher_setkey(tfm, d->key, d->klen)) {
		report(t, false, v->alg, v->name, "setkey");
		goto out;
	}

	/* The IV a chained next request would need. */
	memcpy(want_iv, d->iv, 16);
	if (cbc)
		memcpy(want_iv, d->ctext + len - 16, 16);
	else
		for (i = 0; i < DIV_ROUND_UP(len, 16); i++)
			crypto_inc(want_iv, 16);

	for (cfg = 0; cfg < 2; cfg++) {
		bool enc;

		for (enc = true;; enc = false) {
			const u8 *in = enc ? d->ptext : d->ctext;
			const u8 *want = enc ? d->ctext : d->ptext;
			u8 *src = cfg ? t->a + 1 : t->a;
			u8 *dst = cfg ? t->b + 3 : src;
			int err;

			memcpy(src, in, len);
			memcpy(iv, d->iv, 16);
			if (cfg) {
				memset(dst, 0, len);
				split_sg(t->sga, src, len, pieces, 4);
				split_sg(t->sgb, dst, len, pieces + 1, 3);
				err = run_skcipher(t, tfm, t->sga, t->sgb, len,
						   iv, enc);
			} else {
				split_sg(t->sga, src, len, NULL, 0);
				err = run_skcipher(t, tfm, t->sga, t->sga, len,
						   iv, enc);
			}
			report(t, !err && !memcmp(dst, want, len), v->alg,
			       v->name, cfg ? (enc ? "encrypt, split sg" :
					       "decrypt, split sg") :
				       (enc ? "encrypt" : "decrypt"));
			report(t, !err && !memcmp(iv, want_iv, 16), v->alg,
			       v->name, "output IV");
			if (!enc)
				break;
		}
	}
out:
	crypto_free_skcipher(tfm);
}

static int run_aead(struct tctx *t, struct crypto_aead *tfm,
		    struct scatterlist *src, struct scatterlist *dst,
		    unsigned int alen, unsigned int len, u8 *iv, bool enc)
{
	struct aead_request *req;
	int err;

	req = aead_request_alloc(tfm, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP |
				  CRYPTO_TFM_REQ_MAY_BACKLOG,
				  crypto_req_done, &t->wait);
	aead_request_set_crypt(req, src, dst, len, iv);
	aead_request_set_ad(req, alen);
	err = crypto_wait_req(enc ? crypto_aead_encrypt(req) :
			      crypto_aead_decrypt(req), &t->wait);
	aead_request_free(req);
	return err;
}

static void kat_aead(struct tctx *t, const struct oct_kat *v,
		     const struct tvec *d)
{
	static const unsigned int pieces[] = { 3, 13, 9, 31 };
	struct crypto_aead *tfm = crypto_alloc_aead(v->alg, 0, 0);
	unsigned int alen = d->alen, cfg;
	u8 iv[16];
	int err;

	if (IS_ERR(tfm)) {
		report(t, false, v->alg, v->name, "alloc");
		return;
	}
	check_driver(t, v->alg, drv_name(crypto_aead_tfm(tfm)));
	if (crypto_aead_setkey(tfm, d->key, d->klen) ||
	    crypto_aead_setauthsize(tfm, v->authsize) ||
	    crypto_aead_ivsize(tfm) != d->ivlen ||
	    d->clen != d->plen + v->authsize) {
		report(t, false, v->alg, v->name, "setup");
		goto out;
	}

	for (cfg = 0; cfg < 2; cfg++) {
		bool enc;

		for (enc = true;; enc = false) {
			unsigned int inlen = enc ? d->plen : d->clen;
			unsigned int outlen = enc ? d->clen : d->plen;
			const u8 *want = enc ? d->ctext : d->ptext;
			u8 *src = cfg ? t->a + 1 : t->a;
			u8 *dst = cfg ? t->b + 5 : src;
			unsigned int total = alen + d->clen;

			memcpy(src, d->assoc, alen);
			memcpy(src + alen, enc ? d->ptext : d->ctext, inlen);
			memcpy(iv, d->iv, d->ivlen);
			if (cfg) {
				memcpy(dst, d->assoc, alen);
				memset(dst + alen, 0, d->clen);
				split_sg(t->sga, src, total, pieces, 4);
				split_sg(t->sgb, dst, total, pieces + 2, 2);
				err = run_aead(t, tfm, t->sga, t->sgb, alen,
					       inlen, iv, enc);
			} else {
				split_sg(t->sga, src, total, NULL, 0);
				err = run_aead(t, tfm, t->sga, t->sga, alen,
					       inlen, iv, enc);
			}
			report(t, !err && !memcmp(dst + alen, want, outlen),
			       v->alg, v->name,
			       cfg ? (enc ? "encrypt, split sg" :
				      "decrypt, split sg") :
				     (enc ? "encrypt" : "decrypt"));
			if (!enc)
				break;
		}
	}

	/* A corrupted tag must be refused. */
	memcpy(t->a, d->assoc, alen);
	memcpy(t->a + alen, d->ctext, d->clen);
	t->a[alen + d->clen - 1] ^= 0x01;
	memcpy(iv, d->iv, d->ivlen);
	split_sg(t->sga, t->a, alen + d->clen, NULL, 0);
	err = run_aead(t, tfm, t->sga, t->sga, alen, d->clen, iv, false);
	report(t, err == -EBADMSG, v->alg, v->name, "bad tag accepted");
out:
	crypto_free_aead(tfm);
}

/* Random cases against the generic drivers ----------------------------- */

static const char *const ref_names[] = {
	[K_CBC]		= "cbc(aes-generic)",
	[K_CTR]		= "ctr(aes-generic)",
	[K_GCM]		= "gcm_base(ctr(aes-generic),ghash-generic)",
	[K_RFC4106]	= "rfc4106(gcm_base(ctr(aes-generic),ghash-generic))",
};

static const char *const alg_names[] = {
	[K_CBC]		= "cbc(aes)",
	[K_CTR]		= "ctr(aes)",
	[K_GCM]		= "gcm(aes)",
	[K_RFC4106]	= "rfc4106(gcm(aes))",
};

static void fuzz(struct tctx *t, enum kind k)
{
	static const unsigned int gcm_tags[] = { 4, 8, 12, 13, 14, 15, 16 };
	static const unsigned int esp_tags[] = { 8, 12, 16 };
	bool aead = k == K_GCM || k == K_RFC4106;
	const char *alg = alg_names[k];
	struct crypto_skcipher *s = NULL, *sref = NULL;
	struct crypto_aead *a = NULL, *aref = NULL;
	unsigned int it, bad = 0;
	char name[80];

	if (aead) {
		a = crypto_alloc_aead(alg, 0, 0);
		aref = crypto_alloc_aead(ref_names[k], 0, 0);
		if (IS_ERR(a) || IS_ERR(aref))
			goto skip;
	} else {
		s = crypto_alloc_skcipher(alg, 0, 0);
		sref = crypto_alloc_skcipher(ref_names[k], 0, 0);
		if (IS_ERR(s) || IS_ERR(sref))
			goto skip;
	}

	for (it = 0; it < fuzz_iters; it++) {
		unsigned int klen = 16 + 8 * get_random_u32_below(3);
		unsigned int len = get_random_u32_below(4097);
		unsigned int alen = 0, tag = 0, ivlen = 16, total, pa[4], pb[4];
		unsigned int oa = get_random_u32_below(8);
		unsigned int ob = get_random_u32_below(8);
		u8 key[36], iv[16], iv2[16];
		int err, err2;

		if (k == K_CBC)
			len &= ~15u;
		if (k == K_GCM) {
			alen = get_random_u32_below(65);
			tag = gcm_tags[get_random_u32_below(ARRAY_SIZE(gcm_tags))];
			ivlen = 12;
		} else if (k == K_RFC4106) {
			klen += 4;
			alen = get_random_u32_below(2) ? 16 : 20;
			tag = esp_tags[get_random_u32_below(ARRAY_SIZE(esp_tags))];
			ivlen = 8;
		}
		total = alen + len + tag;
		get_random_bytes(key, klen);
		get_random_bytes(iv, ivlen);
		if (!get_random_u32_below(4))
			memset(iv + 4, 0xff, ivlen - 4); /* counter carries */
		get_random_bytes(t->c, total);
		memcpy(t->a + oa, t->c, total);
		random_pieces(pa, 4, total);
		random_pieces(pb, 4, total);
		snprintf(name, sizeof(name), "klen %u len %u alen %u tag %u",
			 klen, len, alen, tag);

		/* Reference: in place, one entry. */
		split_sg(t->sgb, t->c, total, NULL, 0);
		memcpy(iv2, iv, ivlen);
		if (aead) {
			err = crypto_aead_setkey(a, key, klen) ?:
			      crypto_aead_setauthsize(a, tag) ?:
			      crypto_aead_setkey(aref, key, klen) ?:
			      crypto_aead_setauthsize(aref, tag);
			if (!err)
				err = run_aead(t, aref, t->sgb, t->sgb, alen,
					       len, iv2, true);
		} else {
			err = crypto_skcipher_setkey(s, key, klen) ?:
			      crypto_skcipher_setkey(sref, key, klen);
			if (!err)
				err = run_skcipher(t, sref, t->sgb, t->sgb,
						   len, iv2, true);
		}
		if (err) {
			report(t, false, alg, name, "reference failed");
			bad++;
			continue;
		}

		/* Ours: out of place, misaligned, split. */
		split_sg(t->sga, t->a + oa, total, pa, 4);
		split_sg(t->sgb, t->b + ob, total, pb, 4);
		memcpy(t->b + ob, t->a + oa, alen);
		memcpy(iv2, iv, ivlen);
		if (aead)
			err2 = run_aead(t, a, t->sga, t->sgb, alen, len, iv2,
					true);
		else
			err2 = run_skcipher(t, s, t->sga, t->sgb, len, iv2,
					    true);
		if (err2 || memcmp(t->b + ob + alen, t->c + alen, len + tag)) {
			report(t, false, alg, name, "encrypt differs");
			bad++;
			continue;
		}

		/* And back, in place on the reference output. */
		split_sg(t->sga, t->c, total, pb, 4);
		memcpy(iv2, iv, ivlen);
		if (aead)
			err2 = run_aead(t, a, t->sga, t->sga, alen, len + tag,
					iv2, false);
		else
			err2 = run_skcipher(t, s, t->sga, t->sga, len, iv2,
					    false);
		if (err2 || memcmp(t->c + alen, t->a + oa + alen, len)) {
			report(t, false, alg, name, "decrypt differs");
			bad++;
			continue;
		}
		t->passed++;
	}
	pr_info("octeon-crypto-aes-test: %s: %u/%u random cases match %s\n",
		alg, fuzz_iters - bad, fuzz_iters, ref_names[k]);
	goto out;
skip:
	pr_info("octeon-crypto-aes-test: %s: no %s, random cases skipped\n",
		alg, ref_names[k]);
out:
	if (!IS_ERR_OR_NULL(a))
		crypto_free_aead(a);
	if (!IS_ERR_OR_NULL(aref))
		crypto_free_aead(aref);
	if (!IS_ERR_OR_NULL(s))
		crypto_free_skcipher(s);
	if (!IS_ERR_OR_NULL(sref))
		crypto_free_skcipher(sref);
}

/* Throughput ----------------------------------------------------------- */

static u64 bench_one(struct tctx *t, const char *name, enum kind k,
		     unsigned int len)
{
	bool aead = k == K_GCM || k == K_RFC4106;
	unsigned int iters = 4 * 1024 * 1024 / len, i, alen = 0, tag = 0;
	u8 key[36] = { 0 }, iv[16] = { 0 };
	struct crypto_skcipher *s = NULL;
	struct crypto_aead *a = NULL;
	u64 t0, ns, mbps = 0;
	int err = 0;

	if (aead) {
		a = crypto_alloc_aead(name, 0, 0);
		if (IS_ERR(a))
			return 0;
		alen = k == K_RFC4106 ? 16 : 8;
		tag = 16;
		err = crypto_aead_setkey(a, key, k == K_RFC4106 ? 20 : 16);
	} else {
		s = crypto_alloc_skcipher(name, 0, 0);
		if (IS_ERR(s))
			return 0;
		err = crypto_skcipher_setkey(s, key, 16);
	}
	split_sg(t->sga, t->a, alen + len + tag, NULL, 0);
	t0 = ktime_get_ns();
	for (i = 0; i < iters && !err; i++) {
		if (aead)
			err = run_aead(t, a, t->sga, t->sga, alen, len, iv,
				       true);
		else
			err = run_skcipher(t, s, t->sga, t->sga, len, iv,
					   true);
	}
	ns = ktime_get_ns() - t0;
	if (!err && ns)
		mbps = div64_u64((u64)iters * len * 1000, ns);
	if (a)
		crypto_free_aead(a);
	if (s)
		crypto_free_skcipher(s);
	return mbps;
}

static void bench_all(struct tctx *t)
{
	static const unsigned int lens[] = { 64, 1408, 16384 };
	enum kind k;
	unsigned int i;

	for (k = K_CBC; k <= K_RFC4106; k++)
		for (i = 0; i < ARRAY_SIZE(lens); i++)
			pr_info("octeon-crypto-aes-test: bench %s %u bytes, AES-128: %llu MB/s, generic %llu MB/s\n",
				alg_names[k], lens[i],
				bench_one(t, alg_names[k], k, lens[i]),
				bench_one(t, ref_names[k], k, lens[i]));
}

/* ---------------------------------------------------------------------- */

static int __init oct_aes_test_init(void)
{
	struct tctx *t;
	struct tvec *d;
	unsigned int i;
	int ret;

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	d = kmalloc(sizeof(*d), GFP_KERNEL);
	if (t) {
		t->a = kmalloc(TBUF_SIZE, GFP_KERNEL);
		t->b = kmalloc(TBUF_SIZE, GFP_KERNEL);
		t->c = kmalloc(TBUF_SIZE, GFP_KERNEL);
	}
	if (!t || !d || !t->a || !t->b || !t->c) {
		ret = -ENOMEM;
		goto out;
	}
	crypto_init_wait(&t->wait);

	for (i = 0; i < ARRAY_SIZE(oct_kats); i++) {
		const struct oct_kat *v = &oct_kats[i];

		if (decode(v, d)) {
			report(t, false, v->alg, v->name, "bad vector");
			continue;
		}
		if (!strcmp(v->alg, "aes"))
			kat_cipher(t, v, d);
		else if (v->authsize)
			kat_aead(t, v, d);
		else
			kat_skcipher(t, v, d);
	}

	if (fuzz_iters) {
		enum kind k;

		for (k = K_CBC; k <= K_RFC4106; k++)
			fuzz(t, k);
	}
	if (bench)
		bench_all(t);

	pr_info("octeon-crypto-aes-test: %u passed, %u failed\n",
		t->passed, t->failed);
	ret = t->failed ? -EINVAL : 0;
out:
	if (t) {
		kfree(t->a);
		kfree(t->b);
		kfree(t->c);
	}
	kfree(t);
	kfree(d);
	return ret;
}

static void __exit oct_aes_test_exit(void)
{
}

module_init(oct_aes_test_init);
module_exit(oct_aes_test_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Known-answer and differential tests for octeon-crypto-aes");
MODULE_IMPORT_NS(CRYPTO_INTERNAL);
