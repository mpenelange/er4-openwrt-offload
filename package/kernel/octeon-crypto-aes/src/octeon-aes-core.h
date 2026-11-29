/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Block-level AES-CBC/CTR/GCM on the OCTEON COP2 AES and GFM units.
 *
 * Everything here works on linear buffers and assumes the caller holds COP2
 * (octeon_crypto_enable()) and has loaded the key (and, for GHASH, the GFM
 * state). The crypto API glue in octeon-crypto-aes.c does that per
 * scatterlist chunk. Keeping these routines free of kernel APIs lets
 * test/cop2-emu.c run them in userspace against a software model of the
 * units, since QEMU doesn't emulate COP2.
 *
 * Data goes to the units as 64-bit big-endian words of the byte string
 * (see octeon-aes-cop2.h); get_unaligned_be64() is a plain load on this
 * big-endian CPU (an ldl/ldr pair when unaligned), so buffers need no
 * alignment.
 */
#ifndef OCTEON_AES_CORE_H
#define OCTEON_AES_CORE_H

#ifndef OCT_AES_EMU
#include <linux/string.h>
#include <linux/types.h>
#include <linux/unaligned.h>
#include "octeon-aes-cop2.h"
#endif

#define OCT_AES_BLOCK	16

/* GCM's reduction polynomial in the GFM unit's encoding (SDK, wolfSSL). */
#define OCT_GFM_POLY_GCM	0xe100

struct oct_aes_key {
	u64 k[4];		/* big-endian key words, zero padded */
	unsigned int len;	/* key bytes: 16, 24 or 32 */
};

static inline void oct_aes_key_set(struct oct_aes_key *key, const u8 *in,
				   unsigned int len)
{
	unsigned int i;

	memset(key, 0, sizeof(*key));
	for (i = 0; i < len / 8; i++)
		key->k[i] = get_unaligned_be64(in + 8 * i);
	key->len = len;
}

/*
 * The unit keeps the raw key and expands it itself, for both directions,
 * so there is no decryption key schedule to keep.
 */
static inline void oct_aes_load_key(const struct oct_aes_key *key)
{
	oct_mt_aes_key(key->k[0], 0);
	oct_mt_aes_key(key->k[1], 1);
	oct_mt_aes_key(key->k[2], 2);
	oct_mt_aes_key(key->k[3], 3);
	oct_mt_aes_keylen(key->len / 8 - 1);
}

static inline void oct_aes_encrypt_block(u8 *dst, const u8 *src)
{
	u64 r0, r1;

	oct_mt_aes_enc0(get_unaligned_be64(src));
	oct_mt_aes_enc1(get_unaligned_be64(src + 8));
	r0 = oct_mf_aes_result(0);
	r1 = oct_mf_aes_result(1);
	put_unaligned_be64(r0, dst);
	put_unaligned_be64(r1, dst + 8);
}

static inline void oct_aes_decrypt_block(u8 *dst, const u8 *src)
{
	u64 r0, r1;

	oct_mt_aes_dec0(get_unaligned_be64(src));
	oct_mt_aes_dec1(get_unaligned_be64(src + 8));
	r0 = oct_mf_aes_result(0);
	r1 = oct_mf_aes_result(1);
	put_unaligned_be64(r0, dst);
	put_unaligned_be64(r1, dst + 8);
}

/*
 * CBC: the unit chains through its IV register by itself (the IV becomes
 * the last ciphertext block), so the IV is loaded once per call. The new IV
 * is tracked in software rather than read back, as it is simply the last
 * ciphertext block. dst may equal src.
 */
static inline void oct_aes_cbc_encrypt(u8 *dst, const u8 *src,
				       unsigned int nblocks, u8 *iv)
{
	u64 r0 = get_unaligned_be64(iv);
	u64 r1 = get_unaligned_be64(iv + 8);

	oct_mt_aes_iv(r0, 0);
	oct_mt_aes_iv(r1, 1);
	while (nblocks--) {
		oct_mt_aes_enc_cbc0(get_unaligned_be64(src));
		oct_mt_aes_enc_cbc1(get_unaligned_be64(src + 8));
		r0 = oct_mf_aes_result(0);
		r1 = oct_mf_aes_result(1);
		put_unaligned_be64(r0, dst);
		put_unaligned_be64(r1, dst + 8);
		src += OCT_AES_BLOCK;
		dst += OCT_AES_BLOCK;
	}
	put_unaligned_be64(r0, iv);
	put_unaligned_be64(r1, iv + 8);
}

static inline void oct_aes_cbc_decrypt(u8 *dst, const u8 *src,
				       unsigned int nblocks, u8 *iv)
{
	u64 c0 = get_unaligned_be64(iv);
	u64 c1 = get_unaligned_be64(iv + 8);
	u64 r0, r1;

	oct_mt_aes_iv(c0, 0);
	oct_mt_aes_iv(c1, 1);
	while (nblocks--) {
		/* Read the whole block first: dst may overwrite it. */
		c0 = get_unaligned_be64(src);
		c1 = get_unaligned_be64(src + 8);
		oct_mt_aes_dec_cbc0(c0);
		oct_mt_aes_dec_cbc1(c1);
		r0 = oct_mf_aes_result(0);
		r1 = oct_mf_aes_result(1);
		put_unaligned_be64(r0, dst);
		put_unaligned_be64(r1, dst + 8);
		src += OCT_AES_BLOCK;
		dst += OCT_AES_BLOCK;
	}
	put_unaligned_be64(c0, iv);
	put_unaligned_be64(c1, iv + 8);
}

/*
 * CTR with the full 128-bit big-endian counter that ctr(aes) specifies.
 * A trailing partial block is allowed (last call of a request only); the
 * counter is advanced past it, as crypto/ctr.c does.
 */
static inline void oct_aes_ctr(u8 *dst, const u8 *src, unsigned int nbytes,
			       u8 *ctr)
{
	u64 c0 = get_unaligned_be64(ctr);
	u64 c1 = get_unaligned_be64(ctr + 8);
	u64 k0, k1;

	while (nbytes >= OCT_AES_BLOCK) {
		oct_mt_aes_enc0(c0);
		oct_mt_aes_enc1(c1);
		if (++c1 == 0)
			c0++;
		k0 = oct_mf_aes_result(0);
		k1 = oct_mf_aes_result(1);
		put_unaligned_be64(get_unaligned_be64(src) ^ k0, dst);
		put_unaligned_be64(get_unaligned_be64(src + 8) ^ k1, dst + 8);
		src += OCT_AES_BLOCK;
		dst += OCT_AES_BLOCK;
		nbytes -= OCT_AES_BLOCK;
	}
	if (nbytes) {
		u8 ks[OCT_AES_BLOCK];
		unsigned int i;

		oct_mt_aes_enc0(c0);
		oct_mt_aes_enc1(c1);
		if (++c1 == 0)
			c0++;
		put_unaligned_be64(oct_mf_aes_result(0), ks);
		put_unaligned_be64(oct_mf_aes_result(1), ks + 8);
		for (i = 0; i < nbytes; i++)
			dst[i] = src[i] ^ ks[i];
		memset(ks, 0, sizeof(ks));
	}
	put_unaligned_be64(c0, ctr);
	put_unaligned_be64(c1, ctr + 8);
}

/* GCM ------------------------------------------------------------------ */

/* H = E_K(0^128); the key must be loaded. */
static inline void oct_gcm_compute_h(u64 h[2])
{
	oct_mt_aes_enc0(0);
	oct_mt_aes_enc1(0);
	h[0] = oct_mf_aes_result(0);
	h[1] = oct_mf_aes_result(1);
}

/*
 * The GHASH accumulator Y lives in the GFM result register while COP2 is
 * held, and in memory in between, because another COP2 user may run while
 * we don't hold it.
 */
static inline void oct_gfm_load(const u64 h[2], const u64 y[2])
{
	oct_mt_gfm_poly(OCT_GFM_POLY_GCM);
	oct_mt_gfm_mul(h[0], 0);
	oct_mt_gfm_mul(h[1], 1);
	oct_mt_gfm_resinp(y[0], 0);
	oct_mt_gfm_resinp(y[1], 1);
}

static inline void oct_gfm_save(u64 y[2])
{
	y[0] = oct_mf_gfm_resinp(0);
	y[1] = oct_mf_gfm_resinp(1);
}

/* Y = (Y ^ X) * H, the GHASH step, in two writes. */
static inline void oct_gfm_block(u64 x0, u64 x1)
{
	oct_mt_gfm_xor0(x0);
	oct_mt_gfm_xormul1(x1);
}

/* GHASH over a byte stream fed in arbitrary pieces (the AAD). */
struct oct_ghash_buf {
	u8 buf[OCT_AES_BLOCK];
	unsigned int pos;
};

static inline void oct_ghash_update(struct oct_ghash_buf *b, const u8 *p,
				    unsigned int n)
{
	if (b->pos) {
		unsigned int take = OCT_AES_BLOCK - b->pos;

		if (take > n)
			take = n;
		memcpy(b->buf + b->pos, p, take);
		b->pos += take;
		p += take;
		n -= take;
		if (b->pos < OCT_AES_BLOCK)
			return;
		oct_gfm_block(get_unaligned_be64(b->buf),
			      get_unaligned_be64(b->buf + 8));
		b->pos = 0;
	}
	while (n >= OCT_AES_BLOCK) {
		oct_gfm_block(get_unaligned_be64(p), get_unaligned_be64(p + 8));
		p += OCT_AES_BLOCK;
		n -= OCT_AES_BLOCK;
	}
	if (n) {
		memcpy(b->buf, p, n);
		b->pos = n;
	}
}

/* Zero-pad and hash a partial last block, as GHASH specifies. */
static inline void oct_ghash_flush(struct oct_ghash_buf *b)
{
	if (!b->pos)
		return;
	memset(b->buf + b->pos, 0, OCT_AES_BLOCK - b->pos);
	oct_gfm_block(get_unaligned_be64(b->buf),
		      get_unaligned_be64(b->buf + 8));
	b->pos = 0;
}

/* GCM's inc32: only the low 32 bits of the counter block count. */
static inline u64 oct_gcm_inc32(u64 c1)
{
	return (c1 & ~(u64)0xffffffff) | (u32)(c1 + 1);
}

/*
 * GCTR plus GHASH of the ciphertext, interleaved so the AES and GFM units
 * work in parallel. nbytes is a multiple of 16 except in the last call of a
 * request. Key and GFM state must be loaded; cb is the counter block.
 */
static inline void oct_gcm_crypt(u8 *dst, const u8 *src, unsigned int nbytes,
				 u64 cb[2], int enc)
{
	u64 c0 = cb[0], c1 = cb[1];
	u64 i0, i1, o0, o1;

	while (nbytes >= OCT_AES_BLOCK) {
		oct_mt_aes_enc0(c0);
		oct_mt_aes_enc1(c1);
		c1 = oct_gcm_inc32(c1);
		i0 = get_unaligned_be64(src);
		i1 = get_unaligned_be64(src + 8);
		if (!enc)
			oct_gfm_block(i0, i1);
		o0 = i0 ^ oct_mf_aes_result(0);
		o1 = i1 ^ oct_mf_aes_result(1);
		if (enc)
			oct_gfm_block(o0, o1);
		put_unaligned_be64(o0, dst);
		put_unaligned_be64(o1, dst + 8);
		src += OCT_AES_BLOCK;
		dst += OCT_AES_BLOCK;
		nbytes -= OCT_AES_BLOCK;
	}
	if (nbytes) {
		u8 buf[OCT_AES_BLOCK];

		/* GHASH sees the ciphertext zero-padded to a block. */
		memset(buf, 0, sizeof(buf));
		memcpy(buf, src, nbytes);
		oct_mt_aes_enc0(c0);
		oct_mt_aes_enc1(c1);
		c1 = oct_gcm_inc32(c1);
		i0 = get_unaligned_be64(buf);
		i1 = get_unaligned_be64(buf + 8);
		if (!enc)
			oct_gfm_block(i0, i1);
		o0 = i0 ^ oct_mf_aes_result(0);
		o1 = i1 ^ oct_mf_aes_result(1);
		put_unaligned_be64(o0, buf);
		put_unaligned_be64(o1, buf + 8);
		memset(buf + nbytes, 0, OCT_AES_BLOCK - nbytes);
		if (enc)
			oct_gfm_block(get_unaligned_be64(buf),
				      get_unaligned_be64(buf + 8));
		memcpy(dst, buf, nbytes);
		memset(buf, 0, sizeof(buf));
	}
	cb[1] = c1;
}

/*
 * Tag = E_K(J0) ^ GHASH(... || len(A) || len(C)), lengths in bits. Key and
 * GFM state must be loaded.
 */
static inline void oct_gcm_tag(u8 *tag, const u64 j0[2], u64 assoclen,
			       u64 cryptlen)
{
	u64 e0, e1;

	oct_mt_aes_enc0(j0[0]);
	oct_mt_aes_enc1(j0[1]);
	oct_gfm_block(assoclen * 8, cryptlen * 8);
	e0 = oct_mf_aes_result(0);
	e1 = oct_mf_aes_result(1);
	put_unaligned_be64(e0 ^ oct_mf_gfm_resinp(0), tag);
	put_unaligned_be64(e1 ^ oct_mf_gfm_resinp(1), tag + 8);
}

#endif /* OCTEON_AES_CORE_H */
