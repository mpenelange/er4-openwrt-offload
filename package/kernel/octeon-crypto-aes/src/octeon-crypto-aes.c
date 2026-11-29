// SPDX-License-Identifier: GPL-2.0-only
/*
 * AES, CBC, CTR and GCM on the OCTEON COP2 AES and GFM units.
 *
 * Registers, above the generic C implementations:
 *   aes		aes-octeon		(single block cipher)
 *   cbc(aes)	cbc-aes-octeon		(skcipher)
 *   ctr(aes)	ctr-aes-octeon		(skcipher)
 *   gcm(aes)	gcm-aes-octeon		(AEAD, AES + GHASH on the GFM unit)
 * rfc4106(gcm(aes)) for ESP comes from the kernel's rfc4106 template
 * (crypto/gcm.c) instantiated over gcm-aes-octeon, and
 * authenc(hmac(sha*),cbc(aes)) from the authenc template over
 * cbc-aes-octeon plus the octeon-sha1/sha256 shashes; see files/README.
 *
 * Built out of tree against the stock OpenWrt kernel: it only uses
 * octeon_crypto_enable()/octeon_crypto_disable(), exported by the always
 * built-in arch/mips/cavium-octeon/crypto/octeon-crypto.c, so the kernel
 * config and vermagic stay those of the official build.
 *
 * COP2 is taken per scatterlist chunk, never across skcipher_walk_done()
 * (which may sleep) or anything else that may sleep. Because another task
 * or a softirq may use the units while we don't hold them, every chunk
 * reloads the key and the GHASH state from memory.
 */

#include <crypto/aes.h>
#include <crypto/algapi.h>
#include <crypto/gcm.h>
#include <crypto/internal/aead.h>
#include <crypto/internal/skcipher.h>
#include <crypto/scatterwalk.h>
#include <linux/module.h>
#include <linux/sched.h>
#include <asm/octeon/octeon.h>

#include "octeon-aes-core.h"

/*
 * From arch/mips/cavium-octeon/crypto/octeon-crypto.h, which isn't under
 * include/. Same priority as the kernel's octeon-md5/sha drivers.
 */
#define OCTEON_CR_OPCODE_PRIORITY 300

extern unsigned long octeon_crypto_enable(struct octeon_cop2_state *state);
extern void octeon_crypto_disable(struct octeon_cop2_state *state,
				  unsigned long flags);

struct oct_gcm_ctx {
	struct oct_aes_key key;
	u64 h[2];
};

static int oct_aes_setkey_raw(struct oct_aes_key *key, const u8 *in,
			      unsigned int len)
{
	int err = aes_check_keylen(len);

	if (err)
		return err;
	oct_aes_key_set(key, in, len);
	return 0;
}

/* aes: single block --------------------------------------------------- */

static int oct_aes_cipher_setkey(struct crypto_tfm *tfm, const u8 *in,
				 unsigned int len)
{
	return oct_aes_setkey_raw(crypto_tfm_ctx(tfm), in, len);
}

/*
 * One COP2 enable per block is costly next to the block itself, but still
 * well under a table-driven aes-generic block, and it keeps the cbcmac,
 * cmac/xcbc and ecb templates on the hardware too.
 */
static void oct_aes_cipher_encrypt(struct crypto_tfm *tfm, u8 *dst,
				   const u8 *src)
{
	struct octeon_cop2_state state;
	unsigned long flags;

	flags = octeon_crypto_enable(&state);
	oct_aes_load_key(crypto_tfm_ctx(tfm));
	oct_aes_encrypt_block(dst, src);
	octeon_crypto_disable(&state, flags);
}

static void oct_aes_cipher_decrypt(struct crypto_tfm *tfm, u8 *dst,
				   const u8 *src)
{
	struct octeon_cop2_state state;
	unsigned long flags;

	flags = octeon_crypto_enable(&state);
	oct_aes_load_key(crypto_tfm_ctx(tfm));
	oct_aes_decrypt_block(dst, src);
	octeon_crypto_disable(&state, flags);
}

static struct crypto_alg oct_aes_cipher_alg = {
	.cra_name		= "aes",
	.cra_driver_name	= "aes-octeon",
	.cra_priority		= OCTEON_CR_OPCODE_PRIORITY,
	.cra_flags		= CRYPTO_ALG_TYPE_CIPHER,
	.cra_blocksize		= AES_BLOCK_SIZE,
	.cra_ctxsize		= sizeof(struct oct_aes_key),
	.cra_module		= THIS_MODULE,
	.cra_u			= {
		.cipher = {
			.cia_min_keysize	= AES_MIN_KEY_SIZE,
			.cia_max_keysize	= AES_MAX_KEY_SIZE,
			.cia_setkey		= oct_aes_cipher_setkey,
			.cia_encrypt		= oct_aes_cipher_encrypt,
			.cia_decrypt		= oct_aes_cipher_decrypt,
		},
	},
};

/* cbc(aes), ctr(aes) -------------------------------------------------- */

static int oct_aes_skcipher_setkey(struct crypto_skcipher *tfm, const u8 *in,
				   unsigned int len)
{
	return oct_aes_setkey_raw(crypto_skcipher_ctx(tfm), in, len);
}

static int oct_aes_cbc_crypt(struct skcipher_request *req, bool enc)
{
	struct oct_aes_key *key = crypto_skcipher_ctx(crypto_skcipher_reqtfm(req));
	struct octeon_cop2_state state;
	struct skcipher_walk walk;
	unsigned long flags;
	unsigned int n;
	int err;

	if (req->cryptlen % AES_BLOCK_SIZE)
		return -EINVAL;

	err = skcipher_walk_virt(&walk, req, false);
	while ((n = walk.nbytes / AES_BLOCK_SIZE)) {
		flags = octeon_crypto_enable(&state);
		oct_aes_load_key(key);
		if (enc)
			oct_aes_cbc_encrypt(walk.dst.virt.addr,
					    walk.src.virt.addr, n, walk.iv);
		else
			oct_aes_cbc_decrypt(walk.dst.virt.addr,
					    walk.src.virt.addr, n, walk.iv);
		octeon_crypto_disable(&state, flags);
		err = skcipher_walk_done(&walk, walk.nbytes % AES_BLOCK_SIZE);
	}
	return err;
}

static int oct_aes_cbc_encrypt_req(struct skcipher_request *req)
{
	return oct_aes_cbc_crypt(req, true);
}

static int oct_aes_cbc_decrypt_req(struct skcipher_request *req)
{
	return oct_aes_cbc_crypt(req, false);
}

static int oct_aes_ctr_crypt(struct skcipher_request *req)
{
	struct oct_aes_key *key = crypto_skcipher_ctx(crypto_skcipher_reqtfm(req));
	struct octeon_cop2_state state;
	struct skcipher_walk walk;
	unsigned long flags;
	unsigned int n;
	int err;

	err = skcipher_walk_virt(&walk, req, false);
	while ((n = walk.nbytes)) {
		/* Only the last chunk may end in a partial block. */
		if (n < walk.total)
			n = round_down(n, AES_BLOCK_SIZE);
		flags = octeon_crypto_enable(&state);
		oct_aes_load_key(key);
		oct_aes_ctr(walk.dst.virt.addr, walk.src.virt.addr, n, walk.iv);
		octeon_crypto_disable(&state, flags);
		err = skcipher_walk_done(&walk, walk.nbytes - n);
	}
	return err;
}

static struct skcipher_alg oct_aes_skcipher_algs[] = {
	{
		.base.cra_name		= "cbc(aes)",
		.base.cra_driver_name	= "cbc-aes-octeon",
		.base.cra_priority	= OCTEON_CR_OPCODE_PRIORITY,
		.base.cra_blocksize	= AES_BLOCK_SIZE,
		.base.cra_ctxsize	= sizeof(struct oct_aes_key),
		.base.cra_module	= THIS_MODULE,
		.min_keysize		= AES_MIN_KEY_SIZE,
		.max_keysize		= AES_MAX_KEY_SIZE,
		.ivsize			= AES_BLOCK_SIZE,
		.setkey			= oct_aes_skcipher_setkey,
		.encrypt		= oct_aes_cbc_encrypt_req,
		.decrypt		= oct_aes_cbc_decrypt_req,
	}, {
		.base.cra_name		= "ctr(aes)",
		.base.cra_driver_name	= "ctr-aes-octeon",
		.base.cra_priority	= OCTEON_CR_OPCODE_PRIORITY,
		.base.cra_blocksize	= 1,
		.base.cra_ctxsize	= sizeof(struct oct_aes_key),
		.base.cra_module	= THIS_MODULE,
		.min_keysize		= AES_MIN_KEY_SIZE,
		.max_keysize		= AES_MAX_KEY_SIZE,
		.ivsize			= AES_BLOCK_SIZE,
		.chunksize		= AES_BLOCK_SIZE,
		.setkey			= oct_aes_skcipher_setkey,
		.encrypt		= oct_aes_ctr_crypt,
		.decrypt		= oct_aes_ctr_crypt,
	},
};

/* gcm(aes) ------------------------------------------------------------ */

static int oct_gcm_setkey(struct crypto_aead *tfm, const u8 *in,
			  unsigned int len)
{
	struct oct_gcm_ctx *ctx = crypto_aead_ctx(tfm);
	struct octeon_cop2_state state;
	unsigned long flags;
	int err;

	err = oct_aes_setkey_raw(&ctx->key, in, len);
	if (err)
		return err;

	flags = octeon_crypto_enable(&state);
	oct_aes_load_key(&ctx->key);
	oct_gcm_compute_h(ctx->h);
	octeon_crypto_disable(&state, flags);
	return 0;
}

static int oct_gcm_setauthsize(struct crypto_aead *tfm, unsigned int authsize)
{
	return crypto_gcm_check_authsize(authsize);
}

/* GHASH the AAD, one COP2 hold per mapped piece of the scatterlist. */
static void oct_gcm_hash_assoc(struct oct_gcm_ctx *ctx, u64 y[2],
			       struct scatterlist *sg, unsigned int len)
{
	struct octeon_cop2_state state;
	struct oct_ghash_buf b = { .pos = 0 };
	struct scatter_walk walk;
	unsigned long flags;

	scatterwalk_start(&walk, sg);
	while (len) {
		unsigned int n = scatterwalk_clamp(&walk, len);
		u8 *p = scatterwalk_map(&walk);

		len -= n;
		flags = octeon_crypto_enable(&state);
		oct_gfm_load(ctx->h, y);
		oct_ghash_update(&b, p, n);
		if (!len)
			oct_ghash_flush(&b);
		oct_gfm_save(y);
		octeon_crypto_disable(&state, flags);
		scatterwalk_unmap(p);
		scatterwalk_advance(&walk, n);
		scatterwalk_done(&walk, 0, len);
	}
	memzero_explicit(&b, sizeof(b));
}

static int oct_gcm_aead_crypt(struct aead_request *req, bool enc)
{
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	struct oct_gcm_ctx *ctx = crypto_aead_ctx(tfm);
	unsigned int authsize = crypto_aead_authsize(tfm);
	unsigned int cryptlen = req->cryptlen;
	struct octeon_cop2_state state;
	struct skcipher_walk walk;
	u8 tag[AES_BLOCK_SIZE];
	u64 y[2] = { 0, 0 };
	u64 j0[2], cb[2];
	unsigned long flags;
	unsigned int n;
	int err;

	if (!enc) {
		if (cryptlen < authsize)
			return -EINVAL;
		cryptlen -= authsize;
	}

	/* 96-bit IV: J0 = IV || 0^31 || 1, data starts at counter 2. */
	j0[0] = get_unaligned_be64(req->iv);
	j0[1] = (u64)get_unaligned_be32(req->iv + 8) << 32 | 1;
	cb[0] = j0[0];
	cb[1] = oct_gcm_inc32(j0[1]);

	if (req->assoclen)
		oct_gcm_hash_assoc(ctx, y, req->src, req->assoclen);

	if (enc)
		err = skcipher_walk_aead_encrypt(&walk, req, false);
	else
		err = skcipher_walk_aead_decrypt(&walk, req, false);

	while ((n = walk.nbytes)) {
		if (n < walk.total)
			n = round_down(n, AES_BLOCK_SIZE);
		flags = octeon_crypto_enable(&state);
		oct_aes_load_key(&ctx->key);
		oct_gfm_load(ctx->h, y);
		oct_gcm_crypt(walk.dst.virt.addr, walk.src.virt.addr, n, cb,
			      enc);
		oct_gfm_save(y);
		octeon_crypto_disable(&state, flags);
		err = skcipher_walk_done(&walk, walk.nbytes - n);
	}
	if (err)
		return err;

	flags = octeon_crypto_enable(&state);
	oct_aes_load_key(&ctx->key);
	oct_gfm_load(ctx->h, y);
	oct_gcm_tag(tag, j0, req->assoclen, cryptlen);
	octeon_crypto_disable(&state, flags);

	if (enc) {
		scatterwalk_map_and_copy(tag, req->dst,
					 req->assoclen + cryptlen, authsize, 1);
	} else {
		u8 want[AES_BLOCK_SIZE];

		scatterwalk_map_and_copy(want, req->src,
					 req->assoclen + cryptlen, authsize, 0);
		if (crypto_memneq(tag, want, authsize))
			err = -EBADMSG;
		memzero_explicit(want, sizeof(want));
	}
	memzero_explicit(tag, sizeof(tag));
	return err;
}

static int oct_gcm_encrypt(struct aead_request *req)
{
	return oct_gcm_aead_crypt(req, true);
}

static int oct_gcm_decrypt(struct aead_request *req)
{
	return oct_gcm_aead_crypt(req, false);
}

static struct aead_alg oct_gcm_alg = {
	.base.cra_name		= "gcm(aes)",
	.base.cra_driver_name	= "gcm-aes-octeon",
	.base.cra_priority	= OCTEON_CR_OPCODE_PRIORITY,
	.base.cra_blocksize	= 1,
	.base.cra_ctxsize	= sizeof(struct oct_gcm_ctx),
	.base.cra_module	= THIS_MODULE,
	.ivsize			= GCM_AES_IV_SIZE,
	.maxauthsize		= AES_BLOCK_SIZE,
	.chunksize		= AES_BLOCK_SIZE,
	.setkey			= oct_gcm_setkey,
	.setauthsize		= oct_gcm_setauthsize,
	.encrypt		= oct_gcm_encrypt,
	.decrypt		= oct_gcm_decrypt,
};

/* -------------------------------------------------------------------- */

/*
 * GCM needs the GFM unit. The kernel saves its registers on every
 * crypto-capable model past CN38XX pass 1, but this has only been written
 * for (and is meant to be tested on) OCTEON II/III, so older parts get AES,
 * CBC and CTR only.
 */
static bool oct_have_gfm(void)
{
	return OCTEON_IS_OCTEON2() || OCTEON_IS_OCTEON3();
}

static bool oct_gcm_registered;

static int __init oct_aes_mod_init(void)
{
	int err;

	/* Same check as the kernel's octeon-md5/sha drivers (fuse NOCRYPTO). */
	if (!octeon_has_crypto())
		return -ENODEV;

	err = crypto_register_alg(&oct_aes_cipher_alg);
	if (err)
		return err;

	err = crypto_register_skciphers(oct_aes_skcipher_algs,
					ARRAY_SIZE(oct_aes_skcipher_algs));
	if (err)
		goto err_cipher;

	if (oct_have_gfm()) {
		err = crypto_register_aead(&oct_gcm_alg);
		if (err)
			goto err_skcipher;
		oct_gcm_registered = true;
	}
	return 0;

err_skcipher:
	crypto_unregister_skciphers(oct_aes_skcipher_algs,
				    ARRAY_SIZE(oct_aes_skcipher_algs));
err_cipher:
	crypto_unregister_alg(&oct_aes_cipher_alg);
	return err;
}

static void __exit oct_aes_mod_exit(void)
{
	if (oct_gcm_registered)
		crypto_unregister_aead(&oct_gcm_alg);
	crypto_unregister_skciphers(oct_aes_skcipher_algs,
				    ARRAY_SIZE(oct_aes_skcipher_algs));
	crypto_unregister_alg(&oct_aes_cipher_alg);
}

module_init(oct_aes_mod_init);
module_exit(oct_aes_mod_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("AES, AES-CBC/CTR/GCM (OCTEON COP2)");
MODULE_ALIAS_CRYPTO("aes");
MODULE_ALIAS_CRYPTO("aes-octeon");
MODULE_ALIAS_CRYPTO("cbc(aes)");
MODULE_ALIAS_CRYPTO("cbc-aes-octeon");
MODULE_ALIAS_CRYPTO("ctr(aes)");
MODULE_ALIAS_CRYPTO("ctr-aes-octeon");
MODULE_ALIAS_CRYPTO("gcm(aes)");
MODULE_ALIAS_CRYPTO("gcm-aes-octeon");
