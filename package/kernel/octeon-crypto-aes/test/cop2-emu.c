// SPDX-License-Identifier: GPL-2.0-only
/*
 * Off-target check of octeon-aes-core.h, since QEMU doesn't emulate COP2.
 *
 * Runs the block routines against a software model of the AES and GFM
 * units, driven the way octeon-crypto-aes.c drives them (key and GHASH state
 * reloaded per chunk, random chunk and AAD splits, unit registers scrambled
 * between chunks as if another COP2 user ran), and compares with OpenSSL.
 * Also checks every known-answer vector in octeon-crypto-aes-vectors.h
 * against OpenSSL, so the on-target test module carries no typos.
 *
 * The model's semantics are what the SDK macros and their users (FreeBSD
 * cryptocteon, wolfSSL's Octeon port) imply; see octeon-aes-cop2.h. It
 * proves the driver logic, not the hardware: that part needs the target.
 *
 * Build and run (any Linux host or container with OpenSSL headers):
 *   cc -O2 -Wall -Wextra -o cop2-emu cop2-emu.c -lcrypto && ./cop2-emu
 */
#define _GNU_SOURCE
/* The low-level AES_* calls model one block at a time; fine for a test. */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/aes.h>
#include <openssl/evp.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef uint64_t u64;

static u64 get_unaligned_be64(const void *p)
{
	const u8 *b = p;
	u64 v = 0;

	for (int i = 0; i < 8; i++)
		v = v << 8 | b[i];
	return v;
}

static u32 get_unaligned_be32(const void *p)
{
	const u8 *b = p;

	return (u32)b[0] << 24 | (u32)b[1] << 16 | (u32)b[2] << 8 | b[3];
}

static void put_unaligned_be64(u64 v, void *p)
{
	u8 *b = p;

	for (int i = 7; i >= 0; i--, v >>= 8)
		b[i] = (u8)v;
}

/* ---- model of the COP2 AES and GFM units ---- */

static struct {
	u64 key[4], keylen, iv[2], in0, res[2];
	u64 mul[2], poly, y[2];
} U;

static void unit_aes(u64 in0, u64 in1, int dec, u64 out[2])
{
	u8 k[32], b[16];
	AES_KEY ak;
	int bits = (int)(U.keylen + 1) * 64;

	assert(bits == 128 || bits == 192 || bits == 256);
	for (int i = 0; i < 4; i++)
		put_unaligned_be64(U.key[i], k + 8 * i);
	put_unaligned_be64(in0, b);
	put_unaligned_be64(in1, b + 8);
	if (dec) {
		AES_set_decrypt_key(k, bits, &ak);
		AES_decrypt(b, b, &ak);
	} else {
		AES_set_encrypt_key(k, bits, &ak);
		AES_encrypt(b, b, &ak);
	}
	out[0] = get_unaligned_be64(b);
	out[1] = get_unaligned_be64(b + 8);
}

static void emu_enc1(u64 v)
{
	unit_aes(U.in0, v, 0, U.res);
}

static void emu_dec1(u64 v)
{
	unit_aes(U.in0, v, 1, U.res);
}

static void emu_enc_cbc1(u64 v)
{
	unit_aes(U.in0 ^ U.iv[0], v ^ U.iv[1], 0, U.res);
	U.iv[0] = U.res[0];
	U.iv[1] = U.res[1];
}

static void emu_dec_cbc1(u64 v)
{
	u64 r[2];

	unit_aes(U.in0, v, 1, r);
	U.res[0] = r[0] ^ U.iv[0];
	U.res[1] = r[1] ^ U.iv[1];
	U.iv[0] = U.in0;
	U.iv[1] = v;
}

/* GCM multiply, SP 800-38D algorithm 1: bit 0 is the MSB of word 0. */
static void emu_xormul1(u64 v)
{
	u64 x0 = U.y[0], x1 = U.y[1] ^ v;
	u64 v0 = U.mul[0], v1 = U.mul[1];
	u64 z0 = 0, z1 = 0;

	assert(U.poly == 0xe100);
	for (int i = 0; i < 128; i++) {
		u64 bit = i < 64 ? x0 >> (63 - i) & 1 : x1 >> (127 - i) & 1;
		u64 lsb = v1 & 1;

		if (bit) {
			z0 ^= v0;
			z1 ^= v1;
		}
		v1 = v1 >> 1 | v0 << 63;
		v0 >>= 1;
		if (lsb)
			v0 ^= 0xe100000000000000ULL;
	}
	U.y[0] = z0;
	U.y[1] = z1;
}

#define OCT_AES_EMU
#define oct_mt_aes_key(v, i)	(U.key[i] = (v))
#define oct_mt_aes_keylen(v)	(U.keylen = (v))
#define oct_mt_aes_iv(v, i)	(U.iv[i] = (v))
#define oct_mf_aes_iv(i)	(U.iv[i])
#define oct_mf_aes_result(i)	(U.res[i])
#define oct_mt_aes_enc_cbc0(v)	(U.in0 = (v))
#define oct_mt_aes_enc_cbc1(v)	emu_enc_cbc1(v)
#define oct_mt_aes_enc0(v)	(U.in0 = (v))
#define oct_mt_aes_enc1(v)	emu_enc1(v)
#define oct_mt_aes_dec_cbc0(v)	(U.in0 = (v))
#define oct_mt_aes_dec_cbc1(v)	emu_dec_cbc1(v)
#define oct_mt_aes_dec0(v)	(U.in0 = (v))
#define oct_mt_aes_dec1(v)	emu_dec1(v)
#define oct_mt_gfm_mul(v, i)	(U.mul[i] = (v))
#define oct_mt_gfm_poly(v)	(U.poly = (v))
#define oct_mt_gfm_resinp(v, i)	(U.y[i] = (v))
#define oct_mf_gfm_resinp(i)	(U.y[i])
#define oct_mt_gfm_xor0(v)	(U.y[0] ^= (v))
#define oct_mt_gfm_xormul1(v)	emu_xormul1(v)

#include "../src/octeon-aes-core.h"

#include "../src/octeon-crypto-aes-vectors.h"

/* "Another COP2 user ran": nothing may survive between holds. */
static void scramble(void)
{
	u8 *p = (u8 *)&U;

	for (size_t i = 0; i < sizeof(U); i++)
		p[i] = (u8)rand();
}

static unsigned int rnd(unsigned int n)
{
	return n ? (unsigned int)rand() % n : 0;
}

/* Chunk sizes like skcipher_walk's: multiples of 16 except the last. */
static unsigned int next_chunk(unsigned int left)
{
	unsigned int n = (rnd(6) + 1) * 16;

	if (rnd(4) == 0 || n >= left)
		return left;
	return n;
}

/* ---- driver flows, as in octeon-crypto-aes.c ---- */

static void drv_cbc(const u8 *k, unsigned int klen, u8 *iv, u8 *buf,
		    unsigned int len, int enc)
{
	struct oct_aes_key key;

	oct_aes_key_set(&key, k, klen);
	while (len) {
		unsigned int n = next_chunk(len);

		scramble();
		oct_aes_load_key(&key);
		if (enc)
			oct_aes_cbc_encrypt(buf, buf, n / 16, iv);
		else
			oct_aes_cbc_decrypt(buf, buf, n / 16, iv);
		buf += n;
		len -= n;
	}
}

static void drv_ctr(const u8 *k, unsigned int klen, u8 *iv, u8 *buf,
		    unsigned int len)
{
	struct oct_aes_key key;

	oct_aes_key_set(&key, k, klen);
	while (len) {
		unsigned int n = next_chunk(len);

		scramble();
		oct_aes_load_key(&key);
		oct_aes_ctr(buf, buf, n, iv);
		buf += n;
		len -= n;
	}
}

static void drv_ecb(const u8 *k, unsigned int klen, u8 *buf, int enc)
{
	struct oct_aes_key key;

	oct_aes_key_set(&key, k, klen);
	scramble();
	oct_aes_load_key(&key);
	if (enc)
		oct_aes_encrypt_block(buf, buf);
	else
		oct_aes_decrypt_block(buf, buf);
}

/* GCM, 96-bit IV; buf holds the data in place, tag gets 16 bytes. */
static void drv_gcm(const u8 *k, unsigned int klen, const u8 *iv,
		    const u8 *aad, unsigned int alen, u8 *buf,
		    unsigned int len, int enc, u8 *tag)
{
	struct oct_aes_key key;
	struct oct_ghash_buf b = { .pos = 0 };
	u64 h[2], y[2] = { 0, 0 }, j0[2], cb[2];
	unsigned int left;

	oct_aes_key_set(&key, k, klen);
	scramble();
	oct_aes_load_key(&key);
	oct_gcm_compute_h(h);

	j0[0] = get_unaligned_be64(iv);
	j0[1] = (u64)get_unaligned_be32(iv + 8) << 32 | 1;
	cb[0] = j0[0];
	cb[1] = oct_gcm_inc32(j0[1]);

	for (left = alen; left;) {
		unsigned int n = rnd(left) + 1;

		left -= n;
		scramble();
		oct_gfm_load(h, y);
		oct_ghash_update(&b, aad, n);
		if (!left)
			oct_ghash_flush(&b);
		oct_gfm_save(y);
		aad += n;
	}
	for (left = len; left;) {
		unsigned int n = next_chunk(left);

		scramble();
		oct_aes_load_key(&key);
		oct_gfm_load(h, y);
		oct_gcm_crypt(buf, buf, n, cb, enc);
		oct_gfm_save(y);
		buf += n;
		left -= n;
	}
	scramble();
	oct_aes_load_key(&key);
	oct_gfm_load(h, y);
	oct_gcm_tag(tag, j0, alen, len);
}

/* ---- OpenSSL references ---- */

static const EVP_CIPHER *evp(const char *mode, unsigned int klen)
{
	char name[32];

	snprintf(name, sizeof(name), "aes-%u-%s", klen * 8, mode);
	return EVP_get_cipherbyname(name);
}

static void ref_skcipher(const char *mode, const u8 *k, unsigned int klen,
			 const u8 *iv, const u8 *in, u8 *out, unsigned int len,
			 int enc)
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int l1 = 0, l2 = 0;

	assert(EVP_CipherInit_ex(c, evp(mode, klen), NULL, k, iv, enc));
	EVP_CIPHER_CTX_set_padding(c, 0);
	assert(EVP_CipherUpdate(c, out, &l1, in, (int)len));
	assert(EVP_CipherFinal_ex(c, out + l1, &l2));
	assert((unsigned int)(l1 + l2) == len);
	EVP_CIPHER_CTX_free(c);
}

static void ref_gcm(const u8 *k, unsigned int klen, const u8 *iv,
		    const u8 *aad, unsigned int alen, const u8 *in, u8 *out,
		    unsigned int len, u8 *tag)
{
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
	int l = 0;

	assert(EVP_EncryptInit_ex(c, evp("gcm", klen), NULL, k, iv));
	if (alen)
		assert(EVP_EncryptUpdate(c, NULL, &l, aad, (int)alen));
	if (len)
		assert(EVP_EncryptUpdate(c, out, &l, in, (int)len));
	assert(EVP_EncryptFinal_ex(c, out, &l));
	assert(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag));
	EVP_CIPHER_CTX_free(c);
}

/* ---- helpers ---- */

static unsigned int unhex(const char *s, u8 *out)
{
	unsigned int n = (unsigned int)strlen(s) / 2;

	for (unsigned int i = 0; i < n; i++)
		assert(sscanf(s + 2 * i, "%2hhx", &out[i]) == 1);
	return n;
}

static char *tohex(const u8 *p, unsigned int n)
{
	char *s = malloc(2 * n + 1);

	for (unsigned int i = 0; i < n; i++)
		sprintf(s + 2 * i, "%02x", p[i]);
	s[2 * n] = 0;
	return s;
}

static int failures;

static void check(int ok, const char *what, const char *name)
{
	if (!ok) {
		printf("FAIL %s: %s\n", what, name);
		failures++;
	}
}

/* ---- tests ---- */

static void kat(const struct oct_kat *v)
{
	u8 key[32], iv[16], aad[64], pt[128], ct[160], ref[160], buf[160];
	u8 tag[16], rtag[16];
	unsigned int klen = unhex(v->key, key);
	unsigned int plen = unhex(v->ptext, pt);
	unsigned int clen = unhex(v->ctext, ct);
	unsigned int alen = v->assoc ? unhex(v->assoc, aad) : 0;
	u8 ivc[16];

	if (v->iv)
		unhex(v->iv, iv);

	if (!strcmp(v->alg, "aes")) {
		AES_KEY ak;

		AES_set_encrypt_key(key, (int)klen * 8, &ak);
		AES_encrypt(pt, ref, &ak);
		check(!memcmp(ref, ct, 16), "vector vs OpenSSL", v->name);
		memcpy(buf, pt, 16);
		drv_ecb(key, klen, buf, 1);
		check(!memcmp(buf, ct, 16), "aes encrypt", v->name);
		drv_ecb(key, klen, buf, 0);
		check(!memcmp(buf, pt, 16), "aes decrypt", v->name);
	} else if (!strcmp(v->alg, "cbc(aes)") || !strcmp(v->alg, "ctr(aes)")) {
		int cbc = v->alg[0] == 'c' && v->alg[1] == 'b';

		check(plen == clen, "vector lengths", v->name);
		ref_skcipher(cbc ? "cbc" : "ctr", key, klen, iv, pt, ref,
			     plen, 1);
		check(!memcmp(ref, ct, plen), "vector vs OpenSSL", v->name);
		memcpy(buf, pt, plen);
		memcpy(ivc, iv, 16);
		if (cbc)
			drv_cbc(key, klen, ivc, buf, plen, 1);
		else
			drv_ctr(key, klen, ivc, buf, plen);
		check(!memcmp(buf, ct, plen), "encrypt", v->name);
		memcpy(ivc, iv, 16);
		if (cbc)
			drv_cbc(key, klen, ivc, buf, plen, 0);
		else
			drv_ctr(key, klen, ivc, buf, plen);
		check(!memcmp(buf, pt, plen), "decrypt", v->name);
	} else {
		int rfc = !strncmp(v->alg, "rfc4106", 7);
		u8 nonce[12];

		if (rfc) {
			/* key || salt, IV 8 bytes, AAD || IV. */
			memcpy(nonce, key + klen - 4, 4);
			memcpy(nonce + 4, iv, 8);
			klen -= 4;
			alen -= 8;
		} else {
			memcpy(nonce, iv, 12);
		}
		ref_gcm(key, klen, nonce, aad, alen, pt, ref, plen, rtag);
		memcpy(ref + plen, rtag, v->authsize);
		check(clen == plen + v->authsize, "vector lengths", v->name);
		check(!memcmp(ref, ct, clen), "vector vs OpenSSL", v->name);
		memcpy(buf, pt, plen);
		drv_gcm(key, klen, nonce, aad, alen, buf, plen, 1, tag);
		check(!memcmp(buf, ct, plen) &&
		      !memcmp(tag, ct + plen, v->authsize), "encrypt", v->name);
		drv_gcm(key, klen, nonce, aad, alen, buf, plen, 0, tag);
		check(!memcmp(buf, pt, plen) &&
		      !memcmp(tag, ct + plen, v->authsize), "decrypt", v->name);
	}
}

static void fuzz(unsigned int rounds)
{
	u8 key[32], iv[16], ivc[16], aad[300], pt[4200], ref[4200], buf[4200];
	u8 tag[16], rtag[16];
	char name[96];

	for (unsigned int r = 0; r < rounds; r++) {
		unsigned int klen = 16 + 8 * rnd(3);
		unsigned int len = rnd(4100);
		unsigned int alen = rnd(4) ? rnd(300) : 0;

		for (unsigned int i = 0; i < sizeof(key); i++)
			key[i] = (u8)rand();
		for (unsigned int i = 0; i < 16; i++)
			iv[i] = (u8)rand();
		/* Exercise the CTR carry across the 64-bit words. */
		if (rnd(4) == 0)
			memset(iv + 4, 0xff, 12);
		for (unsigned int i = 0; i < len; i++)
			pt[i] = (u8)rand();
		for (unsigned int i = 0; i < alen; i++)
			aad[i] = (u8)rand();
		snprintf(name, sizeof(name), "round %u klen %u len %u alen %u",
			 r, klen, len, alen);

		/* CBC: whole blocks only. */
		{
			unsigned int cl = len & ~15u;

			ref_skcipher("cbc", key, klen, iv, pt, ref, cl, 1);
			memcpy(buf, pt, cl);
			memcpy(ivc, iv, 16);
			drv_cbc(key, klen, ivc, buf, cl, 1);
			check(!memcmp(buf, ref, cl), "cbc encrypt", name);
			check(!cl || !memcmp(ivc, ref + cl - 16, 16),
			      "cbc encrypt iv out", name);
			memcpy(ivc, iv, 16);
			drv_cbc(key, klen, ivc, buf, cl, 0);
			check(!memcmp(buf, pt, cl), "cbc decrypt", name);
			check(!cl || !memcmp(ivc, ref + cl - 16, 16),
			      "cbc decrypt iv out", name);
		}

		ref_skcipher("ctr", key, klen, iv, pt, ref, len, 1);
		memcpy(buf, pt, len);
		memcpy(ivc, iv, 16);
		drv_ctr(key, klen, ivc, buf, len);
		check(!memcmp(buf, ref, len), "ctr", name);

		ref_gcm(key, klen, iv, aad, alen, pt, ref, len, rtag);
		memcpy(buf, pt, len);
		drv_gcm(key, klen, iv, aad, alen, buf, len, 1, tag);
		check(!memcmp(buf, ref, len), "gcm encrypt", name);
		check(!memcmp(tag, rtag, 16), "gcm encrypt tag", name);
		drv_gcm(key, klen, iv, aad, alen, buf, len, 0, tag);
		check(!memcmp(buf, pt, len), "gcm decrypt", name);
		check(!memcmp(tag, rtag, 16), "gcm decrypt tag", name);
	}
}

int main(void)
{
	size_t i;

	setvbuf(stdout, NULL, _IOLBF, 0);
	srand(1);

	/* Show how the rfc4106 vector's expected output was made. */
	for (i = 0; i < sizeof(oct_kats) / sizeof(oct_kats[0]); i++) {
		const struct oct_kat *v = &oct_kats[i];
		u8 key[36], iv[8], aad[32], pt[64], ct[80], tag[16], nonce[12];
		unsigned int klen, plen;

		if (strncmp(v->alg, "rfc4106", 7))
			continue;
		klen = unhex(v->key, key) - 4;
		unhex(v->iv, iv);
		unhex(v->assoc, aad);
		plen = unhex(v->ptext, pt);
		memcpy(nonce, key + klen, 4);
		memcpy(nonce + 4, iv, 8);
		ref_gcm(key, klen, nonce, aad, 8, pt, ct, plen, tag);
		memcpy(ct + plen, tag, 16);
		printf("RFC4106 ESP ctext (OpenSSL): %s\n",
		       tohex(ct, plen + 16));
	}

	for (i = 0; i < sizeof(oct_kats) / sizeof(oct_kats[0]); i++)
		kat(&oct_kats[i]);
	printf("%zu known-answer vectors checked\n", i);

	fuzz(3000);
	printf("3000 random rounds of cbc/ctr/gcm checked\n");

	if (failures) {
		printf("%d FAILURES\n", failures);
		return 1;
	}
	printf("all passed\n");
	return 0;
}
