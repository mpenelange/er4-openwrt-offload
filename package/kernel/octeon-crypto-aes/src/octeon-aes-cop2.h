/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * COP2 accessors for the OCTEON AES and GFM (GF(2^128) multiply) units.
 *
 * The kernel's arch/mips/cavium-octeon/crypto/octeon-crypto.h only has the
 * hash (MD5/SHA) registers, and it isn't under include/, so the AES and GFM
 * selectors are defined here. They are taken from the OCTEON SDK header
 * cvmx-asm.h ($Revision: 70030 $), as mirrored in FreeBSD:
 *   https://raw.githubusercontent.com/freebsd/freebsd-src/stable/12/sys/contrib/octeon-sdk/cvmx-asm.h
 *   (CVMX_MT_AES_*, CVMX_MF_AES_*, CVMX_MT_GFM_*, CVMX_MF_GFM_*)
 * and they match the registers the kernel itself saves and restores in
 * arch/mips/kernel/octeon_switch.S (octeon_cop2_save: 0x0100-0x0107,
 * 0x0110, 0x0258-0x025e), so the kernel's lazy COP2 switching covers them.
 *
 * Selector summary (dmtc2 = write, dmfc2 = read):
 *   AES result	 0x0100+i (r/w), i = 0..1
 *   AES IV	 0x0102+i (r/w), i = 0..1
 *   AES key	 0x0104+i (r/w), i = 0..3
 *   AES keylen	 0x0110 (r/w), value = key bytes / 8 - 1
 *   AES enc CBC 0x0108 (word 0), 0x3109 (word 1, starts the operation)
 *   AES enc	 0x010a, 0x310b
 *   AES dec CBC 0x010c, 0x310d
 *   AES dec	 0x010e, 0x310f
 *   GFM mul	 0x0258+i (r/w): the multiplier H
 *   GFM resinp	 0x025a+i (r/w): the running result Y
 *   GFM poly	 0x025e (r/w): 0xe100 for GCM's x^128 + x^7 + x^2 + x + 1
 *   GFM xor0	 0x025c: Y[0] ^= v
 *   GFM xormul1 0x425d: Y[1] ^= v, then Y = Y * H
 *
 * How the units behave (what each write starts, what the result registers
 * hold afterwards) follows the two working users of these macros:
 * FreeBSD's sys/mips/cavium/cryptocteon/cavium_crypto.c (AES-CBC) and
 * wolfSSL's wolfcrypt/src/port/cavium/cavium_octeon_sync.c (AES-CBC, AES-GCM
 * with GFM, poly 0xe100). In both, all values are 64-bit big-endian words of
 * the byte string, no bit reflection: on this big-endian CPU that is a plain
 * 64-bit load. Writing word 1 starts the operation and reading a result
 * register stalls until it is ready, so no hazard handling is needed.
 *
 * Every accessor must run between octeon_crypto_enable() and
 * octeon_crypto_disable(), with preemption off.
 */
#ifndef OCTEON_AES_COP2_H
#define OCTEON_AES_COP2_H

#include <linux/stringify.h>
#include <linux/types.h>

#define __oct_mt(sel, v)						\
	__asm__ __volatile__ ("dmtc2 %[rt]," sel : : [rt] "d" ((u64)(v)))

#define __oct_mf(sel)							\
({									\
	u64 __v;							\
	__asm__ __volatile__ ("dmfc2 %[rt]," sel : [rt] "=d" (__v));	\
	__v;								\
})

/* i must be a literal: it is pasted into the selector. */
#define oct_mt_aes_key(v, i)	__oct_mt("0x0104+" __stringify(i), v)
#define oct_mt_aes_keylen(v)	__oct_mt("0x0110", v)
#define oct_mt_aes_iv(v, i)	__oct_mt("0x0102+" __stringify(i), v)
#define oct_mf_aes_iv(i)	__oct_mf("0x0102+" __stringify(i))
#define oct_mf_aes_result(i)	__oct_mf("0x0100+" __stringify(i))

#define oct_mt_aes_enc_cbc0(v)	__oct_mt("0x0108", v)
#define oct_mt_aes_enc_cbc1(v)	__oct_mt("0x3109", v)
#define oct_mt_aes_enc0(v)	__oct_mt("0x010a", v)
#define oct_mt_aes_enc1(v)	__oct_mt("0x310b", v)
#define oct_mt_aes_dec_cbc0(v)	__oct_mt("0x010c", v)
#define oct_mt_aes_dec_cbc1(v)	__oct_mt("0x310d", v)
#define oct_mt_aes_dec0(v)	__oct_mt("0x010e", v)
#define oct_mt_aes_dec1(v)	__oct_mt("0x310f", v)

#define oct_mt_gfm_mul(v, i)	__oct_mt("0x0258+" __stringify(i), v)
#define oct_mt_gfm_poly(v)	__oct_mt("0x025e", v)
#define oct_mt_gfm_resinp(v, i)	__oct_mt("0x025a+" __stringify(i), v)
#define oct_mf_gfm_resinp(i)	__oct_mf("0x025a+" __stringify(i))
#define oct_mt_gfm_xor0(v)	__oct_mt("0x025c", v)
#define oct_mt_gfm_xormul1(v)	__oct_mt("0x425d", v)

#endif /* OCTEON_AES_COP2_H */
