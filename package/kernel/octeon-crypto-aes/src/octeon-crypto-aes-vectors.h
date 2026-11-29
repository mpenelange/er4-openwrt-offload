/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Known-answer vectors for octeon-crypto-aes-test.ko, as hex strings.
 * test/cop2-emu.c checks every one of them against OpenSSL too, so a typo
 * here shows up off target.
 *
 * Sources:
 *   aes		FIPS-197 appendix C.1-C.3
 *   cbc, ctr	NIST SP 800-38A F.2.1/F.2.2, F.2.3, F.2.5/F.2.6, F.5.1, F.5.3,
 *		F.5.5
 *   gcm		McGrew & Viega, "The Galois/Counter Mode of Operation",
 *		test cases 1-4, 10, 16 (case 4 also with an 8-byte tag)
 *   rfc4106	key, IV and plaintext of GCM test case 4 with an 8-byte ESP
 *		header as AAD (SPI 0x00004321, seq 10), so a real ESP shape
 *		(rfc4106 only takes 8 or 12 bytes of AAD); the expected output
 *		is GCM with nonce salt || IV, computed with OpenSSL.
 * For rfc4106 the AAD is given the way the kernel API wants it: the real AAD
 * followed by the 8-byte IV.
 */
#ifndef OCTEON_CRYPTO_AES_VECTORS_H
#define OCTEON_CRYPTO_AES_VECTORS_H

struct oct_kat {
	const char *name;
	const char *alg;	/* crypto API name */
	const char *key;
	const char *iv;
	const char *assoc;	/* AEAD only */
	const char *ptext;
	const char *ctext;	/* AEAD: ciphertext || tag */
	unsigned int authsize;	/* AEAD only */
};

#define SP800_38A_PTEXT							\
	"6bc1bee22e409f96e93d7e117393172a"				\
	"ae2d8a571e03ac9c9eb76fac45af8e51"				\
	"30c81c46a35ce411e5fbc1191a0a52ef"				\
	"f69f2445df4f9b17ad2b417be66c3710"
#define SP800_38A_KEY128 "2b7e151628aed2a6abf7158809cf4f3c"
#define SP800_38A_KEY192 "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b"
#define SP800_38A_KEY256						\
	"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4"
#define SP800_38A_CBC_IV "000102030405060708090a0b0c0d0e0f"
#define SP800_38A_CTR_IV "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"

#define GCM_K "feffe9928665731c6d6a8f9467308308"
#define GCM_IV "cafebabefacedbaddecaf888"
#define GCM_P60								\
	"d9313225f88406e5a55909c5aff5269a"				\
	"86a7a9531534f7da2e4c303d8a318a72"				\
	"1c3c0c95956809532fcf0e2449a6b525"				\
	"b16aedf5aa0de657ba637b39"
#define GCM_A "feedfacedeadbeeffeedfacedeadbeefabaddad2"
#define GCM_C4								\
	"42831ec2217774244b7221b784d0d49c"				\
	"e3aa212f2c02a4e035c17e2329aca12e"				\
	"21d514b25466931c7d8f6a5aac84aa05"				\
	"1ba30b396a0aac973d58e091"

static const struct oct_kat oct_kats[] = {
	/* aes */
	{
		.name = "FIPS-197 C.1", .alg = "aes",
		.key = "000102030405060708090a0b0c0d0e0f",
		.ptext = "00112233445566778899aabbccddeeff",
		.ctext = "69c4e0d86a7b0430d8cdb78070b4c55a",
	}, {
		.name = "FIPS-197 C.2", .alg = "aes",
		.key = "000102030405060708090a0b0c0d0e0f1011121314151617",
		.ptext = "00112233445566778899aabbccddeeff",
		.ctext = "dda97ca4864cdfe06eaf70a0ec0d7191",
	}, {
		.name = "FIPS-197 C.3", .alg = "aes",
		.key = "000102030405060708090a0b0c0d0e0f"
		       "101112131415161718191a1b1c1d1e1f",
		.ptext = "00112233445566778899aabbccddeeff",
		.ctext = "8ea2b7ca516745bfeafc49904b496089",
	},
	/* cbc(aes) */
	{
		.name = "SP800-38A F.2.1", .alg = "cbc(aes)",
		.key = SP800_38A_KEY128, .iv = SP800_38A_CBC_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "7649abac8119b246cee98e9b12e9197d"
			 "5086cb9b507219ee95db113a917678b2"
			 "73bed6b8e3c1743b7116e69e22229516"
			 "3ff1caa1681fac09120eca307586e1a7",
	}, {
		.name = "SP800-38A F.2.3", .alg = "cbc(aes)",
		.key = SP800_38A_KEY192, .iv = SP800_38A_CBC_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "4f021db243bc633d7178183a9fa071e8"
			 "b4d9ada9ad7dedf4e5e738763f69145a"
			 "571b242012fb7ae07fa9baac3df102e0"
			 "08b0e27988598881d920a9e64f5615cd",
	}, {
		.name = "SP800-38A F.2.5", .alg = "cbc(aes)",
		.key = SP800_38A_KEY256, .iv = SP800_38A_CBC_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "f58c4c04d6e5f1ba779eabfb5f7bfbd6"
			 "9cfc4e967edb808d679f777bc6702c7d"
			 "39f23369a9d9bacfa530e26304231461"
			 "b2eb05e2c39be9fcda6c19078c6a9d1b",
	},
	/* ctr(aes) */
	{
		.name = "SP800-38A F.5.1", .alg = "ctr(aes)",
		.key = SP800_38A_KEY128, .iv = SP800_38A_CTR_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "874d6191b620e3261bef6864990db6ce"
			 "9806f66b7970fdff8617187bb9fffdff"
			 "5ae4df3edbd5d35e5b4f09020db03eab"
			 "1e031dda2fbe03d1792170a0f3009cee",
	}, {
		.name = "SP800-38A F.5.3", .alg = "ctr(aes)",
		.key = SP800_38A_KEY192, .iv = SP800_38A_CTR_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "1abc932417521ca24f2b0459fe7e6e0b"
			 "090339ec0aa6faefd5ccc2c6f4ce8e94"
			 "1e36b26bd1ebc670d1bd1d665620abf7"
			 "4f78a7f6d29809585a97daec58c6b050",
	}, {
		.name = "SP800-38A F.5.5", .alg = "ctr(aes)",
		.key = SP800_38A_KEY256, .iv = SP800_38A_CTR_IV,
		.ptext = SP800_38A_PTEXT,
		.ctext = "601ec313775789a5b7a7f504bbf3d228"
			 "f443e3ca4d62b59aca84e990cacaf5c5"
			 "2b0930daa23de94ce87017ba2d84988d"
			 "dfc9c58db67aada613c2dd08457941a6",
	}, {
		/* F.5.1 cut to 61 bytes: a partial last block. */
		.name = "SP800-38A F.5.1/61", .alg = "ctr(aes)",
		.key = SP800_38A_KEY128, .iv = SP800_38A_CTR_IV,
		.ptext = "6bc1bee22e409f96e93d7e117393172a"
			 "ae2d8a571e03ac9c9eb76fac45af8e51"
			 "30c81c46a35ce411e5fbc1191a0a52ef"
			 "f69f2445df4f9b17ad2b417be6",
		.ctext = "874d6191b620e3261bef6864990db6ce"
			 "9806f66b7970fdff8617187bb9fffdff"
			 "5ae4df3edbd5d35e5b4f09020db03eab"
			 "1e031dda2fbe03d1792170a0f3",
	},
	/* gcm(aes) */
	{
		.name = "GCM TC1", .alg = "gcm(aes)", .authsize = 16,
		.key = "00000000000000000000000000000000",
		.iv = "000000000000000000000000",
		.assoc = "", .ptext = "",
		.ctext = "58e2fccefa7e3061367f1d57a4e7455a",
	}, {
		.name = "GCM TC2", .alg = "gcm(aes)", .authsize = 16,
		.key = "00000000000000000000000000000000",
		.iv = "000000000000000000000000",
		.assoc = "", .ptext = "00000000000000000000000000000000",
		.ctext = "0388dace60b6a392f328c2b971b2fe78"
			 "ab6e47d42cec13bdf53a67b21257bddf",
	}, {
		.name = "GCM TC3", .alg = "gcm(aes)", .authsize = 16,
		.key = GCM_K, .iv = GCM_IV, .assoc = "",
		.ptext = GCM_P60 "1aafd255",
		.ctext = GCM_C4 "473f5985"
			 "4d5c2af327cd64a62cf35abd2ba6fab4",
	}, {
		.name = "GCM TC4", .alg = "gcm(aes)", .authsize = 16,
		.key = GCM_K, .iv = GCM_IV, .assoc = GCM_A,
		.ptext = GCM_P60,
		.ctext = GCM_C4 "5bc94fbc3221a5db94fae95ae7121a47",
	}, {
		.name = "GCM TC4/tag8", .alg = "gcm(aes)", .authsize = 8,
		.key = GCM_K, .iv = GCM_IV, .assoc = GCM_A,
		.ptext = GCM_P60,
		.ctext = GCM_C4 "5bc94fbc3221a5db",
	}, {
		.name = "GCM TC10", .alg = "gcm(aes)", .authsize = 16,
		.key = GCM_K "feffe9928665731c", .iv = GCM_IV,
		.assoc = GCM_A, .ptext = GCM_P60,
		.ctext = "3980ca0b3c00e841eb06fac4872a2757"
			 "859e1ceaa6efd984628593b40ca1e19c"
			 "7d773d00c144c525ac619d18c84a3f47"
			 "18e2448b2fe324d9ccda2710"
			 "2519498e80f1478f37ba55bd6d27618c",
	}, {
		.name = "GCM TC16", .alg = "gcm(aes)", .authsize = 16,
		.key = GCM_K GCM_K, .iv = GCM_IV,
		.assoc = GCM_A, .ptext = GCM_P60,
		.ctext = "522dc1f099567d07f47f37a32a84427d"
			 "643a8cdcbfe5c0c97598a2bd2555d1aa"
			 "8cb08e48590dbb3da7b08b1056828838"
			 "c5f61e6393ba7a0abcc9f662"
			 "76fc6ece0f4e1768cddf8853bb2d551b",
	},
	/* rfc4106(gcm(aes)) */
	{
		.name = "RFC4106 ESP", .alg = "rfc4106(gcm(aes))",
		.authsize = 16,
		.key = GCM_K "cafebabe", .iv = "facedbaddecaf888",
		.assoc = "000043210000000a" "facedbaddecaf888",
		.ptext = GCM_P60,
		.ctext = GCM_C4 "7b76a1e81b473bdc3864cf7598187589",
	},
};

#endif /* OCTEON_CRYPTO_AES_VECTORS_H */
