/*
 * acvts_hash.h
 * Message hashes for HashML-DSA
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ACVTS_HASH_H
#define ACVTS_HASH_H

static const uint32_t s_k32[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
    0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
    0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
    0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint64_t s_k64[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

static const uint32_t s_iv224[8] = {
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
    0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
};

static const uint64_t s_iv384[8] = {
    0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull,
    0x9159015a3070dd17ull, 0x152fecd8f70e5939ull,
    0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
    0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull,
};

static const uint64_t s_iv512_224[8] = {
    0x8c3d37c819544da2ull, 0x73e1996689dcd4d6ull,
    0x1dfab7ae32ff9c82ull, 0x679dd514582f9fcfull,
    0x0f6d2b697bd44da8ull, 0x77e36f7304c48942ull,
    0x3f9d85a86a1d36c8ull, 0x1112e6ad91d692a1ull,
};

static const uint64_t s_iv512_256[8] = {
    0x22312194fc2bf72cull, 0x9f555fa3c84c64c2ull,
    0x2393b86b6f53b151ull, 0x963877195940eabdull,
    0x96283ee2a88effe3ull, 0xbe5e1e2553863992ull,
    0x2b0199fc2c85b8aaull, 0x0eb72ddc81c52ca2ull,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define ROR64(x, n) (((x) >> (n)) | ((x) << (64 - (n))))

// SHA-224 block
static void sha2_block32(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64];
    uint32_t v[8];

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16)
             | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];

    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + w[i - 7]
             + (ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3))
             + (ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10));

    for (int i = 0; i < 8; i++)
        v[i] = h[i];

    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + s_k32[i] + w[i]
                    + (ROR32(v[4], 6) ^ ROR32(v[4], 11) ^ ROR32(v[4], 25))
                    + ((v[4] & v[5]) ^ (~v[4] & v[6]));
        uint32_t t2 = (ROR32(v[0], 2) ^ ROR32(v[0], 13) ^ ROR32(v[0], 22))
                    + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));

        for (int k = 7; k > 0; k--)
            v[k] = v[k - 1];
        v[4] += t1;
        v[0] = t1 + t2;
    }

    for (int i = 0; i < 8; i++)
        h[i] += v[i];
}

// SHA-384 and SHA-512 block
static void sha2_block64(uint64_t h[8], const uint8_t *p)
{
    uint64_t w[80];
    uint64_t v[8];

    for (int i = 0; i < 16; i++) {
        w[i] = 0;
        for (int k = 0; k < 8; k++)
            w[i] = (w[i] << 8) | p[8 * i + k];
    }

    for (int i = 16; i < 80; i++)
        w[i] = w[i - 16] + w[i - 7]
             + (ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ (w[i - 15] >> 7))
             + (ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ (w[i - 2] >> 6));

    for (int i = 0; i < 8; i++)
        v[i] = h[i];

    for (int i = 0; i < 80; i++) {
        uint64_t t1 = v[7] + s_k64[i] + w[i]
                    + (ROR64(v[4], 14) ^ ROR64(v[4], 18) ^ ROR64(v[4], 41))
                    + ((v[4] & v[5]) ^ (~v[4] & v[6]));
        uint64_t t2 = (ROR64(v[0], 28) ^ ROR64(v[0], 34) ^ ROR64(v[0], 39))
                    + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));

        for (int k = 7; k > 0; k--)
            v[k] = v[k - 1];
        v[4] += t1;
        v[0] = t1 + t2;
    }

    for (int i = 0; i < 8; i++)
        h[i] += v[i];
}

// Pad the end of the message
static uint32_t sha2_tail(uint8_t last[256], const uint8_t *in, uint32_t len,
                          uint32_t block)
{
    uint32_t rest = len % block;
    uint32_t room = block == 64u ? 8u : 16u;
    uint32_t n = rest + 1u + room <= block ? block : 2u * block;
    uint64_t bits = (uint64_t)len * 8u;

    memset(last, 0, 256);
    if (rest)
        memcpy(last, in + len - rest, rest);
    last[rest] = 0x80;
    for (int i = 0; i < 8; i++)
        last[n - 1u - (uint32_t)i] = (uint8_t)(bits >> (8 * i));

    return n;
}

static void sha2_small(const uint32_t iv[8], const uint8_t *in, uint32_t len,
                       uint8_t *out, uint32_t out_len)
{
    uint8_t last[256];
    uint32_t h[8];
    uint32_t n;

    for (int i = 0; i < 8; i++)
        h[i] = iv[i];

    for (uint32_t i = 0; i + 64u <= len; i += 64u)
        sha2_block32(h, in + i);

    n = sha2_tail(last, in, len, 64);
    for (uint32_t i = 0; i < n; i += 64u)
        sha2_block32(h, last + i);

    for (uint32_t i = 0; i < out_len; i++)
        out[i] = (uint8_t)(h[i / 4u] >> (24u - 8u * (i % 4u)));
}

static void sha2_large(const uint64_t iv[8], const uint8_t *in, uint32_t len,
                       uint8_t *out, uint32_t out_len)
{
    uint8_t last[256];
    uint64_t h[8];
    uint32_t n;

    for (int i = 0; i < 8; i++)
        h[i] = iv[i];

    for (uint32_t i = 0; i + 128u <= len; i += 128u)
        sha2_block64(h, in + i);

    n = sha2_tail(last, in, len, 128);
    for (uint32_t i = 0; i < n; i += 128u)
        sha2_block64(h, last + i);

    for (uint32_t i = 0; i < out_len; i++)
        out[i] = (uint8_t)(h[i / 8u] >> (56u - 8u * (i % 8u)));
}

// SHA3 and SHAKE in one call
static void sha3_sponge(uint32_t rate, uint8_t domain, const uint8_t *in,
                        uint32_t len, uint8_t *out, uint32_t out_len)
{
    uint64_t state[25];
    uint8_t *s = (uint8_t *)state;
    uint32_t pos = 0;

    memset(state, 0, sizeof(state));

    for (uint32_t i = 0; i < len; i++) {
        s[pos++] ^= in[i];
        if (pos == rate) {
            rovari_mldsa_keccakf1600_permute(state);
            pos = 0;
        }
    }

    s[pos] ^= domain;
    s[rate - 1u] ^= 0x80;
    rovari_mldsa_keccakf1600_permute(state);

    memcpy(out, s, out_len);
}

// SHA-256 for any length on the SCE
static int sha256_whole(const uint8_t *in, uint32_t len, uint8_t *out)
{
    sha256_ctx_t ctx;
    int rc = sha256_stream_init(&ctx);

    if (rc == SHA_OK)
        rc = sha256_stream_update(&ctx, in, len);
    if (rc == SHA_OK)
        rc = sha256_stream_final(&ctx, out);

    return rc;
}

// Hash a message, returns the digest length
static uint32_t acvts_hash(int id, const uint8_t *in, uint32_t len, uint8_t *out)
{
    switch (id) {
    case MLD_PREHASH_SHA2_224:
        sha2_small(s_iv224, in, len, out, 28);
        return 28;
    case MLD_PREHASH_SHA2_256:
        return sha256_whole(in, len, out) == SHA_OK ? 32u : 0u;
    case MLD_PREHASH_SHA2_384:
        sha2_large(s_iv384, in, len, out, 48);
        return 48;
    case MLD_PREHASH_SHA2_512:
        return sha512_hash(in, len, out) == SHA_OK ? 64u : 0u;
    case MLD_PREHASH_SHA2_512_224:
        sha2_large(s_iv512_224, in, len, out, 28);
        return 28;
    case MLD_PREHASH_SHA2_512_256:
        sha2_large(s_iv512_256, in, len, out, 32);
        return 32;
    case MLD_PREHASH_SHA3_224:
        sha3_sponge(144, 0x06, in, len, out, 28);
        return 28;
    case MLD_PREHASH_SHA3_256:
        sha3_sponge(136, 0x06, in, len, out, 32);
        return 32;
    case MLD_PREHASH_SHA3_384:
        sha3_sponge(104, 0x06, in, len, out, 48);
        return 48;
    case MLD_PREHASH_SHA3_512:
        sha3_sponge(72, 0x06, in, len, out, 64);
        return 64;
    case MLD_PREHASH_SHAKE_128:
        sha3_sponge(168, 0x1F, in, len, out, 32);
        return 32;
    default:
        return 0;
    }
}

#endif
