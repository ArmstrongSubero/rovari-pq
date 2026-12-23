/*
 * acvp_host.c
 * Runs the same cases on the PC
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>

#define ROVARI_PQ_ALL_SETS

#include "../../pq_bench/mlkem/mlkem_all.c"
#include "../../pq_bench/mldsa/mldsa_all.c"
#include "../../pq_bench/mlkem/mlkem_all.h"
#include "../../pq_bench/mldsa/mldsa_all.h"

int randombytes(uint8_t *out, size_t outlen)
{
    (void)out;
    (void)outlen;
    return -1;
}

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

// SHA-256 block
static void sha_block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[64];
    uint32_t v[8];

    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16)
             | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
    for (int i = 16; i < 64; i++)
        w[i] = w[i - 16] + (ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3))
             + w[i - 7] + (ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10));

    memcpy(v, h, sizeof(v));
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = v[7] + (ROR(v[4], 6) ^ ROR(v[4], 11) ^ ROR(v[4], 25))
                    + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K256[i] + w[i];
        uint32_t t2 = (ROR(v[0], 2) ^ ROR(v[0], 13) ^ ROR(v[0], 22))
                    + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));

        memmove(v + 1, v, 7 * sizeof(uint32_t));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (int i = 0; i < 8; i++)
        h[i] += v[i];
}

static int acvp_sha256(const uint8_t *data, uint32_t len, uint8_t out[32])
{
    uint32_t h[8] = {
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    };
    uint8_t last[128];
    uint32_t rest = len % 64;
    uint32_t n = rest < 56 ? 64 : 128;
    uint64_t bits = (uint64_t)len * 8;

    for (uint32_t i = 0; i + 64 <= len; i += 64)
        sha_block(h, data + i);

    memset(last, 0, sizeof(last));
    memcpy(last, data + len - rest, rest);
    last[rest] = 0x80;
    for (int i = 0; i < 8; i++)
        last[n - 1 - i] = (uint8_t)(bits >> (8 * i));
    sha_block(h, last);
    if (n == 128)
        sha_block(h, last + 64);

    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(h[i] >> 8);
        out[4 * i + 3] = (uint8_t)h[i];
    }
    return 0;
}

#include "../acvp_run.h"

#define ACVP_STR_(x) #x
#define ACVP_STR(x) ACVP_STR_(x)
#define ACVP_FILE_(n) ../acvp_part##n.h
#define ACVP_FILE(n) ACVP_FILE_(n)
#include ACVP_STR(ACVP_FILE(ACVP_HOST_PART))

int main(void)
{
    unsigned pass = 0;

    for (unsigned i = 0; i < ACVP_CASES; i++) {
        const acvp_case_t *c = &s_cases[i];
        int ok = acvp_case_ok(c);

        pass += ok ? 1u : 0u;
        printf("%s tg %u tc %u %s\n", c->name, c->tg, c->tc, ok ? "PASS" : "FAIL");
    }

    printf("part %d of %d, %u of %u PASS\n", ACVP_PART, ACVP_PARTS, pass,
           (unsigned)ACVP_CASES);
    return pass == ACVP_CASES ? 0 : 1;
}
