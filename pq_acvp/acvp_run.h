/*
 * acvp_run.h
 * Runs one NIST test case
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ACVP_RUN_H
#define ACVP_RUN_H

enum {
    ACVP_KEM_KEYGEN,
    ACVP_KEM_ENCAP,
    ACVP_KEM_DECAP,
    ACVP_KEM_DKCHECK,
    ACVP_KEM_EKCHECK,
    ACVP_DSA_KEYGEN,
    ACVP_DSA_SIGGEN,
    ACVP_DSA_SIGVER,
};

enum {
    ACVP_EXTERNAL,
    ACVP_PREHASH,
    ACVP_PREHASH_SHAKE256,
    ACVP_INTERNAL,
    ACVP_EXTMU,
};

typedef struct {
    const char    *name;
    uint16_t       tg;
    uint16_t       tc;
    uint16_t       set;
    uint8_t        kind;
    uint8_t        mode;
    uint8_t        seedkey;
    uint8_t        valid;
    int            hash;
    const uint8_t *key;
    uint32_t       key_len;
    const uint8_t *in;
    uint32_t       in_len;
    const uint8_t *ctx;
    uint32_t       ctx_len;
    const uint8_t *rnd;
    const uint8_t *sig;
    uint32_t       sig_len;
    const uint8_t *want;
} acvp_case_t;

// Sized for the largest parameter set
static uint8_t s_ek[MLKEM1024_PUBLICKEYBYTES];
static uint8_t s_dk[MLKEM1024_SECRETKEYBYTES];
static uint8_t s_ct[MLKEM1024_CIPHERTEXTBYTES];
static uint8_t s_ss[32];

static uint8_t s_pk[MLDSA87_PUBLICKEYBYTES];
static uint8_t s_sk[MLDSA87_SECRETKEYBYTES];
static uint8_t s_sig[MLDSA87_BYTES];

static int acvp_same(const uint8_t *a, const uint8_t *b, uint32_t n)
{
    uint8_t d = 0;

    for (uint32_t i = 0; i < n; i++)
        d |= a[i] ^ b[i];

    return d == 0;
}

static int acvp_hash_is(const uint8_t *data, uint32_t len, const uint8_t *want)
{
    uint8_t got[32];

    if (acvp_sha256(data, len, got) != 0)
        return 0;

    return acvp_same(got, want, 32);
}

// FIPS 204 prefix for the external interface
static uint32_t acvp_pre(uint8_t *pre, const acvp_case_t *c)
{
    pre[0] = 0;
    pre[1] = (uint8_t)c->ctx_len;
    if (c->ctx_len)
        memcpy(pre + 2, c->ctx, c->ctx_len);

    return c->ctx_len + 2;
}

#define ACVP_CAT3_(a, b, c) a##b##c
#define ACVP_CAT3(a, b, c)  ACVP_CAT3_(a, b, c)

#define ACVP_SET 512
#include "acvp_kem_set.h"
#undef ACVP_SET
#define ACVP_SET 768
#include "acvp_kem_set.h"
#undef ACVP_SET
#define ACVP_SET 1024
#include "acvp_kem_set.h"
#undef ACVP_SET

#define ACVP_SET 44
#include "acvp_dsa_set.h"
#undef ACVP_SET
#define ACVP_SET 65
#include "acvp_dsa_set.h"
#undef ACVP_SET
#define ACVP_SET 87
#include "acvp_dsa_set.h"
#undef ACVP_SET

// Returns 1 if the answer matches NIST
static int acvp_case_ok(const acvp_case_t *c)
{
    switch (c->set) {
    case 512:
        return acvp_kem512(c);
    case 768:
        return acvp_kem768(c);
    case 1024:
        return acvp_kem1024(c);
    case 44:
        return acvp_dsa44(c);
    case 65:
        return acvp_dsa65(c);
    case 87:
        return acvp_dsa87(c);
    default:
        return 0;
    }
}

#endif
