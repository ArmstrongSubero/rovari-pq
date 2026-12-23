/*
 * acvts_run.h
 * Works out the answer to one question
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ACVTS_RUN_H
#define ACVTS_RUN_H

enum {
    ACVTS_KEM_KEYGEN,
    ACVTS_KEM_ENCAP,
    ACVTS_KEM_DECAP,
    ACVTS_KEM_DKCHECK,
    ACVTS_KEM_EKCHECK,
    ACVTS_DSA_KEYGEN,
    ACVTS_DSA_SIGGEN,
    ACVTS_DSA_SIGVER,
};

enum {
    ACVTS_EXTERNAL,
    ACVTS_PREHASH,
    ACVTS_INTERNAL,
    ACVTS_EXTMU,
};

enum {
    ACVTS_OK,
    ACVTS_BAD_LENGTH,
    ACVTS_BAD_KIND,
    ACVTS_BAD_HASH,
    ACVTS_REFUSED,
};

typedef struct {
    uint32_t       kind;
    uint32_t       set;
    uint32_t       mode;
    int            hash;
    uint32_t       seedkey;
    const uint8_t *key;
    uint32_t       key_len;
    const uint8_t *in;
    uint32_t       in_len;
    const uint8_t *ctx;
    uint32_t       ctx_len;
    const uint8_t *rnd;
    uint32_t       rnd_len;
    const uint8_t *sig;
    uint32_t       sig_len;
    uint32_t       a_len;
    uint32_t       b_len;
    uint32_t       valid;
    uint32_t       cycles;
    int            rc;
} acvts_job_t;

// Sized for the largest parameter set
static uint8_t s_ek[MLKEM1024_PUBLICKEYBYTES];
static uint8_t s_dk[MLKEM1024_SECRETKEYBYTES];
static uint8_t s_pk[MLDSA87_PUBLICKEYBYTES];
static uint8_t s_sk[MLDSA87_SECRETKEYBYTES];

static uint8_t s_out_a[MLDSA87_BYTES];
static uint8_t s_out_b[MLDSA87_SECRETKEYBYTES];

// FIPS 204 prefix for the external interface
static uint32_t acvts_pre(uint8_t *pre, const acvts_job_t *j)
{
    pre[0] = 0;
    pre[1] = (uint8_t)j->ctx_len;
    if (j->ctx_len)
        memcpy(pre + 2, j->ctx, j->ctx_len);

    return j->ctx_len + 2u;
}

#define ACVTS_CAT3_(a, b, c) a##b##c
#define ACVTS_CAT3(a, b, c)  ACVTS_CAT3_(a, b, c)

#define ACVTS_SET 512
#include "acvts_kem_set.h"
#undef ACVTS_SET
#define ACVTS_SET 768
#include "acvts_kem_set.h"
#undef ACVTS_SET
#define ACVTS_SET 1024
#include "acvts_kem_set.h"
#undef ACVTS_SET

#define ACVTS_SET 44
#include "acvts_dsa_set.h"
#undef ACVTS_SET
#define ACVTS_SET 65
#include "acvts_dsa_set.h"
#undef ACVTS_SET
#define ACVTS_SET 87
#include "acvts_dsa_set.h"
#undef ACVTS_SET

static int acvts_answer(acvts_job_t *j)
{
    j->a_len = 0;
    j->b_len = 0;
    j->valid = 0;

    // Pick the parameter set
    switch (j->set) {
    case 512:
        return acvts_kem512(j);
    case 768:
        return acvts_kem768(j);
    case 1024:
        return acvts_kem1024(j);
    case 44:
        return acvts_dsa44(j);
    case 65:
        return acvts_dsa65(j);
    case 87:
        return acvts_dsa87(j);
    default:
        return ACVTS_BAD_KIND;
    }
}

#endif
