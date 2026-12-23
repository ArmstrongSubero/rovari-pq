/*
 * rovari_pq.h
 * ML-KEM, ML-DSA and SLH-DSA for RISC-V
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

// Include this in one .c file of a program

#ifndef ROVARI_PQ_H
#define ROVARI_PQ_H

// Algorithms to build, set before the include, 0 leaves one out
#ifndef PQ_USE_MLKEM
#define PQ_USE_MLKEM      1
#endif
#ifndef PQ_USE_MLDSA
#define PQ_USE_MLDSA      1
#endif
#ifndef PQ_USE_SLHDSA
#define PQ_USE_SLHDSA     1
#endif
#ifndef PQ_USE_COMPOSITE
#define PQ_USE_COMPOSITE  0
#endif

// RISC-V assembly
#ifndef PQ_USE_ASM
#define PQ_USE_ASM        1
#endif

// Baochip-1x hardware, set to 0 on other chips
#ifndef PQ_USE_BAOCHIP
#define PQ_USE_BAOCHIP    1
#endif
#ifndef PQ_USE_SCE
#define PQ_USE_SCE        PQ_USE_BAOCHIP
#endif
#ifndef PQ_USE_BIO
#define PQ_USE_BIO        PQ_USE_BAOCHIP
#endif
#ifndef PQ_USE_TRNG
#define PQ_USE_TRNG       PQ_USE_BAOCHIP
#endif

// Replace memcpy and memset with faster ones
#ifndef PQ_USE_FAST_MEM
#define PQ_USE_FAST_MEM   1
#endif

// Optimisation level, 0 keeps the build level
#ifndef PQ_OPT
#define PQ_OPT            3
#endif

// Stack for the library calls
#ifndef PQ_STACK_BYTES
#if PQ_USE_MLDSA
#define PQ_STACK_BYTES    (128u * 1024u)
#else
#define PQ_STACK_BYTES    (40u * 1024u)
#endif
#endif

#if PQ_USE_COMPOSITE && !(PQ_USE_MLDSA && PQ_USE_BAOCHIP)
#error "PQ_USE_COMPOSITE needs PQ_USE_MLDSA and PQ_USE_BAOCHIP"
#endif

// Settings for ML-KEM and ML-DSA
#define ROVARI_PQ_ALL_SETS
#if PQ_USE_ASM
#define ROVARI_PQ_KECCAK_ASM
#define ROVARI_PQ_NTT_ASM
#define ROVARI_PQ_KEM_NTT_ASM
#endif
#if PQ_USE_SCE
#define ROVARI_PQ_SCE_KECCAK
#endif
#if PQ_USE_FAST_MEM
#define ROVARI_PQ_FAST_MEM
#endif
#if PQ_USE_BIO && (PQ_USE_MLKEM || PQ_USE_MLDSA)
#define ROVARI_PQ_BIO
#endif

// Settings for SLH-DSA
#if PQ_USE_ASM
#define ROVARI_SLH_SHA256_ASM
#endif
#if PQ_USE_SCE
#define ROVARI_SLH_SCE_SHA256
#endif
#if PQ_USE_ASM && PQ_USE_SCE
#define ROVARI_SLH_PARALLEL
#endif

// The BIO cores hold one program, ML-KEM and ML-DSA come first
#if PQ_USE_BIO && defined(ROVARI_SLH_PARALLEL) && !defined(ROVARI_PQ_BIO)
#define ROVARI_SLH_BIO
#endif

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if PQ_USE_BAOCHIP
#include "bao.h"
#endif
#if PQ_USE_TRNG
#include "hardware/trng.h"
#endif

#include "rovari_mem.h"

#if PQ_OPT == 2
#pragma GCC push_options
#pragma GCC optimize("O2")
#elif PQ_OPT == 3
#pragma GCC push_options
#pragma GCC optimize("O3")
#endif

#if PQ_USE_MLKEM
#include "mlkem/mlkem_all.c"
#endif
#if PQ_USE_MLDSA
#include "mldsa/mldsa_all.c"
#endif
#if PQ_USE_SLHDSA
#include "slhdsa/sha2_256.c"
#include "slhdsa/sha2_512.c"
#include "slhdsa/slh_sha2.c"
#include "slhdsa/slh_dsa.c"
#endif

#if PQ_OPT == 2 || PQ_OPT == 3
#pragma GCC pop_options
#endif

#if PQ_USE_MLKEM
#include "mlkem/mlkem_all.h"
#endif
#if PQ_USE_MLDSA
#include "mldsa/mldsa_all.h"
#endif
#if PQ_USE_MLDSA && PQ_USE_ASM
#include "rovari_ntt/mldsa_rv32im_asm.inc"
#endif
#if PQ_USE_COMPOSITE
#include "composite.h"
#endif

// Results
#define ROVARI_PQ_OK        0
#define ROVARI_PQ_FAIL    (-1)
#define ROVARI_PQ_BAD_ARG (-2)

// Parameter sets
#define ROVARI_MLKEM_512     512
#define ROVARI_MLKEM_768     768
#define ROVARI_MLKEM_1024   1024
#define ROVARI_MLDSA_44       44
#define ROVARI_MLDSA_65       65
#define ROVARI_MLDSA_87       87
#define ROVARI_SLHDSA_128S     1
#define ROVARI_SLHDSA_128F     2

// SLH-DSA sizes in bytes, ML-KEM and ML-DSA have MLKEM768_ and MLDSA65_ names
#define SLHDSA_PUBLICKEYBYTES     32u
#define SLHDSA_SECRETKEYBYTES     64u
#define SLHDSA_128S_BYTES       7856u
#define SLHDSA_128F_BYTES      17088u

static uint32_t rovari_pq_stack[PQ_STACK_BYTES / 4] __attribute__((aligned(16)));
__attribute__((unused)) static int rovari_pq_bio_on;

#if PQ_USE_FAST_MEM
__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memcpy(void *dst, const void *src, size_t n)
{
    return rovari_memcpy(dst, src, n);
}

__attribute__((optimize("no-tree-loop-distribute-patterns")))
void *memset(void *dst, int val, size_t n)
{
    return rovari_memset(dst, val, n);
}
#endif

// Used by SLH-DSA and missing from the SDK
__attribute__((weak, optimize("no-tree-loop-distribute-patterns")))
void *memmove(void *dst, const void *src, size_t n)
{
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;

    if (d == s || n == 0)
        return dst;

    if (d < s) {
        while (n--)
            *d++ = *s++;
    } else {
        d += n;
        s += n;
        while (n--)
            *--d = *--s;
    }

    return dst;
}

// Random bytes, returns 0 if good
int randombytes(uint8_t *out, size_t outlen);

#if PQ_USE_TRNG
int randombytes(uint8_t *out, size_t outlen)
{
    static int started;
    uint32_t w[8];

    // Start the TRNG on first use
    if (!started) {
        trng_init();
        started = 1;
    }

    while (outlen > 0) {
        size_t n = outlen < sizeof(w) ? outlen : sizeof(w);

        if (trng_generate(w, 8) != 0)
            return -1;

        memcpy(out, w, n);
        out += n;
        outlen -= n;
    }

    memset(w, 0, sizeof(w));
    return 0;
}
#endif

// Call once at startup, starts the BIO cores
__attribute__((unused))
static int rovari_pq_init(void)
{
#if PQ_USE_COMPOSITE
    // Set the PKE clock before BIO starts
    pke_clock_init();
#endif

#if defined(ROVARI_PQ_BIO) || defined(ROVARI_SLH_BIO)
    rovari_pq_bio_on = rovari_bio_setup() == 0;
    return rovari_pq_bio_on ? ROVARI_PQ_OK : ROVARI_PQ_FAIL;
#else
    return ROVARI_PQ_OK;
#endif
}

// Switch to the library stack and call a function
__attribute__((naked, noinline))
static void rovari_pq_on_stack(__attribute__((unused)) void *arg,
                               __attribute__((unused)) void (*fn)(void *),
                               __attribute__((unused)) void *top)
{
    __asm__ volatile (
        "addi a2, a2, -16\n"
        "sw   ra, 12(a2)\n"
        "sw   sp, 8(a2)\n"
        "mv   sp, a2\n"
        "jalr a1\n"
        "lw   ra, 12(sp)\n"
        "lw   sp, 8(sp)\n"
        "ret\n"
    );
}

// Run a function on the library stack
__attribute__((unused))
static void rovari_pq_run(void (*fn)(void *), void *arg)
{
#if PQ_USE_SCE && (PQ_USE_MLKEM || PQ_USE_MLDSA)
    rovari_sce_keccak_forget();
#endif
#if PQ_USE_SCE && PQ_USE_SLHDSA
    rovari_sce_sha256_ready = 0;
#endif

    rovari_pq_on_stack(arg, fn, &rovari_pq_stack[PQ_STACK_BYTES / 4]);
}

typedef struct {
    int            set;
    int            rc;
    uint8_t       *out;
    uint8_t       *out2;
    const uint8_t *in;
    const uint8_t *key;
    const uint8_t *msg;
    size_t         msg_len;
    const uint8_t *ctx;
    size_t         ctx_len;
    const uint8_t *sig;
    size_t         sig_len;
} rovari_pq_job_t;

#if PQ_USE_MLKEM

static void rovari_kem_keypair_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 512)
        j->rc = rovari_mlkem512_keypair(j->out, j->out2);
    else if (j->set == 768)
        j->rc = rovari_mlkem768_keypair(j->out, j->out2);
    else if (j->set == 1024)
        j->rc = rovari_mlkem1024_keypair(j->out, j->out2);
}

static void rovari_kem_encaps_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 512)
        j->rc = rovari_mlkem512_enc(j->out, j->out2, j->key);
    else if (j->set == 768)
        j->rc = rovari_mlkem768_enc(j->out, j->out2, j->key);
    else if (j->set == 1024)
        j->rc = rovari_mlkem1024_enc(j->out, j->out2, j->key);
}

static void rovari_kem_decaps_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 512)
        j->rc = rovari_mlkem512_dec(j->out, j->in, j->key);
    else if (j->set == 768)
        j->rc = rovari_mlkem768_dec(j->out, j->in, j->key);
    else if (j->set == 1024)
        j->rc = rovari_mlkem1024_dec(j->out, j->in, j->key);
}

// Make a key pair
__attribute__((unused))
static int rovari_kem_keypair(int set, uint8_t *pk, uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = pk, .out2 = sk };

    rovari_pq_run(rovari_kem_keypair_job, &j);
    return j.rc;
}

// Make a ciphertext and a 32 byte shared secret from a public key
__attribute__((unused))
static int rovari_kem_encaps(int set, uint8_t *ct, uint8_t *ss, const uint8_t *pk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = ct, .out2 = ss,
                          .key = pk };

    rovari_pq_run(rovari_kem_encaps_job, &j);
    return j.rc;
}

// Get the shared secret back, a changed ciphertext gives a different secret
__attribute__((unused))
static int rovari_kem_decaps(int set, uint8_t *ss, const uint8_t *ct, const uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = ss, .in = ct,
                          .key = sk };

    rovari_pq_run(rovari_kem_decaps_job, &j);
    return j.rc;
}

#endif

#if PQ_USE_MLDSA

static void rovari_dsa_keypair_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 44)
        j->rc = rovari_mldsa44_keypair(j->out, j->out2);
    else if (j->set == 65)
        j->rc = rovari_mldsa65_keypair(j->out, j->out2);
    else if (j->set == 87)
        j->rc = rovari_mldsa87_keypair(j->out, j->out2);
}

static void rovari_dsa_sign_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 44)
        j->rc = rovari_mldsa44_signature(j->out, j->msg, j->msg_len,
                                         j->ctx, j->ctx_len, j->key);
    else if (j->set == 65)
        j->rc = rovari_mldsa65_signature(j->out, j->msg, j->msg_len,
                                         j->ctx, j->ctx_len, j->key);
    else if (j->set == 87)
        j->rc = rovari_mldsa87_signature(j->out, j->msg, j->msg_len,
                                         j->ctx, j->ctx_len, j->key);
}

static void rovari_dsa_verify_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    if (j->set == 44)
        j->rc = rovari_mldsa44_verify(j->sig, j->msg, j->msg_len,
                                      j->ctx, j->ctx_len, j->key);
    else if (j->set == 65)
        j->rc = rovari_mldsa65_verify(j->sig, j->msg, j->msg_len,
                                      j->ctx, j->ctx_len, j->key);
    else if (j->set == 87)
        j->rc = rovari_mldsa87_verify(j->sig, j->msg, j->msg_len,
                                      j->ctx, j->ctx_len, j->key);
}

// Make a key pair
__attribute__((unused))
static int rovari_dsa_keypair(int set, uint8_t *pk, uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = pk, .out2 = sk };

    rovari_pq_run(rovari_dsa_keypair_job, &j);
    return j.rc;
}

// Sign a message, ctx can be NULL
__attribute__((unused))
static int rovari_dsa_sign(int set, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len, const uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = sig,
                          .msg = msg, .msg_len = msg_len,
                          .ctx = ctx, .ctx_len = ctx_len, .key = sk };

    rovari_pq_run(rovari_dsa_sign_job, &j);
    return j.rc;
}

// Verify a signature, returns 0 if it is good
__attribute__((unused))
static int rovari_dsa_verify(int set, const uint8_t *sig, const uint8_t *msg,
                             size_t msg_len, const uint8_t *ctx, size_t ctx_len,
                             const uint8_t *pk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .sig = sig,
                          .msg = msg, .msg_len = msg_len,
                          .ctx = ctx, .ctx_len = ctx_len, .key = pk };

    rovari_pq_run(rovari_dsa_verify_job, &j);
    return j.rc;
}

#endif

#if PQ_USE_SLHDSA

static const slh_param_t *rovari_slh_params(int set)
{
    if (set == ROVARI_SLHDSA_128S)
        return &slh_dsa_sha2_128s;
    if (set == ROVARI_SLHDSA_128F)
        return &slh_dsa_sha2_128f;
    return NULL;
}

static void rovari_slh_keypair_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    j->rc = slh_keygen(j->out2, j->out, randombytes, rovari_slh_params(j->set)) == 0
            ? ROVARI_PQ_OK : ROVARI_PQ_FAIL;
}

static void rovari_slh_sign_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;
    const slh_param_t *prm = rovari_slh_params(j->set);
    uint8_t rnd[16];

    j->rc = ROVARI_PQ_FAIL;

    if (randombytes(rnd, sizeof(rnd)) != 0)
        return;

    if (slh_sign(j->out, j->msg, j->msg_len, j->ctx, j->ctx_len, j->key,
                 rnd, prm) == slh_sig_sz(prm))
        j->rc = ROVARI_PQ_OK;
}

static void rovari_slh_verify_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    j->rc = slh_verify(j->msg, j->msg_len, j->sig, j->sig_len, j->ctx, j->ctx_len,
                       j->key, rovari_slh_params(j->set)) == 1
            ? ROVARI_PQ_OK : ROVARI_PQ_FAIL;
}

// Make a key pair
__attribute__((unused))
static int rovari_slh_keypair(int set, uint8_t *pk, uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = pk, .out2 = sk };

    if (rovari_slh_params(set) == NULL)
        return ROVARI_PQ_BAD_ARG;

    rovari_pq_run(rovari_slh_keypair_job, &j);
    return j.rc;
}

// Sign a message, ctx can be NULL
__attribute__((unused))
static int rovari_slh_sign(int set, uint8_t *sig, const uint8_t *msg, size_t msg_len,
                           const uint8_t *ctx, size_t ctx_len, const uint8_t *sk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG, .out = sig,
                          .msg = msg, .msg_len = msg_len,
                          .ctx = ctx, .ctx_len = ctx_len, .key = sk };

    if (rovari_slh_params(set) == NULL || ctx_len > 255)
        return ROVARI_PQ_BAD_ARG;

    rovari_pq_run(rovari_slh_sign_job, &j);
    return j.rc;
}

// Verify a signature, returns 0 if it is good
__attribute__((unused))
static int rovari_slh_verify(int set, const uint8_t *sig, size_t sig_len,
                             const uint8_t *msg, size_t msg_len,
                             const uint8_t *ctx, size_t ctx_len, const uint8_t *pk)
{
    rovari_pq_job_t j = { .set = set, .rc = ROVARI_PQ_BAD_ARG,
                          .sig = sig, .sig_len = sig_len,
                          .msg = msg, .msg_len = msg_len,
                          .ctx = ctx, .ctx_len = ctx_len, .key = pk };

    if (rovari_slh_params(set) == NULL || ctx_len > 255)
        return ROVARI_PQ_BAD_ARG;

    rovari_pq_run(rovari_slh_verify_job, &j);
    return j.rc;
}

#endif

#if PQ_USE_COMPOSITE

static void rovari_hybrid_verify_job(void *p)
{
    rovari_pq_job_t *j = (rovari_pq_job_t *)p;

    j->rc = rovari_composite_verify(j->key, COMPOSITE_PK_BYTES,
                                    j->msg, (uint32_t)j->msg_len,
                                    j->ctx, (uint32_t)j->ctx_len,
                                    j->sig, (uint32_t)j->sig_len);
}

// Verify ML-DSA-65 with ECDSA P-256, returns 0 if both are good
__attribute__((unused))
static int rovari_hybrid_verify(const uint8_t *sig, size_t sig_len,
                                const uint8_t *msg, size_t msg_len,
                                const uint8_t *ctx, size_t ctx_len, const uint8_t *pk)
{
    rovari_pq_job_t j = { .rc = ROVARI_PQ_BAD_ARG, .sig = sig, .sig_len = sig_len,
                          .msg = msg, .msg_len = msg_len,
                          .ctx = ctx, .ctx_len = ctx_len, .key = pk };

    rovari_pq_run(rovari_hybrid_verify_job, &j);
    return j.rc;
}

#endif

#endif
