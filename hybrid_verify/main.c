/*
 * main.c
 * ML-DSA-65 with ECDSA P-256 as one signature
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#define PQ_KECCAK_ASM    1
#define PQ_SCE_KECCAK    1
#define PQ_NTT_ASM       1
#define PQ_FAST_MEM      1
#define PQ_BIO           1

// Library optimisation, 0 keeps the build level
#define PQ_LIB_OPT       3

// Run ML-DSA while the PKE is busy
#define HV_PKE_OVERLAP   1

// Timed runs
#define HV_RUNS          20

#if PQ_KECCAK_ASM
#define ROVARI_PQ_KECCAK_ASM
#endif
#if PQ_SCE_KECCAK
#define ROVARI_PQ_SCE_KECCAK
#endif
#if PQ_NTT_ASM
#define ROVARI_PQ_NTT_ASM
#endif
#if PQ_FAST_MEM
#define ROVARI_PQ_FAST_MEM
#endif
#if PQ_BIO
#define ROVARI_PQ_BIO
#define ROVARI_BIO_SLOTS 8u
#endif

#include "bao.h"
#include "hardware/sha.h"
#include "hardware/sign.h"
#include "hardware/pke.h"
#include <string.h>

#if PQ_LIB_OPT == 2
#pragma GCC push_options
#pragma GCC optimize("O2")
#elif PQ_LIB_OPT == 3
#pragma GCC push_options
#pragma GCC optimize("O3")
#endif

#include "../pq_bench/mldsa/mldsa_native.c"

#if PQ_LIB_OPT == 2 || PQ_LIB_OPT == 3
#pragma GCC pop_options
#endif

#include "../pq_bench/mldsa/mldsa_native.h"

#if PQ_NTT_ASM
#include "../pq_bench/rovari_ntt/mldsa_rv32im_asm.inc"
#endif

#define COMPOSITE_OVERLAP HV_PKE_OVERLAP
#include "composite.h"
#include "composite_vectors.h"

#define HV_STACK_BYTES   (128u * 1024u)

static uint32_t s_hv_stack[HV_STACK_BYTES / 4] __attribute__((aligned(16)));

static uint8_t s_image[HV_IMAGE_BYTES];
static uint8_t s_pk[COMPOSITE_PK_BYTES + 1];
static uint8_t s_sig[COMPOSITE_SIG_MAX + 2];
static uint8_t s_msg[64];
static uint8_t s_ctx[256];

#if PQ_FAST_MEM
// Faster memcpy and memset for the whole program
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

// Unused when verifying
int randombytes(uint8_t *out, size_t outlen)
{
    (void)out;
    (void)outlen;
    return -1;
}

// Run a function on its own stack
__attribute__((naked, noinline))
static void hv_call_on_stack(__attribute__((unused)) void *arg,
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

typedef enum {
    HV_JOB_COMPOSITE = 0,
    HV_JOB_MLDSA,
    HV_JOB_ECDSA,
    HV_JOB_HASH,
} hv_kind_t;

typedef struct {
    hv_kind_t      kind;
    const uint8_t *pk;
    uint32_t       pk_len;
    const uint8_t *msg;
    uint32_t       msg_len;
    const uint8_t *ctx;
    uint32_t       ctx_len;
    const uint8_t *sig;
    uint32_t       sig_len;
    int            rc;
    uint32_t       cycles;
} hv_job_t;

static inline uint32_t hv_cycles(void)
{
    uint32_t c;

    __asm__ volatile ("csrr %0, " BAO_CSR_CYCLE : "=r"(c));
    return c;
}

static void hv_job(void *p)
{
    hv_job_t *j = (hv_job_t *)p;
    uint8_t rep[COMPOSITE_REP_MAX];
    uint8_t rs[64];
    uint32_t rep_len = 0;
    uint32_t t0;

    if (j->kind == HV_JOB_COMPOSITE) {
        t0 = hv_cycles();
        j->rc = rovari_composite_verify(j->pk, j->pk_len, j->msg, j->msg_len,
                                        j->ctx, j->ctx_len, j->sig, j->sig_len);
        j->cycles = hv_cycles() - t0;
        return;
    }

    if (j->kind == HV_JOB_HASH) {
        t0 = hv_cycles();
        j->rc = composite_representative(j->msg, j->msg_len, j->ctx, j->ctx_len,
                                         rep, &rep_len);
        j->cycles = hv_cycles() - t0;
        return;
    }

    j->rc = composite_representative(j->msg, j->msg_len, j->ctx, j->ctx_len,
                                     rep, &rep_len);
    if (j->rc != 0)
        return;

    if (j->kind == HV_JOB_ECDSA) {
        j->rc = composite_der_to_rs(j->sig + COMPOSITE_MLDSA_SIG,
                                    j->sig_len - COMPOSITE_MLDSA_SIG, rs);
        if (j->rc != 0)
            return;

        t0 = hv_cycles();
        j->rc = ecdsa_verify(PKE_SECP256R1, j->pk + COMPOSITE_MLDSA_PK + 1,
                             SIGN_SHA256, rep, rep_len, rs);
        j->cycles = hv_cycles() - t0;

#if PQ_SCE_KECCAK
        rovari_sce_keccak_forget();
#endif
        return;
    }

    t0 = hv_cycles();
    j->rc = rovari_mldsa65_verify(j->sig, rep, rep_len, composite_label,
                                  COMPOSITE_LABEL_LEN, j->pk);
    j->cycles = hv_cycles() - t0;
}

static void hv_run(hv_job_t *j)
{
    hv_call_on_stack(j, hv_job, &s_hv_stack[HV_STACK_BYTES / 4]);
}

// Fill the 64 KB test image
static void hv_fill_image(void)
{
    uint32_t x = 0x2545F491u;

    for (uint32_t i = 0; i < HV_IMAGE_BYTES; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        s_image[i] = (uint8_t)x;
    }
}

static void hv_job_from_case(hv_job_t *j, const hv_case_t *c, hv_kind_t kind)
{
    j->kind = kind;
    j->pk = c->pk;
    j->pk_len = c->pk_len;
    j->msg = c->image ? s_image : c->msg;
    j->msg_len = c->msg_len;
    j->ctx = c->ctx;
    j->ctx_len = c->ctx_len;
    j->sig = c->sig;
    j->sig_len = c->sig_len;
    j->rc = 0;
    j->cycles = 0;
}

static uint32_t s_pass;
static uint32_t s_total;

static void hv_report(const char *name, int ok)
{
    s_total++;
    s_pass += ok ? 1u : 0u;
    mini_printf("%s %s\r\n", name, ok ? "PASS" : "FAIL");
}

// Change one thing and expect a failure
static void hv_reject_from(uint32_t base, const char *name,
                           void (*change)(hv_job_t *), int want)
{
    const hv_case_t *c = &hv_cases[base];
    hv_job_t j;

    memcpy(s_pk, c->pk, c->pk_len);
    memcpy(s_sig, c->sig, c->sig_len);
    memcpy(s_msg, c->msg, c->msg_len);
    memcpy(s_ctx, c->ctx, c->ctx_len);

    hv_job_from_case(&j, c, HV_JOB_COMPOSITE);
    j.pk = s_pk;
    j.sig = s_sig;
    j.msg = s_msg;
    j.ctx = s_ctx;

    change(&j);
    hv_run(&j);
    hv_report(name, j.rc == want);
}

static void hv_reject(const char *name, void (*change)(hv_job_t *), int want)
{
    hv_reject_from(1, name, change, want);
}

static void ch_mldsa_sig(hv_job_t *j)   { (void)j; s_sig[100] ^= 0x01; }
static void ch_mldsa_hint(hv_job_t *j)  { (void)j; s_sig[COMPOSITE_MLDSA_SIG - 1] ^= 0x01; }
static void ch_ecdsa_r(hv_job_t *j)     { (void)j; s_sig[COMPOSITE_MLDSA_SIG + 10] ^= 0x01; }
static void ch_ecdsa_s(hv_job_t *j)     { s_sig[j->sig_len - 1] ^= 0x01; }
static void ch_message(hv_job_t *j)     { (void)j; s_msg[0] ^= 0x01; }
static void ch_msg_short(hv_job_t *j)   { j->msg_len--; }
static void ch_context(hv_job_t *j)     { (void)j; s_ctx[0] ^= 0x01; }
static void ch_ctx_none(hv_job_t *j)    { j->ctx_len = 0; }
static void ch_ctx_long(hv_job_t *j)    { j->ctx_len = 256; }
static void ch_mldsa_rho(hv_job_t *j)   { (void)j; s_pk[0] ^= 0x01; }
static void ch_mldsa_t1(hv_job_t *j)    { (void)j; s_pk[1000] ^= 0x01; }
static void ch_ec_point(hv_job_t *j)    { (void)j; s_pk[COMPOSITE_PK_BYTES - 1] ^= 0x01; }
static void ch_ec_prefix(hv_job_t *j)   { (void)j; s_pk[COMPOSITE_MLDSA_PK] = 0x02; }
static void ch_pk_short(hv_job_t *j)    { j->pk_len--; }
static void ch_pk_long(hv_job_t *j)     { j->pk_len++; }
static void ch_sig_short(hv_job_t *j)   { j->sig_len--; }
static void ch_sig_no_ec(hv_job_t *j)   { j->sig_len = COMPOSITE_MLDSA_SIG; }
static void ch_der_tag(hv_job_t *j)     { (void)j; s_sig[COMPOSITE_MLDSA_SIG] = 0x31; }

static void ch_der_trailing(hv_job_t *j)
{
    s_sig[j->sig_len] = 0x00;
    j->sig_len++;
}

// Add a leading zero that DER forbids
static void ch_der_padded(hv_job_t *j)
{
    uint8_t *der = s_sig + COMPOSITE_MLDSA_SIG;
    uint32_t len = j->sig_len - COMPOSITE_MLDSA_SIG;
    uint32_t at = 2;

    if (der[at + 1] != 32)
        at += 2u + der[at + 1];

    if (der[at + 1] != 32 || len >= COMPOSITE_DER_MAX)
        return;

    for (uint32_t i = len; i > at + 2; i--)
        der[i] = der[i - 1];

    der[at + 2] = 0x00;
    der[at + 1]++;
    der[1]++;
    j->sig_len++;
}

// ECDSA part of another signature
static void ch_ecdsa_other(hv_job_t *j)
{
    const hv_case_t *o = &hv_cases[0];
    uint32_t n = o->sig_len - COMPOSITE_MLDSA_SIG;

    memcpy(s_sig + COMPOSITE_MLDSA_SIG, o->sig + COMPOSITE_MLDSA_SIG, n);
    j->sig_len = COMPOSITE_MLDSA_SIG + n;
}

// ML-DSA part of another signature
static void ch_mldsa_other(hv_job_t *j)
{
    (void)j;
    memcpy(s_sig, hv_cases[0].sig, COMPOSITE_MLDSA_SIG);
}

static void ch_nothing(hv_job_t *j)     { (void)j; }

typedef struct {
    uint32_t least;
    uint32_t most;
    uint64_t sum;
    uint32_t bad;
} hv_stat_t;

static void hv_time(const char *name, const hv_case_t *c, hv_kind_t kind,
                    hv_stat_t *st)
{
    hv_job_t j;

    st->least = 0xFFFFFFFFu;
    st->most = 0;
    st->sum = 0;
    st->bad = 0;

    for (uint32_t run = 1; run <= HV_RUNS; run++) {
        hv_job_from_case(&j, c, kind);
        hv_run(&j);

        if (j.rc != 0)
            st->bad++;

        if (j.cycles < st->least)
            st->least = j.cycles;
        if (j.cycles > st->most)
            st->most = j.cycles;
        st->sum += j.cycles;

        mini_printf("  %s run %u of %u, %u cycles\r\n", name, run,
                    (uint32_t)HV_RUNS, j.cycles);
    }
}

static void hv_print_stat(const char *name, const hv_stat_t *st, uint32_t per_us)
{
    uint32_t mean = (uint32_t)(st->sum / HV_RUNS);
    uint32_t us = mean / per_us;

    mini_printf("%s\r\n", name);
    mini_printf("  cycles least %u, mean %u, most %u\r\n", st->least, mean, st->most);
    mini_printf("  mean time %u.%03u ms, failed runs %u\r\n", us / 1000u, us % 1000u,
                st->bad);
}

int main(void)
{
    hv_stat_t st_all, st_hash, st_ecdsa, st_mldsa, st_image, st_image_hash;
    uint32_t per_us;
    hv_job_t j;

    // Set up the board
    bao_init();
    sha256_init();

    mini_printf("\r\nhybrid_verify, ML-DSA-65 with ECDSA P-256, RFC 10073\r\n");
    mini_printf("id-MLDSA65-ECDSA-P256-SHA512\r\n");
    mini_printf("Keccak on the CPU in %s, on the SCE %s\r\n",
                PQ_KECCAK_ASM ? "RV32 assembly" : "portable C",
                PQ_SCE_KECCAK ? "on" : "off");
    mini_printf("ML-DSA NTT %s\r\n", PQ_NTT_ASM ? "RV32IM assembly" : "portable C");
    mini_printf("memcpy and memset %s\r\n", PQ_FAST_MEM ? "word at a time" : "SDK");
#if PQ_LIB_OPT == 2 || PQ_LIB_OPT == 3
    mini_printf("library at -O%u\r\n", (uint32_t)PQ_LIB_OPT);
#else
    mini_printf("library at the build's level\r\n");
#endif

    // Set the PKE clock before BIO starts
    pke_clock_init();
    mini_printf("PKE clock set up\r\n");

    per_us = cycles_per_us();
    mini_printf("cycle counter %u per microsecond\r\n", per_us);

    // Start BIO after the clock is measured
#if PQ_BIO
    if (rovari_bio_setup() == 0)
        mini_printf("BIO cores on, the ML-DSA matrix runs on four cores at 700 MHz\r\n");
    else
        mini_printf("BIO cores did not start, running without them\r\n");
#else
    mini_printf("BIO cores off\r\n");
#endif

    // Make the test image
    hv_fill_image();

    mini_printf("\r\nPart 1, signatures that have to verify\r\n");

    // Good signatures
    for (uint32_t i = 0; i < HV_CASES; i++) {
        hv_job_from_case(&j, &hv_cases[i], HV_JOB_COMPOSITE);
        hv_run(&j);
        hv_report(hv_cases[i].name, j.rc == COMPOSITE_OK);
    }

    mini_printf("\r\nPart 2, an RFC vector with one change, has to be rejected\r\n");

    hv_reject("unchanged copy still verifies", ch_nothing, COMPOSITE_OK);
    hv_reject("one bit of the ML-DSA signature", ch_mldsa_sig, COMPOSITE_BAD);
    hv_reject("one bit of the ML-DSA hint", ch_mldsa_hint, COMPOSITE_BAD);
    hv_reject("one bit of ECDSA r", ch_ecdsa_r, COMPOSITE_BAD);
    hv_reject("one bit of ECDSA s", ch_ecdsa_s, COMPOSITE_BAD);
    hv_reject("ECDSA part from another signature", ch_ecdsa_other, COMPOSITE_BAD);
    hv_reject("ML-DSA part from another signature", ch_mldsa_other, COMPOSITE_BAD);
    hv_reject("one bit of the message", ch_message, COMPOSITE_BAD);
    hv_reject("message one byte short", ch_msg_short, COMPOSITE_BAD);
    hv_reject("one bit of the context", ch_context, COMPOSITE_BAD);
    hv_reject("context left out", ch_ctx_none, COMPOSITE_BAD);
    hv_reject("context of 256 bytes", ch_ctx_long, COMPOSITE_ERR_ARG);
    hv_reject("one bit of rho in the ML-DSA key", ch_mldsa_rho, COMPOSITE_BAD);
    hv_reject("one bit of t1 in the ML-DSA key", ch_mldsa_t1, COMPOSITE_BAD);
    hv_reject("P-256 point not on the curve", ch_ec_point, COMPOSITE_BAD);
    hv_reject("P-256 point without its 04 byte", ch_ec_prefix, COMPOSITE_BAD);
    hv_reject("public key one byte short", ch_pk_short, COMPOSITE_BAD);
    hv_reject("public key one byte long", ch_pk_long, COMPOSITE_BAD);
    hv_reject("signature one byte short", ch_sig_short, COMPOSITE_BAD);
    hv_reject("signature without its ECDSA part", ch_sig_no_ec, COMPOSITE_BAD);
    hv_reject("DER with a wrong first byte", ch_der_tag, COMPOSITE_BAD);
    hv_reject("DER with a byte after the end", ch_der_trailing, COMPOSITE_BAD);
    hv_reject_from(0, "DER with a padded integer", ch_der_padded, COMPOSITE_BAD);
    hv_reject("unchanged copy verifies again", ch_nothing, COMPOSITE_OK);

    mini_printf("\r\nPart 3, timing, %u runs each\r\n", (uint32_t)HV_RUNS);

    hv_time("hybrid verify", &hv_cases[0], HV_JOB_COMPOSITE, &st_all);
    hv_time("SHA-512 and M'", &hv_cases[0], HV_JOB_HASH, &st_hash);
    hv_time("ECDSA P-256 part by itself", &hv_cases[0], HV_JOB_ECDSA, &st_ecdsa);
    hv_time("ML-DSA-65 part by itself", &hv_cases[0], HV_JOB_MLDSA, &st_mldsa);
    hv_time("hybrid verify, 64 KB image", &hv_cases[HV_CASES - 1], HV_JOB_COMPOSITE,
            &st_image);
    hv_time("SHA-512 of the 64 KB image", &hv_cases[HV_CASES - 1], HV_JOB_HASH,
            &st_image_hash);

    mini_printf("\r\nSummary, CPU at %u cycles per microsecond\r\n", per_us);
    hv_print_stat("Hybrid verify, 44 byte message", &st_all, per_us);
    hv_print_stat("  of which SHA-512 and M'", &st_hash, per_us);
    hv_print_stat("ECDSA P-256 part by itself", &st_ecdsa, per_us);
    hv_print_stat("ML-DSA-65 part by itself", &st_mldsa, per_us);
    hv_print_stat("Hybrid verify, 64 KB image", &st_image, per_us);
    hv_print_stat("  of which SHA-512 of the image and M'", &st_image_hash, per_us);

    mini_printf("ML-DSA ran during the PKE in %u hybrid verifies\r\n",
                composite_overlaps);

    hv_report("All timed runs correct",
              st_all.bad + st_hash.bad + st_ecdsa.bad + st_mldsa.bad +
              st_image.bad + st_image_hash.bad == 0);

    mini_printf("\r\nhybrid_verify done, %u of %u PASS\r\n", s_pass, s_total);

    while (1)
        delay_ms(1000);
}
