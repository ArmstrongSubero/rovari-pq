/*
 * main.c
 * NIST ACVP test cases for ML-KEM and ML-DSA
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

// Part of the test cases to build, 1 to 9
#define PQ_ACVP_PART     1

// Speed ups, 1 for on and 0 for off
#define PQ_KECCAK_ASM    1
#define PQ_SCE_KECCAK    1
#define PQ_NTT_ASM       1
#define PQ_KEM_NTT_ASM   1
#define PQ_FAST_MEM      1
#define PQ_BIO           1

// Library optimisation, 0 keeps the build level
#define PQ_LIB_OPT       3

#if PQ_KECCAK_ASM
#define ROVARI_PQ_KECCAK_ASM
#endif
#if PQ_SCE_KECCAK
#define ROVARI_PQ_SCE_KECCAK
#endif
#if PQ_NTT_ASM
#define ROVARI_PQ_NTT_ASM
#endif
#if PQ_KEM_NTT_ASM
#define ROVARI_PQ_KEM_NTT_ASM
#endif
#if PQ_FAST_MEM
#define ROVARI_PQ_FAST_MEM
#endif
#if PQ_BIO
#define ROVARI_PQ_BIO
#endif

// Build all parameter sets
#define ROVARI_PQ_ALL_SETS

#include "bao.h"
#include "hardware/sha.h"
#include <string.h>

#if PQ_LIB_OPT == 2
#pragma GCC push_options
#pragma GCC optimize("O2")
#elif PQ_LIB_OPT == 3
#pragma GCC push_options
#pragma GCC optimize("O3")
#endif

#include "../pq_bench/mlkem/mlkem_all.c"
#include "../pq_bench/mldsa/mldsa_all.c"

#if PQ_LIB_OPT == 2 || PQ_LIB_OPT == 3
#pragma GCC pop_options
#endif
#include "../pq_bench/mlkem/mlkem_all.h"
#include "../pq_bench/mldsa/mldsa_all.h"

#if PQ_NTT_ASM
#include "../pq_bench/rovari_ntt/mldsa_rv32im_asm.inc"
#endif

static int acvp_sha256(const uint8_t *data, uint32_t len, uint8_t out[32])
{
    sha256_ctx_t ctx;

    if (sha256_stream_init(&ctx) != SHA_OK)
        return -1;
    if (sha256_stream_update(&ctx, data, len) != SHA_OK)
        return -1;
    if (sha256_stream_final(&ctx, out) != SHA_OK)
        return -1;

    return 0;
}

#include "acvp_run.h"

#define ACVP_STR_(x) #x
#define ACVP_STR(x) ACVP_STR_(x)
#define ACVP_FILE_(n) acvp_part##n.h
#define ACVP_FILE(n) ACVP_FILE_(n)
#include ACVP_STR(ACVP_FILE(PQ_ACVP_PART))

#define PQ_STACK_BYTES   (192u * 1024u)

static uint32_t s_pq_stack[PQ_STACK_BYTES / 4] __attribute__((aligned(16)));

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

// NIST supplies the random values
int randombytes(uint8_t *out, size_t outlen)
{
    (void)out;
    (void)outlen;
    return -1;
}

// Run a function on its own stack
__attribute__((naked, noinline))
static void pq_call_on_stack(__attribute__((unused)) void *arg,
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

typedef struct {
    const acvp_case_t *c;
    int                ok;
} pq_job_t;

static void pq_job(void *p)
{
    pq_job_t *j = (pq_job_t *)p;

    j->ok = acvp_case_ok(j->c);
}

int main(void)
{
    uint32_t pass = 0;

    // Set up the board
    bao_init();
    sha256_init();

    mini_printf("\r\npq_acvp, NIST ACVP cases for ML-KEM-512, 768, 1024 and ML-DSA-44, 65, 87\r\n");
    mini_printf("part %u of %u, %u cases\r\n", (uint32_t)ACVP_PART,
                (uint32_t)ACVP_PARTS, (uint32_t)ACVP_CASES);
    mini_printf("Keccak on the CPU in %s, on the SCE %s\r\n",
                PQ_KECCAK_ASM ? "RV32 assembly" : "portable C",
                PQ_SCE_KECCAK ? "on" : "off");
    mini_printf("NTT in assembly, ML-DSA %s, ML-KEM %s\r\n",
                PQ_NTT_ASM ? "on" : "off", PQ_KEM_NTT_ASM ? "on" : "off");
    mini_printf("memcpy and memset %s\r\n", PQ_FAST_MEM ? "word at a time" : "SDK");
    mini_printf("cycle counter %u per microsecond\r\n", cycles_per_us());

    // Start BIO after the clock is measured
#if PQ_BIO
    if (rovari_bio_setup() == 0)
        mini_printf("BIO cores on, matrix streams on four cores at 700 MHz\r\n");
    else
        mini_printf("BIO cores did not start, running without them\r\n");
#else
    mini_printf("BIO cores off\r\n");
#endif
    mini_printf("libraries at %s\r\n\r\n",
                PQ_LIB_OPT == 3 ? "-O3" : PQ_LIB_OPT == 2 ? "-O2" : "the build's level");

    // Run the cases and count the passes
    for (uint32_t i = 0; i < ACVP_CASES; i++) {
        pq_job_t j;

        j.c = &s_cases[i];
        j.ok = 0;
        pq_call_on_stack(&j, pq_job, &s_pq_stack[PQ_STACK_BYTES / 4]);

        if (j.ok)
            pass++;

        mini_printf("%s tg %u tc %u %s\r\n", j.c->name, (uint32_t)j.c->tg,
                    (uint32_t)j.c->tc, j.ok ? "PASS" : "FAIL");
    }

    mini_printf("\r\npq_acvp part %u of %u done, %u of %u PASS\r\n",
                (uint32_t)ACVP_PART, (uint32_t)ACVP_PARTS, pass,
                (uint32_t)ACVP_CASES);

    while (1) {
        delay_ms(1000);
    }

    return 0;
}
