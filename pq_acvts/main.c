/*
 * main.c
 * NIST ACVTS answers for ML-KEM and ML-DSA over serial
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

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

#include "acvts_hash.h"
#include "acvts_run.h"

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

// Input slots filled from the PC
typedef struct {
    char     name;
    uint8_t *buf;
    uint32_t room;
    uint32_t len;
} slot_t;

#define CONSOLE     2u
#define LINE_MAX    1280u
#define IN_BYTES    8256u
#define BLOCK_MAX   512u

static uint8_t s_in_key[5120];
static uint8_t s_in_msg[IN_BYTES];
static uint8_t s_in_ctx[256];
static uint8_t s_in_rnd[64];
static uint8_t s_in_sig[5120];

static slot_t s_slots[] = {
    { 'K', s_in_key, sizeof(s_in_key), 0 },
    { 'I', s_in_msg, sizeof(s_in_msg), 0 },
    { 'X', s_in_ctx, sizeof(s_in_ctx) - 1u, 0 },
    { 'R', s_in_rnd, sizeof(s_in_rnd), 0 },
    { 'S', s_in_sig, sizeof(s_in_sig), 0 },
};

#define SLOTS (sizeof(s_slots) / sizeof(s_slots[0]))

static acvts_job_t s_job;
static char s_line[LINE_MAX];
static char s_reply[LINE_MAX];
static uint32_t s_reply_len;
static int s_bio_on;

static uint64_t cycles_now(void)
{
    uint32_t hi_a;
    uint32_t lo;
    uint32_t hi_b;

    do {
        __asm__ volatile ("csrr %0, " BAO_CSR_CYCLEH : "=r"(hi_a));
        __asm__ volatile ("csrr %0, " BAO_CSR_CYCLE  : "=r"(lo));
        __asm__ volatile ("csrr %0, " BAO_CSR_CYCLEH : "=r"(hi_b));
    } while (hi_a != hi_b);

    return ((uint64_t)hi_b << 32) | lo;
}

static uint32_t crc32(const char *p, uint32_t len)
{
    uint32_t c = 0xFFFFFFFFu;

    for (uint32_t i = 0; i < len; i++) {
        c ^= (uint8_t)p[i];
        for (int k = 0; k < 8; k++)
            c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
    }

    return ~c;
}

static void put_char(char c)
{
    if (s_reply_len < LINE_MAX)
        s_reply[s_reply_len++] = c;
}

static void put_text(const char *s)
{
    while (*s != '\0')
        put_char(*s++);
}

static void put_byte(uint8_t b)
{
    static const char digits[] = "0123456789ABCDEF";

    put_char(digits[b >> 4]);
    put_char(digits[b & 15u]);
}

static void put_number(uint32_t v)
{
    char tmp[10];
    int n = 0;

    do {
        tmp[n++] = (char)('0' + v % 10u);
        v /= 10u;
    } while (v != 0u);

    while (n > 0)
        put_char(tmp[--n]);
}

static void send_reply(void)
{
    uint32_t c;

    put_char(' ');
    c = crc32(s_reply, s_reply_len);
    put_byte((uint8_t)(c >> 24));
    put_byte((uint8_t)(c >> 16));
    put_byte((uint8_t)(c >> 8));
    put_byte((uint8_t)c);
    put_text("\r\n");

    for (uint32_t i = 0; i < s_reply_len; i++)
        uart_putc(CONSOLE, s_reply[i]);
}

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

// Read a number and move past it
static int take_number(const char **p, uint32_t *v)
{
    const char *s = *p;
    uint32_t n = 0;

    if (*s++ != ' ' || *s < '0' || *s > '9')
        return -1;

    while (*s >= '0' && *s <= '9') {
        if (n > 100000u)
            return -1;
        n = n * 10u + (uint32_t)(*s++ - '0');
    }

    *v = n;
    *p = s;

    return 0;
}

static slot_t *find_slot(char name)
{
    for (uint32_t i = 0; i < SLOTS; i++)
        if (s_slots[i].name == name)
            return &s_slots[i];

    return NULL;
}

static void forget_inputs(void)
{
    for (uint32_t i = 0; i < SLOTS; i++)
        s_slots[i].len = 0;
    memset(&s_job, 0, sizeof(s_job));
}

static void job_on_stack(void *p)
{
    acvts_job_t *j = (acvts_job_t *)p;
    uint64_t t0 = cycles_now();

    j->rc = acvts_answer(j);
    j->cycles = (uint32_t)(cycles_now() - t0);
}

static void cmd_hello(void)
{
    put_text("+ pq_acvts 1 keccak ");
    put_text(PQ_KECCAK_ASM ? "asm" : "c");
    put_text(" sce ");
    put_text(PQ_SCE_KECCAK ? "on" : "off");
    put_text(" ntt ");
    put_text(PQ_NTT_ASM && PQ_KEM_NTT_ASM ? "asm" : "c");
    put_text(" bio ");
    put_text(s_bio_on ? "on" : "off");
    put_text(" opt ");
    put_number(PQ_LIB_OPT);
    put_text(" mhz ");
    put_number(cycles_per_us());
}

// Store bytes in an input slot
static void cmd_write(const char *p)
{
    slot_t *s;
    uint32_t off;
    uint32_t n = 0;

    if (p[0] != ' ' || (s = find_slot(p[1])) == NULL) {
        put_text("- slot");
        return;
    }

    // Where the bytes go
    p += 2;
    if (take_number(&p, &off) != 0 || *p++ != ' ' || off > s->len) {
        put_text("- order");
        return;
    }

    // Turn hex into bytes
    while (*p != '\0') {
        int hi = hex_digit(p[0]);
        int lo = hi < 0 ? -1 : hex_digit(p[1]);

        if (lo < 0 || off + n >= s->room) {
            put_text("- data");
            return;
        }
        s->buf[off + n] = (uint8_t)((hi << 4) | lo);
        n++;
        p += 2;
    }

    s->len = off + n;
    put_text("+ ");
    put_number(s->len);
}

static void cmd_go(const char *p)
{
    uint32_t v[10];

    // Read the ten numbers
    for (int i = 0; i < 10; i++) {
        if (take_number(&p, &v[i]) != 0) {
            put_text("- numbers");
            return;
        }
    }

    // Check that all the inputs arrived
    for (uint32_t i = 0; i < SLOTS; i++) {
        if (s_slots[i].len != v[5 + i]) {
            put_text("- lengths");
            return;
        }
    }

    // Fill in the job
    s_job.kind = v[0];
    s_job.set = v[1];
    s_job.mode = v[2];
    s_job.hash = (int)v[3];
    s_job.seedkey = v[4];
    s_job.key = s_in_key;
    s_job.key_len = v[5];
    s_job.in = s_in_msg;
    s_job.in_len = v[6];
    s_job.ctx = s_in_ctx;
    s_job.ctx_len = v[7];
    s_job.rnd = s_in_rnd;
    s_job.rnd_len = v[8];
    s_job.sig = s_in_sig;
    s_job.sig_len = v[9];

    // Clear the old answer
    memset(s_out_a, 0, sizeof(s_out_a));
    memset(s_out_b, 0, sizeof(s_out_b));

    // Work out the answer
    pq_call_on_stack(&s_job, job_on_stack, &s_pq_stack[PQ_STACK_BYTES / 4]);

    // Say what went wrong
    if (s_job.rc != ACVTS_OK) {
        put_text("- answer ");
        put_number((uint32_t)s_job.rc);
        return;
    }

    // Send back lengths, verdict and time
    put_text("+ ");
    put_number(s_job.a_len);
    put_char(' ');
    put_number(s_job.b_len);
    put_char(' ');
    put_number(s_job.valid);
    put_char(' ');
    put_number(s_job.cycles / cycles_per_us());
}

static void cmd_out(const char *p)
{
    const uint8_t *b;
    uint32_t len;
    uint32_t off;
    uint32_t n;

    if (p[0] != ' ' || (p[1] != 'A' && p[1] != 'B')) {
        put_text("- slot");
        return;
    }

    b = p[1] == 'A' ? s_out_a : s_out_b;
    len = p[1] == 'A' ? s_job.a_len : s_job.b_len;
    p += 2;

    if (take_number(&p, &off) != 0 || take_number(&p, &n) != 0
        || n > BLOCK_MAX || off > len || n > len - off) {
        put_text("- range");
        return;
    }

    put_text("+ ");
    for (uint32_t i = 0; i < n; i++)
        put_byte(b[off + i]);
}

// Check a line and run its command
static void run_line(char *line, uint32_t len)
{
    uint32_t want = 0;

    s_reply_len = 0;

    // Too short to be a command
    if (len < 14u || line[0] != '#' || line[len - 9u] != ' ') {
        put_text("#-- - line");
        send_reply();
        return;
    }

    // Read the CRC at the end
    for (uint32_t i = len - 8u; i < len; i++) {
        int d = hex_digit(line[i]);

        if (d < 0) {
            put_text("#-- - line");
            send_reply();
            return;
        }
        want = (want << 4) | (uint32_t)d;
    }

    // Ask for it again if damaged
    if (crc32(line, len - 8u) != want) {
        put_text("#-- - crc");
        send_reply();
        return;
    }

    // Repeat the command number
    line[len - 9u] = '\0';
    put_char('#');
    put_char(line[1]);
    put_char(line[2]);
    put_char(' ');

    // Run the command
    switch (line[4]) {
    case 'H':
        cmd_hello();
        break;
    case 'C':
        forget_inputs();
        put_char('+');
        break;
    case 'W':
        cmd_write(line + 5);
        break;
    case 'G':
        cmd_go(line + 5);
        break;
    case 'O':
        cmd_out(line + 5);
        break;
    default:
        put_text("- command");
        break;
    }

    send_reply();
}

int main(void)
{
    uint32_t len = 0;
    int too_long = 0;

    // Set up the board
    bao_init();
    sha256_init();

    mini_printf("\r\npq_acvts, answers NIST ACVTS questions for ML-KEM and ML-DSA\r\n");
    mini_printf("cycle counter %u per microsecond\r\n", cycles_per_us());

    // Start BIO after the clock is measured
#if PQ_BIO
    s_bio_on = rovari_bio_setup() == 0;
#endif
    mini_printf("BIO cores %s\r\n", s_bio_on ? "on" : "off");
    mini_printf("ready for acvts_pc.py\r\n");

    while (1) {
        char c;

        // Wait for a character
        if (!uart_is_readable(CONSOLE))
            continue;

        c = uart_getc(CONSOLE);

        // A new command starts here
        if (c == '#') {
            len = 0;
            too_long = 0;
        }

        // Run the line when it ends
        if (c == '\r' || c == '\n') {
            if (len != 0u && !too_long)
                run_line(s_line, len);
            len = 0;
            too_long = 0;
        } else if (len + 1u < LINE_MAX) {
            s_line[len++] = c;
        } else {
            too_long = 1;
        }
    }

    return 0;
}
