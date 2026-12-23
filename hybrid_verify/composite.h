/*
 * composite.h
 * Verifies ML-DSA-65 with ECDSA P-256, RFC 10073
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ROVARI_COMPOSITE_H
#define ROVARI_COMPOSITE_H

#include <stdint.h>
#include <string.h>
#include "hardware/sha.h"
#include "hardware/sign.h"
#include "hardware/pke.h"
#include "hardware/regs/sce.h"

#define COMPOSITE_OK         0
#define COMPOSITE_BAD      (-1)
#define COMPOSITE_ERR_ARG  (-2)
#define COMPOSITE_ERR_HW   (-3)

#define COMPOSITE_MLDSA_PK    1952u
#define COMPOSITE_MLDSA_SIG   3309u
#define COMPOSITE_EC_POINT    65u
#define COMPOSITE_PK_BYTES    (COMPOSITE_MLDSA_PK + COMPOSITE_EC_POINT)
#define COMPOSITE_DER_MIN     8u
#define COMPOSITE_DER_MAX     72u
#define COMPOSITE_SIG_MAX     (COMPOSITE_MLDSA_SIG + COMPOSITE_DER_MAX)
#define COMPOSITE_CTX_MAX     255u
#define COMPOSITE_PREFIX_LEN  32u
#define COMPOSITE_LABEL_LEN   33u

// Run ML-DSA while the PKE is busy
#ifndef COMPOSITE_OVERLAP
#define COMPOSITE_OVERLAP     1
#endif

// Matrix entries queued on BIO, out of 30
#ifndef COMPOSITE_PREFETCH
#if COMPOSITE_OVERLAP
#define COMPOSITE_PREFETCH    12u
#else
#define COMPOSITE_PREFETCH    30u
#endif
#endif
#define COMPOSITE_REP_MAX     (COMPOSITE_PREFIX_LEN + COMPOSITE_LABEL_LEN + 1u + \
                               COMPOSITE_CTX_MAX + 64u)

// ML-DSA job waiting for the PKE
static struct {
    int            waiting;
    int            done;
    int            rc;
    const uint8_t *sig;
    const uint8_t *rep;
    uint32_t       rep_len;
    const uint8_t *pk;
} composite_pending;

// Times ML-DSA ran during the PKE
static uint32_t composite_overlaps;

static const uint8_t composite_prefix[COMPOSITE_PREFIX_LEN + 1] =
    "CompositeAlgorithmSignatures2025";
static const uint8_t composite_label[COMPOSITE_LABEL_LEN + 1] =
    "COMPSIG-MLDSA65-ECDSA-P256-SHA512";

// Read one DER integer into 32 bytes
static int composite_der_int(const uint8_t *der, uint32_t len, uint32_t *pos,
                             uint8_t out[32])
{
    uint32_t p = *pos;
    uint32_t n;

    if (len - p < 3 || der[p] != 0x02)
        return -1;

    n = der[p + 1];
    p += 2;

    if (n == 0 || n > 33 || n > len - p)
        return -1;

    if (der[p] & 0x80)
        return -1;

    if (der[p] == 0x00) {
        if (n > 1 && !(der[p + 1] & 0x80))
            return -1;
        p++;
        n--;
    }

    if (n > 32)
        return -1;

    memset(out, 0, 32);
    memcpy(out + 32 - n, der + p, n);
    *pos = p + n;
    return 0;
}

// Read r and s from the DER signature
static int composite_der_to_rs(const uint8_t *der, uint32_t len, uint8_t rs[64])
{
    uint32_t pos = 2;

    if (len < COMPOSITE_DER_MIN || len > COMPOSITE_DER_MAX)
        return -1;

    if (der[0] != 0x30 || der[1] != len - 2)
        return -1;

    if (composite_der_int(der, len, &pos, rs) != 0)
        return -1;

    if (composite_der_int(der, len, &pos, rs + 32) != 0)
        return -1;

    return pos == len ? 0 : -1;
}

// Build the message both parts sign
static int composite_representative(const uint8_t *msg, uint32_t msg_len,
                                    const uint8_t *ctx, uint32_t ctx_len,
                                    uint8_t rep[COMPOSITE_REP_MAX], uint32_t *rep_len)
{
    sha512_ctx_t h;
    uint32_t n = 0;

    memcpy(rep + n, composite_prefix, COMPOSITE_PREFIX_LEN);
    n += COMPOSITE_PREFIX_LEN;
    memcpy(rep + n, composite_label, COMPOSITE_LABEL_LEN);
    n += COMPOSITE_LABEL_LEN;
    rep[n++] = (uint8_t)ctx_len;

    if (ctx_len != 0)
        memcpy(rep + n, ctx, ctx_len);
    n += ctx_len;

    if (sha512_stream_init(&h) != SHA_OK)
        return -1;
    if (msg_len != 0 && sha512_stream_update(&h, msg, msg_len) != SHA_OK)
        return -1;
    if (sha512_stream_final(&h, rep + n) != SHA_OK)
        return -1;

    *rep_len = n + 64;
    return 0;
}

static int composite_mldsa(const uint8_t *sig, const uint8_t *rep,
                           uint32_t rep_len, const uint8_t *pk)
{
    return rovari_mldsa65_verify(sig, rep, rep_len, composite_label,
                                 COMPOSITE_LABEL_LEN, pk);
}

// Verify both parts
static int rovari_composite_verify(const uint8_t *pk, uint32_t pk_len,
                                   const uint8_t *msg, uint32_t msg_len,
                                   const uint8_t *ctx, uint32_t ctx_len,
                                   const uint8_t *sig, uint32_t sig_len)
{
    uint8_t rep[COMPOSITE_REP_MAX];
    uint8_t rs[64];
    uint32_t rep_len = 0;
    int rc;

    // Check the inputs
    if (pk == NULL || sig == NULL || (msg == NULL && msg_len != 0) ||
        (ctx == NULL && ctx_len != 0))
        return COMPOSITE_ERR_ARG;

    if (ctx_len > COMPOSITE_CTX_MAX)
        return COMPOSITE_ERR_ARG;

    if (pk_len != COMPOSITE_PK_BYTES || pk[COMPOSITE_MLDSA_PK] != 0x04)
        return COMPOSITE_BAD;

    if (sig_len < COMPOSITE_MLDSA_SIG + COMPOSITE_DER_MIN ||
        sig_len > COMPOSITE_SIG_MAX)
        return COMPOSITE_BAD;

    // Unpack the ECDSA part
    if (composite_der_to_rs(sig + COMPOSITE_MLDSA_SIG,
                            sig_len - COMPOSITE_MLDSA_SIG, rs) != 0)
        return COMPOSITE_BAD;

    if (composite_representative(msg, msg_len, ctx, ctx_len, rep, &rep_len) != 0)
        return COMPOSITE_ERR_HW;

#if defined(ROVARI_PQ_BIO)
    rovari_mldsa65_matrix_prefetch(pk, COMPOSITE_PREFETCH);
#endif

    // Leave the ML-DSA part for the hook
    composite_pending.sig = sig;
    composite_pending.rep = rep;
    composite_pending.rep_len = rep_len;
    composite_pending.pk = pk;
    composite_pending.done = 0;
    composite_pending.waiting = 1;

    // Verify the ECDSA part
    rc = ecdsa_verify(PKE_SECP256R1, pk + COMPOSITE_MLDSA_PK + 1, SIGN_SHA256,
                      rep, rep_len, rs);

    composite_pending.waiting = 0;

    // The PKE wipes the SCE tables
#if defined(ROVARI_PQ_SCE_KECCAK)
    rovari_sce_keccak_forget();
#endif

    if (rc != SIGN_OK) {
#if defined(ROVARI_PQ_BIO)
        rovari_xof_abandon();
#endif
        return rc == SIGN_ERR_HW || rc == SIGN_ERR_ARG ? COMPOSITE_ERR_HW
                                                       : COMPOSITE_BAD;
    }

    // Verify ML-DSA now if the hook was skipped
    if (!composite_pending.done)
        composite_pending.rc = composite_mldsa(sig, rep, rep_len, pk);

    return composite_pending.rc == 0 ? COMPOSITE_OK : COMPOSITE_BAD;
}

// Called by the SDK when a PKE operation starts
void pke_busy_hook(uint32_t fn)
{
    if (!COMPOSITE_OVERLAP || !composite_pending.waiting ||
        composite_pending.done || fn != PKE_FN_ECPM)
        return;

#if defined(ROVARI_PQ_SCE_KECCAK)
    rovari_sce_keccak_hold = 1;
#endif

    composite_pending.rc = composite_mldsa(composite_pending.sig,
                                           composite_pending.rep,
                                           composite_pending.rep_len,
                                           composite_pending.pk);

#if defined(ROVARI_PQ_SCE_KECCAK)
    rovari_sce_keccak_hold = 0;
#endif

    composite_pending.done = 1;
    composite_overlaps++;
}

#endif
