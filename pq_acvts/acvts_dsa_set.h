/*
 * acvts_dsa_set.h
 * ML-DSA calls for one parameter set
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#define DSA_FN(x)    ACVTS_CAT3(x, ACVTS_SET, )
#define DSA_API(x)   ACVTS_CAT3(rovari_mldsa, ACVTS_SET, _##x)
#define DSA_SIZE(x)  ACVTS_CAT3(MLDSA, ACVTS_SET, _##x)

static int DSA_FN(acvts_keygen)(acvts_job_t *j)
{
    if (j->key_len != 32u)
        return ACVTS_BAD_LENGTH;
    if (DSA_API(keypair_internal)(s_out_a, s_out_b, j->key) != 0)
        return ACVTS_REFUSED;

    j->a_len = DSA_SIZE(PUBLICKEYBYTES);
    j->b_len = DSA_SIZE(SECRETKEYBYTES);

    return ACVTS_OK;
}

static int DSA_FN(acvts_sign)(acvts_job_t *j)
{
    static const uint8_t zero[32] = { 0 };
    const uint8_t *rnd = j->rnd_len ? j->rnd : zero;
    const uint8_t *sk = j->key;
    uint8_t digest[64];
    uint8_t pre[257];
    uint32_t n;
    int rc;

    if (j->rnd_len != 0u && j->rnd_len != 32u)
        return ACVTS_BAD_LENGTH;

    if (j->seedkey) {
        if (j->key_len != 32u)
            return ACVTS_BAD_LENGTH;
        if (DSA_API(keypair_internal)(s_pk, s_sk, j->key) != 0)
            return ACVTS_REFUSED;
        sk = s_sk;
    } else if (j->key_len != DSA_SIZE(SECRETKEYBYTES)) {
        return ACVTS_BAD_LENGTH;
    }

    switch (j->mode) {
    case ACVTS_EXTERNAL:
        n = acvts_pre(pre, j);
        rc = DSA_API(signature_internal)(s_out_a, j->in, j->in_len, pre, n,
                                         rnd, sk, 0);
        break;
    case ACVTS_PREHASH:
        if (j->hash == MLD_PREHASH_SHAKE_256) {
            rc = DSA_API(signature_pre_hash_shake256)(s_out_a, j->in, j->in_len,
                                                      j->ctx, j->ctx_len, rnd, sk);
            break;
        }
        n = acvts_hash(j->hash, j->in, j->in_len, digest);
        if (n == 0u)
            return ACVTS_BAD_HASH;
        rc = DSA_API(signature_pre_hash_internal)(s_out_a, digest, n, j->ctx,
                                                  j->ctx_len, rnd, sk, j->hash);
        break;
    case ACVTS_INTERNAL:
        rc = DSA_API(signature_internal)(s_out_a, j->in, j->in_len, NULL, 0,
                                         rnd, sk, 0);
        break;
    case ACVTS_EXTMU:
        if (j->in_len != 64u)
            return ACVTS_BAD_LENGTH;
        rc = DSA_API(signature_internal)(s_out_a, j->in, j->in_len, NULL, 0,
                                         rnd, sk, 1);
        break;
    default:
        return ACVTS_BAD_KIND;
    }

    if (rc != 0)
        return ACVTS_REFUSED;

    j->a_len = DSA_SIZE(BYTES);

    return ACVTS_OK;
}

static int DSA_FN(acvts_verify)(acvts_job_t *j)
{
    uint8_t digest[64];
    uint32_t n;
    int rc;

    j->valid = 0;

    if (j->key_len != DSA_SIZE(PUBLICKEYBYTES) || j->sig_len != DSA_SIZE(BYTES))
        return ACVTS_OK;

    switch (j->mode) {
    case ACVTS_EXTERNAL:
        rc = DSA_API(verify)(j->sig, j->in, j->in_len, j->ctx, j->ctx_len, j->key);
        break;
    case ACVTS_PREHASH:
        if (j->hash == MLD_PREHASH_SHAKE_256) {
            rc = DSA_API(verify_pre_hash_shake256)(j->sig, j->in, j->in_len,
                                                   j->ctx, j->ctx_len, j->key);
            break;
        }
        n = acvts_hash(j->hash, j->in, j->in_len, digest);
        if (n == 0u)
            return ACVTS_BAD_HASH;
        rc = DSA_API(verify_pre_hash_internal)(j->sig, digest, n, j->ctx,
                                               j->ctx_len, j->key, j->hash);
        break;
    case ACVTS_INTERNAL:
        rc = DSA_API(verify_internal)(j->sig, j->in, j->in_len, NULL, 0, j->key, 0);
        break;
    case ACVTS_EXTMU:
        if (j->in_len != 64u)
            return ACVTS_BAD_LENGTH;
        rc = DSA_API(verify_extmu)(j->sig, j->in, j->key);
        break;
    default:
        return ACVTS_BAD_KIND;
    }

    // Library fault
    if (rc != 0 && rc != MLD_ERR_INVALID_SIGNATURE)
        return ACVTS_REFUSED;

    j->valid = rc == 0;

    return ACVTS_OK;
}

static int DSA_FN(acvts_dsa)(acvts_job_t *j)
{
    switch (j->kind) {
    case ACVTS_DSA_KEYGEN:
        return DSA_FN(acvts_keygen)(j);
    case ACVTS_DSA_SIGGEN:
        return DSA_FN(acvts_sign)(j);
    case ACVTS_DSA_SIGVER:
        return DSA_FN(acvts_verify)(j);
    default:
        return ACVTS_BAD_KIND;
    }
}

#undef DSA_FN
#undef DSA_API
#undef DSA_SIZE
