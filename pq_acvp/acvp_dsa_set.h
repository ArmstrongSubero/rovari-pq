/*
 * acvp_dsa_set.h
 * ML-DSA cases for one parameter set
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#define ACVP_DSA_FN(x)    ACVP_CAT3(x, ACVP_SET, )
#define ACVP_DSA_API(x)   ACVP_CAT3(rovari_mldsa, ACVP_SET, _##x)
#define ACVP_DSA_SIZE(x)  ACVP_CAT3(MLDSA, ACVP_SET, _##x)

static int ACVP_DSA_FN(acvp_sign)(const acvp_case_t *c)
{
    static const uint8_t zero[32] = { 0 };
    const uint8_t *rnd = c->rnd ? c->rnd : zero;
    const uint8_t *sk = c->key;
    uint8_t pre[257];
    uint32_t prelen;
    int rc;

    if (c->seedkey) {
        if (ACVP_DSA_API(keypair_internal)(s_pk, s_sk, c->key) != 0)
            return 0;
        sk = s_sk;
    } else if (c->key_len != ACVP_DSA_SIZE(SECRETKEYBYTES)) {
        return 0;
    }

    switch (c->mode) {
    case ACVP_EXTERNAL:
        prelen = acvp_pre(pre, c);
        rc = ACVP_DSA_API(signature_internal)(s_sig, c->in, c->in_len, pre,
                                               prelen, rnd, sk, 0);
        break;
    case ACVP_PREHASH:
        rc = ACVP_DSA_API(signature_pre_hash_internal)(s_sig, c->in, c->in_len,
                                                        c->ctx, c->ctx_len, rnd,
                                                        sk, c->hash);
        break;
    case ACVP_PREHASH_SHAKE256:
        rc = ACVP_DSA_API(signature_pre_hash_shake256)(s_sig, c->in, c->in_len,
                                                        c->ctx, c->ctx_len, rnd,
                                                        sk);
        break;
    case ACVP_INTERNAL:
        rc = ACVP_DSA_API(signature_internal)(s_sig, c->in, c->in_len, NULL, 0,
                                               rnd, sk, 0);
        break;
    default:
        rc = ACVP_DSA_API(signature_internal)(s_sig, c->in, c->in_len, NULL, 0,
                                               rnd, sk, 1);
        break;
    }

    return rc == 0 && acvp_hash_is(s_sig, ACVP_DSA_SIZE(BYTES), c->want);
}

static int ACVP_DSA_FN(acvp_verify)(const acvp_case_t *c)
{
    int rc;

    if (c->key_len != ACVP_DSA_SIZE(PUBLICKEYBYTES) || c->sig_len != ACVP_DSA_SIZE(BYTES))
        return c->valid == 0;

    switch (c->mode) {
    case ACVP_EXTERNAL:
        rc = ACVP_DSA_API(verify)(c->sig, c->in, c->in_len, c->ctx,
                                   c->ctx_len, c->key);
        break;
    case ACVP_PREHASH:
        rc = ACVP_DSA_API(verify_pre_hash_internal)(c->sig, c->in, c->in_len,
                                                     c->ctx, c->ctx_len, c->key,
                                                     c->hash);
        break;
    case ACVP_PREHASH_SHAKE256:
        rc = ACVP_DSA_API(verify_pre_hash_shake256)(c->sig, c->in, c->in_len,
                                                     c->ctx, c->ctx_len, c->key);
        break;
    case ACVP_INTERNAL:
        rc = ACVP_DSA_API(verify_internal)(c->sig, c->in, c->in_len, NULL, 0,
                                            c->key, 0);
        break;
    default:
        rc = ACVP_DSA_API(verify_extmu)(c->sig, c->in, c->key);
        break;
    }

    // Library fault
    if (rc != 0 && rc != MLD_ERR_INVALID_SIGNATURE)
        return 0;

    return (rc == 0) == (c->valid != 0);
}

static int ACVP_DSA_FN(acvp_keygen)(const acvp_case_t *c)
{
    if (ACVP_DSA_API(keypair_internal)(s_pk, s_sk, c->key) != 0)
        return 0;

    return acvp_hash_is(s_pk, ACVP_DSA_SIZE(PUBLICKEYBYTES), c->want)
        && acvp_hash_is(s_sk, ACVP_DSA_SIZE(SECRETKEYBYTES), c->want + 32);
}

static int ACVP_DSA_FN(acvp_dsa)(const acvp_case_t *c)
{
    switch (c->kind) {
    case ACVP_DSA_KEYGEN:
        return ACVP_DSA_FN(acvp_keygen)(c);
    case ACVP_DSA_SIGGEN:
        return ACVP_DSA_FN(acvp_sign)(c);
    default:
        return ACVP_DSA_FN(acvp_verify)(c);
    }
}

#undef ACVP_DSA_FN
#undef ACVP_DSA_API
#undef ACVP_DSA_SIZE
