/*
 * acvts_kem_set.h
 * ML-KEM calls for one parameter set
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#define KEM_FN(x)    ACVTS_CAT3(x, ACVTS_SET, )
#define KEM_API(x)   ACVTS_CAT3(rovari_mlkem, ACVTS_SET, _##x)
#define KEM_SIZE(x)  ACVTS_CAT3(MLKEM, ACVTS_SET, _##x)

static int KEM_FN(acvts_kem)(acvts_job_t *j)
{
    const uint8_t *dk = j->key;

    switch (j->kind) {
    case ACVTS_KEM_KEYGEN:
        if (j->key_len != 64u)
            return ACVTS_BAD_LENGTH;
        if (KEM_API(keypair_derand)(s_out_a, s_out_b, j->key) != 0)
            return ACVTS_REFUSED;
        j->a_len = KEM_SIZE(PUBLICKEYBYTES);
        j->b_len = KEM_SIZE(SECRETKEYBYTES);
        return ACVTS_OK;

    case ACVTS_KEM_ENCAP:
        if (j->key_len != KEM_SIZE(PUBLICKEYBYTES) || j->in_len != 32u)
            return ACVTS_BAD_LENGTH;
        if (KEM_API(enc_derand)(s_out_a, s_out_b, j->key, j->in) != 0)
            return ACVTS_REFUSED;
        j->a_len = KEM_SIZE(CIPHERTEXTBYTES);
        j->b_len = 32;
        return ACVTS_OK;

    case ACVTS_KEM_DECAP:
        if (j->seedkey) {
            if (j->key_len != 64u)
                return ACVTS_BAD_LENGTH;
            if (KEM_API(keypair_derand)(s_ek, s_dk, j->key) != 0)
                return ACVTS_REFUSED;
            dk = s_dk;
        } else if (j->key_len != KEM_SIZE(SECRETKEYBYTES)) {
            return ACVTS_BAD_LENGTH;
        }
        if (j->in_len != KEM_SIZE(CIPHERTEXTBYTES))
            return ACVTS_BAD_LENGTH;
        if (KEM_API(dec)(s_out_a, j->in, dk) != 0)
            return ACVTS_REFUSED;
        j->a_len = 32;
        return ACVTS_OK;

    case ACVTS_KEM_DKCHECK:
        j->valid = j->key_len == KEM_SIZE(SECRETKEYBYTES)
                && KEM_API(check_sk)(j->key) == 0;
        return ACVTS_OK;

    case ACVTS_KEM_EKCHECK:
        j->valid = j->key_len == KEM_SIZE(PUBLICKEYBYTES)
                && KEM_API(check_pk)(j->key) == 0;
        return ACVTS_OK;

    default:
        return ACVTS_BAD_KIND;
    }
}

#undef KEM_FN
#undef KEM_API
#undef KEM_SIZE
