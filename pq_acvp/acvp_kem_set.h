/*
 * acvp_kem_set.h
 * ML-KEM cases for one parameter set
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#define ACVP_KEM_FN(x)    ACVP_CAT3(x, ACVP_SET, )
#define ACVP_KEM_API(x)   ACVP_CAT3(rovari_mlkem, ACVP_SET, _##x)
#define ACVP_KEM_SIZE(x)  ACVP_CAT3(MLKEM, ACVP_SET, _##x)

static int ACVP_KEM_FN(acvp_kem)(const acvp_case_t *c)
{
    const uint8_t *dk = c->key;

    switch (c->kind) {
    case ACVP_KEM_KEYGEN:
        if (ACVP_KEM_API(keypair_derand)(s_ek, s_dk, c->key) != 0)
            return 0;
        return acvp_hash_is(s_ek, ACVP_KEM_SIZE(PUBLICKEYBYTES), c->want)
            && acvp_hash_is(s_dk, ACVP_KEM_SIZE(SECRETKEYBYTES), c->want + 32);

    case ACVP_KEM_ENCAP:
        if (c->key_len != ACVP_KEM_SIZE(PUBLICKEYBYTES))
            return 0;
        if (ACVP_KEM_API(enc_derand)(s_ct, s_ss, c->key, c->in) != 0)
            return 0;
        return acvp_hash_is(s_ct, ACVP_KEM_SIZE(CIPHERTEXTBYTES), c->want)
            && acvp_same(s_ss, c->want + 32, 32u);

    case ACVP_KEM_DECAP:
        if (c->seedkey) {
            if (ACVP_KEM_API(keypair_derand)(s_ek, s_dk, c->key) != 0)
                return 0;
            dk = s_dk;
        } else if (c->key_len != ACVP_KEM_SIZE(SECRETKEYBYTES)) {
            return 0;
        }
        if (c->in_len != ACVP_KEM_SIZE(CIPHERTEXTBYTES))
            return 0;
        if (ACVP_KEM_API(dec)(s_ss, c->in, dk) != 0)
            return 0;
        return acvp_same(s_ss, c->want, 32u);

    case ACVP_KEM_DKCHECK:
        if (c->key_len != ACVP_KEM_SIZE(SECRETKEYBYTES))
            return c->valid == 0;
        return (ACVP_KEM_API(check_sk)(c->key) == 0) == (c->valid != 0);

    default:
        if (c->key_len != ACVP_KEM_SIZE(PUBLICKEYBYTES))
            return c->valid == 0;
        return (ACVP_KEM_API(check_pk)(c->key) == 0) == (c->valid != 0);
    }
}

#undef ACVP_KEM_FN
#undef ACVP_KEM_API
#undef ACVP_KEM_SIZE
