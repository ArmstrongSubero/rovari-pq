# rovari_pq

The Rovari PQ library. ML-KEM, ML-DSA and SLH-DSA for RISC-V, in one header.

By Armstrong Subero, RV Embedded

## Using it

Copy this folder beside your program and include rovari_pq.h in one .c file. On the Dabao, put it in the examples folder of the SDK.

    #include "../rovari_pq/rovari_pq.h"

    static uint8_t pk[MLDSA65_PUBLICKEYBYTES];
    static uint8_t sk[MLDSA65_SECRETKEYBYTES];
    static uint8_t sig[MLDSA65_BYTES];
    static const uint8_t msg[] = "hello";

    int main(void)
    {
        bao_init();
        rovari_pq_init();

        rovari_dsa_keypair(ROVARI_MLDSA_65, pk, sk);
        rovari_dsa_sign(ROVARI_MLDSA_65, sig, msg, 5, NULL, 0, sk);

        if (rovari_dsa_verify(ROVARI_MLDSA_65, sig, msg, 5, NULL, 0, pk) == 0)
            mini_printf("signature is good\r\n");

        while (1) {
        }
    }

Every function returns 0 when it works.

## Functions

- rovari_pq_init, call once at startup
- rovari_kem_keypair, rovari_kem_encaps, rovari_kem_decaps
- rovari_dsa_keypair, rovari_dsa_sign, rovari_dsa_verify
- rovari_slh_keypair, rovari_slh_sign, rovari_slh_verify
- rovari_hybrid_verify, ML-DSA-65 with ECDSA P-256

Parameter sets

- ROVARI_MLKEM_512, ROVARI_MLKEM_768, ROVARI_MLKEM_1024
- ROVARI_MLDSA_44, ROVARI_MLDSA_65, ROVARI_MLDSA_87
- ROVARI_SLHDSA_128S, ROVARI_SLHDSA_128F

Buffer sizes have names like MLKEM768_PUBLICKEYBYTES, MLDSA65_BYTES and SLHDSA_128F_BYTES.

## Settings

Set these before the include. 1 is on and 0 is off.

- PQ_USE_MLKEM, PQ_USE_MLDSA, PQ_USE_SLHDSA, algorithms to build, all on
- PQ_USE_COMPOSITE, the composite signature, off
- PQ_USE_ASM, RISC-V assembly, on
- PQ_USE_BAOCHIP, Baochip-1x hash engine, BIO cores and TRNG, on
- PQ_USE_FAST_MEM, faster memcpy and memset for the whole program, on
- PQ_OPT, optimisation level, 3
- PQ_STACK_BYTES, stack for the library calls, 128 KB with ML-DSA and 40 KB without

Leaving an algorithm out saves flash and RAM.

## Other RISC-V chips

Set PQ_USE_BAOCHIP to 0 and write a function that fills a buffer with random bytes.

    int randombytes(uint8_t *out, size_t outlen);

It returns 0 when it works. The assembly needs a 32 bit core with the M extension. Set PQ_USE_ASM to 0 for plain C.

## Limits

- The BIO cores hold one program at a time. They work for ML-KEM and ML-DSA when either is built, and for SLH-DSA when it is built alone.
- Calls share one stack, so do not call the library from an interrupt while it is running.
- rovari_pq_init calls bio_init on the Baochip-1x, which writes the CGU registers at 0x40040014 and 0x4004002C. With PQ_USE_COMPOSITE it also sets the PKE clock. Set PQ_USE_BIO to 0 to leave the BIO cores alone.
- PQ_USE_COMPOSITE is faster with the two files in src copied over the SDK's copies.

## Folders

- mlkem, mldsa and slhdsa, the algorithms
- rovari_keccak, rovari_sha256, rovari_kemntt and rovari_ntt, assembly and hash engine code
- rovari_bio, programs for the BIO cores
- composite.h, the composite signature

## Credits

mlkem-native, mldsa-native, slhdsa-c, XKCP and xous-core. See THIRD_PARTY_NOTICES.txt.
