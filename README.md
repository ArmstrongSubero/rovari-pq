<p align="center">
  <img src="badges/rovari_pq_badges.png" alt="Rovari PQ, FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA" height="340">
</p>

# Rovari PQ

Post quantum cryptography for RISC-V. It runs all three NIST standards on small RISC-V processors, in C and RISC-V assembly, and uses the chip's own hardware for speed optimization.

By Armstrong Subero, RV Embedded

## Algorithms

- ML-KEM-512, 768 and 1024 (FIPS 203)
- ML-DSA-44, 65 and 87 (FIPS 204)
- SLH-DSA-SHA2-128s and 128f (FIPS 205)
- Composite ML-DSA-65 with ECDSA P-256 verify (RFC 10073)

## Processors

- Baochip-1x, on the Dabao board, is supported now
- CH32 and other RISC-V processors are planned

The C libraries and the RV32IM assembly use standard RISC-V instructions. The hash engine, BIO core and public key engine code is for the Baochip-1x.

## NIST Demo server results

On 22 December 2026 a Dabao running Rovari PQ answered new questions from NISTs ACVTS Demo server and passed 21 of 21 runs, 1497 test cases in all.

- ML-KEM, 6 of 6 runs, 336 cases
- ML-DSA, 9 of 9 runs, 1029 cases
- SLH-DSA, 6 of 6 runs, 132 cases

These are results from the Demo server. This is not a CAVP validation. The session numbers are in the nist_demo folder.

It also passes the 1770 published NIST ACVP cases for ML-KEM and ML-DSA in pq_acvp.

## Speed on the Baochip-1x

Measured on a Dabao at 350 MHz with every speed up on. Times are the mean in ms.

| ML-KEM      | key pair | encapsulate | decapsulate |
| ----------- | -------- | ----------- | ----------- |
| ML-KEM-512  | 1.76     | 1.50        | 2.01        |
| ML-KEM-768  | 2.49     | 2.19        | 2.73        |
| ML-KEM-1024 | 3.28     | 3.16        | 3.90        |

| ML-DSA    | key pair | sign | verify |
| --------- | -------- | ---- | ------ |
| ML-DSA-44 | 3.25     | 15.2 | 3.54   |
| ML-DSA-65 | 5.55     | 25.5 | 5.56   |
| ML-DSA-87 | 9.40     | 28.5 | 9.49   |

ML-DSA signing repeats a random number of times. The fastest signatures of 20 took 6.18, 8.94 and 14.07 ms.

| SLH-DSA           | key pair | sign  | verify |
| ----------------- | -------- | ----- | ------ |
| SLH-DSA-SHA2-128s | 1301     | 10808 | 10.6   |
| SLH-DSA-SHA2-128f | 20.9     | 556   | 27.1   |

| Composite ML-DSA-65 with ECDSA P-256 | verify |
| ------------------------------------ | ------ |
| 44 byte message                      | 14.8   |
| 64 KB image                          | 20.7   |

As plain C on the same board, ML-KEM-768 took 4.80, 4.89 and 5.97 ms, and ML-DSA-65 took 15.09 ms for a key pair and 15.15 ms to verify.

## Folders

- examples/pq_bench, ML-KEM and ML-DSA checks and timing
- examples/pq_acvp, the published NIST cases in nine parts
- examples/pq_acvts, live NIST tests for ML-KEM and ML-DSA, with the PC script
- examples/slh_acvts, live NIST tests for SLH-DSA
- examples/slh_verify, SLH-DSA verify for checking signed firmware
- examples/slh_bench, SLH-DSA key pair, sign and verify
- examples/hybrid_verify, the composite signature
- src, the two Dabao SDK files that hybrid_verify needs
- prebuilt, UF2 images ready to flash
- board_logs, console output from the board
- nist_demo, results from the NIST Demo server

## Building for the Dabao

Copy the folders in examples into the examples folder of the Dabao SDK. Copy src over the SDK's src folder. Then build and flash an example.

    bao_flash build pq_bench
    bao_flash flash COM4 pq_bench

Output is on the console UART at 115200 baud.

For pq_acvp, set PQ_ACVP_PART on line 10 of main.c to a part from 1 to 9.

## How it works on the Baochip-1x

- The SCE hash engine and the CPU share the Keccak and SHA-256 work.
- Four BIO cores run at 700 MHz. They make the public matrix for ML-KEM and ML-DSA, and hash chains when verifying SLH-DSA.
- Keccak, SHA-256 and the NTTs run in RISC-V assembly. Most of it is made by the Python scripts in the same folders.
- In hybrid_verify the CPU checks the ML-DSA signature while the public key engine works on ECDSA.
- Only public data goes to the BIO cores.

Every speed up has a switch at the top of main.c. HARDWARE_NOTES.md has the details.

## Limits

- This is tested code and is not a validated cryptographic module.
- Timing and power side channels have not been measured.
- Random numbers come straight from the SDKs TRNG driver. A product needs an SP 800-90A DRBG and health tests on the source.
- SLH-DSA covers two of the twelve parameter sets, without HashSLH-DSA.
- board_logs has the pq_acvp output for parts 1, 2, 3 and 6.
- The BIO speed ups call bio_init once at startup, which writes the CGU registers at 0x40040014 and 0x4004002C. hybrid_verify also sets the PKE clock once. Nothing is written to RRAM.

## Credits

- mlkem-native and mldsa-native by the PQ Code Package, including the ML-DSA NTT assembly
- slhdsa-c by the PQ Code Package, first written by Markku-Juhani O. Saarinen
- XKCP by the Keccak team, for the Keccak round
- bunnie and the xous-core contributors, for the hash engine tables
- NIST, for the ACVP test cases and the ACVTS Demo server
- The IETF LAMPS working group, for the RFC 10073 test vectors

The THIRD_PARTY_NOTICES.txt files list the commits and changes. The badges show which standards are implemented. They are not NIST certifications.

## Licence

Apache 2.0. The bundled libraries keep their own licences.
