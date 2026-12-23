#!/usr/bin/env python3
#
# gen_vectors.py
# Makes composite_vectors.h from RFC 10073 and two PC libraries
# Needs dilithium-py and cryptography
#
# Copyright (c) 2026 Armstrong Subero
# SPDX-License-Identifier: Apache-2.0

import base64
import hashlib
import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from dilithium_py.ml_dsa import ML_DSA_65

HERE = os.path.dirname(os.path.abspath(__file__))

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-ECDSA-P256-SHA512"
MLDSA_PK = 1952
MLDSA_SIG = 3309
IMAGE_BYTES = 65536


def image():
    # Same bytes as hv_fill_image in main.c
    out = bytearray(IMAGE_BYTES)
    x = 0x2545F491
    for i in range(IMAGE_BYTES):
        x ^= (x << 13) & 0xFFFFFFFF
        x ^= x >> 17
        x ^= (x << 5) & 0xFFFFFFFF
        out[i] = x & 0xFF
    return bytes(out)


def representative(msg, ctx):
    return PREFIX + LABEL + bytes([len(ctx)]) + ctx + hashlib.sha512(msg).digest()


def verify(pk, msg, sig, ctx):
    rep = representative(msg, ctx)
    if not ML_DSA_65.verify(pk[:MLDSA_PK], rep, sig[:MLDSA_SIG], ctx=LABEL):
        return False
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), pk[MLDSA_PK:])
    try:
        pub.verify(sig[MLDSA_SIG:], rep, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def seed_bytes(tag, n):
    return hashlib.shake_256(b"hybrid_verify " + tag).digest(n)


def make_case(tag, msg, ctx, der_len=None):
    # Repeatable keys and signatures
    for attempt in range(4000):
        t = tag + b" %d" % attempt
        mldsa_pk, mldsa_sk = ML_DSA_65.key_derive(seed_bytes(t + b" mldsa", 32))
        d = int.from_bytes(seed_bytes(t + b" ecdsa", 32), "big") % (2**255) + 1
        ec_sk = ec.derive_private_key(d, ec.SECP256R1())
        ec_pk = ec_sk.public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
        rep = representative(msg, ctx)
        ec_sig = ec_sk.sign(rep, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        if der_len is not None and len(ec_sig) != der_len:
            continue
        mldsa_sig = ML_DSA_65.sign(mldsa_sk, rep, ctx=LABEL, deterministic=True)
        return mldsa_pk + ec_pk, mldsa_sig + ec_sig
    sys.exit("no signature of %d bytes found" % der_len)


def c_array(name, data):
    lines = ["static const uint8_t %s[%d] = {" % (name, max(len(data), 1))]
    if not data:
        lines.append("    0x00,")
    for i in range(0, len(data), 12):
        lines.append("    " + " ".join("0x%02X," % b for b in data[i:i + 12]))
    lines.append("};")
    return "\n".join(lines)


def main():
    j = json.load(open(os.path.join(HERE, "rfc10073_testvectors.json")))
    rfc_m = base64.b64decode(j["m"])
    rfc_ctx = base64.b64decode(j["ctx"])
    t = [x for x in j["tests"] if x["tcId"] == "id-MLDSA65-ECDSA-P256-SHA512"][0]
    rfc_pk = base64.b64decode(t["pk"])

    cases = []
    cases.append(("RFC 10073 test vector, no context", "rfc", rfc_pk, rfc_m, b"",
                  base64.b64decode(t["s"]), False))
    cases.append(("RFC 10073 test vector, with context", "rfc", rfc_pk, rfc_m, rfc_ctx,
                  base64.b64decode(t["sWithContext"]), False))

    own = [
        (b"empty", "empty message, no context", b"", b"", None),
        (b"one", "one byte message, one byte context", b"\x5A", b"\xA5", None),
        (b"ctx255", "1000 byte message, 255 byte context",
         seed_bytes(b"msg1000", 1000), seed_bytes(b"ctx255", 255), None),
        (b"der70", "ECDSA signature of 70 DER bytes", b"hybrid_verify der 70", b"boot", 70),
        (b"der71", "ECDSA signature of 71 DER bytes", b"hybrid_verify der 71", b"boot", 71),
        (b"der72", "ECDSA signature of 72 DER bytes", b"hybrid_verify der 72", b"boot", 72),
        (b"image", "64 KB image, context boot", None, b"boot", None),
    ]
    for tag, name, msg, ctx, der_len in own:
        is_image = msg is None
        m = image() if is_image else msg
        pk, sig = make_case(tag, m, ctx, der_len)
        cases.append((name, "pc", pk, m, ctx, sig, is_image))

    out = []
    out.append("/*")
    out.append(" * composite_vectors.h")
    out.append(" * Cases 0 and 1 are from RFC 10073, the rest were made on the PC")
    out.append(" * Made by host/gen_vectors.py")
    out.append(" */")
    out.append("")
    out.append("#ifndef COMPOSITE_VECTORS_H")
    out.append("#define COMPOSITE_VECTORS_H")
    out.append("")
    out.append("#include <stdint.h>")
    out.append("")
    out.append("#define HV_IMAGE_BYTES %du" % IMAGE_BYTES)
    out.append("")
    out.append("typedef struct {")
    out.append("    const char    *name;")
    out.append("    int            official;")
    out.append("    int            image;")
    out.append("    const uint8_t *pk;")
    out.append("    uint32_t       pk_len;")
    out.append("    const uint8_t *msg;")
    out.append("    uint32_t       msg_len;")
    out.append("    const uint8_t *ctx;")
    out.append("    uint32_t       ctx_len;")
    out.append("    const uint8_t *sig;")
    out.append("    uint32_t       sig_len;")
    out.append("} hv_case_t;")
    out.append("")

    rows = []
    for i, (name, origin, pk, msg, ctx, sig, is_image) in enumerate(cases):
        if not verify(pk, msg, sig, ctx):
            sys.exit("case %d does not verify on the PC" % i)
        if verify(pk, msg + b"x", sig, ctx):
            sys.exit("case %d verifies with a changed message" % i)
        out.append(c_array("hv_pk_%d" % i, pk))
        if not is_image:
            out.append(c_array("hv_msg_%d" % i, msg))
        out.append(c_array("hv_ctx_%d" % i, ctx))
        out.append(c_array("hv_sig_%d" % i, sig))
        out.append("")
        rows.append('    { "%s", %d, %d, hv_pk_%d, %du, %s, %du, hv_ctx_%d, %du, hv_sig_%d, %du },' % (
            name, 1 if origin == "rfc" else 0, 1 if is_image else 0, i, len(pk),
            "0" if is_image else "hv_msg_%d" % i, len(msg), i, len(ctx), i, len(sig)))
        print("case %d, %s, ECDSA part %d bytes, verifies on the PC" % (
            i, name, len(sig) - MLDSA_SIG))

    out.append("static const hv_case_t hv_cases[%d] = {" % len(cases))
    out += rows
    out.append("};")
    out.append("")
    out.append("#define HV_CASES %du" % len(cases))
    out.append("")
    out.append("#endif")
    open(os.path.join(HERE, "..", "composite_vectors.h"), "w").write("\n".join(out) + "\n")
    print("wrote composite_vectors.h, %d cases" % len(cases))


if __name__ == "__main__":
    main()
