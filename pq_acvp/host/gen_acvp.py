#!/usr/bin/env python3
#
# gen_acvp.py
# Makes acvp_part1.h to acvp_part9.h from the NIST test files
# Add --check to run the cases on the PC as well
#
# Copyright (c) 2026 Armstrong Subero
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
import os
import subprocess
import sys
import urllib.request

ACVP_VERSION = "v1.1.0.43"
ACVP_COMMIT = "975de31eb83d87039ec88934fdc47d8c312b892d"
ACVP_URL = ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/"
            + ACVP_COMMIT + "/gen-val/json-files/")
SETS = [
    "ML-KEM-keyGen-FIPS203",
    "ML-KEM-encapDecap-FIPS203",
    "ML-KEM-encapDecap-FIPS203-tr1",
    "ML-DSA-keyGen-FIPS204",
    "ML-DSA-sigVer-FIPS204",
    "ML-DSA-sigGen-FIPS204",
    "ML-DSA-sigGen-FIPS204-tr1",
]

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "acvp", ACVP_VERSION)
OUT = os.path.normpath(os.path.join(HERE, ".."))

# Case data that fits in one image
PART_BYTES = 840 * 1024

PSETS = {"ML-KEM-512": 512, "ML-KEM-768": 768, "ML-KEM-1024": 1024,
         "ML-DSA-44": 44, "ML-DSA-65": 65, "ML-DSA-87": 87}

HASHES = {
    "SHA2-224": ("sha224", None, "MLD_PREHASH_SHA2_224"),
    "SHA2-256": ("sha256", None, "MLD_PREHASH_SHA2_256"),
    "SHA2-384": ("sha384", None, "MLD_PREHASH_SHA2_384"),
    "SHA2-512": ("sha512", None, "MLD_PREHASH_SHA2_512"),
    "SHA2-512/224": ("sha512_224", None, "MLD_PREHASH_SHA2_512_224"),
    "SHA2-512/256": ("sha512_256", None, "MLD_PREHASH_SHA2_512_256"),
    "SHA3-224": ("sha3_224", None, "MLD_PREHASH_SHA3_224"),
    "SHA3-256": ("sha3_256", None, "MLD_PREHASH_SHA3_256"),
    "SHA3-384": ("sha3_384", None, "MLD_PREHASH_SHA3_384"),
    "SHA3-512": ("sha3_512", None, "MLD_PREHASH_SHA3_512"),
    "SHAKE-128": ("shake_128", 32, "MLD_PREHASH_SHAKE_128"),
}


def fetch():
    for s in SETS:
        for f in ("prompt.json", "expectedResults.json"):
            path = os.path.join(CACHE, s, f)
            if os.path.exists(path):
                continue
            os.makedirs(os.path.dirname(path), exist_ok=True)
            print("downloading", s, f)
            with urllib.request.urlopen(ACVP_URL + s + "/" + f) as r:
                data = r.read()
            json.loads(data)
            with open(path, "wb") as out:
                out.write(data)


def load(s):
    with open(os.path.join(CACHE, s, "prompt.json")) as fh:
        prompt = json.load(fh)
    with open(os.path.join(CACHE, s, "expectedResults.json")) as fh:
        results = json.load(fh)
    want = {}
    for g in results["testGroups"]:
        for t in g["tests"]:
            want[t["tcId"]] = t
    return prompt, want


def sha(hexstr):
    return hashlib.sha256(bytes.fromhex(hexstr)).digest()


def prehash(msg_hex, alg):
    name, xof, _ = HASHES[alg]
    h = hashlib.new(name, bytes.fromhex(msg_hex))
    return h.digest(xof) if xof else h.digest()


def case(kind, name, tg, tc, **kw):
    c = dict(kind=kind, name=name, tg=tg, tc=tc, set=0, mode="ACVP_EXTERNAL",
             hash="0", seedkey=0, valid=1, key=b"", inp=b"", ctx=b"",
             rnd=None, sig=b"", want=b"")
    c.update(kw)
    return c


def dsa_message(g, t):
    # Returns mode, input and hash
    if g.get("preHash") == "preHash":
        if t["hashAlg"] == "SHAKE-256":
            return "ACVP_PREHASH_SHAKE256", bytes.fromhex(t["message"]), "0"
        return ("ACVP_PREHASH", prehash(t["message"], t["hashAlg"]),
                HASHES[t["hashAlg"]][2])
    if g["signatureInterface"] == "external":
        return "ACVP_EXTERNAL", bytes.fromhex(t["message"]), "0"
    if g["externalMu"]:
        return "ACVP_EXTMU", bytes.fromhex(t["mu"]), "0"
    return "ACVP_INTERNAL", bytes.fromhex(t["message"]), "0"


def collect():
    cases = []

    for s in SETS:
        prompt, want = load(s)
        base = s.replace("-FIPS203", "").replace("-FIPS204", "")
        for g in prompt["testGroups"]:
            pset = g.get("parameterSet")
            if pset not in PSETS:
                sys.exit("unknown parameter set %r in %s" % (pset, s))
            # Name with the parameter set
            short = pset + " " + base[len("ML-KEM-"):]
            tg = g["tgId"]
            first = len(cases)
            for t in g["tests"]:
                tc = t["tcId"]
                w = want[tc]

                if s == "ML-KEM-keyGen-FIPS203":
                    cases.append(case(
                        "ACVP_KEM_KEYGEN", short, tg, tc,
                        key=bytes.fromhex(t["d"] + t["z"]),
                        want=sha(w["ek"]) + sha(w["dk"])))

                elif s.startswith("ML-KEM-encapDecap"):
                    fn = g["function"]
                    if fn == "encapsulation":
                        cases.append(case(
                            "ACVP_KEM_ENCAP", short + " encapsulation", tg, tc,
                            key=bytes.fromhex(t["ek"]),
                            inp=bytes.fromhex(t["m"]),
                            want=sha(w["c"]) + bytes.fromhex(w["k"])))
                    elif fn == "decapsulation":
                        seed = g.get("keyFormat") == "seed"
                        key = t["d"] + t["z"] if seed else t["dk"]
                        cases.append(case(
                            "ACVP_KEM_DECAP",
                            short + " decapsulation" + (" from seed" if seed else ""),
                            tg, tc, key=bytes.fromhex(key), seedkey=int(seed),
                            inp=bytes.fromhex(t["c"]),
                            want=bytes.fromhex(w["k"])))
                    elif fn == "decapsulationKeyCheck":
                        cases.append(case(
                            "ACVP_KEM_DKCHECK", short + " decapsulation key check",
                            tg, tc, key=bytes.fromhex(t["dk"]),
                            valid=int(w["testPassed"])))
                    elif fn == "encapsulationKeyCheck":
                        cases.append(case(
                            "ACVP_KEM_EKCHECK", short + " encapsulation key check",
                            tg, tc, key=bytes.fromhex(t["ek"]),
                            valid=int(w["testPassed"])))
                    else:
                        sys.exit("unknown ML-KEM function " + fn)

                elif s == "ML-DSA-keyGen-FIPS204":
                    cases.append(case(
                        "ACVP_DSA_KEYGEN", short, tg, tc,
                        key=bytes.fromhex(t["seed"]),
                        want=sha(w["pk"]) + sha(w["sk"])))

                elif s.startswith("ML-DSA-sigGen"):
                    mode, inp, hid = dsa_message(g, t)
                    seed = g.get("keyFormat") == "seed"
                    key = t["seed"] if seed else t["sk"]
                    rnd = None if g["deterministic"] else bytes.fromhex(t["rnd"])
                    label = short + (" deterministic" if g["deterministic"] else " hedged")
                    cases.append(case(
                        "ACVP_DSA_SIGGEN", label, tg, tc, mode=mode, hash=hid,
                        key=bytes.fromhex(key), seedkey=int(seed), inp=inp,
                        ctx=bytes.fromhex(t.get("context", "")), rnd=rnd,
                        want=sha(w["signature"])))

                elif s == "ML-DSA-sigVer-FIPS204":
                    mode, inp, hid = dsa_message(g, t)
                    cases.append(case(
                        "ACVP_DSA_SIGVER", short, tg, tc, mode=mode, hash=hid,
                        key=bytes.fromhex(t["pk"]), inp=inp,
                        ctx=bytes.fromhex(t.get("context", "")),
                        sig=bytes.fromhex(t["signature"]),
                        valid=int(w["testPassed"])))

            for c in cases[first:]:
                c["set"] = PSETS[pset]

    return cases


def split(cases):
    parts = [[]]
    seen = set()
    used = 0
    for c in cases:
        blobs = [c["key"], c["inp"], c["ctx"], c["rnd"] or b"", c["sig"], c["want"]]
        need = 48 + sum(len(b) for b in blobs if b and b not in seen)
        if used + need > PART_BYTES and parts[-1]:
            parts.append([])
            seen = set()
            used = 0
            need = 48 + sum(len(b) for b in blobs if b)
        for b in blobs:
            if b:
                seen.add(b)
        used += need
        parts[-1].append(c)
    return parts


def write_part(n, total, cases):
    blobs = {}
    names = {}
    out = []

    def ref(b):
        if not b:
            return "NULL"
        if b not in blobs:
            blobs[b] = "b%d" % len(blobs)
        return blobs[b]

    def name(s):
        if s not in names:
            names[s] = "n%d" % len(names)
        return names[s]

    rows = []
    for c in cases:
        rows.append(
            "    { %s, %d, %d, %d, %s, %s, %d, %d, %s, %s, %du, %s, %du, %s, %du, %s, %s, %du, %s },"
            % (name(c["name"]), c["tg"], c["tc"], c["set"], c["kind"], c["mode"],
               c["seedkey"], c["valid"], c["hash"],
               ref(c["key"]), len(c["key"]),
               ref(c["inp"]), len(c["inp"]),
               ref(c["ctx"]), len(c["ctx"]),
               ref(c["rnd"] or b""),
               ref(c["sig"]), len(c["sig"]),
               ref(c["want"])))

    out.append("/*")
    out.append(" * acvp_part%d.h" % n)
    out.append(" * NIST test cases from ACVP-Server %s, part %d of %d" % (ACVP_VERSION, n, total))
    out.append(" * Made by host/gen_acvp.py")
    out.append(" */")
    out.append("")
    out.append("#define ACVP_PART   %d" % n)
    out.append("#define ACVP_PARTS  %d" % total)
    out.append("")
    for s, v in names.items():
        out.append('static const char %s[] = "%s";' % (v, s))
    out.append("")
    for b, v in blobs.items():
        out.append("static const uint8_t %s[%d] = {" % (v, len(b)))
        for i in range(0, len(b), 20):
            out.append("    " + ",".join("0x%02X" % x for x in b[i:i + 20]) + ",")
        out.append("};")
    out.append("")
    out.append("static const acvp_case_t s_cases[] = {")
    out.extend(rows)
    out.append("};")
    out.append("")
    out.append("#define ACVP_CASES (sizeof(s_cases) / sizeof(s_cases[0]))")
    out.append("")

    path = os.path.join(OUT, "acvp_part%d.h" % n)
    with open(path, "w", newline="\n") as fh:
        fh.write("\n".join(out))
    size = sum(len(b) for b in blobs)
    print("part %d, %d cases, %d KB of data" % (n, len(cases), size // 1024))


def check(total):
    exe = os.path.join(HERE, "acvp_host")
    bad = 0
    for n in range(1, total + 1):
        subprocess.run(["gcc", "-O2", "-w", "-DACVP_HOST_PART=%d" % n,
                        "-o", exe, os.path.join(HERE, "acvp_host.c")], check=True)
        r = subprocess.run([exe], capture_output=True, text=True)
        last = r.stdout.strip().splitlines()[-1] if r.stdout.strip() else "no output"
        print("PC, plain C,", last)
        for line in r.stdout.splitlines():
            if line.endswith("FAIL"):
                print("  " + line)
        if r.returncode != 0:
            bad = 1
    if os.path.exists(exe):
        os.remove(exe)
    return bad


def main():
    fetch()
    cases = collect()
    parts = split(cases)
    for f in os.listdir(OUT):
        if f.startswith("acvp_part") and f.endswith(".h"):
            os.remove(os.path.join(OUT, f))
    for i, p in enumerate(parts):
        write_part(i + 1, len(parts), p)
    count = {}
    for c in cases:
        count[c["set"]] = count.get(c["set"], 0) + 1
    for name, n in PSETS.items():
        print("%s, %d cases" % (name, count.get(n, 0)))
    print("%d cases in %d parts" % (len(cases), len(parts)))
    if "--check" in sys.argv:
        sys.exit(check(len(parts)))


if __name__ == "__main__":
    main()
