#!/usr/bin/env python3
#
# acvts_pc.py
# NIST ACVTS client for the pq_acvts and slh_acvts boards
#
# Copyright (c) 2026 Armstrong Subero
# SPDX-License-Identifier: Apache-2.0

import argparse
import base64
import binascii
import getpass
import glob
import hashlib
import hmac
import json
import os
import re
import ssl
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

USAGE = """
python acvts_pc.py list                       show all runs
python acvts_pc.py login                      test the certificate and login code
python acvts_pc.py COM4 check                 run published cases, sends nothing
python acvts_pc.py COM4 run ML-KEM-768 keyGen
python acvts_pc.py COM4 resume 12345          carry on with a session
python acvts_pc.py results 12345              get the marks again
"""

SERVER = "https://demo.acvts.nist.gov"
API = "/acvp/v1"
HERE = os.path.dirname(os.path.abspath(__file__))
RUNS = os.path.join(HERE, "runs")
CREDS = os.path.join(os.path.expanduser("~"), "Desktop", "ACVIS")

SETS = {
    "ML-KEM-512": 512,
    "ML-KEM-768": 768,
    "ML-KEM-1024": 1024,
    "ML-DSA-44": 44,
    "ML-DSA-65": 65,
    "ML-DSA-87": 87,
    "SLH-DSA-SHA2-128s": 128,
    "SLH-DSA-SHA2-128f": 1128,
}

MODES = {
    "ML-KEM": ["keyGen", "encapDecap"],
    "ML-DSA": ["keyGen", "sigGen", "sigVer"],
    "SLH-DSA": ["keyGen", "sigGen", "sigVer"],
}

PROGRAMS = {
    "ML-KEM": "pq_acvts",
    "ML-DSA": "pq_acvts",
    "SLH-DSA": "slh_acvts",
}

SAMPLES = {
    "pq_acvts": "sample_cases.json",
    "slh_acvts": "sample_slh.json",
}

REVISIONS = {
    ("ML-KEM", "keyGen"): "FIPS203",
    ("ML-KEM", "encapDecap"): "FIPS203-tr1",
    ("ML-DSA", "keyGen"): "FIPS204",
    ("ML-DSA", "sigGen"): "FIPS204-tr1",
    ("ML-DSA", "sigVer"): "FIPS204",
    ("SLH-DSA", "keyGen"): "FIPS205-tr1",
    ("SLH-DSA", "sigGen"): "FIPS205-tr1",
    ("SLH-DSA", "sigVer"): "FIPS205-tr1",
}

# Same numbers as acvts_run.h
KEM_KEYGEN, KEM_ENCAP, KEM_DECAP, KEM_DKCHECK, KEM_EKCHECK = 0, 1, 2, 3, 4
DSA_KEYGEN, DSA_SIGGEN, DSA_SIGVER = 5, 6, 7
EXTERNAL, PREHASH, INTERNAL, EXTMU = 0, 1, 2, 3

# Same numbers as slh_acvts
SLH_KEYGEN, SLH_SIGN, SLH_VERIFY = 0, 1, 2
SLH_PURE, SLH_INTERNAL = 0, 1

# Hash numbers used by mldsa-native
HASHES = {
    "SHA2-224": 1,
    "SHA2-256": 2,
    "SHA2-384": 3,
    "SHA2-512": 4,
    "SHA2-512/224": 5,
    "SHA2-512/256": 6,
    "SHA3-224": 7,
    "SHA3-256": 8,
    "SHA3-384": 9,
    "SHA3-512": 10,
    "SHAKE-128": 11,
    "SHAKE-256": 12,
}

BOARD_FAULTS = {
    "1": "an input has the wrong length",
    "2": "it does not know this kind of question",
    "3": "it does not know this hash",
    "4": "the library refused the input",
}


class Stop(Exception):
    pass


def family(pset):
    return "-".join(pset.split("-")[:2])


def say(*words):
    print(*words, flush=True)


# Board

class Board:
    # Talks to the board one line at a time
    BLOCK = 512

    def __init__(self, port):
        try:
            import serial
        except ImportError:
            raise Stop("pyserial is missing, run pip install pyserial")

        try:
            self.ser = serial.Serial(port, 115200, timeout=0.05)
        except serial.SerialException as e:
            raise Stop("could not open %s, %s" % (port, e))

        self.count = 0
        self.resent = 0
        self.slow = False
        self.rest = b""

        time.sleep(0.2)
        self.ser.reset_input_buffer()
        self.ser.write(b"\r")

    def _send(self, data):
        if not self.slow:
            self.ser.write(data)
            return
        for i in range(len(data)):
            self.ser.write(data[i:i + 1])
            self.ser.flush()
            time.sleep(0.001)

    def _line(self, end):
        while b"\n" not in self.rest:
            if time.time() > end:
                return None
            self.rest += self.ser.read(4096)
        line, self.rest = self.rest.split(b"\n", 1)
        return line.strip().decode("ascii", "replace")

    def ask(self, text, seconds=3.0, tries=6):
        # Send a command and wait for the reply
        self.count = (self.count + 1) % 100
        tag = "#%02d" % self.count
        body = "%s %s " % (tag, text)
        line = "%s%08X\r" % (body, binascii.crc32(body.encode()))

        for attempt in range(tries):
            if attempt:
                self.resent += 1
            if attempt == 2 and not self.slow:
                say("the board is missing characters, sending slower")
                self.slow = True
            self._send(line.encode())
            end = time.time() + seconds + len(line) / 11000.0

            while True:
                got = self._line(end)
                if got is None:
                    break
                if got.startswith("#--"):
                    break
                if not got.startswith(tag + " ") or len(got) < 13:
                    continue
                head, crc = got[:-8], got[-8:]
                if "%08X" % binascii.crc32(head.encode()) != crc:
                    break
                answer = head[4:].strip()
                if answer.startswith("+"):
                    return answer[1:].strip()
                raise Refused(answer[1:].strip())

        raise Stop("the board stopped answering, press reset and use resume")

    def hello(self, program=None):
        try:
            text = self.ask("H", seconds=1.0, tries=4)
        except Stop:
            raise Stop("no answer from the board, is %s flashed and the port free"
                       % (program or "pq_acvts or slh_acvts"))
        name = text.split()[0]
        if name not in SAMPLES or not text.startswith(name + " 1 "):
            raise Stop("the board runs something else, " + text)
        if program and name != program:
            raise Stop("this needs %s on the board and it has %s" % (program, name))
        return text

    def put(self, slot, data):
        for off in range(0, len(data), self.BLOCK):
            part = data[off:off + self.BLOCK]
            got = self.ask("W %s %d %s" % (slot, off, part.hex().upper()))
            if int(got) != off + len(part):
                raise Refused("length")

    def take(self, slot, length):
        out = b""
        while len(out) < length:
            n = min(self.BLOCK, length - len(out))
            part = bytes.fromhex(self.ask("O %s %d %d" % (slot, len(out), n)))
            if len(part) != n:
                raise Refused("length")
            out += part
        return out

    def answer(self, q):
        # Run one question on the board
        for attempt in range(3):
            try:
                self.ask("C")
                slots = [q["key"], q["inp"], q["ctx"], q["rnd"], q["sig"]]
                for name, data in zip("KIXRS", slots):
                    self.put(name, data)
                got = self.ask("G %d %d %d %d %d %s" % (
                    q["kind"], q["set"], q["mode"], q["hash"], q["seedkey"],
                    " ".join(str(len(s)) for s in slots)), seconds=60.0)
                a, b, valid, us = [int(x) for x in got.split()]
                return self.take("A", a), self.take("B", b), valid == 1, us
            except Refused as e:
                # Send the inputs again after a reset
                word = str(e)
                if word.startswith("answer "):
                    raise Stop("the board could not answer, "
                               + BOARD_FAULTS.get(word[7:], word))
                if attempt == 2:
                    raise Stop("the board refused a question, " + word)


class Refused(Exception):
    pass


# Questions and answers

def hexa(t, name):
    if name not in t:
        raise Stop("a question has no " + name)
    return bytes.fromhex(t[name])


def question(algorithm, mode, g, t):
    # Turn a NIST question into board inputs
    q = dict(kind=0, set=SETS[g["parameterSet"]], mode=EXTERNAL, hash=0,
             seedkey=0, key=b"", inp=b"", ctx=b"", rnd=b"", sig=b"")
    seed = g.get("keyFormat") == "seed"

    if (algorithm, mode) == ("ML-KEM", "keyGen"):
        q.update(kind=KEM_KEYGEN, key=hexa(t, "d") + hexa(t, "z"))
        return q

    if (algorithm, mode) == ("ML-KEM", "encapDecap"):
        fn = g["function"]
        if fn == "encapsulation":
            q.update(kind=KEM_ENCAP, key=hexa(t, "ek"), inp=hexa(t, "m"))
        elif fn == "decapsulation":
            key = hexa(t, "d") + hexa(t, "z") if seed else hexa(t, "dk")
            q.update(kind=KEM_DECAP, key=key, seedkey=int(seed), inp=hexa(t, "c"))
        elif fn == "decapsulationKeyCheck":
            q.update(kind=KEM_DKCHECK, key=hexa(t, "dk"))
        elif fn == "encapsulationKeyCheck":
            q.update(kind=KEM_EKCHECK, key=hexa(t, "ek"))
        else:
            raise Stop("NIST sent a function this script does not know, " + fn)
        return q

    if (algorithm, mode) == ("ML-DSA", "keyGen"):
        q.update(kind=DSA_KEYGEN, key=hexa(t, "seed"))
        return q

    if algorithm == "SLH-DSA":
        if mode == "keyGen":
            key = hexa(t, "skSeed") + hexa(t, "skPrf") + hexa(t, "pkSeed")
            q.update(kind=SLH_KEYGEN, key=key)
            return q
        if g["signatureInterface"] == "external":
            if g["preHash"] != "pure":
                raise Stop("NIST sent a pre hash question that was not asked for")
            q.update(mode=SLH_PURE, ctx=hexa(t, "context"))
        else:
            q["mode"] = SLH_INTERNAL
        q["inp"] = hexa(t, "message")
        if mode == "sigGen":
            q.update(kind=SLH_SIGN, key=hexa(t, "sk"))
            if not g["deterministic"]:
                q["rnd"] = hexa(t, "additionalRandomness")
        else:
            q.update(kind=SLH_VERIFY, key=hexa(t, "pk"), sig=hexa(t, "signature"))
        return q

    # Message, same for signing and verifying
    if g["signatureInterface"] == "external":
        q["ctx"] = hexa(t, "context")
        q["inp"] = hexa(t, "message")
        if g["preHash"] == "preHash":
            q["mode"] = PREHASH
            q["hash"] = HASHES[t["hashAlg"]]
    elif g["externalMu"]:
        q["mode"] = EXTMU
        q["inp"] = hexa(t, "mu")
    else:
        q["mode"] = INTERNAL
        q["inp"] = hexa(t, "message")

    if mode == "sigGen":
        key = hexa(t, "seed") if seed else hexa(t, "sk")
        q.update(kind=DSA_SIGGEN, key=key, seedkey=int(seed))
        if not g["deterministic"]:
            q["rnd"] = hexa(t, "rnd")
    else:
        q.update(kind=DSA_SIGVER, key=hexa(t, "pk"), sig=hexa(t, "signature"))

    return q


def reply(q, a, b, valid):
    # Turn the board output into a NIST answer
    a = a.hex().upper()
    b = b.hex().upper()

    if q["set"] in (128, 1128):
        if q["kind"] == SLH_KEYGEN:
            return {"pk": a, "sk": b}
        if q["kind"] == SLH_SIGN:
            return {"signature": a}
        return {"testPassed": valid}

    if q["kind"] == KEM_KEYGEN:
        return {"ek": a, "dk": b}
    if q["kind"] == KEM_ENCAP:
        return {"c": a, "k": b}
    if q["kind"] == KEM_DECAP:
        return {"k": a}
    if q["kind"] == DSA_KEYGEN:
        return {"pk": a, "sk": b}
    if q["kind"] == DSA_SIGGEN:
        return {"signature": a}
    return {"testPassed": valid}


def describe(g):
    words = [g["parameterSet"]]
    for name in ("function", "signatureInterface", "preHash", "keyFormat"):
        if name in g:
            words.append(g[name])
    if g.get("externalMu"):
        words.append("external mu")
    if "deterministic" in g:
        words.append("deterministic" if g["deterministic"] else "hedged")
    return " ".join(words)


def registration(pset, mode, revision=None):
    algorithm = family(pset)
    slh = algorithm == "SLH-DSA"
    reg = {
        "algorithm": algorithm,
        "mode": mode,
        "revision": revision or REVISIONS[(algorithm, mode)],
    }
    new = reg["revision"].endswith("tr1")

    if mode in ("sigGen", "sigVer"):
        reg["capabilities"] = [{
            "parameterSets": [pset],
            "messageLength": [{"min": 8, "max": 65536, "increment": 8}],
            "contextLength": [{"min": 0, "max": 2040, "increment": 8}],
        }]
        reg["signatureInterfaces"] = ["external", "internal"]
        reg["preHash"] = ["pure"]
        if not slh:
            reg["capabilities"][0]["hashAlgs"] = list(HASHES)
            reg["preHash"].append("preHash")
            reg["externalMu"] = [True, False]
        if mode == "sigGen":
            reg["deterministic"] = [True, False]
    else:
        reg["parameterSets"] = [pset]
        if mode == "encapDecap":
            reg["functions"] = ["encapsulation", "decapsulation",
                                "encapsulationKeyCheck", "decapsulationKeyCheck"]

    if new and not slh:
        reg["keyFormats"] = ["seed", "expanded"]

    return reg


# NIST server

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def totp(seed, window):
    mac = hmac.new(seed, struct.pack(">Q", window), hashlib.sha256).digest()
    at = mac[-1] & 15
    value = struct.unpack(">I", mac[at:at + 4])[0] & 0x7FFFFFFF
    return "%08d" % (value % 100000000)


def token_expiry(token):
    try:
        part = token.split(".")[1]
        part += "=" * (-len(part) % 4)
        return float(json.loads(base64.urlsafe_b64decode(part)).get("exp", 0))
    except (IndexError, ValueError, AttributeError):
        return 0.0


def one_file(folder, what, *patterns):
    found = []
    for p in patterns:
        found += glob.glob(os.path.join(glob.escape(folder), p))
    found = sorted(set(found))
    if len(found) != 1:
        raise Stop("expected one %s in %s, found %d" % (what, folder, len(found)))
    return found[0]


class Nist:
    def __init__(self, folder, server=SERVER, ca=None):
        if not os.path.isdir(folder):
            raise Stop("no folder " + folder)

        self.server = server
        self.host = urllib.parse.urlsplit(server).hostname
        self.store = os.path.join(folder, "acvts_tokens.json")
        self.limit = 0

        cert = one_file(folder, "certificate", "*.cer", "*.crt")
        key = one_file(folder, "private key", "*.key")
        seed = one_file(folder, "code seed", "*totp*.txt")

        with open(seed, encoding="utf-8-sig") as fh:
            try:
                self.seed = base64.b64decode("".join(fh.read().split()), validate=True)
            except ValueError:
                raise Stop("the code seed file is not BASE64")

        context = ssl.create_default_context(cafile=ca)
        try:
            import certifi
            context.load_verify_locations(certifi.where())
        except ImportError:
            pass
        context.post_handshake_auth = True
        self._load_cert(context, cert, key)

        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=context), NoRedirect())
        self.saved = {}
        if os.path.exists(self.store):
            with open(self.store) as fh:
                self.saved = json.load(fh)

    @staticmethod
    def _load_cert(context, cert, key):
        with open(cert, "rb") as fh:
            data = fh.read()

        made = None
        if b"-----BEGIN" not in data:
            made = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
            made.write(ssl.DER_cert_to_PEM_cert(data))
            made.close()
            cert = made.name

        try:
            context.load_cert_chain(
                cert, key, password=lambda: getpass.getpass("Private key password "))
        except ssl.SSLError as e:
            raise Stop("the certificate and private key do not load together, %s" % e)
        finally:
            if made:
                os.remove(made.name)

    def _save(self):
        with open(self.store, "w") as fh:
            json.dump(self.saved, fh)

    def _http(self, method, url, body=None, token=None):
        data = None
        headers = {"User-Agent": "acvts_pc 1", "Accept": "application/json"}

        if body is not None:
            data = json.dumps([{"acvVersion": "1.0"}, body]).encode()
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = "Bearer " + token

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=180) as r:
                return r.status, r.read(), r.headers
        except urllib.error.HTTPError as e:
            return e.code, e.read(), e.headers
        except urllib.error.URLError as e:
            raise Stop("could not reach %s, %s" % (self.host, e.reason))
        except OSError as e:
            raise Stop("the connection to %s broke, %s" % (self.host, e))

    @staticmethod
    def _body(data):
        try:
            msg = json.loads(data)
        except ValueError:
            return None
        if isinstance(msg, list):
            return msg[1] if len(msg) > 1 else {}
        return msg

    def _complain(self, doing, status, data, headers):
        text = data.decode("utf-8", "replace").strip()
        words = ["NIST answered %d while %s" % (status, doing)]
        if text and not text.startswith("<"):
            words.append(text[:1500])
        if status in (401, 403) and headers and headers.get("Date"):
            from email.utils import parsedate_to_datetime
            off = time.time() - parsedate_to_datetime(headers["Date"]).timestamp()
            if abs(off) > 20:
                words.append("this PC's clock is %d seconds off, sync it and try again" % off)
        stop = Stop("\n".join(words))
        stop.status = status
        raise stop

    def _code(self):
        # Login codes work once, wait for a new one
        window = int(time.time()) // 30
        if window <= self.saved.get("window", 0) and window > self.saved.get("window", 0) - 3:
            wait = (self.saved["window"] + 1) * 30 - time.time() + 1
            say("waiting %d seconds for a new login code" % wait)
            time.sleep(wait)
            window = int(time.time()) // 30
        self.saved["window"] = window
        self._save()
        return totp(self.seed, window)

    def login(self, name="login"):
        # Get or renew a token
        for attempt in range(2):
            body = {"password": self._code()}
            if name != "login":
                body["accessToken"] = self.saved[name]

            status, data, headers = self._http("POST", self.server + API + "/login", body)
            got = self._body(data)
            if status == 200 and isinstance(got, dict) and got.get("accessToken"):
                break
            if attempt or status not in (401, 403):
                self._complain("logging in", status, data, headers)
            say("NIST did not take the login code, trying the next one")

        if got.get("largeEndpointRequired"):
            self.limit = int(got.get("sizeConstraint") or 0)
        self.saved[name] = got["accessToken"]
        self._save()

    def _token(self, name):
        if name not in self.saved:
            if name != "login":
                raise Stop("no token here for session " + name.split("/")[-1])
            self.login()
        elif token_expiry(self.saved[name]) < time.time() + 60:
            if name == "login":
                self.saved.pop("login")
            self.login(name)
        return self.saved[name]

    def call(self, method, path, name, doing, body=None):
        if not re.fullmatch(re.escape(API) + r"(/[A-Za-z0-9]+)+", path):
            raise Stop("NIST sent an address this script will not open, " + path)

        for attempt in range(2):
            token = self._token(name)
            status, data, headers = self._http(method, self.server + path, body, token)
            if status == 401 and attempt == 0:
                self.login(name)
                continue
            break

        if status < 200 or status > 299:
            self._complain(doing, status, data, headers)
        return self._body(data)

    def new_session(self, reg, sample):
        got = self.call("POST", API + "/testSessions", "login", "asking for a session",
                        {"isSample": sample, "algorithms": [reg]})
        url = urllib.parse.urlsplit(got["url"]).path
        number = url.rstrip("/").split("/")[-1]
        if not number.isdigit():
            raise Stop("NIST sent a session without a number")
        if got.get("accessToken"):
            self.saved[url] = got.pop("accessToken")
            self._save()
        got["url"] = url
        return number, got

    def questions(self, session, path):
        while True:
            got = self.call("GET", path, session, "fetching the questions")
            wait = got.get("retry")
            if not wait:
                return got
            wait = max(5, min(int(wait), 60))
            say("NIST is still making the questions, trying again in %d seconds" % wait)
            time.sleep(wait)

    def submit(self, session, path, answers):
        size = len(json.dumps(answers)) + 64
        if not self.limit or size < self.limit:
            self.call("POST", path + "/results", session, "sending the answers", answers)
            return

        got = self.call("POST", API + "/large", session, "asking for a large upload",
                        {"submissionSize": size, "vectorSetUrl": path})
        parts = urllib.parse.urlsplit(got["url"])
        if parts.scheme != "https" or not (parts.hostname or "").endswith(".nist.gov"):
            raise Stop("NIST sent an upload address outside nist.gov")
        status, data, headers = self._http("POST", got["url"], answers,
                                           got.get("accessToken") or self._token(session))
        if status < 200 or status > 299:
            self._complain("sending the answers", status, data, headers)


# Runs

def run_folder(number):
    return os.path.join(RUNS, str(number))


def load(path, other=None):
    if not os.path.exists(path):
        return other
    with open(path) as fh:
        return json.load(fh)


def save(path, data):
    with open(path + ".new", "w") as fh:
        json.dump(data, fh, indent=1)
    os.replace(path + ".new", path)


def open_run(number):
    run = load(os.path.join(run_folder(number), "run.json"))
    if run is None:
        raise Stop("no run %s in %s" % (number, RUNS))
    return run


def save_run(run):
    save(os.path.join(run_folder(run["session"]), "run.json"), run)


def answer_all(board, prompt, kept):
    # Answer all the questions and save as we go
    done = {}
    if os.path.exists(kept):
        with open(kept) as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                    done[row["tcId"]] = row
                except ValueError:
                    pass

    total = sum(len(g["tests"]) for g in prompt["testGroups"])
    if done:
        say("%d of %d were answered before" % (len(done), total))

    out = []
    n = 0
    with open(kept, "a") as fh:
        for g in prompt["testGroups"]:
            tests = []
            for t in g["tests"]:
                n += 1
                if t["tcId"] not in done:
                    q = question(prompt["algorithm"], prompt["mode"], g, t)
                    a, b, valid, us = board.answer(q)
                    row = {"tcId": t["tcId"]}
                    row.update(reply(q, a, b, valid))
                    fh.write(json.dumps(row) + "\n")
                    fh.flush()
                    done[t["tcId"]] = row
                    say("%4d of %d  tc %-4d %s  %.3f ms" % (
                        n, total, t["tcId"], describe(g), us / 1000.0))
                tests.append(done[t["tcId"]])
            out.append({"tgId": g["tgId"], "tests": tests})
    return out


def work(nist, board, run):
    folder = run_folder(run["session"])

    for path in run["vectorSets"]:
        vs = path.split("/")[-1]
        if vs in run["sent"]:
            continue

        file = os.path.join(folder, "questions_%s.json" % vs)
        prompt = load(file)
        if prompt is None:
            say("fetching the questions of vector set " + vs)
            prompt = nist.questions(run["url"], path)
            if not prompt.get("testGroups"):
                raise Stop("NIST sent no questions, " + json.dumps(prompt)[:300])
            save(file, prompt)

        groups = answer_all(board, prompt, os.path.join(folder, "answers_%s.jsonl" % vs))
        answers = {"vsId": prompt["vsId"], "algorithm": prompt["algorithm"],
                   "mode": prompt["mode"], "revision": prompt["revision"],
                   "testGroups": groups}
        save(os.path.join(folder, "sent_%s.json" % vs), answers)
        say("sending the answers to NIST")
        nist.submit(run["url"], path, answers)
        run["sent"].append(vs)
        save_run(run)

    if board.resent:
        say("%d serial lines were sent again" % board.resent)
    marks(nist, run)


def marks(nist, run):
    waiting = ("incomplete", "unreceived", "processing", "kattest", "submitted", "pending")
    end = time.time() + 1800

    say("waiting for the marks")
    while True:
        got = nist.call("GET", run["url"] + "/results", run["url"], "asking for the marks")
        states = [str(r.get("status", "")).lower() for r in got.get("results", [])]
        if got.get("passed") or (states and not any(s in waiting for s in states)):
            break
        if time.time() > end:
            raise Stop("NIST is still marking, use results %s later" % run["session"])
        say("NIST is still marking, asking again in 15 seconds")
        time.sleep(15)

    folder = run_folder(run["session"])
    save(os.path.join(folder, "nist_marks.json"), got)
    run["passed"] = bool(got.get("passed"))
    run["marked"] = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    save_run(run)

    say("")
    say("%s %s, session %s" % (run["set"], run["mode"], run["session"]))
    for r in got.get("results", []):
        say("  vector set %s  %s" % (str(r.get("vectorSetUrl", "")).split("/")[-1],
                                     r.get("status")))

    if run["passed"]:
        say("NIST Demo server, PASSED")
        return

    say("NIST Demo server, NOT PASSED")
    for path in run["vectorSets"]:
        try:
            got = nist.call("GET", path + "/results", run["url"], "asking which cases failed")
        except Stop as e:
            say(str(e))
            continue
        vs = path.split("/")[-1]
        save(os.path.join(folder, "nist_marks_%s.json" % vs), got)
        got = got.get("results", got)
        bad = [t for t in got.get("tests", []) if str(t.get("result")).lower() != "passed"]
        for t in bad[:20]:
            say("  tc %s  %s  %s" % (t.get("tcId"), t.get("result"), t.get("reason", "")))


def cmd_run(args):
    pset, mode = pick(args.words)
    board = Board(args.port)
    build = board.hello(PROGRAMS[family(pset)])
    say("board ready, " + build)

    nist = Nist(args.creds, args.server, args.ca)
    reg = registration(pset, mode, args.revision)
    say("asking NIST for %s %s questions, %s" % (pset, mode, reg["revision"]))
    try:
        number, got = nist.new_session(reg, args.sample)
    except Stop as e:
        # Try the older edition of the test
        if getattr(e, "status", 0) != 400 or not reg["revision"].endswith("-tr1"):
            raise
        say(str(e))
        reg = registration(pset, mode, reg["revision"][:-4])
        say("asking again with " + reg["revision"])
        number, got = nist.new_session(reg, args.sample)

    os.makedirs(run_folder(number), exist_ok=True)
    save(os.path.join(run_folder(number), "nist_session.json"), got)
    sets = [urllib.parse.urlsplit(u).path for u in got.get("vectorSetUrls", [])]
    run = {"session": number, "url": got["url"], "set": pset, "mode": mode,
           "revision": reg["revision"], "server": args.server, "sample": args.sample,
           "board": build, "vectorSets": sets, "sent": [], "passed": None,
           "started": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())}
    save_run(run)
    say("session %s" % number)
    if not sets:
        raise Stop("NIST made the session without any vector sets")

    work(nist, board, run)


def cmd_resume(args):
    run = open_run(args.words[0])
    board = Board(args.port)
    say("board ready, " + board.hello(PROGRAMS[family(run["set"])]))
    work(Nist(args.creds, run["server"], args.ca), board, run)


def cmd_results(args):
    run = open_run(args.words[0])
    marks(Nist(args.creds, run["server"], args.ca), run)


def cmd_login(args):
    nist = Nist(args.creds, args.server, args.ca)
    say("certificate and key loaded")
    nist.login()
    say("logged in to " + nist.host)


def cmd_list(args):
    runs = []
    for path in glob.glob(os.path.join(glob.escape(RUNS), "*", "run.json")):
        runs.append(load(path))

    for pset in SETS:
        for mode in MODES[family(pset)]:
            mine = [r for r in runs if (r["set"], r["mode"]) == (pset, mode)]
            mine.sort(key=lambda r: int(r["session"]))
            words = []
            for r in mine:
                state = {True: "PASSED", False: "NOT PASSED", None: "not finished"}[r["passed"]]
                words.append("session %s %s%s" % (r["session"], state,
                                                  " sample" if r["sample"] else ""))
            say("%-18s %-11s %s" % (pset, mode, ", ".join(words) or "not run"))


def cmd_check(args):
    # Run published cases with known answers
    board = Board(args.port)
    build = board.hello()
    say("board ready, " + build)
    files = args.words or [os.path.join(HERE, SAMPLES[build.split()[0]])]
    n = bad = 0
    start = time.time()

    for file in files:
        for vs in load(file):
            for g in vs["testGroups"]:
                for t in g["tests"]:
                    q = question(vs["algorithm"], vs["mode"], g, t["prompt"])
                    a, b, valid, us = board.answer(q)
                    got = reply(q, a, b, valid)
                    good = all(got.get(k) == (v.upper() if isinstance(v, str) else v)
                               for k, v in t["expected"].items())
                    n += 1
                    bad += not good
                    say("%4d  %s %s %s  %.3f ms  %s" % (
                        n, vs["mode"], describe(g), t["prompt"].get("hashAlg", ""),
                        us / 1000.0, "PASS" if good else "FAIL"))

    say("")
    say("%d of %d PASS in %d seconds, %d serial lines sent again" % (
        n - bad, n, time.time() - start, board.resent))
    if bad:
        raise Stop("do not send anything to NIST yet")


def pick(words):
    if len(words) == 2:
        for pset in SETS:
            for mode in MODES[family(pset)]:
                if words[0].lower() == pset.lower() and words[1].lower() == mode.lower():
                    return pset, mode
    raise Stop("give a parameter set and a mode, such as ML-KEM-768 keyGen")


def main():
    p = argparse.ArgumentParser(usage=USAGE)
    p.add_argument("words", nargs="*")
    p.add_argument("--creds", default=CREDS)
    p.add_argument("--sample", action="store_true",
                   help="a sample session, where NIST also gives out the answers")
    p.add_argument("--revision", help="another revision, such as FIPS204")
    p.add_argument("--server", default=SERVER, help=argparse.SUPPRESS)
    p.add_argument("--ca", help=argparse.SUPPRESS)
    args = p.parse_args()

    alone = {"login": (cmd_login, 0), "list": (cmd_list, 0), "results": (cmd_results, 1)}
    wired = {"run": (cmd_run, 2), "resume": (cmd_resume, 1), "check": (cmd_check, None)}
    words = args.words

    if words and words[0] in alone:
        fn, need = alone[words[0]]
        args.words = words[1:]
    elif len(words) > 1 and words[1] in wired:
        fn, need = wired[words[1]]
        args.port = words[0]
        args.words = words[2:]
    else:
        print(USAGE)
        return 1

    if need is not None and len(args.words) != need:
        print(USAGE)
        return 1

    try:
        fn(args)
    except Stop as e:
        say("")
        say("STOPPED, " + str(e))
        return 1
    except OSError as e:
        # Port unplugged or file problem
        say("")
        say("STOPPED, a port or file error, %s" % e)
        return 1
    except KeyboardInterrupt:
        say("")
        say("stopped, use resume to carry on")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
