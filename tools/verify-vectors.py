#!/usr/bin/env python3
"""Checks every file in vectors/v1/ against the implementation in tools/. MIT.

    python3 tools/verify-vectors.py              # all files, in parallel
    python3 tools/verify-vectors.py sas.json     # one or more files by name

Standard library only. Exit code 0 means every check passed. This program shares
tools/msplib.py and tools/mspsession.py with the generator, so it proves that the
files match that code and nothing more. The independent evidence is a second
implementation: see tools/independent-signer/.
"""
import json, os, sys
from concurrent.futures import ProcessPoolExecutor
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
from msplib import *
from mspsession import Participant, decode_body, REPLY
V1 = os.path.join(HERE, "..", "vectors", "v1")
un = bytes.fromhex

def refused(f, *a):
    try: f(*a)
    except ValueError as e: return str(e)
    return None

def code(j, ck):
    ck("alphabet", j["alphabet"] == ALPHA)
    for g in j["generate"]: ck("generate " + g["code"], make_code(g["participants"], g["random10"]) == g["code"] and normalize_code(g["code"]) == (g["code"], g["participants"]))
    for x in j["accept"]["inputs"]: ck("normalize " + repr(x), normalize_code(x) == (j["accept"]["code"], j["accept"]["participants"]))
    for x in j["refuse"]: ck("refuse: " + x["why"], refused(normalize_code, x["input"]) == x["reason"])
    d = j["derive"]; k, c = derive_code(d["code"])
    s = j["supplied"]; a = s["accept"]
    for g in s["make"]:
        made = supply_code(g["participants"], g["typed"])
        ck("supply " + repr(g["typed"]), (made, show_code(made), alert_for(made)) == (g["code"], g["shown"], g["easy_to_guess"]) and normalize_code(made) == (made, g["participants"]))
    for x in a["inputs"]: ck("normalize " + repr(x), normalize_code(x) == (a["code"], a["participants"]))
    for x in s["refuse_secret"]: ck("refuse secret: " + x["why"], refused(supply_code, 3, x["secret"]) == x["reason"])
    for want, rows in ((True, s["alert"]), (False, s["no_alert"])):
        for x in rows: ck(f"alert {want}: " + x["why"], easy_to_guess(x["secret"]) is want and len(counted(x["secret"])) == x["counted"])
    ck("supplied: K_code, channel_id", [x.hex() for x in derive_code(s["derive"]["code"])] == [s["derive"]["K_code"], s["derive"]["channel_id"]])
    ck("salt", sha256(b"MSP-V1-KDF-SALT").hex() == d["salt_v1"]); ck("K_code", k.hex() == d["K_code"]); ck("channel_id", c.hex() == d["channel_id"])

def hello(j, ck):
    kc, pk, r = un(j["K_code"]), un(j["pk"]), un(j["r"]); h = make_hello(kc, pk, commit(pk, r))
    ck("commitment", commit(pk, r).hex() == j["cm"]); ck("hello bytes", h.hex() == j["hello"] == j["mac_input"] + j["mac"] and len(h) == 109)
    ck("parses", parse_hello(kc, h) == (pk, un(j["cm"]), 0))
    ck("reply requested", parse_hello(kc, un(j["reply_requested"])) == (pk, un(j["cm"]), REPLY) and make_hello(kc, pk, un(j["cm"]), caps=REPLY).hex() == j["reply_requested"])
    ck("unknown capability bits accepted", isinstance(parse_hello(kc, un(j["accept_unknown_capability_bits"])), tuple))
    for x in j["ignore"]: ck("ignore: " + x["why"], parse_hello(kc, un(x["hello"])) == x["result"])

def pair(j, ck):
    kc, ch, a, b = un(j["K_code"]), un(j["channel_id"]), j["a"], j["b"]
    ck("public keys", all(x25519_pub(un(x["sk"])).hex() == x["pk"] for x in (a, b)))
    for x, y in ((a, b), (b, a)):
        z = x25519(un(x["sk"]), un(y["pk"])); ck("shared secret", z.hex() == j["shared_secret"])
        ck("K_AB", pair_key(kc, ch, un(x["pk"]), un(y["pk"]), z).hex() == j["K_AB"])
    ck("info", j["info"] == (b"MSP-V1-PAIR" + ch + b"".join(sorted((un(a["pk"]), un(b["pk"]))))).hex())
    for u in j["refuse_all_zero_shared_secret"]: ck("all-zero " + u[:8], x25519(un(a["sk"]), un(u)) == bytes(32))

def envelope(j, ck):
    K, ch, pk = un(j["K_AB"]), un(j["channel_id"]), dict(a=un(j["a"]), b=un(j["b"]))
    for m in j["mids"]: ck("mid", mid(ch, pk[m["sender"]], m["type"], m["round"]).hex() == m["mid"])
    for x in j["seal"]:
        f, t = pk[x["sender"]], pk["b" if x["sender"] == "a" else "a"]; re_ = x["re"] and un(x["re"])
        e = parse_envelope(un(x["envelope"]))
        ck(x["name"] + ": nonce", nonce(f, t, x["ctr"]).hex() == x["nonce"]); ck(x["name"] + ": AAD", cbor({k: v for k, v in e.items() if k != 9}).hex() == x["aad"])
        ck(x["name"] + ": seal", seal(K, ch, f, t, x["type"], x["ctr"], un(x["plaintext"]), re_).hex() == x["envelope"])
        ck(x["name"] + ": open", open_envelope(K, f, t, e) == un(x["plaintext"]))
    ids = {key_id(v): v for v in pk.values()}
    for x in j["drop"]:
        e = parse_envelope(un(x["envelope"]))
        ck("drop: " + x["why"], (e is None) if x["stage"] == "structure" else (e is not None and open_envelope(K, ids[e[4]], ids[e[5]], e) is None))
    for x in j["malformed_body"]: ck("body: " + x["why"], refused(uncbor_map, un(x["body"])) is not None)

def sas_(j, ck):
    for c in j["cases"]:
        ps = [(un(p["pk"]), un(p["r"])) for p in c["participants"]]; n = len(ps)
        ck(f"commitments, n={n}", all(commit(p, r).hex() == x["cm"] for (p, r), x in zip(ps, c["participants"])))
        for order in (ps, ps[::-1]):
            pre, d, s = sas(un(j["channel_id"]), order); ck(f"SAS, n={n}", d.hex() == c["preimage_sha256"] and s == c["sas"] and c.get("preimage", pre.hex()) == pre.hex())

def assembly(j, ck):
    for w in j["assemble"]:
        ks = [normalize_key(k)["text"] for k in w["keys_as_exported"]]; ck(w["name"] + ": keys", ks == w["keys_canonical"])
        x = Wallet(w["m"], w["script_type"], ks[::-1], w["network"]); pol, pk = x.policy()
        for a, b in (("descriptor", x.descriptor), ("descriptor_hash", x.hash.hex()), ("first_address", x.address(0, 0)), ("first_change_address", x.address(1, 0)),
                     ("address_0_7", x.address(0, 7)), ("bip388_policy", pol), ("bip388_keys", pk), ("bsms_round2", x.bsms())): ck(w["name"] + ": " + a, w[a] == b)
    a = j["import_accept"]
    for x in a["inputs"]: ck("import: " + x["why"], import_wallet(x["texts"], a["network"]).hash.hex() == a["descriptor_hash"])
    o = j["import_other_paths"]; ck("import: other paths", import_wallet(o["texts"], o["network"]).descriptor == o["descriptor"])
    for x in j["import_refuse"]: ck("refuse import: " + x["why"], refused(import_wallet, x["texts"], x["network"]) == x["reason"])
    p = Participant("37k4-m2xq-tb9" + check_char("37k4m2xqtb9"), bytes(31) + b"\1", bytes(32))
    for x in j["contribution_refuse"]:
        p.terms = x["terms"]; ck("refuse contribution: " + x["why"], refused(p._check_key, x["key"]) is not None)

# ---------------------------------------------------------------- session scripts
def replay(seat):
    """Feeds a script to a fresh participant. Returns None, or a description of the first difference."""
    v = seat["private"]
    p = Participant(v["code"], un(v["sk"]), un(v["r"]), v["initiator"], [import_wallet(w["descriptor"], w["network"]) for w in v["wallets"]])
    if p.pk.hex() != v["pk"]: return "public key"
    shown = None
    for i, s in enumerate(seat["steps"]):
        op = s["do"]
        if op == "recv": out = p.recv(un(s["msg"]))
        elif op == "tick": out = p.tick(s["seconds"])
        elif op == "open_setup": t = s["terms"]; out = p.open_setup(t["m"], t["script_type"], t["network"], t["account"], s.get("note"))
        elif op == "contribute": out = p.contribute(s["key"], s["bridged"])
        elif op == "request": out = p.request(un(s["psbt"]), import_wallet(s["wallet"], s["network"]), s.get("note"))
        elif op == "decline": out = p.decline(*([s["reason"]] if "reason" in s else []))
        elif op == "approve": out = p.approve(un(s["psbt"]))
        else: out = getattr(p, op)()
        if [[t, b.hex()] for t, b in out] != s.get("send", []): return f"step {i} ({op}): sent something else"
        if "sas" in s and p.sas != s["sas"]: return f"step {i}: SAS"
        if "outcome" in s: shown = s["outcome"]
        if p.outcome != shown: return f"step {i} ({op}): outcome {p.outcome}, expected {shown}"
    return None if p.outcome == seat["outcome"] else "final outcome"

def sessions(j, ck):
    for s in j["sessions"]:
        for seat in s["participants"]:
            bad = replay(seat); ck(f"{s['name']} / {seat['name']} ({len(seat['steps'])} steps)", bad is None, bad)

def refusals(j, ck):
    for c in j["cases"]: bad = replay(c); ck(c["name"], bad is None, bad)

HANDLERS = {"code.json": code, "hello.json": hello, "pair.json": pair, "envelope.json": envelope, "sas.json": sas_, "assembly.json": assembly, "sessions.json": sessions, "refusals.json": refusals}

def run(name):
    j = json.load(open(os.path.join(V1, name), encoding="utf-8")); res = []
    HANDLERS[name](j, lambda what, ok, why=None: res.append((bool(ok), what, why)))
    return name, res

if __name__ == "__main__":
    names = sys.argv[1:] or sorted(HANDLERS); total = bad = 0
    for f in sorted(set(os.listdir(V1)) - set(HANDLERS)): print("FAIL  no check for", f); bad += 1
    with ProcessPoolExecutor() as ex:
        for name, res in ex.map(run, names):
            print(f"{name}: {sum(ok for ok, _, _ in res)} of {len(res)} passed"); total += len(res)
            for ok, what, why in res:
                if not ok: bad += 1; print("  FAIL ", what, why or "")
    print(f"\n{total} checks, {bad} failed"); sys.exit(1 if bad else 0)
