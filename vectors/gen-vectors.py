#!/usr/bin/env python3
"""Writes every file in vectors/v1/. Standard library only. MIT.

    python3 vectors/gen-vectors.py            # regenerate
    python3 vectors/gen-vectors.py --check    # fail if the committed files differ

Every "random" value is SHA-256 of a fixed label, so the output is reproducible.
Regenerate only when a normative change alters a computed value, and record the
change in CHANGELOG.md. Test keys only: NEVER FUND ANY WALLET IN THESE FILES.
"""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
from msplib import *
from mspsession import Participant, C

FILES = {}
def put(name, spec, obj):
    FILES[name] = json.dumps(dict(suite="msp-v1", draft="v0.1-draft.4", spec=spec, **obj), indent=1, ensure_ascii=False) + "\n"

rnd = lambda *label: sha256(("MSP-TEST|" + "|".join(map(str, label))).encode())
hx = lambda b: b.hex()

def raises(f, *a):
    try: f(*a)
    except ValueError as e: return str(e)
    raise AssertionError("expected a refusal")

# =================================================================== code.json
CODE3 = make_code(3, "7k4m2xqtb9")
spell = [CODE3, CODE3.upper(), "-".join((CODE3[:4], CODE3[4:8], CODE3[8:])), "-".join((CODE3[:4], CODE3[4:8], CODE3[8:])).upper(),
         " · ".join((CODE3[:4], CODE3[4:8], CODE3[8:])), "  " + " ".join((CODE3[:4], CODE3[4:8], CODE3[8:])).upper() + "\n"]
assert {normalize_code(x) for x in spell} == {(CODE3, 3)}
k3, ch3 = derive_code(CODE3)
bad = [("one character mistyped", CODE3[:5] + "p" + CODE3[6:]), ("two neighbors swapped", CODE3[:4] + CODE3[5] + CODE3[4] + CODE3[6:]),
       ("a character that is never generated (o)", CODE3[:11] + "o"), ("11 characters", CODE3[:11]), ("13 characters", CODE3 + "2"),
       ("Cyrillic look-alike is removed, leaving 11", CODE3[:10] + "\u0430" + CODE3[11:]),
       ("Kelvin sign is not a k (ASCII-only lowercasing)", CODE3.replace("k", "\u212a", 1))]
s16 = "g" + "7k4m2xqtb9"; bad.append(("count character for 16 participants, valid check character", s16 + check_char(s16)))
SUPPLIED = [(3, "River Stone 88 Lamp"), (2, "bitcoin2024"), (5, "3516 2645 1324 6615 2433 1"), (15, "0123456789ilo ILO"),
            (4, "x" + "7kq2m9vtr8" * 6 + "abc")]
sup3 = supply_code(3, SUPPLIED[0][1]); ks, chs = derive_code(sup3)
hide = lambda c, i, x: c[:i] + x + c[i + 1:]
bad += [("a person's secret typed without the rest of the code", "bitcoin2024"),
        ("supplied: one character mistyped", hide(sup3, 5, "w")), ("supplied: two neighbors swapped", sup3[:4] + sup3[5] + sup3[4] + sup3[6:]),
        ("supplied: zero typed for the letter o", sup3.replace("o", "0")), ("supplied: check character left off", sup3[:-1]),
        ("supplied: a check character that is never used (o)", sup3[:-1] + "o"),
        ("supplied: the count changed from three to four", hide(sup3, 1, "4"))]
for w, body in (("supplied: a count character for 16 participants", "ug" + "riverstone88lamp"), ("supplied: a count character outside the set (1)", "u1" + "riverstone88lamp"),
                ("supplied: 31 characters, the last secret character and the check swapped", None), ("supplied: a secret of 9 characters", "u3" + "rivers88x"), ("supplied: a secret of 65 characters", "u3" + ("7kq2m9vtr8" * 7)[:65])):
    if body is None:
        c31 = supply_code(3, "quietharborlanternsdrift2024"); assert len(c31) == 31; bad.append((w, c31[:-2] + c31[-1] + c31[-2])); continue
    bad.append((w, body + check_char(body)))
dice = "3516264513246615243314562"; prose = "seventeenpurplelanternsdriftoverquietharbors"
fresh = lambda label, k, chars: "".join(chars[b % len(chars)] for b in rnd("alert", label) + rnd("alert", label, 2))[:k]
EASY = [("the known miss of Keylay's entropy meter", "bitcoin2024"), ("letters replaced by digits", "b1tc01n2024"), ("a name and a year", "satoshinakamoto2009"),
        ("a passphrase everyone knows", "correcthorsebatterystaple"), ("one character repeated", "a" * 64), ("a sequence", "abcdefghijklmnopqrstuvwxyz0123456789"),
        ("a short string repeated", "bitcoin2024" * 5), ("a telephone number and a year", "4477009001231984"), ("keyboard rows", "qwertyuiopasdfghjklzxcvbnm"),
        ("a slogan and a year, in another language", "zanzendegiazadi1401"), ("33 characters counted", None),
        ("runs that overlap", "abababababab"), ("random but short: the accepted false alarm", fresh("r16", 16, ALPHA))]
base = fresh("p", 40, "abcdefghijklmnopqrstuvwxyz"); cut = next(k for k in range(33, 41) if len(counted(base[:k])) == 33); cut34 = next(k for k in range(33, 41) if len(counted(base[:k])) == 34)
EASY = [(w, s if s else base[:cut]) for w, s in EASY];
QUIET = [("25 rolls of a die", dice), ("rolls of a die and a word", dice + "dice"), ("an uncommon sentence", prose), ("34 characters counted", base[:cut34])]
d20 = fresh("d20", 40, "1234567890"); first = lambda want: d20[:next(k for k in range(19, 41) if len(counted(d20[:k])) == want)]
EASY.append(("19 digits counted", first(19))); QUIET.append(("20 digits counted", first(20)))
assert all(easy_to_guess(s) for _, s in EASY) and not any(easy_to_guess(s) for _, s in QUIET), [(w, len(counted(s))) for w, s in EASY + QUIET]
row = lambda w, s: dict(why=w, secret=s, counted=len(counted(s)))
put("code.json", "5.1, 5.1a, 5.2", dict(
    alphabet=ALPHA,
    generate=[dict(participants=n, random10=t, code=make_code(n, t)) for n, t in ((2, "7k4m2xqtb9"), (3, "7k4m2xqtb9"), (9, "2222222222"), (10, "zzzzzzzzzz"), (15, "k8wdn3hvjc"))],
    accept=dict(inputs=spell, code=CODE3, participants=3),
    refuse=[dict(why=w, input=x, reason=raises(normalize_code, x)) for w, x in bad],
    derive=dict(code=CODE3, salt_v1=hx(sha256(b"MSP-V1-KDF-SALT")), K_code=hx(k3), channel_id=hx(ch3)),
    supplied=dict(
        make=[dict(participants=n, typed=t, code=supply_code(n, t), shown=show_code(supply_code(n, t)), easy_to_guess=alert_for(supply_code(n, t))) for n, t in SUPPLIED],
        accept=dict(inputs=[sup3, show_code(sup3), show_code(sup3).upper(), "U3 River Stone 88 Lamp " + sup3[-1] + "\n"], code=sup3, participants=3),
        refuse_secret=[dict(why=w, secret=x, reason=raises(supply_code, 3, x)) for w, x in (("9 characters", "rivers88x"), ("65 characters", ("7kq2m9vtr8" * 7)[:65]), ("nothing is left of a secret in Cyrillic", "\u0440\u0435\u043a\u0430 \u043a\u0430\u043c\u0435\u043d\u044c \u043b\u0430\u043c\u043f\u0430"))],
        derive=dict(code=sup3, K_code=hx(ks), channel_id=hx(chs)),
        alert=[row(*x) for x in EASY], no_alert=[row(*x) for x in QUIET])))

# ================================================================== hello.json
kc = bytes(range(32)); pk = bytes(range(0x20, 0x40)); r = bytes(range(0x40, 0x60)); cm = commit(pk, r)
hello = make_hello(kc, pk, cm)
flip = lambda b, i: b[:i] + bytes([b[i] ^ 1]) + b[i + 1:]
v2 = make_hello(kc, pk, cm, v=2)
put("hello.json", "5.3", dict(
    K_code=hx(kc), pk=hx(pk), r=hx(r), v=1, caps=0, kdf=1, cm=hx(cm), mac_input=hx(hello[:77]), mac=hx(hello[77:]), hello=hx(hello),
    reply_requested=hx(make_hello(kc, pk, cm, caps=0x8000)), accept_unknown_capability_bits=hx(make_hello(kc, pk, cm, caps=0x4000)),
    ignore=[dict(why=w, hello=hx(b), result=parse_hello(kc, b)) for w, b in (
        ("wrong MAC", flip(hello, 108)), ("public key altered", flip(hello, 13)), ("commitment altered", flip(hello, 45)),
        ("capability bits altered", flip(hello, 11)), ("one byte short", hello[:-1]), ("one byte long", hello + b"\0"),
        ("wire version 2: tell the user, send nothing", v2), ("not a hello", b"msp-hello" + hello[9:]))]))

# =================================================================== pair.json
def person(label):
    sk, r = rnd(label, "sk"), rnd(label, "r")
    return sk, x25519_pub(sk), r
A, B = person("pair-a"), person("pair-b")
if A[1] > B[1]: A, B = B, A
Z = x25519(A[0], B[1]); assert Z == x25519(B[0], A[1])
K = pair_key(k3, ch3, A[1], B[1], Z)
low = ["00" * 32, "01" + "00" * 31, hx((P25519 - 1).to_bytes(32, "little")), hx(P25519.to_bytes(32, "little")), hx((P25519 + 1).to_bytes(32, "little")),
       "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800", "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"]
assert all(x25519(A[0], bytes.fromhex(u)) == bytes(32) for u in low)
put("pair.json", "5.4", dict(
    K_code=hx(k3), channel_id=hx(ch3), a=dict(sk=hx(A[0]), pk=hx(A[1])), b=dict(sk=hx(B[0]), pk=hx(B[1])),
    shared_secret=hx(Z), info=hx(b"MSP-V1-PAIR" + ch3 + A[1] + B[1]), K_AB=hx(K),
    refuse_all_zero_shared_secret=low))

# =============================================================== envelope.json
ab = lambda t, ctr, pt, re_=None, rd=0: seal(K, ch3, A[1], B[1], t, ctr, pt, re_, rd)
ba = lambda t, ctr, pt, re_=None, rd=0: seal(K, ch3, B[1], A[1], t, ctr, pt, re_, rd)
def show(name, frm, to, t, ctr, pt, re_=None):
    e = seal(K, ch3, frm[1], to[1], t, ctr, pt, re_); h = uncbor_map(e)
    return dict(name=name, sender="a" if frm is A else "b", type=t, ctr=ctr, plaintext=hx(pt), re=hx(re_) if re_ else None,
                nonce=hx(nonce(frm[1], to[1], ctr)), aad=hx(cbor({k: v for k, v in h.items() if k != 9})), envelope=hx(e))
rq = mid(ch3, A[1], 6)
seals = [show("SAS_REVEAL a to b", A, B, 9, 1, cbor({1: A[2]})), show("SAS_REVEAL b to a", B, A, 9, 1, cbor({1: B[2]})),
         show("PSBT_RESPONSE with re", B, A, 7, 2, cbor({1: b"psbt\xff"}), rq),
         show("ERROR user_declined", B, A, 17, 2, cbor({1: 13}), rq),
         show("header counter above 255", A, B, 2, 256, cbor({1: "x", 2: False}))]
good = ab(9, 1, cbor({1: A[2]})); g = uncbor_map(good)
def noncanon():
    """Same map with ctr=1 written in two bytes, tag recomputed over those bytes."""
    aad = cbor({k: v for k, v in g.items() if k != 9})
    i = aad.index(b"\x06\x01"); aad2 = aad[:i + 1] + b"\x18\x01" + aad[i + 2:]
    ct = AESGCM(K).seal(nonce(A[1], B[1], 1), cbor({1: A[2]}), aad2)
    j = aad2.rindex(b"\x0a\x00")
    return bytes([aad2[0] + 1]) + aad2[1:j] + b"\x09" + cbor(ct) + aad2[j:]
def tamper(**kw):
    h = dict(g); h.update({int(k[1:]): v for k, v in kw.items()}); return cbor(h)
drops = [("ciphertext bit flipped", tamper(k9=flip(g[9], 0)), "authentication"), ("tag bit flipped", tamper(k9=flip(g[9], len(g[9]) - 1)), "authentication"),
         ("type changed", tamper(k2=2), "authentication"), ("round changed", tamper(k10=1), "authentication"), ("counter changed", tamper(k6=2), "authentication"),
         ("sender and recipient swapped (reflection)", tamper(k4=g[5], k5=g[4]), "authentication"),
         ("field 7 (mid) present, as in draft.2", tamper(k7=bytes(16)), "structure"), ("counter zero", tamper(k6=0), "structure"),
         ("re on a type that never carries it", tamper(k8=bytes(16)), "structure"), ("no tag", tamper(k9=bytes(15)), "structure"),
         ("trailing byte", good + b"\0", "structure"), ("truncated", good[:-1], "structure"), ("integer not in shortest form", noncanon(), "structure"),
         ("wire version 2", tamper(k1=2), "structure"), ("PSBT_RESPONSE without re", cbor({**g, 2: 7}), "structure")]
for w, b, why in drops:
    e = parse_envelope(b)
    if why == "structure": assert e is None, w
    else:
        assert e is not None, w
        frm, to = (A[1], B[1]) if e[4] == key_id(A[1]) else (B[1], A[1])
        assert open_envelope(K, frm, to, e) is None, w
put("envelope.json", "6.1, 6.3, 6.4", dict(
    K_AB=hx(K), channel_id=hx(ch3), a=hx(A[1]), b=hx(B[1]), mids=[dict(sender="a", type=6, round=0, mid=hx(rq)), dict(sender="b", type=7, round=0, mid=hx(mid(ch3, B[1], 7)))],
    seal=seals, drop=[dict(why=w, envelope=hx(b), stage=st) for w, b, st in drops],
    malformed_body=[dict(why=w, body=x) for w, x in (
        ("not a map", "80"), ("indefinite length", "bf0158200" + "0" * 63 + "ff"), ("duplicate key", "a2010001 00".replace(" ", "")), ("keys out of order", "a202000100"),
        ("text key", "a1613100"), ("invalid UTF-8", "a10161ff"), ("float", "a101f90000"), ("null", "a101f6"), ("trailing byte", "a1010000"), ("tag", "a101c100"),
        ("negative integer", "a10120"), ("length not in shortest form", "a101580100"))]))

# ==================================================================== sas.json
def sas_case(n):
    ps = [person(f"sas-{n}-{i}") for i in range(n)]
    pre, d, txt = sas(ch3, [(p[1], p[2]) for p in ps])
    return dict(participants=[dict(pk=hx(p[1]), r=hx(p[2]), cm=hx(commit(p[1], p[2]))) for p in ps],
                preimage_sha256=hx(d), sas=txt, **({"preimage": hx(pre)} if n <= 3 else {}))
put("sas.json", "6.8", dict(channel_id=hx(ch3), cases=[sas_case(2), sas_case(3), sas_case(15)]))

# =============================================================== assembly.json
OLD = ["[397a4a50/48'/0'/0'/2']xpub6EsnL4EEJsStRbt9DL8ykLJYXWC1VCH7xh2Qn3amtcxRYYk1Xc4eTNpM2iwquBKjzbH6Y5M1SD3CB2W2eh14Nqrz24PuFVKQ7p1hmc8txS7",
       "[c8e3b3d3/48'/0'/0'/2']xpub6Di4UNDukEWM6HJBwyTtRx3gzHoxjNCqJTuKk8LEk4dwMxsDobtch6x7sy1V9K4UcJiF8EAMWLSkvQSVUtd8k8k12vWeNQy16Lm18mAYBXy",
       "[70ecd03a/48'/0'/0'/2']xpub6F8NXrA3Pr3u6DLbmuQYshUQCk51MucTNrmzUqqBGbCXkcNSDbdfXmbkX2fLmoa97pdpzvTPBcSuwBd31EDesj7JkPvX3fTK9XFxXzMWGN2"]
def seed(i): return rnd("bip32-seed", i)
def acct(i, st, net, a=0): return account_key(seed(i), f"48h/{0 if net == 0 else 1}h/{a}h/{2 if st == 0 else 1}h")
def slip(expr, ver):
    o, x = expr.split("]"); return o + "]" + b58check(ver.to_bytes(4, "big") + unb58check(x)[4:])
def wallet_vec(name, m, st, net, given):
    keys = [normalize_key(k)["text"] for k in given]; w = Wallet(m, st, keys, net); pol, ks = w.policy()
    return dict(name=name, m=m, script_type=st, network=net, keys_as_exported=given, keys_canonical=keys, descriptor=w.descriptor, descriptor_hash=hx(w.hash),
                first_address=w.address(0, 0), first_change_address=w.address(1, 0), address_0_7=w.address(0, 7), bip388_policy=pol, bip388_keys=ks, bsms_round2=w.bsms())
W1 = wallet_vec("2-of-3 P2WSH mainnet (the keys of the draft.2 vector; addresses unchanged)", 2, 0, 0, OLD)
assert W1["first_address"] == "bc1qcre8wm7a5mwls0dn5e8mxk4fnphmy2r2zasnpmd9ajppj64xm6cqn4as5j"
assert W1["first_change_address"] == "bc1qpsejuz7cusul5l2uqy3y4p9apyrgwqky4503s9ac594s0ll50egq267vnw"
kk = [acct(i, 0, 0)[0] for i in range(1, 16)]
W2 = wallet_vec("2-of-2 P2WSH mainnet, one key exported with a SLIP-132 Zpub and uppercase H markers", 2, 0, 0, [(lambda o, x: o.replace("h", "H") + "]" + x)(*slip(kk[0], 0x02AA7ED3).split("]")), kk[1]])
W3 = wallet_vec("2-of-3 P2SH-P2WSH signet", 2, 2, 2, [acct(i, 2, 2)[0] for i in (1, 2, 3)])
W4 = wallet_vec("8-of-15 P2WSH mainnet", 8, 0, 0, kk)
D = W1["descriptor"].split("#")[0]
branch = lambda b: (lambda s: s + "#" + descriptor_checksum(s))(D.replace("/<0;1>/*", f"/{b}/*"))
imports = [("canonical", [W1["descriptor"]]), ("no checksum, apostrophes, keys in another order", ["wsh(sortedmulti(2," + ",".join(k + "/<0;1>/*" for k in OLD) + "))"]),
           ("BSMS template", ["wsh(sortedmulti(2," + ",".join(k + "/**" for k in OLD) + "))"]), ("separate receive and change", [branch(0), branch(1)])]
unusual = [normalize_key(account_key(seed(i), p)[0])["text"] for i, p in ((1, "45h/0h"), (2, "48h/0h/0h/2h"), (3, "48h/0h/5h/2h"))]
W5 = Wallet(2, 0, unusual, 0)
bare = lambda ks, m=2, tail="/<0;1>/*": f"wsh(sortedmulti({m}," + ",".join(k + tail for k in ks) + "))"
refimp = [("wrong checksum", [W1["descriptor"][:-1] + "q"]), ("receive branch only", [branch(0)]), ("reversed branches", [D.replace("<0;1>", "<1;0>")]),
          ("third branch", [D.replace("<0;1>", "<0;1;2>")]), ("multi, not sortedmulti", [D.replace("sortedmulti", "multi")]),
          ("single key", ["wpkh(" + OLD[0] + "/<0;1>/*)"]), ("the same key twice", [bare([OLD[0], OLD[0]])]), ("threshold above the key count", [bare(OLD, 4)]),
          ("change descriptor from another wallet", [branch(0), bare(unusual, tail="/1/*")]), ("key without origin", [bare([OLD[0], OLD[1].split("]")[1]])])]
put("assembly.json", "6.6a", dict(warning="Test keys. Never fund.",
    assemble=[W1, W2, W3, W4],
    import_accept=dict(network=0, inputs=[dict(why=w, texts=t) for w, t in imports], descriptor_hash=W1["descriptor_hash"]),
    import_other_paths=dict(why="keys outside BIP-48 are allowed when signing for an existing wallet, never in setup", texts=[bare(unusual)], network=0, descriptor=W5.descriptor, descriptor_hash=hx(W5.hash)),
    import_refuse=[dict(why=w, texts=t, network=0, reason=raises(import_wallet, t, 0)) for w, t in refimp],
    contribution_refuse=[dict(why=w, key=k, terms=dict(m=2, script_type=0, network=0, account=0)) for w, k in (
        ("apostrophe markers are not canonical on the wire", OLD[0]), ("SLIP-132 prefix", slip(kk[0], 0x02AA7ED3)), ("account 1 where the terms say 0", acct(1, 0, 0, 1)[0]),
        ("testnet key in a mainnet setup", acct(1, 0, 1)[0]), ("Base58 checksum", kk[0][:-1] + ("2" if kk[0][-1] != "2" else "3")), ("uppercase fingerprint", "[" + "ABCDEF12" + kk[0][9:]))]))
for w, t in imports: assert hx(import_wallet(t, 0).hash) == W1["descriptor_hash"], w
assert import_wallet([bare(unusual)], 0).hash == W5.hash

# ============================================================ sessions, refusals
class Seat:
    """A participant plus the log that becomes its script."""
    def __init__(s, net, name, label, code, initiator=False, wallets=()):
        s.net, s.name = net, name; sk, r = rnd(label, name, "sk"), rnd(label, name, "r")
        s.p = Participant(code, sk, r, initiator, wallets); s.steps = []; s.inbox = []; s.online = False
        s.priv = dict(code=code, sk=hx(sk), pk=hx(s.p.pk), r=hx(r), initiator=initiator, wallets=[dict(descriptor=w.descriptor, network=w.network) for w in wallets])
    def do(s, op, *args, **data):
        if op == "tick": out = s.p.tick(args[0]); data = dict(seconds=args[0])
        else: out = getattr(s.p, op)(*args)
        s.steps.append(dict(do=op, **data, **({"send": [[t, hx(b)] for t, b in out]} if out else {})))
        if s.p.sas and not any("sas" in x for x in s.steps): s.steps[-1]["sas"] = s.p.sas
        if s.p.outcome and s.steps[-1].get("outcome") != s.p.outcome and s.p.outcome != getattr(s, "_seen", None):
            s.steps[-1]["outcome"] = dict(s.p.outcome); s._seen = dict(s.p.outcome)
        if s.online: s.net.route(s, out)
    def script(s): return dict(name=s.name, private=s.priv, steps=s.steps, outcome=s.p.outcome)

class Net:
    def __init__(s): s.seats = []; s.q = []
    def route(s, frm, out):
        for to, b in out:
            for x in s.seats:
                if x is not frm and x.online: s.q.append((x, b))      # the relay broadcasts to every other member
    def join(s, seat, op="joined"):
        if seat not in s.seats: s.seats.append(seat)
        seat.online = True; seat.do(op); s.run()
    def run(s, only=None):
        while s.q:
            x, b = s.q.pop(0)
            if x.online: x.do("recv", b, msg=hx(b))
    def tick(s, n):
        for x in s.seats: x.do("tick", n)
        s.run()

def act(net, seat, op, *a, **d):
    seat.do(op, *a, **d); net.run()

def setup(label, n, m, st, net_, order, code=None):
    code = code or make_code(n, "".join(ALPHA[b % 31] for b in rnd(label, "code")[:10])); net = Net()
    names = ["Alice", "Bob", "Carol", "Dave"][:n]
    S = [Seat(net, x, label, code, initiator=(i == 0)) for i, x in enumerate(names)]
    for x in S: net.join(x)
    assert len({x.p.sas for x in S}) == 1 and S[0].p.sas
    keys = [normalize_key(acct(i + 1, st, net_)[0])["text"] for i in range(n)]
    def go(i):
        act(net, S[i], "sas_match")
    def terms():
        t = dict(m=m, script_type=st, network=net_, account=0); act(net, S[0], "open_setup", m, st, net_, 0, "Family vault", terms=t, note="Family vault")
    def give(i): act(net, S[i], "contribute", keys[i], i == 0, key=keys[i], bridged=i == 0)
    go(0); terms(); give(0)
    for i in order: go(i); give(i)
    assert all(x.p.outcome == {"outcome": "wallet_agreed"} for x in S), [x.p.outcome for x in S]
    assert len({x.p.wallet.hash for x in S}) == 1
    return code, S

def summary(w):
    return dict(descriptor=w.descriptor, descriptor_hash=hx(w.hash), first_address=w.address(0, 0))

SESS = []
def record(name, purpose, code, S, **extra):
    SESS.append(dict(name=name, purpose=purpose, code=code, participants=[x.script() for x in S], **extra))

code, S = setup("setup-3", 3, 2, 0, 0, [1, 2])
record("setup-2of3", "Three people set up a 2-of-3 wallet. Alice confirms, opens, and contributes before Bob and Carol have compared the string, so both must hold her messages. Bob's key reaches Carol before she confirms.", code, S, result=summary(S[0].p.wallet))
code, S = setup("setup-2", 2, 2, 2, 2, [1])
record("setup-2of2-p2sh-signet", "Two people, nested script type, signet.", code, S, result=summary(S[0].p.wallet))
code, S = setup("setup-supplied", 2, 2, 0, 1, [1], supply_code(2, "bitcoin2024"))
record("setup-supplied-code", "Two people use a code that one of them made up (5.1a). The secret is easy to guess, so both programs must have alerted before the first hello. Nothing else differs.", code, S, easy_to_guess=True, result=summary(S[0].p.wallet))

def fund(w, amounts, label):
    """A previous transaction paying the wallet at /0/i."""
    return dict(ver=2, vin=[dict(txid=rnd(label, "prev"), vout=0, sig=b"", seq=0xFFFFFFFD)],
                vout=[dict(value=9_000, spk=b"\0\x14" + rnd(label, "x")[:20])] + [dict(value=a, spk=w.scripts(0, i)[1]) for i, a in enumerate(amounts)], lock=0)
def spend(w, amounts, pay, fee, label, change=True):
    prev = fund(w, amounts, label); rest = sum(amounts) - pay - fee
    outs = [dict(value=pay, spk=b"\0\x14" + rnd(label, "dest")[:20])] + ([dict(value=rest, spk=w.scripts(1, 3)[1])] if change else [])
    tx = dict(ver=2, vin=[dict(txid=txid(prev), vout=i + 1, sig=b"", seq=0xFFFFFFFD) for i in range(len(amounts))], vout=outs, lock=0)
    p = Psbt(tx=tx)
    def fields(mp, prefix, br, ix):
        ws, spk, pubs, info = w.scripts(br, ix)
        for q, (fp, path) in info.items(): mp[bytes([prefix]) + q] = ser_deriv(fp, path)
        return ws, spk
    for i, a in enumerate(amounts):
        ws, spk = fields(p.i[i], 6, 0, i)
        p.i[i][IN_NWU] = ser_tx(prev); p.i[i][IN_WU] = a.to_bytes(8, "little") + cs(len(spk)) + spk; p.i[i][IN_WS] = ws
        if w.script_type == 2: p.i[i][IN_RS] = b"\0\x20" + sha256(ws)
    if change: fields(p.o[1], 2, 1, 3)
    return p
priv = lambda i, st, net: acct(i, st, net)[1:3]
def signed(w, raw, i):
    p, s = check_request(w, raw); return sign_psbt(p, w, s, priv(i, w.script_type, w.network)).ser()

def meet(label, names, w, purpose_code=None):
    n = len(names); code = make_code(n, "".join(ALPHA[b % 31] for b in rnd(label, "code")[:10])); net = Net()
    S = [Seat(net, x, label, code, i == 0, [w]) for i, x in enumerate(names)]
    for x in S: net.join(x)
    return code, net, S
def req(net, seat, w, raw, note=None): act(net, seat, "request", raw, w, note, psbt=hx(raw), wallet=w.descriptor, network=w.network, **({"note": note} if note else {}))

V3 = Wallet(2, 0, [acct(i, 0, 0)[0] for i in (1, 2, 3)], 0); V5 = Wallet(3, 0, [acct(i, 0, 0)[0] for i in (1, 2, 3, 4, 5)], 0)
base = spend(V3, [150_000, 80_000], 200_000, 1_200, "spend-1").ser()
code, net, S = meet("sign-1", ["Alice", "Bob"], V3)
act(net, S[0], "sas_match"); r1 = signed(V3, base, 1); req(net, S[0], V3, r1, "Invoice 118"); act(net, S[1], "sas_match")
act(net, S[1], "approve", signed(V3, r1, 2), psbt=hx(signed(V3, r1, 2)))
assert S[0].p.outcome["outcome"] == S[1].p.outcome["outcome"] == "finalized"
record("sign-2of3-two-present", "Two of the three holders of an imported 2-of-3 wallet sign. The request already carries Alice's signatures, and Bob's complete it.", code, S, wallet=V3.descriptor, txid=S[0].p.outcome["txid"])

big = spend(V5, [500_000], 420_000, 900, "spend-2").ser(); b1 = signed(V5, big, 1)
code, net, S = meet("sign-2a", ["Alice", "Bob"], V5)
for x in S: act(net, x, "sas_match")
req(net, S[0], V5, b1); act(net, S[1], "approve", signed(V5, b1, 2), psbt=hx(signed(V5, b1, 2)))
assert S[1].p.outcome["outcome"] == "signatures_collected"; carried = S[0].p.collected.ser()
record("sign-3of5-first-session", "A 3-of-5 wallet with two holders present: the session collects a signature, does not finalize, and reports no transaction id.", code, S, wallet=V5.descriptor, carried_psbt=hx(carried))
code, net, S = meet("sign-2b", ["Alice", "Dave"], V5)
for x in S: act(net, x, "sas_match")
req(net, S[0], V5, carried); act(net, S[1], "approve", signed(V5, carried, 4), psbt=hx(signed(V5, carried, 4)))
assert S[1].p.outcome["outcome"] == "finalized"
record("sign-3of5-second-session", "The PSBT from the previous session is carried to a third holder, whose signature reaches the threshold.", code, S, wallet=V5.descriptor, txid=S[0].p.outcome["txid"])

code, net, S = meet("sign-3", ["Alice", "Bob", "Carol"], V3)
for x in S: act(net, x, "sas_match")
req(net, S[0], V3, r1); act(net, S[1], "decline"); act(net, S[2], "approve", signed(V3, r1, 3), psbt=hx(signed(V3, r1, 3)))
assert S[2].p.outcome["outcome"] == "finalized" and S[1].p.outcome["outcome"] == "declined"
record("sign-one-declines", "Three present; Bob declines, Carol signs, and the threshold is met without Bob.", code, S, wallet=V3.descriptor, txid=S[0].p.outcome["txid"])

code, net, S = meet("sign-4", ["Alice", "Bob"], V3)
for x in S: act(net, x, "sas_match")
req(net, S[0], V3, r1); S[1].online = False; S[1].do("approve", signed(V3, r1, 2), psbt=hx(signed(V3, r1, 2)))
S[0].do("tick", 40); S[1].do("tick", 40); net.join(S[1], "rejoined")
assert S[1].p.outcome["outcome"] == S[0].p.outcome["outcome"] == "finalized"
record("sign-drop-and-rejoin", "Bob's connection fails as he approves. He rejoins with the same hello and resends his stored envelopes byte for byte; Alice ignores the ones she has and accepts the one she lacks.", code, S, wallet=V3.descriptor, txid=S[0].p.outcome["txid"])

code, net, S = meet("sign-5", ["Alice", "Bob"], V3)
for x in S: act(net, x, "sas_match")
req(net, S[0], V3, r1); S[0].online = False; S[1].do("approve", signed(V3, r1, 2), psbt=hx(signed(V3, r1, 2)))
S[1].do("tick", 3000); assert S[1].p.outcome is None      # a signer that has signed waits for the total limit
S[1].do("tick", 4200)
assert S[1].p.outcome == dict(outcome="incomplete", code="timeout", signature_may_have_been_sent=True)
record("sign-requester-vanishes", "Bob's signature leaves and nothing comes back. His outcome is incomplete, and his software must say that a signature may have been sent.", code, [S[1]], wallet=V3.descriptor)

V6 = Wallet(2, 2, [acct(i, 2, 0)[0] for i in (1, 2, 3)], 0); r6 = signed(V6, spend(V6, [90_000, 70_000], 120_000, 1_500, "spend-6").ser(), 1)
code, net, S = meet("sign-6", ["Alice", "Bob"], V6)
for x in S: act(net, x, "sas_match")
req(net, S[0], V6, r6); act(net, S[1], "approve", signed(V6, r6, 2), psbt=hx(signed(V6, r6, 2)))
assert S[1].p.outcome["outcome"] == S[0].p.outcome["outcome"] == "finalized"
record("sign-p2sh-p2wsh", "The same from a wrapped wallet, whose finalized inputs carry a final scriptSig as well as a witness.", code, S, wallet=V6.descriptor, txid=S[0].p.outcome["txid"])

# waiting room: Bob reloads his page while Carol is still absent
label = "wait-1"; code = make_code(3, "".join(ALPHA[b % 31] for b in rnd(label, "code")[:10])); net = Net()
A_, B0, B1_, C_ = [Seat(net, x, label, code, x == "Alice") for x in ("Alice", "Bob (first page)", "Bob (reloaded)", "Carol")]
net.join(A_); net.tick(3600); net.join(B0); net.tick(30); B0.online = False; net.seats.remove(B0); net.join(B1_)
assert A_.p.frozen is None; net.tick(3600); net.join(C_)
assert A_.p.sas == B1_.p.sas == C_.p.sas and A_.p.sas
record("wait-reload", "Bob joins, reloads the page (losing his key), and joins again at once. Alice now holds two other keys, the full count, and calls the roll; Bob's first key does not answer and is dropped. Carol arrives an hour later and membership completes with the three who are there.", code, [A_, B1_, C_])

# the starter's roll call is open when Bob reloads: the two Bobs must not count as two people
label = "wait-2"; code = make_code(3, "".join(ALPHA[b % 31] for b in rnd(label, "code")[:10])); net = Net()
A_, B0, B1_, C_ = [Seat(net, x, label, code, x == "Alice") for x in ("Alice", "Bob (first page)", "Bob (reloaded)", "Carol")]
net.join(A_); net.tick(2); net.join(B0); net.tick(2); B0.online = False; net.seats.remove(B0); net.join(B1_); net.tick(1); net.join(C_)
net.tick(10)
assert A_.p.sas == B1_.p.sas == C_.p.sas and A_.p.sas, (A_.p.sas, B1_.p.sas, C_.p.sas)
record("wait-quick-reload", "Bob joins and reloads within two seconds, and Carol arrives a second later. Bob's first key was never asked again after he left, so it must not be counted as a person.", code, [A_, B1_, C_])

put("sessions.json", "5 to 8", dict(warning="Test keys. Never fund.", format="See vectors/README.md, 'Session scripts'.", sessions=SESS))

# ------------------------------------------------------------- refusal scripts
REF = []
class Foe:
    """The other end, holding valid session keys, able to send anything."""
    def __init__(s, label, i=0):
        s.sk, s.r = rnd(label, "foe", i, "sk"), rnd(label, "foe", i, "r"); s.pk = x25519_pub(s.sk); s.ctr = 0
    def hello(s, v, cm=None): return make_hello(v.p.k_code, s.pk, cm or commit(s.pk, s.r))
    def env(s, v, t, body, re_=None, rd=0, ctr=None, raw=None):
        s.ctr = s.ctr + 1 if ctr is None else ctr
        k = pair_key(v.p.k_code, v.p.channel_id, s.pk, v.p.pk, x25519(s.sk, v.p.pk))
        return seal(k, v.p.channel_id, s.pk, v.p.pk, t, s.ctr, cbor(body) if raw is None else raw, re_, rd)

def case(name, want, n=2, initiator=False, wallets=(), stage="confirmed"):
    """Decorator: builds a victim up to a stage, then runs the attack in the function body."""
    def deco(f):
        code = make_code(n, "".join(ALPHA[b % 31] for b in rnd("ref", name)[:10]))
        v = Seat(Net(), "Bob", "ref-" + name, code, initiator, wallets); F = [Foe("ref-" + name, i) for i in range(n - 1)]
        rx = lambda b: v.do("recv", b, msg=hx(b))
        v.do("joined")
        if stage != "joined":
            for _ in range(2):
                for x in F: rx(x.hello(v))
            assert v.p.frozen is not None
        if stage == "confirmed":
            for x in F: rx(x.env(v, 9, {1: x.r}))
            v.do("sas_match")
        f(v, F, rx)
        got = v.p.outcome and (v.p.outcome["outcome"], v.p.outcome.get("code"))
        assert got == want, (name, got, want)
        REF.append(dict(name=name, purpose=f.__doc__, **{k: x for k, x in v.script().items() if k != "name"}))
    return deco

@case("reveal-does-not-open-commitment", ("aborted", "commit_mismatch"), stage="paired")
def _(v, F, rx):
    "The revealed nonce does not open the commitment in the sender's hello."
    rx(F[0].env(v, 9, {1: bytes(32)}))
@case("reveal-with-extra-field", ("aborted", "decode_failure"), stage="paired")
def _(v, F, rx):
    "SAS_REVEAL is exactly {1: nonce}."
    rx(F[0].env(v, 9, {1: F[0].r, 2: "hello there"}))
@case("two-different-reveals", ("aborted", "identity_conflict"), stage="paired")
def _(v, F, rx):
    "A second message with the same sender, type, and round but a new counter."
    rx(F[0].env(v, 9, {1: F[0].r})); rx(F[0].env(v, 9, {1: F[0].r}))
@case("extra-participant-after-freeze", ("aborted", "unexpected_participant"), stage="paired")
def _(v, F, rx):
    "A third valid key appears in a two-person session after the reveal."
    rx(Foe("extra").hello(v))
@case("low-order-key", None, stage="joined")
def _(v, F, rx):
    "Hellos whose key would give an all-zero shared secret are ignored, though correctly MAC'd."
    for u in low[:2]: rx(make_hello(v.p.k_code, bytes.fromhex(u), rnd("lowcm")))
@case("same-key-new-commitment", None, stage="joined", n=3)
def _(v, F, rx):
    "The first hello per key wins; a later one with another commitment is ignored."
    rx(F[0].hello(v)); rx(F[0].hello(v, rnd("othercm")))
@case("users-see-different-strings", ("aborted", "sas_mismatch"), stage="paired")
def _(v, F, rx):
    "The user reports a mismatch: one ABORT, no detail, and the code is dead."
    rx(F[0].env(v, 9, {1: F[0].r})); v.do("sas_differ")
@case("bad-traffic-then-good", None, stage="paired")
def _(v, F, rx):
    "Garbage, a wrong tag, a reflected envelope, and a replay leave the session exactly as it was."
    g = F[0].env(v, 9, {1: F[0].r}); mine = bytes.fromhex(v.steps[-1]["send"][-1][1])
    for b in (b"", b"\xff" * 40, flip(g, len(g) - 1), mine, g, g): rx(b)
    assert v.p.sas and v.p.outcome is None
@case("counter-gap", ("incomplete", "counter_gap"), initiator=True)
def _(v, F, rx):
    "An authentic envelope arrives two ahead. The receiver calls the roll to ask for a resend, not again within 5 seconds, and gives up after 60."
    far = F[0].env(v, 2, {1: kk[0], 2: False}, ctr=3); rx(far); v.do("tick", 3); rx(far); v.do("tick", 2); rx(far); v.do("tick", 56)
    assert [bool(x.get("send")) for x in v.steps[-6:]] == [True, False, False, False, True, False]
@case("counter-gap-filled", None, initiator=True)
def _(v, F, rx):
    "The resend arrives in time. The message ahead of the gap was not kept, so it has to come again too."
    a, b = F[0].env(v, 200, {1: 0}), F[0].env(v, 201, {1: 0}); rx(b); rx(a); rx(b); v.do("tick", 100)
@case("nonzero-round", ("aborted", "validation_failure"))
def _(v, F, rx):
    "Round is always 0 in this version."
    rx(F[0].env(v, 1, {1: 2, 2: 2, 3: 0, 5: 0, 6: 0}, rd=1))
@case("unknown-core-type", ("aborted", "unsupported_type"))
def _(v, F, rx):
    "A private type (200) is ignored without an answer. Type 20 is reserved, and no conforming program sends it."
    rx(F[0].env(v, 200, {1: 0})); rx(F[0].env(v, 20, {1: 0}))
@case("ceremony-before-reveal", ("aborted", "validation_failure"), stage="paired")
def _(v, F, rx):
    "The first envelope from a participant has to be its SAS_REVEAL."
    rx(F[0].env(v, 1, {1: 2, 2: 2, 3: 0, 5: 0, 6: 0}))
@case("malformed-body", ("aborted", "decode_failure"))
def _(v, F, rx):
    "Authentic envelope, body with a duplicate key."
    rx(F[0].env(v, 1, None, raw=bytes.fromhex("a201000100")))
@case("joiner-opens", ("aborted", "role_conflict"), initiator=True)
def _(v, F, rx):
    "The initiator receives an opening message from a participant that joined."
    rx(F[0].env(v, 1, {1: 2, 2: 2, 3: 0, 5: 0, 6: 0}))
@case("two-openers", ("aborted", "role_conflict"), n=3)
def _(v, F, rx):
    "Two participants each open a ceremony."
    rx(F[0].env(v, 1, {1: 2, 2: 3, 3: 0, 5: 0, 6: 0})); rx(F[1].env(v, 1, {1: 2, 2: 3, 3: 0, 5: 0, 6: 0}))
@case("ceremony-mixed", ("aborted", "role_conflict"))
def _(v, F, rx):
    "A signing message inside a setup."
    rx(F[0].env(v, 1, {1: 2, 2: 2, 3: 0, 5: 0, 6: 0})); rx(F[0].env(v, 8, {1: b"x"}, re_=bytes(16)))
for nm, doc, b in (("terms-count-differs-from-code", "The terms say 3 keys; the code says 2 participants.", {1: 2, 2: 3, 3: 0, 5: 0, 6: 0}),
                   ("terms-threshold-zero", "Threshold 0.", {1: 0, 2: 2, 3: 0, 5: 0, 6: 0}), ("terms-threshold-too-high", "Threshold 3 of 2.", {1: 3, 2: 2, 3: 0, 5: 0, 6: 0}),
                   ("terms-taproot", "Script type 1 is reserved.", {1: 2, 2: 2, 3: 1, 5: 0, 6: 0}), ("terms-unknown-network", "Network 3.", {1: 2, 2: 2, 3: 0, 5: 3, 6: 0}),
                   ("terms-hardened-account", "Account number 2^31.", {1: 2, 2: 2, 3: 0, 5: 0, 6: 1 << 31})):
    def f(v, F, rx, b=b): rx(F[0].env(v, 1, b))
    f.__doc__ = doc; case(nm, ("aborted", "validation_failure"))(f)
@case("terms-declined", ("aborted", "user_declined"))
def _(v, F, rx):
    "The user does not accept the terms."
    rx(F[0].env(v, 1, {1: 1, 2: 2, 3: 0, 5: 0, 6: 0})); v.do("decline")
T2 = {1: 2, 2: 2, 3: 0, 5: 0, 6: 0}
def give(v): v.do("contribute", kk[1], False, key=kk[1], bridged=False)
for nm, doc, k in (("contribution-not-canonical", "Apostrophe markers on the wire.", kk[0].replace("h/", "'/").replace("h]", "']")), ("contribution-wrong-account", "Path does not match the terms.", acct(1, 0, 0, 7)[0]),
                   ("contribution-same-key", "The peer contributes the same public key as this participant, under another origin fingerprint.", "[00000000" + kk[1][9:])):
    def f(v, F, rx, k=k): rx(F[0].env(v, 1, T2)); give(v); rx(F[0].env(v, 2, {1: k, 2: False}))
    f.__doc__ = doc; case(nm, ("aborted", "validation_failure"))(f)
Wx = Wallet(2, 0, [kk[0], kk[1]], 0)
for nm, doc, b in (("confirm-other-hash", "The peer assembled something else.", {1: bytes(32), 2: Wx.address(0, 0), 4: 0}), ("confirm-other-address", "Same hash, different first address.", {1: Wx.hash, 2: Wx.address(0, 1), 4: 0}),
                   ("confirm-other-network", "Same hash, different network: the initiator told the two participants different networks.", {1: Wx.hash, 2: Wx.address(0, 0), 4: 1})):
    def f(v, F, rx, b=b): rx(F[0].env(v, 1, T2)); give(v); rx(F[0].env(v, 2, {1: kk[0], 2: False})); rx(F[0].env(v, 3, b))
    f.__doc__ = doc; case(nm, ("aborted", "descriptor_mismatch"))(f)
@case("abort-after-agreement", ("aborted", "descriptor_mismatch"))
def _(v, F, rx):
    "All confirmations matched, then a peer aborts within the resend window: the wallet must not be funded."
    rx(F[0].env(v, 1, T2)); give(v); rx(F[0].env(v, 2, {1: kk[0], 2: False})); rx(F[0].env(v, 3, {1: Wx.hash, 2: Wx.address(0, 0), 4: 0}))
    assert v.p.outcome["outcome"] == "wallet_agreed"; rx(F[0].env(v, 18, {1: 6}))

q = lambda raw, w=V3, n=0: {1: raw, 2: w.hash, 3: n}
def edit(fn, raw=base):
    p = Psbt(raw); fn(p); p.g[b"\0"] = ser_tx(p.tx); return p.ser()
def low_amount(p): p.i[0][IN_WU] = (100_000).to_bytes(8, "little") + p.i[0][IN_WU][8:]
def fake_prev(p):
    t = parse_tx(p.i[0][IN_NWU]); t["vout"][1]["value"] = 100_000; p.i[0][IN_NWU] = ser_tx(t)
def swap_change(p): p.tx["vout"][1]["spk"] = b"\0\x20" + rnd("thief")
def foreign_input(p):
    o = spend(V5, [70_000], 1, 1, "foreign"); p.tx["vin"].append(o.tx["vin"][0]); p.i.append(o.i[0])
def sigtype(p): p.i[1][IN_SH] = b"\x83\0\0\0"
def finalized_in(p): p.i[0][IN_FSW] = b"\0"
def bad_sig(p): p.i[0][bytes([IN_SIG]) + sorted(k[1:] for k in p.i[0] if k[0] == 6)[0]] = ecdsa_sign(5, bytes(32)) + b"\1"
def overspend(p): p.tx["vout"][0]["value"] += 10_000_000
def third_branch(p):
    for k in list(p.i[0]):
        if k[0] == 6: f, pa = parse_deriv(p.i[0][k]); p.i[0][k] = ser_deriv(f, pa[:-2] + [2, pa[-1]])
def psbt2(p): p.g[b"\xfb"] = b"\2\0\0\0"
def one_missing(p): del p.i[1][IN_NWU]
def twice(p): p.tx["vin"].append(p.tx["vin"][0]); p.i.append(p.i[0])
for nm, doc, b in (("request-unknown-wallet", "The hash names a wallet this signer does not hold.", q(base, V5)), ("request-wrong-network", "Right hash, wrong chain.", q(base, V3, 2)),
        ("request-input-from-another-wallet", "One input is not from the named wallet.", q(edit(foreign_input))), ("request-false-witness-amount", "The witness UTXO understates an amount that the previous transaction gives.", q(edit(low_amount))),
        ("request-false-previous-transaction", "A previous transaction whose id is not the input's.", q(edit(fake_prev))), ("request-amount-unverifiable", "One input has no full previous transaction.", q(edit(one_missing))),
        ("request-change-to-attacker", "An output marked as change does not belong to the wallet.", q(edit(swap_change))), ("request-other-sighash", "One input asks for SINGLE|ANYONECANPAY.", q(edit(sigtype))),
        ("request-already-finalized", "An input is already finalized.", q(edit(finalized_in))), ("request-carries-invalid-signature", "A partial signature already present does not verify.", q(edit(bad_sig))),
        ("request-outputs-exceed-inputs", "Negative fee.", q(edit(overspend))), ("request-third-branch", "Derivation on branch 2.", q(edit(third_branch))), ("request-same-input-twice", "The same coin is listed twice.", q(edit(twice))),
        ("request-partly-signed", "A key has signed one input and not the other.", q(edit(lambda p: [p.i[1].pop(k) for k in list(p.i[1]) if k[0] == IN_SIG], r1))),
        ("request-psbt-version-2", "PSBT version 2.", q(edit(psbt2))), ("request-not-a-psbt", "Not a PSBT.", q(b"hello"))):
    def f(v, F, rx, b=b): rx(F[0].env(v, 6, b))
    f.__doc__ = doc; case(nm, ("refused", "validation_failure"), wallets=[V3])(f)
@case("request-declined", ("declined", None), wallets=[V3])
def _(v, F, rx):
    "The user refuses a request that passed every check."
    rx(F[0].env(v, 6, q(r1))); v.do("decline")
@case("request-nothing-to-add", ("declined", None), wallets=[V3])
def _(v, F, rx):
    "Every check passes, but this signer's key has already signed. It says so, and is not reported as having refused."
    rx(F[0].env(v, 6, q(signed(V3, base, 2)))); v.do("decline", "nothing_to_add", reason="nothing_to_add")
@case("declined-then-asked-to-resend", ("declined", None), wallets=[V3])
def _(v, F, rx):
    "An outcome that is not a success is still resent for two minutes, so that a lost refusal does not leave the requester waiting."
    rx(F[0].env(v, 6, q(r1))); v.do("decline"); v.do("tick", 60); call = make_hello(v.p.k_code, F[0].pk, commit(F[0].pk, F[0].r), caps=0x8000)
    rx(call); assert len(v.steps[-1]["send"]) == 3; v.do("tick", 61); rx(call); assert "send" not in v.steps[-1]
@case("combine-before-answer", ("finalized", None), wallets=[V3])
def _(v, F, rx):
    "The requester finished without this signer, whose user is still reading. The signer checks the result and stops asking."
    rx(F[0].env(v, 6, q(r1))); p, s = check_request(V3, r1); f, t = finalize(combine(p, Psbt(signed(V3, r1, 3))), V3, s); rx(F[0].env(v, 8, {1: f.ser(), 2: t}, re_=v.p.req_mid))
    assert v.p.outcome["signature_may_have_been_sent"] is False
@case("combine-other-transaction", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "After this signer has signed, the requester reports a different transaction. The outcome still says a signature may have been sent."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2)); rx(F[0].env(v, 8, {1: edit(lambda p: p.tx["vout"][0].update(value=1), r1)}, re_=v.p.req_mid))
@case("combine-false-txid", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "Correct finalized PSBT, wrong transaction id."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2))
    p, s = check_request(V3, r1); f, t = finalize(combine(p, Psbt(m2)), V3, s); rx(F[0].env(v, 8, {1: f.ser(), 2: bytes(32)}, re_=v.p.req_mid))
def bad_response(nm, doc, fn, want=("incomplete", None)):
    def f(v, F, rx):
        v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); rx(F[0].env(v, 7, {1: fn()}, re_=v.p.req_mid))
    f.__doc__ = doc; case(nm, want, initiator=True, wallets=[V3])(f)
bad_response("response-no-new-signature", "The response is the request unchanged.", lambda: r1)
bad_response("response-one-input-unsigned", "Only one of two inputs gained a signature.", lambda: edit(lambda p: [p.i[1].pop(k) for k in list(p.i[1]) if k[0] == IN_SIG and k not in Psbt(r1).i[1]], signed(V3, r1, 2)))
bad_response("response-outputs-changed", "The transaction differs.", lambda: edit(lambda p: p.tx["vout"][0].update(value=1), signed(V3, r1, 2)))
bad_response("response-invalid-signature", "The new signature does not verify.", lambda: edit(lambda p: p.i[0].update({k: ecdsa_sign(7, bytes(32)) + b"\1" for k in p.i[0] if k[0] == IN_SIG and k not in Psbt(r1).i[0]}), signed(V3, r1, 2)))
bad_response("response-dropped-signature", "A signature that was in the request is gone.", lambda: signed(V3, base, 2))
@case("response-to-other-request", ("incomplete", None), initiator=True, wallets=[V3])
def _(v, F, rx):
    "The re field names no request of this session."
    v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); rx(F[0].env(v, 7, {1: signed(V3, r1, 2)}, re_=bytes(16)))
@case("requester-timeout-keeps-signatures", ("finalized", None), n=3, initiator=True, wallets=[V3])
def _(v, F, rx):
    "One of two signers answers and the other is never heard from. When the time runs out the requester finishes with what it has."
    v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); rx(F[0].env(v, 7, {1: signed(V3, r1, 2)}, re_=v.p.req_mid)); v.do("tick", 1800)
@case("requester-gap-keeps-signatures", ("finalized", None), n=3, initiator=True, wallets=[V3])
def _(v, F, rx):
    "One signer has answered. The other's messages stop making sense: one is missing and never resent. The requester still finishes."
    v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); rx(F[0].env(v, 7, {1: signed(V3, r1, 2)}, re_=v.p.req_mid))
    rx(F[1].env(v, 200, {1: 0}, ctr=5)); v.do("tick", 60)
@case("low-order-key-after-freeze", ("aborted", "unexpected_participant"), stage="paired")
def _(v, F, rx):
    "After the freeze any key outside the set ends the session, a low-order one included: its sender holds the code."
    rx(make_hello(v.p.k_code, bytes(32), rnd("lowcm")))
@case("reserved-type-before-reveal", ("aborted", "unsupported_type"), stage="paired")
def _(v, F, rx):
    "The type is judged before the order of messages."
    rx(F[0].env(v, 20, {1: 0}))
@case("idle-restarts-at-matches", ("incomplete", "timeout"), stage="paired")
def _(v, F, rx):
    "No idle limit runs while people compare. It starts afresh when this user chooses matches."
    rx(F[0].env(v, 9, {1: F[0].r})); v.do("tick", 3000); assert v.p.outcome is None
    v.do("sas_match"); v.do("tick", 1799); assert v.p.outcome is None; v.do("tick", 1)
@case("gap-calls-counted-per-sender", None, n=3)
def _(v, F, rx):
    "Gaps from two senders at once: each gets its own roll call."
    for x in F: rx(x.env(v, 200, {1: 0}, ctr=5)); assert v.steps[-1]["send"]
@case("combine-carries-extra-field", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "A finalized input may carry its UTXO and final script fields and nothing else."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2)); p, s = check_request(V3, r1); f, t = finalize(combine(p, Psbt(m2)), V3, s)
    f.i[0][IN_WS] = p.i[0][IN_WS]; rx(F[0].env(v, 8, {1: f.ser(), 2: t}, re_=v.p.req_mid))
@case("waiting-too-many", ("aborted", "unexpected_participant"), stage="joined")
def _(v, F, rx):
    "Two others arrive together and both answer the roll call: three live keys in a two-person session."
    X = [Foe("many", i) for i in range(2)]
    for x in X: rx(x.hello(v))
    for x in X: rx(x.hello(v))
    v.do("tick", 10)
@case("reserved-type-ahead-of-gap", None)
def _(v, F, rx):
    "A reserved type is judged only when its turn comes. Ahead of a gap it asks for a resend like anything else."
    rx(F[0].env(v, 20, {1: 0}, ctr=9)); assert v.steps[-1]["send"]
@case("does-not-match-while-waiting", ("aborted", "sas_mismatch"), stage="joined", n=3)
def _(v, F, rx):
    "The others are already comparing and this program still waits: someone has this user's seat. The session ends here and nothing is sent."
    rx(F[0].hello(v)); v.do("sas_differ"); assert "send" not in v.steps[-1]
@case("idle-restarts-when-sending", ("incomplete", "timeout"), initiator=True, wallets=[V3])
def _(v, F, rx):
    "A requester takes 20 minutes to prepare the payment. Its 30 idle minutes start afresh when it sends the request."
    v.do("tick", 1200); v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); v.do("tick", 1799); assert v.p.outcome is None; v.do("tick", 1)
@case("requester-stops-first", ("finalized", None), n=3, initiator=True, wallets=[V3])
def _(v, F, rx):
    "One signer has answered; the other only keeps the session alive with private messages. The requester finishes at 115 minutes, five before the signers' own limit."
    v.do("request", r1, V3, None, psbt=hx(r1), wallet=V3.descriptor, network=0); rx(F[0].env(v, 7, {1: signed(V3, r1, 2)}, re_=v.p.req_mid))
    for _ in range(4): v.do("tick", 1700); rx(F[1].env(v, 200, {1: 0}))
    v.do("tick", 99); assert v.p.outcome is None; v.do("tick", 1)
@case("request-output-deeper-path", ("declined", None), wallets=[V3])
def _(v, F, rx):
    "An output carries a wallet key's fingerprint and a path one step too long. That is no claim to be change: the output is shown as a payment, and here the user says no."
    p = Psbt(r1); k = sorted(k for k in p.o[1] if k[0] == 2)[0]; f, pa = parse_deriv(p.o[1][k]); p.o[0][k] = ser_deriv(f, pa + [0])
    rx(F[0].env(v, 6, q(p.ser()))); v.do("decline")
@case("combine-empty-final-script-sig", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "A P2WSH input has no final scriptSig field, not even an empty one."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2)); p, s = check_request(V3, r1); f, t = finalize(combine(p, Psbt(m2)), V3, s)
    f.i[0][IN_FSS] = b""; rx(F[0].env(v, 8, {1: f.ser(), 2: t}, re_=v.p.req_mid))
part = lambda raw, idx: edit(lambda p: [p.i[1].pop(k) for k in list(p.i[1]) if k[0] == IN_SIG and k in new_sigs(idx)], raw)
def new_sigs(idx): return {k for k in Psbt(signed(V3, r1, idx)).i[1] if k[0] == IN_SIG and k not in Psbt(r1).i[1]}
@case("combine-part-of-a-key", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "Not yet complete, and a key's signature is there on one input and not on the other."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2)); rx(F[0].env(v, 8, {1: part(m2, 2)}, re_=v.p.req_mid))
bad_response("response-part-of-second-key", "One new key signed both inputs and another signed only one.", lambda: part(combine(Psbt(signed(V3, r1, 2)), Psbt(signed(V3, r1, 3))).ser(), 3))
@case("reserved-type-with-bad-body", ("aborted", "unsupported_type"))
def _(v, F, rx):
    "The type is judged before the body and the round."
    rx(F[0].env(v, 20, None, rd=7, raw=b"\xff"))
@case("signer-stops-asking", ("incomplete", "timeout"), wallets=[V3])
def _(v, F, rx):
    "A user looks at a request and does not answer. After 25 idle minutes the program stops asking, before the requester's own limit, and nothing was signed."
    rx(F[0].env(v, 6, q(r1))); v.do("tick", 1499); assert v.p.outcome is None; v.do("tick", 1); assert v.p.outcome["signature_may_have_been_sent"] is False
@case("signer-stops-asking-total", ("incomplete", "timeout"), wallets=[V3])
def _(v, F, rx):
    "The same with the total limit: private messages keep the session busy, and the signer stops at 110 minutes."
    rx(F[0].env(v, 6, q(r1)))
    for _ in range(4): v.do("tick", 1400); rx(F[0].env(v, 200, {1: 0}))
    v.do("tick", 999); assert v.p.outcome is None; v.do("tick", 1)
@case("does-not-match-after-matches", ("aborted", "sas_mismatch"), n=3)
def _(v, F, rx):
    "The user chose matches, and then someone on the call says that theirs differs."
    v.do("sas_differ"); assert v.steps[-1]["send"]
@case("does-not-match-after-agreement", ("aborted", "sas_mismatch"))
def _(v, F, rx):
    "All confirmations matched, and within two minutes the user learns that someone's string differed. The wallet must not be funded."
    rx(F[0].env(v, 1, T2)); give(v); rx(F[0].env(v, 2, {1: kk[0], 2: False})); rx(F[0].env(v, 3, {1: Wx.hash, 2: Wx.address(0, 0), 4: 0}))
    v.do("tick", 60); v.do("sas_differ"); assert v.steps[-1]["send"]
@case("combine-nothing-new", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "The requester reports its own request back as collected signatures."
    rx(F[0].env(v, 6, q(r1))); rx(F[0].env(v, 8, {1: r1}, re_=v.p.req_mid))
@case("combine-complete-without-txid", ("aborted", "validation_failure"), wallets=[V3])
def _(v, F, rx):
    "Enough signatures are there, but the requester says that more are needed."
    rx(F[0].env(v, 6, q(r1))); m2 = signed(V3, r1, 2); v.do("approve", m2, psbt=hx(m2)); rx(F[0].env(v, 8, {1: m2}, re_=v.p.req_mid))
@case("combine-missing-final-script-sig", ("aborted", "validation_failure"), wallets=[V6])
def _(v, F, rx):
    "A P2SH-P2WSH input finalized without its scriptSig."
    rx(F[0].env(v, 6, q(r6, V6))); m2 = signed(V6, r6, 2); v.do("approve", m2, psbt=hx(m2)); p, s = check_request(V6, r6); f, t = finalize(combine(p, Psbt(m2)), V6, s)
    del f.i[0][IN_FSS]; rx(F[0].env(v, 8, {1: f.ser(), 2: t}, re_=v.p.req_mid))
put("refusals.json", "5 to 8", dict(warning="Test keys. Never fund.", format="See vectors/README.md, 'Session scripts'.", cases=REF))

if __name__ == "__main__":
    d = os.path.join(HERE, "v1"); os.makedirs(d, exist_ok=True); stale = [f for f in os.listdir(d) if f not in FILES]; bad = 0
    for f, text in FILES.items():
        path = os.path.join(d, f)
        if "--check" in sys.argv:
            same = os.path.exists(path) and open(path, encoding="utf-8").read() == text
            print(("same   " if same else "DIFFERS"), f); bad += not same
        else:
            open(path, "w", encoding="utf-8").write(text); print("wrote", f, len(text))
    if stale: print("not written by this generator:", stale)
    sys.exit(1 if bad or stale else 0)
