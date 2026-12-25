"""MSP v0.1-draft.4 participant state machine, written from the specification text. MIT.

Used to generate and to verify the session vectors. Standard library only. Every
nondeterministic input (key, nonce, time, user decision) is passed in, so a session
is a pure function of its inputs. This is a model for tests, not production code.
"""
from msplib import *

HOLD_TYPES = {1, 2, 3, 6, 7, 8}
SCHEMA = {   # type: {key: (python type, required)}
    1: {0: (str, 0), 1: (int, 1), 2: (int, 1), 3: (int, 1), 5: (int, 1), 6: (int, 1)},
    2: {0: (str, 0), 1: (str, 1), 2: (bool, 1)},
    3: {1: (bytes, 1), 2: (str, 1), 4: (int, 1)},
    6: {0: (str, 0), 1: (bytes, 1), 2: (bytes, 1), 3: (int, 1)},
    7: {1: (bytes, 1)}, 8: {1: (bytes, 1), 2: (bytes, 0)}, 9: {1: (bytes, 1)},
    17: {1: (int, 1), 2: (str, 0)}, 18: {1: (int, 1), 2: (str, 0)},
}
WIDTH = {(3, 1): 32, (6, 2): 32, (8, 2): 32, (9, 1): 32}
C = dict(version_mismatch=1, unsupported_type=2, decode_failure=3, validation_failure=4, descriptor_mismatch=6,
         timeout=7, unexpected_participant=8, identity_conflict=9, commit_mismatch=10, role_conflict=11,
         counter_gap=12, user_declined=13, sas_mismatch=14, nothing_to_add=15)
CNAME = {v: k for k, v in C.items()}
NOTE_MAX = 280
REPLY = 0x8000          # capability bit 15, 'reply requested' (§5.3)
ROLL_CALL = 10          # seconds allowed to answer a roll call

def decode_body(t, raw):
    b = uncbor_map(raw); s = SCHEMA[t]
    if set(b) - set(s) or any(req and k not in b for k, (_, req) in s.items()): raise CborError("fields")
    for k, v in b.items():
        if type(v) is not s[k][0]: raise CborError("field type")
        if (t, k) in WIDTH and len(v) != WIDTH[t, k]: raise CborError("field width")
        if type(v) is str and k in (0, 2) and t != 3 and (len(v.encode()) > NOTE_MAX or any(ord(c) < 32 or ord(c) == 127 for c in v)):
            raise CborError("text")
    return b

class Peer:
    def __init__(s, pk, cm):
        s.pk, s.cm, s.answered = pk, cm, False
        s.key = None; s.last = 0; s.ctr = 0; s.sent = []; s.r = None; s.got = {}; s.done = set()
        s.gap = None; s.gap_call = -1e9; s.answer = None

class Participant:
    def __init__(s, code, sk, r, initiator=False, wallets=()):
        s.code, s.n = normalize_code(code)
        s.k_code, s.channel_id = derive_code(s.code)
        s.sk, s.r, s.pk, s.initiator, s.wallets = sk, r, x25519_pub(sk), initiator, list(wallets)
        s.cm = commit(s.pk, r); s.hello = make_hello(s.k_code, s.pk, s.cm)
        s.call = make_hello(s.k_code, s.pk, s.cm, caps=REPLY)
        s.now = 0; s.peers = {}; s.frozen = None; s.confirmed = False; s.outcome = None; s.ended = None
        s.called = None; s.active = 0
        s.kind = None; s.terms = None; s.keys = {}; s.wallet = None; s.req = None; s.summary = None
        s.sas = None; s.may_have_signed = False; s.collected = None; s.new_sigs = 0; s.out = []; s.notice = None

    # ---- plumbing
    def _flush(s):
        o, s.out = s.out, []; return o
    def _open_roll_call(s):           # only with a full room: everyone held has to answer this one
        s.called = s.now
        for p in s.peers.values(): p.answered = False
        s.out.append(("*", s.call))
    def _keys(s, p):
        if p.key is None:
            z = x25519(s.sk, p.pk)
            if z == bytes(32): return False
            p.key = pair_key(s.k_code, s.channel_id, s.pk, p.pk, z)
        return True
    def _send(s, p, t, body, re_=None):
        p.ctr += 1; s.active = s.now
        e = seal(p.key, s.channel_id, s.pk, p.pk, t, p.ctr, cbor(body), re_)
        p.sent.append(e); s.out.append((p.pk.hex(), e))
    def _all(s, t, body, re_=None):
        for pk in sorted(s.peers): s._send(s.peers[pk], t, body, re_)
    def _error(s, p, name, re_): s._send(p, 17, {1: C[name]}, re_)      # each peer gets at most one, by construction
    def _end(s, outcome, code=None, by=None):
        s.outcome = dict(outcome=outcome)
        if code: s.outcome["code"] = CNAME.get(code, str(code))
        if by: s.outcome["by"] = by
        if s.kind == "signing" and s.req and not s.initiator: s.outcome["signature_may_have_been_sent"] = s.may_have_signed
        s.ended = s.now
    def _abort(s, name):
        if s.frozen is not None: s._all(18, {1: C[name]})
        s._end("aborted", C[name], "self")

    # ---- transport events
    def joined(s):
        s.joined_at = s.now; s.out.append(("*", s.call)); return s._flush()
    def rejoined(s):
        if not s._over():
            if s.frozen is None and len(s.peers) >= s.n - 1: s._open_roll_call()
            else: s.out.append(("*", s.call))
            for pk in sorted(s.peers): s.out += [(pk.hex(), e) for e in s.peers[pk].sent]
        return s._flush()
    def _over(s):          # ended, and past the 120 s in which an ended session still resends what it sent
        return s.outcome is not None and (s.frozen is None or s.now - s.ended > 120)

    def recv(s, b):
        if not s._over() and len(b) <= 262144:
            s._hello(b) if b[:9] == MAGIC else s._envelope(b)
        return s._flush()

    def _hello(s, b):
        h = parse_hello(s.k_code, b)
        if h == "incompatible": s.notice = "incompatible_version"
        if isinstance(h, str): return
        pk, cm, caps = h
        if pk == s.pk: return
        p = s.peers.get(pk)
        if p and p.cm != cm: return
        if s.frozen is not None:
            if p is None:
                if s.outcome is None: s._abort("unexpected_participant")
            elif caps & REPLY:
                s.out.append(("*", s.hello)); s.out += [(pk.hex(), e) for e in p.sent]
            return
        new = p is None
        if new:
            p = Peer(pk, cm)
            if not s._keys(p): return
            s.peers[pk] = p
        if caps & REPLY: s.out.append(("*", s.hello))
        if new and len(s.peers) >= s.n - 1: s._open_roll_call()
        elif s.called is not None: p.answered = True
        s._membership()

    def _membership(s, expired=False):
        """Freeze when a roll call is open and exactly n-1 others, and nobody else, have answered it."""
        if s.called is None: return
        answered = [p for p in s.peers.values() if p.answered]
        if expired:
            s.peers = {p.pk: p for p in answered}
            if len(answered) >= s.n: return s._end("aborted", 8, "self")
        if len(answered) == len(s.peers) == s.n - 1:
            s.called = None; s.frozen = s.active = s.now
            s._all(9, {1: s.r}); s._reveals()
        elif expired: s.called = None

    # ---- envelopes (§6.4)
    def _envelope(s, b):
        e = parse_envelope(b)
        if e is None or e[3] != s.channel_id[:8] or e[5] != key_id(s.pk): return
        p = next((q for q in s.peers.values() if key_id(q.pk) == e[4]), None)
        if p is None: return
        if e[6] <= p.last: return
        pt = open_envelope(p.key, p.pk, s.pk, e)
        if pt is None: return
        if e[6] > p.last + 1:
            if p.gap is None: p.gap = s.now
            if s.now - p.gap_call >= 5: p.gap_call = s.now; s.out.append(("*", s.call))
            return
        p.last = e[6]; p.gap = None; s.active = s.now
        s._message(p, e, pt)

    def _message(s, p, e, pt):
        t = e[2]
        if t >= 128: return
        if s.outcome is not None and t != 18: return
        if t not in SCHEMA: return s._abort("unsupported_type") if s.outcome is None else None
        try: body = decode_body(t, pt)
        except CborError: return s._abort("decode_failure") if s.outcome is None else None
        if e[10] != 0: return s._abort("validation_failure")
        if t in p.done: return s._abort("identity_conflict") if s.outcome is None else None
        p.done.add(t)
        if t not in (9, 18) and p.r is None: return s._abort("validation_failure")
        if t == 18:
            if s.outcome is None or s.outcome["outcome"] == "wallet_agreed": s._end("aborted", body[1], "peer")
        elif t == 9:
            if commit(p.pk, body[1]) != p.cm: return s._abort("commit_mismatch")
            p.r = body[1]; s._reveals()
        elif t == 17:
            if s.kind == "signing" and s.initiator and e[8] == s.req_mid and p.answer is None:
                p.answer = CNAME.get(body[1], str(body[1])); s._maybe_combine()
        else:
            p.got[t] = (body, e.get(8)); s._advance()

    def _reveals(s):
        if s.frozen is None or s.sas or any(p.r is None for p in s.peers.values()): return
        s.sas = sas(s.channel_id, [(s.pk, s.r)] + [(p.pk, p.r) for p in s.peers.values()])[2]

    # ---- user actions
    def sas_match(s):
        s.confirmed = True; s.active = s.now; s._advance(); return s._flush()
    def sas_differ(s):    # also after "matches", and in the afterglow of an agreed wallet
        if s.outcome is not None and (s.outcome["outcome"] != "wallet_agreed" or s._over()): return s._flush()
        s._abort("sas_mismatch"); return s._flush()
    def open_setup(s, m, script_type, network, account, note=None):
        s.kind = "setup"; s.terms = dict(m=m, script_type=script_type, network=network, account=account)
        b = {1: m, 2: s.n, 3: script_type, 5: network, 6: account}
        if note is not None: b[0] = note
        s._all(1, b); s._advance(); return s._flush()
    def contribute(s, key, bridged, note=None):
        s._check_key(key); s.keys[s.pk] = key
        b = {1: key, 2: bridged}
        if note is not None: b[0] = note
        s._all(2, b); s._advance(); return s._flush()
    def request(s, psbt, wallet, note=None):
        if s.now - s.frozen > 5400: raise ValueError("too late in the session to ask for signatures (§8.2)")
        s.kind = "signing"; s.wallet = wallet; s.req, s.summary = check_request(wallet, psbt)
        s.collected = s.req; s.req_mid = mid(s.channel_id, s.pk, 6)
        b = {1: psbt, 2: wallet.hash, 3: wallet.network}
        if note is not None: b[0] = note
        s._all(6, b); return s._flush()
    def approve(s, signed):
        check_response(s.req, s.summary, signed)
        s.may_have_signed = True; s._send(s.opener, 7, {1: signed}, s.req_mid); s._advance(); return s._flush()
    def decline(s, reason="user_declined"):
        if s.kind == "signing":
            s._error(s.opener, reason, s.req_mid); s._end("declined")
        else: s._abort("user_declined")
        return s._flush()
    def finish(s):
        s._combine(); return s._flush()
    def leave(s):
        s._abort("user_declined"); return s._flush()

    # ---- time
    def tick(s, seconds):
        s.now += seconds
        if s.outcome is None:
            if s.frozen is None:
                if s.now - s.joined_at > 86400: s._end("incomplete", 7)
                elif s.called is not None and s.now - s.called >= ROLL_CALL: s._membership(True)
            else:
                gap = any(p.gap is not None and s.now - p.gap >= 60 for p in s.peers.values())
                asked = s.kind == "signing" and not s.initiator and not s.may_have_signed      # a signer stops asking first
                idle = s.now - s.active >= (1500 if asked else 1800) and (s.confirmed or not s.sas) and not s.may_have_signed
                if gap or idle or s.now - s.frozen >= (6600 if asked else 6900 if s.initiator and s.kind == "signing" else 7200):
                    if any(p.answer == "signed" for p in s.peers.values()): s._combine()      # never discard a signature
                    else: s._end("incomplete", 12 if gap else 7)
        return s._flush()

    # ---- ceremonies
    def _check_key(s, text):
        k = normalize_key(text); t = s.terms
        want = [48 | H, (0 if t["network"] == 0 else 1) | H, t["account"] | H, (2 if t["script_type"] == 0 else 1) | H]
        if k["text"] != text: raise DescriptorError("not canonical")
        if not k["depth_ok"]: raise DescriptorError("depth or child number")
        if k["path"] != want: raise DescriptorError("path")
        if k["version"] != (XPUB if t["network"] == 0 else TPUB): raise DescriptorError("network")
        return k
    def _advance(s):
        if not s.confirmed or s.outcome is not None: return
        opened = [(p, t) for p in s.peers.values() for t in (1, 6) if t in p.got]
        if opened and (s.initiator or len(opened) > 1): return s._abort("role_conflict")
        if s.kind is None:
            if not opened: return
            s.opener, t = opened[0]; b = s.opener.got[t][0]
            if t == 1:
                s.kind = "setup"; s.terms = dict(m=b[1], script_type=b[3], network=b[5], account=b[6], note=b.get(0))
                if not (b[2] == s.n and 1 <= b[1] <= s.n and b[3] in (0, 2) and b[5] in (0, 1, 2) and b[6] < H):
                    return s._abort("validation_failure")
            else:
                s.kind = "signing"; s.req_mid = mid(s.channel_id, s.opener.pk, 6)
                s.wallet = next((w for w in s.wallets if w.hash == b[2] and w.network == b[3]), None)
                try:
                    if s.wallet is None: raise PsbtError("no such wallet")
                    s.req, s.summary = check_request(s.wallet, b[1])
                except (PsbtError, DescriptorError):
                    s._error(s.opener, "validation_failure", s.req_mid); return s._end("refused", 4)
        wrong = {"setup": {6, 7, 8}, "signing": {1, 2, 3}}[s.kind]
        if any(wrong & set(p.got) for p in s.peers.values()): return s._abort("role_conflict")
        s._setup() if s.kind == "setup" else s._signing()

    def _setup(s):
        for p in s.peers.values():
            if 2 in p.got and p.pk not in s.keys:
                try: s._check_key(p.got[2][0][1])
                except DescriptorError: return s._abort("validation_failure")
                s.keys[p.pk] = p.got[2][0][1]
        pubs = [normalize_key(k)["pub"] for k in s.keys.values()]
        if len(set(pubs)) != len(pubs): return s._abort("validation_failure")
        if len(s.keys) < s.n: return
        if s.wallet is None:
            s.wallet = Wallet(s.terms["m"], s.terms["script_type"], s.keys.values(), s.terms["network"])
            s._all(3, {1: s.wallet.hash, 2: s.wallet.address(0, 0), 4: s.wallet.network})
        mine = {1: s.wallet.hash, 2: s.wallet.address(0, 0), 4: s.wallet.network}
        if any(3 in p.got and p.got[3][0] != mine for p in s.peers.values()): return s._abort("descriptor_mismatch")
        if all(3 in p.got for p in s.peers.values()): s._end("wallet_agreed")

    def _signing(s):
        if not s.initiator:
            if any({7, 8} & set(p.got) for p in s.peers.values() if p is not s.opener) or 7 in s.opener.got:
                return s._abort("role_conflict")
            if 8 in s.opener.got:
                b, re_ = s.opener.got[8]
                try:
                    if re_ != s.req_mid: raise PsbtError("re")
                    s._end(check_combine(s.req, s.wallet, s.summary, b[1], b.get(2)))
                    if 2 in b: s.outcome["txid"] = b[2][::-1].hex()
                except PsbtError: s._abort("validation_failure")
            return
        for p in [s.peers[k] for k in sorted(s.peers)]:
            if 8 in p.got: return s._abort("role_conflict")
            if 7 in p.got and p.answer is None:
                b, re_ = p.got[7]
                try:
                    if re_ != s.req_mid: raise PsbtError("re")
                    s.collected = combine(s.collected, check_response(s.req, s.summary, b[1])); p.answer = "signed"
                except PsbtError:
                    p.answer = "bad_response"; s._error(p, "validation_failure", mid(s.channel_id, p.pk, 7))
        s._maybe_combine()
    def _maybe_combine(s):
        if all(p.answer for p in s.peers.values()): s._combine()
    def _combine(s):
        if not any(p.answer == "signed" for p in s.peers.values()): return s._end("incomplete")
        if threshold_met(s.collected, s.wallet):
            f, tx = finalize(s.collected, s.wallet, s.summary)
            s._all(8, {1: f.ser(), 2: tx}, s.req_mid); s._end("finalized"); s.outcome["txid"] = tx[::-1].hex()
        else:
            s._all(8, {1: s.collected.ser()}, s.req_mid); s._end("signatures_collected")

