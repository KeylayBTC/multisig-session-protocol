"""MSP v0.1-draft.4 building blocks, written from the specification text. MIT.

Python standard library only. This is a test and vector library, not production
code: nothing here is constant-time, and Python cannot reliably erase memory.
Section numbers refer to spec/msp-spec-v0.1-draft.md.
"""
import functools, hashlib, hmac, re

sha256 = lambda b: hashlib.sha256(b).digest()

# ------------------------------------------------------------------ §5.1 code
ALPHA = "23456789abcdefghjkmnpqrstuvwxyz"        # 31 characters
VAL = {c: i for i, c in enumerate(ALPHA)}
N_MIN, N_MAX = 2, 15

class CodeError(ValueError):
    pass

VAL_SUPPLIED = {c: i for i, c in enumerate(ALPHA + "01ilo")}     # §5.1a: 0, 1, i, l, o are 31 to 35

def check_char(body):
    """§5.1 for the first 11 characters of a generated code, §5.1a for all but the last of a supplied one."""
    return ALPHA[sum((i % 29 + 1) * VAL_SUPPLIED[c] for i, c in enumerate(body)) % 31]

def make_code(n, ten):
    if not N_MIN <= n <= N_MAX or len(ten) != 10:
        raise CodeError("count or length")
    s = ALPHA[n - 2] + ten
    return s + check_char(s)

def strip_code(text):
    return re.sub(r"[^a-z0-9]", "", "".join(chr(ord(c) + 32) if "A" <= c <= "Z" else c for c in text))

def supply_code(n, secret):
    """§5.1a: the code for a secret that a person made up."""
    s = strip_code(secret)
    if not N_MIN <= n <= N_MAX: raise CodeError("count")
    if not 10 <= len(s) <= 64: raise CodeError("length")
    body = "u" + ALPHA[n - 2] + s
    return body + check_char(body)

def show_code(code):
    return f"{code[:2]}-{code[2:-1]}-{code[-1]}" if len(code) > 12 else "-".join((code[:4], code[4:8], code[8:]))

def counted(secret):
    """§5.1a: the characters that neither complete a repeat nor continue a step."""
    kept = ""
    for i in range(len(secret)):
        if i >= 2:
            if secret.find(secret[i - 2:i + 1]) < i - 2: continue
            a, b, c = map(ord, secret[i - 2:i + 1])
            if c - b == b - a: continue
        kept += secret[i]
    return kept

def easy_to_guess(secret):
    """§5.1a, on a normalized secret."""
    kept = counted(secret)
    return sum(c.isdigit() for c in kept) < 20 and len(kept) < 34

def alert_for(code):
    """What a program tells everyone who uses this normalized code."""
    return len(code) > 12 and easy_to_guess(code[2:-1])

def normalize_code(text):
    """§5.1, §5.1a: returns (code, n) or raises CodeError with a reason word."""
    s = strip_code(text)
    if s[:1] == "u":
        if not 13 <= len(s) <= 67: raise CodeError("length")
        if VAL.get(s[1], 99) > N_MAX - 2: raise CodeError("count")
        if s[-1] not in VAL: raise CodeError("character")
        if check_char(s[:-1]) != s[-1]: raise CodeError("check")
        return s, VAL[s[1]] + 2
    if len(s) != 12:
        raise CodeError("length")
    if any(c not in VAL for c in s):
        raise CodeError("character")
    if check_char(s[:11]) != s[11]:
        raise CodeError("check")
    n = VAL[s[0]] + 2
    if n > N_MAX:
        raise CodeError("count")
    return s, n

# --------------------------------------------------------------- §5.2 derive
@functools.lru_cache(256)
def derive_code(code):
    k = hashlib.pbkdf2_hmac("sha512", code.encode(), sha256(b"MSP-V1-KDF-SALT"), 300000, 32)
    return k, sha256(b"MSP-V1-CHANNEL" + k)

# ---------------------------------------------------------------- §5.3 hello
MAGIC = b"MSP-HELLO"

def commit(pk, r):
    return sha256(b"MSP-V1-SAS-COMMIT" + pk + r)

def make_hello(k_code, pk, cm, v=1, caps=0, kdf=1):
    m = MAGIC + bytes([v]) + caps.to_bytes(2, "big") + bytes([kdf]) + pk + cm
    return m + hmac.new(k_code, m, "sha256").digest()

def parse_hello(k_code, b):
    """Returns (pk, cm, caps), or a string naming why the hello is ignored."""
    if len(b) < 13 or b[:9] != MAGIC:
        return "not_hello"
    if b[9] != 1 or b[12] != 1:
        return "incompatible"
    if len(b) != 109:
        return "length"
    if not hmac.compare_digest(hmac.new(k_code, b[:77], "sha256").digest(), b[77:]):
        return "mac"
    return b[13:45], b[45:77], int.from_bytes(b[10:12], "big")

# --------------------------------------------------------------- X25519 (RFC 7748)
P25519 = 2**255 - 19

def x25519(k, u):
    k = bytearray(k); k[0] &= 248; k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, "little")
    x1 = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        if swap ^ kt:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A, B = x2 + z2, x2 - z2
        AA, BB = A * A % P25519, B * B % P25519
        E = AA - BB
        DA, CB = (x3 - z3) * A % P25519, (x3 + z3) * B % P25519
        x3 = (DA + CB) ** 2 % P25519
        z3 = x1 * (DA - CB) ** 2 % P25519
        x2 = AA * BB % P25519
        z2 = E * (AA + 121665 * E) % P25519
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P25519 - 2, P25519) % P25519).to_bytes(32, "little")

x25519_pub = lambda sk: x25519(sk, (9).to_bytes(32, "little"))

# ------------------------------------------------------------------ §5.4 pair
def hkdf(ikm, salt, info, length=32):
    prk = hmac.new(salt, ikm, "sha256").digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), "sha256").digest()
        out += t; i += 1
    return out[:length]

def pair_key(k_code, channel_id, my_pk, peer_pk, shared):
    a, b = sorted([my_pk, peer_pk])
    return hkdf(shared, k_code, b"MSP-V1-PAIR" + channel_id + a + b)

# ----------------------------------------------------------- AES-256-GCM (SP 800-38D)
def _sbox():
    p = q = 1; s = [0] * 256
    while True:
        p = p ^ ((p << 1) & 255) ^ (0x1B if p & 0x80 else 0)
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 255
        if q & 0x80: q ^= 0x09
        x = q
        for i in range(1, 5): x ^= ((q << i) | (q >> (8 - i))) & 255
        s[p] = x ^ 0x63
        if p == 1: break
    s[0] = 0x63
    return s
_S = _sbox()
_xt = lambda a: ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 255
_T = []
for _x in range(256):
    s = _S[_x]; d = _xt(s)
    _T.append((d << 24) | (s << 16) | (s << 8) | (d ^ s))
_ror = lambda w, n: ((w >> n) | (w << (32 - n))) & 0xFFFFFFFF
_T1 = [_ror(w, 8) for w in _T]; _T2 = [_ror(w, 16) for w in _T]; _T3 = [_ror(w, 24) for w in _T]

class AESGCM:
    def __init__(self, key):
        assert len(key) == 32
        w = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(8)]
        sub = lambda t: (_S[t >> 24] << 24) | (_S[(t >> 16) & 255] << 16) | (_S[(t >> 8) & 255] << 8) | _S[t & 255]
        rc = 1
        for i in range(8, 60):
            t = w[i - 1]
            if i % 8 == 0:
                t = sub(((t << 8) | (t >> 24)) & 0xFFFFFFFF) ^ (rc << 24); rc = _xt(rc)
            elif i % 8 == 4:
                t = sub(t)
            w.append(w[i - 8] ^ t)
        self.w = w
        h = int.from_bytes(self._block(bytes(16)), "big")
        # 4-bit-free simple table: H multiplied by each byte value in each of 16 positions
        R = 0xE1 << 120
        tab = [0] * 128; v = h
        for i in range(128):
            tab[i] = v
            v = (v >> 1) ^ (R if v & 1 else 0)
        self.m = []
        for pos in range(16):
            row = [0] * 256
            for bit in range(8):
                row[0x80 >> bit] = tab[pos * 8 + bit]
            for x in range(256):
                if x & (x - 1):
                    low = x & -x
                    row[x] = row[x ^ low] ^ row[low]
            self.m.append(row)

    def _block(self, b):
        w = self.w
        s = [int.from_bytes(b[4 * i:4 * i + 4], "big") ^ w[i] for i in range(4)]
        for r in range(1, 14):
            s = [_T[s[i] >> 24] ^ _T1[(s[(i + 1) % 4] >> 16) & 255] ^ _T2[(s[(i + 2) % 4] >> 8) & 255]
                 ^ _T3[s[(i + 3) % 4] & 255] ^ w[4 * r + i] for i in range(4)]
        o = [((_S[s[i] >> 24] << 24) | (_S[(s[(i + 1) % 4] >> 16) & 255] << 16)
              | (_S[(s[(i + 2) % 4] >> 8) & 255] << 8) | _S[s[(i + 3) % 4] & 255]) ^ w[56 + i] for i in range(4)]
        return b"".join(x.to_bytes(4, "big") for x in o)

    def _ghash(self, aad, ct):
        pad = lambda x: x + bytes(-len(x) % 16)
        data = pad(aad) + pad(ct) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big")
        y = 0; m = self.m
        for i in range(0, len(data), 16):
            y ^= int.from_bytes(data[i:i + 16], "big")
            z = 0; yb = y.to_bytes(16, "big")
            for j in range(16): z ^= m[j][yb[j]]
            y = z
        return y.to_bytes(16, "big")

    def _ctr(self, nonce, data):
        out = bytearray()
        for i in range(0, len(data), 16):
            ks = self._block(nonce + (2 + i // 16).to_bytes(4, "big"))
            out += bytes(a ^ b for a, b in zip(data[i:i + 16], ks))
        return bytes(out)

    def _tag(self, nonce, aad, ct):
        return bytes(a ^ b for a, b in zip(self._ghash(aad, ct), self._block(nonce + b"\0\0\0\1")))

    def seal(self, nonce, pt, aad):
        ct = self._ctr(nonce, pt)
        return ct + self._tag(nonce, aad, ct)

    def open(self, nonce, body, aad):
        ct, tag = body[:-16], body[-16:]
        if not hmac.compare_digest(self._tag(nonce, aad, ct), tag):
            return None
        return self._ctr(nonce, ct)

# --------------------------------------------- §6.3 deterministic CBOR (the subset MSP uses)
class CborError(ValueError):
    pass

def cbor(x):
    def head(major, n):
        for size, tag in ((0, None), (1, 24), (2, 25), (4, 26), (8, 27)):
            if size == 0 and n < 24: return bytes([major << 5 | n])
            if size and n < 1 << (8 * size): return bytes([major << 5 | tag]) + n.to_bytes(size, "big")
        raise CborError("range")
    if x is True: return b"\xf5"
    if x is False: return b"\xf4"
    if isinstance(x, int) and x >= 0: return head(0, x)
    if isinstance(x, (bytes, bytearray)): return head(2, len(x)) + bytes(x)
    if isinstance(x, str): b = x.encode(); return head(3, len(b)) + b
    if isinstance(x, dict):
        items = sorted((cbor(k), cbor(v)) for k, v in x.items())
        return head(5, len(items)) + b"".join(k + v for k, v in items)
    raise CborError("type")

def uncbor_map(b):
    """Strict decode of one top-level map with unsigned-integer keys. Raises CborError."""
    pos = 0
    def take(n):
        nonlocal pos
        if pos + n > len(b): raise CborError("truncated")
        pos += n
        return b[pos - n:pos]
    def head():
        ib = take(1)[0]; major, ai = ib >> 5, ib & 31
        if major == 7: return major, ai
        if ai < 24: return major, ai
        if ai > 27: raise CborError("indefinite or reserved length")
        size = 1 << (ai - 24); n = int.from_bytes(take(size), "big")
        if n < (24 if size == 1 else 1 << (8 * size // 2)): raise CborError("not shortest form")
        return major, n
    def value():
        major, n = head()
        if major == 0: return n
        if major == 2: return bytes(take(n))
        if major == 3:
            try: return take(n).decode("utf-8", "strict")
            except UnicodeDecodeError: raise CborError("utf-8")
        if major == 7 and n in (20, 21): return n == 21
        raise CborError("type not used by MSP")
    major, count = head()
    if major != 5: raise CborError("not a map")
    out, last = {}, -1
    for _ in range(count):
        kmajor, k = head()
        if kmajor != 0: raise CborError("key type")
        if k <= last: raise CborError("key order or duplicate")
        last = k; out[k] = value()
    if pos != len(b): raise CborError("trailing bytes")
    return out

# -------------------------------------------------------------- §6.1, §6.4 envelope
T = dict(SESSION_INIT=1, KEY_CONTRIBUTION=2, DESCRIPTOR_CONFIRM=3, PSBT_REQUEST=6, PSBT_RESPONSE=7,
         PSBT_COMBINE=8, SAS_REVEAL=9, ERROR=17, ABORT=18)
TNAME = {v: k for k, v in T.items()}
HAS_RE = (7, 8, 17)

key_id = lambda pk: sha256(pk)[:8]

def mid(channel_id, pk_sender, t, rnd=0):
    return sha256(b"MSP-V1-MID" + channel_id + pk_sender + bytes([t]) + rnd.to_bytes(4, "big"))[:16]

def nonce(pk_from, pk_to, ctr):
    return (b"\0" if pk_from < pk_to else b"\1") + b"\0\0\0" + ctr.to_bytes(8, "big")

def seal(key, channel_id, pk_from, pk_to, t, ctr, plaintext, re_=None, rnd=0):
    h = {1: 1, 2: t, 3: channel_id[:8], 4: key_id(pk_from), 5: key_id(pk_to), 6: ctr, 10: rnd}
    if re_ is not None: h[8] = re_
    aad = cbor(h)
    h[9] = AESGCM(key).seal(nonce(pk_from, pk_to, ctr), plaintext, aad)
    return cbor(h)

def parse_envelope(b):
    """Step 1 of §6.4, structure only. Returns the header+body map or None (drop)."""
    try: e = uncbor_map(b)
    except CborError: return None
    if set(e) not in ({1, 2, 3, 4, 5, 6, 9, 10}, {1, 2, 3, 4, 5, 6, 8, 9, 10}): return None
    is_int = lambda x: type(x) is int
    if not (is_int(e[1]) and is_int(e[2]) and is_int(e[6]) and is_int(e[10])): return None
    if e[1] != 1 or not 1 <= e[2] <= 255 or e[6] < 1 or e[10] >= 1 << 32: return None
    for k, n in ((3, 8), (4, 8), (5, 8), (8, 16)):
        if k in e and not (isinstance(e[k], bytes) and len(e[k]) == n): return None
    if not isinstance(e[9], bytes) or len(e[9]) < 16: return None
    if (8 in e) != (e[2] in HAS_RE): return None
    return e

def open_envelope(key, pk_from, pk_to, e):
    aad = cbor({k: v for k, v in e.items() if k != 9})
    return AESGCM(key).open(nonce(pk_from, pk_to, e[6]), e[9], aad)

# -------------------------------------------------------------------- §6.8 SAS
def sas(channel_id, pairs):
    pairs = sorted(pairs)
    pre = b"MSP-V1-SAS" + channel_id + bytes([len(pairs)]) + b"".join(p + r for p, r in pairs) + b"\0\0"
    d = sha256(pre)
    s = f"{int.from_bytes(d, 'big') % 10**12:012d}"
    return pre, d, f"{s[:4]} {s[4:8]} {s[8:]}"

# ------------------------------------------------------------------- secp256k1
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _add(a, b):
    if a is None: return b
    if b is None: return a
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0: return None
        l = 3 * a[0] * a[0] * pow(2 * a[1], -1, P) % P
    else:
        l = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (l * l - a[0] - b[0]) % P
    return x, (l * (a[0] - x) - a[1]) % P

@functools.lru_cache(4096)          # the generator and the scripts repeat the same points
def _mul(k, pt=G):
    r = None
    while k:
        if k & 1: r = _add(r, pt)
        pt = _add(pt, pt); k >>= 1
    return r

ser = lambda p: bytes([2 + (p[1] & 1)]) + p[0].to_bytes(32, "big")

def parse_point(b):
    if len(b) != 33 or b[0] not in (2, 3): return None
    x = int.from_bytes(b[1:], "big")
    if x >= P: return None
    y = pow(x**3 + 7, (P + 1) // 4, P)
    if (y * y - x**3 - 7) % P: return None
    return x, (y if (y & 1) == (b[0] & 1) else P - y)

def ecdsa_sign(d, z):
    """RFC 6979, low-S, DER, no sighash byte."""
    x, h = d.to_bytes(32, "big"), (int.from_bytes(z, "big") % N).to_bytes(32, "big")
    k, v = bytes(32), b"\1" * 32
    H = lambda key, m: hmac.new(key, m, "sha256").digest()
    k = H(k, v + b"\0" + x + h); v = H(k, v); k = H(k, v + b"\1" + x + h); v = H(k, v)
    while True:
        v = H(k, v); n = int.from_bytes(v, "big")
        if 0 < n < N:
            r = _mul(n)[0] % N
            s = pow(n, -1, N) * (int.from_bytes(z, "big") + r * d) % N
            if r and s: break
        k = H(k, v + b"\0"); v = H(k, v)
    s = min(s, N - s)
    def i(n):
        b = n.to_bytes(33, "big").lstrip(b"\0"); b = b"\0" + b if b[0] & 128 else b
        return b"\2" + bytes([len(b)]) + b
    body = i(r) + i(s)
    return b"\x30" + bytes([len(body)]) + body

def ecdsa_verify(pub33, z, der):
    pt = parse_point(pub33)
    if pt is None or len(der) < 8 or der[0] != 0x30 or der[1] != len(der) - 2: return False
    def rd(b):
        if len(b) < 3 or b[0] != 2 or b[1] == 0 or len(b) < 2 + b[1]: return None
        v = b[2:2 + b[1]]
        if v[0] & 128 or (len(v) > 1 and v[0] == 0 and not v[1] & 128): return None
        return int.from_bytes(v, "big"), b[2 + b[1]:]
    a = rd(der[2:])
    b = a and rd(a[1])
    if not b or b[1]: return False
    r, s = a[0], b[0]
    if not (0 < r < N and 0 < s <= N // 2): return False
    w = pow(s, -1, N)
    q = _add(_mul(int.from_bytes(z, "big") * w % N), _mul(r * w % N, pt))
    return q is not None and q[0] % N == r

# --------------------------------------------------------- hashes and text encodings
def ripemd160(m):
    f = [lambda x, y, z: x ^ y ^ z, lambda x, y, z: (x & y) | (~x & z), lambda x, y, z: (x | ~y) ^ z,
         lambda x, y, z: (x & z) | (y & ~z), lambda x, y, z: x ^ (y | ~z)]
    K = [0, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]; K2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0]
    r1 = list(range(16)) + [7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12,
        1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    r2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12,6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13,
        8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    s1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8,7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5,
        11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    s2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6,9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5,
        15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]
    M = 0xFFFFFFFF; rol = lambda x, n: ((x << n) | (x >> (32 - n))) & M
    h = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    m2 = m + b"\x80" + bytes((55 - len(m)) % 64) + (8 * len(m)).to_bytes(8, "little")
    for o in range(0, len(m2), 64):
        X = [int.from_bytes(m2[o + 4 * i:o + 4 * i + 4], "little") for i in range(16)]
        a, b, c, d, e = h; A, B, C, D, E = h
        for j in range(80):
            t = (rol((a + (f[j // 16](b, c, d) & M) + X[r1[j]] + K[j // 16]) & M, s1[j]) + e) & M
            a, e, d, c, b = e, d, rol(c, 10), b, t
            t = (rol((A + (f[4 - j // 16](B, C, D) & M) + X[r2[j]] + K2[j // 16]) & M, s2[j]) + E) & M
            A, E, D, C, B = E, D, rol(C, 10), B, t
        h = [(h[1] + c + D) & M, (h[2] + d + E) & M, (h[3] + e + A) & M, (h[4] + a + B) & M, (h[0] + b + C) & M]
    return b"".join(x.to_bytes(4, "little") for x in h)

hash160 = lambda b: ripemd160(sha256(b))
hash256 = lambda b: sha256(sha256(b))
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def b58check(b):
    b += hash256(b)[:4]; n = int.from_bytes(b, "big"); s = ""
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s

def unb58check(s):
    n = 0
    for c in s:
        if c not in B58: return None
        n = n * 58 + B58.index(c)
    b = b"\0" * (len(s) - len(s.lstrip("1"))) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b[:-4] if len(b) > 4 and hash256(b[:-4])[:4] == b[-4:] else None

def bech32_v0(hrp, prog):
    CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    data, acc, bits = [0], 0, 0
    for x in prog:
        acc = acc << 8 | x; bits += 8
        while bits >= 5: bits -= 5; data.append(acc >> bits & 31)
    if bits: data.append(acc << (5 - bits) & 31)
    def poly(v):
        c = 1
        for x in v:
            t = c >> 25; c = (c & 0x1FFFFFF) << 5 ^ x
            for i, g in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
                if t >> i & 1: c ^= g
        return c
    ex = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]
    p = poly(ex + data + [0] * 6) ^ 1
    return hrp + "1" + "".join(CH[d] for d in data + [p >> 5 * (5 - i) & 31 for i in range(6)])

def descriptor_checksum(s):                                   # BIP-380
    IN = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ "
    CH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    c = 1
    def pm(c, v):
        t = c >> 35; c = (c & 0x7FFFFFFFF) << 5 ^ v
        for i, g in enumerate((0xF5DEE51989, 0xA9FDCA3312, 0x1BAB10E32D, 0x3706B1677A, 0x644D626FFD)):
            if t >> i & 1: c ^= g
        return c
    cls = cnt = 0
    for ch in s:
        p = IN.index(ch); c = pm(c, p & 31); cls = cls * 3 + (p >> 5); cnt += 1
        if cnt == 3: c = pm(c, cls); cls = cnt = 0
    if cnt: c = pm(c, cls)
    for _ in range(8): c = pm(c, 0)
    c ^= 1
    return "".join(CH[c >> 5 * (7 - i) & 31] for i in range(8))

# --------------------------------------------------------------------- BIP-32
H = 0x80000000
XPUB, TPUB = 0x0488B21E, 0x043587CF
SLIP132 = {0x049D7CB2: XPUB, 0x04B24746: XPUB, 0x0295B43F: XPUB, 0x02AA7ED3: XPUB,
           0x044A5262: TPUB, 0x045F1CF6: TPUB, 0x024289EF: TPUB, 0x02575483: TPUB}

def master(seed):
    I = hmac.new(b"Bitcoin seed", seed, "sha512").digest()
    return int.from_bytes(I[:32], "big"), I[32:]

def ckd_priv(k, c, i):
    data = (b"\0" + k.to_bytes(32, "big") if i & H else ser(_mul(k))) + i.to_bytes(4, "big")
    I = hmac.new(c, data, "sha512").digest()
    return (int.from_bytes(I[:32], "big") + k) % N, I[32:]

def ckd_pub(K, c, i):
    I = hmac.new(c, K + i.to_bytes(4, "big"), "sha512").digest()
    return ser(_add(_mul(int.from_bytes(I[:32], "big")), parse_point(K))), I[32:]

def path_ints(p):
    """'48h/0h' -> [..]; accepts h, H or ' markers. Raises ValueError."""
    out = []
    for e in [x for x in p.split("/") if x != ""]:
        m = re.fullmatch(r"(0|[1-9][0-9]{0,9})([hH']?)", e)
        if not m or int(m[1]) >= H: raise ValueError("path")
        out.append(int(m[1]) + (H if m[2] else 0))
    return out

path_text = lambda ints: "/".join(f"{i & (H-1)}{'h' if i & H else ''}" for i in ints)

def account_key(seed, path):
    """Returns (key expression, account private key, chain code, fingerprint)."""
    k, c = master(seed); fp = hash160(ser(_mul(k)))[:4]; par = fp; ints = path_ints(path)
    for i in ints:
        par = hash160(ser(_mul(k)))[:4]; k, c = ckd_priv(k, c, i)
    ver = XPUB if ints[1] & ~H == 0 else TPUB
    raw = ver.to_bytes(4, "big") + bytes([len(ints)]) + par + ints[-1].to_bytes(4, "big") + c + ser(_mul(k))
    return f"[{fp.hex()}/{path_text(ints)}]{b58check(raw)}", k, c, fp

# --------------------------------------------------------- §6.6a canonical descriptor
class DescriptorError(ValueError):
    pass

def normalize_key(expr):
    """Any common spelling -> canonical text. Returns dict(text, fp, path, pub, cc, version)."""
    m = re.fullmatch(r"\[([0-9a-fA-F]{8})((?:/[0-9]+[hH']?)*)\]([1-9A-HJ-NP-Za-km-z]+)", expr.strip())
    if not m: raise DescriptorError("key expression")
    try: path = path_ints(m[2])
    except ValueError: raise DescriptorError("path")
    raw = unb58check(m[3])
    if raw is None or len(raw) != 78: raise DescriptorError("extended key")
    ver = int.from_bytes(raw[:4], "big"); ver = SLIP132.get(ver, ver)
    if ver not in (XPUB, TPUB): raise DescriptorError("version bytes")
    if parse_point(raw[45:]) is None: raise DescriptorError("public key")
    origin = m[1].lower() + ("/" + path_text(path) if path else "")
    return dict(text=f"[{origin}]" + b58check(ver.to_bytes(4, "big") + raw[4:]), fp=bytes.fromhex(m[1]),
                path=path, pub=raw[45:], cc=raw[13:45], version=ver,
                depth_ok=raw[4] == len(path) and (not path or int.from_bytes(raw[9:13], "big") == path[-1]))

class Wallet:
    """One supported descriptor: wsh(sortedmulti) or sh(wsh(sortedmulti)), branches 0 and 1."""
    def __init__(self, m, script_type, keys, network):
        self.keys = sorted((normalize_key(k) for k in keys), key=lambda k: k["text"])
        self.m, self.script_type, self.network, self.n = m, script_type, network, len(keys)
        if script_type not in (0, 2) or network not in (0, 1, 2): raise DescriptorError("script type or network")
        if not (1 <= m <= self.n <= (20 if script_type == 0 else 15)): raise DescriptorError("threshold")
        if len({k["pub"] for k in self.keys}) != self.n: raise DescriptorError("duplicate key")
        if any(k["version"] != (XPUB if network == 0 else TPUB) for k in self.keys): raise DescriptorError("network")
    def _wrap(self, suffix):
        s = f"wsh(sortedmulti({self.m}," + ",".join(k["text"] + suffix for k in self.keys) + "))"
        s = s if self.script_type == 0 else f"sh({s})"
        return s + "#" + descriptor_checksum(s)
    descriptor = property(lambda s: s._wrap("/<0;1>/*"))
    hash = property(lambda s: sha256(s.descriptor.encode()))
    bsms_template = property(lambda s: s._wrap("/**"))
    def policy(self):                                          # BIP-388
        s = f"wsh(sortedmulti({self.m}," + ",".join(f"@{i}/**" for i in range(self.n)) + "))"
        return (s if self.script_type == 0 else f"sh({s})"), [k["text"] for k in self.keys]
    def owners(self, branch, index):
        """{child pub: position of its key in the wallet}"""
        return {ckd_pub(*ckd_pub(k["pub"], k["cc"], branch), index)[0]: i for i, k in enumerate(self.keys)}
    def scripts(self, branch, index):
        """(witness_script, script_pubkey, [child pubkeys in sorted order], {child pub: (fp, path)})"""
        info = {}
        for k in self.keys:
            a, c = ckd_pub(k["pub"], k["cc"], branch); a, c = ckd_pub(a, c, index)
            info[a] = (k["fp"], k["path"] + [branch, index])
        pubs = sorted(info)
        num = lambda n: bytes([0x50 + n]) if n <= 16 else bytes([1, n])
        ws = num(self.m) + b"".join(b"\x21" + p for p in pubs) + num(self.n) + b"\xae"
        spk = b"\0\x20" + sha256(ws)
        if self.script_type == 2: spk = b"\xa9\x14" + hash160(spk) + b"\x87"
        return ws, spk, pubs, info
    def address(self, branch, index):
        return address(self.scripts(branch, index)[1], self.network)
    def bsms(self):
        return f"BSMS 1.0\n{self.bsms_template}\n/0/*,/1/*\n{self.address(0, 0)}\n"

def address(spk, network):
    main = network == 0
    if len(spk) in (22, 34) and spk[0] == 0 and spk[1] == len(spk) - 2: return bech32_v0("bc" if main else "tb", spk[2:])
    if len(spk) == 23 and spk[:2] == b"\xa9\x14": return b58check(bytes([5 if main else 196]) + spk[2:22])
    if len(spk) == 25 and spk[:3] == b"\x76\xa9\x14": return b58check(bytes([0 if main else 111]) + spk[3:23])
    return None

def import_wallet(texts, network):
    """§6.6a canonical import: one descriptor text, or a (receive, change) pair."""
    texts = [texts] if isinstance(texts, str) else list(texts)
    got = []
    for t in texts:
        t = re.sub(r"\s+", "", t)
        if "#" in t:
            t, ck = t.split("#", 1)
            if descriptor_checksum(t) != ck: raise DescriptorError("checksum")
        m = re.fullmatch(r"(sh\()?wsh\(sortedmulti\(([1-9][0-9]?),([^()]+)\)\)(\))?", t)
        if not m or bool(m[1]) != bool(m[4]): raise DescriptorError("script")
        keys, tails = [], set()
        for item in m[3].split(","):
            q = re.fullmatch(r"(\[[^\]]*\][A-Za-z0-9]+)/(\*\*|<0;1>/\*|0/\*|1/\*)", item)
            if not q: raise DescriptorError("branches")
            keys.append(q[1]); tails.add(q[2])
        if len(tails) != 1: raise DescriptorError("branches")
        got.append((tails.pop(), Wallet(int(m[2]), 2 if m[1] else 0, keys, network)))
    if len(got) == 1 and got[0][0] in ("**", "<0;1>/*"): return got[0][1]
    if len(got) == 2 and {g[0] for g in got} == {"0/*", "1/*"} and got[0][1].hash == got[1][1].hash: return got[0][1]
    raise DescriptorError("branches")

# ------------------------------------------------------------------ PSBT v0 (BIP-174)
MAX_PSBT = 261000       # request plus 110 bytes for each key on each input (§6.7 g)

class PsbtError(ValueError):
    pass

def cs(n):
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little") if n < 65536 else b"\xfe" + n.to_bytes(4, "little")

class Rd:
    def __init__(s, b): s.b, s.p = b, 0
    def take(s, n):
        if s.p + n > len(s.b): raise PsbtError("truncated")
        s.p += n; return s.b[s.p - n:s.p]
    def u(s, n): return int.from_bytes(s.take(n), "little")
    def cs(s):
        n = s.u(1)
        if n < 253: return n
        v = s.u({253: 2, 254: 4, 255: 8}[n])
        if v < {253: 253, 254: 65536, 255: 1 << 32}[n]: raise PsbtError("compact size")
        return v
    def var(s): return s.take(s.cs())
    end = property(lambda s: s.p == len(s.b))

def parse_tx(b):
    r = Rd(b); ver = r.u(4); wit = False; n = r.cs()
    if n == 0:
        if r.u(1) != 1: raise PsbtError("tx flag")
        wit = True; n = r.cs()
    vin = [dict(txid=r.take(32), vout=r.u(4), sig=r.var(), seq=r.u(4)) for _ in range(n)]
    vout = [dict(value=r.u(8), spk=r.var()) for _ in range(r.cs())]
    if wit:
        for i in vin: i["wit"] = [r.var() for _ in range(r.cs())]
    lock = r.u(4)
    if not r.end: raise PsbtError("tx trailing bytes")
    return dict(ver=ver, vin=vin, vout=vout, lock=lock)

def ser_tx(t, wit=False):
    o = t["ver"].to_bytes(4, "little") + (b"\0\1" if wit else b"") + cs(len(t["vin"]))
    for i in t["vin"]: o += i["txid"] + i["vout"].to_bytes(4, "little") + cs(len(i["sig"])) + i["sig"] + i["seq"].to_bytes(4, "little")
    o += cs(len(t["vout"]))
    for v in t["vout"]: o += v["value"].to_bytes(8, "little") + cs(len(v["spk"])) + v["spk"]
    if wit:
        for i in t["vin"]:
            w = i.get("wit", []); o += cs(len(w)) + b"".join(cs(len(x)) + x for x in w)
    return o + t["lock"].to_bytes(4, "little")

txid = lambda t: hash256(ser_tx(t))                            # internal byte order

class Psbt:
    def __init__(self, b=None, tx=None):
        if tx is not None:
            self.tx = tx; self.g = {b"\0": ser_tx(tx)}
            self.i = [{} for _ in tx["vin"]]; self.o = [{} for _ in tx["vout"]]
            return
        r = Rd(b)
        if r.take(5) != b"psbt\xff": raise PsbtError("magic")
        def mp():
            m = {}
            while True:
                k = r.var()
                if not k: return m
                if k in m: raise PsbtError("duplicate key")
                m[k] = r.var()
        self.g = mp()
        if b"\0" not in self.g or self.g.get(b"\xfb", bytes(4)) != bytes(4): raise PsbtError("not PSBT version 0")
        self.tx = parse_tx(self.g[b"\0"])
        if any(i["sig"] or "wit" in i for i in self.tx["vin"]): raise PsbtError("unsigned tx carries signatures")
        self.i = [mp() for _ in self.tx["vin"]]; self.o = [mp() for _ in self.tx["vout"]]
        if not r.end: raise PsbtError("trailing bytes")
    def ser(self):
        mp = lambda m: b"".join(cs(len(k)) + k + cs(len(m[k])) + m[k] for k in sorted(m)) + b"\0"
        return b"psbt\xff" + mp(self.g) + b"".join(map(mp, self.i)) + b"".join(map(mp, self.o))
    def copy(self): return Psbt(self.ser())

def ser_deriv(fp, path): return fp + b"".join(i.to_bytes(4, "little") for i in path)
def parse_deriv(b):
    if len(b) < 4 or len(b) % 4: raise PsbtError("derivation")
    return b[:4], [int.from_bytes(b[i:i + 4], "little") for i in range(4, len(b), 4)]

def sighash_all(tx, i, script, value):                         # BIP-143, SIGHASH_ALL
    v = tx["vin"][i]
    return hash256(tx["ver"].to_bytes(4, "little")
        + hash256(b"".join(x["txid"] + x["vout"].to_bytes(4, "little") for x in tx["vin"]))
        + hash256(b"".join(x["seq"].to_bytes(4, "little") for x in tx["vin"]))
        + v["txid"] + v["vout"].to_bytes(4, "little") + cs(len(script)) + script
        + value.to_bytes(8, "little") + v["seq"].to_bytes(4, "little")
        + hash256(b"".join(x["value"].to_bytes(8, "little") + cs(len(x["spk"])) + x["spk"] for x in tx["vout"]))
        + tx["lock"].to_bytes(4, "little") + b"\1\0\0\0")

IN_NWU, IN_WU, IN_SIG, IN_SH, IN_RS, IN_WS, IN_DER, IN_FSS, IN_FSW = b"\0", b"\1", 2, b"\3", b"\4", b"\5", 6, b"\7", b"\x08"

def _placement(wallet, mp, prefix):
    """Reads the derivation fields of one input or output map. Returns None (no wallet key) or
    (branch, index, witness_script, spk, pubs); raises PsbtError if the fields are inconsistent."""
    der = {k[1:]: parse_deriv(v) for k, v in mp.items() if k[0] == prefix}
    mine = [(pub, fp, p) for pub, (fp, p) in der.items()
            if any(fp == k["fp"] and p[:-2] == k["path"] for k in wallet.keys)]
    if not mine: return None
    br, ix = mine[0][2][-2:]
    if br not in (0, 1) or ix >= H: raise PsbtError("branch")
    ws, spk, pubs, info = wallet.scripts(br, ix)
    if der != info: raise PsbtError("derivation fields do not match the wallet")
    return br, ix, ws, spk, pubs

def _full_sets(p, inputs):
    """§6.7 (f): a key that has signed one input has signed them all."""
    return len({frozenset(inp["owner"][k[1:]] for k in mp if k[0] == IN_SIG) for mp, inp in zip(p.i, inputs)}) == 1

def check_request(wallet, raw):
    """§6.7 checks (b)-(g). Returns (psbt, summary) or raises PsbtError(reason)."""
    p = Psbt(raw); total = 0; inputs = []
    if len(raw) + 110 * wallet.n * len(p.tx["vin"]) > MAX_PSBT: raise PsbtError("no room for the signatures")
    if not p.tx["vin"] or not p.tx["vout"]: raise PsbtError("empty")
    if len({(v["txid"], v["vout"]) for v in p.tx["vin"]}) != len(p.tx["vin"]): raise PsbtError("duplicate input")
    for n, (vin, mp) in enumerate(zip(p.tx["vin"], p.i)):
        if IN_FSS in mp or IN_FSW in mp: raise PsbtError("input already finalized")
        if IN_NWU not in mp: raise PsbtError("input amount not verifiable")
        prev = parse_tx(mp[IN_NWU])
        if txid(prev) != vin["txid"] or vin["vout"] >= len(prev["vout"]): raise PsbtError("previous transaction mismatch")
        out = prev["vout"][vin["vout"]]
        if IN_WU in mp and mp[IN_WU] != out["value"].to_bytes(8, "little") + cs(len(out["spk"])) + out["spk"]:
            raise PsbtError("witness UTXO disagrees with previous transaction")
        if mp.get(IN_SH, b"\1\0\0\0") != b"\1\0\0\0": raise PsbtError("sighash type")
        pl = _placement(wallet, mp, IN_DER)
        if pl is None or pl[3] != out["spk"]: raise PsbtError("input not from this wallet")
        if mp.get(IN_WS, pl[2]) != pl[2]: raise PsbtError("witness script")
        if wallet.script_type == 2 and mp.get(IN_RS, b"\0\x20" + sha256(pl[2])) != b"\0\x20" + sha256(pl[2]): raise PsbtError("redeem script")
        z = sighash_all(p.tx, n, pl[2], out["value"])
        for k, s in mp.items():
            if k[0] == IN_SIG and not (k[1:] in pl[4] and s[-1:] == b"\1" and ecdsa_verify(k[1:], z, s[:-1])):
                raise PsbtError("invalid signature already present")
        total += out["value"]
        inputs.append(dict(owner=wallet.owners(pl[0], pl[1]), value=out["value"], script=pl[2], pubs=pl[4], digest=z, branch=pl[0], index=pl[1]))
    if not _full_sets(p, inputs): raise PsbtError("a key signed some inputs and not others")
    ext, change = [], []
    for v, mp in zip(p.tx["vout"], p.o):
        pl = _placement(wallet, mp, 2)
        if pl is None: ext.append(dict(address=address(v["spk"], wallet.network), script=v["spk"].hex(), amount=v["value"]))
        elif pl[3] != v["spk"]: raise PsbtError("output marked as ours is not")
        else: change.append(dict(address=address(v["spk"], wallet.network), amount=v["value"], path=f"/{pl[0]}/{pl[1]}"))
    fee = total - sum(v["value"] for v in p.tx["vout"])
    if fee < 0: raise PsbtError("outputs exceed inputs")
    return p, dict(external=ext, change=change, fee=fee, leaving=sum(e["amount"] for e in ext) + fee, inputs=inputs)

def check_response(req, summary, raw):
    """§6.7 requester checks. Returns the response PSBT or raises PsbtError."""
    p = Psbt(raw)
    if p.g != req.g or p.o != req.o or len(p.i) != len(req.i): raise PsbtError("response changed something else")
    for a, b, inp in zip(req.i, p.i, summary["inputs"]):
        new = {k: v for k, v in b.items() if k not in a}
        if any(b.get(k) != v for k, v in a.items()): raise PsbtError("response changed something else")
        if not new: raise PsbtError("no new signature")
        for k, s in new.items():
            if not (k[0] == IN_SIG and k[1:] in inp["pubs"] and s[-1:] == b"\1" and ecdsa_verify(k[1:], inp["digest"], s[:-1])):
                raise PsbtError("bad new signature")
    if not _full_sets(p, summary["inputs"]): raise PsbtError("a key signed some inputs and not others")
    return p

def combine(a, b):
    out = a.copy()
    for x, y in zip(out.i, b.i): x.update({k: v for k, v in y.items() if k[0] == IN_SIG})
    return out

def threshold_met(p, wallet):
    return all(sum(k[0] == IN_SIG for k in mp) >= wallet.m for mp in p.i)

def finalize(p, wallet, summary):
    out = p.copy(); tx = dict(p.tx, vin=[dict(v) for v in p.tx["vin"]])
    for n, (mp, inp) in enumerate(zip(out.i, summary["inputs"])):
        sigs = [mp[bytes([IN_SIG]) + q] for q in inp["pubs"] if bytes([IN_SIG]) + q in mp][:wallet.m]
        wit = [b""] + sigs + [inp["script"]]
        keep = {k: v for k, v in mp.items() if k in (IN_NWU, IN_WU)}
        keep[IN_FSW] = cs(len(wit)) + b"".join(cs(len(w)) + w for w in wit)
        if wallet.script_type == 2:
            rs = b"\0\x20" + sha256(inp["script"]); keep[IN_FSS] = cs(len(rs)) + rs
            tx["vin"][n]["sig"] = keep[IN_FSS]
        out.i[n] = keep
    return out, txid(tx)

def check_combine(req, wallet, summary, raw, claimed):
    """What a signer checks in PSBT_COMBINE. Returns 'finalized' or 'signatures_collected'."""
    p = Psbt(raw)
    if p.g != req.g or p.o != req.o or len(p.i) != len(req.i): raise PsbtError("different transaction")
    if claimed is None:
        for a, b, inp in zip(req.i, p.i, summary["inputs"]):
            if any(b.get(k) != v for k, v in a.items()): raise PsbtError("different transaction")
            for k, s in b.items():
                if k not in a and not (k[0] == IN_SIG and k[1:] in inp["pubs"] and s[-1:] == b"\1" and ecdsa_verify(k[1:], inp["digest"], s[:-1])):
                    raise PsbtError("bad signature")
        if not _full_sets(p, summary["inputs"]): raise PsbtError("a key signed some inputs and not others")
        if all(len(a) == len(b) for a, b in zip(req.i, p.i)): raise PsbtError("nothing new")
        if threshold_met(p, wallet): raise PsbtError("complete but not finalized")
        return "signatures_collected"
    tx = dict(p.tx, vin=[dict(v) for v in p.tx["vin"]])
    for n, (mp, inp) in enumerate(zip(p.i, summary["inputs"])):
        r = Rd(mp.get(IN_FSW, b"")); w = [r.var() for _ in range(r.cs())]
        if not r.end or len(w) != wallet.m + 2 or w[0] != b"" or w[-1] != inp["script"]: raise PsbtError("witness")
        pubs = iter(inp["pubs"])
        for s in w[1:-1]:                                      # signatures must follow key order
            if s[-1:] != b"\1" or not any(ecdsa_verify(q, inp["digest"], s[:-1]) for q in pubs): raise PsbtError("witness")
        if wallet.script_type == 2:
            rs = b"\0\x20" + sha256(inp["script"])
            if mp.get(IN_FSS) != cs(len(rs)) + rs: raise PsbtError("script sig")
            tx["vin"][n]["sig"] = mp[IN_FSS]
        want = {k: v for k, v in req.i[n].items() if k in (IN_NWU, IN_WU)} | {k: mp[k] for k in ((IN_FSW, IN_FSS) if wallet.script_type == 2 else (IN_FSW,))}
        if mp != want: raise PsbtError("finalized input carries something else")
    if txid(tx) != claimed: raise PsbtError("txid")
    return "finalized"

def sign_psbt(p, wallet, summary, key_index_priv):
    """Test signer. key_index_priv = (account private key, chain code)."""
    out = p.copy(); k0, c0 = key_index_priv
    for mp, inp in zip(out.i, summary["inputs"]):
        k, c = ckd_priv(k0, c0, inp["branch"]); k, c = ckd_priv(k, c, inp["index"]); pub = ser(_mul(k))
        if pub in inp["pubs"]: mp[bytes([IN_SIG]) + pub] = ecdsa_sign(k, inp["digest"]) + b"\1"
    return out
