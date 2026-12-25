'use strict';
// SPDX-License-Identifier: MIT
// Primitives of MSP v0.1-draft.4 (spec §3, §5.2 to §5.4, §6.4, §6.8), plus the
// bitcoin encodings that §6.6a needs. Only node:crypto and BigInt are used.
const nc = require('node:crypto');

const sha256 = (...parts) => {
  const h = nc.createHash('sha256');
  for (const p of parts) h.update(p);
  return h.digest();
};
const hash256 = (b) => sha256(sha256(b));
const hash160 = (b) => nc.createHash('ripemd160').update(sha256(b)).digest();
const hmacSha256 = (key, msg) => nc.createHmac('sha256', key).update(msg).digest();
const hmacSha512 = (key, msg) => nc.createHmac('sha512', key).update(msg).digest();
const ascii = (s) => Buffer.from(s, 'ascii');
const equal = (a, b) => a.length === b.length && nc.timingSafeEqual(a, b);

// ---------------------------------------------------------------- integers
const u8 = (n) => Buffer.from([n]);
const u16be = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
const u32be = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
const u32le = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
const u64be = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(n)); return b; };
const u64le = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };

// ---------------------------------------------------------------- §5.2 code stretching
const SALT_V1 = sha256(ascii('MSP-V1-KDF-SALT'));
const stretched = new Map(); // code -> { kCode, channelId }; a cache for test runs only
function deriveFromCode(code) {
  let d = stretched.get(code);
  if (!d) {
    const kCode = nc.pbkdf2Sync(ascii(code), SALT_V1, 300000, 32, 'sha512');
    d = { kCode, channelId: sha256(ascii('MSP-V1-CHANNEL'), kCode) };
    stretched.set(code, d);
  }
  return d;
}

// ---------------------------------------------------------------- §5.4 pairwise keys
const X_PRIV = Buffer.from('302e020100300506032b656e04220420', 'hex'); // PKCS#8 prefix
const X_PUB = Buffer.from('302a300506032b656e032100', 'hex');          // SPKI prefix
const xPriv = (sk) => nc.createPrivateKey({ key: Buffer.concat([X_PRIV, sk]), format: 'der', type: 'pkcs8' });
const xPub = (pk) => nc.createPublicKey({ key: Buffer.concat([X_PUB, pk]), format: 'der', type: 'spki' });
const x25519Public = (sk) => nc.createPublicKey(xPriv(sk)).export({ format: 'der', type: 'spki' }).subarray(-32);

// The shared secret, or null when the output is all zero (low-order point).
// OpenSSL reports that case as an error, which is the same comparison.
function x25519(sk, pk) {
  let s;
  try { s = nc.diffieHellman({ privateKey: xPriv(sk), publicKey: xPub(pk) }); } catch { return null; }
  return equal(s, Buffer.alloc(32)) ? null : s;
}

function pairInfo(channelId, pkA, pkB) {
  const [lo, hi] = Buffer.compare(pkA, pkB) < 0 ? [pkA, pkB] : [pkB, pkA];
  return Buffer.concat([ascii('MSP-V1-PAIR'), channelId, lo, hi]);
}
const pairKey = (shared, kCode, channelId, pkA, pkB) =>
  Buffer.from(nc.hkdfSync('sha256', shared, kCode, pairInfo(channelId, pkA, pkB), 32));

// ---------------------------------------------------------------- §6.4 AES-256-GCM
function gcmSeal(key, nonce, aad, plaintext) {
  const c = nc.createCipheriv('aes-256-gcm', key, nonce);
  c.setAAD(aad);
  return Buffer.concat([c.update(plaintext), c.final(), c.getAuthTag()]);
}
function gcmOpen(key, nonce, aad, body) {
  const d = nc.createDecipheriv('aes-256-gcm', key, nonce, { authTagLength: 16 });
  d.setAAD(aad);
  d.setAuthTag(body.subarray(body.length - 16));
  try { return Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]); } catch { return null; }
}

// ---------------------------------------------------------------- secp256k1
const P = 2n ** 256n - 2n ** 32n - 977n;
const N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const mod = (a, m) => { const r = a % m; return r < 0n ? r + m : r; };
function inverse(a, m) {
  let [r0, r1, s0, s1] = [m, mod(a, m), 0n, 1n];
  while (r1) { const q = r0 / r1; [r0, r1, s0, s1] = [r1, r0 - q * r1, s1, s0 - q * s1]; }
  return mod(s0, m);
}
const toBig = (b) => BigInt('0x' + (b.toString('hex') || '0'));
const to32 = (n) => Buffer.from(n.toString(16).padStart(64, '0'), 'hex');

// { x, y } of a 33-byte compressed point; throws if it is not on the curve.
function decodePoint(pub) {
  if (pub.length !== 33 || (pub[0] !== 2 && pub[0] !== 3)) throw new Error('not a compressed public key');
  const u = nc.ECDH.convertKey(pub, 'secp256k1', undefined, undefined, 'uncompressed');
  return { x: toBig(u.subarray(1, 33)), y: toBig(u.subarray(33)) };
}
const encodePoint = ({ x, y }) => Buffer.concat([u8(y & 1n ? 3 : 2), to32(x)]);
function addPoints(a, b) {
  let l;
  if (a.x === b.x) {
    if (a.y !== b.y) throw new Error('point at infinity');
    l = mod(3n * a.x * a.x * inverse(2n * a.y, P), P);
  } else l = mod((b.y - a.y) * inverse(b.x - a.x, P), P);
  const x = mod(l * l - a.x - b.x, P);
  return { x, y: mod(l * (a.x - x) - a.y, P) };
}
function publicFromSecret(k32) {
  const e = nc.createECDH('secp256k1');
  e.setPrivateKey(k32);
  return e.getPublicKey(null, 'compressed');
}

// Strict DER with low S, then ECDSA. `preimage` is the BIP-143 preimage; the
// digest is its double SHA-256, so one SHA-256 is done here and one by OpenSSL.
function parseDer(sig) {
  if (sig.length < 8 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return null;
  let at = 2;
  const int = () => {
    if (sig[at] !== 2) return null;
    const len = sig[at + 1];
    const v = sig.subarray(at + 2, at + 2 + len);
    if (len === 0 || len > 33 || v.length !== len || v[0] & 0x80) return null;
    if (len > 1 && v[0] === 0 && !(v[1] & 0x80)) return null;
    at += 2 + len;
    return toBig(v);
  };
  const r = int(); if (r === null) return null;
  const s = int(); if (s === null || at !== sig.length) return null;
  return { r, s };
}
const EC_PUB = Buffer.from('3036301006072a8648ce3d020106052b8104000a032200', 'hex');
function ecdsaVerify(pub, preimage, der) {
  const rs = parseDer(der);
  if (!rs || rs.r === 0n || rs.s === 0n || rs.s > N / 2n) return false;
  try {
    const key = nc.createPublicKey({ key: Buffer.concat([EC_PUB, pub]), format: 'der', type: 'spki' });
    return nc.verify('sha256', sha256(preimage), key, der);
  } catch { return false; }
}

// ---------------------------------------------------------------- Base58Check, bech32
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
function base58check(payload) {
  const b = Buffer.concat([payload, hash256(payload).subarray(0, 4)]);
  let n = toBig(b), s = '';
  while (n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (let i = 0; i < b.length && b[i] === 0; i++) s = '1' + s;
  return s;
}
function base58checkDecode(text) {
  let n = 0n;
  for (const c of text) {
    const v = B58.indexOf(c);
    if (v < 0) throw new Error('not Base58');
    n = n * 58n + BigInt(v);
  }
  let hex = n ? n.toString(16) : '';
  if (hex.length % 2) hex = '0' + hex;
  const zeros = text.match(/^1*/)[0].length;
  const b = Buffer.concat([Buffer.alloc(zeros), Buffer.from(hex, 'hex')]);
  if (b.length < 4 || !hash256(b.subarray(0, -4)).subarray(0, 4).equals(b.subarray(-4))) throw new Error('Base58 checksum');
  return b.subarray(0, -4);
}
const BECH = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
function segwitV0Address(hrp, program) { // BIP-173
  const data = [0];
  let acc = 0, bits = 0;
  for (const b of program) {
    acc = (acc << 8) | b; bits += 8;
    while (bits >= 5) { bits -= 5; data.push((acc >> bits) & 31); }
    acc &= (1 << bits) - 1;
  }
  if (bits) data.push((acc << (5 - bits)) & 31);
  const polymod = (v) => {
    const G = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let c = 1;
    for (const x of v) {
      const top = c >>> 25;
      c = ((c & 0x1ffffff) << 5) ^ x;
      for (let i = 0; i < 5; i++) if ((top >>> i) & 1) c ^= G[i];
    }
    return c;
  };
  const h = [...hrp].map((c) => c.charCodeAt(0));
  const exp = [...h.map((c) => c >> 5), 0, ...h.map((c) => c & 31)];
  const pm = polymod([...exp, ...data, 0, 0, 0, 0, 0, 0]) ^ 1;
  for (let i = 0; i < 6; i++) data.push((pm >>> (5 * (5 - i))) & 31);
  return hrp + '1' + data.map((d) => BECH[d]).join('');
}

module.exports = {
  sha256, hash256, hash160, hmacSha256, hmacSha512, ascii, equal, random: nc.randomBytes,
  u8, u16be, u32be, u32le, u64be, u64le, SALT_V1, deriveFromCode, x25519Public, x25519, pairInfo, pairKey,
  gcmSeal, gcmOpen, N, mod, inverse, toBig, to32, decodePoint, encodePoint, addPoints, publicFromSecret, parseDer,
  ecdsaVerify, base58check, base58checkDecode, segwitV0Address, BECH,
};
