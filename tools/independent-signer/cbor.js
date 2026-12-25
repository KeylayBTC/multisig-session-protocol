'use strict';
// SPDX-License-Identifier: MIT
// Strict deterministic CBOR, only what §6.3 allows: one flat map with unsigned
// integer keys whose values are unsigned integers, byte strings, text or booleans.
// A decoded map is a JS Map; integers above 2^53 - 1 come back as BigInt.

function head(major, n) {
  const m = major << 5;
  if (n < 24) return Buffer.from([m | Number(n)]);
  if (n < 0x100) return Buffer.from([m | 24, Number(n)]);
  if (n < 0x10000) { const b = Buffer.alloc(3); b[0] = m | 25; b.writeUInt16BE(Number(n), 1); return b; }
  if (n < 0x100000000) { const b = Buffer.alloc(5); b[0] = m | 26; b.writeUInt32BE(Number(n), 1); return b; }
  const b = Buffer.alloc(9); b[0] = m | 27; b.writeBigUInt64BE(BigInt(n), 1); return b;
}
function encodeValue(v) {
  if (typeof v === 'number' || typeof v === 'bigint') return head(0, v);
  if (typeof v === 'boolean') return Buffer.from([v ? 0xf5 : 0xf4]);
  if (typeof v === 'string') { const b = Buffer.from(v, 'utf8'); return Buffer.concat([head(3, b.length), b]); }
  return Buffer.concat([head(2, v.length), v]);
}
// `fields` is an object with integer keys; undefined values are left out.
function encodeMap(fields) {
  const keys = Object.keys(fields).filter((k) => fields[k] !== undefined).map(Number).sort((a, b) => a - b);
  return Buffer.concat([head(5, keys.length), ...keys.flatMap((k) => [head(0, k), encodeValue(fields[k])])]);
}

const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
function decodeMap(buf) {
  let at = 0;
  const take = (n) => {
    if (n > buf.length - at) throw new Error('truncated');
    const s = buf.subarray(at, at + n);
    at += n;
    return s;
  };
  const readHead = () => {
    const b = take(1)[0];
    const major = b >> 5, info = b & 31;
    if (major === 7) {
      if (b === 0xf4 || b === 0xf5) return { major, n: b === 0xf5 ? 1 : 0 };
      throw new Error('type not allowed');
    }
    if (info < 24) return { major, n: info };
    if (info > 27) throw new Error('indefinite or reserved length');
    const size = 1 << (info - 24);
    let n = 0n;
    for (const x of take(size)) n = (n << 8n) | BigInt(x);
    if (n < [24n, 0x100n, 0x10000n, 0x100000000n][info - 24]) throw new Error('not in shortest form');
    return { major, n: n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : n };
  };
  const top = readHead();
  if (top.major !== 5) throw new Error('not a map');
  const out = new Map();
  let last = -1;
  for (let i = 0; i < top.n; i++) {
    const k = readHead();
    if (k.major !== 0) throw new Error('key is not an unsigned integer');
    if (!(k.n > last)) throw new Error('keys repeated or out of order');
    last = k.n;
    const v = readHead();
    if (v.major === 0) out.set(k.n, v.n);
    else if (v.major === 2) out.set(k.n, Buffer.from(take(v.n)));
    else if (v.major === 3) out.set(k.n, utf8.decode(take(v.n)));
    else if (v.major === 7) out.set(k.n, v.n === 1);
    else throw new Error('type not allowed');
  }
  if (at !== buf.length) throw new Error('bytes after the map');
  return out;
}
const isUint = (v) => typeof v === 'number' || typeof v === 'bigint';

module.exports = { encodeMap, decodeMap, isUint };
