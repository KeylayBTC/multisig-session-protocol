'use strict';
// SPDX-License-Identifier: MIT
// Session codes (§5.1) and the comparison string (§6.8).
const C = require('./crypto');
const SET = '23456789abcdefghjkmnpqrstuvwxyz'; // the 31-character unambiguous set

const checkValue = (eleven) => [...eleven].reduce((sum, c, i) => sum + (i + 1) * SET.indexOf(c), 0) % 31;

function randomTen() {
  let s = '';
  while (s.length < 10) for (const b of C.random(16)) if (b < 248 && s.length < 10) s += SET[b % 31];
  return s;
}
function generate(participants, ten = randomTen()) {
  if (!(Number.isInteger(participants) && participants >= 2 && participants <= 15)) throw new Error('count');
  const eleven = SET[participants - 2] + ten;
  return eleven + SET[checkValue(eleven)];
}
// The normalized code and its participant count, or an Error whose message is the reason.
function parse(input) {
  const code = input.replace(/[A-Z]/g, (c) => c.toLowerCase()).replace(/[^a-z0-9]/g, '');
  if (code.length !== 12) throw new Error('length');
  if ([...code].some((c) => !SET.includes(c))) throw new Error('character');
  if (SET.indexOf(code[0]) > 13) throw new Error('count');
  if (SET.indexOf(code[11]) !== checkValue(code.slice(0, 11))) throw new Error('check');
  return { code, participants: SET.indexOf(code[0]) + 2 };
}
const display = (code) => `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`;

// §6.8. `people` is [{ pk, r }] for every participant, this one included.
function sasPreimage(channelId, people) {
  const sorted = [...people].sort((a, b) => Buffer.compare(a.pk, b.pk));
  return Buffer.concat([C.ascii('MSP-V1-SAS'), channelId, C.u8(sorted.length),
    ...sorted.flatMap((p) => [p.pk, p.r]), C.u16be(0)]);
}
// 12 decimal digits, shown as 0000 0000 0000.
function sasString(channelId, people) {
  const d = (C.toBig(C.sha256(sasPreimage(channelId, people))) % 10n ** 12n).toString().padStart(12, '0');
  return `${d.slice(0, 4)} ${d.slice(4, 8)} ${d.slice(8)}`;
}
// What a user typed, reduced to its digits, for comparison with the string.
const sasDigits = (typed) => String(typed).replace(/[^0-9]/g, '');

module.exports = { SET, generate, parse, display, sasPreimage, sasString, sasDigits };
