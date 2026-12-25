'use strict';
// SPDX-License-Identifier: MIT
// Session codes (§5.1, §5.1a) and the comparison string (§6.8).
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
const normalize = (input) => input.replace(/[A-Z]/g, (c) => c.toLowerCase()).replace(/[^a-z0-9]/g, '');

// §5.1a, codes that a person supplies. 0, 1, i, l and o have values too, 31 to 35.
const WIDE = SET + '01ilo';
const suppliedCheck = (body) => SET[[...body].reduce((sum, c, i) => sum + (i % 29 + 1) * WIDE.indexOf(c), 0) % 31];

// From a person's secret, for whoever starts the session or joins with secret and number. The program has questions to ask
// before it goes on: `lost` is what normalization removed that is not ASCII (say so, show `secret`, ask for a to z and
// digits); `isCode` says that a whole code was typed as the secret (ask whether it was meant as one); `easy` is the alert.
function supply(typed, participants) {
  if (!(Number.isInteger(participants) && participants >= 2 && participants <= 15)) throw new Error('count');
  const secret = normalize(typed), body = 'u' + SET[participants - 2] + secret;
  const lost = typed.replace(/[\x00-\x7f]/g, '');
  if (secret.length < 10 || secret.length > 64) throw Object.assign(new Error('length'), { secret, lost }); // what is left, to show
  let isCode = true;
  try { parse(secret); } catch { isCode = false; }
  return { code: body + suppliedCheck(body), participants, secret, lost, isCode, easy: easyToGuess(secret) };
}
// The characters of a secret that count: not one that completes a run of three found earlier, or continues a step.
function kept(secret) {
  const at = (i) => secret.charCodeAt(i);
  return [...secret].filter((_, i) => i < 2
    || !(secret.slice(0, i).includes(secret.slice(i - 2, i + 1)) || at(i) - at(i - 1) === at(i - 1) - at(i - 2)));
}
const counted = (secret) => kept(secret).length;
const easyToGuess = (secret) => { const left = kept(secret); return left.length < 34 && left.filter((c) => c >= '0' && c <= '9').length < 20; };

// The normalized code and its participant count, or an Error whose message is the reason. A supplied code also has its secret.
function parse(input) {
  const code = normalize(input);
  if (code[0] === 'u') {
    if (code.length < 13 || code.length > 67) throw new Error('length');
    const count = SET.indexOf(code[1]);
    if (count < 0 || count > 13) throw new Error('count');
    if (!SET.includes(code.at(-1))) throw new Error('character');
    if (code.at(-1) !== suppliedCheck(code.slice(0, -1))) throw new Error('check');
    return { code, participants: count + 2, secret: code.slice(2, -1) };
  }
  if (code.length !== 12) throw new Error('length');
  if ([...code].some((c) => !SET.includes(c))) throw new Error('character');
  if (SET.indexOf(code[0]) > 13) throw new Error('count');
  if (SET.indexOf(code[11]) !== checkValue(code.slice(0, 11))) throw new Error('check');
  return { code, participants: SET.indexOf(code[0]) + 2 };
}
const display = (code) => (code[0] === 'u' ? `${code.slice(0, 2)}-${code.slice(2, -1)}-${code.at(-1)}` : `${code.slice(0, 4)}-${code.slice(4, 8)}-${code.slice(8)}`);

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

module.exports = { SET, generate, supply, counted, easyToGuess, parse, display, sasPreimage, sasString, sasDigits };
