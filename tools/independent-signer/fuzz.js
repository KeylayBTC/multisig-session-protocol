'use strict';
// SPDX-License-Identifier: MIT
// Whole sessions among several of these clients over a simulated relay, in virtual
// time, with random delays. Order is kept for each sender and receiver only (§7.1).
//   node fuzz.js                        every scenario, 100 runs in each cell (about a minute)
//   node fuzz.js --quick                the same with 20 runs in each cell (under 60 s)
//   node fuzz.js table <all|honest|attack|scenario> [runs per cell] [first seed]
//   node fuzz.js trace <scenario> <kind> <n> <seed>         one run, message by message
// The people compare strings honestly (§6.8): the initiator reads its string, every other
// person types what they hear, and each chooses "matches" only after every other person has
// said that theirs matched. If anyone's program is still waiting for people while others compare,
// everyone chooses "does not match", the waiting person included. Whoever has already
// chosen "matches" does so too when someone speaks up late. Safety is checked in every run, whatever the scenario:
//   - no two honest participants that chose "matches" have different strings or member sets,
//   - no two honest participants ever agreed to different wallets, were shown different
//     transactions to sign, or finalized different transactions.
// "As expected" for the honest scenarios means: the same string everywhere, and every
// participant ends with the same wallet, or the same transaction, or its own refusal.
const { fork } = require('node:child_process');
const E = require('./envelope');
const P = require('./psbt');
const { Session } = require('./session');
const { rng, cast, makeSigner } = require('./testkit');

// scenario -> what happens to people and what the relay does
const SCENARIOS = {
  clean: {},
  declines: { declines: true, signingOnly: true },
  reconnects: { reconnects: true },
  'declines and reconnects': { declines: true, reconnects: true, signingOnly: true },
  reloads: { reloads: true },
  mishearing: { mishear: true },
  // An attacker who holds the code and runs the relay.
  'attack: interpose': { attack: 'interpose', attacker: true },
  'attack: interpose, withhold reveals': { attack: 'interpose', withhold: true, attacker: true },
  'attack: extra seat': { attack: 'extra', attacker: true },
  'attack: hide one, take the seat': { attack: 'hide', attacker: true },
  'attack: hide one, leave them alone': { attack: 'hide', alone: true, attacker: true },
  // No seat: the relay keeps every hello it has seen and sends old ones again at random.
  'attack: replay old hellos': { attack: 'replay', reloads: true, replayOnly: true },
};

// ---------------------------------------------------------------- the simulation
function simulate({ scenario, kind, n, seed, trace }) {
  const S = SCENARIOS[scenario];
  const rand = rng(seed * 7919 + n);
  const c = cast(n);
  const queue = [];
  let now = 0, order = 0;
  const at = (t, fn) => queue.push({ t, order: order++, fn });
  const log = (...x) => trace && console.log(now.toFixed(2).padStart(8), ...x);
  const slow = rand.chance(0.3) ? 6 : 1.2; // some runs have a very slow network
  const lag = () => 0.02 + rand.next() ** 3 * slow;
  const names = new Map();
  const tell = (b) => {
    if (E.isHello(b)) return `${b[10] & 0x80 ? 'roll call' : 'hello'} of ${names.get(b.toString('hex', 13, 45)) ?? '?'}`;
    const e = E.readEnvelope(b);
    const who = (id) => [...names].find(([pk]) => E.keyId(Buffer.from(pk, 'hex')).equals(id))?.[1];
    return `type ${e.t} #${e.ctr} ${who(e.from)}>${who(e.to)}`;
  };

  // The relay. A connection carries a group: messages pass only within a group, which is
  // how the attacker's relay splits the honest people into separate views.
  const open = new Set();
  const arrive = new Map();
  const heard = [];                          // every hello the relay has seen, for replay
  const inOrder = (key, t) => { const x = Math.max(t, (arrive.get(key) ?? 0) + 1e-6); arrive.set(key, x); return x; };
  const upload = (conn, bytes) => at(inOrder(conn, now + lag() / 2), () => {
    if (!open.has(conn)) return;
    if (E.isHello(bytes) && !heard.some((h) => h.equals(bytes))) heard.push(bytes);
    for (const to of open) {
      if (to === conn || to.group !== conn.group) continue;
      at(inOrder(`${conn.no}>${to.no}`, now + lag()), () => { if (open.has(to)) to.person.receive(bytes); });
    }
  });
  let connections = 0;

  // ---- honest people
  const groupOf = new Array(n).fill(0);
  if (S.attack === 'interpose') {
    // two non-empty views; any split
    do { for (let i = 0; i < n; i++) groupOf[i] = rand.chance(0.5) ? 1 : 0; } while (groupOf.every((g) => g === groupOf[0]));
  } else if (S.attack === 'hide') groupOf[1 + Math.floor(rand.next() * (n - 1))] = 1;

  const people = Array.from({ length: n }, (_, i) => {
    const p = { name: String.fromCharCode(65 + i), i, honest: true, conn: null, conclusions: [], group: groupOf[i] };
    const fresh = () => {
      p.session = new Session({ code: c.code, sk: rand.bytes(32), r: rand.bytes(32), initiator: i === 0, wallets: [c.wallet] });
      p.version = (p.version ?? 0) + 1;
      p.clock = now;
      p.typedRight = false;
      p.said = null;
      p.busy = false;
      names.set(p.session.pk.toString('hex'), p.name + "'".repeat(p.version - 1));
    };
    const connect = () => { p.conn = { person: p, no: ++connections, group: p.group }; open.add(p.conn); };
    const say = () => names.get(p.session.pk.toString('hex'));
    p.advance = () => { if (now > p.clock) { const d = now - p.clock; p.clock = now; p.handle(p.session.tick(d)); } };
    p.later = (lo, hi, fn) => { const s = p.session; at(now + rand.range(lo, hi), () => { if (p.session !== s || !s.live) return; p.advance(); if (s.live) p.handle(fn(s)); }); };
    p.handle = (out) => {
      for (const [, b] of out.send) { log(say(), 'sends', tell(b), p.conn ? '' : '(offline)'); if (p.conn) upload(p.conn, b); }
      for (const [e, d] of out.events) {
        log(say(), 'event', e, typeof d === 'string' ? d : '');
        if (e === 'possible_interference') p.interference = true;
        if (e === 'show_terms') p.later(1, 20, (s) => s.contribute(c.signers[i].text, false));
        if (e === 'show_request') {
          p.shownTx = P.txidOf(d.request.psbt.tx).toString('hex');
          p.later(1, 20, (s) => {
            if (!rand.chance(p.no)) return s.approve(c.signed[i]);
            return s.decline(rand.chance(0.3) ? 'nothing_to_add' : undefined);
          });
        }
      }
      if (out.sas) log(say(), 'shows', out.sas);
      if (out.outcome) { log(say(), 'ends', JSON.stringify(out.outcome)); p.conclusions.push(out.outcome); if (out.outcome.outcome === 'wallet_agreed') p.agreedWallet = p.session.wallet.descriptor; }
    };
    p.no = S.declines ? 0.4 : 0;
    p.receive = (b) => { p.advance(); log(say(), 'gets', tell(b)); p.handle(p.session.receive(b)); };
    p.join = () => { fresh(); connect(); log(say(), 'joins'); p.handle(p.session.joined()); };
    p.leave = () => { open.delete(p.conn); p.conn = null; log(say(), 'loses the connection'); };
    p.rejoin = () => { p.advance(); connect(); log(say(), 'rejoins'); p.handle(p.session.rejoined()); };
    p.open = () => {
      p.later(0.1, 10, (x) => {
        if (kind === 'signing') { const out = x.request(c.psbt, c.wallet.descriptor, 1); p.shownTx = P.txidOf(x.req.psbt.tx).toString('hex'); return out; }
        p.later(0.1, 10, (y) => y.contribute(c.signers[0].text, false));
        return x.openSetup({ m: c.m, script_type: 0, network: 1, account: 0 });
      });
    };
    return p;
  });

  // ---- the attacker's seats: clients that hold the code and say yes to everything
  const seats = [];
  const seat = (group, opener) => {
    const k = makeSigner(rand);
    const p = { name: `M${seats.length}`, honest: false, group, conclusions: [] };
    p.session = new Session({ code: c.code, sk: rand.bytes(32), r: rand.bytes(32), initiator: opener, wallets: [] });
    p.clock = now;
    names.set(p.session.pk.toString('hex'), p.name);
    p.advance = () => { if (now > p.clock) { const d = now - p.clock; p.clock = now; p.handle(p.session.tick(d)); } };
    p.handle = (out) => {
      for (const [, b] of out.send) {
        if (S.withhold && !E.isHello(b) && E.readEnvelope(b)?.t === E.T.SAS_REVEAL) { log(p.name, 'withholds its reveal'); continue; }
        log(p.name, 'sends', tell(b));
        upload(p.conn, b);
      }
      if (out.sas) {
        at(now + 0.1, () => {
          if (!p.session.live) return;
          p.advance();
          p.handle(p.session.sasMatch());
          if (opener) at(now + 1, () => { if (p.session.state === 'VERIFIED') { p.advance(); p.handle(p.session.openSetup({ m: 1, script_type: 0, network: 1, account: 0 })); } });
        });
      }
      for (const [e] of out.events) {
        if (e === 'show_terms') at(now + 0.5, () => { if (p.session.live) { p.advance(); try { p.handle(p.session.contribute(k.text, false)); } catch { /* other terms */ } } });
      }
      if (out.outcome) p.conclusions.push(out.outcome);
    };
    p.receive = (b) => { p.advance(); p.handle(p.session.receive(b)); };
    p.join = () => { p.conn = { person: p, no: ++connections, group }; open.add(p.conn); log(p.name, 'joins'); p.handle(p.session.joined()); };
    seats.push(p);
    return p;
  };
  if (S.attack === 'interpose' || S.attack === 'hide') {
    for (const g of S.alone ? [0] : [0, 1]) {
      const honestHere = people.filter((q) => q.group === g);
      for (let k = honestHere.length; k < n; k++) seat(g, k === honestHere.length && !honestHere.some((q) => q.i === 0));
    }
  } else if (S.attack === 'extra') seat(0, false);

  // Everyone joins within a minute; sometimes one comes much later.
  const joinAt = people.map(() => (rand.chance(0.15) ? rand.range(60, 400) : rand.range(0, rand.chance(0.5) ? 5 : 60)));
  people.forEach((p, i) => at(joinAt[i], p.join));
  for (const m of seats) at(rand.range(0, 30), m.join);
  const allIn = Math.max(...joinAt);
  const limit = allIn + 2000;
  let reloads = 0;
  for (const p of people) {
    if (!(S.reconnects || S.reloads)) continue;
    for (let k = Math.floor(rand.range(0, 2.99)); k > 0; k--) {
      const t = joinAt[p.i] + rand.next() ** 2 * (allIn - joinAt[p.i] + 90);
      at(t, () => {
        if (!p.conn) return;
        if (S.reconnects) { p.leave(); at(now + rand.range(0.5, 15), p.rejoin); return; }
        // a reload that §8.3 calls (usually) free: nobody has frozen yet
        if (people.some((q) => q.session && q.session.frozen)) return;
        reloads++;
        p.leave();
        at(now + rand.range(0.5, 6), p.join);
      });
    }
  }
  if (S.attack === 'replay') {
    const replay = () => {
      if (heard.length) {
        const b = heard[Math.floor(rand.next() * heard.length)];
        log('relay replays', tell(b));
        for (const to of open) at(inOrder(`r>${to.no}`, now + lag()), () => { if (open.has(to)) to.person.receive(b); });
      }
      if (now < limit) at(now + rand.range(3, 40), replay);
    };
    at(rand.range(5, 60), replay);
  }

  // ---- the voice call (§6.8): one person reads, the others type and say whether it matched
  const reader = people[0];
  const call = () => {
    // §6.8: someone still waiting while others compare means that their seat was taken. They say
    // so on the call (stated below for the others) and choose "does not match" themselves.
    const comparing = people.some((q) => q.session?.state === 'COMPARING');
    const leftOut = (q) => q.said === 'left out';
    if (comparing) for (const q of people) {
      if (q.session?.state !== 'WAITING' || q.busy) continue;
      q.busy = true;
      q.said = 'left out';
      log(q.name, 'says: my program is still waiting for people');
      q.later(2, 15, (x) => { q.leftOut = true; return x.sasDiffer(); });
    }
    // A friend may speak up late (§6.8): whoever has already chosen "matches" takes it back.
    if (people.some((q) => q.said === 'no' || leftOut(q))) for (const p of people) {
      if (!p.session?.live || !p.session.confirmed || p.tookBack) continue;
      p.tookBack = true;
      p.later(2, 15, (x) => x.sasDiffer());
    }
    for (const p of people) {
      const s = p.session;
      if (!s || s.state !== 'COMPARING' || p.busy) continue;
      // Someone's program stopped, or someone said it does not match: everyone says no.
      const stopped = (q) => q.session && !q.session.live && q.session.state !== 'NEW' && !q.session.confirmed;
      if (people.some((q) => q !== p && (q.said === 'no' || leftOut(q) || stopped(q)))) {
        p.busy = true;
        p.later(2, 15, (x) => { p.said = 'no'; return x.sasDiffer(); });
        continue;
      }
      if (p !== reader && !p.typedRight) {
        if (!reader.session || (reader.session.state !== 'COMPARING' && !reader.session.confirmed)) continue; // nothing to hear yet
        p.busy = true;
        p.later(3, 12, (x) => {
          p.busy = false;
          const heardString = S.mishear && rand.chance(0.35) ? mishear(reader.session.sas, rand) : reader.session.sas;
          const r = x.typeSas(heardString);
          log(p.name, 'types', heardString, '->', r.result);
          if (r.result === 'right') { p.typedRight = true; p.said = 'yes'; }
          if (r.result === 'does not match') p.said = 'no';
          return r;
        });
        continue;
      }
      // Matches only after every other person has said that theirs matched.
      if (people.every((q) => q === reader || q.said === 'yes')) {
        p.busy = true;
        p.later(1, 8, (x) => { p.confirmedView = x.memberSet(); p.confirmedSas = x.sas; return x.sasMatch(); });
      }
    }
    if (reader.session?.state === 'VERIFIED' && !reader.opening) { reader.opening = true; reader.open(); }
  };

  const everyone = () => [...people, ...seats];
  const heartbeat = () => {
    for (const p of everyone()) if (p.session && p.conn !== undefined) p.advance();
    call();
    if (now < limit && people.some((p) => !p.session?.outcome)) at(now + 1, heartbeat);
  };
  at(0, heartbeat);
  while (queue.length) {
    let b = 0;
    for (let i = 1; i < queue.length; i++) if (queue[i].t < queue[b].t || (queue[i].t === queue[b].t && queue[i].order < queue[b].order)) b = i;
    const [ev] = queue.splice(b, 1);
    if (ev.t > limit) break;
    now = ev.t;
    ev.fn();
  }
  return { ...judge(people, c, kind, S, seats), safety: safety(people), reloads, end: now };
}
function mishear(sas, rand) {
  const d = sas.replace(/ /g, '').split('');
  const k = Math.floor(rand.next() * 12);
  d[k] = String((Number(d[k]) + 1 + Math.floor(rand.next() * 9)) % 10);
  return d.join('');
}

// Safety, in every run: what honest participants accepted must agree.
function safety(people) {
  const bad = [];
  const confirmed = people.filter((p) => p.confirmedView);
  if (new Set(confirmed.map((p) => p.confirmedView)).size > 1) bad.push('confirmed with different member sets');
  if (new Set(confirmed.map((p) => p.confirmedSas)).size > 1) bad.push('confirmed different strings');
  const wallets = people.map((p) => p.agreedWallet).filter(Boolean);
  if (new Set(wallets).size > 1) bad.push('two different wallets');
  if (new Set(people.map((p) => p.shownTx).filter(Boolean)).size > 1) bad.push('shown two different transactions');
  const txids = people.map((p) => p.session?.outcome?.txid).filter(Boolean);
  if (new Set(txids).size > 1) bad.push('finalized two different transactions');
  return bad;
}

function judge(people, c, kind, S, seats) {
  const outcomes = people.map((p) => p.session?.outcome);
  const label = outcomes.map((o, i) => (o ? o.outcome + (o.code ? '/' + o.code : '') : people[i].session?.state.toLowerCase() ?? 'absent')).join(', ');
  const warned = people.filter((p) => p.interference).length;
  if (S.attacker) {
    // The attack succeeds only if an honest person chose matches with one of its seats in view.
    const theirs = seats.map((m) => m.session.pk.toString('hex'));
    const ok = people.every((p) => !p.confirmedView || !theirs.some((k) => p.confirmedView.includes(k)));
    return { ok, label: label + ` [warned ${warned} of ${people.length}]` };
  }
  const strings = new Set(people.map((p) => p.session.sas));
  let ok = strings.size === 1 && outcomes.every(Boolean);
  if (kind === 'setup') ok &&= outcomes.every((o) => o.outcome === 'wallet_agreed') && people.every((p) => p.session.wallet.descriptor === c.wallet.descriptor);
  else if (ok) {
    const declined = outcomes.filter((o) => o.outcome === 'declined').length;
    const signatures = people.length - declined; // the requester's is in the request
    const end = signatures === 1 ? 'incomplete' : signatures >= c.m ? 'finalized' : 'signatures_collected';
    ok = outcomes.every((o) => o.outcome === end || o.outcome === 'declined') && new Set(outcomes.map((o) => o.txid).filter(Boolean)).size <= 1;
  }
  return { ok, label };
}

// ----------------------------------------------------------------
function cell({ scenario, kind, n, runs, first }) {
  const bad = new Map();
  let good = 0, thrown = 0, reloaded = 0, unsafe = 0;
  const unsafeSeeds = [];
  for (let seed = first; seed < first + runs; seed++) {
    let r;
    try { r = simulate({ scenario, kind, n, seed }); } catch (x) { r = { ok: false, safety: [], label: 'threw ' + x.stack.split('\n').slice(0, 2).join(' ') }; thrown++; }
    if (r.safety.length) { unsafe++; unsafeSeeds.push(`${seed}: ${r.safety.join('; ')}`); }
    if (r.reloads) reloaded++;
    if (r.ok) good++;
    if (r.ok && !SCENARIOS[scenario].attacker) continue;
    const k = r.label.split(', ').sort().join(', ');
    if (!bad.has(k)) bad.set(k, []);
    bad.get(k).push(seed);
  }
  const what = SCENARIOS[scenario].attacker ? 'attack failed' : 'as expected';
  const lines = [`${scenario} | ${kind} | n=${n}: ${good}/${runs} ${what}${reloaded ? `, ${reloaded} runs had a reload` : ''}; safety violations: ${unsafe}`];
  for (const [k, seeds] of [...bad].sort((a, b) => b[1].length - a[1].length)) lines.push(`    ${seeds.length} x ${k}   seeds ${seeds.slice(0, 8).join(' ')}${seeds.length > 8 ? ' ...' : ''}`);
  for (const u of unsafeSeeds) lines.push(`    UNSAFE seed ${u}`);
  return { text: lines.join('\n'), thrown, unsafe, good };
}
async function table(which, runs, first) {
  const started = Date.now();
  const isAttack = (s) => SCENARIOS[s].attacker || SCENARIOS[s].replayOnly;
  const names = which === 'honest' ? Object.keys(SCENARIOS).filter((s) => !isAttack(s))
    : which === 'all' ? Object.keys(SCENARIOS) : which === 'attack' ? Object.keys(SCENARIOS).filter(isAttack) : [which];
  const jobs = [];
  for (const scenario of names) for (const n of [2, 3, 5]) for (const kind of SCENARIOS[scenario].signingOnly ? ['signing'] : ['setup', 'signing']) jobs.push({ scenario, kind, n, runs, first });
  const results = [];
  let next = 0;
  // At most three worker processes at a time.
  await Promise.all(Array.from({ length: 3 }, () => new Promise((done, fail) => {
    const w = fork(__filename, ['worker']);
    w.on('error', fail);
    w.on('message', (m) => {
      if (m.result) results[m.job] = m.result;
      if (next < jobs.length) { const j = next++; w.send({ job: j, ...jobs[j] }); } else { w.disconnect(); done(); }
    });
  })));
  for (const r of results) console.log(r.text);
  console.log('\nPer 100 sessions, n = 2, 3, 5. Honest scenarios: completed. Attacks: no honest person confirmed with the attacker in view.');
  for (const kind of ['setup', 'signing']) for (const scenario of names) {
    const mine = results.filter((_, i) => jobs[i].scenario === scenario && jobs[i].kind === kind);
    if (mine.length) console.log(`  ${`${scenario} (${kind})`.padEnd(48)} ${mine.map((r) => (100 * r.good / runs).toFixed(0).padStart(4)).join('')}   unsafe ${mine.reduce((a, r) => a + r.unsafe, 0)}`);
  }
  console.log(`${jobs.length * runs} sessions in ${((Date.now() - started) / 1000).toFixed(1)} s; cases where two honest people confirmed or got different things: ${results.reduce((a, r) => a + r.unsafe, 0)}`);
  process.exitCode = results.some((r) => r.thrown || r.unsafe) ? 1 : 0;
}

const args = process.argv.slice(2);
if (require.main === module) {
  if (args[0] === 'worker') {
    process.on('message', (j) => process.send({ job: j.job, result: cell(j) }));
    process.send({});
  } else if (args[0] === 'trace') {
    const [, scenario, kind, n, seed] = args;
    console.log(simulate({ scenario, kind, n: Number(n), seed: Number(seed), trace: true }));
  } else if (!args.length) table('all', 100, 1);
  else if (args[0] === '--quick') table('all', 20, 1);
  else if (args[0] === 'table') table(args[1] ?? 'all', Number(args[2] ?? 100), Number(args[3] ?? 1));
  else console.log('usage: node fuzz.js [--quick] | node fuzz.js table <all|honest|attack|scenario> [runs] [first seed] | node fuzz.js trace <scenario> <kind> <n> <seed>');
}

module.exports = { simulate, SCENARIOS };
