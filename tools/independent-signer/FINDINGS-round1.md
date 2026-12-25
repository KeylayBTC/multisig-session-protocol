# Findings from implementing MSP v0.1-draft.3 from the text

Sources: `spec.md`, `vectors/README.md`, `vectors/v1/*.json`. Nothing else was opened.

## 1. Guesses recorded while writing, before any session vector was run

Before writing the harness I listed the field names and value types of sessions.json and refusals.json, not the
expected values. That listing showed one thing about behavior: no `tick` step has a `send` field, so no script
expects a message to be sent on a timer. It agrees with guess 8, which I had reached from §8.4.

1. §5.3 Order of what one hello triggers. Not stated. Guess: plain hello (answer), then roll call, or the reveals of the freeze.
2. §5.3 "marks every held participant as unanswered" when calling again: the newcomer that triggered the call is included, so it has to answer too.
3. §5.3 "After the freeze ... an *acceptable* hello from a key outside the set MUST cause ABORT". A hello with a valid MAC and a low-order point: rule 5 applies only "if membership is not frozen", §5.4 says ignore. Guess: ignore.
4. §6.5/§5.3 A gap before the freeze: "the receiver sends a roll call". Does this *open* a roll call (10 s, unanswered are dropped)? Guess: yes if none is open; else just send it.
5. §8.3 Rejoining before the freeze: does the roll call restart the 10 seconds and clear the answers already received? Guess: yes, because §5.3 says "on joining the channel ... this opens a roll call".
6. §6.5 "at most once every 5 seconds": per sender or per session? Guess: per session. It is triggered only by arrivals, not by a timer.
7. §6.5 When is a gap closed? Guess: when everything below the highest counter seen has arrived.
8. §8.2 `timeout` and `counter_gap` have code numbers in §6.9, but the text says the session "ends *incomplete*". Is an ABORT sent? Guess: no (§8.4: *aborted* is the outcome of a session with an ABORT).
9. §8.4 Declining the terms of a setup: *aborted* (an ABORT is sent) or *declined* ("this signer's user said no")? Guess: aborted / user_declined.
10. §6.9 Declining or refusing a request ends that signer, and §8.2 erases it at once. So the PSBT_COMBINE "to every signer, answered or not" reaches nobody there.
11. §8.2 ABORT in the afterglow of a *signing* session. "it accepts an ABORT (§6.6)" cites the setup rule. Guess: changes the outcome only of *wallet agreed*.
12. §6.7 PSBT_RESPONSE with a wrong `re`: not in the requester's list of checks. Guess: a failed response (ERROR). PSBT_COMBINE with a wrong `re`: ABORT.
13. §6.7 A signer that sends both ERROR and PSBT_RESPONSE: undefined. Guess: the first answer counts.
14. §6.7 PSBT_COMBINE that reaches a signer whose user has not answered: "answered or not" says it is sent, nothing says what the signer does. Guess: check it, take its outcome, stop asking the user.
15. §6.8 "at most one of each type": a second one that arrives while the first is held is an identity conflict at once (§6.1).
16. §6.2/§6.1 Does the one-message rule or the round rule apply to reserved and private types? Guess: round rule for reserved types; neither for private types; the one-message rule for neither, because they are not "accepted".
17. §6.8 "Who opens": whether role checks run on a message that arrives before the user confirms. Guess: held, judged at *matches*.
18. §6.8 A sender whose first envelope is not SAS_REVEAL or ABORT ("always first"): no consequence stated. Guess: hold it.
19. §6.3 vs §6.6 `decode_failure` or `validation_failure` for a note that is too long or has control characters. The rule is in §6.3, so decode_failure. For a field out of its table range: validation_failure.
20. §6.6 A bad KEY_CONTRIBUTION that arrives before this user accepted the terms: judged at once or when the user accepts? Guess: at once.
21. §6.6 The user's own key equals one already received: is the KEY_CONTRIBUTION sent before the ABORT? Guess: only the ABORT.
22. §6.7(c) What makes a derivation field one "for a key of this wallet"? Guess: the fingerprint and origin path of a wallet key, whatever follows. A field with only the same fingerprint is not one (another wallet on the same device).
23. §6.7(c) Witness/redeem script on an output: checked in (b) for inputs, not mentioned for outputs. Guess: must be right if present.
24. §6.7(f) "verifies": strict DER? low S? A high-S signature is valid by consensus and not relayed. Guess: both required.
25. §6.7 "As BIP-174 requires, a finalized input keeps its UTXO fields and its final script fields and drops the rest." As I remember BIP-174, it keeps the UTXO *and unknown fields*. Followed the text.
26. §6.7 PSBT_COMBINE without `txid` and with no new signature passes the listed checks although an honest requester sends nothing then. Followed the list.
27. §6.7 With `txid`, the listed checks say nothing about the other fields of a finalized input. Followed the list.
28. §6.6a Import: must depth and child number agree with the path, as for contributions? Not said. Guess: no check.
29. §6.6a Import pair: must receive come first? Guess: either order.
30. README: spelling of the outcomes, and which outcomes carry `code` and `by`, is not fully given (`signature_may_have_been_sent` "for a signer who accepted a request" could mean "passed its checks" or "approved"). Guess: underscores; present once the checks passed.

## 2. First run, before any code was changed

- code.json: 29 passed, 0 failed (0.1 s)
- hello.json: 16 passed, 0 failed (0.0 s)
- pair.json: 13 passed, 0 failed (0.0 s)
- envelope.json: 54 passed, 0 failed (0.0 s)
- sas.json: 28 passed, 0 failed (0.0 s)
- assembly.json: 59 passed, 0 failed (0.1 s)
- sessions.json: 18 passed, 2 failed (1.5 s)
- refusals.json: 37 passed, 17 failed (8.4 s)

The 19 failures:

- 18 differ only in which labels the outcome object carries. *Declined* came with `code` and `by`, *refused* and *incomplete* came
  with `by`; the scripts do not have them (sign-one-declines / Bob, sign-requester-vanishes / Bob, request-declined, and the 15
  request-* refusals). Every byte sent and every outcome name was right.
- 1 differs in behavior: `counter-gap`, step 4: a roll call was sent, the script expects nothing.

## 3. Classification

**(a) My own bugs against clear text: none found by the vectors.**

**(b) The text is silent and the vector settles it: 18 failures, one cause.**
Which labels an outcome carries. §8.4 names only the outcomes, and vectors/README.md says "`by` is `self` or `peer`. `code` is the
name of the error or abort" without saying when each appears. The scripts show: `by` only on *aborted*; `code` on *aborted*, *refused*, and
an *incomplete* that a timer caused; neither on *declined*, nor on an *incomplete* because no signature came. Changed `session.js` to match.

**(c) The vector says something different from the text: 1 failure, `counter-gap` in refusals.json.**
- Text, §6.5: "On an authentic envelope that skips a counter, the receiver sends a roll call, which asks for a resend (§5.3), at most once
  every 5 seconds, and waits."
- The case's own `purpose`: "The receiver repeats its hello to ask for a resend, and gives up after 60 seconds."
- The script: joined (roll call at 0 s), ..., an envelope two ahead at 0 s, **nothing sent**, tick 61, *incomplete* / counter_gap.
So the receiver never asks for the resend: not at the gap, and not in the 61 seconds after it. The model behind the vector seems to count
the roll call of the join, sent 0 seconds earlier and before the gap existed, against the 5 seconds.
The text can be stretched to that reading, but then a gap in the first 5 seconds after any roll call is never repaired unless another
envelope happens to arrive. My code follows the text by default (`gapLimit: 'gap calls'`). The harness passes `gapLimit: 'all calls'`
so that the file passes; without that option this one case fails. Suggested repair: the limit counts gap calls only, the call is
repeated every 5 seconds while the gap is open (a call or its answer can be lost too), and the vector shows the roll call.

## 4. Final run

All pass: code 29, hello 16, pair 13, envelope 54, sas 28, assembly 59, sessions 20, refusals 54 (the last with the option described in (c)).

What the vectors settled of the guesses in section 1: 1, 2, 8, 9, 10, 12, 15 and 17 as guessed, 30 against the guess, 6 against the guess (c).
**No vector decides:** 3, 4, 5, 7, 11, 13, 14, 16 (round and one-message rule), 18 to 29. Two implementations can pass everything and differ on all of them.
Those that change what the other side sees, or whether a wallet or a transaction is accepted, are the ones to fix in the text first:
4 and 5 (does this roll call open the 10 seconds?), 11 (ABORT after *finalized*), 14 (COMBINE before the user answered), 19 (code 3 or 4),
22 and 23 (which outputs count as change), 24 (low S), 25 and 27 (unknown fields of a finalized input), 28 (depth on import).

Smaller points in the text:
- §5.3 step 2 comes before the MAC, so anyone on the path can make the program say "someone in the session runs an incompatible version".
  The message should say that it is unverified, or be limited.
- §5.3 "On joining ... sends a roll call" and "Calling again ... the number of others held" do not say what a participant that ends silently before
  its freeze leaves behind: the others keep waiting for up to 24 hours on a dead code.
- §6.7 on idle timeout a requester that already holds valid signatures ends *incomplete* and erases them (§8.2). Combining them, or asking, would be better.
- §6.9 lists `timeout` and `counter_gap` without saying that they are never sent; `version_mismatch` says so.
- §6.4 step 4 and §6.5: neither says that a skipped envelope does not reset the idle timer.

## 5. Problems that no vector covers

`node demos.js` runs 1 to 7. `node fuzz.js` shows 3 and 8.

1. **A requester can give each signer a different transaction (§6.7, §4.1).** A sends PSBT_REQUEST(tx1) to B and PSBT_REQUEST(tx2) to C. Both pass
   checks (a) to (f), both users approve "150,000 to X", both answer, and A sends each a finalized PSBT_COMBINE with its own txid. In a 2-of-3
   where A holds a key, two transactions that spend different coins are now valid, and B and C both believe they took part in one payment.
   Setup has DESCRIPTOR_CONFIRM against exactly this; signing has nothing, although §6.7 says the session "asks everyone present to sign one
   transaction". Repair: signers exchange a hash of the request before anyone approves, or the screen tells the group to compare the txid by voice.
2. **An initiator that reloads leaves a session that nobody can open (§6.8, §8.2, §8.3).** The initiator is "the participant whose client generated the
   code". A generates the code, waits, and the page reloads. State is volatile, so A types the code and is now a joiner. All freeze, compare and
   confirm; nobody may send SESSION_INIT; 30 minutes later all end *incomplete*. §8.3 says "Before the freeze a reload costs nothing".
   Repair: ask "did you start this session?" when a code is typed.
3. **A reload while a roll call is open freezes a ghost (§5.3, §8.3).** n = 3. A joins at 0 s (roll call open until 10 s). C joins at 2 s, reloads,
   and joins as C' at 4 s. "A new hello counts as its sender's answer to a roll call that was already open", so A holds two keys, both
   "answered", and freezes with the same person twice. B arrives at 5 s: A aborts with `unexpected_participant`. B, not a member, hears nothing it can
   act on and waits. "Calling again" is meant to catch this, but does not run while a call is open. The fuzz run finds it at once: with reloads
   that happen before anyone has frozen, 1, 18 and 41 of 100 sessions fail for n = 2, 3 and 5. If a new hello that fills the room *always* opens a new roll
   call (which everyone has to answer again), 0, 1 and 9 fail; the traces I read of those were freezes while the reloading person was
   away, or a goodbye crossing on the wire, which this rule cannot see. Cost: one more round trip.
4. **`unexpected_participant` does not mean what §5.3 says, and a relay without the code can cause it.** A reloads once while alone. The relay keeps the
   first hello. After the freeze, or in the middle of a signing, it sends that hello: valid MAC, key outside the set, so everyone MUST ABORT, and
   users are told that someone else holds the code. A late, honest copy of an old hello does the same. The sentence "A valid MAC from an
   unexpected key means that someone else holds the code" is false. §5.3 discusses replay only before the freeze.
   Repair: ignore keys that were seen and dropped before the freeze; reword the warning.
5. **One ERROR for each recipient (§6.1, §6.9).** A's client, of a later version, sends type 20. B MUST answer ERROR(`unsupported_type`). A sends a request that
   fails B's checks: B MUST send ERROR(`validation_failure`) and MUST NOT send a second ERROR. The same happens to a requester that has to reject a response.
   The requester waits 30 minutes for an answer that cannot come. Repair: do not answer unknown types, or put `re` into the identity of an ERROR.
6. **The size limit (§7.1) and growing messages (§6.7).** A request of 262,111 bytes is legal. B's response is 262,306 bytes, over 262,144, so the requester's client
   ignores it. B has recorded a released signature; both wait until the timeout. Nothing tells a sender to check, and a PSBT_COMBINE
   without `txid` grows with every signer. Repair: a lower limit for the request's PSBT that leaves room for all signatures.
7. **A signer who has nothing to add has no answer (§6.7).** PSBTs are carried from session to session, so B can meet a request that already holds B's signature.
   The response needs a new signature on *every* input, `validation_failure` is wrong because the checks pass, and *declined* says the user said no.
   The same holds for someone who is present and whose key is not at hand. Repair: a code "nothing to add".
8. **The last message of a participant that ends without success is never repeated (§8.2, §8.3).** B declines while its connection is down (or it drops just after).
   B's outcome is *declined*, so its state is erased "at once", and with it the ERROR. No one can ask for it again. C has signed; the requester waits for B, and
   both end *incomplete* after 30 minutes, C with a signature out. The same goes for every ABORT. Fuzz: 5 of 100 (n = 3) and 7 of 100 (n = 5) sessions
   with declines and dropped connections. Repair: keep the cached envelopes for the two minutes after *any* outcome.
9. **"One try per session and per stolen code" (§6.8) rests on a rule that no client can enforce.** §5.1 forbids reusing a code, but §8.2 has every trace of it erased,
   so a client cannot know. An attacker who holds the code interposes, sees that the strings will differ, and withholds its reveals (the text describes this).
   Users see a stall, reload, and type the same code: a second try, with no new theft. Each try is still 2^-39.6, so this is not a break, but the argument and Q1
   should count the tries, and a client that stalls after the freeze could at least refuse the same code while it stays open.
10. **Relay limits against client rules (§7.1, §8.2, §8.3).** (i) A relay closes a channel after 30 minutes without a message once two were present; clients may wait 24 hours,
    and the calls once a minute that would keep it open are only a SHOULD. In the vector `wait-reload` two clients sit silent for an hour, which this relay would have
    ended. (ii) At most 15 connections: with n = 15, a member whose old connection the relay has not yet noticed to be dead gets `full` when it rejoins, and MUST
    give up on that connection. The text does not say to try again. Repair: make the periodic call a MUST or state who reconnects; allow a few connections more than 15.

## 6. Fuzz run

`node fuzz.js` (100 seeds in each cell, 4,200 sessions, about 30 s): several of these clients over a simulated relay in virtual time, delays from 0.02 to about 6 s,
order kept only for each sender and receiver. PBKDF2 runs once for each n.

| Scenario | n = 2, 3, 5 as expected (of 100) |
|---|---|
| clean, setup and signing, with and without the call once a minute | 100, 100, 100 |
| signers decline at random | 100, 100, 100 |
| up to two dropped connections for each person, setup and signing, with and without the call once a minute | 100, 100, 100 |
| declines and dropped connections (signing) | 100, 95, 93: problem 8. Seeds n=3: 4 11 40 79 81; n=5: 1 17 35 44 70 77 90 |
| reloads before anyone has frozen | 99, 82, 59: problem 3. First seeds n=2: 8; n=3: 20 28 30 31; n=5: 2 3 7 8 |
| the same, with the repair proposed in problem 3 | 100, 99, 91. Seeds n=3: 90; n=5: 7 28 31 43 46 60 71 73 84 |

One run is replayed with, for example, `node fuzz.js trace reloads setup 3 20`. No run threw, and no run ended with two different wallets, two different
transactions, or two different strings called equal. Failed runs end *aborted*, *incomplete*, or still waiting.

These clients share one author and one reading of the text, so the fuzz run tests the protocol's rules, not agreement between implementations.
