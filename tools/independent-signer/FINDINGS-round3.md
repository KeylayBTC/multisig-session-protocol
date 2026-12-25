# Findings, round 3: updating the client to the third text of MSP v0.1-draft.3

Sources: `spec.md`, `spec-changes.diff`, `vectors/README.md`, `vectors/v1/*.json`, and this directory. Nothing outside
the isolated working directory was opened. Before I changed the code I had read the diff, the text, and the failures of the first run
below, which name two cases and their purpose lines. So this round is less blind than round 2.

## 1. Vectors

`node run-vectors.js`, before any change to the code and after the update:

| File | Before: passed, failed | After: passed, failed |
|---|---|---|
| code.json | 29, 0 | 29, 0 |
| hello.json | 16, 0 | 16, 0 |
| pair.json | 13, 0 | 13, 0 |
| envelope.json | 54, 0 | 54, 0 |
| sas.json | 28, 0 | 28, 0 |
| assembly.json | 59, 0 | 59, 0 |
| sessions.json | 22, 1 | 23, 0 |
| refusals.json | 65, 2 | 67, 0 |
| All | 286, 3 | 289, 0 |

The three failures were all this client still following the older text. None was an unclear text or a wrong vector, and
no vector was found to contradict the text.

- `sign-requester-vanishes`, Bob: ended on the idle timer after sending a signature. §8.2 now has that signer wait.
- `request-partly-signed`: accepted a request in which a key had signed one input of two. §6.7 (f) now refuses it.
- `combine-carries-extra-field`: ignored an extra field in a finalized input. §6.7 now refuses it.

## 2. What changed in the code

- §5.3: when too many answer the roll call, an event says that it may be a replay and that the others must be told.
- §6.7 (f): a request with part of a key's signatures is refused; the requester removes them before it sends.
- §6.7: a response with part of a key is rejected; the signer's side leaves such a key out of its response.
- §6.7: a finalized input must have exactly the request's UTXO fields and its final script fields.
- §6.8: the waiting screen says what to do if others are comparing; *does not match* can be chosen while waiting.
- §8.2: no idle limit for a signer that has sent a signature; no afterglow for an outcome before the freeze.

Already as the text now says, so unchanged: the low-order key after the freeze, a reserved type before the reveal, the gap
timer at a requester with a signature, "exactly two more steps" in check (c), and the fresh start of the idle clock.

## 3. Targeted checks

`node checks.js`: 112 passed, 0 failed. They cover rules that the vectors do not reach.

**Request size, §6.7 (g).** With `length + 110 x keys x inputs` equal to 260,999 or 261,000 the request passes; at 261,001
it fails. Checked for 2 keys with 1 and 2 inputs, 3 with 2, 5 with 7, 15 with 2, and 15 with 12, always with two people in the
session, so that counting people instead of keys would show. At 261,001 the requester cannot send, and a signer that is sent
such a request ends *refused* (`validation_failure`). At 261,000 with every key signing, the largest envelope was 261,187
bytes, under the transport's 262,144.

I also undid the rules one at a time and reran the vectors. No vector notices any of these, so two programs can differ here
and both pass:

- check (g) removed;
- a response with one whole key and part of another accepted;
- the requester not removing part of a key's signatures;
- check (c) reading "two or more" steps instead of exactly two;
- an afterglow after an outcome before the freeze (nothing is sent in either case);
- the two readings in section 5, items 1 and 2.

## 4. Fuzz run

`node fuzz.js`: 6,600 sessions, 100 seeds in each cell, three processes, about 36 s. `node fuzz.js --quick`: 20 seeds in
each cell, under 10 s here. The people now also follow the new rule in §6.8: if someone's program is still waiting while
others compare, everyone chooses *does not match*.

Sessions of 100 that completed, or in which the attack failed, for n = 2, 3, 5:

| Scenario | Setup | Signing |
|---|---|---|
| clean | 100, 100, 100 | 100, 100, 100 |
| declines | not run | 100, 100, 100 |
| dropped connections | 100, 100, 100 | 100, 100, 100 |
| declines and dropped connections | not run | 100, 100, 100 |
| reloads before anyone has frozen | 100, 99, 92 | 100, 99, 92 |
| mishearing, each entry wrong with probability 0.35 | 98, 90, 84 | 98, 90, 84 |
| attacker with the code: interposes | 100, 100, 100 | 100, 100, 100 |
| attacker interposes and withholds its reveals | 100, 100, 100 | 100, 100, 100 |
| attacker takes an extra seat | 100, 100, 100 | 100, 100, 100 |
| attacker hides one person and gives them a false view | 100, 100, 100 | 100, 100, 100 |
| attacker hides one person and leaves them alone | 100, 100, 100 | 100, 100, 100 |
| old hellos replayed, with reloads (completed) | 76, 65, 41 | 78, 63, 41 |

In the attacker rows, "failed" means that no honest person chose *matches* with an attacker's key in view.

**Cases where two honest people confirmed different strings or member sets, or had different wallets or transactions:
none in 6,600 sessions,** and none in a second run of 6,600 with seeds 101 to 200.

- The numbers are those of round 2. The same seeds were used, and the changes to the text do not touch these paths.
- One ending did change. When one person is hidden and left alone, the others no longer sit in *comparing*: all of them, the
  hidden one included, end *aborted* (`sas_mismatch`) with a warning. The new rule never fired in an honest run. It cannot:
  nobody can compare before every member has frozen and revealed.
- The reload failures are the window that §8.3 describes. Some pages in them wait on alone.
- The mishearing failures are three wrong entries, which the text treats as *does not match*.
- In the replay row, every run that did not complete ended *aborted* (`unexpected_participant`), sometimes with one or two
  people left waiting. A replay stops a session and gains nothing else.

What this does not show: how strong the string is, how a real network or real people behave, or agreement with any other
program. All the clients in a run share one author and one reading of the text.

## 5. Where the text still allows two readings, or leaves a gap

By how much it matters.

1. **§6.2 against §6.4, step 4. A reserved type that is ahead of a gap.** §6.2: "This check comes before every other rule
   about the message." §6.4 step 4: "If `ctr` is more than one above the last value accepted, a message is missing: do not
   act on this one, do not advance, and follow §6.5." One reading aborts at once, the other asks for a resend. I follow the
   numbered steps. Proposed: "This check comes first in step 6 of §6.4, before the body is decoded."
2. **§6.7. An empty final scriptSig under P2WSH.** "A finalized input MUST carry its UTXO fields as the request had them, its
   final script fields, and nothing else." It does not say whether `PSBT_IN_FINAL_SCRIPTSIG` with an empty value is a "final
   script field" of a P2WSH input. I refuse it, and a refusal here is an ABORT after the payment is complete. Proposed: name the
   fields: `PSBT_IN_FINAL_SCRIPTWITNESS`, and `PSBT_IN_FINAL_SCRIPTSIG` for P2SH-P2WSH only.
3. **§8.2. The total limit still leaves a signer without the result** (`demos.js`, T1). A signer that has signed "waits for the
   total limit to learn what became of it", but the requester combines at its own total limit, which is the same 120
   minutes. The PSBT_COMBINE arrives after the signer has stopped. Proposed: the requester finishes at 115 minutes.
4. **§8.2. The idle clock counts only what arrives** (`demos.js`, T2). "30 minutes without an acceptable envelope from anyone."
   Sending PSBT_REQUEST does not restart it. A requester that takes 20 minutes to choose the payment stops 10 minutes after
   it asks, while its signers have 30. A signature then goes to a requester that has erased its keys. Proposed: the clock
   also starts afresh when this participant sends an opening message.
5. **§6.8 against §8.1. Choosing *does not match* while waiting.** "*Does not match* MUST be available at every moment", and
   "everyone chooses *does not match*, and the waiting screen MUST say so". The table in §8.1 gives WAITING no user's choice,
   and no line names the outcome. I end it *aborted* (`sas_mismatch`), silently. Whether it stays available after *matches* is
   also open; here it does not.
6. **§6.8, §4.1. What the voice count shows.** "The count of people is what shows it" is true of an attacker who takes an empty
   seat. When the attacker replaces someone who is on the call, the count is right, and only the new rule about a waiting
   program, or that person's silence, catches it. §4.1 still credits the count alone.
7. **§6.9 against §5.3. The meaning of code 8.** §6.9: "someone else holds the code". §5.3 now says that it may be that or a
   replayed hello. A program that takes its wording from the table tells the user too much.
8. **§6.7. Part of a key in PSBT_COMBINE without `txid`.** "every input holds what the request held plus only valid signatures by
   the wallet's keys" does not repeat that a key signs every input or none. I accept such a PSBT, since the text does not
   refuse it.
