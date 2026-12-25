# Findings, round 4: updating the client to the fourth text of MSP v0.1-draft.3

Sources: `spec.md`, `spec-changes-round4.diff`, `vectors/README.md`, `vectors/v1/*.json`, and this directory. Nothing outside
the isolated working directory was opened. The unchanged code had been run against the new vectors before the update, so the
three failures were known. The diff answers all eight problems in section 5 of `FINDINGS-round3.md`.

## 1. Vectors and checks

`node run-vectors.js`:

| File | Before: passed, failed | After: passed, failed |
|---|---|---|
| code.json | 29, 0 | 29, 0 |
| hello.json | 16, 0 | 16, 0 |
| pair.json | 13, 0 | 13, 0 |
| envelope.json | 54, 0 | 54, 0 |
| sas.json | 28, 0 | 28, 0 |
| assembly.json | 59, 0 | 59, 0 |
| sessions.json | 23, 0 | 23, 0 |
| refusals.json | 72, 3 | 75, 0 |
| All | 294, 3 | 297, 0 |

The three failures were `idle-restarts-when-sending`, `requester-stops-first`, and `combine-part-of-a-key`. In each the client
followed the older text. No vector was found to contradict the text. One slip in `vectors/README.md`: it says that
`refusals.json` has 76 scripts, and the file has 75.

`node checks.js`: 112 passed before, 136 passed after, 0 failed. The 24 new ones cover the rules below.

## 2. What changed in the code

- §8.2: sending a new envelope restarts the idle clock. A resend or a hello does not.
- §8.2: a requester's total limit is 115 minutes. Everyone else, the initiator of a setup included, has 120.
- §6.7: PSBT_COMBINE without `txid` is refused if a key signed some inputs and not others.
- §6.8: *does not match* can now also be chosen after *matches*, until there is an outcome.
- `fuzz.js`: people who have chosen *matches* take it back if someone speaks up late.

Already as the text now says, so unchanged: a reserved type ahead of a gap waits; the exact fields of a finalized input;
*does not match* in the waiting room, silent; the wording for code 8.

## 3. Undoing one rule at a time

Each line is one change to the code, after which the vectors and `checks.js` were run again.

| Rule undone | Vector that fails |
|---|---|
| §6.2: a reserved type ahead of a gap waits | `reserved-type-ahead-of-gap` |
| §6.2: judged before the rule on order | `reserved-type-before-reveal` |
| §6.2: judged before the body is decoded | **none** |
| §6.2: judged before the round rule | **none** |
| §6.7: no final scriptSig under P2WSH, not even an empty one (signer) | `combine-empty-final-script-sig` |
| §6.7: the same (requester) | `requester-stops-first` and six others |
| §6.7: a final scriptSig is required under P2SH-P2WSH (signer) | **none** |
| §6.7: the same (requester) | **none** |
| §6.7: no part of a key in PSBT_COMBINE without `txid` | `combine-part-of-a-key` |
| §6.8: *does not match* while waiting | `does-not-match-while-waiting` |
| §6.8: nothing is sent then | `does-not-match-while-waiting` |
| §6.8: *does not match* between the freeze and the string | **none** |
| §6.8: *does not match* after *matches* | **none** |
| §8.2: sending restarts the idle clock | `idle-restarts-when-sending` |
| §8.2: a resend does not | **none** |
| §8.2: 115 minutes for a requester | `requester-stops-first` |
| §8.2: still 120 for a signer | **none** (a vector does notice if a signer has no limit at all) |
| §8.2: still 120 for the initiator of a setup | **none** |

`checks.js` fails for every line marked **none**. No vector signs from a P2SH-P2WSH wallet, which explains two of them. The
other changes in the diff (§4.1, how to count voices, the meaning of code 8, §12) are wording that these scripts cannot test.

## 4. Fuzz run

`node fuzz.js`: 6,600 sessions, 100 seeds in each cell, three processes, about 31 s. Every count is the same as in the
table of `FINDINGS-round3.md`, and so is every ending listed. Cases where two honest people confirmed different strings or
member sets, or had different wallets or transactions: none. This says little about round 4, because the simulated sessions
are too short to reach the 30, 115, and 120 minute limits. The vectors and `checks.js` test those.

## 5. Where the changed sentences still leave a problem

By how much it matters. None of them lets anyone take money.

1. **§8.2. Between 115 and 120 minutes a signer can approve for a requester that has gone** (`demos.js`, F3). "120 minutes;
   115 for a requester, so that its result still reaches signers who are waiting for it". A requester that holds no signature
   at 115 minutes ends *incomplete* and, by §6.7, "sends nothing". A signer whose user is still reading is not told, can
   approve for five more minutes, and then has a record that a signature may have been sent, to nobody. Before this round
   both stopped together. The idle limit has the same gap, as long as the delay on the wire: the signer's 30 minutes start
   when the request arrives, the requester's when it is sent. Proposed: a signer that has not answered stops asking at 115
   minutes after the freeze, and at 29 minutes idle.
2. **§6.7 against §8.4. PSBT_COMBINE without `txid` that adds nothing** (`demos.js`, F1). "every input holds what the request
   held plus only valid signatures by the wallet's keys, and a key that signed one input signed them all" is true of the
   request itself. The signer then ends *signatures collected*, which §8.4 defines as "at least one new signature; more are
   needed". It is equally true of a PSBT with `m` signatures on every input, where nothing more is needed. I accept both.
   Proposed: add "at least one new signature on every input, and fewer than `m` on some input".
3. **§6.8 against §6.7. *Does not match* at a requester that holds a signature** (`demos.js`, F2). It "MUST be available from
   the moment of joining until this participant has an outcome", and it is an ABORT. §6.7 says of the requester: "It MUST NOT
   discard a signature that someone has released." I abort and drop the signature, because a stranger may be in the session.
   The §6.7 sentence stands in a paragraph about timers, so it may mean only those. Proposed: say so there.
4. **§8.2. When an initiator becomes "a requester".** Before the request is sent, nobody but the user knows the kind of
   session. I use 120 minutes until PSBT_REQUEST is sent and 115 after it, and refuse to send one after 115 minutes. A program
   that applies 115 from the start, or that sends a request at 117 minutes and stops at once, also fits the sentence.
5. **§6.8, §4.1. What shows that a seat was taken.** "it shows in the program of the person left out, which is still waiting",
   and §4.1: "anyone whose seat was taken is left waiting". This is so only if the attacker leaves that person alone. It can
   also fill their room with keys of its own. Their program then shows a string, and what gives the attack away is that the
   string differs. The fuzz run has both cases, and the rules catch both. Proposed: "is left waiting or has a different
   string".
6. **§6.8 against itself and §8.1. The silent ending.** "Before the freeze it ends the session locally as *aborted*, with
   nothing sent", but further down, without that exception: "everyone chooses *does not match*. The program MUST send ABORT
   (`sas_mismatch`)". The table in §8.1 still lists the user's choice under COMPARING only. I follow the first sentence.
7. **§6.8. A friend who speaks up after the outcome.** The choice ends when "this participant has an outcome". In a setup
   *wallet agreed* comes by itself, perhaps seconds after *matches*. For two more minutes the program accepts an ABORT from
   others (§6.6), but its own user can no longer cause one. Proposed: keep the choice through the afterglow of *wallet agreed*.
