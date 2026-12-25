# signer: a test client for the MSP specification, written from its text

License: MIT (code). Copyright the authors of this directory.

This is a client for the Multisig Session Protocol, MSP v0.1-draft.3, in Node.js with built-in modules only. It exists to
test whether the written specification, `../../spec/msp-spec-v0.1-draft.md`, is enough on its own. It does sessions,
membership, the string, envelopes, setup with descriptor assembly, and signing with the checks of §6.7, as a state machine
with no input or output of its own. It plays both the signer and the initiator.

**It is test code. Do not use it for real money.** Test keys and wallets in this directory are for tests. Never fund them.

**How it was made.** An AI system (Claude) wrote it in five rounds from the text of the specification
(`../../spec/msp-spec-v0.1-draft.md`), `../../vectors/README.md`, and the vectors in `../../vectors/v1/`, without sight of
the reference model or its tools. It worked in an isolated directory with copies of these, lists of what changed between
rounds, and this client. There the specification was called `spec.md`, which is the name the findings files use.

| Round | What was done | Vectors on the first run | Notes |
|---|---|---|---|
| 1 | wrote the client from the first text of draft.3 | 254 passed, 19 failed | `FINDINGS-round1.md`, with the cause of each failure |
| 2 | updated it to the revised text | all 282 passed | `FINDINGS-round2.md` |
| 3 | updated it to the text as changed after round 2 | 286 passed, 3 failed before the update; all 289 passed after it | `FINDINGS-round3.md` |
| 4 | updated it to the text as changed after round 3 | 294 passed, 3 failed before the update; all 297 passed after it | `FINDINGS-round4.md` |
| 5 | updated it to the final text of draft.3 | 302 passed, 5 failed before the update; all 307 passed after it | `FINDINGS-round5.md` |

Round 1 and round 2 wrote down the guesses that the text forced before the vectors were run. From round 3 on the vectors were
run first, on the unchanged code, so the failures were known when the code was updated. Each findings file describes the text
and the code of its own round. Later rounds closed most of the problems that earlier ones
list. The four points at the end of `FINDINGS-round5.md` were then settled in the text (§8.1, §8.2) without a sixth round. One of them
is a new limit, no request later than 90 minutes after the freeze, where this client still uses its own reading of 110.

**Running it** (tested with Node.js 22; nothing to install):

```
node run-vectors.js [directory]            # every vector file; exit code 1 on any failure; about 15 s
node checks.js                             # targeted checks that the vectors do not reach, such as the request size
node fuzz.js --quick                       # whole sessions over a simulated relay, honest and attacked; about 10 s
node fuzz.js                               # the same with 100 runs in each cell; about 40 s
node fuzz.js table reloads 100 1           # one scenario: runs in each cell, first seed
node fuzz.js trace reloads setup 5 46      # one run, message by message
node demos.js                              # problems from the findings files, replayed: closed ones and open ones
```

Without a directory, `run-vectors.js` looks for the vectors in `../../vectors/v1`, seen from this directory, and then in
`../vectors/v1`. The fuzz run uses three worker processes.

**What it does not prove.**

- It does not count as an outside independent implementation. The same kind of author wrote the vectors and this client, so
  agreement between them is weaker evidence than agreement with a program by someone who has seen neither.
- No human implementer was involved, and nobody outside has checked this code.
- It has no constant-time guarantees beyond Node's `timingSafeEqual` for MACs, the secp256k1 arithmetic is plain BigInt
  code, and erasure of secrets in a garbage-collected runtime is best effort.
- It has no user interface, so the screens that the text requires (terms, approval, the comparison, the waiting screen, the
  checkpoint) are represented only by events.
- It has no network code. The fuzz run tests the protocol's rules against one reading of the text, with simulated people
  and a simulated relay. It does not test interoperability.
