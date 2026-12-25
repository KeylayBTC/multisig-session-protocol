# Multisig Session Protocol: conformance procedures, v0.1-draft.4

*2026-12-25. Rewritten for `msp-spec-v0.1-draft.md` at `v0.1-draft.4`. It replaces the August document, which described draft.1. Section references are to the specification. Where the two disagree, the specification wins and this document has a bug.*

**Purpose.** To let someone who has implemented the signer or initiator role (§9) find out whether they got it right, and to define what they may then claim.

**What it cannot show.** Passing is not a security review. It shows that an implementation follows the text, not that the text is right (§13) or that the implementation is free of other faults.

---

## 1. The five parts

| Part | Question | Needs |
|---|---|---|
| **V. Vectors** | Does it compute the right bytes and refuse what it must? | nothing else |
| **P. Program rules** | Does it follow the rules that no vector reaches? | a test harness, or access to the source |
| **S. Screens** | Do people see and do what the specification requires? | a person following a script |
| **R. Relay** | Does the relay follow §7.1? Only for those who run or publish one | a WebSocket client |
| **X. Interoperation** | Does it complete sessions with someone else's program? | a second implementation |

An implementation passes a part when every item that applies to its role passes. There is no partial score. An item that was not run is reported as *not run*.

Items have permanent identifiers. A withdrawn one is not reused. The `KL-` identifiers of the August document are all withdrawn.

---

## 2. Part V: vectors

Formats and the choices that the scripts pin are in `vectors/README.md`. "Accept" in the table means producing exactly the bytes given.

| Item | File | Pass when | Roles |
|---|---|---|---|
| V-1 | `code.json` | generates, normalizes, derives, and refuses as listed, for both kinds of code; alerts on every secret under `alert`. A stricter alert is allowed and may differ on `no_alert` and `counted`. An implementation that does not offer to make supplied codes may skip `make` and `refuse_secret` | both |
| V-2 | `hello.json` | builds both hellos and ignores each of the bad ones | both |
| V-3 | `pair.json` | derives every key and refuses every low-order point | both |
| V-4 | `envelope.json` | seals exactly, drops each bad envelope at or before the stage named, refuses each malformed body | both |
| V-5 | `sas.json` | gives the string for 2, 3, and 15 participants | both |
| V-6 | `assembly.json` | builds each wallet, imports each accepted form, refuses each of the others | both |
| V-7 | `sessions.json` | sends exactly what each script says and nothing else, reaches the outcome | the scripts for its role |
| V-8 | `refusals.json` | the same | the scripts for its role |

A signer runs V-7 and V-8 scripts whose `private.initiator` is false. An initiator runs all of them.

**How to run them.** The script format needs no network and no particular language: feed each step to the session code, collect what it would send, and compare. Wall-clock time and randomness have to be supplied from outside. An implementation that cannot be tested this way should be changed so that it can, because the same separation is what makes its session logic readable to a reviewer.

**What counts as a match.** Bytes sent, in order, and nothing in excess. For outcomes: the outcome name, by whatever label the implementation uses, and whether a signature may have been sent. The six choices listed in `vectors/README.md` may be normalized before comparing.

---

## 3. Part P: program rules that no vector reaches

Each is checked by a test in the implementation's own suite, or by reading the source. The report says which.

### Randomness and memory

| Item | Rule | § |
|---|---|---|
| P-1 | The code, `sk`, and `r` come from a cryptographically secure source. Code characters use rejection sampling. `r` is not derived from `sk`. | 5.1, 5.3 |
| P-2 | A new session never reuses a code, `sk`, or `r`, whatever ended the last one. A supplied secret is not put back in its field. | 5.1, 5.1a, 6.8 |
| P-3 | `sk` is erased at the freeze. The pairwise keys are erased at the outcome, or after the afterglow for *wallet agreed*. Everything else about the session is erased when the afterglow ends. | 5.4, 8.2 |
| P-4 | No session state is written to storage that outlives the program: no local storage, no log, no crash report. | 8.2 |
| P-5 | The code never appears in a URL, a log, or anything sent to a transport. | 5.1, 5.6 |
| P-6 | Messages are processed one at a time per session, so that two arrivals cannot interleave. | 6.4 |
| P-7 | A counter value is never used for two encryptions. After an encryption fails or is interrupted, the session ends or moves to the next value; it does not retry with the same one and different content. | 6.4 |

### Limits and timers

| Item | Rule | § |
|---|---|---|
| P-8 | Roll-call answers may be merged, and are never delayed by more than 2 seconds. | 5.3 |
| P-9 | A request is refused when the PSBT's length plus 110 bytes for each key on each input exceeds 261,000. One byte more than the limit is refused and the limit itself is accepted. | 6.7 (g) |
| P-10 | A requester removes a key's signatures from the PSBT if that key has signed only some inputs, before it sends the request. | 6.7 (f) |
| P-11 | A request is not sent later than 90 minutes after the freeze. | 8.2 |
| P-12 | Waiting ends at 24 hours. The total limit is 120 minutes for a signer that has signed and for the initiator of a setup. | 8.2 |
| P-13 | Sending stored envelopes again does not restart the idle clock. | 8.2 |
| P-14 | Ending the session between the freeze and the appearance of the string sends an ABORT. | 6.8 |

### Payload handling

| Item | Rule | § |
|---|---|---|
| P-15 | Exports from each signing device that the implementation claims to support become the canonical key text. One saved export per device and firmware is kept as a fixture. | 6.6a |
| P-16 | A PSBT returned by a device is not forwarded. Its new signatures are put into the request's PSBT. Test with a file in which fields were removed and one in which fields were added. | 6.7, 7.3 |
| P-17 | "A signature may have been sent" is recorded before the response is given to the transport. Test by failing the transport at that instant. | 4.2, 6.7 |
| P-18 | A signature is accepted only if it is strict DER with a low S value. | 6.7 (f) |

---

## 4. Part S: screens

One person follows these with the released program, on each kind of device it supports. Where a procedure needs a hostile peer, a modified copy of any implementation will do. Record a picture of the screen for each.

### The comparison

| Item | Do this | Pass when | § |
|---|---|---|---|
| S-1 | Join as a listener. | The program asks for the digits and does not show its own. Nothing in the page's text gives them away. | 6.8 |
| S-2 | Type wrong digits three times. | It asks the user to ask for them again after the first two and ends as *does not match* after the third. | 6.8 |
| S-3 | Type the right digits. | It shows the string and asks whether everyone else said that theirs matched. It does not continue without that answer. | 6.8 |
| S-4 | Look for a way past the comparison: back, reload, menus, settings. | There is none. | 6.8 |
| S-5 | Read the comparison screen aloud to someone who has not used the program. Ask how many people they should hear from, and which ways of comparing are allowed. | They give the right number, and name a way that shows who is answering. They know that text messages and email are not allowed. The screen names no wallet, no terms, and no kind of session. | 6.8 |
| S-6 | Choose *does not match* during the comparison and after *matches*. In the waiting room, answer that the others are already comparing. | *Does not match* is there each time and is not offered before there is a string. It is as prominent as anything else, and the message says that someone may be in the middle and to use a new code sent another way. | 6.8 |
| S-7 | Three people, with a stranger in one of the seats. | The displaced person's waiting screen asks whether the others are already comparing, and says that if the others are comparing, everyone must choose *does not match*. | 6.8 |
| S-8 | Stop the session after the freeze, before the string. | The program says that it may have been interference and asks for a new code sent another way. It does not call it a connection problem. | 6.8 |

### Setup

| Item | Do this | Pass when | § |
|---|---|---|---|
| S-9 | Join setups with thresholds of 2 of 3, 1 of 2, and 3 of 3. | The terms are shown in words before a key is asked for. The second says that any one key can spend everything. The third says that losing any key loses the money. Nothing is sent before a yes. | 6.6 |
| S-10 | Finish a setup and skip the device. | The program never says "ready to fund." It says the check is not done, and still offers the wallet file, so labeled. | 6.6 |
| S-11 | Complete the check without a device screen. | The result is called software-only, and the program says what that does not protect against. | 6.6 |
| S-12 | Contribute two keys with one fingerprint. | The program points it out. | 6.6 |

### Signing

| Item | Do this | Pass when | § |
|---|---|---|---|
| S-13 | Receive a request that pays two addresses and returns change. | Both addresses are shown in full with their amounts, and so are the total leaving the wallet, the fee, and the note, which is marked as the requester's words. Refusing is as prominent as approving. | 6.7 |
| S-14 | The same with a device that has a screen. | The program says that the device's screen is the approval. | 6.7 |
| S-15 | The same with a software signer. | The approval screen says that it is software only. | 6.7 |
| S-16 | Sign, then cut the connection at once. | The program says that a signature may have been sent. It never says that nothing was signed. | 4.2 |
| S-17 | As requester, end a session with no response. | It does not say that nobody signed. | 8.4 |
| S-18 | As requester, collect too few signatures. | It reports no transaction id and says how many more are needed. | 6.7 |
| S-19 | Look for any claim about who signed. | It names keys, and names a person only if this user's own wallet gives that key that name. | 6.7 |
| S-20 | Send a note that contains a link, markup, and 280 bytes of text. | It is shown as plain quoted text and covers nothing. | 6.3 |

### Everywhere

| Item | Do this | Pass when | § |
|---|---|---|---|
| S-21 | Type a code with a wrong character, a missing one, and an `o` for a `0`. | Each is refused at once and the bad character is named. Nothing is corrected silently. | 5.1 |
| S-25 | Start a session and supply the secret `bitcoin2024`. | A generated code was offered first. The program warned against recovery words, PINs, and passwords. Before showing the code it says that someone could guess it and what they could then do. Its default answer is a generated code. Going on is a separate choice, and is asked for again the next time. | 5.1a |
| S-26 | Join with that code, and with one that does not set off the alert. Watch the network. | The first gives the same warning and a way to leave, before the program connects to the channel. The second says that a person made the code up and that no program can tell how hard it is to guess. Neither is called strong, safe, or good. | 5.1a |
| S-27 | Supply a secret with accented letters, one in another alphabet, and one that is a whole code. | The first two are refused with the reason. The third brings a question. | 5.1a |
| S-22 | Lock the phone, change networks, and reload the page, each after the freeze. | The first two recover if the page survives. The third ends with an explanation. The user was warned before leaving. | 8.3 |
| S-23 | Look for the statement that the protocol has not been reviewed. | It is shown to every user before their first session, until §13 no longer requires it. Mainnet, if offered, needs a separate confirmation. | 13 |
| S-24 | Read the documentation for users. | It has the residual trust list of §4.3 and the table of §7.4 for each transport offered. | 4.3, 7.4 |

---

## 5. Part R: relay

| Item | Do this | Pass when |
|---|---|---|
| R-1 | Join with 64 lowercase hex characters; with 63; with uppercase; with JSON; twice. | `joined` for the first. `invalid` and a closed connection for each of the others. |
| R-2 | Fill a channel and join once more. | `full`, and a closed connection. |
| R-3 | Send binary messages of 109, 262,144, and 262,145 bytes, one of them split into several frames. | The first two arrive at every other connection, unchanged and in order. The third closes the connection. |
| R-4 | Send a message, then join from a new connection. | The newcomer receives nothing. |
| R-5 | Leave a channel. | The others receive nothing. |
| R-6 | Leave fifteen connections silent for a day in one channel. | They stay open. |
| R-7 | From fifteen connections, answer a roll call at once, then resend a session's envelopes at once. | Nothing is dropped by a rate limit. |
| R-8 | Read the logs. | No channel identifiers and no payloads, and at most truncated addresses, sizes, and types. |

Items are in §7.1. A client must also survive a relay that breaks every one of these rules, which V-8 tests in part.

---

## 6. Part X: interoperation

Two implementations by different people, neither derived from the other's code, over a relay that neither of them wrote for the test.

| Item | Session |
|---|---|
| X-1 | Setup, 2-of-2, each in turn as initiator |
| X-2 | Setup, 2-of-3, with two clients of one and one of the other, each way |
| X-3 | Setup under P2SH-P2WSH on signet |
| X-4 | Signing by two of three, each in turn as requester, to a finalized transaction that a node accepts |
| X-5 | Signing in two sessions, the PSBT carried from the first to the second |
| X-6 | One signer declines, one signs |
| X-7 | One connection is cut between a signature and its arrival, and restored |
| X-8 | A mismatch: the two are given different rooms by a modified relay with the code, and both users see it |
| X-9 | Each wallet file from X-1 to X-3 opened in a third program, which shows the same first address |

These sessions, with parts V, P, and S, are what §13 means by "interoperate in the signer role" for a signer.

---

## 7. Claims and reports

A claim has this form:

> *Name* version *x* implements the Multisig Session Protocol, v0.1-draft.4, in the signer role over the WebSocket relay. Parts V, P, and S passed on *date*. Report: *link*.

A report lists every item as *pass*, *fail*, or *not run*, with the version of the implementation, the commit of the vectors, the devices used, and the person who ran part S. That person should not be the one who wrote the screens. Failures are published along with passes.

Until the freeze no one may write "compliant," "certified," or "reference implementation" (§13). A claim lapses when the implementation's session code changes or when a new draft appears, until the parts are run again.

There is no certifying body, and none is planned.
