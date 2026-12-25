# Findings, round 6: codes that a person supplies (MSP v0.1-draft.4, §5.1 and §5.1a)

Sources: `msp-spec-v0.1-draft.md`, `vectors/`, and this directory; nothing else was opened. `code.js` was written from the text
before `code.json` was opened. `run-vectors.js` was then extended to the shape of the new `supplied` section, and run once.

## Counts

| | Result |
|---|---|
| `run-vectors.js`, old code, old script | 318 passed, 2 failed (`setup-supplied-code`, both people: the old code refuses the code) |
| `run-vectors.js`, new code, **first run** | **359 passed, 0 failed**; `code.json` 79 of 79 |
| `run-vectors.js` now, with two checks that the user is told | 361 passed, 0 failed |
| `checks.js` | 164 passed, 0 failed (17 new) |
| `fuzz.js --quick` | 1,320 sessions; cases where two honest people confirmed or got different things: 0 |

One of the 17 new checks failed when first run: I had counted a string wrongly by hand (7, not 6). The code was right.
No vector was wrong. One example in the text is (item 2).

## What I had to guess

- **Left-out characters still take part** in later runs and steps. The text does not say so. The vectors settle it: under the
  other reading `abcdefghijklmnopqrstuvwxyz0123456789` counts 25, not 4.
- **"Spaces and ASCII punctuation"**: I report whatever is not ASCII. Tabs and line ends go without a word.
- **The order of the three checks** is that of the sentence: `count`, `character`, `check`. The vectors agree.
- **When a joiner is told.** The text says before the first hello. `prepare()` gives the event before connecting (item 3).

## Problems, by how much they matter

1. **High. Nothing tells people not to type a recovery phrase or a password.** A bitcoin program that asks for "your own secret"
   and praises dice looks like one that asks for entropy or a seed. `legal winner thank year ... yellow`, a published BIP-39 test
   phrase of 12 words, is 64 letters long: accepted, no alert. The code is then shown and sent to everyone in the session.
   A personal password is as bad: the relay can guess it offline, and it may open something else. "Anything used before is a poor
   secret" names the risk to the session and not the risk to the wallet or the account.
2. **Medium, certain. The example code is wrong.** `u3-riverstone88lamp-7` fails its own check. By the formula, and in
   `code.json`, the last character is `n`. An implementer who tests with the example will look for a bug that is not there.
3. **Medium. The joiner is told too late.** "before the program sends its first hello". But the first message to the relay is
   `channel_id` (§7.1), before any hello, and §5.1a itself says the secret "is therefore known the moment the first person joins".
   A program that connects, warns, and then waits obeys the text and has already given the code away.
4. **Medium. Who is the initiator (§6.8, §2)?** "The participant whose client made the code, from its own random numbers or from
   its user's secret". A joiner who types secret and number has a client that "builds the code itself", so by these words everyone
   is the initiator. And two people who agreed on a secret in person, the use that §5.1a names, may both press "start". Both
   programs then show the string, neither asks to have it typed, so the comparison by software is gone, and the first opening
   message aborts both (`role_conflict`; in `checks.js`).
5. **Medium. Two honest people, two rooms.** `café riverstone` becomes `cafriverstone` on a system that writes `é` as one
   character and `caferiverstone` on one that writes `e` and an accent. A whole code does not have this problem, because it is
   shown after normalization. Joining with secret and number does, and the rule to show what is left stands only under the program
   that starts. Likewise nothing stops a whole code from being typed where the secret goes: `u3-riverstone88lamp-n` is
   itself a lawful secret, for another room.
6. **Medium. The attacker need not run the relay.** "The attacker here runs the relay, or has its records." Any stranger can turn a
   list of likely secrets into channels, join those, and wait up to 24 hours at an honest relay. They get the seat, the disruption,
   and the recognition. Only the place in the middle needs the relay.
7. **Medium. "It has two known faults" is too few.** `demos.js`, H1. No alert for: the address in bitcoin's first block (34 of 34
   counted), that block's hash (56 of 64), any transaction id, `1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p` (35 of 36), three family dates
   (21 of 24 digits), `our secret code for the wallet is bitcoin2024`. The last shows how people will silence the alert. None of
   these is a quotation. A joiner is told nothing at all in these cases, although the `u` shows that a person made the code.
8. **Low. The check misses one swap that the text claims.** In a code of 31 or 61 characters (a secret of 28 or 58), the last
   character of the secret and the check character can be swapped unseen: the weight there is 30, which is -1 modulo 31. All other
   claims hold: 77,000 substitutions and 2,093 swaps in `checks.js`, over every length, and some 3 million substitutions more in a separate run.
9. **Low. The rule does not follow its reason, and one letter can turn a good secret into an "easy" one.** Digits are credited 2.5
   bits only if there is nothing else. 30 rolls of a die raise the alert in 0.08% of cases; the same with one letter added, in 100%.
   The other fault is also understated as "a short secret": 32 random hexadecimal characters, 128 bits, always raise it, and so do
   64 coin flips. 20 rolls (51.7 bits, above the target) raise it in 88%, 25 rolls in 6.4%. Of 20,000 each.
10. **Low. §7.4 against §5.1a.** The table that documentation MUST repeat says that the relay does not see the code, and
    sees no key that links two sessions. For a guessed code both are untrue, and the secret's own words, such as a family's name,
    are then known too.
11. **Low. One use, and starting over.** §5.1 forbids an implementation to reuse a code, but it must also forget it (§8.2), so only the
    person can obey. People who agreed on a secret will use it for the setup and again for the signing. After *does not match*, §6.8
    asks for "a new code"; for them that may be the old secret with a digit added.
12. **Low. A short supplied code gets a misleading message.** With 12 characters or fewer, or more than 67, it is judged as a
    generated one. `u2bitcoin202` is reported as having a bad character.
13. **Low. Smaller points.** "stretched only once": once for each number of people, since the count is in the password. "The same in
    every language": only in those written in these letters; a Cyrillic secret vanishes. §9 does not say whether an initiator must
    offer supplied codes. No vector has a run that overlaps an earlier one by a character (`ababa` counts 4).

## Suggestions, in order

1. Under "Making one": "Tell the user never to type a wallet's recovery words, a PIN, or a password that is used anywhere else:
   everyone in the session sees the code, and the relay can test guesses at it."
2. `u3-riverstone88lamp-n`.
3. "MUST be told the same before the program connects to the channel, because joining already tells the relay `channel_id`". And for
   every supplied code, alert or not: "MUST be told that a person made this code up, and that no program can tell how hard it is to guess."
4. §6.8: "The initiator is the participant whose user chose to start the session. Building the code from a secret and a number in order
   to join does not make a client the initiator." §5.1a: "People who agree on a secret beforehand also agree on who starts. A program
   that shows the string to read aloud MUST say that only one person should see that screen."
5. "Whoever types a secret, to start or to join, MUST be shown what is left of it if anything but ASCII was removed, and SHOULD be asked to
   use only the letters a to z and digits. If what was typed as a secret is itself a valid code, the program MUST ask whether it was
   meant as one."
6. "Anyone can make a list of likely secrets and wait in those rooms. An attacker who runs the relay, or has its records, can also ..."
7. "Among the things it misses are quotations, addresses, transaction ids, block hashes, keyboard patterns, lists of dates, and a poor
   secret with words around it." Add "an address, a transaction id, or anything published" to the advice.
8. Weights `((i - 1) mod 29) + 1`. In 124,000 swaps at every length none was missed, and no wrong character but the five pairs. It changes
   only codes of 31 characters or more, of which `code.json` has one. Or keep 30 and add the exception to the sentence.
9. "easy to guess if fewer than 20 digits and fewer than 34 characters in all are counted." The same for digits alone, passes every present
   vector, and 30 rolls with `dice` added raise the alert in 0.1% of cases, not 98%.
10. A line under the table in §7.4: "For a supplied code that can be guessed, assume that the relay knows the code and can link sessions."
11. "Tell the user that a secret is spent after one session, even one that failed. After *does not match*, offer only a generated code."
12. "If the result begins with `u` and has another length, say that the code is incomplete or too long."

# Second pass

The author revised §5.1a, §6.8, §7.4, §9 and `code.json` in answer to the list above, which stays as it was written. Code was again
changed from the text before the changed vectors were opened. (One failure of the unchanged code had named a case and its expected reason.)

| | Result |
|---|---|
| `run-vectors.js`, unchanged | 330 passed, 2 failed, and `code.json` stopped at the second: a secret of 9 characters (`character`, now `length`), and the check character of a 67-character code (new weights). What came after it in that file did not run |
| `run-vectors.js`, **first run after the change** (the script now calls `prepare()` first) | **364 passed, 0 failed**; `code.json` 82 of 82 |
| `checks.js` | 171 passed, 0 failed (24 on codes) |
| `fuzz.js --quick` | 1,320 sessions; cases where two honest people confirmed or got different things: 0 |
| `demos.js` | runs to the end; H1 brought up to date, H2 new |

**What the client does now.** Weights modulo 29; `length` for every wrong length after `u`; the new rule for the alert. `prepare()` gives the
alert, or to a joiner the milder notice, and `joined()` refuses a supplied code without it. `supply()` reports what was removed, also with a
refusal, and whether a whole code was typed as the secret. A client that built the code in order to join says that the secret or number may differ.

**What the author changed, by item above**

| Item | Now |
|---|---|
| 1 recovery phrases, 2 example, 3 joiner told too late, 6 who can attack, 7 more kinds of miss, 11 one use, 12 message for a wrong length | closed |
| 4 who is the initiator | closed; two people who both start is left to their agreement (item 5 below) |
| 5 two rooms | closed, but for item 4 below |
| 8 the swap at the end | closed. Every substitution and every swap of neighbors at every length: 77,000 and 2,094 on one code of each length, and then all 31 endings of one more code of each length, with the check swapped in. None is missed but the five pairs that the text names |
| 9 the rule and its reason | the rule is mended: 30 rolls and a word raise the alert in about 0.1% of cases, not 98%. The description is not quite right (items 2 and 3 below) |
| 10 the relay's table | a line was added; its last sentence goes too far (item 1 below) |
| 13 smaller points | closed; `ababa` is in the text, and a vector has such a run |

**What is left.** None of it stops an implementer; only the first matters for safety.

1. **Medium, §7.4.** "The other rows still hold." Not for a relay that uses the guessed code to put itself in the middle. Before anyone
   compares it has every nonce and the string of each side (`demos.js`, H2), and if the people go on it has the terms, keys and
   addresses too, as §5.1a says. Suggested: "The other rows still hold for a relay that only watches. One that puts itself in the middle also
   sees the nonces and each side's string, and, if the people skip the comparison, everything else."
2. **Low, §5.1a.** "It flags secrets that some other program made at random, up to 33 characters long." Up to 33 always, unless 20 digits
   are counted; but random letters and digits of 34 characters are flagged in 24% of cases and of 35 in 3%, random letters of 34 in 47%
   and of 35 in 14%, 128 random bits in hexadecimal in 48% (20,000 each), and 64 coin flips always. Suggested: "up to about 36 characters long, and coin
   flips of any length."
3. **Low, §5.1a.** "The numbers credit a digit with 2.5 bits and any other character with 1.5" reads like a sum, and the test is not one.
   19 digits and 14 letters are credited 68.5 bits and still raise the alert. Whoever builds the sum misses alerts that are a MUST. Add:
   "The two limits are separate; the credits are not added up."
4. **Low, §5.1a.** Two gaps about characters that are not ASCII. A secret in Cyrillic is refused for its length by the first bullet, so the person hears
   "too short" and not why. And "ask for the letters" does not say whether the user may go on with what is left. Suggested: "If normalization
   removed anything that is not ASCII, say so, also when refusing the length, and do not go on until the secret has been typed
   again without it."
5. **Low, §5.1a.** If two people both start with one secret, both screens show the string and nobody types it. It ends safely, in
   `role_conflict`, but neither is told why. And the question "is this a whole code?" stands only under the joiner. Suggested: "A program that
   starts with a supplied secret MUST say that only one person may start, and that the others join; it asks the same question about a whole code."
6. **Low, §5.1a.** The program must say that dice "are a good one" and must never call a supplied secret "good". Suggested: "that dice are
   the best way to make one".
