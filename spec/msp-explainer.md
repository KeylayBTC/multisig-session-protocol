# Multisig Session Protocol: the explainer

*For `v0.1-draft.4`, 2026-12-25. Rewritten for draft.3 and kept up to date. The previous explainer, which followed the design through its earlier versions, is in the repository's history at `v0.1-draft.2`.*

This companion to `msp-spec-v0.1-draft.md` gives the reason behind each decision. It is for a capable programmer who is not a cryptographer. Section numbers match the specification. Where the two disagree, the specification wins and the explainer has a bug.

---

## §1. Why the protocol is this shape

**The protocol defines sessions, messages, and transports, and no payload format.** Wallets already have a format for keys and descriptors and a format for transactions that collect signatures. A new one would have to be implemented beside the old ones for no gain. The protocol is the envelope and the meeting. The letters inside are standard.

**One profile covers 2 to 15 people.** Earlier drafts allowed two. That served almost nobody: most people who need multisig want 2-of-3 or 3-of-5, and a two-person protocol makes them run several sessions and trust whoever carries keys from one to the next. The alternative was to publish a two-person version now and a group version later. The design had to change either way, because the group version needs to know how many people to expect before anyone reveals anything. Doing it once means one break in compatibility and one question for a reviewer.

The case against is real. A group protocol that nobody outside has reviewed is a larger claim than a two-person one. That is why review is a condition of the freeze, and why implementations are asked to stay on test networks until it happens. The security argument (§6.8 below) gives a bound that does not grow with the number of people, so the group form adds complexity to the membership rules, not a weaker string.

**Everyone is online at once.** This is the most limiting choice in the document. Four people in four time zones will feel it. The reason is that the one check that catches an intruder needs everyone to answer while the session is open. Voice messages will do, so nobody has to be on a call, but the answers have to come within the session. A version for people who are never online together has to replace that check with something else, and A.1 and A.6 show how much is still unsettled there.

**Some things are named and left out.** Several people proposing terms, one person holding several keys, Taproot multisig, and post-quantum keys each get a sentence and a reserved number. An extension that is named and deferred is extended the same way by everyone. One that is not mentioned gets two incompatible inventions.

---

## §2. The initiator has no power

The initiator picks the terms and speaks first. That is all. It does not collect the keys and hand back a wallet, because nobody does: everyone sends their key to everyone, and everyone's program builds the wallet from the same rules. The question "what if the coordinator cheats?" has no target. An initiator can propose bad terms, and each person sees them in words before giving a key.

Someone still has to be the initiator, and both sides have to agree who. The person whose program made the code is. If that person's page reloads while they wait, the program has forgotten, so it lets the user say "I started this." If two people say so, both open the ceremony and the session aborts with a clear reason. The hello does not say who is starting or what for, because a stranger with a stolen code should not learn that.

---

## §3. Why these building blocks

- **SHA-256** turns any input into a 32-byte fingerprint. It is bitcoin's own hash.
- **PBKDF2** is a deliberately slow hash. Each guess at a code costs an attacker 300,000 steps.
- **X25519** lets two people who swap public keys arrive at a secret that an observer of both cannot compute.
- **HKDF** makes separate keys from one secret, with a label for each use.
- **AES-256-GCM** encrypts a message and proves that nobody changed it, along with a header that travels in the clear.
- **HMAC** is a fingerprint that only a holder of the key can make.
- **Deterministic CBOR** is a compact binary form of simple data with exactly one valid encoding for each value.

**Why AES-GCM and PBKDF2, when ChaCha20-Poly1305 and Argon2id are often preferred?** Because the first implementation is a web page, and browsers provide the first pair and not the second. Using the others would mean shipping hand-written cryptography in JavaScript, which is a worse risk than the difference between them. Argon2id would make guessing harder. Two random characters more would do the same, and a better join (A.2) would remove the problem.

**Why does every hash have a label?** So that a value made for one purpose can never be taken for a value made for another. The exception is the wallet's own hash, whose input already says what it is.

---

## §4. What the protocol fights, and what it does not

**The code is the only ticket.** There are no accounts, which is the point, and it follows that anyone with the code can walk in. So there are three layers. The code is random and used once. The number of people is fixed by the code, so an extra arrival ends the session. And the people compare a string before anything of value is sent, so someone in the middle is caught while they still know nothing.

**The promises are made to each person separately.** An early draft said that an aborted session leaves no signature. That is false: once your program has handed over a signed transaction, no later message recalls it. So the specification says what you, on your own, can rely on. You never end up with a wrong wallet. You never release a signature you did not approve. And if a signature may have left, your program says so, even if the session then died.

**One person in two seats is not detectable.** Keys and connections do not prove different people. If one of your three friends secretly takes two seats of a 2-of-3, that friend controls the wallet. Counting the people who answer is the defense, and it is a human one. The specification says this rather than implying that the mathematics covers it.

**§4.3 lists what you still trust, and implementations must publish it.** The entry people miss is the first. If the same operator serves the page and runs the relay, that operator can serve a page that lies. "The relay cannot read your session" is true and does not help. The remedy is a published build that others can check, or your own server.

---

## §5. From a shared code to a private channel

### §5.1 The code

A code that the program makes, which is the kind to use, has twelve characters: one for the number of people, ten random ones, and one that checks the other eleven.

**Why put the number of people in the code?** Everything depends on each program knowing how many people to expect *before* it reveals its secret nonce. The number cannot come from the relay, which is the adversary. It cannot come from the initiator's first message, which arrives after the reveal. Two programs that disagree about the number derive different rooms and never meet. The code is the one thing everyone already has and nobody else can edit.

**Why the check character?** One wrong character means a different room. The person waits, nobody comes, and nothing says why. The check character catches every single mistake and every swap of two characters before anyone waits. It gives an attacker nothing, because it is computed from the rest.

**Can people make up their own code?** Yes, and the program will advise against it. Some people have good reason not to trust a program's random numbers, and some want to agree on a code face to face before anyone touches a phone. A wallet that accepts dice rolls respects the same wish. The person supplies the secret, and the program adds the number of people and the check, so the rest of the protocol notices nothing. (Draft.3 refused such codes. That was overruled before it was published.)

**What goes wrong when a code is guessed?** Whoever runs the relay can test guesses at leisure, and one list of likely codes works against every session for good. With `bitcoin2024` they are in the room as soon as you are. They still cannot get past the 12 digits: if they sit between you, the digits differ. But a random code and the digits are two locks, and a guessed code leaves one. If your group then skips the digits, or shrugs at a mismatch, nothing else stands between a stranger and your wallet's keys. The stranger may also simply take a seat, and then the digits *do* match. Only counting voices shows that.

**Why does the warning treat everything as weak until it is long?** Because no program can tell that a secret is strong. A list of common passwords misses the next slogan, the name in another language, and the clever `b1tc01n2024`. So the test asks a simpler question: is there enough here that it *could* be strong? It counts characters, skips repeats and runs like 1234, and wants about 34, or 20 digits. It will nag someone with a good short random secret. That person loses one press of a button. It will also pass a long quotation, so it never says that a secret is good.

**Why do the people who join see the warning too?** They did not pick the code, and they carry the same risk. The person who picked it is the one most likely to dismiss the warning.

If the join is ever replaced by one that allows only online guesses (A.2), short memorable codes become safe, and most of this can go.

**Why this alphabet?** It leaves out 0, 1, i, l, and o. A wrong look-alike is reported and not silently corrected, because a silent correction leads to the wrong room.

### §5.2 What is derived from it

The code is stretched first, and everything else comes from the stretched value. The name of the meeting room is one of those values, so a relay that wants to test a guess has to pay the slow hash each time. The salt is fixed and public, because two people who share nothing but the code have no way to agree on a random one.

**The function is pinned, and the version byte does not make it easy to change.** Two programs that stretch the code differently arrive in different rooms and cannot even tell each other so. A reserved byte is not a migration plan, and the specification says that plainly.

### §5.3 The hello and the roll call

**The hello is a fixed string of 109 bytes** so that it can be authenticated without being parsed. It is the first thing a stranger can send. A parser is where bugs live, so none runs until the MAC has passed.

**A bad MAC gets silence.** An error message would tell a guesser that someone is home.

**How do programs agree on who is here?** This is the hardest part of the group design, and the part that changed most.

An earlier draft had the relay keep each person's hello and hand it to newcomers. That needs a relay that stores things, and it makes the answer to "who is here?" depend on the party we trust least. In this draft the relay stores nothing. A program that thinks the room is full asks, "Is everyone still there?" That is the roll call. Everyone who is alive answers within ten seconds. If exactly the right number answer, the list is final. This is the freeze. Someone who left, or reloaded their page and came back with a new key, does not answer under the old key and is dropped.

**Why freeze at all?** After the freeze a program reveals its nonce. If the list could still change, an attacker could see the nonce first and pick its own key afterward to make the strings match. That is the attack the whole design exists to stop.

**Why does an extra key end the session, when it could be ignored?** Because it means either that someone else has the code or that the relay replayed the hello of someone who left. The program cannot tell which. The first is the one thing the people most need to hear.

This has a cost that is worth stating. Someone who has the code can always prevent a session by turning up. The design prefers a session that fails loudly to one that goes on with a stranger listening at the door.

**What a hostile relay can do here** is replay old hellos so that a session freezes around someone who has gone. The session then stalls. In simulation this happens often under that attack, and never does anything worse than waste time. A relay that wants to stop a session can always do so by dropping messages.

### §5.4 Pairwise keys

Each pair of people has its own key. A shared group key would need rules for who makes it, how it is delivered, and what happens when the list changes. With fifteen people there are 105 pairs and each program holds fourteen keys, which costs nothing.

The code, the room, and both public keys go into each key's derivation, so a key exchange moved to another pair or another session produces garbage.

**Forward secrecy comes from deletion.** The private key is erased at the freeze. After that nobody can rebuild the session's keys from a recording, even with the code. The mathematics is ordinary. The deletion is the property.

### §5.5 Versions

One byte of version costs nothing now and cannot be added later. This version negotiates nothing: it pins one suite, and it says that there is no negotiation rather than describing one that does not work.

### §5.6 Sharing the code

The code goes over a channel you trust, never inside a link. Links are fetched by previewers, saved in histories, and forwarded whole. Then compare the string over a *different* channel. The string exists to catch a stolen code, and whoever stole it may control the channel they stole it from.

---

## §6. Envelopes and the ceremony

### §6.1 The envelope

**Small integer keys** save space in QR codes.

**The header is readable and cannot be altered.** The relay and a QR courier need to see where a message goes. Any change to it breaks decryption.

**The type of a message is visible**, so a relay can tell a setup from a signing. Hiding it was considered. The sizes and the order of messages give it away regardless, and a promise that does not hold is worse than a plain statement that it is visible.

**Each message has an identity that is computed and not random.** It comes from the room, the sender, the type, and a round number. A resend is therefore recognizable as the same message, and two different messages under one identity are recognizable as a contradiction. This comes from R. Turon's analysis of relays that deliver more than once. The round is always zero today. It is on the wire so that a later version with several rounds does not depend on two programs counting alike.

**The note** exists because people give up on procedures that show them only machine data. One line in the requester's own words, shown as a quotation, makes a request make sense.

### §6.2 and §6.3 Types and encoding

A reserved type ends the session, because no honest program sends one. Private types are for experiments and are ignored by programs that do not know them. An application can carry its own features there, and may not claim that the protocol protects them.

Decoding is strict because two programs that read the same bytes differently can be played against each other. A body that breaks the rules came from an authenticated participant, so it is never line noise, and it ends the session.

### §6.4 and §6.5 Encryption, counters, and gaps

The nonce for AES-GCM is built from a direction and a counter, so it cannot repeat while a program remembers its counter. If it loses its memory it must not continue, because a repeated nonce breaks this cipher badly.

Counters rise by one. A skipped number means that something was lost. Earlier drafts ended the session there. With a group that is too harsh: one dropped phone connection would cost everyone the session. So the receiver asks for a resend, and the sender repeats the *same bytes* it sent before. It never encrypts again. That one rule keeps resending free of every nonce problem.

### §6.6 Setup

**Nobody sends anybody a wallet.** Each person sends a key to everyone. Each program builds the wallet and tells the others the hash and first address it got. If anyone was given a different key, the hashes differ and everyone stops.

**The terms are shown in words, and the user says yes, before a key is sent.** Matching strings show who is present. They do not show what you are being asked to join. "Any one of these keys can spend everything" is something a person must read before agreeing.

**Duplicate keys are compared as public keys.** The same key can be written with a different fingerprint or chain code. A wallet that lists one key twice looks like 2-of-3 and behaves like less.

**The confirmation carries the network** because testnet and signet wallets with the same keys look identical, down to the address. Without this field an initiator could tell two people different networks and nobody would know.

**The pre-funding checkpoint is about your own computer.** All the programs may agree and yours may still be lying to you. So you register the wallet on your signing device, see your own key on its screen, and compare the whole first address with the others. An attacker can make an address whose beginning and end match, so the middle counts. Someone with no device that shows addresses gets the honest label *software-only*.

**The test spend** proves something no protocol message can: that each key can sign, and that the wallet file works in other software.

### §6.6a Building the same bytes

Two correct programs can write the same wallet in different text, and then their hashes differ and honest people see an alarm. So one text is fixed: how a path is written, how keys are ordered, and which prefix a key carries. The form follows C. Raw's draft BIP, because one public convention is better than a private one. The rules are written out in full because that draft may still change.

Import is more generous than creation. A wallet made elsewhere may have unusual paths or keys with missing depth data, and refusing those would shut people out of wallets they already use. What import never does is guess.

### §6.7 Signing

**The code counts the people present, not the keys.** Two holders of a 2-of-3 use a two-person code. More signatures can be added in another session, because a partly signed transaction can be carried from one to the next.

**The checks answer the known ways to rob a multisig signer.** Is this my wallet? Do all the inputs come from it? Is the output that claims to be change really mine? Does my signature cover everything? Are the amounts true? The change check matters most in practice. A thief sends the "change" to their own address, and the screen shows a small payment that looks right.

**Why the whole previous transaction for every input?** An amount written in the request is only a claim. A segwit signature commits to the amount of its own input and to no other. So a requester who lies about another input's amount can hide an enormous fee, or show two signers two different fictions and combine their signatures. The only proof of an amount is the transaction that created it. The cost is size: a request with many inputs can be large, and one that exceeds the limit has to be split. There is no exception for a program that can look amounts up, because then one signer would accept what another refuses, and people on a call would argue about whose software is broken.

**A response is the request plus signatures, and nothing else.** Devices often return a file with fields missing or added. The program in front of the device takes the new signatures and puts them into the original request. The requester can then check one simple thing: did anything change that is not a signature?

**Signers are not told what the others were asked.** A dishonest requester can show two signers two different payments. It gains nothing beyond what two separate sessions would give: every signature is still on what its signer approved. A round in which signers confirm the request to each other was considered and left out, because one person's dead battery would then block everyone. The rule that remains is that a program must not *say* everyone was asked the same thing. It shows the transaction id so that people can compare it.

**A signature that was released is never thrown away by a timer.** If the requester holds one good signature when time runs out, it finishes with what it has.

### §6.8 The twelve digits

**What it is.** After the freeze each program reveals the random nonce it had committed to, and computes a number from everyone's keys and nonces. The starter gives it to the others, aloud or in a message. Everyone else types it. If nobody sits in the middle, the numbers are the same.

**Why it works.** Someone in the middle has to run two sessions, one toward each side, with different keys in each. The numbers come out different unless the attacker is lucky. It cannot improve its luck by computing. Everything it can choose was fixed before your program revealed your nonce, and your nonce is random and goes into the number. So its odds are one in 10^12 for each session it can get into.

**Why commit to a nonce?** Without the commitment the attacker sees the honest values first and can search on a computer for a pair that matches. Draft.1 had that flaw. Committing first and revealing afterward is the standard cure, from Vaudenay's work and, for groups, Laur and Pasini's. The schedule here is the author's own arrangement, and it has not been reviewed.

**Why the odds do not worsen with more people.** The attacker has to fool *everyone*. Being caught by one is being caught.

**Why digits?** The earlier draft used twelve mixed letters and digits, about 59 bits. On a phone line, b, d, e, g, p, t, v, and z sound alike. Many people do not say Latin letters easily. Everyone can say numbers. Twelve digits give up some strength that the design does not need, because the attack is one guess per session and not a search. ZRTP and Bluetooth get by with about six digits' worth. Twelve is conservative, and the length is one of the questions for a reviewer.

**Why must the listeners type?** Because people press "it matches" without looking. Studies of comparison screens have found that a large share of people accept a string that does not match. A program that shows you nothing until you have typed what you were given cannot be satisfied by a glance. The starter cannot be made to check in this way, which is why everyone also answers whether it matched.

**Must it be a phone call?** No. What matters is that you can tell who is answering. In the same room, on a call, by voice message, or in a chat where you have verified each other, you can. In a text message or an email you cannot, because a familiar number or address is easy to forge. A chat is the weakest of the allowed ways: whoever holds a friend's unlocked phone can answer as that friend. In a message, each person sends the digits back, because "it matches" could be an old message and the digits cannot. A group that may be watched should use an encrypted app, because an ordinary call leaves a record of who spoke with whom. That protects the group's privacy. The check works either way.

**Why must every pair of people be in touch?** Suppose the starter contacts each friend in turn, gives the number, and tells each one that the others matched. Now each friend trusts the starter about who the others are. The purpose of the protocol is to remove that. One call or one group chat with everyone satisfies the rule without anyone thinking about it. For three people who cannot manage that, one more conversation between the other two is enough.

**Why count people?** The string shows that nobody is *between* you. It does not show that nobody is *among* you. A stranger who used a stolen code to take an empty seat sees the same number as everyone else. "3 people, you included. You should hear from 2 others" catches it. If the stranger took the seat of a friend who is in the conversation, the count is right, but that friend's program is still waiting or shows something else. So the rule is that nobody confirms while anyone is still waiting.

**Why is a stall treated with suspicion?** An attacker can work out that the numbers will differ before it lets you see yours, and then go quiet. What you see looks like a bad connection. If you type the same code again, you give it another try. So a session that dies at that point says that it may have been interference and asks for a new code sent another way.

**Why is the wallet not part of the number?** The keys arrive after the nonces are out. Anything an attacker can still influence at that point would let it search again. Once the number has shown that the keys between people are right, those keys protect everything that follows.

**Why does "does not match" stay after everyone has matched?** Because a friend may speak up late. Before there are digits it is not offered, because there is nothing to match. The waiting screen asks a different question instead: have the others started without you? The way to stop should never have disappeared by the time someone needs it.

### §6.9 Errors

Before the comparison nothing explains itself to a peer, since the peer may be a stranger. After it there are two messages. An ERROR says "not this" and ends nothing. An ABORT ends the session for everyone, and anyone can send one. The person who smells smoke does not need a majority.

### §6.10 Blockchain Commons

The protocol pairs requests with answers the way BCR-2024-004 does, and a table maps one to the other. It does not adopt the Envelope and GSTP formats, because no implementation of them runs in a browser and because they seal to long-term keys. The mapping leaves room to carry them later.

---

## §7. Transports

**The relay's job got smaller.** It takes a room name, forwards messages to the others in the room, and forgets them. It does not announce arrivals or departures, because a program could not believe it. A relay that stores nothing has nothing to hand over. The limits it enforces keep strangers from crowding out friends. No security rests on them.

**Nostr is outlined, not specified.** Two rules matter. The protocol's own encryption runs inside the event, because Nostr's NIP-44 uses permanent identity keys and gives up forward secrecy. And only event kinds that relays do not store are used until there is a ratchet (A.4), because stored messages can be opened by anyone who later gets the session's keys.

**The QR bridge is a typist.** It carries bytes between a device and the session and vouches only for having copied them. The proof is on the device's own screen.

**§7.4 is a table of what a relay sees, and implementations must publish one.** Addresses, times, sizes, the number of people, and message types are visible. There will always be pressure to leave that out of the marketing.

**Lightning and Oblivious HTTP were considered.** Lightning's onion messages would hide addresses, but they need a node, which a browser cannot run, and a node has a permanent identity tied to money on the chain. Oblivious HTTP is built for single questions and not for conversations. Tor hides addresses with nothing changed.

---

## §8. Timers, dropped connections, and endings

**People gather slowly and then act quickly.** So waiting may last a day, and nothing after the freeze lasts more than two hours. The clocks belong to each program. The relay has no say.

**The clocks are staggered so that a signature does not leave for someone who has gone.** A signer who has not answered stops asking five minutes before the requester gives up. The requester finishes five minutes before the signers stop listening. Clocks on different computers start at slightly different times and messages can be delayed, so this makes the bad case rare. It cannot make it impossible, and the signer's record says "may have been sent" for that reason.

**A dropped connection is recoverable. Lost memory is not.** If your connection drops, your program rejoins with the same key and repeats its old bytes, and nobody has to do anything. If your page reloads after the freeze, its keys are gone, and the session ends for everyone. The alternative is to write the keys to storage, where a browser does not promise to erase them, and that would trade away forward secrecy. On phones this will hurt. An implementation should keep the screen awake and warn before leaving.

**The afterglow** is two minutes in which a finished program still answers. Without it, whoever loses the last message never learns how the session ended.

**Outcomes are personal.** *Finalized*, *declined*, or *incomplete* describes your exchange. It does not say what happened to anyone else.

---

## §9. Two roles

A wallet can implement only the **signer** role: join, compare, give a key, build, confirm, check, approve, and answer. The **initiator** role adds the code, the terms, and the combining. The signer role is the one the project needs other people to implement, so anything added to it raises the price of the only realistic way in.

The checks in §6.7 look like a burden on that role. A wallet that signs for multisig has to make them anyway. If it does not, the protocol around it is decoration.

---

## §10. Test vectors

Prose can be read two ways and bytes cannot. The vectors give the exact bytes of every derivation, of whole sessions, and of 83 encounters with a peer that misbehaves.

A second program was written from the specification's text alone, by an AI system that had not seen the first program. It is a test of the *text*. Its first run failed 19 of 273 checks. None of those was a bug in the second program: 18 were labels the format had not explained, and one vector contradicted the text. It then found ten design problems, among them ways for honest people to get stuck. Five rounds later the two agree, and across tens of thousands of simulated sessions, honest and attacked, no two honest people confirmed different things. `tools/independent-signer/` has the record.

Both programs share an author, so agreement between them is weaker evidence than it looks. That is why the freeze asks for two implementations by different people.

---

## §13. Freeze and claims

"Reference implementation" is a claim that others rely on, so it has a definition: the design has been reviewed by a cryptographer and the findings resolved, two people's independent programs work together, and ninety days pass without a change. Until then "implements the Multisig Session Protocol, v0.1-draft.4" is the most anyone may say, if it is true. It is not yet true of Keylay, and §14 lists every difference.

---

## Appendix A. The deferred parts

**A.1, taking part at different times.** If Bob is asleep when Alice sends, Bob must have left a public key for her in advance, and must keep the private half until he wakes. Three things are unsettled. The first message has nobody to vouch for it. The private half has to live somewhere that can really be erased; a file the user keeps and deletes is the best idea so far. And there is no moment for the twelve digits, so the evidence has to take another form (A.6).

**A.2, a better join.** A password-authenticated exchange would let an attacker test only one guess per attempt, in the open. It helps only if *nothing* derived from the code is published any more, and five things are derived from it today or in this appendix. It would make short, memorable codes safe. It would not replace the twelve digits, because someone who *has* the code is not guessing.

**A.4, the ratchet.** When a transport stores messages, one stolen key opens all of them. A ratchet replaces the key after each message and erases the old one. No storing transport ships before it.

**A.5, MLS.** This is the standard for large, long-lived groups. Multisig sessions are small and last an hour, and a full MLS implementation would be larger than everything else in the program.

**A.6, evidence without a live comparison.** Each person signs the wallet with the key they contributed, and people later compare a long value that covers the session's keys as well as the wallet. Comparing only the wallet's address would catch a swapped key and would miss someone who only read. The section also says what to do after an intruder is found, in any version: a new code, sent a new way, and *new* account keys, because the old ones let the intruder watch any wallet built from them.

**A.7, signing devices as participants.** If the device itself runs the protocol, the computer in front of it sees only what a relay sees, and a lying program stops mattering. The open problems are practical: ten seconds is too short for a person carrying QR codes, and nobody has measured the sizes.

---

## Appendix B. What is left

Two items need other people: a cryptographer, and a second implementer. Neither can be replaced by more writing. A third, watching untrained groups try it, will change the design more than anything still open in the text.
