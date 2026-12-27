title: Trust, but verify
lead: PacketTriage is in beta. Use it to support your analysis, never as the only reason for a decision.
texts: b. cv c1 c2 c3 k. ng.
code: src/certainty.js library/ACCURACY.md

> [!BETA]
> **PacketTriage is beta software, provided as is, without any warranty.** It can miss a problem, and it can point to one that does not exist. A finding is a lead to confirm. It is not forensic proof, a verdict or a substitute for a qualified person.

## Why we say this

- **Most tests use synthetic traffic.** Every signature has an automated test with a planted fault, and most also have a healthy look-alike that must stay quiet. Only {{realCaptures}} public captures of real networks are in the tests. Real networks are messier.
- **It was measured, and it makes mistakes.** In captures made by an independent reviewer, it found {{accuracy.found}} faults, and {{accuracy.quiet}} healthy captures had no false alarm. It was corrected with those captures at hand, so they are not a blind test any more. [The numbers of each signature](repo:library/ACCURACY.md) are public, with the misses.
- **Packets do not show intention.** Monitoring agents, updaters, backups and content networks can look like an attack.
- **A capture is only a part of the network.** What did not pass through the capture point, or was not saved in the file, cannot be seen.
- **"No problem found" is not "there is no problem".** It is valid for what passed through the capture point, and for what could be read there.

## How to verify a finding

1. **Read how sure it is, and what it rests on.** [[d.sure]] has the reasons that raise or lower it in this capture. [[bs.t]] says if it was [observed or inferred](diagnosis#what-it-rests-on).
2. **Open the packets** listed in [[prf.t]], or use [[d.convo]].
3. **Confirm it in another tool.** Copy the [[d.ws]] and paste it in Wireshark.
4. **Look for the innocent explanation.** The [library](site:library.html) says what else can look the same. A [correlated incident](incidents) lists it in [[ic.alt]]. If it is a tool of yours, [declare it](assets#your-network).
5. **Check outside the capture.** The log of the server, the rule of the firewall, the owner of the account.
6. **Act, and measure again.** A cause is only confirmed when you fix it and the effect goes away. [Compare](compare) a capture from before with one from after.

> [!TIP]
> Before you block an address, isolate a machine or accuse a person, have at least one proof that does not come from PacketTriage.

## What the levels of confidence mean

| Level | What it means | What to do |
|---|---|---|
| **Certain** | The fact is written in the packets, such as an error message or a refusal | Confirm that you are looking at the right system |
| **Very likely** | More than one sign agrees | Confirm the cause, not the symptom |
| **Likely** | It fits what the packets show | Look for a second proof |
| **Clue** | It can be this, and it can be something else | Do not act on it alone |

The confidence of a signature is only a starting point. The capture changes it:

- **It goes up** when another sign on the same machine agrees, or when it happened in many conversations, from different clients.
- **It goes down** when it was seen only once, when the sample is small, when the capture lost packets, when only one direction was captured, when the file is damaged or when the start of the conversation is missing.

## What it cannot tell you

- Who was at the keyboard, or why something was done.
- What was inside encrypted traffic, unless you [give the keys](boss-mode).
- That a file is authentic, or that nobody changed it. See [Quality of the evidence](evidence-quality).
- That an attack did not happen. A careful intruder, a slow DNS tunnel, encrypted data in a header or a single long connection can pass unnoticed.

## Using it in an investigation

The SHA-256, the case data and the activity log make the work easier to trace. They **do not replace the formal procedures** of chain of custody, acquisition and expert validation. Keep the original file, write down who captured it and where, and repeat the important conclusions with a second tool.

## Help it get better

At the end of each case there is a link, [[b.wrong]]. It fills in only the name of the signature and the version. No address or packet is sent. **Never attach a capture of a real network to an issue**: it carries addresses, names, cookies and passwords.
