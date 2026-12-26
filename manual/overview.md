title: PacketTriage documentation
lead: Every screen, every option and every limit of PacketTriage, explained. Start with a capture that fails, and finish with evidence you can show.
open: traffic
code: VERSION

PacketTriage opens a network capture in your browser and says what is wrong, in plain language, with the packets that prove it and the next step. It is the step before the deep dive in Wireshark. The capture is read by the page itself and is never uploaded.

## What do you need to do?

| Your question | Where to go |
|---|---|
| Something does not work, and I have a capture | [Diagnosis](diagnosis), then [Root cause](root-cause) |
| It works, but slowly | [Performance](performance) |
| Was this machine attacked? | [Security and timeline](security) and [Correlated incidents](incidents) |
| Did last night's change break anything? | [Compare two captures](compare) and [Approve a change](validate) |
| Where are the packets being lost? | [Two capture points](two-points) |
| What was transferred, written or typed? | [Files](files), [E-mails](emails), [Credentials](credentials) and [Search](search) |
| The traffic is encrypted and I have the keys | [Boss Mode](boss-mode) |
| I need a report | [Reports](reports) |
| I want this in a script or a pipeline | [Command line](command-line) |

## Every page

{{cards}}

## What PacketTriage is, and what it is not

- **It reads files.** It does not capture live traffic. Make the capture with Wireshark, tcpdump or your firewall, and [open it](opening-captures).
- **It looks for {{signatures}} known problems** in {{groups}} groups. Each one is described in the [library of detections](site:library.html), with a sample to download.
- **It explains.** Each finding says what happened, how sure it is, what usually causes it, what to do now and which Wireshark filter shows it.
- **It does not replace Wireshark**, nor the judgement of who investigates. Read [Trust, but verify](trust-but-verify) before you act on a finding.

## About this documentation

It describes version {{version}}, the one that runs on [packettriage.com](app:traffic). The menu on the left follows the menu of the app. Names in **bold with a gray background** are the ones you see on the screen, in English. The app is also in Portuguese and Spanish.

Found something wrong or missing here? [Tell us](site:contact.html), or open an [issue on GitHub](https://github.com/devzeroo/PacketTriage/issues/new/choose).
