title: Correlated incidents
lead: Signs of one machine, close in time, that together resemble a known story. A hypothesis to check, with the way to check it.
open: security
texts: ic. is. tm.
code: src/episodes.js src/story.js

Open [[t7]], [[sc.hi]]. The incidents are above the list of machines. Click [[is.open]].

![A correlated incident](media:incident)

## The stories it knows

| Story | The signs that it needs |
|---|---|
| [[ic.s.wipe]] | Many files changed at once, after a suspicious access |
| [[ic.s.web]] | An attack on the web server that got an answer, and the server calling out after it |
| [[ic.s.take]] | A suspicious access or a discovery, many files read from servers, and a large amount of data sent outside |
| [[ic.s.login]] | A login that worked after many failures, and the use of the machine after it |
| [[ic.s.steps]] | At least three different steps of an attack, with different kinds of signs |

[[is.need]], inside the incident, shows these signs and the ones that would make the story stronger.

A story needs different kinds of signs. Several signs that describe the same event count once. The signs belong to one machine and are close in time: 30 minutes of silence close the story, and it covers up to 4 hours.

The confidence never goes above **Likely**, however many signs there are. And an incident does not change the findings it is made of.

## Inside an incident

| Section | What it answers |
|---|---|
| [[is.what]] | The signs on one time axis, from left to right. The mark starts when the sign began, and its length is how long it lasted |
| [[tm.steps]] | The same signs with the same numbers, from top to bottom, with the time between them, the packets, and whether the order is proven |
| [[is.need]] | What this story asks for, what is present and what was not seen |
| [[is.also]] | A second story that fits the same signs, when there is one |
| [[ic.alt]] | The innocent explanations, each with [[is.check]] |
| [[is.hosts]] | The machines involved, and the role of each one |
| [[is.first]] | What to look at first |
| [[ic.lim]] | What in this capture weakens the conclusion |

Click a number of the map to go to its step. The day and the hour are the ones recorded in the file, in **UTC**, and each step also has the time since the capture started. When the file has no date, only that time appears, and the page says so.

### Packets: fact, example or context

Each packet that is cited says what it is worth:

- [[ic.p.fact]]: this packet shows it.
- [[ic.p.many]] The fact is in the group.
- [[ic.p.context]] The packets are where to look, not the proof.

### "Not seen" has three meanings

- [[is.missing]]: the capture could show it, and it is not there.
- [[is.partly]]: do not count on it.
- [[is.unknown]]: for example, because the traffic is encrypted.

## Your review

You decide, and the page records it:

| State | When to use |
|---|---|
| [[is.v.none]] | You have not looked yet |
| [[is.v.more]] | You need a log, a ticket or a person |
| [[is.v.yes]] | You have a proof, also outside the capture |
| [[is.v.no]] | There is an innocent explanation |

Write the reason and the source in the note. Your decision goes to the [reports](reports) and to the manifest, **apart from what the packets show**, so that whoever reads it can tell one from the other.

## Buttons

- [[x.see]] opens the traffic of the incident.
- [[gm.graph]] shows the machine and its links. See [Investigation graph](graph).
- [[hi.card]] opens its card in [Assets](assets).
