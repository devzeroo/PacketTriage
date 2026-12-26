title: Signatures
lead: Everything PacketTriage looks for, what matched in this capture, and how much of each check the capture allowed.
open: signatures
texts: g1. c. bd.s. bd.t. bd.c.
code: src/sigs.js

A signature is a known problem, with the way to recognize it in the packets. There are {{signatures}}, in {{groups}} groups.

![The Signatures screen](tour:signatures)

## What the numbers mean

| State | Meaning |
|---|---|
| [[g1.hit]] | It was found. Open it to read the evidence, or go to its case |
| [[g1.clear]] | It was checked and did not occur |
| [[g1.na]] | The capture does not have the traffic that it needs. The rule says what is missing |
| [[bd.s.partt]] | It was checked on a part of the traffic only, so "not found" is weaker here. These are already counted in the first two, so do not add them to the total |

> [!NOTE]
> [[g1.clear]] and [[g1.na]] are very different. The first one is an answer. The second one is a question that this capture cannot answer.

## Find a signature

[[bd.s.cat]] lists all of them, and what matched comes first, by severity. Search by name, code, protocol or symptom, such as `certificate`, `PT-DNS-001` or `slow`. A number at the top shows only its signatures, [[bd.s.ponly]] shows the ones checked in part, and [[bd.s.reset]] brings back the whole list.

| Column | What it says |
|---|---|
| [[bd.s.st]] | [[bd.t.hit]], [[bd.t.clear]] or [[bd.t.na]] |
| [[bd.cov]] | How much of what the rule needs is in the capture: [[bd.c.full]], [[bd.c.part]] or [[bd.c.na]]. It says [[bd.c.review]] when the rule matched on complete traffic, and what is left is for you to check it |

## The selected rule

Click a line to see, on the right, its code, what it looks for, how many packets and conversations it matched, and what the result means. When it was checked in part, the reason is there, with a link to the [quality of the evidence](evidence-quality).

- [[bd.s.see]] opens [Traffic](traffic) with only the conversations it matched.
- [[bd.s.where]] lists its cases. Click one to open it in [Diagnosis](diagnosis). The first 50 are shown, and [[x.more]] brings the others.
- [[bd.s.group]] shows the other signatures of the same group.

## The groups

{{groupsTable}}

## The library of detections

The [library](site:library.html) describes each signature on its own page: a permanent code such as `PT-DNS-001`, how it decides, with the limits, what else can look the same, a sample to download, and what to expect. [How often it is right](repo:library/ACCURACY.md) has the false alarms and the misses that were measured. Use the code in a ticket or in a report: it never changes and is never used for something else.

## Your own

[[ru.t]], at the top of this screen, turns what matters in your network into signatures. See [Custom rules](rules).
