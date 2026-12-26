title: Signatures
lead: Everything PacketTriage looks for, what matched in this capture, and what could not be checked.
open: signatures
texts: g1. c.
code: src/sigs.js

A signature is a known problem, with the way to recognize it in the packets. There are {{signatures}}, in {{groups}} groups.

![The Signatures screen](tour:signatures)

## What the numbers mean

| State | Meaning |
|---|---|
| [[g1.hit]] | It was found. Open it to read the evidence, or go to its case |
| [[g1.clear]] | It was checked and did not occur |
| [[g1.partl]] | It was checked on a part of the traffic only, so "not found" is weaker here |
| [[g1.na]] | The capture does not have the traffic that it needs. The line says what is missing |

> [!NOTE]
> [[g1.clear]] and [[g1.na]] are very different. The first one is an answer. The second one is a question that this capture cannot answer.

## Find a signature

Search by name, protocol or symptom, such as `certificate`, `kerberos` or `slow`. Choose a group on the left, or a state above the list. What matched comes first, by severity.

Open a line to read what it looks for, what appeared, the usual causes and the next step. [[g1.dx]] goes to the case in [Diagnosis](diagnosis). When a signature matched many times, the first 50 are shown, and [[x.more]] brings the others.

## The groups

{{groupsTable}}

## The library of detections

The [library](site:library.html) describes each signature on its own page: a permanent code such as `PT-DNS-001`, how it decides, with the limits, what else can look the same, a sample to download, and what to expect. [How often it is right](repo:library/ACCURACY.md) has the false alarms and the misses that were measured. Use the code in a ticket or in a report: it never changes and is never used for something else.

## Your own

[[ru.t]], at the end of this screen, turns what matters in your network into signatures. See [Your own rules](rules).
