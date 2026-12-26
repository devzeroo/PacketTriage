title: Quality of the evidence
lead: What this capture lets you conclude, and what it does not, in seven points, before you write a conclusion.
open: reports
texts: q.t q.d q.k. q.s. q.file. q.capture. q.time. q.direction. q.content. q.tcp. q.origin. qe. note.
code: src/quality.js

It is in [[t8]], [[bd.r.q]]. [[bd.lim]], in a case of [Diagnosis](diagnosis), also leads here. **It is not a grade**, and it does not say that the file is authentic.

## The seven points

| Point | The question |
|---|---|
| [[q.k.file]] | Was the file read without errors in its structure? |
| [[q.k.capture]] | Did the capture miss packets? |
| [[q.k.time]] | Can you trust the order, the durations and the date? |
| [[q.k.direction]] | Were both the requests and the answers captured? |
| [[q.k.content]] | How much was encrypted, or saved without the full content? |
| [[q.k.tcp]] | Could the content of the connections be put together, without gaps and without two versions? |
| [[q.k.origin]] | Who captured it, and was it changed? The file cannot prove this |

## The states

| State | Meaning |
|---|---|
| [[q.s.supported]] | Nothing in this point weakens a conclusion |
| [[q.s.limited]] | Some conclusions are not possible. The line says which |
| [[q.s.inconsistent]] | Parts of the evidence contradict each other |
| [[q.s.not_measured]] | The capture has no way to show it |
| [[q.s.not_applicable]] | There is no such traffic in the capture |

Click a point to read what you **can** and **cannot** conclude, with the reasons and the numbers.

## Why it matters

| If you see | Do not write |
|---|---|
| Missing packets | "The server never answered" |
| Only one side captured | "There was no answer" |
| A clock that jumped | "It took 40 seconds" or "this came before that" |
| No date in the file | A date from the capture |
| Encrypted conversations | "Nothing else was transferred" |
| Two versions of the same content | "The server received this" |

## Signatures evaluated in part

When a [signature](signatures) depends on something that is limited, such as a missing answer, a time or a readable content, its coverage is [[bd.c.part]]. Its "not found" stands on a part of the traffic only. [[bd.r.part]], at the end of the list, says how many there are, and [[bd.r.cov]] shows them.

## How to get a better capture

[Make a good capture](capturing) has the rules. In short: whole packets, both directions, from before the problem, on a machine that is not overloaded.
