title: Reports
lead: Identify the case, keep your notes, and export a report, a manifest and tables that someone else can check.
open: reports
texts: rx. rp. ev. ri.bad ri.other ri.big ri.edited ri.none ri.any ri.okx ri.ok lg.
code: src/report.js src/pdf.js src/hash.js

![The Reports screen](tour:reports)

> [!WARNING]
> **The case and the notes stay only in this open page.** Export before you close it. To go on later, open the same capture and [bring the notes back](#bring-the-notes-back).

## The case

Fill in [[rp.num]], [[rp.who]] and [[rp.note]]. They go to every report.

## The evidence file

| Data | What it is for |
|---|---|
| Name, size and date of the file | To identify it |
| **SHA-256** | To prove that two copies are the same file |
| First and last packet | The period, in UTC |
| [[ev.engine]] | The version of PacketTriage |
| [[ev.rules]] | To repeat the analysis with exactly the same program |

When several files were opened as one, each one has its own hash. The original file is only read, never changed.

## What goes into the report

- [Where to start](diagnosis#where-to-start)
- The findings, in the same order as on the screen, with evidence, causes, next steps, Wireshark filters, and [what each one rests on](diagnosis#what-it-rests-on)
- The [quality of the evidence](evidence-quality)
- The [incidents](incidents), with your review apart from what the packets show
- [[rp.marks]], from the timeline and from the graph
- Assets, timeline and external connections
- [[rp.log]]: what was opened, analyzed, searched, exported and shown, with the time

Passwords and tokens are covered.

## Export

| Button | For what |
|---|---|
| [[rx.html]] | To read and to send. One file, with everything inside |
| [[rx.pdf]] | To attach to a ticket or a process |
| [[rx.json]] | For another program, or to check the case later. It has the packets of each finding, what could be verified about each machine, and [what you declared](assets#your-network). It carries its own hash |
| [[rx.md]] | To paste in a wiki or in an issue |
| [[rx.hosts]], [[rx.time]], [[rx.ext]] | Tables for a spreadsheet |
| [[rx.anon]] | The capture, without addresses, names and contents. See [Export and anonymize](export#anonymize) |

> [!NOTE]
> Reports hold addresses and names of your network. Send them only to those who may see them.

## Bring the notes back

[[rp.back]] reads a manifest that you exported before, and puts bookmarks, notes and reviews in place. The capture has to be the same, by its SHA-256.

If the manifest was changed after it was exported, or has no hash, the notes only come back when you confirm, and the activity log says so.

## Chain of custody

The hash, the version and the log make the work easier to trace. They **do not replace the formal procedures** of acquisition, chain of custody and expert validation. See [Trust, but verify](trust-but-verify#using-it-in-an-investigation).
