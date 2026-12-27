title: Diagnosis
lead: What is wrong, how sure it is, what to verify now, and the packets behind it. One case at a time.
open: diagnosis
texts: d. dc. dv. v. bs. prf. ty. st. sv. sl. q.see q.go q.sigs x.see bd.an bd.case bd.d bd.cases bd.root bd.crit bd.critd bd.warn bd.warnd bd.sec bd.secd bd.rc bd.rcd bd.queue bd.total bd.of bd.find bd.all bd.empty bd.notes bd.sel bd.b. bd.verify bd.ev bd.pk bd.cv bd.inc bd.in bd.i. bd.cov bd.lim bd.nolim bd.open bd.add bd.added bd.more hd.
code: src/analyze.js src/order.js src/proof.js src/finds.js src/ui-board.js

![The Diagnosis screen](tour:diagnosis)

Your own capture opens on this screen, with the first case to look at already open.

## The numbers at the top

| Number | What it counts |
|---|---|
| [[bd.crit]] | Something does not work |
| [[bd.warn]] | It works, with a risk, a delay or a waste |
| [[bd.sec]] | It resembles an attack, or it is an open door. [[bd.secd]] |
| [[bd.rc]] | Cases that may have the same origin. See [Root cause](root-cause) |

Click one of the first three to see only its cases, and again to see all. The last one opens the groups.

When nothing was found, the page says so together with its limit: it is only valid for what passed through the capture point.

The buttons at the top right change the view: [[bd.root]] and [[dv.perf]], which has the times and the speed. See [Performance](performance). [[bd.cases]] comes back to the queue.

## The case queue

Each case is one problem, with all the conversations that show it. The line has the [type](#types-of-finding), the name of the [signature](signatures), the machine and the time.

### Where to start

**Start with the first case of the queue.** The order is always the same:

1. An incident with strong signs of an attack.
2. The first cause of what is broken, because fixing it may fix the others.
3. What is broken on its own.
4. An incident with weaker signs.
5. The first cause of what needs attention, and then the rest.

A note never comes first. The [reports](reports), the [command line](command-line) and the summary for [Flima AI](flima-ai) follow this same order.

### Find a case

- Type an address, the name or the code of a signature, or a word of the case.
- [[st.6]] shows only the signs of attack or exposure. [[bd.all]] goes back.
- Notes stay out of the queue. A link at the end of it shows them, and the search always looks in them too.

A queue with more than 200 cases is shown in pages.

### Severity

| Severity | Meaning |
|---|---|
| **Broken** | Something that should work does not, or a machine shows strong signs of an attack |
| **Attention** | It works, but with a risk, a delay or a sign that deserves a check |
| **Note** | Good to know. It may be normal in your network |

### Types of finding

Severity says how serious a finding is. The type says what kind of statement it makes.

| Type | What it says |
|---|---|
| [[ty.fault]] | [[ty.fault.d]] |
| [[ty.perf]] | [[ty.perf.d]] |
| [[ty.hypo]] | [[ty.hypo.d]] |
| [[ty.behave]] | [[ty.behave.d]] |
| [[ty.expose]] | [[ty.expose.d]] |
| [[ty.event]] | [[ty.event.d]] |
| [[ty.limit]] | [[ty.limit.d]] |

## Inside a case

![A case, with what to verify and what it rests on](media:case)

At the top are the type, what the case rests on, the name, the machine and the time. The box says what was seen in this capture, and what kind of statement it is.

### What to verify

[[bd.verify]] has the steps, in the order in which they save time. Commands are written to be copied.

### Text hidden in the headers

Two signatures find letters in numbers that should mean nothing: `PT-SEC-085`, in the first sequence number of TCP, and `PT-SEC-086`, in the identification of IP. Their cases have one more part, [[hd.t]].

- It starts covered, because it may be a password. [[cr.show]] uncovers it, [[cr.hide]] covers it again, and opening another case covers it too. The activity log of the [reports](reports) says that it was shown.
- [[hd.s]] appears when the letters were in hexadecimal, Base64 or ROT, such as ROT13. It is the most likely reading, and not a certainty. The case says which one it was.
- [[hd.raw]] has the letters with nothing changed, up to 4,000 of them. When they look like Base64 and what is inside does not read as text, it may have been encrypted before.
- Reports, the command line and Flima AI say that there is a text, how long it is and how it was written. They do not receive the text.

### What it rests on

The mark beside the type separates what the packets show from what was concluded:

| Mark | What it says |
|---|---|
| [[bd.b.seen]] | The fact is written in the packets |
| [[bd.b.deduced]] | The packets fit it, and something else could look the same. An answer that never came is always inferred |
| [[bd.b.open]] | Part of the traffic is missing from this capture, or contradicts itself, and that alone could explain it |

Below the steps, a few lines sum it up:

- [[bd.ev]]: how many packets and conversations are behind it. Click it to open them.
- [[d.who]]: the machines that felt it, when they are not the one in the title.
- [[bd.inc]]: the [incident](incidents) that has this case as one of its signs.
- [[bd.in]]: how sure it is, and whether it still has to be confirmed. See [what the levels mean](trust-but-verify#what-the-levels-of-confidence-mean).
- [[bd.cov]]: [[bd.lim]] leads to the [quality of the evidence](evidence-quality), when something in the capture weakens the conclusion.

### Buttons

| Button | What it does |
|---|---|
| [[bd.open]] | Opens the first packet that shows it. See [Packets](packets#one-packet) |
| [[bd.add]] | Marks the case. It goes to the bookmarks of the [reports](reports), which can also be exported with only what you marked |
| [[dv.root]] | Appears when the case belongs to a group. See [Root cause](root-cause) |
| [[x.see]] | Opens [Traffic](traffic) with only the conversations of this case |
| [[d.prev]], [[d.nextc]] | The arrows at the top. They follow the queue |
| [[kn.mine]] | In a suspicious behavior. Takes you to [your network](assets#your-network), to say that this machine is a scanner, a backup, a monitor or one of administration |
| [[b.wrong]] | Opens an issue with the name of the signature and the version. No address or packet is sent |

### Likely causes and related cases

[[bd.more]] opens to show:

- [[d.cause]]: the most common comes first. They are what usually causes this problem, not what was proved here.
- [[d.plain]]: the explanation for whoever has never seen this problem.
- [[d.rel]]: the cases that share machines or conversations with this one. When one may be the effect of another, it says so.
- [[d.words]]: a short definition of each technical term.

### Evidence in the packets

[[dc.ev]] opens to show:

- [[d.exp]] and [[d.seen]], side by side: how the exchange works when all is well, and how it was in this capture.
- [[prf.t]]: the packets by their number in the file. Click one to open it. [[prf.copy]] shows the same packets in Wireshark. The line also says what they are worth: the fact itself, a few among many, or the ones left with no answer.
- [[d.first]]: the conversations where it happened. Click one to see it, or [[d.convo]].
- [[d.when]] and [[d.who]].
- [[d.sure]]: what raised or lowered the confidence in this capture.
- [[d.ws]]: copy it and paste it in Wireshark, over the same file. [[xp.case]] writes a smaller capture. See [Export and anonymize](export).

## Is it the network or the application?

[[sl.t]] compares two times for each service: the time that the network takes, in blue, and the longest that the server kept someone waiting, in orange. When they are far apart, the delay is in the application. The scale is logarithmic. [Performance](performance) has the details.

## In a command

`node packettriage.js analyze capture.pcap` writes the same cases, with the same texts. See [Command line](command-line).
