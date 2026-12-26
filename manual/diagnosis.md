title: Diagnosis
lead: What is wrong, how sure it is, what to do now, and the packets that prove it. One case at a time.
open: diagnosis
texts: d. dc. dv. v. bs. prf. ty. st. sq. ss. sv. sl. q.see q.go q.sigs tl.go x.see
code: src/analyze.js src/order.js src/proof.js src/finds.js

![The Diagnosis screen](tour:diagnosis)

Your own capture opens on this screen, at the place to start.

## The summary

At the top, three numbers answer [[d.t]]:

- **Broken**: something does not work.
- **Deserves attention**: it works, with a risk, a delay or a waste.
- **Signs of attack or exposure**: it resembles an attack, or it is an open door.

### Where to start

[[dv.start]] names one place to begin, says why, and gives the first thing to check. [[dv.then]] has the next two. The order is always the same:

1. An incident with strong signs of an attack.
2. The first cause of what is broken, because fixing it may fix the others.
3. What is broken on its own.
4. An incident with weaker signs.
5. The first cause of what needs attention, and then the rest.

A note never comes first. The list of cases, the [reports](reports), the [command line](command-line) and the summary for [Flima AI](flima-ai) follow this same order.

When nothing was found, the page says so together with its limit: it is only valid for what passed through the capture point. If the capture could not show everything, a line leads to the [Quality of the evidence](evidence-quality).

## Where it breaks

The strip follows a connection, in the order in which things have to work:

| Stage | The question |
|---|---|
| [[st.1]] | [[sq.1]] |
| [[st.2]] | [[sq.2]] |
| [[st.3]] | [[sq.3]] |
| [[st.4]] | [[sq.4]] |
| [[st.5]] | [[sq.5]] |
| [[st.6]] | [[sq.6]] |

Click a stage to see only its cases. Start from the first stage with a problem: a fault there often explains the ones after it. A stage that is not in the capture says so, instead of showing green.

## Three tabs

- [[dv.cases]], described here.
- [[dv.root]], which links the cases that may have the same origin. See [Root cause](root-cause).
- [[dv.perf]], with the times and the speed. See [Performance](performance).

## The list of cases

Each case is one problem, with all the conversations that show it. Order the list with [[d.bysev]], [[d.bytype]] (see [the types](#types-of-finding)) or [[d.bytime]]. By priority, the groups are what is broken, what deserves attention, security and notes, and security comes first when an incident has strong signs. A list with more than 200 cases is shown in pages.

[[tl.go]] opens the [timeline](security#timeline). [[d.report]] copies the diagnosis as text, to paste in a ticket.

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

![A case, with what to do and what it rests on](media:case)

At the top are the title, what was seen in one sentence, [[d.who]], [[d.when]], [[d.sure]] and the type. [[d.sure]] opens to show what raised or lowered the confidence in this capture. See [what the levels mean](trust-but-verify#what-the-levels-of-confidence-mean).

### What it rests on

[[bs.t]] separates what the packets show from what was concluded:

| It rests on | What it says |
|---|---|
| [[bs.seen]] | The fact is written in the packets |
| [[bs.deduced]] | The packets fit it, and something else could look the same. An answer that never came is always inferred |
| [[bs.open]] | Part of the traffic is missing from this capture, or contradicts itself, and that alone could explain it |

[[prf.t]] lists them by their number in the file. Click one to [open it](packets#one-packet). [[prf.copy]] shows the same packets in Wireshark. The line also says what they are worth: the fact itself, a few among many, or the ones left with no answer.

### What to do

- [[d.next]]: the steps, in the order in which they save time. Commands are written to be copied.
- [[d.cause]]: the most common comes first. They are what usually causes this problem, not what was proved here.
- [[d.plain]]: the explanation for whoever has never seen this problem.
- [[d.words]]: a short definition of each technical term.

### Evidence in the packets

- [[d.exp]] and [[d.seen]], side by side: how the exchange works when all is well, and how it was in this capture.
- [[d.first]]: the conversations where it happened. Click one to see it, or [[d.convo]].
- [[d.ws]]: copy it and paste it in Wireshark, over the same file.

### Buttons

| Button | What it does |
|---|---|
| [[x.see]] | Opens [Traffic](traffic) with only the conversations of this case |
| [[xp.case]] | Writes a smaller capture. See [Export and anonymize](export) |
| [[kn.mine]] | In a suspicious behavior. Takes you to [your network](assets#your-network), to say that this machine is a scanner, a backup, a monitor or one of administration |
| [[b.wrong]] | Opens an issue with the name of the signature and the version. No address or packet is sent |
| [[d.prev]], [[d.nextc]] | Follow the list |

[[d.rel]] lists the cases that share machines or conversations with this one, and says when one may be the effect of another.

## Is it the network or the application?

[[sl.t]] compares two times for each service: the time that the network takes, in blue, and the longest that the server kept someone waiting, in orange. When they are far apart, the delay is in the application. The scale is logarithmic. [Performance](performance) has the details.

## In a command

`node packettriage.js analyze capture.pcap` writes the same cases, with the same texts. See [Command line](command-line).
