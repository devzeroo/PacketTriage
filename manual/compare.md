title: Compare two captures
lead: One capture from when it worked and one from after the change. Which services failed, got slower, disappeared or are new.
open: compare
texts: cm. m. r. z. u. h. s.ip s.net s.cl s.port l0. bd.m.
code: src/compare.js

![The Compare screen, before and after a change](tour:compare)

## How to use it

1. Open [[t5]] and choose [[cm.ba]].
2. Give the capture from when it worked to [[m.a]], and the one from after to [[m.b]]. [[m.swap]] changes the sides.
3. Read the verdict and the table, the worst first.

No captures at hand? The screen opens with an example: a firewall was replaced and an ERP moved to a new server. [[m.ex]] brings it back.

> [!TIP]
> A fair comparison needs the same point of the network, the same filter and the same steps on both sides. See [Before and after a change](capturing#before-and-after-a-change).

## The verdict

The line below the two captures says whether the change passed, and how many services are in each state. [[bd.m.why]] has the reasons, and the services that must be looked at by hand. The limits are yours: see [Approve a change](validate).

| Number | What it counts |
|---|---|
| [[bd.m.fail]] | Services that do not work after the change |
| [[bd.m.degr]] | Services that work, slower or with more loss than the limit |
| [[bd.m.pass]] | Services measured on both sides, within the limits |
| [[bd.m.other]] | Services that are new, that did not appear after the change, or with too little traffic to measure |

Click one to see only its services.

## The table

Each line is a service of a server, with all its clients, before and after: how many conversations worked, the first reason of the failures, and the time that changed. Search by service or address, or click the title of a column to sort. When a server moved, the line shows the old address too.

At the end, [[bd.m.all]] compares the two captures as a whole.

## Client by client

Click a service to open it. Each part is an integration, with its clients, and both sides are drawn.

| Result | Meaning |
|---|---|
| [[r.broke]] | It worked before and fails now |
| [[r.newfail]] | It did not exist before and already fails |
| [[r.worse]] | It takes longer, or loses more |
| [[r.gone]] | It was there before and does not appear now |
| [[r.new]] | It did not exist before |
| [[r.better]] | It works better than before |
| [[r.same]] | No relevant difference |

[[r.gone]] is not always bad. It may have stopped, changed address, or just not been used in the second capture.

Below each problem is a suggestion made from the packets, such as "the server still answers on another port, so it is up. The suspect is a missing firewall rule". When a server fails because **its own** database is unreachable, it says that it is probably a consequence.

When several broken services share a server, a network or a port, [[bd.m.why]] says it. Fix that first.

## What changed underneath

[[u.t]] lists the differences that often explain the ones above:

- A name that points to another server
- A path with more or fewer routers
- Another device behind the same address (MAC)
- A smaller packet size (MSS), which suggests a tunnel
- Another TLS version or another certificate

## Go on

- [[bd.m.x]] saves a report in HTML, PDF or JSON. [[m.rep]], in the same place, copies the comparison as text.
- [[m.topo]] shows the changes in the [investigation graph](graph).
- [Approve a change](validate) explains the limits behind the verdict, and how to change them.
