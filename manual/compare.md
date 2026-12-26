title: Compare two captures
lead: One capture from when it worked and one from after the change. Which integrations broke, got slower, disappeared or are new.
open: compare
texts: cm. m. r. z. u. h. s.ip s.net s.cl s.port l0.
code: src/compare.js

![The Compare screen, before and after a change](tour:compare)

## How to use it

1. Open [[t5]] and choose [[cm.ba]].
2. Give the capture from when it worked to [[m.a]], and the one from after to [[m.b]]. [[m.swap]] changes the sides.
3. Read the list, the worst first.

No captures at hand? [[m.ex]] shows a firewall replaced and an ERP moved to a new server.

> [!TIP]
> A fair comparison needs the same point of the network, the same filter and the same steps on both sides. See [Before and after a change](capturing#before-and-after-a-change).

## What each line says

A line is an integration: a client, a server and a service. Both sides are shown.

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

Below each problem is a suggestion made from the packets, such as "the server still answers on another port, so it is up. The suspect is a missing firewall rule". When a server fails because **its own** database is unreachable, the line says that it is probably a consequence.

When several broken lines share a server, a network or a port, the page says it at the top. Fix that first.

## By client or by service

[[m.int]] shows each pair of machines. [[m.svc]] joins all the clients of the same service, which is better when the clients are not the same in the two captures. The page changes to it by itself when no client is in both.

## What changed underneath

[[u.t]] lists the differences that often explain the ones above:

- A name that points to another server
- A path with more or fewer routers
- Another device behind the same address (MAC)
- A smaller packet size (MSS), which suggests a tunnel
- Another TLS version or another certificate

## Go on

- [[m.topo]] shows the changes in the [investigation graph](graph).
- [[m.rep]] copies the comparison as text.
- [Approve a change](validate) turns it into a verdict with limits.
