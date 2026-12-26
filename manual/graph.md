title: Investigation graph
lead: Follow the evidence between addresses, names, certificates, findings and indicators, and open the packets behind each line.
open: graph
texts: gr. gz. tp. t.router t.noip t.samelink t.onpath
code: src/graph.js src/graph-view.js src/graph-iso.js

![The investigation graph, by zones](tour:graph)

## Three views

| View | What it answers |
|---|---|
| [[gz.v.talk]] | Who talks to whom, through which service |
| [[gz.v.path]] | Which router leads out, who is on the same link as the capture, and how many hops away each network is |
| [[gz.v.diff]] | What broke, got worse, is gone or is new between the two captures of [Compare](compare) |

## Conversations

Networks become areas, and similar addresses become one block, such as "31 web servers". What has a serious finding gets a block of its own, so that it does not disappear in the crowd.

- **Click a block** to see its links, with the service of each one.
- **Click it again** to open it and see each address.
- The light on a line runs from who started the conversation.
- Red lines have a **Broken** finding. Orange ones have an **Attention**. A dashed line is [inferred](#observed-or-inferred).

### Other layouts

[[gr.lay]] changes the drawing: [[gr.l.zone]], [[gr.l.link]] or [[gr.l.kind]]. In the last two, each entity is a circle:

| Entity | What it is |
|---|---|
| [[gr.n.host]] and [[gr.n.ext]] | A machine |
| [[gr.n.name]] | From DNS, TLS or HTTP |
| [[gr.n.cert]] | Two are the same only when their whole content is the same |
| [[gr.n.find]] | A case of [Diagnosis](diagnosis) |
| [[gr.n.ioc]] | From your list in [Security](security#indicators) |

They start with 250 entities, the strongest first. [[gr.more]] goes up to 1,000 entities and 5,000 relationships. What is left out is counted on the screen.

## Observed or inferred

This is the most important thing to read in a line:

- [[gr.seen]], a full line: it is in the packets, and the inspector opens them.
- [[gr.inf]], a dashed line: PacketTriage concluded it, and the inspector says why.

A name resolves to an address only when a DNS answer in the capture says so. Otherwise the line says [[gr.e.at]], and is inferred.

## The inspector

Select an entity or a line to see its data, its packets and its neighbors. From there:

- [[gr.star]] keeps it in the [reports](reports).
- [[gr.exp]] brings all its neighbors to the screen.
- [[gr.asset]], [[gr.map]] and [[gr.dx]] go to the other screens.

## Filter and search

Search an address, a name, a certificate or a finding, and press `Enter` for the first match. Choose a severity, or click an entity type to hide it. [[gr.sel]] shows only what is around the selection, and [[gr.all]] goes back. [[gr.reset]] clears the filters, and [[gr.fit]] brings the whole drawing back to the screen.

## Path

It is deduced from the MAC addresses, the TTL and ICMP. Several addresses behind one MAC mean a router. The number of hops is an estimate from the TTL that arrived. Addresses without a MAC in the capture are counted and not drawn.

![The path view](media:path)

## Save

[[gr.png]] saves the drawing. [[gr.json]] and [[gr.csv]] save the entities and relationships that the filter selects, also the ones that were not drawn.

[[gr.tab]], below the drawing, has the same content as text, for the keyboard and for screen readers.
