title: Two capture points
lead: The same traffic, captured at the same time in two places: where packets are lost, held or changed.
open: compare
texts: pt.
code: src/points.js

![Two capture points](media:points)

## When to use it

- "The firewall is dropping packets." Capture on both sides of it.
- "The link of the provider loses packets." Capture at both ends.
- "The delay is on the way or on the server?" Capture next to the client and next to the server.

## How to do it

1. Start both captures, and only then repeat the problem. Only the time in which **both** were capturing counts.
2. Open [[t5]] and choose [[cm.pt]].
3. Give one capture to [[pt.a]], such as next to the client, and the other to [[pt.b]], such as next to the server.

The clocks do not need to be equal. PacketTriage measures the difference and discounts it.

## How packets are paired

Each packet of A is looked for in B by what does not change on the way, so it works through address translation (NAT) and through routers. The page says how many conversations were seen at both points, and how many of them passed through translation.

## The results

| Section | What it shows |
|---|---|
| Packets lost | How many left one point and did not arrive at the other, in each direction |
| [[pt.p50]], [[pt.p95]], [[pt.max]] | How long the packets took between the points |
| [[pt.seg]] | How much of the time is before A, between the points and after B |
| [[pt.ch]] | TTL, addresses, MSS, window scale, selective acknowledgment, sequence numbers, VLAN, priority |
| [[pt.rows]] | The conversations with loss or delay |
| [[pt.only]] | Traffic that never reached the other point: blocked, sent another way, or created on the way |

## How to read the delay

- Two clocks cannot be compared perfectly. The delay of each direction assumes that the **fastest** packets take the same time both ways.
- With traffic in one direction only, the smallest delay cannot be told apart from the difference of the clocks. The page then shows the excess over the fastest packet, and says so.
- When one clock runs faster than the other, the page says how much.

## Lost, or not captured?

A capture can also lose packets, when the machine is busy. When a packet is missing at B and the conversation goes on as if it had arrived, the network did deliver it. Read the notes of each capture in [Quality of the evidence](evidence-quality).

A device that ends the connection and opens another one, such as a proxy or a load balancer, cannot be paired. The TTL and the sequence numbers show it.

## In the command line

```bash
node packettriage.js points client-side.pcap server-side.pcap
```
