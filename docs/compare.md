# Compare before and after

What a change broke, a verdict against your limits, and two capture points. [All the guides](README.md)

Capture when everything works. Capture again after the change, repeating the same steps. PacketTriage lines up every integration and tells you which ones **broke**, got **slower**, **disappeared** or are **new**.

It also looks underneath, at what usually explains the damage: a name that points to another server, a longer path, a smaller MSS, a different MAC address, another certificate. When a service fails because its own database is unreachable, it says so.

**Approve or reject the change.** Each service is measured the same way on both sides, with rates and percentiles, so captures of different lengths can be compared. You set how much worse is acceptable and which services must work, and get a verdict with the reason of each one, in HTML, PDF or JSON.

**Keep a baseline.** Save how the good capture behaves in a small JSON file, without packets, and compare with it months later.

**Two points, same moment.** Capture on both sides of a firewall or a link at the same time. PacketTriage pairs the packets, even through address translation, discounts the difference of the clocks, and shows how many were lost in each direction, how long they took and what was changed on the way: TTL, addresses, MSS, window scale, VLAN.
