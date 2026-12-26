title: Traffic
lead: Watch the capture as it happened, filter it, and reach the conversations and packets behind every number.
open: traffic
texts: f. s. q. vw vw. vd. j. tr. g0. cv. k.aria
code: src/app.js src/follow.js src/verdict.js

The app starts here, with an example playing. Your own capture opens in [Diagnosis](diagnosis), and this screen is one click away. At the top are the filters, then the numbers, the timeline, the animation, and a table with the same content. Everything follows the same filter.

![Packets crossing the network, with the failures in red](tour:traffic)

## Filters

| Control | What it does |
|---|---|
| [[f.bad]] / [[f.all]] | Hides or shows the packets without a problem |
| [[f.q]] | Text described below |
| [[f.proto]] | TCP, UDP, ICMP, ARP and others |
| [[f.sit]] | [[s.fail]], [[s.warn]], [[s.ok]] or [[s.na]] |
| [[px.if]] | Appears when the file has more than one interface |
| [[xp.b]] | Writes a capture with what is on the screen. See [Export and anonymize](export) |

The filter understands these forms:

| You type | It shows |
|---|---|
| `10.20.0.30` | Conversations of this address |
| `10.20.0.0/24` | Conversations of this network (IPv4) |
| `10.20.0.` | Addresses that start like this |
| `10.20.0.30:443` | This address at this port |
| `[2001:db8::10]:443` | The same, for IPv6 |
| `443` | Any conversation at this port |
| `https`, `dns`, `tcp` | A service or a protocol |
| `intranet` | Part of a name of a server, or of the reason of a failure |
| `-192.168.10.0/24` | Hides what matches. The `-` works with every form |

Words separated by a space must all match: `10.20.0.30 -443` shows what this address does outside port 443.

> [!TIP]
> Click an address in the animation to filter by it. When another screen brings you here, a line says what is being shown. [[tr.all]] goes back to the whole capture.

## The numbers

Four buttons count the conversations by status: failing, with alerts, healthy and unclear. **Click one to see only those.** Beside them is how many conversations have already started.

The numbers go **up to the current instant** of the timeline. Move it to the end to count the whole capture.

## The status of a conversation

| Status | Meaning |
|---|---|
| [[s.fail]] | It did not do its work: no answer, refused, cut, or an error said by the protocol |
| [[s.warn]] | It worked, with something wrong on the way: slow, resent, unstable |
| [[s.ok]] | It opened, exchanged data and closed, or was still open, without a problem |
| [[s.na]] | The capture does not show enough to tell. For example, only one direction was captured |

## The timeline

It is a bar with the volume over time and the failures in red. Drag it to choose the instant. [[x.play]] runs the capture. The speed is automatic, so that a long capture can be watched in a short time, or fixed from the list beside it. The keyboard works too: `Space`, arrows, `Page Up`, `Page Down`, `Home` and `End`.

## Three ways to watch

### Packets

Each dot is a packet. The client is on the left, the server on the right. A packet that nobody answers blows up in the middle. A refused one comes back in red. A slow one flies slower and turns pink. In a busy capture one dot stands for several packets, and the screen says how many.

### Flow

Who talks to whom, as ribbons. The thicker, the more packets. Failures are red, and a ribbon is cut when nobody answered. Click an address to filter.

![The Flow view](media:flow)

### Journey

Each block is one conversation. It goes through the stages in order (local network, DNS, path, server, application) and stays where something went wrong. Click a stage to see only its conversations. It is the fastest way to answer "at which point does it stop?".

![The Journey view](media:journey)

## The table

Below the animation, choose between [[px.conv]] and [[px.pk]].

- **Conversations** shows status, client, server, protocol, start, packets, volume, round trip and the reason of the status. Open one to see its dialogue.
- **Packets** shows the packets of the same filter, one by one.

Both are described in [Packets and conversations](packets).
