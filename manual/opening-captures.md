title: Open captures
lead: Formats, several files at once, very large captures, and what the messages at the top mean.
texts: o. x. mf. mo. note. err.
code: src/decode.js src/job.js src/netflow.js

Click [[x.open]] and choose a file, drop it anywhere on the page, or paste text. In the installed app, captures can also be opened from the file manager.

## Formats

| Format | Notes |
|---|---|
| `.pcap`, `.cap` | Also with time in nanoseconds |
| `.pcapng` | Also with several interfaces, comments, and TLS keys inside |
| `.pcap.gz`, `.pcapng.gz` | Opened without extracting |
| Text of `tcpdump -n` | Pasted. Less detail |

**Tunnels are opened** when they are not encrypted: VXLAN, Geneve, GRE, IP inside IP, 6in4, the header of IPsec AH, and ERSPAN. The conversation inside is analyzed like any other. IPsec ESP and WireGuard stay closed. Captures of Wi-Fi in monitor mode are not supported.

## Several files as one

Choose several files at once, such as those of a ring buffer. They are read as one capture, in the order of their clocks. A packet that is in more than one of them is counted once. When the files come from different machines, their clocks may differ, and the app says so where the order matters.

## Paste text

In the window of [[x.open]], paste the output of `tcpdump -n` and click [[o.go]]. Text has no TLS names, HTTP or MAC addresses, and it cannot be joined with other files. [Search](search), [Files](files), [E-mails](emails) and [Credentials](credentials) need the content of the packets, so they stay empty.

## Large captures

There is no limit on file size: the file is read in parts. The analysis covers up to **{{maxPackets}} packets in detail**. The rest is counted without detail, and appears in [Traffic](traffic) as [[mo.t]]:

- The chart shows the whole capture. In blue, what is analyzed in detail. In red, slices with cut connections or errors.
- **Drag on the chart**, or fill in [[mo.from]] and [[mo.to]], and click [[mo.go]] to choose another part.
- [[mo.bad]] and [[mo.top]] help you pick the part that matters.

In a test in Chrome, a 3.9 GB capture with 6 million packets opened in about a minute and a half and used up to 2.7 GB of memory. A capture with more than about a million conversations, such as a flood or a wide scan, reaches the memory limit of the browser earlier. See [Limits](limits).

[[x.stop]] interrupts an analysis at any time.

## Messages about the file

| Message | What it means |
|---|---|
| Damaged in some places | The packets around the damage were lost, and the rest was read |
| Nothing was recorded in some stretches | Connections were in use and the file has a hole. The file does not say if the network stopped or if the capture did |
| Packets in an unknown format | They were counted and not analyzed |
| Some packets have no time | Do not trust the durations |
| The capture is larger than this | See [Large captures](#large-captures) |

When a message appears, read [Quality of the evidence](evidence-quality) before you conclude anything.

## Flows inside the capture

NetFlow v5, v9 and IPFIX records that crossed the capture are read too. They are listed in [Security and timeline](security#logs-and-flows), because they tell of traffic that did not pass through your capture point.
