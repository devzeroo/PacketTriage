title: Packets and conversations
lead: From a conversation to one packet, its fields and its bytes, without leaving the page.
open: traffic
texts: pk. px. ld.
code: src/frames.js src/packets.js

## The dialogue of a conversation

Click a conversation in [Traffic](traffic), or [[d.convo]] in a case. A window shows the packets in order, as a dialogue between client and server:

- [[ld.t]] is the instant in the capture, and [[ld.g]] is how long passed since the packet before. A long gap is where the wait is.
- [[ld.p]] points to the right when it leaves the client and to the left when it leaves the server. The text says what the packet does, in words.
- At the top are the duration, the volume, the round trip to each side, how much was resent and the longest wait.

[[xp.b]] in this window writes a capture with this conversation only.

## The table of packets

In [Traffic](traffic), change the table to [[px.pk]]. Each line has number, time, source, destination, protocol, length and details. The number is the same that Wireshark shows, so you can go from one to the other.

[[px.go]] jumps to a number. It has to be in the current filter.

## One packet

Click a line, in the table or in the dialogue.

![A packet with its layers, fields and bytes](media:packet)

- **The layers.** Each one opens into its fields, from the network card to the application.
- **The bytes**, in hexadecimal and in text. Click a field to see where it is.
- [[px.filt]] copies a Wireshark filter for the field that you clicked, such as `tcp.window_size_value == 0`.
- `frame.number == N` copies a filter for this packet.
- [[px.convo]] opens the dialogue it belongs to.
- **Interface, file and comment**, when the capture has them.
- [[px.prev]] and [[px.next]], or the keys `←` and `→`, follow the list you came from.

The bytes are read again from your file at that moment. If the file was moved or changed, the page says that it could not be read again. A capture pasted as text has no bytes.

## Notes on some fields

- **Checksum incorrect** is common in packets sent by the same machine that captured. The network card fills it in after the capture. It is not an error of the network.
- **Captured 96 of 1514 bytes** means that the capture was made with a size limit. Use `-s 0`. See [Make a good capture](capturing).
- **Reserved bits** and **urgent pointer** only appear when they are not zero, which is rare. A program can hide data there, and old systems leave garbage in them. See `PT-SEC-087` in the [library](site:library.html).
- **Window** is shown with its scale only when the opening of the connection is in the capture.
