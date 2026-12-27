title: Export and anonymize
lead: Write a smaller capture with only what matters, or a copy without addresses, names and contents to share.
open: traffic
texts: xp.
code: src/anon.js src/frames.js

## Where to export from

| Button | What goes in |
|---|---|
| [[xp.b]] in [Traffic](traffic) | What the current filter shows |
| [[xp.b]] in the dialogue of a conversation | That conversation |
| [[xp.case]] in [Diagnosis](diagnosis) | The conversations of that case |
| [[rx.anon]] in [Reports](reports) | The whole capture, anonymized |

A capture that was pasted as text cannot be exported, because it has no packets.

## What goes in

- [[xp.conv]]: the best choice to open in Wireshark and to share a problem, because the opening and the end of each conversation are there too.
- [[xp.only]]: exactly what the filter shows, with nothing around it.

The records are copied as they are in your file, with their original times, sizes and interfaces.

> [!WARNING]
> An original export holds the real content of the packets. That can include passwords, cookies, messages and personal data. A password that is covered on the screen is **not** covered in the file.

## Anonymize

Choose [[xp.anon]] to write a copy that can be shown to others.

| Replaced or erased | Kept |
|---|---|
| IP and MAC addresses, always by the same substitute | Which addresses are private and which are public, and which are close to each other |
| Names of machines, domains, users and accounts | Sizes and times |
| The content of the messages | Ports, flags, sequence numbers, identification of IP, options |
| | Error codes of the protocols |

The substitutes are random. The same address gets the same substitute in every file that you export while the page is open, so two captures anonymized one after the other can still be compared.

After writing, PacketTriage **analyzes the copy** and says how many findings it still shows, and which ones depended on content that was erased. This check is made for exports of up to 400,000 packets.

### The table of replacements

[[xp.map]] saves a CSV with each original and its substitute. With it, you can translate the answer of whoever helped you.

> [!WARNING]
> Keep this table to yourself. It undoes the anonymization.

### Look before you send

Sequence numbers and the identification of IP are kept, so a [text hidden in them](diagnosis#text-hidden-in-the-headers) stays in the copy.

Open the copy and look at it before you share it. Who talked to whom, when and how much is still there, and that alone can say something about your network. The anonymizer erases what it does not know, but no tool can promise that nothing is left.

## In the command line

```bash
node packettriage.js export capture.pcap --finding dns-none --out part.pcap
node packettriage.js anonymize capture.pcap --out share.pcap --names table.csv
```

See [Command line](command-line).
