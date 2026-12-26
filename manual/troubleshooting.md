title: Troubleshooting
lead: What to do when a capture does not open, a screen is empty, or a diagnosis looks wrong.
texts: err. note.

## The file does not open

| What you see | What to do |
|---|---|
| Not a capture that it can read | Check the format. An `.etl` file of Windows needs `pktmon etl2pcap` first. Open others in Wireshark and save as pcapng |
| Damaged in some places | It was read around the damage. Copy the file again from the origin |
| No packets in that part | The part chosen in **From** and **To** is empty. Choose another |
| The page stops or closes | The browser ran out of memory. Close other tabs, or cut the capture with `editcap -c 1000000 big.pcap part.pcap` |

## A screen is empty

| Screen | Why |
|---|---|
| Files, E-mails, Credentials | The traffic is encrypted, the capture has cut packets, or it is above 200 MB and waits for the button |
| Search finds nothing | The same, or the text is written in another form. Try a shorter part of it |
| Global traffic without countries | All the addresses are private or for documentation |
| VirusTotal, Flima AI or Boss Mode in gray | They need a key. Use the links at the bottom of the menu |
| Compare says nothing in common | Different points, different steps, or addresses that changed. Fill in the [address map](validate#change-the-criteria) |

## "No problem found", but there is one

1. Look at the [quality of the evidence](evidence-quality). Did the capture see both sides? Did it start before the problem?
2. In [Signatures](signatures), look at what was **not evaluated**, and why.
3. In [Traffic](traffic), filter by the server and look at the conversation. Is it there?
4. Capture again, [closer to the problem](capturing#where-to-capture), and repeat the steps.
5. Is the traffic encrypted? The error may be inside. See [Boss Mode](boss-mode).

## A finding looks wrong

It can happen: this is [beta software](trust-but-verify). Open the packets, read what raised or lowered the confidence, and look in the [library](site:library.html) for what else looks the same.

If you confirm that it is wrong, click [[b.wrong]] in the case. Describe what was really happening, in words. **Do not attach the capture.**

## The times look strange

- The timeline shows the time since the first packet. The absolute time is in UTC.
- A checksum error in packets sent by the machine that captured is normal. See [Notes on some fields](packets#notes-on-some-fields).
- Packets larger than the network carries mean that the network card joins them before the capture sees them. Sizes and counts are not the ones on the cable.

## VirusTotal and Flima AI

| Message | What to do |
|---|---|
| The key was not accepted | Copy it again, without spaces |
| The limit was reached | The daily limit of VirusTotal starts again at 00:00 UTC |
| There was no answer | A firewall or an extension may block the address of the provider |
| The model declined to answer | Its safety filter reacted to details of an attack. Try another model or another question |

## The app shows an old version

Close all its tabs and windows, and open it again. The version is at the bottom of the page. This documentation is for version {{version}}.

## Ask for help

[Open an issue](https://github.com/devzeroo/PacketTriage/issues/new/choose) or [write to us](site:contact.html). Say the version, the browser, the size of the capture and what you see on the screen.
