title: Security and timeline
lead: Which machine to look at first, what happened in order, and what no signature caught.
open: security
texts: sc. hi. ph. tl. tm. io. ex. be. od. dn. fp. lo. fw. ta. geo.
code: src/signs.js src/sources.js src/netflow.js

> [!BETA]
> Everything on this screen is a sign, not a verdict. Backups, updates, monitoring and tests can look like an attack. If you know the machine that does it, [declare it](assets#your-network). Read [Trust, but verify](trust-but-verify) before you isolate a machine.

![Security and timeline](tour:security)

## Hosts to investigate

A careful intruder stays below every limit. Here the weak signs of each machine are added up, with the steps of an attack that they resemble: {{phases}}.

| Level | Meaning |
|---|---|
| [[hi.lv3]] | Strong signs, or several steps of an attack |
| [[hi.lv2]] | Something that deserves a question to the owner of the machine |
| [[hi.lv1]] | One weak sign, common in honest work |

Above the list are the [correlated incidents](incidents): signs of one machine, close in time, that together resemble a known story.

The signs of each machine are in the order in which they happened, with the time that passed between them. They are folded when an incident above already tells them.

## Timeline

What happened, in order, with the evidence and the Wireshark filter of each event. Choose [[tl.sec]] or [[tl.all]].

The day and the hour come from the file, in **UTC**. The same events appear twice, with the same numbers:

- **On the map, time runs from left to right.** The start of each mark is when the event began, its length is how long it lasted, and its color is the severity. Click a number to go to the event.
- **In the list, time runs from top to bottom.** Between two events is the time that passed, such as "51 s later". A longer wait has a longer line.

In each event:


- [[tl.star]] marks what matters.
- [[tl.note]] keeps what you concluded, who confirmed it and what is missing.
- Bookmarks and notes go to the [reports](reports).

Each event shows the **MITRE ATT&CK** techniques that the behavior resembles, and a line above the map opens the list of all of them. They help to read and to search for more. They do not prove an attack.

## Indicators

Compare the capture with your own list of suspicious addresses, names and fingerprints. Paste it, or click [[io.file]].

- **Formats:** STIX 2.1, CSV, JSON or text, up to 30 MB.
- **What it compares:** addresses, networks, domains, URLs, JA3 and JA4. Forms such as `hxxp://bad[.]example` work.
- **Where it looks:** packet addresses, DNS queries and answers, TLS names, HTTP hosts and addresses, certificates, and TLS fingerprints.

The list never leaves the browser, and [[io.clear]] forgets it. Hashes of files and e-mail addresses are left out, because this comparison does not see them. For hashes, see [Files](files). "No indicator appears" only covers what was captured and is not encrypted.

## External connections

Every address outside the internal network, with the first and the last time, the machines that talked to it, the ports, and how much was sent and received. The country and the operator come from the database inside the app. See [Global traffic](global-traffic#databases). [[vt.link]] takes the public ones to [VirusTotal Analysis](virustotal).

## Regular contact

Connections opened at a steady rhythm. Malware calls home this way, and so do updates, monitoring and synchronization. At least 6 connections of the same pair are needed.

| Column | How to read it |
|---|---|
| [[be.gap]] | The usual interval |
| [[be.jit]] | How much the interval varies. A program varies little |
| [[be.same]] | How many had the same size |
| [[be.score]] | All of it in one number. High means machine, not person |

## Protocols

Connections whose content is of another protocol than the one expected on that port, such as SSH on port 443. It can be a choice of the administrator, or somebody who hides a service on a port that the firewall allows.

## DNS names

Domains that look random, are very long, fail too often, have too many different names below them, or use TXT records. This is how DNS tunnels and generated domains appear, and also some antivirus and content networks.

## TLS fingerprints

JA3 and JA4 summarize how each program opens a TLS connection. The same program gives the same value, even with the content encrypted. Look for a fingerprint that only one machine has.

## Logs and flows

Bring what other tools saw in the same period, with [[lo.open]]:

- **Zeek**: `conn.log`, `notice.log`, `dns.log` and others, in text or JSON.
- **Suricata**: `eve.json`.

Several files at once, also `.gz`, up to 300 MB each. Up to 200,000 records are kept. Each record is matched to its conversation in the capture, and alerts join the timeline. If the logs are from another period, the page says so. [[lo.clear]] forgets them.

**NetFlow v5, v9 and IPFIX** records that crossed the capture are listed here too. They tell of traffic that did not pass through your capture point.

## Go further

- [Investigation graph](graph), to see what links the machines.
- [Files](files), for the hashes of what was downloaded.
- [VirusTotal Analysis](virustotal), to ask about addresses, names and hashes.
