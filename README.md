<div align="center">

<img src="src/icon.svg" alt="" width="84">

# PacketTriage

### Open a PCAP. See what is wrong. Know what to do next.

**Network troubleshooting and DFIR triage in plain language, running entirely in your browser.**

[![CI](https://github.com/devzeroo/PacketTriage/actions/workflows/ci.yml/badge.svg)](https://github.com/devzeroo/PacketTriage/actions/workflows/ci.yml)
[![Status](https://img.shields.io/badge/status-beta-F59E0B?style=flat-square)](#read-this-first)
[![License](https://img.shields.io/badge/license-AGPL%203.0-0891B2?style=flat-square)](LICENSE)
[![Signatures](https://img.shields.io/badge/signatures-330-31C277?style=flat-square)](#what-it-finds)
[![Languages](https://img.shields.io/badge/UI-English%20%C2%B7%20Portugu%C3%AAs%20%C2%B7%20Espa%C3%B1ol-8B5CF6?style=flat-square)](CONTRIBUTING.md)
[![No upload](https://img.shields.io/badge/your%20capture-never%20uploaded-3F63F0?style=flat-square)](#your-capture-stays-with-you)

### [Open it in your browser: packettriage.com](https://packettriage.com)

Free, nothing to install, no account. Four example captures come built in.

**[See it](#see-it)** · **[Start](#quick-start)** · **[What it does](#what-it-does)** · **[What it finds](#what-it-finds)** · **[Privacy](#your-capture-stays-with-you)** · **[Guides](docs/README.md)** · **[Contribute](#contributing)** · **[FAQ](#faq)**

<br>

<img src="docs/media/traffic-2.gif" alt="Packets flying between clients and servers. Unanswered ones blow up at the gates in the middle, refused ones come back red, slow ones turn pink." width="860">

</div>

---

## Why

Wireshark shows you everything. That is the problem at 2 a.m., when the ERP is down, a change window has just closed and somebody hands you a capture with 300,000 packets.

PacketTriage is the step **before the deep dive** in Wireshark. It reads the whole file, names what is broken, explains it to someone who is not a network specialist, shows the packets that prove it, and gives you the Wireshark filter to check it yourself.

> **10.20.0.30:5432 (postgres) does not answer.** 7 connection attempts from 10.20.1.40, 28 SYNs sent, and nothing came back.
>
> *Opening a connection is like a phone call: one side calls, the other picks up. Here the phone rang and nobody picked up.*
>
> **Do this now:** capture on the server with `tcpdump -ni any host 10.20.1.40 and port 5432`. If the SYN does not arrive there, the problem is on the way in. If it arrives and nothing leaves, it is on the server.

## Read this first

> [!WARNING]
> **PacketTriage is in beta.**
>
> - Every signature has an automated test, but most of those tests use **synthetic traffic**, and only 62 public real captures. [How often it is right](library/ACCURACY.md) has the numbers of each one, with the false alarms and the misses. Real networks are messier. Expect some wrong or missing diagnoses, and please [report them](https://github.com/devzeroo/PacketTriage/issues/new/choose).
> - A diagnosis is a **lead to confirm**, not forensic proof. Each case states how certain it is, what makes it more or less certain in this capture, and brings the filter to check it in Wireshark.
> - Signs of attack are behaviors. Monitoring agents, updaters and CDNs can look the same.
> - It does not capture live traffic. It reads a file you captured.

## See it

<table>
  <tr>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/diagnosis.png" alt="Diagnosis tab"></a><br><b>Start with the first case.</b> A strong sign of attack comes first, then the first cause of what is broken. The queue, the reports and the command line follow the same order.</td>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/case.png" alt="A case explained"></a><br><b>One case at a time.</b> What to verify, what the packets prove and what is still a hypothesis, and the packet that shows it.</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/root-cause.png" alt="Root cause of an intrusion"></a><br><b>From the finding to the cause.</b> Each link says what supports it, what speaks against it and why the other causes lost.</td>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/incident.png" alt="A correlated incident"></a><br><b>Incidents.</b> The signs of one machine on a time axis, what the story asks for and what else it can be. Synthetic traffic.</td>
  </tr>
  <tr>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/graph.png" alt="Investigation graph"></a><br><b>Follow the evidence.</b> Networks, roles, names and findings, and the packets behind each link.</td>
    <td width="50%"><a href="docs/gallery.md"><img src="docs/media/compare.png" alt="Compare tab"></a><br><b>What did the change break?</b> Every service, before and after, with a verdict against your limits.</td>
  </tr>
</table>

Every screen is in the [gallery](docs/gallery.md).

## Documentation

**[packettriage.com/docs](https://packettriage.com/docs/)** explains every screen, option and limit. The source is in [`manual/`](manual/), and the tests fail when the app changes and the manual does not.

**Trust, but verify.** PacketTriage is in beta. It supports your analysis, it does not replace it: [how to verify a finding](https://packettriage.com/docs/trust-but-verify.html).

## Quick start

**In the browser.** Go to [packettriage.com](https://packettriage.com) and click **Launch app**. The page itself reads your capture, which is never uploaded.

**On your computer.** Download the `.html` file of the [latest release](https://github.com/devzeroo/PacketTriage/releases) and open it. It is the whole program in one file, and works without internet.

**From the source.** You need only Python 3. Then open `dist/index.html`:

```bash
git clone https://github.com/devzeroo/PacketTriage.git
cd PacketTriage
python3 build.py
```

It opens **pcap**, **pcapng**, either of them compressed with **gzip**, and the pasted text of **`tcpdump -n`**. Several files can be read as one capture. No capture at hand? Four examples come built in. To make your own: `tcpdump -i eth0 -s 0 -w capture.pcap`.

More in [Install and host](docs/install.md).

## What it does

| | |
|---|---|
| **[Diagnosis](docs/diagnosis.md)** | What is wrong, in plain language, where to start, the probable cause, how certain it is and what each finding rests on. You can add your own rules, and declare the networks and the tools of your company |
| **[Assets and evidence](docs/evidence.md)** | Every machine that spoke and what the capture let the app verify about it, machines to investigate, incidents, timeline with MITRE ATT&CK, indicators, and reports with SHA-256 |
| **[Files, search and e-mails](docs/content.md)** | Files that crossed the network, words and bytes inside the packets, every text of the capture, messages and logins in the clear, smaller and anonymized copies |
| **[Graph and map](docs/graph-and-map.md)** | Who talks to whom, by network and by role, and countries and operators without internet |
| **[Before and after](docs/compare.md)** | What a change broke, a verdict for approval, baselines, and loss between two capture points |
| **[Boss Mode](docs/boss-mode.md)** | The analysis made again with TLS and HTTP/3 open, using your keys |
| **[VirusTotal and Flima AI](docs/virustotal-and-ai.md)** | Optional, each with a key of yours: reputation of what you mark, and questions and reports in plain language |
| **[Command line](docs/command-line.md)** | The same engine and the same reports, for scripts and pipelines |

## What it finds

**330 signatures in 19 groups**: TCP connection and performance, MTU, web and API, databases, identity and login, files and storage, mail and messaging, voice, TLS, DNS, routing, local network, DHCP, time and SNMP, cloud and containers, VPN, industrial networks, security and forensics, and the quality of the capture itself.

- **[Examples from each group](docs/what-it-finds.md)**
- **[Library of detections](library/README.md)**: each one with a permanent code, how it works, a sample to download and what to expect
- **[How often it is right](library/ACCURACY.md)**: the numbers of each signature, with the false alarms and the misses
- **[PCAP Dataset](https://packettriage.com/dataset.html)**: 100 captures to download, each with a case, questions and answers, for training and for testing tools. Their source is in [dataset](dataset/README.md)

## Your capture stays with you

- **The analysis has no server.** The page reads the file inside the browser. Only two features ever use the internet, the lookup on VirusTotal and Flima AI, both off until you save a key of yours and ask. [What each one sends](docs/virustotal-and-ai.md).
- **You choose what to export.** An exported PCAP holds the real content of the packets, and the page warns you before it writes one.
- **What stays in the browser** is your settings: language, theme, limits, rules, and the networks and tools that you declare. Never a capture, a note or a key of [Boss Mode](docs/boss-mode.md).
- **The browser enforces it.** The built page ships with a Content Security Policy that forbids every outgoing connection (`connect-src 'none'`) and pins each script by hash. The lookup on VirusTotal and Flima AI each run in a separate page with its own policy. Open the developer tools, Network tab, and check.
- **Nothing is loaded from third parties.** Fonts are embedded, and the app has no analytics. The presentation pages of packettriage.com, which never see a capture, count visits without cookies.
- **Passwords found in a capture are covered.** They show only when you ask: with a click in the Credentials tab or in the list of strings, or with the box that uncovers the contents of a conversation. Reports, exported lists and Flima AI always get them covered. In the list of strings, not every password can be recognized. The packets keep them, so an exported PCAP does too, unless you anonymize it.

The link to report a wrong diagnosis fills in the name of the signature and the version. It never includes addresses or packets.

## How it works

The engine is plain JavaScript with no dependencies. It runs in a Web Worker inside the page, and the same code runs in the command line. The detectors only produce data, and the text is applied when the screen is drawn. [The parts, the files of the source and the example captures](docs/how-it-works.md).

## Contributing

Real networks are what this project needs most. You can help without writing code:

- **Wrong diagnosis?** [Tell us which signature and what was really happening.](https://github.com/devzeroo/PacketTriage/issues/new?template=wrong-diagnosis.yml)
- **Missing one?** [Suggest a signature.](https://github.com/devzeroo/PacketTriage/issues/new?template=new-signature.yml)

Pull requests need the [Contributor License Agreement](CLA.md): you keep the ownership of your work, and allow it to be published under the AGPL and under other terms, including commercial ones.

> [!CAUTION]
> **Never attach a capture from a real network to an issue.** Captures carry addresses, names, cookies and passwords. Describe the packets, or reproduce the case with a synthetic capture.

[CONTRIBUTING.md](CONTRIBUTING.md) explains how to run the tests, add a signature and fix a translation.

## FAQ

**Does it replace Wireshark?** No. It tells you where to look, and Wireshark confirms it.

**Can it see inside encrypted traffic?** Only with your keys, in [Boss Mode](docs/boss-mode.md). Without them it uses timing, volume and the TLS greeting, which already reveal most connection and performance problems.

**I am learning. Can it teach?** Every finding comes with an explanation for beginners.

**Can it watch the network live?** No. During an ongoing incident, capture for a few minutes and open the file. Repeat as needed.

**Does it look inside tunnels?** Yes, when they are not encrypted: VXLAN, Geneve, GRE, IP inside IP, 6in4, the header of IPsec AH, and ERSPAN, which is how Cisco sends a mirror port to another network. The conversation inside is analyzed like any other. IPsec ESP and WireGuard stay closed.

**Will it catch every C2 channel or DNS tunnel?** No. Beaconing with a lot of jitter, a single long-lived connection, DNS over HTTPS and very slow tunnels can go unnoticed.

**Can it find data hidden in the headers?** In part. It reads the first sequence number of TCP and the identification of IP as text, also in Base64, hexadecimal or ROT, and points out fields of TCP that should be empty. Data that was encrypted and not turned into letters looks like any random number, and is not found. The same goes for a channel in the time between the packets.

**How large a capture can it open?** There is no limit on file size, because the file is read in parts. The detailed analysis covers **6 million packets**. In a test in Chrome, a 3.9 GB capture with 6 million packets opened in about a minute and a half, with a peak of 2.7 GB of memory, and the page kept working meanwhile. A capture with more than about a million conversations, such as a flood or a wide scan, reaches the memory limit of the browser earlier. What is beyond the limit is counted and summarized, with the services that failed, and you can pick any other part of the file to analyze in detail.

## License

[GNU Affero General Public License, version 3](LICENSE) (AGPL-3.0-only). You may use it, also at work, study it, change it and share it. If you share it, changed or not, or let other people use a changed version through a network, you must offer them its complete source code under the same license.

The license covers the program. Your captures, and what the reports say about them, are yours.

The fonts, the table of card makers and the MITRE ATT&CK® data keep their own licenses, listed in [NOTICE](NOTICE). The built-in GeoIP database is DB-IP Lite, under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): [IP Geolocation by DB-IP](https://db-ip.com). Whoever shows its results has to keep that link. Databases that you open have licenses of their own.

PacketTriage is not affiliated with the Wireshark Foundation. Wireshark is a registered trademark of its owner. MITRE ATT&CK® is a registered trademark of The MITRE Corporation.

<div align="center">
<br>
<sub>Made by <a href="https://www.linkedin.com/in/daniel-oliveira-62956a26/">Daniel Oliveira</a></sub>
<br>
<sub>Beta · provided as is · a diagnosis is a lead, not proof</sub>
</div>
