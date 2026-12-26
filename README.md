<div align="center">

<img src="src/icon.svg" alt="" width="84">

# PacketTriage

### Open a PCAP. See what is wrong. Know what to do next.

**Network troubleshooting and DFIR triage in plain language, running entirely in your browser.**

[![CI](https://github.com/devzeroo/PacketTriage/actions/workflows/ci.yml/badge.svg)](https://github.com/devzeroo/PacketTriage/actions/workflows/ci.yml)
[![Status](https://img.shields.io/badge/status-beta-F59E0B?style=flat-square)](#read-this-first)
[![License](https://img.shields.io/badge/license-AGPL%203.0-0891B2?style=flat-square)](LICENSE)
[![Signatures](https://img.shields.io/badge/signatures-326-31C277?style=flat-square)](#what-it-finds)
[![Languages](https://img.shields.io/badge/UI-English%20%C2%B7%20Portugu%C3%AAs%20%C2%B7%20Espa%C3%B1ol-8B5CF6?style=flat-square)](#add-or-fix-a-translation)
[![No upload](https://img.shields.io/badge/your%20capture-never%20uploaded-3F63F0?style=flat-square)](#your-capture-stays-with-you)

### [Open it in your browser: packettriage.com](https://packettriage.com)

Free, nothing to install, no account. Four example captures come built in.

**[See it](#see-it-in-action)** · **[Quick start](#quick-start)** · **[What it finds](#what-it-finds)** · **[Assets and evidence](#assets-hunting-and-evidence)** · **[Graph and map](#investigation-graph-and-global-traffic)** · **[VirusTotal and Flima AI](#virustotal-and-flima-ai)** · **[Boss Mode](#boss-mode)** · **[Before and after](#compare-before-and-after)** · **[Command line](#command-line)** · **[Privacy](#your-capture-stays-with-you)** · **[Add a signature](#add-a-signature)** · **[FAQ](#faq)**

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

## See it in action

<table>
  <tr>
    <td width="50%"><img src="docs/media/diagnosis.png" alt="Diagnosis tab"></td>
    <td width="50%"><img src="docs/media/case.png" alt="A case explained"></td>
  </tr>
  <tr>
    <td><b>Where does it break?</b> Three numbers sum up the capture, and one case says where to start. The strip follows a connection through local network, DNS, path, server and application.</td>
    <td><b>One case at a time.</b> What to do and why first, then the evidence: how it should go, what happened here and the Wireshark filter.</td>
  </tr>
  <tr>
    <td><img src="docs/media/root-cause.png" alt="Root cause of an intrusion"></td>
    <td><img src="docs/media/performance.png" alt="Network performance"></td>
  </tr>
  <tr>
    <td><b>From the finding to the cause.</b> Findings that share evidence become a chain, and each link says why it was made.</td>
    <td><b>Performance in numbers.</b> Round trip, connection setup, first byte and DNS at P50, P95 and P99, over time and by service.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/graph.png" alt="Investigation graph"></td>
    <td width="50%"><img src="docs/media/map.png" alt="Map of the external communication"></td>
  </tr>
  <tr>
    <td><b>Follow the evidence.</b> The investigation graph groups the addresses by network and by role, puts what has a finding on its own, and writes the service on each link.</td>
    <td><b>Where the traffic goes.</b> Countries and operators on a map that works without internet. Synthetic traffic. <a href="https://db-ip.com/">IP Geolocation by DB-IP</a>.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/flima-ai.png" alt="Conversation with Flima AI about a capture"></td>
    <td width="50%"><img src="docs/media/virustotal.png" alt="VirusTotal Analysis tab"></td>
  </tr>
  <tr>
    <td><b>Ask Flima AI.</b> Questions and reports about the capture, with Claude, OpenAI or DeepSeek and your own key. Each finding it cites opens the evidence. <a href="#virustotal-and-flima-ai">Optional</a>. Example answer.</td>
    <td><b>Check on VirusTotal.</b> The addresses and names worth checking first, each with its reason. Only what you mark is sent. <a href="#virustotal-and-flima-ai">Optional</a>. Invented names and results.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/boss-mode.png" alt="Boss Mode tab"></td>
    <td width="50%"><img src="docs/media/boss-contents.png" alt="The contents of a TLS conversation opened with its keys"></td>
  </tr>
  <tr>
    <td><b>Open TLS with your keys.</b> Boss Mode makes the analysis again with the traffic open, and lists what could not be seen before. <a href="#boss-mode">Optional</a>. Synthetic traffic.</td>
    <td><b>Read what was said.</b> Each request with its reply. Passwords, cookies and tokens stay covered until you ask to see them.</td>
  </tr>
  <tr>
    <td><img src="docs/media/assets.png" alt="Assets tab"></td>
    <td><img src="docs/media/security.png" alt="Security tab"></td>
  </tr>
  <tr>
    <td><b>Who is on the network.</b> Likely system and role, card maker, services and findings of every host that spoke.</td>
    <td><b>Triage of an intrusion.</b> Timeline with MITRE ATT&CK, indicators, outside contacts, DNS names and TLS fingerprints.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/files.png" alt="Files tab"></td>
    <td width="50%"><img src="docs/media/search.png" alt="Search tab"></td>
  </tr>
  <tr>
    <td><b>Files that crossed the network.</b> Real type, size and SHA-256 of each one, with a preview of pictures, to download alone or in a .zip with a password.</td>
    <td><b>Search inside the packets.</b> Text, patterns and bytes, even when they are cut between two packets, compressed or attached to an e-mail.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/emails.png" alt="E-mails tab"></td>
    <td width="50%"><img src="docs/media/credentials.png" alt="Credentials tab"></td>
  </tr>
  <tr>
    <td><b>Read the e-mails safely.</b> Plain text only: no link opens and nothing is loaded. Signs of a fake message are pointed out. Invented messages.</td>
    <td><b>Logins in the clear.</b> Who, where and whether the server accepted. Passwords stay covered until you click. Invented users.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/signatures.png" alt="Signatures tab"></td>
    <td width="50%"><img src="docs/media/reports.png" alt="Reports tab"></td>
  </tr>
  <tr>
    <td><b>326 signatures.</b> What matched comes first, by severity. What did not occur, what was evaluated only in part and what could not be evaluated is one click away. Each one also says [what kind of finding it is](#types-of-finding).</td>
    <td><b>Evidence you can trace.</b> What the capture lets you conclude, SHA-256, case data, notes, and reports in HTML, PDF, JSON, Markdown and CSV.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/compare.png" alt="Compare tab"></td>
    <td width="50%"><img src="docs/media/path.png" alt="Investigation graph, network path"></td>
  </tr>
  <tr>
    <td><b>What did the change break?</b> Every integration, before and after, with a verdict against your limits.</td>
    <td><b>The network path, from the packets.</b> Which router leads out, who shares the link of the capture, and how many hops away each network is.</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/media/packet.png" alt="A packet with its fields"></td>
    <td width="50%"><img src="docs/media/points.png" alt="Two capture points"></td>
  </tr>
  <tr>
    <td><b>Down to the packet.</b> Fields, bytes and the Wireshark filter of each one, without leaving the page.</td>
    <td><b>Where are packets lost?</b> The same traffic captured in two places: loss, delay and what was changed on the way.</td>
  </tr>
</table>

## Three ways to watch the traffic

**Packets**, the default, shows each packet crossing the network: it blows up in the middle when nobody answers, comes back red when refused, and flies slower when the connection is slow.

**Flow** turns the same capture into a Sankey diagram. Thickness is the number of packets, and a cut ribbon means that nobody answered.

**Journey** turns each conversation into a block that goes through the stages in order (local network, DNS, path, server, application) and stays where something went wrong.

<table>
  <tr>
    <td width="50%"><img src="docs/media/flow.png" alt="Flow view in light mode"></td>
    <td width="50%"><img src="docs/media/journey.png" alt="Journey view"></td>
  </tr>
</table>

## Quick start

**In the browser.** Go to [packettriage.com](https://packettriage.com) and click **Launch app**. Your capture is read by the page itself and is never uploaded. The app can be installed from the browser and then works without internet.

**On your computer.** Download the `.html` file of the [latest release](https://github.com/devzeroo/PacketTriage/releases) and open it. It is the whole program in one file, and it works from the disk, with no server and no internet connection.

**From the source.** You need only Python 3:

```bash
git clone https://github.com/devzeroo/PacketTriage.git
cd PacketTriage
python3 build.py
```

Then open `dist/index.html`.

No capture at hand? Open one of the four examples. To make your own:

```bash
tcpdump -i eth0 -s 0 -w capture.pcap
```

It opens **pcap**, **pcapng**, either of them compressed with **gzip**, and the pasted text of **`tcpdump -n`**. Large files are read in parts, so the size on disk is not a limit. **Several files can be opened together** and are read as one capture, in the order of their clocks. A packet that two of them saw is counted once.

### Host it

The site is static: copy `dist/` to any web host. With `--app`, visitors can install it as an app from the browser, open captures from the file manager and use it without internet. If you pass the address of the site, the build also writes the canonical links, social image and sitemap:

```bash
python3 build.py --app
python3 build.py --url https://your-domain.example
```

The built-in GeoIP database is about 60% of the page. `python3 build.py --no-geoip` leaves it out, and the person then opens one. `tools/geoip.py` writes a newer one from the CSV files of DB-IP Lite.

The [releases](https://github.com/devzeroo/PacketTriage/releases) also bring this copy and the command line ready to use, with their SHA-256.

## What it finds

326 signatures in 19 groups. The **[library of detections](library/README.md)** has all of them, each with a permanent code, how it works, a sample to download and what to expect. A few from each group:

| Group | | Examples |
|---|---:|---|
| **[TCP connection](library/TCP.md)** | 17 | Port does not answer, connection refused, session dies after being idle, RST not sent by the server, a reset that says why, a server behind DSR that answers with its own address |
| **[TCP performance](library/PRF.md)** | 10 | Retransmissions and packet loss, receiver is full, receive window that shrinks, high or unstable latency |
| **[Packet size (MTU)](library/MTU.md)** | 5 | Packet larger than the path allows, MTU black hole |
| **[Web and API](library/WEB.md)** | 28 | HTTP 4xx and 5xx, slow replies, a server that hangs up without a reply, a download that stops halfway, redirect loops, CORS, WebSocket, proxy, page of a firewall in place of the answer, HTTP/2 and QUIC |
| **[Databases](library/DBS.md)** | 8 | Login refused, out of connections, deadlock, lock timeout, read-only (PostgreSQL, MySQL, SQL Server, Oracle, MongoDB, Redis) |
| **[Identity and login](library/IDN.md)** | 14 | A server that does not find the domain controller, LDAP, Kerberos clock and SPN, RADIUS, TACACS+, 802.1X, RDP negotiation, SSH that does not agree on the algorithms |
| **[Files and storage](library/FIL.md)** | 12 | SMB, NFS and its mount, iSCSI, FTP, TFTP |
| **[Mail and messaging](library/MSG.md)** | 9 | SMTP, IMAP, AMQP, MQTT, Kafka |
| **[Voice](library/VOC.md)** | 4 | SIP errors, lost voice packets, one-way audio |
| **[TLS and certificates](library/TLS.md)** | 14 | Expired or rejected certificate, name that does not match, mutual TLS, old versions, weak ciphers, a firewall that opens the traffic |
| **[DNS](library/DNS.md)** | 18 | Silent or slow server, SERVFAIL, servers that disagree, broken alias, DNSSEC, EDNS, server that asks itself, IPv6 queries ignored |
| **[Routing and IP](library/RTG.md)** | 37 | Routing loop, blocked by ICMP, OSPF, IS-IS, EIGRP, BGP, HSRP and VRRP that do not agree, BFD down, routes that come and go |
| **[Local network](library/LAN.md)** | 17 | Duplicate IP, IPv6 neighbors and routers, broadcast storm, switching loop, spanning tree, LACP, native VLAN, duplex, gateway changes |
| **[DHCP, time and SNMP](library/SVC.md)** | 15 | No DHCP offer, more than one DHCP server, clocks that do not match, SNMP refused, multicast without IGMP, errors sent by syslog, firewall cluster, system that cannot update itself |
| **[Cloud and containers](library/CLD.md)** | 7 | Kubernetes DNS, pod without an answer, gRPC errors, VXLAN and Geneve |
| **[VPN](library/VPN.md)** | 4 | IKE without an answer or refused, IPsec in one direction |
| **[Industrial networks](library/OTN.md)** | 13 | Modbus, DNP3, S7, BACnet, EtherNet/IP, IEC 104, OPC UA and PROFINET errors, commands to equipment, exposure to the Internet |
| **[Security and forensics](library/SEC.md)** | 84 | Scans, brute force, a login accepted after many refusals, a web attack that worked, reverse shell, NTLM relay, registry copied remotely, SSH server key that changed, same TCP data with two contents, Kerberoasting, copy of the directory (DCSync), remote services and tasks, password spraying, beaconing, DNS and ICMP tunnels, SMB to the Internet, files that are not what they say, ransomware on a share, large uploads, outside servers with a self-signed certificate, services open without a login, passwords and tokens in the clear, two answers for a local name |
| **[Capture quality](library/CAP.md)** | 10 | One-way capture, duplicate or lost packets, truncated file, time that goes back, clock that jumps, packets larger than the network carries, damaged pcapng |

**On a Windows or Linux server**, these are good places to start:

- **Was it attacked?** A web attack followed by a call to an address the server never used, a remote terminal in the clear, a login accepted after many refusals, an NTLM login passed on to another machine, a remote copy of the registry, an account created remotely.
- **Is it exposed?** A screen or files without a password (VNC, X11, rsync), administration services without a login, SMB that accepts guests, passwords in the clear.
- **What stops its work?** A domain controller that is not found, updates that fail, an SSH server key that changed, a certificate about to expire, a clock that is off.

Some of them need to see inside the traffic. When it is encrypted, [Boss Mode](#boss-mode) opens what you have the keys for. In SSH and RDP the result of a login is always hidden, so a login after many refusals is only a clue there.

The last group matters more than it looks: PacketTriage says when the capture itself is not good enough to support a conclusion.

## From the finding to the cause

The **Diagnosis** tab does not stop at a list. When findings share a server, a client or a dependency, and the order in time agrees, PacketTriage draws the chain: **probable cause, observed effect, possible impact**. Each link shows why it was made. The links are hypotheses, and a cause is only confirmed when you fix it and the effects go away.

**Why this cause?** Each link opens to show what supports it, what speaks against it, what the capture could not show, and why the other candidates lost, with a test that tells them apart. A cause that the numbers rule out says so. When two causes fit equally well, the page calls it a tie instead of choosing for you. It also says **where to capture next**. There are no percentages, because nothing here was calibrated.

Below it, **performance**: round trip, connection setup, first byte and DNS at P50, P95 and P99, retransmission, full receivers, useful speed and bandwidth-delay product of the largest transfers, and whether the delay grows when the network is busy (bufferbloat). The page says how long the capture is, how many samples each number has, and whether the capture point favors the client or the server.

## Assets, hunting and evidence

- **Assets.** Every host that spoke, with name, card maker, likely system and role, services that answered, volume and findings. The guess of the system shows its signs and how strong they are.
- **Hosts to investigate.** A careful intruder stays below every limit. Weak signs that mean little alone, such as uneven calls to a destination nobody else uses, a service account on a personal computer, a first remote control of a server, or a large read followed by an upload, are added up for each host, with the steps of an attack they resemble.
- **Correlated incidents.** Signs of one host, close in time, that together resemble a known story: a login that worked and what followed, files collected and sent outside, files changed in bulk, an attacked server that calls outside. Each one opens in its own screen: what happened and whether the order is proven, the packets, what the story asks for and what was not seen, the machines involved, what to check first, and what else it can be, with a way to check. When the same signs fit a second story, that one is named too. You can record your own decision, which goes to the reports apart from what the packets show. Each packet it cites says whether it shows the fact, is one of many examples or is only context, and a clock that jumped or a damaged file lowers the confidence. Signs that describe the same event count once. It is a hypothesis to check, never a verdict, and it does not change the findings.
- **Quality of the evidence.** What this capture lets you conclude, and what it does not, in seven points: the file, missing packets, the time, whether both sides were captured, readable content, TCP content put together, and origin. Each one says why. It is not a grade, and it does not say that the file is authentic. A signature that could see only part of its traffic is marked **In part**, so "nothing found" is not read as "nothing happened".
- **Security and timeline.** Security events in order, with the evidence, the Wireshark filter and the MITRE ATT&CK techniques the behavior resembles. Add bookmarks and notes.
- **Indicators.** Paste a list or open a CSV, JSON or STIX 2.1 file. Addresses, networks, domains, URLs and JA3 or JA4 fingerprints are compared inside the browser. The list never leaves it either.
- **Outside contacts, regular contacts, another protocol on a known port, DNS names and TLS fingerprints**, to look for what no signature has caught. The country and the operator of each outside address come from a database that is part of the page.
- **What other tools saw.** Open logs of Zeek or Suricata EVE of the same period: each record is matched to its conversation, and the alerts join the timeline. NetFlow v5, v9 and IPFIX found inside the capture are listed too.
- **Evidence.** SHA-256 of the capture, case number, examiner, version and hash of the engine and rules, and a log of the activity. Export a full report in HTML or PDF, a manifest in JSON that carries its own hash, and tables in CSV. A manifest that was edited, or that has no hash, only comes back if you confirm it.

<img src="docs/media/incident.png" alt="A correlated incident: what happened in order, what the story asks for and what to check first. Synthetic traffic">

The case and the notes live only in the open page: export before you close it. Evidence mode improves traceability. It does not replace the formal procedures of chain of custody.

## Files that crossed the network

The **Files** tab puts together again the files that crossed the network, from HTTP, HTTP/2, FTP, TFTP, Windows shares (SMB 1, 2 and 3) and the attachments of e-mail (SMTP, POP3 and IMAP), and from inside TLS and HTTP/3 when [Boss Mode](#boss-mode) opened it. Objects of S3 and of compatible storage, which go over HTTP, are put together even when they are sent or downloaded in pieces at the same time. The list shows the name, the real type, the size, who sent it to whom, when, and the SHA-256. A program that came as a picture is pointed out.

- **Download** one by one, or the ones you mark in a `.zip`, which has the list inside. The password `infected` keeps a dangerous file from being opened by accident. Without it, programs and scripts get `.bin` at the end of the name.
- **Check on VirusTotal** the ones you mark. Only the SHA-256 is sent, never the file.
- **Incomplete files are said.** When packets are missing, there is no hash and no download, because a wrong hash would look like an answer.
- **It does not read** Windows shares with encryption (SMB 3), which Boss Mode does not open. The tab says when there is one.

## Search inside the packets

The **Search** tab looks for a word, a pattern or bytes in hexadecimal in the content of the packets, not only in names and addresses: a document number, a user name, `cmd.exe`, `4d 5a 90 00`. It also finds what a plain search misses: text cut between two packets, compressed web answers, attachments of e-mail and what [Boss Mode](#boss-mode) opened. Each result shows the text around it, the time, the conversation and a button for the packet. A capture of several GB is read again from the disk, with a progress bar and a button to stop. Up to 5,000 results are listed.

## E-mails and logins in the clear

- **E-mails** shows the messages that crossed SMTP, POP3 and IMAP: sender, recipient, subject, text and attachments. They are shown as plain text. No link can be clicked and nothing is loaded from the internet, and the page says when a link shows one address and goes to another.
- **Credentials** lists the logins seen in FTP, Telnet, HTTP, POP3, IMAP, SMTP and LDAP without encryption: user, service, client, server, time and whether the server accepted, when the protocol says so. The password is covered until you click. It never goes to Flima AI, and reports and exported lists carry it covered.

## Investigation graph and global traffic

**Investigation graph.** It has three views:

- **Conversations.** Networks become areas, and similar addresses become one block, such as "31 web servers". What stands out in the findings has a block of its own. Select a block to see its links, with the service of each one, and select it again to open it.
- **Path.** Routers, who is on the same link as the capture, and how many hops away each network is, from the MAC addresses, the TTL and ICMP.
- **Changes.** What broke, got worse, is gone or is new between the two captures of **Compare**.

Each link says whether it was **seen** in packets, and opens them, or **inferred**, and says why. A name resolves to an address only when a DNS answer says so, and two certificates are the same only when their whole content is the same. Search, filter, look around one entity, bookmark it, and export what is selected in JSON or CSV, or the drawing as an image. The table below the graph has the same content, for the keyboard and for screen readers.

<img src="docs/media/heatmap.png" alt="Heatmap of the traffic by country, from a synthetic capture. IP Geolocation by DB-IP">

**Global traffic.** The map is part of the page and needs no internet. So is the database that says where an address is: countries and operators from [DB-IP Lite](https://db-ip.com/db/lite.php), of 2026-12-11. Nobody is asked about an address, and nothing has to be opened first.

Addresses change hands, so the database gets old. To use a newer one, or one with cities, open your own. The files are read only in the browser, never stored:

1. Download a country database and, if you want the operators, an ASN one: [DB-IP Lite](https://db-ip.com/db/lite.php) (no account), [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) or [IPinfo Lite](https://ipinfo.io/lite). Prefer MMDB, which covers IPv6 too. CSV works for IPv4. Read the license of the one you choose.
2. If the file ends in `.gz`, `.zip` or `.tar.gz`, extract it.
3. In **Global traffic**, click **Open databases** and choose one or more files. Yours answer first and the built-in one fills what they do not know. Disagreements between yours are shown, and you can change the order or remove any of them.

A place is an estimate about a point of the network, never about a person. Private, documentation and other special addresses never go to the map. When the database knows only the country, the mark is a ring at a point that stands for the country, not a location. The place of your own network is never guessed: you can declare it.

Limits: records of NetFlow are not in these two views, the direction of the bytes between two public addresses is not known, and the layouts by connection and by type draw at most 1,000 entities at a time. The files export all that the filters select.

## VirusTotal and Flima AI

Two optional features ask someone outside, each with an API key of yours. Until you save a key, their tabs are gray and PacketTriage works without them. The capture itself is never sent.

### Ask Flima AI

Click **+ Flima AI**, at the bottom of the menu, choose Claude, OpenAI or DeepSeek, and save an API key of yours. That turns on the **Ask Flima AI** tab, which writes a report of the capture and answers questions about it. The model is told to refuse other subjects, and each finding it cites is a link to the evidence.

- **Three kinds of report:** technical, for the network team; a summary for managers; and one for a security incident. Save it in PDF, HTML or Markdown.
- **What leaves:** a text summary of the analysis and your questions, sent to the provider you chose. Never the capture or the packets. You choose the parts, and **See exactly what is sent** shows the text first.
- **With Boss Mode on**, the summary can carry what was inside the encrypted traffic, such as addresses of pages and names of files. Both screens warn you.
- **Labels are not anonymity.** Private addresses, MAC addresses and internal names are replaced by labels such as `HOST_1` and restored on your screen. Public addresses and names, users and other text found in the packets can remain, so read the summary before you send it.
- **How:** the browser talks to the provider directly, with no server in between. The app still cannot connect to anything: a small page apart, `ai/`, loaded only when you ask, can reach those three addresses and nothing else. The single page opened from the disk loads it from packettriage.com, which receives neither your key nor the text.
- **Your key** lasts until the tab closes, unless you choose to keep it in this browser. The provider bills you, and the tab shows an estimate.
- **An AI can be wrong.** Check the findings it cites. The diagnosis of PacketTriage does not depend on it.

### VirusTotal Analysis

Click **+ VirusTotal**, at the bottom of the menu, and save an API key of yours. That turns on the **VirusTotal Analysis** tab, which is gray until then. It lists the public addresses and domain names of the capture, the ones worth checking first at the top, each with its reason. Mark what you want to check. Private addresses and internal names are never listed.

- **What leaves:** the addresses, names and SHA-256 of [files](#files-that-crossed-the-network) that you mark, and your key. Never the capture or a file. A name can reveal a customer, so look at the list first.
- **How:** VirusTotal does not answer pages directly, so each question passes through the server that hosts the app, which hands it over and records nothing. The app still cannot connect to anything: a small page apart, `vt/`, loaded only when you click, does the asking. The file opened from the disk uses the server of packettriage.com.
- **Your key** stays in this browser, or only until the tab closes, and can be deleted. The app reads its limits and keeps to the pace: 4 questions per minute with a free key, which [cannot be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api).
- **To host it yourself:** `node tools/vt-relay.js` serves `dist/` with the lookup working, and the file also says how to add it to another server in Node.js. Without it, everything else works.

## Boss Mode

Most traffic is encrypted, and most captures only show who spoke with whom. If you have the keys, click **+ Boss Mode**, at the bottom of the menu, and open them together with the capture. The whole analysis is made again with the traffic open: signatures, cases, timeline, assets and reports see the HTTP, LDAP, SMTP and DNS that were inside. The **Boss Mode** tab lists the findings that were hidden, what stayed closed and why, and the contents of each conversation.

| What you have | What it opens |
|---|---|
| **Key log** (`SSLKEYLOGFILE`), written by the browser or the application during the capture | TLS 1.2 and 1.3, and HTTP/3 (QUIC versions 1 and 2) |
| **Private RSA key** of the server (PEM) | Only TLS 1.2 without forward secrecy, still common in old systems |
| **A pcapng that carries its keys** | The same as a key log |

To make a key log, close the browser, set the variable, open the browser from the same terminal and start the capture before you repeat the problem:

```bash
export SSLKEYLOGFILE=$HOME/keys.log   # Windows: set SSLKEYLOGFILE=%USERPROFILE%\keys.log
```

- **The keys stay in the memory of the page.** They are never saved or sent, and go away when you close it.
- **Passwords, cookies and tokens are covered** in the contents, with a box to show them.
- **It does not open** connections that started before the capture, TLS 1.0 and 1.1, DTLS, sessions with a pre-shared key alone, or private keys protected by a password.
- **Care with Flima AI.** What was encrypted can enter the summary sent to the provider. Read it before you send it.
- **Use only keys and traffic you are allowed to open.** A key log opens every session in it, so delete it when you finish.

To try it, open [`boss-mode-exercise.pcap`](examples/boss-mode-exercise.pcap) and [`boss-mode-exercise.keys`](examples/boss-mode-exercise.keys) together. Without the keys nothing is wrong in that capture. With them, there are 7 findings. For HTTP/3, open [`http3-exercise.pcap`](examples/http3-exercise.pcap) and [`http3-exercise.keys`](examples/http3-exercise.keys): from nothing to 6 findings.

## Packets, smaller captures and anonymized copies

In **Traffic**, switch the table to **Packets** and click one to see its fields, its bytes and the Wireshark filter of each field. The bytes are read again from your file, so nothing is kept twice.

To sort a table, here and in the other tabs, click the title of a column. A second click reverses the order, and a third brings back the original one.

**Export PCAP** writes only what matters: the conversations of a finding, the current filter or the whole file. The records are copied as they are, with their original times.

To share a capture, export it **anonymized**. Addresses, names, accounts and contents are replaced, consistently, so that conversations, sizes, times, flags and error codes survive. PacketTriage analyzes the copy and tells you which findings it still shows. Review the copy before you send it: the pattern of the traffic remains, and it can say something about the network.

## Types of finding

Severity says how serious a finding is. The type says what kind of statement it makes, because a possible data theft is not something broken, and a capture with holes is not a fault of the network. **Diagnosis** can list the cases by type, and the reports, the JSON and the [library](library/README.md) carry it too.

| Type | What it says |
|---|---|
| **Operational fault** | Something does not work |
| **Performance anomaly** | It works, but slowly or with waste |
| **Correlated hypothesis** | A conclusion that joins several signs. None of them proves it alone |
| **Suspicious behavior** | It resembles an attack or misuse. The packets do not show the purpose |
| **Security exposure** | A door that is open or weak. It does not say that anyone used it |
| **Protocol event** | Something the protocol recorded. Alone, it is not a problem |
| **Evidence limitation** | It is about the capture, not about the network |

## What a finding rests on

Each case says whether it was **observed**, **inferred**, or **cannot be determined** in this capture, and lists the packets that show it. A click opens the packet, and one button copies the filter that shows the same packets in Wireshark.

| It rests on | What it says |
|---|---|
| **Observed** | The fact is written in the packets listed |
| **Inferred** | The packets fit it, and something else could look the same. An answer that never came is always inferred |
| **Cannot be determined** | Part of the traffic is missing from this capture, or contradicts itself, and that alone could explain it |

The JSON of the reports and of the command line brings the same thing for a program to read: the packets with their number in the file and their time, the address, port and protocol of each service, and the SHA-256 of the engine and the rules that gave the answer. The browser and the command line write the same JSON for the same capture, and a test compares them.

## Your own rules

What matters only in your network can become a signature, without code. In **Signatures**, open *Your own rules* and write conditions in JSON:

```json
{ "rules": [
  { "name": "Database reached from a workstation",
    "severity": "broken",
    "when": { "all": [
      { "field": "port", "op": "in", "value": [5432, 3306, 1433] },
      { "field": "src", "op": "net", "value": "192.168.0.0/16" } ] },
    "check": ["Find who changed the firewall rule"],
    "mitre": ["T1021"] } ] }
```

The fields and comparisons are listed on the page. `finding_type` is optional and takes the names of the table above, such as `security_exposure`. Without it, the finding is a protocol event. A rule can also count, such as one client that talks to more than eight servers in a minute.

## Compare before and after

Capture when everything works. Capture again after the change, repeating the same steps. PacketTriage lines up every integration and tells you which ones **broke**, got **slower**, **disappeared** or are **new**.

It also looks underneath, at what usually explains the damage: a name that points to another server, a longer path, a smaller MSS, a different MAC address, another certificate. When a service fails because its own database is unreachable, it says so.

**Approve or reject the change.** Each service is measured the same way on both sides, with rates and percentiles, so captures of different lengths can be compared. You set how much worse is acceptable and which services must work, and get a verdict with the reason of each one, in HTML, PDF or JSON.

**Keep a baseline.** Save how the good capture behaves in a small JSON file, without packets, and compare with it months later.

**Two points, same moment.** Capture on both sides of a firewall or a link at the same time. PacketTriage pairs the packets, even through address translation, discounts the difference of the clocks, and shows how many were lost in each direction, how long they took and what was changed on the way: TTL, addresses, MSS, window scale, VLAN.

## Command line

Each release brings the command line, and the build writes it to `dist/cli/packettriage.js`: the same engine and the same texts in one file for Node.js 18 or newer, with nothing to install.

```bash
node packettriage.js analyze capture.pcap
node packettriage.js analyze capture.pcap --fail-on broken,attack --format json --out result.json
node packettriage.js validate before.pcap after.pcap --require 10.20.0.30:5432 --out acceptance.pdf
node packettriage.js points client-side.pcap server-side.pcap
node packettriage.js export capture.pcap --finding dns-none --anonymize --out share.pcap
```

The exit code says how it ended, so it fits in a script or a pipeline. `--fail-on broken` fails for something broken or for a machine with strong signs of an attack, and `attack` fails for any suspicious behavior. `--help` lists everything.

## Your capture stays with you

- **The analysis has no server.** The page reads the file inside the browser. Only two features ever use the internet, the lookup on VirusTotal and Flima AI, both off until you save a key of yours and ask. [What each one sends](#virustotal-and-flima-ai).
- **You choose what to export.** An exported PCAP holds the real content of the packets, and the page warns you before it writes one.
- **What stays in the browser** is your settings: language, theme, limits and rules. Never a capture, an address, a note or a key of [Boss Mode](#boss-mode).
- **The browser enforces it.** The built page ships with a Content Security Policy that forbids every outgoing connection (`connect-src 'none'`) and pins each script by hash. The lookup on VirusTotal and Flima AI each run in a separate page with its own policy. Open the developer tools, Network tab, and check.
- **Nothing is loaded from third parties.** Fonts are embedded, and the app has no analytics. The presentation pages of packettriage.com, which never see a capture, count visits without cookies.
- **Passwords found in a capture are covered.** They show only when you ask: with a click in the Credentials tab, or with the box that uncovers the contents of a conversation. Reports, exported lists and Flima AI always get them covered. The packets keep them, so an exported PCAP does too, unless you anonymize it.

The link to report a wrong diagnosis fills in the name of the signature and the version. It never includes addresses or packets.

## How it works

```mermaid
flowchart LR
  A[pcap, pcapng, gz<br>or tcpdump text] --> B[decode.js<br>packets and protocols]
  B --> S[stream.js<br>TCP streams put back in order]
  S --> C[analyze.js<br>conversations and TCP state]
  C --> D[326 signatures<br>data only]
  D --> E[catalog<br>en · pt · es]
  C --> I[intel.js<br>assets, root cause, hunting]
  C --> M[graph.js, geo.js<br>investigation graph, map]
  C --> F[compare, validate, points<br>two captures]
  E --> H[the page]
  E --> X[cli.js]
  F --> H
  I --> H
  M --> H
```

The engine is plain JavaScript with no dependencies. It runs in a Web Worker, so the page keeps responding while a large file is analyzed, and you can cancel at any time. An error message split between packets, repeated or out of order is put back together before it is read. A damaged record is skipped, and the page says so. Detectors only produce **data**: which signature, which conversations, which numbers. The text is applied when the screen is drawn, so switching languages does not analyze the file again.

| Path | What is in it |
|---|---|
| `src/decode.js` | File formats, link to transport layers, application protocols |
| `src/packets.js` | The packets kept in detail, in columns outside the memory limit of objects |
| `src/stream.js` | Reassembly of TCP streams, with limits per message, per flow and in total |
| `src/job.js` | The analysis in a Web Worker, with progress and cancel |
| `src/sigs.js` | One line per signature: stage, group, severity, traffic needed, certainty, explanation, type of finding |
| `src/lan.js`, `src/serv.js` | Protocols of the local network, of routers and of servers: VLAN, LACP, OSPF, IS-IS, BGP, SSH, syslog, RPC, equipment |
| `src/analyze.js`, `src/finds.js` | TCP state machine, verdict of each conversation, detectors |
| `src/signs.js` | Weak signs of an intrusion and the hosts to investigate |
| `src/episodes.js`, `src/story.js` | Correlated incidents: which signs of one host make a story, what it asks for, the order and the machines |
| `src/quality.js` | Quality of the evidence, and the signatures evaluated only in part |
| `src/causes.js` | Why each root cause was chosen, what weakens it and where to capture next |
| `src/intel.js` | Assets, performance, root cause, hunting, indicators and MITRE ATT&CK |
| `src/graph.js`, `src/geo.js`, `src/world.js` | Investigation graph, network path, sums by country and operator, shapes of the countries ([Natural Earth](https://www.naturalearthdata.com/), made by `tools/world.py`) |
| `src/hash.js`, `src/oui.txt` | SHA-256 in pieces, table of network card makers |
| `src/compare.js`, `src/validate.js`, `src/points.js` | Comparison of two captures, verdict of a change and baselines, two capture points |
| `src/frames.js`, `src/anon.js` | Fields and bytes of a packet, export and the anonymizer |
| `src/rules.js`, `src/sources.js`, `src/netflow.js` | Your own rules, logs of Zeek and Suricata, GeoIP tables, NetFlow and IPFIX |
| `src/report.js`, `src/pdf.js` | Reports, the same for the page and the command line, and the PDF writer |
| `src/cli.js`, `src/app/` | Command line, and what makes a hosted copy installable |
| `src/catalog/` | Titles, evidence, causes and next steps in three languages |
| `src/app.js`, `src/views.js`, `src/tools.js`, `src/graph-view.js`, `src/graph-iso.js`, `src/geo-view.js`, `src/pane.js`, `src/vt.js`, `src/ai.js`, `src/files-view.js`, `src/content-view.js`, `src/page.html`, `src/skin.css` | The page |
| `src/ui.js`, `src/ui-intel.js`, `src/ui-tools.js`, `src/ui-map.js`, `src/ui-vt.js`, `src/ui-ai.js`, `src/ui-files.js`, `src/ui-content.js` | The texts of the page |
| `examples/` | The four example captures and the scripts that generate them |
| `library/`, `tools/library.js` | The [library of detections](library/README.md): codes, how each one works, samples and what to expect, and the script that writes its pages |
| `tests/` | Planted faults, near misses, damaged files, real captures and the runners |

## Example captures

They open in Wireshark too. All of them are invented and use private and documentation addresses. The first one also has real addresses of public bodies, universities and mirrors, so that the map has something to show, and only in everyday traffic: whoever attacks has a documentation address and a name that does not exist.

| File | Story |
|---|---|
| [`company-incident.pcap`](examples/company-incident.pcap) | The one that opens first: a company on the internet, with traffic to 26 countries, 11 planted faults and one intrusion from the first probe to the exfiltration. It comes with a [list of indicators](examples/example-indicators.csv) and the [alerts of a sensor](examples/example-alerts.json) |
| [`office-incident.pcap`](examples/office-incident.pcap) | A busy office with 14 planted faults, from a duplicate IP to choppy voice |
| [`before-change.pcap`](examples/before-change.pcap) | Everything works, minutes before the change window |
| [`after-change.pcap`](examples/after-change.pcap) | Firewall replaced, ERP on a new server, three integrations broken |
| [`intrusion-exercise.pcap`](examples/intrusion-exercise.pcap) | One compromised workstation, from the download to the exfiltration. The "executable" is plain text |
| [`boss-mode-exercise.pcap`](examples/boss-mode-exercise.pcap) | Encrypted traffic that looks healthy, with 7 faults inside (8 findings). Open it with its [keys](examples/boss-mode-exercise.keys) in [Boss Mode](#boss-mode) |
| [`http3-exercise.pcap`](examples/http3-exercise.pcap) | The same idea over HTTP/3: UDP that looks healthy, with 6 faults inside (7 findings). Open it with its [keys](examples/http3-exercise.keys) |

## Tests

```bash
pip install scapy cryptography
python3 tests/plant.py     # generates the faults and the near misses
node tests/run.js          # every signature fires on its fault and stays quiet on the near misses
node tools/library.js --check   # the library of detections agrees with the app and its samples
node tests/intel.js        # assets, performance, root cause, hunting and indicators
node tests/causes.js       # why each root cause was chosen, ties, causes ruled out and where to capture next
node tests/trust.js        # what the app may say: copies, coincidences, commands, passwords and half captures
node tests/detections.js   # what belongs to a scan, delay between two points, what the capture lost, tunnels, and incidents that fit two stories
node tests/incidents.js    # correlated incidents: which signs make a story and which do not
node tests/quality.js      # quality of the evidence, and what is evaluated only in part
node tests/readers.js      # packets, export, anonymizer, validation, two points, rules and logs
node tests/map.js          # investigation graph, GeoIP databases and the sums of the map
node tests/streams.js      # the same captures cut, repeated, out of order and damaged
node tests/fuzz.js         # random damage
node tests/real.js         # downloads 62 public captures and checks them
python3 build.py --app && node tests/app.js   # installs a hosted copy in a browser (needs Playwright)
node tests/boss.js         # Boss Mode: TLS made by OpenSSL, opened, damaged and with the wrong keys
node tests/quic.js         # the same for QUIC and HTTP/3, made by aioquic (pip install aioquic)
node tests/files.js        # files put together again, compared byte by byte with what was sent
node tests/incidents-page.js && node tests/quality-page.js && node tests/causes-page.js && node tests/trust-page.js   # incidents, quality, root cause and limits in a browser (after build.py --app)
node tests/files-page.js   # the Files tab in a browser (after build.py --app)
node tests/content.js      # search, logins and e-mails, against conversations with a known answer
node tests/content-page.js # the same in a browser: what a password never reaches (after build.py --app)
node tests/vt.js           # lookup on VirusTotal, against a stand-in (after build.py --app)
node tests/ai.js           # Flima AI, against stand-ins for the providers (after build.py --app)
node tests/boss-page.js    # Boss Mode in a browser (after build.py)
python3 build.py && node tests/cli.js         # the command line
node tests/screens.js                         # graph and map in a browser (needs Playwright)
```

- **Faults:** every signature fires on its own capture, a clean capture raises no alarm, the three languages carry the same parameters, and the examples still tell the same story.
- **Near misses:** 271 healthy captures that look almost like the fault, such as a backup inside the network or a user browsing, for 279 of the signatures.
- **Streams:** each capture is rewritten in five ways, and the diagnosis of the application must not change.
- **Real captures:** 62 files from the public test suites of Zeek, tcpdump, Wireshark and nDPI, pinned by commit and SHA-256. Everything reported in each one was confirmed with `tshark`, and anything new fails the test. They are downloaded, not redistributed here.

During development, addresses, ports and TCP payload lengths were also compared with `tshark`, packet by packet, on 45 public captures.

## Contributing

Real networks are what this project needs most. You can help without writing code:

- **Wrong diagnosis?** [Tell us which signature and what was really happening.](https://github.com/devzeroo/PacketTriage/issues/new?template=wrong-diagnosis.yml)
- **Missing one?** [Suggest a signature.](https://github.com/devzeroo/PacketTriage/issues/new?template=new-signature.yml)

Pull requests need the [Contributor License Agreement](CLA.md): you keep the ownership of your work, and allow it to be published under the AGPL and under other terms, including commercial ones.

> [!CAUTION]
> **Never attach a capture from a real network to an issue.** Captures carry addresses, names, cookies and passwords. Describe the packets, or reproduce the case with a synthetic capture.

### Add a signature

Five small edits, explained step by step in [CONTRIBUTING.md](CONTRIBUTING.md):

1. One line in `src/sigs.js`.
2. One detector in `src/analyze.js` or `src/finds.js`.
3. One line in each catalog: `en.txt`, `pt.txt` and `es.txt`.
4. One planted capture in `tests/plant.py` or `tests/plant_net.py`.
5. One entry in `library/detections.txt`, with its permanent code, and `node tools/library.js --samples`.

### Add or fix a translation

All text lives in `src/catalog/`, `src/ui.js`, `src/ui-intel.js`, `src/ui-tools.js`, `src/ui-map.js` and `src/i18n.js`. The tests catch a missing language or parameter.

## FAQ

**Does it replace Wireshark?** No. It tells you where to look, and Wireshark confirms it.

**Can it see inside encrypted traffic?** Only with your keys, in [Boss Mode](#boss-mode). Without them it uses timing, volume and the TLS greeting, which already reveal most connection and performance problems.

**I am learning. Can it teach?** Every finding comes with an explanation for beginners.

**Can it watch the network live?** No. During an ongoing incident, capture for a few minutes and open the file. Repeat as needed.

**Does it look inside tunnels?** Yes, when they are not encrypted: VXLAN, Geneve, GRE, IP inside IP, 6in4, the header of IPsec AH, and ERSPAN, which is how Cisco sends a mirror port to another network. The conversation inside is analyzed like any other. IPsec ESP and WireGuard stay closed.

**Will it catch every C2 channel or DNS tunnel?** No. Beaconing with a lot of jitter, a single long-lived connection, DNS over HTTPS and very slow tunnels can go unnoticed.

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
