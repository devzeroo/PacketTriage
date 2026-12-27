# How it works

The engine, the files of the source and the example captures. [All the guides](README.md)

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

[Reading the source](source.md) explains how the files fit together and what the short names mean.

| Path | What is in it |
|---|---|
| `src/parts.json` | The list of the source files, in order. The build, the tests and the linter read it |
| `src/decode.js` | File formats, link to transport layers, application protocols |
| `src/packets.js` | The packets kept in detail, in columns outside the memory limit of objects |
| `src/stream.js` | Reassembly of TCP streams, with limits per message, per flow and in total |
| `src/job.js` | The analysis in a Web Worker, with progress and cancel |
| `src/sigs.js` | One line per signature: stage, group, severity, traffic needed, certainty, explanation, type of finding |
| `src/lan.js`, `src/serv.js` | Protocols of the local network, of routers and of servers: VLAN, LACP, OSPF, IS-IS, BGP, SSH, syslog, RPC, equipment |
| `src/analyze.js` | The analysis as a list of steps, from the first packet to the result |
| `src/follow.js`, `src/verdict.js` | TCP state machine, and the verdict of each conversation |
| `src/finds.js`, `src/find-*.js` | Detectors, by subject: path, app, LAN, routing, servers, attack, malware |
| `src/proof.js`, `src/certainty.js` | The packets that show each finding, and how sure it is |
| `src/signs.js` | Weak signs of an intrusion and the hosts to investigate |
| `src/episodes.js`, `src/story.js` | Correlated incidents: which signs of one host make a story, what it asks for, the order and the machines |
| `src/order.js` | Where to start: the one order of the screens, the reports and the command line |
| `src/known.js` | The networks and the tools that the person declares |
| `src/sight.js` | What the capture let the app verify, machine by machine |
| `src/lookup.js` | Lists of conversations by service and by machine, so that no detector reads the whole capture again |
| `src/quality.js` | Quality of the evidence, and the signatures evaluated only in part |
| `src/causes.js` | Why each root cause was chosen, what weakens it and where to capture next |
| `src/intel.js` | Assets, performance, root cause, hunting, indicators and MITRE ATT&CK |
| `src/graph.js`, `src/geo.js`, `src/world.js` | Investigation graph, network path, sums by country and operator, shapes of the countries ([Natural Earth](https://www.naturalearthdata.com/), made by `tools/world.py`) |
| `src/hash.js`, `src/oui.txt` | SHA-256 in pieces, table of network card makers |
| `src/compare.js`, `src/validate.js`, `src/points.js` | Comparison of two captures, verdict of a change and baselines, two capture points |
| `src/files.js`, `src/search.js`, `src/strings.js`, `src/logins.js` | Files put together again, search in the content, every text of the capture, logins and e-mails |
| `src/frames.js`, `src/anon.js` | Fields and bytes of a packet, export and the anonymizer |
| `src/rules.js`, `src/sources.js`, `src/netflow.js` | Your own rules, logs of Zeek and Suricata, GeoIP tables, NetFlow and IPFIX |
| `src/report.js`, `src/pdf.js` | Reports, the same for the page and the command line, and the PDF writer |
| `src/cli.js`, `src/app/` | Command line, and what makes a hosted copy installable |
| `src/catalog/` | Titles, evidence, causes and next steps in three languages |
| `src/app.js`, `src/views.js`, `src/tools.js`, `src/graph-view.js`, `src/graph-iso.js`, `src/geo-view.js`, `src/pane.js`, `src/vt.js`, `src/ai.js`, `src/files-view.js`, `src/content-view.js`, `src/strings-view.js`, `src/start.js`, `src/page.html`, `src/skin.css` | The page |
| `src/ui.js`, `src/ui-intel.js`, `src/ui-tools.js`, `src/ui-map.js`, `src/ui-vt.js`, `src/ui-ai.js`, `src/ui-files.js`, `src/ui-content.js`, `src/ui-strings.js` | The texts of the page |
| `examples/` | The four example captures and the scripts that generate them |
| `library/`, `tools/library.js` | The [library of detections](../library/README.md): codes, how each one works, samples and what to expect, and the script that writes its pages |
| `tests/` | Planted faults, near misses, damaged files, real captures and the runners |

## Example captures

They open in Wireshark too. All of them are invented and use private and documentation addresses. The first one also has real addresses of public bodies, universities and mirrors, so that the map has something to show, and only in everyday traffic: whoever attacks has a documentation address and a name that does not exist.

| File | Story |
|---|---|
| [`company-incident.pcap`](../examples/company-incident.pcap) | The one that opens first: a company on the internet, with traffic to 26 countries, 11 planted faults and one intrusion from the first probe to the exfiltration. It comes with a [list of indicators](../examples/example-indicators.csv) and the [alerts of a sensor](../examples/example-alerts.json) |
| [`office-incident.pcap`](../examples/office-incident.pcap) | A busy office with 14 planted faults, from a duplicate IP to choppy voice |
| [`before-change.pcap`](../examples/before-change.pcap) | Everything works, minutes before the change window |
| [`after-change.pcap`](../examples/after-change.pcap) | Firewall replaced, ERP on a new server, three integrations broken |
| [`intrusion-exercise.pcap`](../examples/intrusion-exercise.pcap) | One compromised workstation, from the download to the exfiltration. The "executable" is plain text |
| [`boss-mode-exercise.pcap`](../examples/boss-mode-exercise.pcap) | Encrypted traffic that looks healthy, with 7 faults inside (8 findings). Open it with its [keys](../examples/boss-mode-exercise.keys) in [Boss Mode](boss-mode.md) |
| [`http3-exercise.pcap`](../examples/http3-exercise.pcap) | The same idea over HTTP/3: UDP that looks healthy, with 6 faults inside (7 findings). Open it with its [keys](../examples/http3-exercise.keys) |

## Tests

The commands are in [CONTRIBUTING.md](../CONTRIBUTING.md).

- **Faults:** every signature fires on its own capture, a clean capture raises no alarm, the three languages carry the same parameters, and the examples still tell the same story.
- **Near misses:** 271 healthy captures that look almost like the fault, such as a backup inside the network or a user browsing, for 279 of the signatures.
- **Streams:** each capture is rewritten in five ways, and the diagnosis of the application must not change.
- **Real captures:** 62 files from the public test suites of Zeek, tcpdump, Wireshark and nDPI, pinned by commit and SHA-256. Everything reported in each one was confirmed with `tshark`, and anything new fails the test. They are downloaded, not redistributed here.

During development, addresses, ports and TCP payload lengths were also compared with `tshark`, packet by packet, on 45 public captures.
