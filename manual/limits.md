title: Limits
lead: What PacketTriage does not do, and the numbers where each part stops. When a limit is reached, the page says so.
code: src/decode.js src/files.js src/search.js src/strings.js src/logins.js src/graph.js src/sources.js src/known.js

## Numbers

| What | Limit |
|---|---|
| Size of the file | None. It is read in parts |
| Packets analyzed in detail | {{maxPackets}} at a time. The rest is counted, and you can choose another part |
| Conversations | About a million, by the memory of the browser |
| Automatic reading of content (files, e-mails, credentials, strings) | Captures up to 200 MB. Above it, click the button |
| [Files](files) | {{lim.files}} in the list, 2 GB per download |
| [Search](search) | {{lim.search}} results |
| [Strings](search#strings) | {{lim.texts}} different texts with a kind and {{lim.others}} others. {{lim.long}} characters of each |
| [E-mails](emails) and [Credentials](credentials) | {{lim.mail}} of each |
| [Graph](graph) | 1,000 entities and 5,000 relationships drawn. The files export all that the filters select |
| [Map](global-traffic) | The 150 strongest flows drawn |
| [Indicators](security#indicators) | A list of up to 30 MB |
| [Logs](security#logs-and-flows) | 300 MB each, {{lim.logs}} records |
| [Own rules](rules) | 500 rules |
| [Your network](assets#your-network) | {{lim.known}} lines |
| [List of cases](diagnosis#the-case-queue) | 200 on each page |
| Manifest to bring back | 32 MB |

## What it does not do

- **Capture live traffic.** It opens files.
- **Watch a network.** During an incident, capture for a few minutes, open, and repeat.
- **Open encrypted traffic without the keys.** With them, see what [Boss Mode](boss-mode) opens.
- **Open IPsec ESP, WireGuard and encrypted SMB 3**, even with keys.
- **Read Wi-Fi captures in monitor mode.**
- **Block, change or fix anything** in your network.

## What it can miss

- Calls to a command server with irregular intervals, or one single long connection.
- DNS over HTTPS, and very slow DNS tunnels.
- Data hidden in the headers that was encrypted and not turned into letters, because it looks like any random number. Also a channel in the time between the packets, or one letter now and then among normal connections.
- An attack that uses only valid logins, from the usual machines.
- Anything that did not pass through the capture point.
- Protocols that it does not know. They appear in [Traffic](traffic), without a diagnosis.

## What it can get wrong

- A backup, a vulnerability scanner or an update that looks like an attack. [Declare the ones you know](assets#your-network).
- The system or the role of a machine behind NAT.
- The country of an address, when the database is old.
- A slow server, when the delay is in something behind it that was not captured.

That is why the rule is [Trust, but verify](trust-but-verify).

## Browsers

The automated tests run in Chromium, the base of Chrome and Edge. Current versions of Firefox and Safari have what the app needs, and are tested less. A large capture needs memory: see [the numbers](opening-captures#large-captures). On a phone, use small captures.
