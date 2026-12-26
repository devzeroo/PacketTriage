title: Make a good capture
lead: The diagnosis is as good as the capture. Where you capture, when you start and what you repeat decide what can be found.
texts: m.tip bm.how

PacketTriage does not capture. Use the tools you already have: Wireshark, `tcpdump`, `pktmon` or `netsh` on Windows, or the packet capture of your firewall.

## Five rules

1. **Start before the problem.** The opening of a connection carries the most information. A capture that starts in the middle of a conversation loses it.
2. **Save the whole packet.** Use `-s 0`. With cut packets, errors written inside the content cannot be read.
3. **Capture both directions.** With only one, a missing answer proves nothing. Check the configuration of the mirror port.
4. **Repeat the steps that fail**, and write down the time.
5. **Do not filter too much.** Keep DNS and ICMP in the file: they often explain the failure of another protocol.

## Where to capture

| Question | Where |
|---|---|
| The user complains about slowness | On the computer of the user. The times are the ones that person feels |
| Is it the network or the server? | On the server. If the request does not arrive, the problem is on the way |
| Where does it get lost? | On both sides at the same moment, for [Two capture points](two-points) |
| Problems of the local network, such as a duplicate IP | On a mirror port (SPAN) of the switch of that network |
| Did a change break something? | At the same point, before and after, for [Compare](compare) |

After an analysis, [Root cause](root-cause) says **where to capture next** for each problem.

## Commands that help

Everything from one server, on Linux:

```bash
tcpdump -ni any -s 0 -w server.pcap host 10.20.0.30
```

For hours, in files of 100 MB, keeping the last 20. Open several of them together in PacketTriage:

```bash
tcpdump -ni eth0 -s 0 -C 100 -W 20 -w ring.pcap
```

On Windows, without installing anything:

```bat
pktmon start --capture --pkt-size 0 --file-name capture.etl
pktmon stop
pktmon etl2pcap capture.etl --out capture.pcapng
```

Only the text of the terminal is available? The output of `tcpdump -n` can be [pasted](opening-captures#paste-text). It has less detail.

## With the keys, for encrypted traffic

To read what is inside TLS later, the browser or the application has to write a key log **while** you capture. See [Boss Mode](boss-mode#get-a-key-log).

## Before and after a change

- Capture at the same point, with the same filter, both times.
- Repeat the same steps: open the system, log in, search, save.
- Start capturing before using the system, to record DNS and the start of the connections.
- Keep the good capture with the change request. It becomes the reference for the acceptance test. If you cannot keep the packets, keep a [baseline](validate#keep-a-baseline).

> [!WARNING]
> **Capture only where you are allowed to.** A capture carries addresses, names, messages and passwords. To share one, [export an anonymized copy](export#anonymize).
