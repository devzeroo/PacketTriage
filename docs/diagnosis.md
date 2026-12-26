# Diagnosis

Where to start, how a finding becomes a cause, and what each finding is worth. [All the guides](README.md)

## Where to start

A capture opens in **Diagnosis**, with four numbers on top and the queue of cases below. The first case of the queue is where to start, and the order is the same in the list of cases, the reports, the command line and the summary for the AI:

1. An incident with strong signs of an attack.
2. The first cause of what is broken, because fixing it may fix the others.
3. What is broken on its own.
4. An incident with weaker signs.
5. The first cause of what needs attention, and then the rest.

A note never starts anything. The notes stay behind a link at the end of the queue. The four numbers cut the queue to operational faults, what needs attention or signs of security, or open the groups of root cause.

## From the finding to the cause

The **Diagnosis** tab does not stop at a list. When findings share a server, a client or a dependency, and the order in time agrees, PacketTriage draws the chain: **probable cause, observed effect, possible impact**. Each link shows why it was made. The links are hypotheses, and a cause is only confirmed when you fix it and the effects go away.

**Why this cause?** Each link opens to show what supports it, what speaks against it, what the capture could not show, and why the other candidates lost, with a test that tells them apart. A cause that the numbers rule out says so. When two causes fit equally well, the page calls it a tie instead of choosing for you. It also says **where to capture next**. There are no percentages, because nothing here was calibrated.

Below it, **performance**: round trip, connection setup, first byte and DNS at P50, P95 and P99, retransmission, full receivers, useful speed and bandwidth-delay product of the largest transfers, and whether the delay grows when the network is busy (bufferbloat). The page says how long the capture is, how many samples each number has, and whether the capture point favors the client or the server.

## Types of finding

Severity says how serious a finding is. The type says what kind of statement it makes, because a possible data theft is not something broken, and a capture with holes is not a fault of the network. Each case in **Diagnosis** shows its type, and the reports, the JSON and the [library](../library/README.md) carry it too.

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

## Your network

Some things the packets cannot say. In **Assets**, open *Your network* and write one per line:

```text
network 200.10.20.0/24 Headquarters
scanner 10.0.0.9 Nessus
backup  10.0.0.20 Veeam
monitor 10.0.0.30 Zabbix
admin   10.0.0.40 Jump host
```

- **A network of the company** with public addresses counts as inside, so what goes to it is not an upload to a stranger.
- **A known tool** often does what an attacker does. A finding that comes only from it, and is what that kind of tool does, becomes a note that says why, and stops counting as a sign of attack. A scanner that sends files outside is still pointed out.

Nothing is hidden, the reports say what was declared, and the list stays in your browser. The command line reads the same lines with `--known FILE`.

## Custom rules

What matters only in your network can become a signature, without code. In **Signatures**, open *Custom rules* and write conditions in JSON:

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

## Three ways to watch the traffic

**Packets**, the default, shows each packet crossing the network: it blows up in the middle when nobody answers, comes back red when refused, and flies slower when the connection is slow.

**Flow** turns the same capture into a Sankey diagram. Thickness is the number of packets, and a cut ribbon means that nobody answered.

**Journey** turns each conversation into a block that goes through the stages in order (local network, DNS, path, server, application) and stays where something went wrong.

<table>
  <tr>
    <td width="50%"><img src="media/flow.png" alt="Flow view in light mode"></td>
    <td width="50%"><img src="media/journey.png" alt="Journey view"></td>
  </tr>
</table>
