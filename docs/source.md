# Reading the source

Where each thing is, how the files fit together, and what the short names mean. [All the guides](README.md)

## How the files fit together

There is no bundler. `build.py` puts the files one after the other, in the order of `src/parts.json`, and the tests and the linter read the same list:

| Group | What it is | Who sees its names |
|---|---|---|
| `texts` | `I18N` and the texts of the page in three languages | everybody |
| `engine` | Reads and analyzes a capture. It never touches the page | the files of the group. Outside, only the names in `engine_gives`, as `Engine.name` |
| `page` | The screens, from `app.js`, which has the pieces that all of them use, to `start.js`, which turns the page on | the files of the group |

The command line is the first two groups, the reports and `src/cli.js`.

The files of a group share their names, as if they were one file. `npm run lint` reads all of them together, and fails when a name is defined twice, comes from nowhere, or is used by nobody.

## The way of a capture

| Step | File | Leaves |
|---|---|---|
| Read the file, packet by packet | `decode.js`, with `stream.js` for what arrives in pieces, `proto.js`, `lan.js` and `serv.js` for the protocols, and `boss.js` and `quic.js` for what the keys open | `cap`, with the packets in `cap.pkts` |
| Follow each conversation | `follow.js` | `x`: the conversations and everything that was heard about the network |
| Decide what happened to each one | `verdict.js` | `c.st` and `c.why`, and the lists `T.timeout`, `T.refused` and others |
| Look for problems | `find-path.js`, `find-app.js`, `find-lan.js`, `find-routing.js`, `find-servers.js`, `find-attack.js`, `find-hidden.js`, `find-malice.js`, `signs.js` | `D`, the findings |
| Say how sure each one is, and what cannot be answered | `proof.js`, `certainty.js`, `quality.js`, `sight.js`, `known.js` | `d.conf`, `d.up`, `d.dn`, `R.quality` |
| Put them together | `intel.js`, `causes.js`, `episodes.js`, `story.js`, `order.js` | `R.rca`, `R.incidents`, `R.priority` |

`analyze()`, in `analyze.js`, is this table as code. A detector is a function `findSomething(x)`: it takes from `x` what it needs, and calls `F_('signature', conversations, {parameters})` for each finding. It sends data, and never text.

## Short names

The same letters mean the same things in the whole engine.

| Name | What it is |
|---|---|
| `P` | All the packets. `P.at(i)` is one of them |
| `p` | A packet |
| `C` | All the conversations |
| `c` | A conversation: the packets of the same two addresses, ports and protocol |
| `S`, `O` | One side of a TCP conversation, and the other side |
| `D` | All the findings |
| `d` | A finding. In a file that reads bytes, the place where the data starts |
| `T` | The TCP conversations by reason, such as `T.reset` |
| `R` | The result: what the screens, the reports and the command line receive |
| `b`, `o`, `end` | In a file that reads bytes: the bytes, the place, and where the packet ends |
| `tr`, `esc` | A text in the language of the person, and a text made safe for the page |

### A packet

Text and numbers are in columns, in `packets.js`, because six million objects would not fit in the memory of a page.

| Field | What it is |
|---|---|
| `p.i` | Its number in the file, as Wireshark counts |
| `p.t` | Seconds after the first packet |
| `p.src`, `p.dst`, `p.sp`, `p.dp` | Addresses and ports |
| `p.sm`, `p.dm` | Hardware addresses |
| `p.proto` | `TCP`, `UDP`, `ICMP`, `ARP` or `Other`. `p.pn` has the number of the protocol when it is another one |
| `p.len`, `p.pl` | Size of the packet, and of the data that it carries |
| `p.seq`, `p.ack`, `p.win`, `p.fl` | Sequence, confirmation, window and flags of TCP |
| `p.mss`, `p.ws`, `p.sack` | Options of the opening |
| `p.ttl`, `p.id` | Hops left, and number of the IP packet |
| `p.hx` | What should be empty in TCP and is not: the reserved bits, from bit 16, and the urgent pointer of a packet with no URG flag |
| `p.vlan`, `p.vni`, `p.ts`, `p.td` | VLAN, number of the tunnel, and the two ends of the tunnel |
| `p.app`, `p.more` | The message that it carries, and the others when there is more than one. `p.app.k` says the protocol |
| `p.ev` | What the app saw in it: `retx`, `synre`, `dupack`, `zero`, `slow`, `cdup` (a copy made by the capture) and others |
| `p.dir` | 0 when it goes to the server, 1 when it comes back |
| `p.c` | The number of its conversation |
| `p.noseq` | The text of `tcpdump` did not have the sequence |

### A conversation

| Field | What it is |
|---|---|
| `c.a`, `c.b` | Who opened it, and the server |
| `c.cp`, `c.port` | Port of the client, and port of the server |
| `c.pk` | The numbers of its packets, for `P.at` |
| `c.bytes`, `c.by` | All the bytes, and the bytes sent by each side |
| `c.t0`, `c.t1` | First and last packet |
| `c.st`, `c.why`, `c.kind` | `ok`, `warn`, `fail` or `na` (this capture cannot tell), the reasons, and the kind of failure |
| `c.nm`, `c.sni` | Name of the server, and the name asked in TLS |
| `c.synT`, `c.saT`, `c.syns` | When the opening was asked, when it was accepted, and how many times it was asked |
| `c.rttS`, `c.rttC`, `c.rtt` | Time to the server, time to the client, and both |
| `c.nrep` | Packets that came back from the server |
| `c.think`, `c.maxTh` | Time of each reply, and the longest one |
| `c.pend` | How long the last request had been waiting when the conversation ended |
| `c.zw`, `c.zwDur` | Times that a receiver was full, and for how long |
| `c.rst`, `c.rstBy`, `c.end` | Whether it was cut, by which side, and which side ended it |
| `c.opt` | What each side offered in the opening |
| `c.ttl` | First TTL of each side |
| `c.cliAck` | The client confirmed the opening, although the reply is not in the capture |
| `c.tk` | In Boss Mode, how the encrypted session ended: `c.tk.s` is `open` when the keys opened it |
| `c.ic` | Packets of ICMP that speak about it |

### One side of a TCP conversation

| Field | What it is |
|---|---|
| `S.next` | The sequence expected next |
| `S.lastAck` | The last thing that this side confirmed |
| `S.data`, `S.retx` | Packets with data, and the ones that were sent again |
| `S.dup` | Times that it repeated the same confirmation |
| `S.zero` | Packets that said that this side is full |
| `S.wn`, `S.wf` | Packets measured against the window of the other side, and the ones that filled it |
| `S.holes`, `S.lost` | What the other side confirmed and this capture does not have: stretches and bytes |

### A finding

| Field | What it is |
|---|---|
| `d.sig` | Its signature, as in `sigs.js` |
| `d.sev`, `d.conf` | `crit`, `warn` or `info`, and how sure it is: `c3` confirmed, `c2` probable, `c1` a clue |
| `d.convs` | The conversations that it speaks about |
| `d.p` | The parameters of its text |
| `d.sub` | What it is about. The same signature with another subject is another finding |
| `d.n`, `d.t`, `d.on` | How many times, when, and when it started |
| `d.ws` | The filter for Wireshark |
| `d.ev`, `d.proof` | The packets that show it, and what they are: the fact itself, a part of a set, what never came, or where it starts. Explained in `proof.js` |
| `d.up`, `d.dn` | What makes it more certain, and less certain |
| `d.known` | The tool declared by the person that explains it |

## Rules of the house

- Every detector has a planted capture where it speaks, and a healthy look-alike where it stays quiet.
- A number that decides has a test on both sides, in `tests/edges.txt`. The ones that still have none are in `tests/limits.txt`.
- No function has more than 200 lines of its own, without counting the functions inside it. The linter measures it.
- `npm ci` once, and then `npm run format` before a commit. In Python, `ruff format build.py tests tools examples`.
