title: Assets
lead: Every machine that spoke in the capture, what it seems to be, what it offers and what was found about it.
open: assets
texts: as. cf. os. ro. si. kn.
code: src/intel.js src/oui.txt src/known.js src/sight.js

The list is made only from the packets. Nothing is asked to the network, so it is safe to use on a capture of any place.

![The Assets screen](tour:assets)

## The table

| Column | Where it comes from |
|---|---|
| [[as.host]] | The address |
| [[as.name]] | DNS answers, DHCP, TLS names, HTTP, NetBIOS and others seen in the capture |
| [[as.role]] | The services that it answered and how it behaved |
| [[as.os]] | Signs that each system leaves in its packets |
| [[as.mac]] | The card address and its maker, from a table inside the app |
| [[as.sv]] | Ports that accepted a connection or gave an answer |
| [[si.col]] | How many points the capture let the app verify about it, such as `4/6`. See [below](#what-the-capture-let-the-app-verify) |
| [[as.find]] | How many findings involve it, and the worst severity |

Search by address, name, vendor, system or port, and choose a role to see only the databases, the routers, the printers and so on. Addresses that were contacted and never answered are counted apart.

> [!NOTE]
> The MAC of a machine behind a router does not reach the capture. The table says so, instead of showing the MAC of the router as if it were its own.

## How sure is the system?

| Level | Meaning |
|---|---|
| [[cf.3]] | Different signs agree. It is still an estimate |
| [[cf.2]] | One clear sign. A program can lie about the system |
| [[cf.1]] | Only one hint, or hints that disagree |

When there are signs of more than one system at the same address, there is probably a router (NAT) or a proxy in front of several machines.

## The card of a machine

Click a line to open it:

- [[as.id]]: names, system with the signs that support it, MAC and vendor, software that it announced.
- [[as.beh]]: when it spoke, how much it sent and received, how many conversations and how many failed, and [[as.with]].
- [[as.sv]]: each port, with the clients that used it.
- [[as.sec]] and [[as.dx]]: its findings. Click one to open the case.
- [[as.dom]]: the names it asked for.
- [[si.t]].

[[as.see]] filters [Traffic](traffic) by this address. [[as.ws]] copies the filter for Wireshark.

### What the capture let the app verify

One capture point sees some machines well and others from far away. For each machine, the card says what could be judged:

![What could be judged about one machine](media:asset-verified)

| Point | What it changes |
|---|---|
| [[si.dir]] | With only one side, a missing answer may just have taken another path |
| [[si.start]] | Without the opening, a refusal and a silence cannot be told apart |
| [[si.names]] | If its DNS does not pass here, a problem with names would not show |
| [[si.lan]] | Behind a router, a repeated address or a wrong gateway would not show |
| [[si.content]] | How many of its conversations are encrypted |
| [[si.time]] | In less than 10 minutes, a contact that repeats would not show |

> [!TIP]
> Read these lines before you write "nothing was found on this machine". With `1/6`, it means very little.

## Your network

Some things the packets cannot say. Open [[kn.t]], at the top of this screen, and write one per line:

![Your network, with one network and four tools](media:your-network)

```
network 200.10.20.0/24 Headquarters
scanner 10.0.0.9 Nessus
backup 10.0.0.20 Veeam
monitor 10.0.0.30 Zabbix
admin 10.0.0.40 Jump host
```

Each line has a word, an address or a network, and a name if you want. What comes after `#` is a comment. [[kn.go]] reads the capture again with it, and [[kn.off]] forgets everything.

| Word | What changes |
|---|---|
| `network` | Public addresses of the company count as inside, so what goes to them is not an upload to a stranger |
| `scanner`, `backup`, `monitor`, `admin` | What that kind of tool usually does becomes a **note** that says why, and stops counting as a sign of attack |

Nothing is hidden. Only what is usual for that tool is explained: a scanner that sends files outside is still pointed out. When only a part of a finding comes from the tool, the finding stays as it is and says so.

The reports say what was declared. The list stays in this browser, and the [command line](command-line#all-the-options) reads the same lines with `--known`.

> [!WARNING]
> An intruder likes machines that are allowed to do everything. Declare one address, not a whole network, and only what you are sure of.

## What to use it for

- **Inventory of a network that you do not know**, before a change or during an incident.
- **Something that should not be there**: a server role on a workstation, or an unknown vendor.
- **Software out of date**: the versions that machines announce are listed.

The list can be saved as CSV in [Reports](reports).
