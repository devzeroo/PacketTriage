title: Your own rules
lead: Turn what matters only in your network into signatures, with conditions in JSON and no code.
open: signatures
texts: ru.
code: src/rules.js

Some things are only wrong in your network: a workstation that talks to the database, a server that should never reach the Internet, a certificate name that must not appear. A rule describes the conversation, and PacketTriage treats what it finds like any other finding: it goes to [Diagnosis](diagnosis), to the timeline and to the reports.

## Apply a rule

1. Open [[t3]] and, at the end of the screen, [[ru.t]].
2. Paste the text, choose [[ru.file]], or start with [[ru.ex]].
3. Click [[ru.go]].

A rule that cannot be used is left out, and the reason is written below. The others work. The rules stay in this browser and run on every capture that you open, until you click [[ru.off]]. [[ru.save]] writes them to a file, to share with the team or to use in the [command line](command-line).

> [!NOTE]
> A rule runs no code. It only compares values, so opening a file of rules from somebody else is safe.

## A first rule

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

## The parts of a rule

| Key | Value |
|---|---|
| `name` | Required. The title in the list |
| `when` | Required. The conditions |
| `id` | A fixed name for the signature. Without it, it is made from `name` |
| `severity` | `broken`, `attention` or `note`. Default: `attention` |
| `finding_type` | {{findingTypes}}. Default: `protocol_event` |
| `kind` | `network` or `application`, to choose the stage of the strip. Without it, the finding goes to security |
| `count` | How many times it has to happen. See [Count](#count) |
| `about` | What the rule looks for |
| `text` | The title of the finding. `{src}`, `{dst}` and `{service}` are replaced |
| `cause` | The usual cause |
| `check` | A list of up to 8 next steps |
| `mitre` | A list of ATT&CK techniques, such as `T1021` or `T1021.002` |

A file can have up to 500 rules.

## Conditions

A condition has a `field`, an `op` and a `value`. Without `op`, it is `is`. Join them with:

- `all`: every one has to be true. A plain list `[ ... ]` means the same.
- `any`: at least one.
- `none`: not one of them.

They can go inside each other, up to 6 levels and 200 conditions.

### Fields

| Field | What it is |
|---|---|
| `src`, `dst` | Address of who started the conversation, and of who was called |
| `src_port`, `port` | Port of the client, and of the service |
| `proto` | `TCP`, `UDP`, `ICMP`, `ARP` or `Other` |
| `service` | Name of the usual service of the port, such as `https` or `dns` |
| `status` | `fail`, `warn`, `ok` or `na`, as in [Traffic](traffic#the-status-of-a-conversation) |
| `name`, `sni` | Name of the server, and the name asked for in the TLS greeting |
| `bytes`, `bytes_out`, `bytes_in` | Volume in total, sent by the client, and received by it |
| `packets`, `duration` | Number of packets, and seconds from the first to the last |
| `rtt`, `wait` | Round trip and longest wait for a reply, in seconds |
| `resent_pct` | TCP data sent again, in percent |
| `tls`, `ja3`, `ja4` | Version of TLS, such as `TLS 1.2`, and fingerprints of the client |
| `url`, `dns` | Address of an HTTP request, and names asked in DNS |
| `vlan`, `vni` | Number of the VLAN, and of the VXLAN or Geneve network |
| `src_private`, `dst_private` | `true` when the address is internal |
| `hour_utc` | Hour of the start, from 0 to 23, in UTC |

A field that the capture does not have, such as `rtt` when the opening was not captured, makes the condition false.

### Comparisons

| Comparison | True when the value of the field |
|---|---|
| `is`, `not` | is equal, or is different |
| `in`, `not_in` | is in a list, or is not |
| `contains`, `starts`, `ends` | has this text, starts or ends with it |
| `matches` | matches a regular expression |
| `gt`, `lt` | is greater, or is less, than a number |
| `net` | is inside a network, or one of a list of networks, such as `10.0.0.0/8` |

Text is compared without distinction of capitals. A regular expression has up to 300 characters and accepts no look-around or back-reference, so that no expression can freeze the page.

## Count

Without `count`, one conversation is enough. With it, the rule only matches when there are enough:

| Key | Meaning |
|---|---|
| `min` | How many are needed |
| `by` | What to count together: `src`, `dst`, `service`, `pair` or `all`. Default: `service` |
| `distinct` | Count the different values of a field, instead of the conversations |
| `within` | Only inside this number of seconds |

One client that talks to more than eight servers in a minute:

```json
{ "name": "Client that reaches many servers",
  "severity": "attention",
  "finding_type": "suspicious_behavior",
  "when": { "field": "dst_private", "value": true },
  "count": { "min": 9, "by": "src", "distinct": "dst", "within": 60 } }
```

Work outside business hours, by the UTC time of the capture:

```json
{ "name": "Remote access at night",
  "when": { "all": [
    { "field": "port", "op": "in", "value": [22, 3389] },
    { "any": [ { "field": "hour_utc", "op": "lt", "value": 9 },
               { "field": "hour_utc", "op": "gt", "value": 22 } ] } ] } }
```

## Check a file before you use it

```bash
node packettriage.js rules my-rules.json
node packettriage.js analyze capture.pcap --rules my-rules.json
```
