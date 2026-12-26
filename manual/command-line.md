title: Command line
lead: The same engine and the same texts in one file for Node.js, for scripts, pipelines and servers without a screen.
code: src/cli.js

## Get it

Each [release](https://github.com/devzeroo/PacketTriage/releases) brings `packettriage.js`. It needs Node.js 18 or newer and nothing else. From the source, `python3 build.py` writes it to `dist/cli/`.

It makes no connection. Everything happens on the machine where it runs.

## Commands

| Command | What it does | The screen with the same work |
|---|---|---|
| `analyze` | What is wrong, and what to do next | [Diagnosis](diagnosis) |
| `validate` | Approves or rejects a change | [Approve a change](validate) |
| `points` | Loss, delay and changes between two places | [Two capture points](two-points) |
| `baseline` | Keeps how a capture behaves, without its packets | [Baseline](validate#keep-a-baseline) |
| `export` | Writes a smaller capture | [Export](export) |
| `anonymize` | Writes a capture without addresses, names and contents | [Anonymize](export#anonymize) |
| `rules` | Checks a file of rules | [Your own rules](rules) |
| `signatures` | Lists what is looked for | [Signatures](signatures) |

## Examples

Analyze, and save the report in the format of the name:

```bash
node packettriage.js analyze capture.pcap
node packettriage.js analyze capture.pcap --out report.pdf
node packettriage.js analyze ring_*.pcap --lang pt --out report.html
```

Fail a job when something is broken, or when any behavior looks like an attack:

```bash
node packettriage.js analyze capture.pcap --fail-on broken,attack --format json --out result.json
```

Read from another program:

```bash
tcpdump -ni eth0 -s 0 -c 100000 -w - | node packettriage.js analyze -
```

Accept or reject a change window:

```bash
node packettriage.js validate before.pcap after.pcap \
  --require 10.20.0.30:5432 --map "10.0.0.5 -> 10.9.0.5" --out acceptance.pdf
```

Send only one problem to a supplier, without your data:

```bash
node packettriage.js export capture.pcap --finding dns-none --anonymize --out share.pcap
```

The names for `--finding` are in the output of `signatures`.

Say which networks and tools are yours, so that a backup is not taken for a leak. The format is in [Your network](assets#your-network):

```bash
node packettriage.js analyze capture.pcap --known network.txt
```

## The options that need a word more

| Option | What to know |
|---|---|
| `--rules` | [Your own rules](rules), from a file |
| `--known` | The file above. A line that is not understood stops the command, and the message has its number |
| `--from`, `--to` | Only this part, in seconds after the first packet |
| `--max` | Packets kept in detail. The rest is summarized |
| `--logs` | [Logs of Zeek or Suricata](security#logs-and-flows) of the same period. Repeat it for more files |
| `--criteria`, `--print-criteria` | The limits of `validate`. Write them with the second, change them, and give them back with the first |
| `--strict` | In `validate`, what got slower than the limits also rejects the change |
| `--host`, `--port` | In `export`, only the conversations of this address or port. They add to `--finding` |
| `--names` | Writes the [table of replacements](export#the-table-of-replacements). Keep it to yourself |

The values of `--fail-on` are `broken`, `attention` and `attack`. `broken` also fails when a machine shows strong signs of an attack.

The list of findings follows the same [order of priority](diagnosis#where-to-start) as the screen. The JSON has the SHA-256 of the engine and the rules that gave the answer, so two results can be compared with care.

## In a pipeline

```yaml
- name: Check the capture of the smoke test
  run: node packettriage.js analyze smoke.pcap --fail-on broken --quiet --out diagnosis.md
```

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Done. In `validate`, the change is approved |
| `1` | Failed. In `analyze`, something in `--fail-on` was found. In `validate`, the change is rejected |
| `2` | Wrong use, or a file that could not be read |
| `3` | `validate`: approved with degradation |
| `4` | `validate` and `points`: the captures cannot be compared |

> [!BETA]
> Do not let a pipeline block a machine or an address on its own because of `attack`. Let it open a ticket, and let a person verify.

## All the options

This is the output of `--help`:

{{help}}
