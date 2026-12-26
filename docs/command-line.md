# Command line

The same engine and the same reports, for scripts and pipelines. [All the guides](README.md)

Each release brings the command line, and the build writes it to `dist/cli/packettriage.js`: the same engine and the same texts in one file for Node.js 18 or newer, with nothing to install.

```bash
node packettriage.js analyze capture.pcap
node packettriage.js analyze capture.pcap --fail-on broken,attack --format json --out result.json
node packettriage.js validate before.pcap after.pcap --require 10.20.0.30:5432 --out acceptance.pdf
node packettriage.js points client-side.pcap server-side.pcap
node packettriage.js export capture.pcap --finding dns-none --anonymize --out share.pcap
```

The exit code says how it ended, so it fits in a script or a pipeline. `--fail-on broken` fails for something broken or for a machine with strong signs of an attack, and `attack` fails for any suspicious behavior. `--known FILE` says which [networks and tools](diagnosis.md#your-network) are yours. `--help` lists everything.
