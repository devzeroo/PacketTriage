# Contributing to PacketTriage

Thank you for helping. Issues and pull requests are welcome, in English, Portuguese or Spanish. Code, comments and commit messages are written in English.

## Before anything else: protect the data

**Do not attach captures from real networks**, even if they look harmless. They carry addresses, names, cookies and passwords. Describe the sequence of packets, or write a synthetic capture with the helpers in `examples/gen.py`.

## License of what you send

PacketTriage is under the [AGPL-3.0](LICENSE), and contributions need the [Contributor License Agreement](CLA.md). In short: you keep the ownership of what you wrote, and you allow Daniel Oliveira to publish it under the AGPL and also under other terms, including commercial ones. Read the whole text, it is short.

To accept it, mark the box in the description of your pull request. A pull request without it cannot be merged. Issues do not need it, unless you put code or text there to be included.

## Set up

```bash
python3 build.py                    # writes dist/index.html
pip install scapy cryptography      # only for the tests
python3 tests/plant.py
node tests/run.js
node tests/intel.js
node tests/incidents.js
node tests/quality.js
node tests/causes.js
node tests/trust.js                 # what the app may say, and what it may not
node tests/detections.js            # scans, two points, losses of the capture, tunnels and incidents with two stories
node tests/order.js                 # one order of priority for the screens, the reports and the command line
node tests/known.js                 # networks and tools declared by the person
node tests/sight.js                 # what the capture let the app verify of each machine
node tests/edges.js                 # both sides of each number in tests/edges.txt: with one more it speaks, with one less it is quiet
node tests/proof.js                 # each finding points at the packets that show it, compared with tshark when it is installed
node tests/second.js                # 72 captures of an independent reviewer, and what the app still gets wrong in them
node tests/readers.js
node tests/map.js                   # investigation graph, GeoIP and the sums of the map
node tests/streams.js
node tests/fuzz.js
node tests/speed.js                 # 14 shapes of traffic, small and four times larger: the time may not explode
node tests/real.js                  # downloads public captures
node tools/accuracy.js --check      # library/ACCURACY.md says what was measured, after real.js
node tests/cli.js                   # the command line, after build.py
node tests/same.js                  # the browser and the command line write the same JSON, after build.py (needs Playwright)
node tests/proof-page.js             # what a finding rests on, and its packets, after build.py --app (needs Playwright)
node tests/screens.js               # graph and map in a browser, after build.py (needs Playwright)
node tests/boss.js                  # Boss Mode: TLS made by OpenSSL, opened, damaged and with the wrong keys
node tests/quic.js                  # the same for QUIC and HTTP/3, made by aioquic (pip install aioquic)
node tests/files.js                 # files put together again, compared byte by byte with what was sent
node tests/content.js               # search, logins and e-mails, against conversations with a known answer
node tests/strings.js               # every text of the capture, and what must stay covered
node tests/app.js                   # installs a hosted copy in a browser, after build.py --app (needs Playwright)
node tests/boss-page.js             # Boss Mode on the page, after build.py (needs Playwright)
node tests/files-page.js            # the Files tab, after build.py --app (needs Playwright)
node tests/content-page.js          # what a password never reaches, after build.py --app (needs Playwright)
node tests/strings-page.js          # the list of texts on the page, after build.py --app (needs Playwright)
node tests/vt.js                    # lookup on VirusTotal, against a stand-in, after build.py --app (needs Playwright)
node tests/ai.js                    # Flima AI, against stand-ins for the providers, after build.py --app (needs Playwright)
node tests/links.js                 # every link between the documents opens something
node tests/look.js                  # the CP Theme look and the way back, after build.py (needs Playwright)
node tests/incidents-page.js         # the packets of an incident and the manifest, after build.py --app (needs Playwright)
node tests/causes-page.js            # why each cause was chosen, on the page, after build.py --app (needs Playwright)
node tests/trust-page.js            # half a capture, notes, commands and Markdown on the page, after build.py --app (needs Playwright)
node tests/order-page.js            # where to start, and a list with thousands of cases, after build.py --app (needs Playwright)
node tests/quality-page.js           # the quality of the evidence and the signatures evaluated in part, after build.py --app (needs Playwright)
```

The engine must stay free of runtime dependencies and must never open a network connection.

Before you change the engine, read [Reading the source](docs/source.md): it says where each thing is and what the short names mean.

## Add a signature

Suppose you want `dns-foo`.

1. **`src/sigs.js`**: add a line with `id stage group severity traffic certainty explanation type`.

   | Field | Values |
   |---|---|
   | stage | 1 local network, 2 names, 3 path, 4 server, 5 application, 6 security, 7 capture |
   | severity | `crit` something is broken, `warn` deserves attention, `info` a note |
   | traffic | what the capture must contain for the signature to be evaluated, such as `dns` or `tcp` |
   | certainty | 3 written in the packets, 2 fits what the packets show, 1 a clue. It is the starting point: the evidence of each capture raises or lowers it |
   | explanation | a key of `LEARN` in `src/i18n.js` |
   | type | `event`, `fault`, `perf`, `expose`, `behave`, `hypo` or `limit`, explained at the top of the file |

2. **`src/find-*.js`**, the file of its subject: find the conversations and call `F_('dns-foo', conversations, {parameters})`. Send data only, never text.

3. **`src/catalog/en.txt`, `pt.txt`, `es.txt`**: one line in each, with the fields separated by `|`:

   ```
   id|name|looks for|title|what appeared|cause;;cause|next step;;next step
   ```

   `{srv}` inserts a value, `{t:ms}` formats it, `{n#query#queries}` makes the plural, and `{x?if set:otherwise}` chooses a text. Put the most common cause first, and use backticks for commands.

4. **`tests/plant.py`**, **`tests/plant_net.py`** or **`tests/plant_hidden.py`**: build a small capture with the fault and finish with `case('dns-foo')`. Then build the closest healthy situation you can think of and finish with `near('dns-foo--why-it-is-healthy')`.

5. **`library/detections.txt`**: the entry in the [library](library/README.md), with the next free number of its type. A code never changes and is never used again: a signature that leaves the app keeps its entry, with `retired: reason`.

   ```
   PT-DNS-019 dns-foo
   how: How it decides, with the limits that are in the code.
   also: What innocent thing can look the same. Optional.
   when: How long to capture, and what to do meanwhile. Optional.
   ```

   Then `node tools/library.js --samples` takes the samples from the planted captures (it needs `tshark`) and writes the pages. If you only changed a text, `node tools/library.js` is enough.

6. **The numbers.** `node tests/edges.js --write` finds how much evidence turns the signature on, and writes it in `tests/edges.txt`. Read the lines that changed: a finding that speaks with one packet has to be a fact. Then `node tools/accuracy.js` measures again and writes [how often it is right](library/ACCURACY.md).

Pass the packets that show the fault in `show:`. When the signature is a habit, or something that did not come, add it to `SETS` or to `PICK` in `src/proof.js`.

Lists that complete the picture, in `src/analyze.js`: `ABSENT`, if the signature rests on something missing, and `AGREE`, if another signature on the same host supports it. In `src/intel.js`: `ATTACKS`, if the behavior resembles a MITRE ATT&CK technique, and `STEPS` or `LINKS`, if the fault can cause another one.

Run the tests. They fail if the signature does not fire, if it fires on the near miss, if a language is missing, if a limit moved, if the library is out of date, or if the clean capture starts to raise alarms. When you change a number in a detector, `node tools/limits.js` says whether a test notices it on both sides. It takes some minutes.


## Keep the documentation true

[packettriage.com/docs](https://packettriage.com/docs/) comes from `manual/`. **A change in the app and the change in its page go in the same pull request**, and the tests make sure of it:

```bash
node tools/manual.js --check
```

It fails, and says which page and why, when:

- a screen, a button, a text, an option of the command line, a field of the rules or something that the browser keeps has no page;
- a text or a file that a page describes changed since a person last read that page;
- a link, an image or a name of a button does not exist;
- `manual/manual.json` was not written again.

To fix it:

1. Read the page that it names, in `manual/`, and correct what is not true any more. Often nothing changes.
2. `node tools/manual.js --reviewed PAGE` says that you read it.
3. `node tools/manual.js` writes `manual/manual.json`, which is what the site shows.

A page is Markdown, with a few additions. The first lines say what it describes: `title`, `lead`, `open` (the screen of the app), `texts` (the keys of the texts, or how they start) and `code` (the files). A new page also needs a line in `manual/index.txt`.

| Write | To get |
|---|---|
| `[[x.open]]` | The text of a button as it is in the app, in English. It changes with the app |
| `{{maxPackets}}` | A number that comes from the code. The names are in `tools/manual.js` |
| `> [!TIP]` | A box: `BETA`, `TIP`, `WARNING` or `NOTE` |

A link goes to another page, to a screen of the app, to the site or to a file of the repository. An image comes from `docs/media/`, or is a screen of the tour of the site:

```
[text](diagnosis#severity)   [text](app:graph)   [text](site:contact.html)   [text](repo:LICENSE)
![caption](media:case)       ![caption](tour:traffic)
```

## What makes a good signature

- It proves something with packets. If a healthy network can look the same, lower the certainty and say so in the causes.
- It stays silent when the capture is not good enough, such as when only one direction was recorded.
- The title says what is happening in words a manager understands. The next step says what to type or whom to call.

## Publish a release

`VERSION` in `main` always holds the number of the next release, so a build of `main` is never taken for a published one. `docs/releases/<version>.md` says what is new and grows with each change. To publish, take its first line out, commit, then `git tag v<version>` and push the tag. After it, put the next number in `VERSION`. The workflow tests everything, checks that the tag and `VERSION` agree, builds and publishes the files with their SHA-256. A version with a hyphen, such as `1.0.0-beta`, becomes a pre-release.
