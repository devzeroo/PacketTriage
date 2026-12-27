title: Privacy and data
lead: What stays on your computer, the two features that use the internet, and how to check it yourself.
texts: a.
code: src/app/

## The capture stays with you

The page reads the file inside the browser. There is no server to receive it. The [Content Security Policy](https://developer.mozilla.org/docs/Web/HTTP/Guides/CSP) of the app forbids every outgoing connection (`connect-src 'none'`), and the browser enforces it.

**Check it yourself:** open the developer tools, go to the Network tab, and open a capture. Or turn off the internet: it works in the same way.

## The two exceptions

Both are optional, and both stay off until you save a key of yours **and** press a button.

| Feature | What is sent | To whom |
|---|---|---|
| [VirusTotal Analysis](virustotal) | The addresses, names and hashes that you mark, and your key | VirusTotal, through the server that hosts the app, which records nothing |
| [Ask Flima AI](flima-ai) | A text summary of the analysis, your question, and your key | The provider that you chose, directly from the browser |

Each one runs in a small page apart, with its own policy, which can only reach that address. The capture and the packets are never sent.

## What the browser keeps

Only settings, and what you wrote yourself:

| Name | What it holds |
|---|---|
| `pt.mode`, `pt.skin` | Light or dark, and the look |
| `pt.view` | Packets, Flow or Journey |
| `pt.lang` | The language |
| `pt.crit` | The limits to [approve a change](validate), without the services and addresses |
| `pt.rules` | [Custom rules](rules) |
| `pt.known` | [Your network](assets#your-network): the networks, addresses and names that you declared |
| `pt.vt`, `pt.ai` | The keys of VirusTotal and of the AI provider. Kept only if you ask. Otherwise they go away with the tab |

Never a capture, an address taken from one, a note or a key of [Boss Mode](boss-mode). On a computer that others use, remember that your rules and your network stay there until you remove them. To erase it all, clear the data of the site in the browser.

## What is only in the open page

The case, the notes, the bookmarks, the review of incidents, your indicators, the logs and GeoIP databases that you opened, and the TLS keys. They are gone when you close the page. [Export a manifest](reports#bring-the-notes-back) to go on later.

## Passwords

Passwords found in a capture are covered until you click. Reports, lists and Flima AI always get them covered. In [Strings](search#strings), not every password can be recognized, so take care with that list. **An exported PCAP carries them**, unless you [anonymize it](export#anonymize).

A [text hidden in the headers](diagnosis#text-hidden-in-the-headers) may be a password too. It starts covered, and reports and Flima AI do not receive it. An exported PCAP carries it, **also when anonymized**, because the numbers of the headers are kept.

## Reporting a problem

The link to report a wrong diagnosis fills in the name of the signature and the version. Never attach a capture of a real network to an issue. For a security problem in PacketTriage itself, follow the [security policy](repo:SECURITY.md).

## This website

The presentation pages and this documentation never see a capture. They count visits without cookies. The app has no analytics at all.
