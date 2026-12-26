title: Search
lead: Find a word, a pattern or bytes inside the packets, even when they are cut in two, compressed or attached to an e-mail.
open: search
texts: sr. ct. x.content
code: src/search.js

The filter in [Traffic](traffic) looks at addresses, ports and names. This screen looks at the **content**.

![Search inside the packets](tour:search)

## How to search

Choose what to look for and click [[sr.go]]:

| Mode | Example | What it finds |
|---|---|---|
| [[sr.m.text]] | `cmd.exe` | The text in UTF-8, in Latin-1, in the UTF-16 of Windows and as it is written in web addresses |
| [[sr.m.hex]] | `4d 5a 90 00` | These bytes. At least two |
| [[sr.m.re]] | `\d{3}-\d{4}` | A regular expression, in the syntax of JavaScript. It takes longer than a text |

[[sr.cs]] tells `Admin` from `admin`. A search has from 2 to 1,000 characters.

## Where it looks

- In the packets of any protocol, also when the text was cut between two packets.
- In answers that came compressed (gzip and others that the browser can open).
- In HTTP/2 and HTTP/3, headers and content.
- In the parts of e-mails, after they are decoded.
- Inside TLS and QUIC, for the conversations that [Boss Mode](boss-mode) opened.

Each result says where it was found, for example **inside a compressed answer** or **written in UTF-16**.

## The results

Each line shows the text around the match, the time, the conversation, and a button for the [packet](packets). [[sr.see]] filters the first screen by the conversations found. [[sr.csv]] saves the list.

Up to 5,000 results are listed. A capture of several gigabytes is read again from the disk, with the progress and a button to stop.

## When nothing is found

"Does not appear in what can be read" is not "is not there". Look at the line above the results: it says how many conversations are encrypted and how many compressed answers could not be opened.

> [!WARNING]
> The results can show passwords and personal data, because they show the content as it crossed. Take care with a shared screen and with the CSV.
