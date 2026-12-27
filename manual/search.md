title: Search
lead: Find a word, a pattern or bytes inside the packets, or list every text of the capture, even when they are cut in two, compressed or attached to an e-mail.
open: search
texts: sr. ct. xs. x.content
code: src/search.js src/strings.js src/strings-view.js

The filter in [Traffic](traffic) looks at addresses, ports and names. This screen looks at the **content**, in two ways:

- [[xs.v.find]], when you know what you are looking for.
- [[xs.v.strings]], when you do not. It [lists every text](#strings) of the capture.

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

## Strings

[[xs.v.strings]] lists what can be read inside the packets, as the command `strings` does with a file. It looks in the same places as the search, so it also shows what a plain `strings` misses: texts that came compressed, cut between two packets, in the UTF-16 of Windows or in base64.

![The texts of a capture](media:strings)

**Each text appears once.** The line says:

- the text and its kind. A text in base64 is shown decoded, with the original above it. When what is inside is a file, the line says which type;
- how many times it crossed;
- where: the conversation, who sent it, and a button for the first [packet](packets). A text that crossed in other places has a button with the number of conversations;
- when it crossed for the first time.

[[xs.find]] searches for every time that the text crossed, with what is around it. When a text crossed in several conversations, open their list and click one to see only its texts. [[xs.clear]] goes back.

### Filters

Above the list, choose the kind of text: [[xs.k.key]], [[xs.k.cmd]], [[xs.k.b64]], [[xs.k.url]], [[xs.k.mail]], [[xs.k.path]], [[xs.k.ip]], [[xs.k.dom]] or [[xs.k.rest]]. One text can be of more than one kind. The other filters work together with it: a part of the text, the address, name or port of a machine, the protocol and the smallest size. The .csv has what the filters show.

[[xs.k.noise]] is apart from the rest. Encrypted and compressed bytes form short texts by chance, and some programs send filling. It is a guess: look there too when something is missing.

### What stays covered

What looks like a password, a key or a cookie is covered until you ask to see it, one line at a time, and the activity log of [Reports](reports) records it. In the .csv it is always covered. The list never goes to [Flima AI](flima-ai) or to the reports.

> [!WARNING]
> Not every secret can be recognized. A password in the middle of a text, or in a format that the app does not know, appears uncovered.

### What it does not show

- Texts with less than 4 characters. Of a long text, it keeps the first {{lim.long}} characters.
- Text hidden in the numbers of the headers. [[t2]] has its own cases for [that](diagnosis#text-hidden-in-the-headers).
- Encrypted traffic, except what [Boss Mode](boss-mode) opened. The page says how many conversations are closed.
- Accents of old systems (Latin-1) in the right way: the text is cut at each one. [[xs.v.find]] finds these words.
- More than {{lim.texts}} different texts with a kind and {{lim.others}} others. When the list is full, the page says how much was left out.
- More than {{lim.where}} conversations for one text. It goes on counting the times.

A capture of more than 200 MB is only read when you click [[xs.go]], because it has to be read once more from the start.

## Take care with what is shown

> [!WARNING]
> The results can show passwords and personal data, because they show the content as it crossed. Take care with a shared screen and with the CSV.
