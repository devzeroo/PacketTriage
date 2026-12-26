title: VirusTotal Analysis
lead: Ask VirusTotal about the addresses, names and file hashes that you choose, with your own key.
open: vt
texts: vt.
code: src/vt.js tools/vt-relay.js

Optional. Until you save a key, the screen stays gray and nothing is ever asked.

![The addresses worth checking first. Invented names and results](tour:vt)

## Turn it on

1. Click [[vt.add]], at the bottom of the menu.
2. Get a key in your account at [virustotal.com](https://www.virustotal.com/gui/my-apikey), and paste it. It has 64 characters.
3. Choose if this browser should keep it. Otherwise it is forgotten when the tab closes.

[[vt.del]], in the same window, turns it off.

> [!WARNING]
> The free key allows 4 questions per minute and 500 per day. By the rules of VirusTotal, it [cannot be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api).

## Choose what to check

The screen lists the **public** addresses and names of the capture, the ones worth checking first at the top, each with its reason: in your indicators, in a security finding, contacted at regular intervals, an odd name in DNS, more data sent than received, and so on. Private addresses and internal names are never listed.

1. Mark the items, or click [[vt.sug]].
2. Look at the list. A name can reveal a customer or a system.
3. Click the check button. It keeps to the limit of your key, and [[vt.stop]] interrupts.

Hashes of files are checked in [Files](files).

## Read the answer

| Answer | How to read it |
|---|---|
| Some engines flag it | One engine alone is often wrong. Look at which ones, and at the date |
| [[vt.none]] | It does not prove that it is safe |
| [[vt.unk]] | Nobody asked before. For a file, it can mean that it was made for this attack |

An address can be shared by many sites. [[vt.gui]] shows the full page.

## What leaves your computer

| Leaves | Never leaves |
|---|---|
| The items that you mark | The capture and the packets |
| Your key | The files, only their SHA-256 |

VirusTotal does not answer pages directly, so each question passes through the server that hosts the app. It hands over the key and the question, and records neither. If you host PacketTriage yourself, see [the relay](self-hosting#virustotal-on-your-own-server).
