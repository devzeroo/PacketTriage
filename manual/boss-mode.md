title: Boss Mode
lead: With your own keys, open the TLS and HTTP/3 traffic, and repeat the whole analysis with what was inside.
open: boss
texts: bm.
code: src/boss.js src/quic.js src/boss-view.js

Most traffic is encrypted, and most captures only show who spoke with whom. With the keys, every screen sees what was inside: signatures, cases, timeline, assets, files, search and reports.

![Boss Mode](tour:boss)

> [!WARNING]
> Use only keys and traffic that you are allowed to open. A key log opens **every** session in it, including personal ones. Delete it when you finish.

## What you need

| You have | It opens |
|---|---|
| **Key log** (`SSLKEYLOGFILE`), written while you captured | TLS 1.2 and 1.3, and HTTP/3 (QUIC versions 1 and 2) |
| **RSA private key** of the server, in PEM | Only TLS 1.2 without forward secrecy, still common in old systems |
| **A pcapng with its keys inside** | The same as a key log |

A certificate does not open anything: it is public. An EC private key does not either: it only signs.

## Get a key log

1. Close the browser.
2. Start the capture.
3. Open the browser **from the terminal** where you set the variable:

```bash
# Linux and macOS
export SSLKEYLOGFILE=$HOME/keys.log
google-chrome
```

```bat
rem Windows
set SSLKEYLOGFILE=%USERPROFILE%\keys.log
start chrome
```

4. Repeat the problem, and stop the capture.

Firefox, Edge and other browsers based on Chromium work in the same way. Applications that use curl, OpenSSL, Python or Node.js have a similar option.

The keys have to be from the same moment as the capture, and the capture has to include the **start** of each connection.

## Turn it on

Open the capture, click [[bm.add]], at the bottom of the menu, choose the files or paste the keys, and click [[bm.go]]. The analysis runs again. [[bm.keys]] adds or replaces them, and [[bm.del]] goes back to the view from the outside.

## The screen

- How many conversations were opened, how many findings were hidden, and how much content was opened.
- [[bm.new]]: the findings that need the keys.
- [[bm.why]]: each conversation that stayed closed, with the reason.
- [[bm.list]]: choose one to read what was said in it, request by request. [[bm.ct]] shows the text, and [[bm.pk]] the dialogue.

![The contents of a conversation](media:boss-contents)

Passwords, cookies and tokens are covered until you mark [[bm.see]].

## Why a conversation stayed closed

| State | What it means |
|---|---|
| [[bm.s.nokey]] | [[bm.w.nokey]] |
| [[bm.s.pfs]] | [[bm.w.pfs]] |
| [[bm.s.mid]] | [[bm.w.mid]] |
| [[bm.s.half]] | [[bm.w.half]] |
| [[bm.s.old]] | [[bm.w.old]] |
| [[bm.s.suite]] | [[bm.w.suite]] |
| [[bm.s.qver]] | [[bm.w.qver]] |
| [[bm.s.bad]] | [[bm.w.bad]] |

It also does not open DTLS, sessions with only a pre-shared key, encrypted Windows shares (SMB 3), or a private key with a password. To remove the password: `openssl pkey -in key.pem -out open.pem`.

## What happens to the keys

They stay in the memory of the page. They are never saved or sent, and are forgotten when you close it. What they open stays in the page too, with one exception that you control: the summary of [Flima AI](flima-ai#what-is-sent).

## Practice

Open [boss-mode-exercise.pcap](repo:examples/boss-mode-exercise.pcap) and then its [keys](repo:examples/boss-mode-exercise.keys). Without the keys, nothing is wrong in it. For HTTP/3, use [http3-exercise.pcap](repo:examples/http3-exercise.pcap) and its [keys](repo:examples/http3-exercise.keys).
