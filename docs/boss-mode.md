# Boss Mode

The analysis made again with the encrypted traffic open, using your keys. [All the guides](README.md)

Most traffic is encrypted, and most captures only show who spoke with whom. If you have the keys, click **+ Boss Mode**, at the bottom of the menu, and open them together with the capture. The whole analysis is made again with the traffic open: signatures, cases, timeline, assets and reports see the HTTP, LDAP, SMTP and DNS that were inside. The **Boss Mode** tab lists the findings that were hidden, what stayed closed and why, and the contents of each conversation.

| What you have | What it opens |
|---|---|
| **Key log** (`SSLKEYLOGFILE`), written by the browser or the application during the capture | TLS 1.2 and 1.3, and HTTP/3 (QUIC versions 1 and 2) |
| **Private RSA key** of the server (PEM) | Only TLS 1.2 without forward secrecy, still common in old systems |
| **A pcapng that carries its keys** | The same as a key log |

To make a key log, close the browser, set the variable, open the browser from the same terminal and start the capture before you repeat the problem:

```bash
export SSLKEYLOGFILE=$HOME/keys.log   # Windows: set SSLKEYLOGFILE=%USERPROFILE%\keys.log
```

- **The keys stay in the memory of the page.** They are never saved or sent, and go away when you close it.
- **Passwords, cookies and tokens are covered** in the contents, with a box to show them.
- **It does not open** connections that started before the capture, TLS 1.0 and 1.1, DTLS, sessions with a pre-shared key alone, or private keys protected by a password.
- **Care with Flima AI.** What was encrypted can enter the summary sent to the provider. Read it before you send it.
- **Use only keys and traffic you are allowed to open.** A key log opens every session in it, so delete it when you finish.

To try it, open [`boss-mode-exercise.pcap`](../examples/boss-mode-exercise.pcap) and [`boss-mode-exercise.keys`](../examples/boss-mode-exercise.keys) together. Without the keys nothing is wrong in that capture. With them, there are 7 findings. For HTTP/3, open [`http3-exercise.pcap`](../examples/http3-exercise.pcap) and [`http3-exercise.keys`](../examples/http3-exercise.keys): from nothing to 6 findings.
