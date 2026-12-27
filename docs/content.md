# Files, search, e-mails and packets

What was inside the traffic, and how to share a part of it. [All the guides](README.md)

## Files that crossed the network

The **Files** tab puts together again the files that crossed the network, from HTTP, HTTP/2, FTP, TFTP, Windows shares (SMB 1, 2 and 3) and the attachments of e-mail (SMTP, POP3 and IMAP), and from inside TLS and HTTP/3 when [Boss Mode](boss-mode.md) opened it. Objects of S3 and of compatible storage, which go over HTTP, are put together even when they are sent or downloaded in pieces at the same time. The list shows the name, the real type, the size, who sent it to whom, when, and the SHA-256. A program that came as a picture is pointed out.

- **Download** one by one, or the ones you mark in a `.zip`, which has the list inside. The password `infected` keeps a dangerous file from being opened by accident. Without it, programs and scripts get `.bin` at the end of the name.
- **Check on VirusTotal** the ones you mark. Only the SHA-256 is sent, never the file.
- **Incomplete files are said.** When packets are missing, there is no hash and no download, because a wrong hash would look like an answer.
- **It does not read** Windows shares with encryption (SMB 3), which Boss Mode does not open. The tab says when there is one.

## Search inside the packets

The **Search** tab looks for a word, a pattern or bytes in hexadecimal in the content of the packets, not only in names and addresses: a document number, a user name, `cmd.exe`, `4d 5a 90 00`. It also finds what a plain search misses: text cut between two packets, compressed web answers, attachments of e-mail and what [Boss Mode](boss-mode.md) opened. Each result shows the text around it, the time, the conversation and a button for the packet. A capture of several GB is read again from the disk, with a progress bar and a button to stop. Up to 5,000 results are listed.

**Strings**, in the same tab, is for when you do not know what to look for. It lists every text that can be read in the capture, as the command `strings` does with a file, and also what came compressed, cut between two packets, in UTF-16 or in base64. Each text appears once, with how many times it crossed, who sent it to whom and a button for the packet. Filter by kind (passwords and keys, commands, web addresses, files and others), by a part of the text, by machine or port and by protocol. What looks like a password, a key or a cookie is covered until you click, and always covered in the exported list. Not every secret can be recognized. The list never goes to Flima AI or to the reports.

## E-mails and logins in the clear

- **E-mails** shows the messages that crossed SMTP, POP3 and IMAP: sender, recipient, subject, text and attachments. They are shown as plain text. No link can be clicked and nothing is loaded from the internet, and the page says when a link shows one address and goes to another.
- **Credentials** lists the logins seen in FTP, Telnet, HTTP, POP3, IMAP, SMTP and LDAP without encryption: user, service, client, server, time and whether the server accepted, when the protocol says so. The password is covered until you click. It never goes to Flima AI, and reports and exported lists carry it covered.

## Packets, smaller captures and anonymized copies

In **Traffic**, switch the table to **Packets** and click one to see its fields, its bytes and the Wireshark filter of each field. The bytes are read again from your file, so nothing is kept twice.

To sort a table, here and in the other tabs, click the title of a column. A second click reverses the order, and a third brings back the original one.

**Export PCAP** writes only what matters: the conversations of a finding, the current filter or the whole file. The records are copied as they are, with their original times.

To share a capture, export it **anonymized**. Addresses, names, accounts and contents are replaced, consistently, so that conversations, sizes, times, flags and error codes survive. PacketTriage analyzes the copy and tells you which findings it still shows. Review the copy before you send it: the pattern of the traffic remains, and it can say something about the network.
