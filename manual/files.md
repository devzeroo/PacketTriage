title: Files
lead: The files that crossed the network, put together again from the packets, with real type, size and SHA-256.
open: files
texts: fl.
code: src/files.js src/files-view.js

Nothing here is opened or run, and nothing leaves your computer.

![The Files screen](tour:files)

## Where files come from

| Protocol | Notes |
|---|---|
| HTTP, HTTP/2 and HTTP/3 | Downloads and uploads. HTTPS and HTTP/3 need [Boss Mode](boss-mode) |
| S3 and compatible storage | Also when sent or downloaded in pieces at the same time |
| FTP and TFTP | |
| Windows shares (SMB 1, 2 and 3) | Not when the share is encrypted (SMB 3). Boss Mode does not open that kind |
| E-mail (SMTP, POP3 and IMAP) | The attachments |

A capture larger than 200 MB is not read again by itself. Click [[fl.go]] to start.

## The list

[[fl.f.top]] shows programs, scripts, documents and compressed files. [[fl.f.all]] also shows the images, styles and scripts that a page is made of. Up to 20,000 files are listed. Search by name, server or hash.

The **type** comes from the content, not from the name. A program that came with the name or the type of a picture is pointed out.

A **SHA-256** is only shown for a complete file. When packets are missing, the file is marked as incomplete and has no hash and no download, because a wrong hash would look like an answer.

## Download

[[fl.one]] saves one file. To save several, mark them and use the button that writes a `.zip`, which has the list inside. Up to 2 GB at a time.

> [!WARNING]
> A file from a capture can be dangerous. Keep the option [[fl.pass]] turned on: the password `infected` prevents it from being opened by accident and from being deleted by the antivirus. Without the password, programs and scripts get `.bin` at the end of the name. Open them only in a machine made for that.

## Check a hash

- [[fl.gui]] opens the page of this hash at VirusTotal, in a new tab.
- With your key, mark the files and use the check button. **Only the SHA-256 is sent, never the file.** See [VirusTotal Analysis](virustotal).

A hash that nobody has seen is not proof that the file is safe. It can also mean that it was made for you.

## Other actions

[[fl.conv]] opens the conversation that carried the file. [[fl.csv]] saves the list with names, sizes, hashes, addresses and times.
