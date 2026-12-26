title: E-mails
lead: Read the messages that crossed SMTP, POP3 and IMAP as plain text, safely, with the signs of a fake one pointed out.
open: mail
texts: ml.
code: src/logins.js src/content-view.js

No picture is loaded, no link opens and nothing of the message is run.

![The E-mails screen](media:emails)

## The list

Each message shows the sender, the recipient, the subject and the time. Search by person, subject or text, or choose:

- [[ml.f.f]]
- [[ml.f.w]]: the ones with a sign of a fake message.

Up to 5,000 messages are listed. A message that was read several times by the same mailbox appears once, with the count.

## A message

| Field | What it is |
|---|---|
| [[ml.from]], [[ml.to]], [[ml.cc]], [[ml.rto]] | What the message says |
| [[ml.date]] | The date written in it, which the sender can choose |
| [[ml.seen]] | When it really crossed, by the clock of the capture |
| [[ml.env]] | The addresses used in the delivery, which can differ from the ones above |
| [[ml.ans]] | Whether the mail server accepted it |
| [[ml.auth]] | The results of SPF, DKIM and DMARC that a server wrote in the message |

When the message has two versions of the text, choose between [[ml.page]] and [[ml.plain]].

## Links and attachments

Links are listed as text: what the message shows and, below it, the **real address**. Attachments have the type and the SHA-256, and can be downloaded in [Files](files).

## What is pointed out

- A link that shows one address and goes to another.
- A link that goes to a number instead of a name.
- A link with special letters in the name, which can imitate another site.
- An answer that would go to another domain.
- Checks of the sender that failed.
- An attachment that is a program, a script or a document with macros.

Each one also happens in honest messages, such as newsletters. Together, they deserve a check.

## Encrypted mail

Most mail travels inside TLS. It only appears with the keys, in [Boss Mode](boss-mode). [[ml.csv]] saves the list, without the text of the messages.

> [!WARNING]
> Messages are private. Read them only when you are allowed to, and only as much as the case needs.
