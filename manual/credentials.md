title: Credentials
lead: Users and passwords that anyone on the way could read, and whether the server accepted them.
open: logins
texts: cr.
code: src/logins.js src/content-view.js

![The Credentials screen](media:credentials)

## What is listed

Logins without encryption in FTP, Telnet, HTTP (Basic, forms, data sent by a page, or in the address), POP3, IMAP, SMTP and LDAP. With [Boss Mode](boss-mode), also the ones that were inside TLS.

Each line has the user, the password, the service, the server, the client, when, and the result:

| Result | Meaning |
|---|---|
| [[cr.f.yes]] | The server said yes. When there were refusals before, the line says how many |
| [[cr.f.no]] | The server said no |
| [[cr.f.na]] | The protocol did not say, or the answer is not in the capture |

Some methods, such as Digest, NTLM and CRAM-MD5, never send the password, only a proof of it. The line says so. Up to 5,000 logins are listed.

## The password is covered

It only appears when you click [[cr.show]], one line at a time, and the activity log of [Reports](reports) records it.

| Where | The password |
|---|---|
| On the screen | Covered until you click |
| In reports and in [[cr.csv]] | Always covered |
| In [Strings](search#strings) | Covered until you click, and covered in its .csv |
| In [Flima AI](flima-ai) | Never sent |
| In an exported PCAP | **It is there**, because it is in the packets. [Anonymize](export#anonymize) to remove it |

## What to do with what you find

1. If the capture is real, change the passwords that appear here. Somebody else could have read them.
2. Move the service to an encrypted protocol: HTTPS, FTPS or SFTP, SSH, LDAPS.
3. Look for the same user in other services. People repeat passwords.

> [!WARNING]
> Never use a password found here to log in, unless the test was authorized in writing.
