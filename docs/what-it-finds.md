# What it finds

330 signatures in 19 groups. [All the guides](README.md)

330 signatures in 19 groups. The **[library of detections](../library/README.md)** has all of them, each with a permanent code, how it works, a sample to download and what to expect. A few from each group:

| Group | | Examples |
|---|---:|---|
| **[TCP connection](../library/TCP.md)** | 17 | Port does not answer, connection refused, session dies after being idle, RST not sent by the server, a reset that says why, a server behind DSR that answers with its own address |
| **[TCP performance](../library/PRF.md)** | 10 | Retransmissions and packet loss, receiver is full, receive window that shrinks, high or unstable latency |
| **[Packet size (MTU)](../library/MTU.md)** | 5 | Packet larger than the path allows, MTU black hole |
| **[Web and API](../library/WEB.md)** | 28 | HTTP 4xx and 5xx, slow replies, a server that hangs up without a reply, a download that stops halfway, redirect loops, CORS, WebSocket, proxy, page of a firewall in place of the answer, HTTP/2 and QUIC |
| **[Databases](../library/DBS.md)** | 8 | Login refused, out of connections, deadlock, lock timeout, read-only (PostgreSQL, MySQL, SQL Server, Oracle, MongoDB, Redis) |
| **[Identity and login](../library/IDN.md)** | 14 | A server that does not find the domain controller, LDAP, Kerberos clock and SPN, RADIUS, TACACS+, 802.1X, RDP negotiation, SSH that does not agree on the algorithms |
| **[Files and storage](../library/FIL.md)** | 12 | SMB, NFS and its mount, iSCSI, FTP, TFTP |
| **[Mail and messaging](../library/MSG.md)** | 9 | SMTP, IMAP, AMQP, MQTT, Kafka |
| **[Voice](../library/VOC.md)** | 4 | SIP errors, lost voice packets, one-way audio |
| **[TLS and certificates](../library/TLS.md)** | 14 | Expired or rejected certificate, name that does not match, mutual TLS, old versions, weak ciphers, a firewall that opens the traffic |
| **[DNS](../library/DNS.md)** | 18 | Silent or slow server, SERVFAIL, servers that disagree, broken alias, DNSSEC, EDNS, server that asks itself, IPv6 queries ignored |
| **[Routing and IP](../library/RTG.md)** | 37 | Routing loop, blocked by ICMP, OSPF, IS-IS, EIGRP, BGP, HSRP and VRRP that do not agree, BFD down, routes that come and go |
| **[Local network](../library/LAN.md)** | 17 | Duplicate IP, IPv6 neighbors and routers, broadcast storm, switching loop, spanning tree, LACP, native VLAN, duplex, gateway changes |
| **[DHCP, time and SNMP](../library/SVC.md)** | 15 | No DHCP offer, more than one DHCP server, clocks that do not match, SNMP refused, multicast without IGMP, errors sent by syslog, firewall cluster, system that cannot update itself |
| **[Cloud and containers](../library/CLD.md)** | 7 | Kubernetes DNS, pod without an answer, gRPC errors, VXLAN and Geneve |
| **[VPN](../library/VPN.md)** | 4 | IKE without an answer or refused, IPsec in one direction |
| **[Industrial networks](../library/OTN.md)** | 13 | Modbus, DNP3, S7, BACnet, EtherNet/IP, IEC 104, OPC UA and PROFINET errors, commands to equipment, exposure to the Internet |
| **[Security and forensics](../library/SEC.md)** | 88 | Scans, brute force, a login accepted after many refusals, a web attack that worked, reverse shell, NTLM relay, registry copied remotely, SSH server key that changed, same TCP data with two contents, Kerberoasting, copy of the directory (DCSync), remote services and tasks, password spraying, beaconing, DNS and ICMP tunnels, text hidden in the headers of TCP and IP, the SYNful Knock backdoor, SMB to the Internet, files that are not what they say, ransomware on a share, large uploads, outside servers with a self-signed certificate, services open without a login, passwords and tokens in the clear, two answers for a local name |
| **[Capture quality](../library/CAP.md)** | 10 | One-way capture, duplicate or lost packets, truncated file, time that goes back, clock that jumps, packets larger than the network carries, damaged pcapng |

**On a Windows or Linux server**, these are good places to start:

- **Was it attacked?** A web attack followed by a call to an address the server never used, a remote terminal in the clear, a login accepted after many refusals, an NTLM login passed on to another machine, a remote copy of the registry, an account created remotely.
- **Is it exposed?** A screen or files without a password (VNC, X11, rsync), administration services without a login, SMB that accepts guests, passwords in the clear.
- **What stops its work?** A domain controller that is not found, updates that fail, an SSH server key that changed, a certificate about to expire, a clock that is off.

Some of them need to see inside the traffic. When it is encrypted, [Boss Mode](boss-mode.md) opens what you have the keys for. In SSH and RDP the result of a login is always hidden, so a login after many refusals is only a clue there.

The last group matters more than it looks: PacketTriage says when the capture itself is not good enough to support a conclusion.
