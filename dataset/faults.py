"""Scenes 1 to 33: one fault each, inside everyday traffic."""

from kit import *

A = borrow('tests/plant.py')
B = borrow('tests/plant_net.py')
CON, NAM, WEB, APP, LAN = (
    'Connections',
    'Names and addresses',
    'Web and TLS',
    'Applications and voice',
    'LAN, routing and plant floor',
)
E, M, H = 'Easy', 'Medium', 'Hard'


def office(t0, end, every=1.5, **k):
    o = Office(**{x: v for x, v in k.items() if x in ('lan', 'people', 'dns', 'gm', 'dc')})
    o.t0 = stamp(t0)
    return o.life(0, end, every, **{x: v for x, v in k.items() if x in ('ad', 'sites', 'size')})


def kdc(t, user, spn=None, et=18, err=0):
    """one question to the domain controller, and its answer: a login, or a ticket for a service. A['C'] asks and A['S'] answers"""
    dl, xt, num, pn, udp = (A[x] for x in ('dl', 'xt', 'num', 'pn', 'udp'))
    seq = lambda *b: dl(0x30, b''.join(b))
    enc = lambda e, n: seq(xt(0, num(e)), xt(2, dl(4, random.randbytes(n))))
    R, gen_ = b'EXAMPLE.LOCAL', lambda s: xt(1, pn(1, s))
    sn, tg = spn or 'krbtgt/EXAMPLE.LOCAL', spn is not None
    ticket = lambda s, e: dl(0x61, seq(xt(0, num(5)), xt(1, dl(0x1B, R)), xt(2, pn(2, s)), xt(3, enc(e, 180))))
    if tg:
        ap = dl(
            0x6E,
            seq(
                xt(0, num(5)),
                xt(1, num(14)),
                xt(2, b'\3\5\0\0\0\0\0'),
                xt(3, ticket('krbtgt/EXAMPLE.LOCAL', 18)),
                xt(4, enc(18, 120)),
            ),
        )
        pa = seq(xt(1, num(1)), xt(2, dl(4, ap)))
    else:
        pa = seq(xt(1, num(2)), xt(2, dl(4, enc(18, 56))))
    body = seq(
        xt(0, b'\3\5\0\x40\x81\0\0'),
        b'' if tg else gen_(user),
        xt(2, dl(0x1B, R)),
        xt(3, pn(2, sn)),
        xt(5, dl(0x18, b'20370913024805Z')),
        xt(7, b'\2\4' + struct.pack('>I', random.randrange(2**30))),
        xt(8, seq(num(et))),
    )
    sp = random.randint(50000, 60000)
    udp(
        t,
        A['C'],
        A['S'],
        sp,
        88,
        dl(0x6C if tg else 0x6A, seq(xt(1, num(5)), xt(2, num(12 if tg else 10)), xt(3, seq(pa)), xt(4, body))),
    )
    if err:
        now = datetime.datetime.fromtimestamp(lib.T0 + t, datetime.timezone.utc).strftime('%Y%m%d%H%M%SZ').encode()
        r = dl(
            0x7E,
            seq(
                xt(0, num(5)),
                xt(1, num(30)),
                xt(4, dl(0x18, now)),
                xt(5, num(0)),
                xt(6, num(err)),
                xt(9, dl(0x1B, R)),
                xt(10, pn(2, sn)),
            ),
        )
    else:
        r = dl(
            0x6D if tg else 0x6B,
            seq(
                xt(0, num(5)),
                xt(1, num(13 if tg else 11)),
                xt(3, dl(0x1B, R)),
                xt(4, pn(1, user)),
                xt(5, ticket(sn, et)),
                xt(6, enc(et, 200)),
            ),
        )
    udp(t + 0.003, A['S'], A['C'], 88, sp, r)


# ---- connections ----
@scene(1, 'firewall-drops-the-database', 'The database is up, but nobody reaches it', CON, E, '2026-12-01T12:04:00',
    'After a change on Sunday night, the ERP cannot open its database. The database team says the server is healthy, and they can log in to it.',
    [('Which connection never gets an answer?', '10.20.1.40 to 10.20.0.30, port 5432. Every SYN is repeated three times and nothing comes back.', 'tcp.port == 5432 && tcp.flags.syn == 1'),
     ('Is the server itself reachable?', 'Yes. SSH to the same address opens and works, so the host and the route are fine.', 'ip.addr == 10.20.0.30 && tcp.port == 22 && tcp.len > 0'),
     ('What does that point to?', 'A filter on the way that drops port 5432 without a word. A closed port would answer with an RST.', None)],
    ['tcp-timeout'])  # fmt: skip
def _():
    o = office('2026-12-01T12:04:00', 120)
    app = '10.20.1.40'
    [syns(t, app, '10.20.0.30', 5432) for t in (4, 16, 29, 43, 58, 71, 85, 98)]
    ssh(21, o.c[3], '10.20.0.30', 9)
    ssh(64, o.c[3], '10.20.0.30', 6)
    [mysql(9 + k * 21, app, '10.20.0.33') for k in range(5)]
    o.done()


@scene(2, 'service-stopped', 'The internal portal stopped opening', CON, E, '2026-12-01T17:20:00',
    'People say that the internal portal on port 8080 worked in the morning. The monitoring only pings the server, and it is green.',
    [('How does the server answer the new connections?', 'With an RST, at once: the machine is alive and nobody listens on port 8080.', 'tcp.srcport == 8080 && tcp.flags.reset == 1'),
     ('When did it stop?', 'About 41 seconds into the capture. Before that, the same address and port answer normally.', 'tcp.port == 8080 && http.response'),
     ('Is it a network problem?', 'No. The ping has no loss and the refusal arrives in 2 ms. Look at the service on 10.20.0.26.', 'icmp && ip.addr == 10.20.0.26')],
    ['tcp-refused'])  # fmt: skip
def _():
    o = office('2026-12-01T17:20:00', 110)
    s = '10.20.0.26'
    for k in range(6):
        web(
            3 + k * 6.3,
            random.choice(o.c),
            s,
            [
                (hreq('GET', p, 'portal.example.local:8080'), hres(200, page('Portal', n=2400)))
                for p in ('/', '/news', '/menu')
            ],
            port=8080,
        )
    [refuse(41 + k * 5.1 + random.random(), random.choice(o.c), s, 8080) for k in range(13)]
    ping(1, '10.20.0.5', s, 21, 0.002, 5)
    o.done()


@scene(3, 'file-copy-with-packet-loss', 'Copying from the file server takes forever', CON, M, '2026-12-02T09:11:00',
    'A designer copies a folder from the file server and gets less than 1 MB/s. Everything else on that computer feels normal.',
    [('What slows the copy down?', 'Packet loss. About 2.5% of the segments from 10.20.0.50 are sent again, always after three repeated confirmations.', 'tcp.analysis.fast_retransmission || tcp.analysis.retransmission'),
     ('Is the client asking for the data slowly?', 'No. Its receive window stays open during the whole copy.', 'ip.src == 192.168.10.33 && tcp.port == 445'),
     ('Is the loss everywhere?', 'No. The other conversations, also of the same computer, have no retransmission. Look at the path to the file server only.', None)],
    ['tcp-loss'])  # fmt: skip
def _():
    o = office('2026-12-02T09:11:00', 75)
    for t in (6, 34):
        f = Tcp(t, '192.168.10.33', '10.20.0.50', 445, 0.006).open()
        smbopen(f, r'\\files01\projects')
        bulk(f, 1500, 0.024, (0.0004, 0.014))
        f.close()
    o.done(more=['10.20.0.50'])


@scene(4, 'vpn-mtu-black-hole', 'The VPN connects, but large pages never load', CON, H, '2026-12-02T14:40:00',
    'Through the new VPN, the login works and short messages go out. Uploading a report hangs until the browser gives up. Ping works.',
    [('Which packets disappear?', 'The full ones, with 1,460 bytes of data. They are sent again five times and never confirmed. The small ones of the same connection pass.', 'ip.addr == 10.30.0.15 && tcp.len == 1460'),
     ('Does any router explain why?', 'No. There is no ICMP "fragmentation needed" in the capture, so the sender never learns that it should send less.', 'icmp.type == 8'),
     ('What fixes it?', 'Let that ICMP message through, or limit the MSS on the tunnel (about 1,360 for most VPNs).', None)],
    ['mtu-hole'])  # fmt: skip
def _():
    o = office('2026-12-02T14:40:00', 130)
    v = '192.168.10.35'
    for t in (12, 55, 92):
        f = Tcp(t, v, '10.30.0.15', 443, 0.028).open()
        f.send(0, hello('reports.branch.example.local'))
        f.t += 0.03
        f.send(1, shello() + cert('reports.branch.example.local', -90, 275)[:700])
        f.t += 0.001
        f.ackit(0)
        for _ in range(3):
            f.req(pad(random.randint(200, 500)), pad(random.randint(300, 900)))
            f.t += random.uniform(0.3, 0.9)
        x, s = pad(1460), f.q[0]
        [f.raw(0, 'A', x, seq=s, t=f.t + d) for d in (0, 0.31, 0.93, 2.2, 4.7, 9.6)]
        f.t += 14
        f.raw(0, 'RA', seq=s + 1460)
    ping(20, v, '10.30.0.15', 15, 0.028, 2)
    o.done()


@scene(5, 'idle-session-cut', 'The session dies after lunch', CON, H, '2026-12-03T14:58:00',
    'Whoever leaves the stock system open and comes back later gets "connection lost". Whoever keeps typing never has the problem.',
    [('How long was the session silent before it failed?', '61 minutes: the last answer of the server is at 1:10 and the next question only at about 62:12.', 'tcp.port == 1521 && ip.src == 192.168.10.24'),
     ('What happens to the first question after the pause?', 'It is sent again and again, and nobody answers. Something on the way forgot the connection.', 'tcp.port == 1521 && tcp.analysis.retransmission'),
     ('What is the usual cause, and the fix?', 'A firewall that removes idle sessions after 60 minutes. Turn on keep-alive in the client or in the database, below that time.', None)],
    ['tcp-idle'])  # fmt: skip
def _():
    o = office('2026-12-03T14:58:00', 3900, 24)
    f = Tcp(60, '192.168.10.24', '10.20.0.61', 1521, 0.004).open()
    for _ in range(9):
        f.req(random.randbytes(180), random.randbytes(700), 0.02)
        f.t += random.uniform(0.6, 1.9)
    f.t = 60 + 12 + 3660
    x, s = random.randbytes(164), f.q[0]
    [f.raw(0, 'PA', x, seq=s, t=f.t + d) for d in (0, 0.3, 0.9, 2.1, 4.5, 9.3, 18.9)]
    f.t += 40
    f.raw(0, 'RA', seq=s + 164)
    for c, a, n in (('192.168.10.22', 400, 60), ('192.168.10.31', 900, 40)):  # these ones never stop for long
        g = Tcp(a, c, '10.20.0.61', 1521, 0.004).open()
        for _ in range(n):
            g.req(random.randbytes(160), random.randbytes(600), 0.02)
            g.t += random.uniform(20, 70)
        g.close()
    o.done()


@scene(6, 'backup-receiver-full', 'The backup no longer fits in the night', CON, M, '2026-12-04T02:10:00',
    'The backup of the file server used to take two hours and now takes seven. The network team sees the link almost empty.',
    [('Who stops the transfer?', 'The backup server, 10.20.0.70. It says "window zero": its memory is full and it cannot take more data.', 'tcp.analysis.zero_window'),
     ('How long does each stop last?', 'Between one and three seconds. The sender only probes and waits.', 'tcp.window_size_value == 0 && ip.src == 10.20.0.70'),
     ('Where should you look next?', 'At the disk and the CPU of the backup server. A faster link would change nothing.', None)],
    ['tcp-zero'])  # fmt: skip
def _():
    o = office('2026-12-04T02:10:00', 90, 4)
    f = Tcp(5, '10.20.0.50', '10.20.0.70', 9102, 0.0012).open()
    for k in range(12):
        for i in range(110):
            f.send(0, random.randbytes(1448))
            f.t += 0.0006
            if i % 2:
                f.ackit(1)
        f.raw(1, 'A', win=0)
        w = random.uniform(1.0, 3.1)
        f.raw(0, 'A', b'', t=f.t + w / 2, seq=f.q[0] - 1)
        f.raw(1, 'A', win=0, t=f.t + w / 2 + 0.0012)
        f.t += w
        f.raw(1, 'A', win=1024)
        f.t += 0.01
    f.close()
    o.done(linux=['10.20.0.70'])


@scene(7, 'reset-from-the-middle', 'Downloads are cut, and the server denies it', CON, H, '2026-12-04T10:32:00',
    'Downloads from a supplier stop halfway with "connection reset". The supplier shows logs in which the client is the one that left.',
    [('Who appears to send the RST?', '198.51.100.80, the address of the supplier.', 'tcp.flags.reset == 1 && ip.src == 198.51.100.80'),
     ('Did the supplier really send it?', 'No. Its packets arrive with TTL 52, and the RST arrives with TTL 61: it crossed only 3 routers, so it was made much closer.', 'ip.src == 198.51.100.80 && ip.ttl == 61'),
     ('Who usually does that?', 'A firewall, a proxy or an intrusion prevention system on your side, which closes the connection in the name of the server.', None)],
    ['tcp-rst-ttl'])  # fmt: skip
def _():
    o = office('2026-12-04T10:32:00', 100)
    for k in range(6):
        f = Tcp(7 + k * 14, o.c[k % 4], '198.51.100.80', 443, 0.021).open()
        f.send(0, hello('downloads.supplier.example'))
        f.t += 0.022
        f.send(1, shello() + cert('downloads.supplier.example', -100, 265)[:900])
        f.t += 0.001
        f.ackit(0)
        f.send(0, pad(310))
        f.t += 0.05
        bulk(f, random.randint(90, 160))
        f.send(0, pad(160))
        f.t += 0.006
        f.raw(1, 'RA', ttl=61)
    o.done()


@scene(8, 'ipv6-fails-ipv4-works', 'The first click is always slow', CON, M, '2026-12-07T08:45:00',
    'The first access to the portal takes about seven seconds. After that it is fast. It started when the new Internet link arrived.',
    [('Which address does the computer try first?', '2001:db8:80::80, over IPv6. The SYN goes out three times and nothing answers.', 'ipv6.dst == 2001:db8:80::80 && tcp.flags.syn == 1'),
     ('What saves the access?', 'After seven seconds the computer tries 198.51.100.44, over IPv4, and the page opens.', 'ip.dst == 198.51.100.44 && tcp.flags.syn == 1'),
     ('What are the two ways to fix it?', 'Make the IPv6 route of the new link work, or stop publishing the AAAA record of the name until it does.', 'dns.aaaa')],
    ['v6-fallback'], ng='eth0')  # fmt: skip
def _():
    o = office('2026-12-07T08:45:00', 100)
    n, v4, v6 = 'portal.example.net', '198.51.100.44', '2001:db8:80::80'
    for k, c in enumerate(o.c[:6]):
        t = 6 + k * 14
        for ty, a in (('AAAA', v6), ('A', v4)):
            i, sp = random.randrange(65536), random.randint(50000, 64000)
            put(t, ip(c, o.dns) / UDP(sport=sp, dport=53) / DNS(id=i, rd=1, qd=DNSQR(qname=n, qtype=ty)))
            put(
                t + 0.006,
                ip(o.dns, c)
                / UDP(sport=53, dport=sp)
                / DNS(
                    id=i, qr=1, rd=1, ra=1, qd=DNSQR(qname=n, qtype=ty), an=DNSRR(rrname=n, type=ty, rdata=a, ttl=300)
                ),
            )
        me, sp, sq = '2001:db8:10::%s' % c.split('.')[-1], random.randint(50000, 64000), random.randrange(2**32)
        for d in (0, 1.01, 3.02):
            put(
                t + 0.01 + d,
                Ether(src=mac(c), dst=o.gm)
                / IPv6(src=me, dst=v6, hlim=64)
                / TCP(sport=sp, dport=443, flags='S', seq=sq, window=64240, options=OPT),
            )
        for j in range(3):
            tls(t + 7.05 + j * 0.8, c, v4, n, 0.014, ct=cert(n, -30, 60))
    o.done()


# ---- names and addresses ----
@scene(9, 'secondary-dns-is-silent', 'Sometimes a page takes five seconds to start', NAM, E, '2026-12-07T11:02:00',
    'Pages open well most of the time. Now and then the browser stays on "resolving host" for some seconds, on any site.',
    [('Which DNS server does not answer?', '192.168.10.3, the secondary one. None of the questions sent to it has a reply.', 'dns && ip.dst == 192.168.10.3'),
     ('How long does each person wait?', 'Five seconds. Then the computer asks 192.168.10.2, which answers in a few milliseconds.', 'dns && ip.dst == 192.168.10.2'),
     ('Why only sometimes?', 'Only the computers that ask the secondary server first have to wait.', None)],
    ['dns-none'])  # fmt: skip
def _():
    o = office('2026-12-07T11:02:00', 120)
    for k in range(13):
        t, c = 5 + k * 8.3, random.choice(o.c)
        h, a, r = random.choice(OUTSIDE)
        dns(t, c, '192.168.10.3', h, drop=True)
        dns(t + 5, c, o.dns, h, a)
        tls(t + 5.01, c, a, h, r, ct=cert(h, -200, 165))
    ping(8, '192.168.10.3', o.gw, 2)
    o.done(linux=['192.168.10.3'])


@scene(10, 'slow-dns-resolver', 'The Internet is slow, but the speed test is great', NAM, M, '2026-12-08T15:30:00',
    'Every site takes seconds to start and then loads at full speed. The provider measured the link and found nothing.',
    [('How long do the DNS answers take?', 'Between 1.6 and 4 seconds for outside names. Normal is well below 0.1 second.', 'dns.time > 1'),
     ('Are the inside names slow as well?', 'No. They come in a few milliseconds, because this server knows them by itself.', 'dns.time < 0.05'),
     ('So what is slow?', 'The way from 192.168.10.2 to the outside servers that it asks. Look at its forwarders, not at the link.', None)],
    ['dns-slow'])  # fmt: skip
def _():
    o = office('2026-12-08T15:30:00', 110, 3, sites=INSIDE)
    for k in range(34):
        c = random.choice(o.c)
        h, a, r = random.choice(OUTSIDE)
        w = random.uniform(1.6, 4.0)
        t = 3 + k * 2.9
        dns(t, c, o.dns, h, a, rt=w)
        tls(t + w + 0.01, c, a, h, r, ct=cert(h, -200, 165))
    o.done()


def lease(t, c, srv, gw, ns, name, server_mac=None, win=True):
    """the four steps of DHCP; when win is 0 the offer is made and not taken"""
    x, hw = random.randrange(2**32), bytes.fromhex(mac(c).replace(':', ''))

    def m(tt, ty, s, a='0.0.0.0'):
        e = (
            Ether(src=server_mac or mac(srv), dst=mac(c)) / IP(src=srv, dst=c) / UDP(sport=67, dport=68)
            if s
            else Ether(src=mac(c), dst='ff:ff:ff:ff:ff:ff')
            / IP(src='0.0.0.0', dst='255.255.255.255')
            / UDP(sport=68, dport=67)
        )
        o = (
            [
                ('server_id', srv),
                ('lease_time', 86400),
                ('subnet_mask', '255.255.255.0'),
                ('router', gw),
                ('name_server', ns),
            ]
            if s
            else [('hostname', name), ('vendor_class_id', 'MSFT 5.0')]
            + ([('requested_addr', c), ('server_id', srv)] if ty == 'request' else [])
        )
        put(
            tt,
            e
            / BOOTP(op=2 if s else 1, xid=x, chaddr=hw, yiaddr=a)
            / DHCP(options=[('message-type', ty)] + o + ['end']),
        )

    return m


@scene(11, 'rogue-dhcp-server', 'Some computers lost the network after a restart', NAM, M, '2026-12-09T08:01:00',
    'It began this morning, at one group of desks. The computers that were not restarted work. The others get an address, but open no internal system.',
    [('How many DHCP servers answer?', 'Two: 192.168.10.2, the official one, and 192.168.10.66, which nobody installed.', 'dhcp.option.dhcp == 2'),
     ('What does the wrong one hand out?', 'Itself as router and as DNS server. Whoever takes that offer asks names to 192.168.10.66.', 'dhcp.option.router == 192.168.10.66'),
     ('What is it, probably?', 'A home router plugged into the wall by its LAN port. Its MAC, 02:1d:7e:00:66:01, tells you which switch port to look for.', 'eth.src == 02:1d:7e:00:66:01')],
    ['dhcp-rogue'])  # fmt: skip
def _():
    o = office('2026-12-09T08:01:00', 110)
    bad, bm = '192.168.10.66', '02:1d:7e:00:66:01'
    for k, n in enumerate((71, 72, 73, 74, 75, 76)):
        c, t = '192.168.10.%d' % n, 4 + k * 15
        good = lease(t, c, o.dns, o.gw, o.dns, 'desk-%d' % n)
        evil = lease(t, c, bad, bad, bad, 'desk-%d' % n, bm)
        st = random.getstate()
        wins = k % 3 != 2  # the closest one is usually the first to answer
        good(t, 'discover', 0)
        n1 = len(gen.OUT) - 1
        xid = gen.OUT[n1][1][46:50]
        a, b = (0.004, 0.031) if wins else (0.034, 0.009)
        evil(t + a, 'offer', 1, c)
        good(t + b, 'offer', 1, c)
        w = evil if wins else good
        w(t + 0.05, 'request', 0)
        w(t + 0.055, 'ack', 1, c)
        for i in range(n1, len(gen.OUT)):  # one transaction, whoever answers
            tt, by, l = gen.OUT[i]
            p = Ether(by[:46] + xid + by[50:])
            del p[UDP].chksum
            gen.OUT[i] = (tt, bytes(p), l)
        random.setstate(st)
        random.random()
        for j in range(4):
            if wins:
                h, a_, r = random.choice(INSIDE)
                p = len(gen.OUT)
                dns(t + 2 + j * 2.2, c, bad, h, rc=3)
                gen.OUT[p:] = [
                    (x, y.replace(bytes.fromhex(mac(bad).replace(':', '')), bytes.fromhex(bm.replace(':', ''))), z)
                    for x, y, z in gen.OUT[p:]
                ]
            else:
                o.web(t + 2 + j * 2.2, c, random.choice(INSIDE))
    o.done()


@scene(12, 'duplicate-ip-address', 'The printer works every other time', NAM, E, '2026-12-09T13:15:00',
    'The printer of the second floor prints a page, disappears, and comes back by itself some minutes later. The cable was already changed.',
    [('Which address has two owners?', '192.168.10.77. Two different MAC addresses answer for it.', 'arp.opcode == 2 && arp.src.proto_ipv4 == 192.168.10.77'),
     ('Which are the two machines?', '02:42:c0:a8:0a:4d, the printer, and 02:5e:10:00:77:02, another device with the same fixed address.', 'eth.src == 02:5e:10:00:77:02'),
     ('Why does it come and go?', 'Each computer keeps the last answer it heard. While it points to the other device, port 9100 is refused.', 'tcp.port == 9100 && tcp.flags.reset == 1')],
    ['arp-dup'])  # fmt: skip
def _():
    o = office('2026-12-09T13:15:00', 120)
    p, other = '192.168.10.77', '02:5e:10:00:77:02'
    for k in range(9):
        c, t = o.c[k % 5], 5 + k * 12
        arpq(t, c, p)
        put(t + 0.0014, Ether(src=other, dst=mac(c)) / ARP(op=2, hwsrc=other, psrc=p, hwdst=mac(c), pdst=c))
        n = len(gen.OUT)
        if k % 2:
            refuse(t + 0.01, c, p, 9100, 0.0008)
            h = bytes.fromhex(mac(p).replace(':', ''))
            gen.OUT[n:] = [(x, y.replace(h, bytes.fromhex(other.replace(':', ''))), z) for x, y, z in gen.OUT[n:]]
        else:
            f = Tcp(t + 0.01, c, p, 9100, 0.0008).open()
            f.send(0, b'\x1b%%-12345X@PJL JOB NAME="report-%d"\r\n@PJL ENTER LANGUAGE=PCL\r\n' % k)
            f.t += 0.002
            f.ackit(1)
            for _ in range(20):
                f.send(0, random.randbytes(1448))
                f.t += 0.0004
            f.ackit(1)
            f.close()
    o.done()


@scene(13, 'clock-skew-breaks-kerberos', 'The right password is refused on one server', NAM, M, '2026-12-22T12:07:12',
    'Since a virtual server was restored from a snapshot, nobody signs in to it. The same people and passwords work everywhere else.',
    [('What does the domain controller say?', 'KRB_AP_ERR_SKEW: the clocks are too far apart. The password was never the problem.', 'kerberos.error_code == 37'),
     ('Which machine has the wrong clock?', '192.168.10.64. It is the only one that gets this error.', 'kerberos && ip.addr == 192.168.10.64'),
     ('How much difference does Kerberos accept?', 'Five minutes, by default. Fix the time source of the server and the login works by itself.', None)],
    ['krb-skew'])  # fmt: skip
def _():
    o = office('2026-12-22T12:07:12', 100, ad=False)
    [ldap(1.2 + k * 14, random.choice(o.c), o.dc) for k in range(7)]
    A['C'], A['S'] = '192.168.10.64', o.dc
    for k in range(8):
        kdc(6 + k * 11 + random.random(), 'svc-files', err=37)
    for k in range(12):
        A['C'] = random.choice(o.c)
        kdc(4 + k * 7.5, 'user%02d' % (k % 5))
        kdc(4.02 + k * 7.5, 'user%02d' % (k % 5), 'cifs/files01.example.local')
    o.done(more=['192.168.10.64'])


# ---- web and TLS ----
API = 'api.example.local'
JS = 'application/json'


@scene(14, 'errors-after-a-deploy', 'Orders fail since the last deploy', WEB, E, '2026-12-10T18:05:00',
    'The new version went out at 18:06. The home page opens and the stock can be searched, but some customers cannot finish an order.',
    [('Which request fails?', 'POST /api/v2/orders, with HTTP 500. The GET requests of the same server keep answering 200.', 'http.response.code == 500'),
     ('What does the error say?', 'column "coupon_id" does not exist: the new code went out and the database change did not.', 'http contains "coupon_id"'),
     ('Did every order fail?', 'No. The ones before 18:06, answered by version 2.7.4, were created. The header X-App-Version shows the change.', 'http contains "2.7.4"')],
    ['http-500'])  # fmt: skip
def _():
    o = office('2026-12-10T18:05:00', 130)
    s = '10.20.1.40'
    for k in range(44):
        t = 2 + k * 2.8
        new = t > 60
        v = 'X-App-Version: %s\r\n' % ('2.8.0' if new else '2.7.4')
        q = [
            (
                hreq('GET', '/api/v2/stock?sku=A-%d' % (100 + k), API),
                hres(200, b'{"sku":"A-%d","qty":%d}' % (100 + k, k * 7 % 40), JS, v),
            )
        ]
        if k % 2:
            b = b'{"customer":%d,"items":[{"sku":"A-%d","qty":2}],"coupon":%s}' % (
                4400 + k,
                100 + k,
                b'"WELCOME"' if new else b'null',
            )
            r = (
                hres(
                    500,
                    b'{"error":"internal","detail":"ERROR: column \\"coupon_id\\" of relation \\"orders\\" does not exist","trace":"%08x"}'
                    % random.randrange(2**32),
                    JS,
                    v,
                )
                if new
                else hres(201, b'{"order":%d,"status":"created"}' % (9000 + k), JS, v)
            )
            q.append((hreq('POST', '/api/v2/orders', API, hd='Content-Type: application/json\r\n', body=b), r, 0.08))
        web(t, random.choice(o.c), s, q)
    o.done()


@scene(15, 'report-ends-in-504', 'The monthly report ends in "Gateway Timeout"', WEB, M, '2026-12-10T09:40:00',
    'Small reports work. The consolidated one shows an error after half a minute, and people click again. The team blames the network.',
    [('How long does the gateway wait before giving up?', '30 seconds, each time. That is a limit in its configuration, and not chance.', 'http.response.code == 504'),
     ('Is the network slow?', 'No. The connection opens in 2 ms and the request is confirmed at once. The time is spent waiting for the application.', 'http.request.uri contains "consolidated"'),
     ('What makes it worse?', 'People try again, and each new click starts another heavy report while the old ones still run.', None)],
    ['http-gw'])  # fmt: skip
def _():
    o = office('2026-12-10T09:40:00', 160)
    h, s = 'erp.example.local', '10.20.0.60'
    for k, t in enumerate((6, 39, 44, 76, 83, 118)):
        f = Tcp(t, o.c[k % 3], s, 80, 0.002).open()
        f.send(0, hreq('GET', '/reports/consolidated?month=11&year=2026', h))
        f.t += 0.0021
        f.ackit(1)
        f.t += 30.002
        f.send(1, hres(504, page('504 Gateway Time-out')))
        f.t += 0.001
        f.ackit(0)
        f.close()
    for k in range(14):
        web(
            4 + k * 10.7,
            random.choice(o.c),
            s,
            [(hreq('GET', '/reports/daily?day=%02d' % (k + 1), h), hres(200, b'{"rows":%d}' % (k * 31), JS), 0.4)],
            rtt=0.002,
        )
    o.done()


@scene(16, 'one-sick-server-behind-the-balancer', 'One request in three fails', WEB, M, '2026-12-11T10:12:00',
    'The shop shows "service unavailable" and works again after pressing F5. Every server looks fine when it is tested alone.',
    [('What do the failures have in common?', 'All of them were answered by web-03. The header X-Served-By says so.', 'http.response.code == 503'),
     ('What about the other two?', 'web-01 and web-02 answer 200 every time.', 'http contains "web-01"'),
     ('Why does the balancer keep using it?', 'Its health check asks for /ping, which web-03 still answers with 200, even with its database pool empty.', 'http.request.uri == "/ping"')],
    ['http-503'])  # fmt: skip
def _():
    o = office('2026-12-11T10:12:00', 110)
    v = '10.20.0.100'
    for k in range(66):
        n = k % 3 + 1
        by = 'X-Served-By: web-%02d\r\n' % n
        r = (
            hres(503, b'{"error":"no database connection available in the pool"}', JS, by)
            if n == 3
            else hres(200, page('Shop', n=random.randint(900, 5000)), rh=by)
        )
        web(
            2 + k * 1.55,
            random.choice(o.c),
            v,
            [(hreq('GET', random.choice(['/', '/cart', '/product/%d' % (300 + k)]), 'shop.example.local'), r)],
        )
    for k in range(60):
        web(
            1.2 + k * 1.7,
            '10.20.0.99',
            '10.20.0.%d' % (101 + k % 3),
            [
                (
                    hreq('GET', '/ping', 'web-%02d' % (k % 3 + 1), 'balancer-check/3.0'),
                    hres(200, b'pong', 'text/plain'),
                    0.001,
                )
            ],
            rtt=0.0006,
        )
    o.done()


@scene(17, 'expired-certificate', 'The integration with the supplier stopped overnight', WEB, E, '2026-12-12T07:30:00',
    'Nothing was changed. At midnight, the orders to the supplier began to fail with "secure channel" errors.',
    [('Who closes the connection?', 'The client, 10.20.1.40. It sends the alert "certificate expired" right after it receives the certificate.', 'tls.alert_message.desc == 45'),
     ('Until when was the certificate valid?', 'Until 11 December 2026. The capture is from the 12th.', 'x509ce.dNSName == "supplier.example.net"'),
     ('Who has to fix it?', 'The supplier, who must renew the certificate. Turning the check off on your side would hide the next problem.', None)],
    ['tls-exp'])  # fmt: skip
def _():
    o = office('2026-12-12T07:30:00', 110)
    old = lib.T0
    lib.T0 = stamp('2026-12-11T23:59:59')
    lib.C_.clear()
    bad = cert('supplier.example.net', -365, 0)
    lib.T0 = old
    for k in range(9):
        f = Tcp(4 + k * 11.2 + random.uniform(-3, 6), '10.20.1.40', '203.0.113.77', 443, 0.018).open()
        f.send(0, hello('supplier.example.net'))
        f.t += 0.02
        f.send(1, shello() + bad)
        f.t += 0.001
        f.ackit(0)
        f.send(0, b'\x15\x03\x03\0\2\2\x2d')
        f.t += 0.0005
        f.close()
    o.done()


@scene(18, 'old-client-new-server', 'The scanner cannot send mail any more', WEB, M, '2026-12-14T09:03:00',
    'The mail server was updated on Saturday. The computers noticed nothing. The scanner of the front desk says only "connection error".',
    [('Which version of TLS does the scanner speak?', 'TLS 1.0. The computers use 1.2 on the same server.', 'ip.src == 192.168.10.90 && tls.handshake.type == 1'),
     ('What is the answer of the server?', 'The alert "protocol version": it does not accept anything that old.', 'tls.alert_message.desc == 70'),
     ('What are the options?', 'Update the scanner, or give it a relay inside the network. Turning TLS 1.0 on again for everybody is the worst one.', None)],
    ['tls-hs'])  # fmt: skip
def _():
    o = office('2026-12-14T09:03:00', 100)
    s, n = '10.20.0.25', 'mail.example.local'
    for k in range(7):
        f = Tcp(6 + k * 12.5, '192.168.10.90', s, 465, 0.002).open()
        x = hello(n).replace(b'\x03\x03', b'\x03\x01', 1).replace(b'\x13\x01\xc0\x2f', b'\x00\x2f\x00\x35', 1)
        f.send(0, x)
        f.t += 0.003
        f.send(1, b'\x15\x03\x01\0\2\2\x46')
        f.t += 0.0004
        f.close()
    [tls(3 + k * 8, random.choice(o.c), s, n, 0.002, port=465, ct=cert(n, -60, 300)) for k in range(12)]
    o.done()


@scene(19, 'client-certificate-missing', 'The bank API refuses only the new server', WEB, H, '2026-12-14T16:22:00',
    'The payment service was moved to a new server with "the same configuration". The old server works. The new one never gets past the TLS greeting.',
    [('What does the bank ask for during the greeting?', 'A certificate of the client. This is mutual TLS.', 'tls.handshake.type == 13'),
     ('What does the new server send?', 'An empty list: the Certificate message has zero bytes of certificates. The bank then closes with an alert.', 'ip.src == 10.20.1.52 && tls.handshake.type == 11'),
     ('And the old one?', '10.20.1.41 sends its certificate and the conversation goes on. The file was left behind in the move.', 'ip.src == 10.20.1.41 && tls.handshake.type == 11')],
    ['tls-hs'])  # fmt: skip
def _():
    import keyed

    o = office('2026-12-14T16:22:00', 90)
    k = keyed.space('2026-12-14T16:22:00')
    for t in (5, 14, 27, 41, 58, 74):
        keyed.mutual(k, t, '10.20.1.52', False)
    for t in (9, 33, 66):
        keyed.mutual(k, t, '10.20.1.41', True)
    o.done(linux=['10.20.1.41', '10.20.1.52'])


# ---- applications and voice ----
@scene(20, 'database-out-of-connections', 'At ten o\'clock the system falls', APP, E, '2026-12-15T10:00:00',
    'Every day at the peak hour the system shows errors for some minutes and recovers by itself. The database server has CPU and memory to spare.',
    [('What does the database answer?', 'FATAL 53300, "sorry, too many clients already". It opens the door and sends the person away.', 'pgsql contains "too many clients"'),
     ('Is it a network problem?', 'No. Every connection opens in about 1 ms. The refusal comes from PostgreSQL itself.', 'tcp.port == 5432 && tcp.flags.syn == 1'),
     ('What fixes it?', 'A connection pool in the application. Each request here opens its own session and keeps it for a long time.', None)],
    ['db-full'])  # fmt: skip
def _():
    o = office('2026-12-15T10:00:00', 110)
    s = '10.20.0.31'
    for k in range(40):
        t = 2 + k * 2.6
        app = '10.20.1.%d' % (40 + k % 3)
        if 30 < t < 80 and k % 4:
            f = Tcp(t, app, s, 5432, 0.0012).open()
            b = b'\0\3\0\0user\0app_erp\0database\0erp\0\0'
            e = b'SFATAL\0VFATAL\0C53300\0Msorry, too many clients already\0Fproc.c\0L353\0RInitProcess\0\0'
            say(f, struct.pack('>I', len(b) + 4) + b, pgm(b'E', e))
            f.close()
        else:
            pg(t, app, s, random.sample(SQL, 3))
    o.done(linux=['10.20.0.31'])


@scene(21, 'slow-query', 'The customer screen takes nine seconds', APP, M, '2026-12-15T14:44:00',
    'Only the search by document number is slow. The other screens are fast, on the same computers and at the same time.',
    [('Which query is slow?', "SELECT * FROM customers WHERE replace(document, '.', '') = ... It takes between 7 and 9 seconds.", 'pgsql.query contains "replace"'),
     ('Is the server slow for everybody?', 'No. The other queries, in the same sessions, take a few milliseconds.', 'pgsql.query contains "orders"'),
     ('Why is this one different?', 'The function around the column stops the index from being used, so the whole table is read each time.', None)],
    ['db-slow'], ng='eth0')  # fmt: skip
def _():
    o = office('2026-12-15T14:44:00', 120)
    s = '10.20.0.31'
    for k in range(9):
        f = Tcp(3 + k * 11.7, '10.20.1.40', s, 5432, 0.0012).open()
        b = b'\0\3\0\0user\0app_crm\0database\0crm\0\0'
        say(
            f,
            struct.pack('>I', len(b) + 4) + b,
            pgm(b'R', b'\0\0\0\0') + pgm(b'S', b'server_version\x0017.2\0') + pgm(b'Z', b'I'),
        )
        slow = "SELECT * FROM customers WHERE replace(document, '.', '') = '%011d'" % random.randrange(10**11)
        for x, w in ((SQL[0], 0.004), (SQL[1], 0.006), (slow, random.uniform(7, 9)), (SQL[2], 0.005)):
            row = (
                pgm(b'T', b'\0\1id\0' + b'\0' * 16 + b'\xff\xff')
                + pgm(b'D', b'\0\1\0\0\0\x08' + b'00004412') * 4
                + pgm(b'C', b'SELECT 4\0')
                + pgm(b'Z', b'I')
            )
            say(f, pgm(b'Q', x.encode() + b'\0'), row, w)
            f.t += random.uniform(0.02, 0.1)
        f.send(0, pgm(b'X', b''))
        f.t += 0.001
        f.close()
    o.done(linux=[s])


@scene(22, 'service-account-expired', 'Nobody signs in to the wiki', APP, M, '2026-12-16T08:20:00',
    'The wiki says "wrong user or password" to everybody since this morning. People sign in to Windows with the same password.',
    [('Which account does the directory refuse?', 'cn=svc-wiki, the account that the wiki itself uses. It is refused before anyone is looked up.', 'ldap.bindRequest_element && ldap contains "svc-wiki"'),
     ('What does the error code mean?', 'data 532: the password is right, but it expired. (52e would be a wrong password, and 775 a locked account.)', 'ldap contains "data 532"'),
     ('What else does the capture show?', 'The password of the account crosses the network in the clear, because the wiki uses LDAP without TLS.', 'ldap.simple')],
    ['ldap-auth', 'clear-ldap'])  # fmt: skip
def _():
    o = office('2026-12-16T08:20:00', 110)
    I = lambda n: ber(2, bytes([n]))
    for k in range(12):
        t, c = 4 + k * 8.4, random.choice(o.c)
        f = Tcp(t + 0.05, '10.20.0.73', o.dc, 389, 0.001).open()
        say(f, ber(0x30, I(1), ber(0x60, I(3), ber(4, b'cn=svc-wiki,ou=services,dc=example,dc=local'), ber(0x80, b'Example-Only-1'))),
            ber(0x30, I(1), ber(0x61, ber(10, bytes([49])), ber(4), ber(4, b'80090308: LdapErr: DSID-0C090511, comment: AcceptSecurityContext error, data 532, v4f7c'))))  # fmt: skip
        f.close()
        tls(t, c, '10.20.0.73', 'wiki.example.local', 0.002, ct=cert('wiki.example.local', -200, 165))
    o.done(linux=['10.20.0.73'])


@scene(23, 'mail-refused-by-spf', 'Invoices do not reach some customers', APP, M, '2026-12-16T11:50:00',
    'The new billing system sends invoices by itself. Part of them comes back. Messages written by people arrive normally.',
    [('What does the other side say?', '550 5.7.26: the address 198.51.100.7 is not authorized to send for example.com.', 'smtp.response.code == 550'),
     ('Why only some customers?', 'One destination checks SPF and refuses. The other accepts everything.', 'smtp.response.code == 250'),
     ('What fixes it?', 'Add the address of the billing system to the SPF record of the domain, or send through the usual mail server.', None)],
    ['smtp-rej'])  # fmt: skip
def _():
    o = office('2026-12-16T11:50:00', 110)
    src = '198.51.100.7'
    for k in range(14):
        strict = k % 2
        d = ('customer-a.example', '203.0.113.25') if strict else ('customer-b.example', '203.0.113.35')
        x = [(1, b'220 mx.%s ESMTP\r\n' % d[0].encode()), (0, b'EHLO billing.example.com\r\n'), (1, b'250-mx.%s\r\n250-SIZE 26214400\r\n250 8BITMIME\r\n' % d[0].encode()),
             (0, b'MAIL FROM:<invoices@example.com>\r\n'), (1, b'250 2.1.0 Ok\r\n'), (0, b'RCPT TO:<finance%d@%s>\r\n' % (k, d[0].encode()))]  # fmt: skip
        if strict:
            x += [(1, b'550 5.7.26 SPF check failed: 198.51.100.7 is not authorized to send mail for example.com\r\n')]
        else:
            m = (
                b'From: Billing <invoices@example.com>\r\nTo: finance%d@%s\r\nSubject: Invoice %d\r\nDate: Wed, 16 Dec 2026 11:50:00 +0000\r\n\r\nYour invoice of December is ready.\r\n.\r\n'
                % (k, d[0].encode(), 7000 + k)
            )
            x += [
                (1, b'250 2.1.5 Ok\r\n'),
                (0, b'DATA\r\n'),
                (1, b'354 End data with <CR><LF>.<CR><LF>\r\n'),
                (0, m),
                (1, b'250 2.0.0 Ok: queued as %08X\r\n' % random.randrange(2**32)),
            ]
        x += [(0, b'QUIT\r\n'), (1, b'221 2.0.0 Bye\r\n')]
        lines(4 + k * 7.1, src, d[1], 25, x, 0.03)
    o.done()


def sdp(a, port):
    return f'v=0\r\no=- 1 1 IN IP4 {a}\r\ns=call\r\nc=IN IP4 {a}\r\nt=0 0\r\nm=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n'


def call(t, a, b, num, pa, pb, secs, me=None, back=True, loss=0.0, jit=0.002):
    """a phone call: SIP with its media description, then the voice of each side. me: the address the phone says it has"""
    cid = '%08x@%s' % (random.randrange(2**32), a)

    def m(first, cseq, body=''):
        return (f'{first}\r\nVia: SIP/2.0/UDP {me or a}:5060;branch=z9hG4bK{cid[:8]}\r\nFrom: <sip:2041@example.local>;tag=1c{cid[:4]}\r\nTo: <sip:{num}@example.local>;tag=9f{cid[4:8]}\r\n'
                f'Call-ID: {cid}\r\nCSeq: {cseq}\r\nContact: <sip:2041@{me or a}:5060>\r\n' + ('Content-Type: application/sdp\r\n' if body else '') + f'Content-Length: {len(body)}\r\n\r\n{body}').encode()  # fmt: skip

    u = lambda tt, x, y, b: put(tt, ip(x, y) / UDP(sport=5060, dport=5060) / Raw(b))
    u(t, a, b, m(f'INVITE sip:{num}@example.local SIP/2.0', '1 INVITE', sdp(me or a, pa)))
    u(t + 0.02, b, a, m('SIP/2.0 100 Trying', '1 INVITE'))
    u(t + 0.2, b, a, m('SIP/2.0 180 Ringing', '1 INVITE'))
    u(t + 2.1, b, a, m('SIP/2.0 200 OK', '1 INVITE', sdp(b, pb)))
    u(t + 2.13, a, b, m(f'ACK sip:{num}@example.local SIP/2.0', '1 ACK'))
    voice(t + 2.2, a, b, pa, pb, secs, 0, jit)
    if back:
        voice(t + 2.2, b, a, pb, pa, secs, loss, jit)
    u(t + 2.3 + secs, a, b, m(f'BYE sip:{num}@example.local SIP/2.0', '2 BYE'))
    u(t + 2.32 + secs, b, a, m('SIP/2.0 200 OK', '2 BYE'))


def voice(t, a, b, sp, dp, secs, loss=0.0, jit=0.002):
    q, ss, ts = random.randrange(30000), random.randrange(2**32), random.randrange(2**30)
    for k in range(int(secs * 50)):
        if loss and random.random() < loss:
            continue
        put(
            t + k * 0.02 + random.uniform(0, jit),
            ip(a, b)
            / UDP(sport=sp, dport=dp)
            / Raw(
                b'\x80'
                + (b'\x88' if k == 0 else b'\x08')
                + struct.pack('>HII', q + k, ts + k * 160, ss)
                + bytes(random.choice(b'\xd5\x55\xd4\x54\xd7\x57') for _ in range(160))
            ),
        )


@scene(24, 'choppy-voice', 'The customer hears well, the operator does not', APP, M, '2026-12-17T10:30:00',
    'The operators of the call center say that the customers sound like robots. The customers do not complain about anything.',
    [('In which direction is voice lost?', 'From 10.20.0.45 to the phones, about 7% of the packets. The other direction has no loss.', 'rtp && ip.src == 10.20.0.45'),
     ('How can you tell that packets are missing?', 'The sequence number of the RTP jumps. Wireshark counts it in Telephony, RTP, RTP Streams.', 'rtp.seq'),
     ('Is the call set up correctly?', 'Yes. The SIP dialog is complete, from INVITE to BYE. The problem is only on the way of the media.', 'sip')],
    ['voip-loss'])  # fmt: skip
def _():
    o = office('2026-12-17T10:30:00', 80)
    call(5, '192.168.10.62', '10.20.0.45', '2077', 16400, 18200, 28, loss=0.07)
    call(38, '192.168.10.63', '10.20.0.45', '2081', 16410, 18222, 25, loss=0.07)
    o.done()


@scene(25, 'one-way-audio', 'I hear you, you do not hear me', APP, H, '2026-12-17T15:10:00',
    'It happens to people who work from home with the softphone, and only without the VPN. The phone rings and the call is answered.',
    [('How many voice streams does the broken call have?', 'One. Only the phone, 198.51.100.61, sends voice. Nothing comes back to it.', 'rtp && ip.addr == 198.51.100.61'),
     ('Which address does the phone ask to receive the voice at?', '192.168.1.34, its address at home. It is written in the SDP of the INVITE.', 'sdp.connection_info.address == "192.168.1.34"'),
     ('So where does the voice of the other side go?', 'To an address that does not exist in the company. Turn on STUN in the softphone, or NAT support in the PBX.', None)],
    ['voip-oneway'])  # fmt: skip
def _():
    o = office('2026-12-17T15:10:00', 80)
    call(4, '192.168.10.62', '198.51.100.10', '2077', 16400, 18200, 14)
    call(24, '198.51.100.61', '198.51.100.10', '2093', 40010, 18210, 18, me='192.168.1.34', back=False)
    call(50, '198.51.100.61', '198.51.100.10', '2093', 40022, 18240, 16, me='192.168.1.34', back=False)
    o.done()


def resp(*a):
    return b'*%d\r\n' % len(a) + b''.join(
        b'$%d\r\n%s\r\n' % (len(x), x) for x in (y.encode() if isinstance(y, str) else y for y in a)
    )


@scene(26, 'cache-is-read-only', 'People are logged out again and again', APP, H, '2026-12-18T09:25:00',
    'Since a short power cut, nobody stays logged in. The site is up, the cache servers are up and every light is green.',
    [('What does the cache answer to a write?', "READONLY You can't write against a read only replica.", 'tcp.port == 6379 && frame contains "READONLY"'),
     ('Do the reads work?', 'Yes, and that is why it looks healthy. The sessions are read, but no new one is stored.', 'tcp.port == 6379 && frame contains "GET"'),
     ('What happened?', 'After the power cut, the other server became the main one. The application still writes to the old address, 10.20.0.36.', 'ip.dst == 10.20.0.36')],
    ['db-ro'])  # fmt: skip
def _():
    o = office('2026-12-18T09:25:00', 100)
    r = '10.20.0.36'
    for k in range(24):
        f = Tcp(3 + k * 3.8, '10.20.1.%d' % (40 + k % 2), r, 6379, 0.0008).open()
        for j in range(5):
            i = 'session:%08x' % random.randrange(2**32)
            say(
                f,
                resp('GET', i),
                b'$-1\r\n'
                if j % 2
                else b'$38\r\n{"user":"ana","cart":3,"lang":"pt-BR"}\r\n'[:0]
                + b'$27\r\n{"user":"ana","cart":"3-4"}\r\n',
                0.0005,
            )
            if j % 2:
                say(
                    f,
                    resp('SETEX', i, '1800', '{"user":"ana","cart":0}'),
                    b"-READONLY You can't write against a read only replica.\r\n",
                    0.0005,
                )
            f.t += 0.05
        f.close()
    o.done(linux=[r])


# ---- LAN, routing and plant floor ----
@scene(27, 'switching-loop', 'The whole floor stops for some seconds', LAN, M, '2026-12-18T14:05:00',
    'The network of the second floor freezes and comes back. It started when someone tidied up the cables of the meeting room.',
    [('What fills the network?', 'The same broadcast frames, repeated hundreds of times with the same IP identification. They are going around in a circle.', 'eth.dst == ff:ff:ff:ff:ff:ff && ip.id == 0x4d21'),
     ('What does the spanning tree say at that moment?', 'It announces a topology change: a new path appeared between two switches.', 'stp.flags.tc == 1'),
     ('What caused it?', 'A cable with both ends in the same network, probably under the table of the meeting room.', None)],
    ['l2-loop'])  # fmt: skip
def _():
    o = office('2026-12-18T14:05:00', 90)
    hx = '02:42:c0:a8:0a:17'
    for t0, n in ((31, 1500), (62, 1700)):
        [stp(t0 + 0.02 + k, o.sw, o.sw, 1) for k in range(5)]
        a = (
            Ether(src=hx, dst='ff:ff:ff:ff:ff:ff')
            / IP(src='192.168.10.23', dst='192.168.10.255', id=0x4D21, ttl=128)
            / UDP(sport=137, dport=137)
            / Raw(b'\x9a\x11\x01\x10\0\1\0\0\0\0\0\0 ' + b'FAFCEJEOFECACACACACACACACACACAAA' + b'\0\0\x20\0\1')
        )
        b = Ether(src=mac('192.168.10.31'), dst='ff:ff:ff:ff:ff:ff') / ARP(
            op=1, hwsrc=mac('192.168.10.31'), psrc='192.168.10.31', pdst='192.168.10.1'
        )
        [put(t0 + k * 0.0012 + random.uniform(0, 0.0006), a if k % 3 else b) for k in range(n)]
    o.done()


@scene(28, 'native-vlan-mismatch', 'The new switch mixes two networks', LAN, H, '2026-12-21T07:55:00',
    'After a switch was replaced, visitors sometimes get addresses of the internal network. The link between the switches is up on both sides.',
    [('What do the two switches announce about the link?', 'Native VLAN 1 on SW-CORE and native VLAN 99 on SW-FLOOR2.', 'cdp.native_vlan'),
     ('What is the effect?', 'Frames without a tag leave one switch in one VLAN and enter the other in a different one.', 'cdp'),
     ('How is it fixed?', 'The same native VLAN on both ends of the trunk, and better still one that carries no user traffic.', None)],
    ['vlan-native'])  # fmt: skip
def _():
    o = office('2026-12-21T07:55:00', 200, 4)
    a, b = '02:11:00:00:00:01', '02:22:00:00:00:01'
    for k in range(4):
        B['cdp'](3 + k * 60, a, b'SW-CORE', 1, 1)
        B['cdp'](9 + k * 60 if k < 3 else 190, b, b'SW-FLOOR2', 99, 1)
    n = 0
    for i, (t, x, l) in enumerate(gen.OUT):  # part of the traffic crosses the trunk with its tag
        if (
            x[12:14] == b'\x08\0'
            and '.'.join(map(str, x[26:30])) in o.c[4:]
            or x[12:14] == b'\x08\0'
            and '.'.join(map(str, x[30:34])) in o.c[4:]
        ):
            gen.OUT[i] = (t, x[:12] + b'\x81\0\0\x14' + x[12:], l + 4)
            n += 1
    assert n
    o.done()


@scene(29, 'ospf-stuck-by-the-mtu', 'The routers see each other and never agree', LAN, H, '2026-12-21T22:30:00',
    'A new link between two routers is up and the ping works. OSPF never gets to FULL, and the routes of the branch do not appear.',
    [('Do the routers hear each other?', 'Yes. The Hello packets come every 10 seconds, and each one names the other as a neighbor.', 'ospf.msg == 1'),
     ('Where do they stop?', 'At the exchange of the database. The Database Description is sent again and again and never moves on.', 'ospf.msg == 2'),
     ('What is different between them?', 'The MTU: 1500 on 10.99.0.1 and 1400 on 10.99.0.2.', 'ospf.db.interface_mtu == 1400')],
    ['ospf-mtu'])  # fmt: skip
def _():
    r1, r2 = '10.99.0.1', '10.99.0.2'
    for i in range(18):
        B['osp'](1 + i * 10, r1, nb=[r2])
        B['osp'](4 + i * 10, r2, nb=[r1])
    for i in range(34):
        B['osp'](6 + i * 5, r1, 2, mtu=1500)
        B['osp'](6.01 + i * 5, r2, 2, mtu=1400)
    for i, (t, b, l) in enumerate(gen.OUT):  # OSPF carries its own checksum
        p, o = bytearray(b), 34
        p[o + 12 : o + 14] = b'\0\0'
        c = checksum(bytes(p[o : o + 16]) + bytes(p[o + 24 :]))
        p[o + 12 : o + 14] = struct.pack('>H', c)
        gen.OUT[i] = (t, bytes(p), l)
    ping(3, r1, r2, 80, 0.0012, 2)
    ssh(12, r1, r2, 20)


def bgp_open(asn, a):
    return A['bm'](
        1,
        b'\4'
        + struct.pack('>HH', asn, 90)
        + bytes(map(int, a.split('.')))
        + b'\x08\2\6\x41\4'
        + struct.pack('>I', asn),
    )


@scene(30, 'bgp-session-flaps', 'The Internet drops every few minutes', LAN, H, '2026-12-23T03:00:00',
    'The provider says that the link never went down. Every four minutes the company loses the Internet for some seconds.',
    [('Who closes the session?', '203.0.113.2, the provider, with the notification "Hold Timer Expired".', 'bgp.type == 3'),
     ('What came before that?', '90 seconds without a KEEPALIVE of 203.0.113.1, the router of the company. The provider heard nothing and gave up.', 'bgp.type == 4'),
     ('Where do you look?', 'At the company router: something stops it from sending, such as a busy CPU or a queue that drops its own packets.', None)],
    ['bgp-flap'])  # fmt: skip
def _():
    r1, r2 = '203.0.113.1', '203.0.113.2'
    ka, up = A['bm'](4, b''), B['upd']([64501], ['198.51.100.0'])
    for n in range(5):
        t = 2 + n * 242
        f = Tcp(t, r1, r2, 179, 0.001, sttl=1 + 254, cttl=255).open()
        say(f, bgp_open(64500, r1), bgp_open(64501, r2))
        say(f, ka, ka)
        f.send(1, up)
        f.t += 0.01
        f.ackit(0)
        a = f.t
        for k in range(1, 7):  # the provider speaks every 30 s, the company stops after the fourth
            f.t = a + k * 30
            if k <= 4:
                f.send(0, ka)
                f.t += 0.002
                f.ackit(1)
                f.t += 0.3
            f.send(1, ka)
            f.t += 0.002
            f.ackit(0)
        f.t = a + 120 + 90
        f.send(1, A['bm'](3, b'\4\0'))
        f.t += 0.001
        f.raw(1, 'FA')
        f.q[1] += 1
        f.t += 0.001
        f.raw(0, 'FA')
        f.q[0] += 1
        f.t += 0.001
        f.raw(1, 'A')
    ping(5, r1, r2, 118, 0.001, 10)
    for k in range(60):
        put(4 + k * 20, Ether(src=mac(r1), dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=mac(r1), psrc=r1, pdst=r2))
        put(4.001 + k * 20, Ether(src=mac(r2), dst=mac(r1)) / ARP(op=2, hwsrc=mac(r2), psrc=r2, hwdst=mac(r1), pdst=r1))


@scene(31, 'two-active-gateways', 'Both routers think they are the main one', LAN, H, '2026-12-23T13:40:00',
    'Two routers share the address 192.168.10.1, and one should wait while the other works. Since the switch was changed, connections break at random.',
    [('Who announces itself as the active one?', 'Both: 192.168.10.2 with priority 110 and 192.168.10.3 with priority 100, every second.', 'vrrp'),
     ('Is that normal?', 'No. Only the active router speaks in VRRP. The one with the lower priority should go quiet as soon as it hears the other.', 'vrrp.prio == 100'),
     ('So why does it keep speaking?', 'It does not hear the other. The new switch does not pass the multicast 224.0.0.18 between their ports.', 'ip.dst == 224.0.0.18')],
    ['fhrp'])  # fmt: skip
def _():
    o = office('2026-12-23T13:40:00', 100, dns=9)
    v = b'\xc0\xa8\x0a\x01'
    vm = '00:00:5e:00:01:0a'
    for k in range(96):
        for s, pr, d in (('192.168.10.2', 110, 0), ('192.168.10.3', 100, 0.41)):
            b = b'\x21\x0a' + bytes([pr]) + b'\1\0\1\0\0' + v + b'\0' * 8
            b = b[:6] + struct.pack('>H', checksum(b)) + b[8:]
            put(
                1 + k + d,
                Ether(src=vm, dst='01:00:5e:00:00:12')
                / IP(src=s, dst='224.0.0.18', proto=112, ttl=255, id=ipid(s))
                / Raw(b),
            )
    for k in range(7):  # connections whose answers come back through the other router
        t = 9 + k * 12
        f = Tcp(t, o.c[k % 5], '198.51.100.20', 443, 0.016).open()
        f.req(hello('docs.example.com'), shello() + cert('docs.example.com', -200, 165))
        f.req(pad(300), pad(900))
        f.send(0, pad(300))
        f.t += 0.01
        f.raw(1, 'RA')
    o.done()


@scene(32, 'routing-loop', 'One branch disappeared from the map', LAN, M, '2026-11-23T10:00:00',
    'Since a route was added this morning, nobody reaches the network 10.77.4.0. The other branches work.',
    [('What do the routers answer?', '"Time to live exceeded": the packet was passed on until its counter ended, without ever arriving.', 'icmp.type == 11'),
     ('Which routers pass it to each other?', '10.20.255.1 and 10.20.255.2. In the traceroute, the two appear in turns until the end.', 'icmp.type == 11 && ip.src == 10.20.255.2'),
     ('What is wrong?', 'Each one has a route that points to the other for 10.77.4.0/24. One of the two is a mistake of the morning.', None)],
    ['route-loop'])  # fmt: skip
def _():
    o = office('2026-11-23T10:00:00', 100)
    d = '10.77.4.10'
    r = ('10.20.255.1', '10.20.255.2')

    def ttl(t, p, k):
        put(t, p)
        put(t + 0.004 + k * 0.002, ip(r[k % 2], p[IP].src, 63 - k % 2) / ICMP(type=11, code=0) / Raw(bytes(p[IP])[:28]))

    for k in range(20):  # traceroute
        ttl(12 + k * 0.6, ip(o.c[2], d, k + 1) / ICMP(type=8, id=771, seq=k + 1) / Raw(b'\0' * 64), k)
    for n in range(7):
        c, sp, sq = o.c[n % 5], random.randint(50000, 60000), random.randrange(2**32)
        for g in (0, 1.01, 3.03):
            ttl(5 + n * 13 + g, ip(c, d) / TCP(sport=sp, dport=445, flags='S', seq=sq, window=64240, options=OPT), n)
    o.done()


@scene(33, 'plc-receives-a-stop', 'The conveyor stopped by itself', LAN, M, '2026-11-24T06:15:00',
    'The line stopped at 06:16. The PLC has no fault recorded and started again when it was switched on by hand.',
    [('What did the PLC receive?', 'A PLC STOP command (S7comm function 0x29).', 's7comm.param.func == 0x29'),
     ('Who sent it?', '192.168.20.88. The operator panel is 192.168.20.10, and it only reads and writes values.', 's7comm && ip.src == 192.168.20.88'),
     ('Did that machine speak to the PLC before?', 'It opened its first connection 20 seconds earlier and read the identification of the PLC. Find out whose computer it is.', 'tcp.flags.syn == 1 && ip.src == 192.168.20.88')],
    ['ot-stop'])  # fmt: skip
def _():
    plc, hmi, odd = '192.168.20.50', '192.168.20.10', '192.168.20.88'
    s7 = lambda t, par, dat=b'', err=b'', n=1: (lambda b: b'\3\0' + struct.pack('>H', len(b) + 4) + b)(
        b'\2\xf0\x80\x32' + bytes([t]) + b'\0\0' + struct.pack('>HHH', n, len(par), len(dat)) + err + par + dat
    )
    cr = b'\3\0\0\x16\x11\xe0\0\0\0\1\0\xc0\1\x0a\xc1\2\1\0\xc2\2\1\2'
    cc = b'\3\0\0\x16\x11\xd0\0\1\0\2\0\xc0\1\x0a\xc1\2\1\0\xc2\2\1\2'
    setup = (s7(1, b'\xf0\0\0\1\0\1\1\xe0'), s7(3, b'\xf0\0\0\1\0\1\0\xf0', b'', b'\0\0'))
    rd = lambda n, db, off: s7(
        1, b'\4\1\x12\x0a\x10\2\0\x04' + struct.pack('>H', db) + b'\x84' + struct.pack('>I', off * 8)[1:], n=n
    )
    ra = lambda n: s7(3, b'\4\1', b'\xff\4\0\x20' + struct.pack('>f', random.uniform(18, 24)), b'\0\0', n)
    f = Tcp(1, hmi, plc, 102, 0.002).open()
    say(f, cr, cc)
    say(f, *setup)
    n = 2
    while f.t < 110:
        say(f, rd(n, 10, n % 8 * 4), ra(n), 0.003)
        f.t += 0.48
        n += 1
        if n % 40 == 0:
            say(
                f,
                s7(1, b'\5\1\x12\x0a\x10\2\0\1\0\x0a\x84\0\0\x50', b'\0\4\0\x08\1', n=n),
                s7(3, b'\5\1', b'\xff', b'\0\0', n),
                0.003,
            )
    f.ackit(0)
    g = Tcp(52, odd, plc, 102, 0.002).open()
    say(g, cr, cc)
    say(g, *setup)
    szl = s7(7, b'\0\1\x12\4\x11\x44\1\0', b'\xff\x09\0\4\0\x11\0\0')
    say(
        g,
        szl,
        s7(
            7,
            b'\0\1\x12\x08\x12\x84\1\1\0\0\0\0',
            b'\xff\x09\0\x20\0\x11\0\0\0\x1c\0\1\0\1' + b'6ES7 315-2EH14-0AB0 '.ljust(22, b' '),
        ),
    )
    g.t = 72
    say(g, s7(1, b'\x29\0\0\0\0\0\x09P_PROGRAM', n=3), s7(3, b'\x29', b'', b'\0\0', 3), 0.004)
    g.t += 1
    g.close()
    for k in range(11):
        arpq(3 + k * 10, hmi, plc)
    [stp(k * 2 + 0.3, '02:cc:00:00:00:01', '02:cc:00:00:00:01') for k in range(55)]
