"""Scenes 44 to 55: whole situations, with several things at the same time."""

from attacks import *

VAR = 'Mixed scenarios'
W = borrow('examples/company.py')['WORLD']


@scene(44, 'healthy-office-day', 'A day on which nothing is wrong', VAR, E, '2026-12-08T13:00:00',
    'Five minutes of an office that works. Use it to learn what normal looks like, or to see whether a tool raises alarms for nothing.',
    [('What is broken here?', 'Nothing. There is no refused connection, no silent DNS and no significant loss.', None),
     ('Why is some latency above 250 ms?', 'Distance. The mirrors in Japan, Korea and Australia are on the other side of the world.', 'ip.addr == 150.65.7.130'),
     ('Are the addresses real?', 'Some of them. The sites of universities and public bodies have their real addresses, so that a map has something to show. The traffic is invented.', None)],
    [], quiet=True, ng='span0')  # fmt: skip
def _():
    o = office('2026-12-08T13:00:00', 300, 2.4)
    for h, a, r, n, size in W:
        for k in range(n):
            t = 3 + 285 * (k + random.random()) / n
            dns(t, c := random.choice(o.c), o.dns, h, a, rt=random.uniform(0.008, 0.05))
            tls(
                t + 0.06,
                c,
                a,
                h,
                r,
                random.uniform(0.01, 0.05),
                random.randint(1, 2),
                (int(size * 0.3), int(size * 0.7)),
            )
    for k in range(9):
        mysql(4 + k * 31, '10.20.1.41', '10.20.0.33')
        pg(6 + k * 32, '10.20.1.41', '10.20.0.31', SQL[:3])
        lines(8 + k * 30, '10.20.1.40', '10.20.0.25', 25, [(1, b'220 mail.example.local ESMTP\r\n'), (0, b'EHLO app01.example.local\r\n'), (1, b'250-mail.example.local\r\n250 SIZE 26214400\r\n'), (0, b'MAIL FROM:<erp@example.local>\r\n'), (1, b'250 2.1.0 Ok\r\n'),
            (0, b'RCPT TO:<team%d@example.com>\r\n' % k), (1, b'250 2.1.5 Ok\r\n'), (0, b'DATA\r\n'), (1, b'354 End data with <CR><LF>.<CR><LF>\r\n'), (0, b'From: erp@example.local\r\nTo: team%d@example.com\r\nSubject: Daily report %d\r\n\r\nEverything on time.\r\n.\r\n' % (k, k)), (1, b'250 2.0.0 Ok: queued\r\n'), (0, b'QUIT\r\n'), (1, b'221 2.0.0 Bye\r\n')])  # fmt: skip
    call(60, '192.168.10.62', '10.20.0.45', '2077', 16400, 18200, 20)
    ping(20, o.c[1], '10.20.0.1', 20)
    ssh(100, o.c[2], '10.20.0.30', 12)
    rdp(150, o.c[4], '10.20.0.15')
    o.done(linux=['10.20.1.40', '10.20.1.41', '10.20.0.31', '10.20.0.33'])


@scene(45, 'monday-morning', 'Six complaints before nine o\'clock', VAR, M, '2026-12-14T08:30:00',
    'Six calls arrived at the same time, and each person swears that "the network is down". They are six different problems. Separate them.',
    [('Which ones are about names and addresses?', 'The secondary DNS 192.168.10.3 does not answer, and 192.168.10.77 has two owners.', 'dns && ip.dst == 192.168.10.3'),
     ('Which ones are about services?', 'The database 10.20.0.30:5432 is filtered, port 8080 of 10.20.0.26 refuses, and the intranet answers 503.', 'http.response.code == 503'),
     ('And the last one?', 'The certificate of supplier.example.net expired two days before.', 'tls.alert_message.desc == 45')],
    ['dns-none', 'arp-dup', 'tcp-timeout', 'tcp-refused', 'http-503', 'tls-exp'])  # fmt: skip
def _():
    o = office('2026-12-14T08:30:00', 180, 1.6)
    for k in range(9):
        h, a, r = random.choice(OUTSIDE)
        c, t = random.choice(o.c), 5 + k * 18
        dns(t, c, '192.168.10.3', h, drop=True)
        dns(t + 5, c, o.dns, h, a)
        tls(t + 5.01, c, a, h, r, ct=cert(h, -200, 165))
    [syns(t, '10.20.1.40', '10.20.0.30', 5432) for t in (9, 38, 70, 101, 133, 160)]
    ssh(50, o.c[3], '10.20.0.30', 8)
    [refuse(12 + k * 19 + random.random(), o.c[k % 3], '10.20.0.26', 8080) for k in range(9)]
    for k in range(10):
        bad = k % 5 != 0
        web(
            7 + k * 16,
            random.choice(o.c),
            '10.20.0.71',
            [
                (
                    hreq('GET', '/home', 'intranet.example.local'),
                    hres(503, page('Service temporarily unavailable')) if bad else hres(200, page('Intranet', n=1500)),
                )
            ],
        )
    crt = cert('supplier.example.net', -367, -2)
    for k in range(6):
        f = Tcp(15 + k * 25 + random.uniform(-6, 6), '10.20.1.40', '203.0.113.77', 443, 0.018).open()
        f.send(0, hello('supplier.example.net'))
        f.t += 0.02
        f.send(1, shello() + crt)
        f.t += 0.001
        f.ackit(0)
        f.send(0, b'\x15\x03\x03\0\2\2\x2d')
        f.t += 0.0005
        f.close()
    for k in range(7):
        c, t, m = o.c[k % 4], 8 + k * 23, '02:5e:10:00:77:02'
        arpq(t, c, '192.168.10.77')
        put(t + 0.0014, Ether(src=m, dst=mac(c)) / ARP(op=2, hwsrc=m, psrc='192.168.10.77', hwdst=mac(c), pdst=c))
    o.done()


CSV = 'name;email;phone\n' + ''.join(
    'Customer %03d;customer%03d@example.org;+55 41 5550-%04d\n' % (i, i, i * 91 % 10000) for i in range(420)
)


@scene(46, 'from-the-email-to-the-leak', 'One e-mail, and the customer list is gone', VAR, M, '2026-12-15T15:02:00',
    'A person in sales opened "the invoice" and nothing seemed to happen. Ten minutes later, the list of customers was outside. Tell the story.',
    [('How did it begin?', 'With an e-mail about a late invoice, which arrived over POP3 and brings a link to invoice-portal.example.', 'pop contains "invoice-portal"'),
     ('What was downloaded?', '/2026/invoice_8841.zip, without encryption, from 203.0.113.50.', 'http.request.uri contains "invoice_8841"'),
     ('Who gives the orders after that?', '203.0.113.99, asked every 30 seconds with POST /gate.php. The computer says its name, SALES-07.', 'http.request.uri == "/gate.php"'),
     ('What left, and how?', 'customers.csv, over FTP, to 203.0.113.120. The whole file is in the capture.', 'ftp.request.command == "STOR"')],
    ['beacon'])  # fmt: skip
def _():
    o = office('2026-12-15T15:02:00', 660, 6)
    v = '192.168.10.57'
    mail = b'Return-Path: <billing@invoice-portal.example>\r\nFrom: "Billing" <billing@invoice-portal.example>\r\nTo: sales@example.com\r\nSubject: Late invoice 8841\r\nDate: Tue, 15 Dec 2026 15:01:22 +0000\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHello,\r\n\r\nYour invoice 8841 is late. Open it here to avoid a fine:\r\nhttp://files.invoice-portal.example/2026/invoice_8841.zip\r\n\r\nBilling department\r\n'
    lines(12, v, '198.51.100.25', 110, [(1, b'+OK POP3 ready\r\n'), (0, b'USER sales@example.com\r\n'), (1, b'+OK\r\n'), (0, b'PASS Example-Only-11\r\n'), (1, b'+OK Logged in.\r\n'), (0, b'STAT\r\n'), (1, b'+OK 1 %d\r\n' % len(mail)), (0, b'RETR 1\r\n'), (1, b'+OK %d octets\r\n' % len(mail) + mail + b'.\r\n'), (0, b'QUIT\r\n'), (1, b'+OK Bye\r\n')], 0.012, gap=0.1)  # fmt: skip
    dns(63, v, o.dns, 'files.invoice-portal.example', '203.0.113.50', rt=0.04)
    import io, zipfile

    z = io.BytesIO()
    with zipfile.ZipFile(z, 'w', zipfile.ZIP_STORED) as q:
        q.writestr(
            zipfile.ZipInfo('invoice_8841.pdf.js', (2026, 12, 15, 14, 0, 0)),
            '// TRAINING SAMPLE. This file does nothing.\n' * 300,
        )
    web(
        63.1,
        v,
        '203.0.113.50',
        [
            (
                hreq('GET', '/2026/invoice_8841.zip', 'files.invoice-portal.example'),
                hres(
                    200,
                    z.getvalue(),
                    'application/zip',
                    'Content-Disposition: attachment; filename="invoice_8841.zip"\r\n',
                ),
                0.1,
            )
        ],
        0.04,
    )
    dns(96, v, o.dns, 'cdn-sync.example', '203.0.113.99', rt=0.04)
    for k in range(18):
        b = b'id=7f31c0&host=SALES-07&user=sales&seq=%03d' % k
        r = (
            b'cmd=collect;path=C:\\Sales\\customers.csv'
            if k == 9
            else b'cmd=ftp;to=203.0.113.120'
            if k == 12
            else b'cmd=wait'
        )
        web(
            96.2 + k * 30 + random.uniform(-0.8, 0.8),
            v,
            '203.0.113.99',
            [
                (
                    hreq(
                        'POST',
                        '/gate.php',
                        'cdn-sync.example',
                        'Mozilla/4.0 (compatible)',
                        'Content-Type: application/x-www-form-urlencoded\r\n',
                        b,
                    ),
                    hres(200, r.ljust(48), 'text/plain'),
                )
            ],
            0.05,
        )
    F = '203.0.113.120'
    lines(462, v, F, 21, [(1, b'220 ready\r\n'), (0, b'USER drop\r\n'), (1, b'331 Password required.\r\n'), (0, b'PASS Example-Only-12\r\n'), (1, b'230 Logged in.\r\n'), (0, b'TYPE I\r\n'), (1, b'200 Type set to I.\r\n'), (0, b'PASV\r\n'), (1, b'227 Entering Passive Mode (203,0,113,120,195,81)\r\n'),
        (0, b'STOR customers.csv\r\n'), (1, b'150 Ok to send data.\r\n'), (1, b'226 Transfer complete.\r\n'), (0, b'QUIT\r\n'), (1, b'221 Goodbye.\r\n')], 0.05, gap=0.25)  # fmt: skip
    st = [t for t, b, l in gen.OUT if b'STOR customers' in b][0]
    lines(st - 0.12, v, F, 50001, [(0, CSV.encode())], 0.05, gap=0.001)
    o.done()


def shared(t, c, s, share, files, every=0.02, ext='.lk7qz', note=True):
    """SMB2 as it is when files are encrypted on a server: each one is read, written over and renamed"""
    L2, L4, Q8 = (lambda n: struct.pack('<H', n)), (lambda n: struct.pack('<I', n)), (lambda n: struct.pack('<Q', n))
    f = B['conv'](t, 445, B['nego'](3) + B['setup'](0, 'admin.backup'), c, s, 0)
    mid = [5]

    def ask(cmd, q, r, st=0):
        for w, b in ((0, q), (1, r)):
            x = (
                b'\xfeSMB@\0\1\0'
                + L4(st if w else 0)
                + L2(cmd)
                + b'\1\0'
                + L4(w)
                + L4(0)
                + Q8(mid[0])
                + L4(0)
                + L4(5)
                + Q8(9)
                + b'\0' * 16
                + b
            )
            x = b'\0' + struct.pack('>I', len(x))[1:] + x
            for i in range(0, len(x), 1448):
                f.send(w, x[i : i + 1448])
                f.t += 0.00008
            f.t += 0.0006
        f.ackit(0)
        mid[0] += 1

    p = share.encode('utf-16le')
    ask(3, L2(9) + b'\0\0' + L2(72) + L2(len(p)) + p, L2(16) + b'\1\0' + L4(0) * 2 + L4(0x1F01FF))
    for k, name in enumerate(files):
        for nm, new, body in [(name, 0, None)] + (
            [
                (
                    name.rsplit('\\', 1)[0] + '\\READ_ME_TO_RECOVER.txt',
                    1,
                    b'TRAINING SAMPLE. Your files were not touched: this capture was made up.\r\n' * 4,
                )
            ]
            if note and k % 25 == 0
            else []
        ):
            u, fid = nm.encode('utf-16le'), Q8(7000 + k * 2 + new) + Q8(99)
            n = random.randint(3000, 14000)
            ask(5, L2(57) + b'\0\0' + L4(2) + b'\0' * 16 + L4(0x12019F | 0x10000) + L4(128) + L4(7) + L4(2 if new else 1) + L4(0x40) + L2(120) + L2(len(u)) + b'\0' * 8 + u,
                L2(89) + b'\0\0' + L4(2 if new else 1) + b'\0' * 32 + Q8(16384) + Q8(0 if new else n) + L4(0x20) + L4(0) + fid + b'\0' * 8)  # fmt: skip
            if not new:
                ask(
                    8,
                    L2(49) + b'\x50\0' + L4(n) + Q8(0) + fid + b'\0' * 17,
                    L2(17) + b'\x50\0' + L4(n) + b'\0' * 8 + b'PK\3\4\x14\0\6\0' + random.randbytes(n - 8),
                )
            d = body or random.randbytes(n)
            ask(
                9,
                L2(49) + L2(112) + L4(len(d)) + Q8(0) + fid + b'\0' * 16 + d,
                L2(17) + b'\0\0' + L4(len(d)) + b'\0' * 8,
            )
            if not new:
                w = (name + ext).encode('utf-16le')
                ask(
                    17,
                    L2(33) + b'\1\x0a' + L4(20 + len(w)) + L2(96) + b'\0\0' + L4(0) + fid + b'\0' * 16 + L4(len(w)) + w,
                    L2(2),
                )
            ask(6, L2(24) + b'\0' * 6 + fid, L2(60) + b'\0' * 58)
        f.t += every * random.uniform(0.5, 1.6)
    f.close()
    return f


@scene(47, 'ransomware-on-the-file-server', 'On Sunday the files changed their names', VAR, H, '2026-12-20T04:10:00',
    'On Monday nobody opened a spreadsheet: every file ends in .lk7qz. The logs of the server were erased, but the switch was recording.',
    [('Where did it come from?', 'From 10.250.0.14, an address of the VPN. It opened a remote desktop on 192.168.10.44 at 04:10.', 'tcp.port == 3389 && ip.addr == 10.250.0.14'),
     ('What did 192.168.10.44 do before the files?', 'It looked for port 445 on 60 addresses, and then created a service on the backup server, 10.20.0.70.', 'svcctl'),
     ('Which account was used on the file server?', 'admin.backup.', 'ntlmssp.auth.username == "admin.backup"'),
     ('What happened to each file?', 'It was read, written over and renamed with .lk7qz: 210 files in less than two minutes.', 'smb2.cmd == 17')],
    ['smb-ransom', 'win-svc', 'scan-host'])  # fmt: skip
def _():
    o = office('2026-12-20T04:10:00', 420, 12, people=(21, 33, 35, 57))
    v = '192.168.10.44'
    f = Tcp(14, '10.250.0.14', v, 3389, 0.035).open()
    say(
        f,
        b'\3\0\0\x2c\x27\xe0\0\0\0\0\0Cookie: mstshash=suporte\r\n\1\0\x08\0\3\0\0\0'[:0]
        + b'\3\0\0\x2d\x28\xe0\0\0\0\0\0Cookie: mstshash=suporte\r\n\1\0\x08\0\3\0\0\0',
        b'\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\x1f\x08\0\2\0\0\0',
    )
    f.req(hello('ws-44.example.local'), shello() + cert('ws-44.example.local', -40, 143), 0.002)
    while f.t < 395:
        f.req(pad(random.randint(60, 160)), random.randint(300, 4000), 0.02)
        f.t += random.uniform(0.4, 2.2)
    f.close()
    live = (10, 15, 26, 30, 31, 50, 70)
    for h in range(1, 61):
        g = Tcp(92 + h * 0.21, v, '10.20.0.%d' % h if h < 60 else '10.20.0.70', 445, 0.002)
        if h in live or h == 60:
            g.open()
            g.raw(0, 'RA')
        else:
            g.raw(0, 'S')
    rpc(131, 'svcctl', [(15, 60, 40), (12, 420, 40), (19, 40, 20), (0, 30, 20)], v, '10.20.0.70')
    N = ['finance', 'hr', 'projects', 'legal', 'sales', 'board']
    fs = [
        '%s\\%s\\%s_%03d.%s'
        % (N[i // 35], 2024 + i % 3, ('report', 'contract', 'budget', 'plan')[i % 4], i, ('xlsx', 'docx', 'pdf')[i % 3])
        for i in range(210)
    ]
    shared(201, v, '10.20.0.50', r'\\files01\company', fs, 0.3)
    o.done(more=[v, '10.20.0.50', '10.20.0.70'])


@scene(48, 'public-server-under-fire', 'Everyone attacks, one gets something', VAR, H, '2026-12-21T02:15:00',
    'The public web server receives attacks all day, and almost all of them fail. In these five minutes one worked. Which one?',
    [('Which address got something?', '203.0.113.23. It asked for /.env and received it, with status 200 and the password of the database.', 'http.request.uri == "/.env" && ip.src == 203.0.113.23'),
     ('What was the other one, 198.51.100.66, doing?', 'It looked for 60 hidden pages, such as /admin and /backup. All of them returned 404.', 'http.response.code == 404 && ip.dst == 198.51.100.66'),
     ('And 203.0.113.145?', 'It guessed passwords on /login. 40 tries, 40 refusals.', 'http.response.code == 401'),
     ('Did anybody use what leaked?', 'Yes. Three minutes later, the first address opened a session on port 5432 with the leaked password.', 'pgsql && ip.addr == 203.0.113.23')],
    ['web-leak', 'web-scan', 'web-brute'])  # fmt: skip
def _():
    o = office('2026-12-21T02:15:00', 300, 9)
    s, h = '10.20.2.80', 'www.example.com'
    for k in range(60):
        c = '%s.%d' % (random.choice(('198.51.100', '203.0.113')), random.randint(150, 220))
        web(
            2 + k * 4.8,
            c,
            s,
            [
                (hreq('GET', p, h), hres(200, page('Example Corp', n=random.randint(600, 6000))))
                for p in random.sample(['/', '/products', '/contact', '/about', '/blog'], 2)
            ],
            random.uniform(0.02, 0.2),
        )
    P = 'admin backup old test dev api git svn config wp-admin phpmyadmin console manager status debug private tmp logs db sql dump users login2 panel cms shell cgi-bin upload files data export report secret staging beta v1 v2 internal monitor health2 metrics actuator swagger docs2 graphql console2 server-status webmail intranet portal2 site2 new www2 bak zip conf ini install setup readme license'.split()[
        :60
    ]
    for i in range(0, 60, 6):
        web(
            31 + i * 0.4 + random.uniform(0, 1.8),
            '198.51.100.66',
            s,
            [(hreq('GET', '/' + p, h, 'ExampleDirFinder/2.1'), hres(404, page('Not found'))) for p in P[i : i + 6]],
            0.12,
        )
    for k in range(40):
        web(
            80 + k * 1.3 + random.uniform(-3, 3),
            '203.0.113.145',
            s,
            [
                (
                    hreq(
                        'POST',
                        '/login',
                        h,
                        'python-requests/2.32',
                        'Content-Type: application/x-www-form-urlencoded\r\n',
                        b'user=admin&password=guess%03d' % k,
                    ),
                    hres(401, page('Wrong user or password')),
                )
            ],
            0.16,
        )
    for t, u in (
        (58, "/product?id=1'%20OR%201=1--"),
        (61, '/download?file=../../../../etc/passwd'),
        (150, '/cgi-bin/luci/;stok=/locale'),
    ):
        web(t, '198.51.100.71', s, [(hreq('GET', u, h), hres(403, page('Forbidden')))], 0.1)
    env = (
        b'APP_ENV=production\nAPP_KEY=base64:%s\nDB_HOST=10.20.2.80\nDB_PORT=5432\nDB_DATABASE=site\nDB_USERNAME=site\nDB_PASSWORD=Example-Only-13\n'
        % base64.b64encode(b'TRAINING SAMPLE, NOT A KEY')
    )
    x = '203.0.113.23'
    web(
        72,
        x,
        s,
        [
            (hreq('GET', '/', h), hres(200, page('Example Corp', n=3000))),
            (hreq('GET', '/.git/config', h), hres(404, page('Not found'))),
            (hreq('GET', '/.env', h), hres(200, env, 'text/plain')),
        ],
        0.14,
        stay=1,
    )
    f = Tcp(255, x, s, 5432, 0.14).open()
    b = b'\0\3\0\0user\0site\0database\0site\0\0'
    say(f, struct.pack('>I', len(b) + 4) + b, pgm(b'R', b'\0\0\0\3'))
    say(
        f,
        pgm(b'p', b'Example-Only-13\0'),
        pgm(b'R', b'\0\0\0\0') + pgm(b'S', b'server_version\x0016.4\0') + pgm(b'Z', b'I'),
    )
    for q, n in ((b'SELECT version()', 1), (b'SELECT * FROM subscribers', 260)):
        say(
            f,
            pgm(b'Q', q + b'\0'),
            pgm(b'T', b'\0\1email\0' + b'\0' * 6 + b'\0\0\0\x19\xff\xff\xff\xff\xff\xff\0\0')
            + b''.join(
                pgm(b'D', b'\0\1' + struct.pack('>I', 23) + b'reader%05d@example.org' % (i * 7)) for i in range(n)
            )
            + pgm(b'C', b'SELECT %d\0' % n)
            + pgm(b'Z', b'I'),
            0.01,
        )
        f.t += 3
    f.close()
    o.done(linux=[s])


@scene(49, 'night-in-the-data-center', 'It looks like an attack, and it is not', VAR, H, '2026-12-22T01:00:00',
    'An intrusion detection tool raised five alarms in ten minutes. The team on duty knows that at this hour only the routines run. Who is right?',
    [('What is the port scan?', '10.20.9.9, the vulnerability scanner of the company, which runs on Tuesdays at one in the morning.', 'ip.src == 10.20.9.9 && tcp.flags.syn == 1'),
     ('What is the large upload?', 'The daily copy to the backup provider, 198.51.100.200, from the backup server.', 'tls.handshake.extensions_server_name == "vault.backup-provider.example"'),
     ('What visits a site every 30 seconds, like a beacon?', 'The monitoring, 10.20.9.20, which asks /health of the public site.', 'http.request.uri == "/health"'),
     ('And who enters 24 servers in one minute?', '10.20.9.30, the automation server, over SSH, to apply updates.', 'ip.src == 10.20.9.30 && tcp.dstport == 22 && tcp.flags.syn == 1')],
    ['scan-port', 'exfil'], snap=256, tip='The packets were saved with 256 bytes each, as many sensors do.')  # fmt: skip
def _():
    o = office('2026-12-22T01:00:00', 600, 14, people=(21, 57))
    for h in (31, 33, 50):
        for k in range(120):
            p = (21, 22, 25, 80, 110, 139, 443, 445, 3306, 3389, 5432, 8080)[k] if k < 12 else 8000 + k * 3
            t = 40 + h * 2 + k * 0.3
            if p in {31: (22, 5432), 33: (22, 3306), 50: (139, 445)}[h]:
                g = Tcp(t, '10.20.9.9', '10.20.0.%d' % h, p, 0.0008).open()
                g.raw(0, 'RA')
            else:
                refuse(t, '10.20.9.9', '10.20.0.%d' % h, p, 0.0008)
    n, a = 'vault.backup-provider.example', '198.51.100.200'
    dns(120, '10.20.0.70', o.dns, n, a)
    f = Tcp(120.1, '10.20.0.70', a, 443, 0.021).open()
    f.send(0, hello(n))
    f.t += 0.022
    f.send(1, shello() + cert(n, -40, 50)[:900])
    f.t += 0.001
    f.ackit(0)
    for k in range(9000):
        f.send(0, pad(1448))
        f.t += 0.0007
        if k % 4 == 3:
            f.ackit(1)
        if k % 120 == 119:
            f.t += random.uniform(0.05, 1.2)
    f.close()
    for k in range(20):
        web(
            5 + k * 30,
            '10.20.9.20',
            '198.51.100.44',
            [(hreq('GET', '/health', 'www.example.com', 'ExampleMonitor/5.2'), hres(200, b'{"status":"up"}', JS))],
            0.014,
        )
        snmp(6 + k * 30, '10.20.9.20', '10.20.255.1')
        ping(7 + k * 30, '10.20.9.20', '10.20.0.31', 3, 0.0008)
    for k in range(24):
        ssh(300 + k * 2.4, '10.20.9.30', '10.20.1.%d' % (40 + k), 12, 0.001)
    g = Tcp(3, '10.20.0.32', '10.20.0.31', 5432, 0.0009).open()  # replica of the database
    while g.t < 590:
        g.send(1, random.randbytes(random.randint(80, 1400)))
        g.t += 0.0009
        g.ackit(0)
        g.t += random.uniform(0.2, 1.4)
    g.close()
    o.done(linux=['10.20.0.70', '10.20.9.9', '10.20.9.20', '10.20.9.30', '10.20.0.31', '10.20.0.32'])


@scene(50, 'branch-over-satellite', 'Everything works, and everything is slow', VAR, M, '2026-12-23T16:20:00',
    'The branch in the countryside works over satellite. The people there ask for "more bandwidth", and the provider says that half of it is not used.',
    [('How long does each question take to go and come back?', 'About 620 ms. Opening an HTTPS page takes three of those trips before the first byte.', 'tcp.analysis.initial_rtt > 0.5'),
     ('Why is the download slow even with a free link?', 'The old server 10.20.0.52 does not use window scaling: it stops after 64 kB and waits for each trip.', 'ip.src == 10.20.0.52 && tcp.flags.syn == 1'),
     ('What about the phone calls?', 'The voice arrives with a delay that varies more than 100 ms. More bandwidth would not fix that either: distance would still be there.', 'rtp')],
    ['rtt-high'])  # fmt: skip
def _():
    o = Office('172.16.40.', (11, 12, 13, 14, 15))
    o.t0 = stamp('2026-12-23T16:20:00')
    S_ = [
        ('intranet.example.local', '10.20.0.71', 0.62),
        ('erp.example.local', '10.20.0.60', 0.62),
        ('mail.example.com', '198.51.100.25', 0.64),
        ('docs.example.com', '198.51.100.20', 0.65),
    ]
    t = 2
    while t < 165:
        o.web(t, site=random.choice(S_), k=1, size=(600, 14000))
        t += random.expovariate(1 / 2.6)
    [stp(k * 2 + 0.1, o.sw, o.sw) for k in range(90)]
    [arpq(3 + k * 9, o.gw, o.c[k % 5], am=o.gm) for k in range(19)]
    f = Tcp(20, o.c[1], '10.20.0.52', 80, 0.62, opt=[('MSS', 1460)]).open()
    f.send(0, hreq('GET', '/manuals/pump.pdf', 'files2.example.local'))
    f.t += 0.64
    f.send(1, hres(200, b'', 'application/pdf').replace(b'Content-Length: 0', b'Content-Length: %d' % (45 * 28 * 1448)))
    for w in range(28):
        for i in range(45):
            f.send(1, (b'%PDF-1.4\n' if w == i == 0 else b'') + random.randbytes(1448 - (9 if w == i == 0 else 0)))
            f.t += 0.0021
            if i % 2:
                f.raw(0, 'A', win=65160)
        f.raw(0, 'A', win=65160)
        f.t += 0.53
    f.close()
    call(60, o.c[2], '10.20.0.45', '2077', 16400, 18200, 30, jit=0.17)
    o.done()


SVC = [
    ('intranet.example.local', '10.20.0.71', 443),
    ('erp.example.local', '10.20.0.60', 443),
    ('files.example.local', '10.20.0.72', 443),
]


def changed(after):
    """the same routine of a company, before and after the change of the firewall"""
    o = office('2026-12-26T%s:00:00' % ('23' if after else '21'), 240, 5, ad=not after)
    slow = 0.009 if after else 0.002
    for k in range(80):
        h, a, p = SVC[k % 3]
        c, t = random.choice(o.c), 2 + k * 2.9
        dns(t, c, o.dns, h, a)
        tls(t + 0.02, c, a, h, slow, 0.02, 2, (900, 9000), ct=cert(h, -200, 165))
    for k in range(18):
        t = 6 + k * 12.6 + random.uniform(-4, 4)
        syns(t + random.uniform(-2, 6), '10.20.1.40', '10.20.0.31', 5432, (0, 1.02, 3.05)) if after else pg(
            t, '10.20.1.40', '10.20.0.31', SQL
        )
        web(
            t + 3,
            '10.20.1.41',
            '10.20.0.99',
            [(hreq('GET', '/v1/stock?page=%d' % k, 'api.example.local'), hres(200, b'{"items":[%d]}' % k, JS))],
            slow,
            8080,
        )
        lines(
            t + 5,
            '10.20.1.40',
            '10.20.0.25',
            25,
            [
                (1, b'220 mail.example.local ESMTP\r\n'),
                (0, b'EHLO app01.example.local\r\n'),
                (1, b'250 mail.example.local\r\n'),
                (0, b'QUIT\r\n'),
                (1, b'221 Bye\r\n'),
            ],
            slow,
        )
        if after:
            for q in range(2):
                krb(t + 1 + q, random.choice(o.c), o.dc)
    if after:
        [ldap(5 + k * 17, random.choice(o.c), o.dc) for k in range(13)]
    o.done(linux=['10.20.0.31', '10.20.1.40', '10.20.1.41'])


@scene(51, 'firewall-change-before', 'The change of the firewall: before', VAR, E, '2026-12-26T21:00:00',
    'Four minutes captured two hours before the firewall was replaced. Keep it as the reference, and compare it with number 52.',
    [('Which services work?', 'All of them: intranet, ERP, files, API, mail, directory and database.', 'tcp.port == 5432 && tcp.len > 0'),
     ('What is the normal latency to the servers?', 'About 2 ms.', 'tcp.analysis.initial_rtt < 0.003')],
    [], quiet=True)  # fmt: skip
def _():
    changed(False)


@scene(52, 'firewall-change-after', 'The change of the firewall: after', VAR, M, '2026-12-26T23:00:00',
    'The same network, one hour after the new firewall. Someone tested the intranet, saw it open and approved the change. Would you?',
    [('What stopped working?', 'The database. 10.20.1.40 gets no answer from 10.20.0.31, port 5432. A rule was forgotten.', 'tcp.port == 5432 && tcp.flags.syn == 1'),
     ('What got worse without breaking?', 'The latency to the servers went from 2 to 9 ms.', 'tcp.analysis.initial_rtt > 0.007'),
     ('Approve or reject?', 'Reject. In PacketTriage, open numbers 51 and 52 in Validate a change to see the same answer with the evidence.', None)],
    ['tcp-timeout'])  # fmt: skip
def _():
    changed(True)


def twice(server):
    """one download and some pages, seen at the computer and, 9 ms away, at the server"""
    c, s, P = '192.168.10.33', '198.51.100.40', 0.009
    random.seed(5354)  # the same packets on both sides
    seen = []

    def both(t, w, fl, data=b'', seq=0, ack=0, lost=False, opt=None):
        a, b, x, y = (c, s, cp, 443) if w == 0 else (s, c, 443, cp)
        p = (
            Ether(src=mac(a), dst=mac(b))
            / IP(src=a, dst=b, ttl=128 if w == 0 else 64, id=ipid(a), flags='DF')
            / TCP(sport=x, dport=y, flags=fl, seq=seq, ack=ack, window=1024, options=opt or [])
        )
        seen.append((t, w, p / Raw(data) if data else p, lost))

    for n in range(7):
        cp = 50100 + n * 7
        q, r = random.randrange(2**31), random.randrange(2**31)
        t = 3 + n * 11
        both(t, 0, 'S', seq=q, opt=OPT)
        both(t + P + 0.0004, 1, 'SA', seq=r, ack=q + 1, opt=OPT)
        both(t + 2 * P + 0.0005, 0, 'A', seq=q + 1, ack=r + 1)
        h, sh = hello('files.example.com'), shello() + cert('files.example.com', -90, 90)
        both(t + 2 * P + 0.001, 0, 'PA', h, q + 1, r + 1)
        q, r, t = q + 1 + len(h), r + 1, t + 3 * P + 0.002
        both(t, 1, 'PA', sh, r, q)
        r += len(sh)
        both(t + P + 0.0004, 0, 'A', seq=q, ack=r)
        g = pad(420)
        both(t + P + 0.004, 0, 'PA', g, q, r)
        q += len(g)
        t += 2 * P + 0.01
        total = 700 if n in (2, 5) else 40
        k = 0
        while k < total:
            x = pad(1448)
            gone = total > 100 and k < total - 8 and random.random() < 0.021
            both(t, 1, 'A', x, r, q, gone)
            if gone:  # three confirmations of the same byte, and it comes again
                for j in range(1, 4):
                    both(t + j * 0.0008, 1, 'A', pad(1448), r + 1448 * j, q)
                    both(t + j * 0.0008 + P + 0.0004, 0, 'A', seq=q, ack=r)
                t += 0.0024 + 2 * P + 0.0005
                both(t, 1, 'A', x, r, q)
                r += 1448 * 4
                k += 4
                both(t + P + 0.0004, 0, 'A', seq=q, ack=r)
            else:
                r += 1448
                k += 1
                if k % 2 == 0:
                    both(t + P + 0.0004, 0, 'A', seq=q, ack=r)
            t += 0.0011
        t += 2 * P
        both(t, 0, 'A', seq=q, ack=r)
        both(t + 0.02, 0, 'FA', seq=q, ack=r)
        both(t + 0.0204 + P, 1, 'FA', seq=r, ack=q + 1)
        both(t + 0.022 + 2 * P, 0, 'A', seq=q + 1, ack=r + 1)
    gw = '02:aa:00:00:00:01' if not server else '02:aa:00:00:02:01'
    for t, w, p, lost in seen:  # t is the moment at which it leaves who sends
        far = w == (0 if server else 1)
        if lost and far:
            continue
        p[IP].ttl -= 5 if far else 0
        p.src, p.dst = (gw, p.dst) if far else (p.src, gw)
        put(t + (P if far else 0) + (random.uniform(0, 0.0002) if far else 0), p)


@scene(53, 'two-points-client-side', 'Where is the packet lost? At the computer', VAR, M, '2026-11-25T14:00:00',
    'A download is slow, and each team says that the loss is on the other side. The same traffic was recorded at both ends: this is the computer, and number 54 is the server.',
    [('Do the packets arrive here with gaps?', 'Yes. The computer asks again for what is missing, with repeated confirmations.', 'tcp.analysis.duplicate_ack'),
     ('Can this capture alone say where they are lost?', 'No. It says only that they did not arrive. Compare it with the other end.', 'tcp.analysis.lost_segment || tcp.analysis.out_of_order || tcp.analysis.retransmission')],
    ['tcp-loss'])  # fmt: skip
def _():
    twice(False)


@scene(54, 'two-points-server-side', 'Where is the packet lost? At the server', VAR, M, '2026-11-25T14:00:00',
    'The other end of number 53, recorded beside the server at the same time. Together they tell where the loss is.',
    [('Did the server send what is missing at the computer?', 'Yes. Every missing segment is here, so the server and its network card are innocent.', 'ip.src == 198.51.100.40 && tcp.len > 0'),
     ('Where is the loss, then?', 'On the way between the two points, about 1.4% of the packets, only from the server to the computer.', 'tcp.analysis.retransmission || tcp.analysis.fast_retransmission'),
     ('How do you compare them?', 'In PacketTriage, open 53 and 54 in Two points. It pairs the packets and shows the loss, the delay and the routers in between.', None)],
    ['tcp-loss'])  # fmt: skip
def _():
    twice(True)


@scene(55, 'factory-and-office-together', 'The factory shares the network with the office', VAR, H, '2026-11-26T09:30:00',
    'An audit asks whether the machines are separated from the office. This was recorded at a switch of the production line.',
    [('Which industrial protocols are there?', 'Modbus, EtherNet/IP and PROFINET, beside e-mail, web pages and Windows.', 'modbus || enip || pn_io || pn_dcp'),
     ('Who should not be there?', '192.168.20.143, a notebook of the office. It reads the PLC over Modbus and then writes to register 100.', 'modbus.func_code == 6 && ip.src == 192.168.20.143'),
     ('Did the PLC accept the write?', 'Yes. Modbus has no password: whoever reaches port 502 can write.', 'modbus.func_code == 6 && ip.dst == 192.168.20.143'),
     ('Is there something broken as well?', 'Yes. The drive 192.168.20.61 answers some reads with "illegal data address".', 'modbus.exception_code == 2')],
    ['ot-write', 'ot-modbus'], ng='eth1')  # fmt: skip
def _():
    o = office('2026-11-26T09:30:00', 200, 3, lan='192.168.20.', people=(101, 102, 118, 143))
    plc, drv, hmi, nb = '192.168.20.50', '192.168.20.61', '192.168.20.10', '192.168.20.143'
    mb = lambda n, b: struct.pack('>HHH', n, 0, len(b) + 1) + b'\1' + b

    def poll(t, end, c, s, bad=0, every=0.5):
        f = Tcp(t, c, s, 502, 0.0018).open()
        n = 1
        while f.t < end:
            a = n % 5 * 10
            if bad and n % 9 == 0:
                say(f, mb(n, b'\3\x0b\xb8\0\2'), mb(n, b'\x83\2'), 0.002)
            else:
                say(
                    f,
                    mb(n, b'\3' + struct.pack('>HH', a, 4)),
                    mb(n, b'\3\x08' + b''.join(struct.pack('>H', 200 + random.randint(0, 40)) for _ in range(4))),
                    0.002,
                )
            f.t += every * random.uniform(0.95, 1.05)
            n += 1
        f.close()

    poll(1, 190, hmi, plc)
    poll(1.3, 190, hmi, drv, 1, 0.8)
    poll(96, 118, nb, plc, 0, 1.1)
    g = Tcp(124, nb, plc, 502, 0.0018).open()
    say(g, mb(1, b'\3\0\x64\0\1'), mb(1, b'\3\2\0\xfa'), 0.002)
    g.t += 1.5
    say(g, mb(2, b'\6\0\x64\1\xf4'), mb(2, b'\6\0\x64\1\xf4'), 0.002)
    g.t += 1
    g.close()
    with B.at(C=hmi):
        for k in range(12):
            B['conv'](
                5 + k * 15,
                44818,
                [
                    (0, B['en'](0x65, b'\1\0\0\0')),
                    (1, B['en'](0x65, b'\1\0\0\0')),
                    (0, B['cip'](b'\x4c\2\x20\x6b\x24\1\1\0')),
                    (1, B['cip'](b'\xcc\0\0\0\xc4\0\1\0\0\0')),
                ],
                hmi,
                '192.168.20.70',
            )
    for k in range(3000):  # cyclic data of the line, one direction for each device
        a, b = (('00:1b:1b:00:00:01', '00:1b:1b:00:00:09'), ('00:1b:1b:00:00:09', '00:1b:1b:00:00:01'))[k % 2]
        put(
            1 + k * 0.064,
            Ether(src=a, dst=b, type=0x8892)
            / Raw(struct.pack('>H', 0x8001 + k % 2) + b'\x80' * 40 + struct.pack('>H', k * 32 % 65536) + b'\x35\0'),
        )
    for k, n in enumerate((b'conveyor-1', b'conveyor-2', b'robot-3')):
        with B.at(PC='00:1b:1b:00:00:09'):
            B['pni'](20 + k * 0.4, '00:1b:1b:00:00:%02x' % (k + 1), n, '00:1b:1b:00:00:09')
    o.done()
