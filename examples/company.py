"""The capture the page opens with: a company on the internet, with everyday traffic to 25 countries, 11 faults and one intrusion.
Everyday traffic goes to public bodies, universities and mirrors, with the real address of each, so that the map has something to show. All of it is
invented, and nothing bad ever involves them: whoever attacks has a documentation address (RFC 5737) and a name under .synthetic, which does not exist."""

from lib import *
import json, lib

random.seed(47)
N1, N2, APP, WWW = '192.168.10.2', '192.168.10.3', '10.20.1.40', '10.20.2.80'
V = '192.168.10.57'
C2 = '203.0.113.99'
END = 356
CL = ['192.168.10.%d' % x for x in (21, 22, 23, 24, 31, 33, 35, 62, 64)]
# name, address, round trip, visits, bytes per answer. Seen from the south of Brazil
WORLD = [
    ('www.nic.br', '200.160.4.6', 0.011, 9, 9000),
    ('ftp.unicamp.br', '143.106.10.150', 0.014, 5, 60000),
    ('pt.wikipedia.org', '195.200.68.224', 0.012, 14, 24000),
    ('commons.wikimedia.org', '185.15.59.224', 0.168, 6, 40000),
    ('www.uchile.cl', '200.89.75.198', 0.052, 3, 16000),
    ('www.lacnic.net', '200.7.84.3', 0.034, 4, 11000),
    ('www.unam.mx', '132.248.10.44', 0.148, 3, 21000),
    ('www.kernel.org', '139.178.84.217', 0.131, 6, 30000),
    ('archive.org', '207.241.224.2', 0.176, 5, 52000),
    ('www.iana.org', '192.0.43.8', 0.17, 3, 7000),
    ('mirror.csclub.uwaterloo.ca', '129.97.134.71', 0.142, 4, 70000),
    ('ftp.halifax.rwth-aachen.de', '137.226.34.46', 0.173, 5, 90000),
    ('ftp.belnet.be', '193.190.198.27', 0.171, 3, 38000),
    ('ftp.heanet.ie', '193.1.193.64', 0.167, 2, 33000),
    ('home.cern', '188.184.100.182', 0.175, 4, 26000),
    ('www.rediris.es', '130.206.13.2', 0.178, 3, 12000),
    ('www.garr.it', '193.206.139.34', 0.176, 2, 9000),
    ('ftp.acc.umu.se', '194.71.11.173', 0.178, 3, 64000),
    ('ftp.funet.fi', '193.166.3.5', 0.179, 2, 28000),
    ('ftp.icm.edu.pl', '193.219.28.2', 0.177, 2, 31000),
    ('ftp.linux.org.tr', '193.140.100.100', 0.180, 2, 18000),
    ('ftp.sun.ac.za', '146.232.20.20', 0.165, 3, 23000),
    ('www.afrinic.net', '196.216.2.6', 0.169, 2, 8000),
    ('mirror.cse.iitk.ac.in', '202.3.77.108', 0.181, 2, 20000),
    ('ftp.jaist.ac.jp', '150.65.7.130', 0.268, 4, 58000),
    ('mirror.kakao.com', '113.29.189.165', 0.287, 3, 36000),
    ('mirrors.tuna.tsinghua.edu.cn', '101.6.15.130', 0.181, 3, 42000),
    ('mirror.nus.edu.sg', '137.132.155.197', 0.181, 2, 17000),
    ('mirror.aarnet.edu.au', '202.158.214.106', 0.294, 4, 47000),
    ('mirror.fsmg.org.nz', '163.7.134.112', 0.181, 2, 14000),
]


def out(t, c, h, a, r, size, k=1, port=443, **kw):
    dns(t, c, N1, h, a, rt=random.uniform(0.008, 0.05))
    return tls(t + 0.06, c, a, h, r, random.uniform(0.01, 0.05), k, (int(size * 0.6), int(size * 1.3)), port=port, **kw)


for h, a, r, n, size in WORLD:
    for k in range(n):
        out(2 + (END - 30) * (k + random.random()) / n, random.choice(CL), h, a, r, size, random.randint(1, 2))
for k in range(4):  # servers copy packages: rsync, away from the usual ports
    f = Tcp(18 + k * 80, '10.20.1.41', '137.226.34.46', 873, 0.173).open()
    say(f, b'@RSYNCD: 31.0\n', b'@RSYNCD: 31.0\n')
    say(f, b'debian\n', b'@RSYNCD: OK\n')
    f.req(pad(300), 45000, 0.03)
    f.close()
f = out(150, '192.168.10.31', 'archive.org', '207.241.224.2', 0.176, 3000)
f = Tcp(152, '192.168.10.31', '207.241.224.2', 443, 0.176).open()
f.send(0, hello('archive.org'))
f.t += 0.18
f.send(1, shello())
f.t += 0.001
f.ackit(0)  # a video sent to a library
for k in range(30):
    f.send(0, pad(56000))
    f.t += 0.09
    f.ackit(1)
    f.t += random.uniform(0.05, 0.2)
f.close()
dns(
    9.8, APP, N1, 'archive.ubuntu.com', '91.189.91.83'
)  # looks for updates at a fixed pace, and is healthy: regular does not mean bad
for k in range(7):
    tls(
        10 + k * 50 + random.uniform(-0.2, 0.2),
        APP,
        '91.189.91.83',
        'archive.ubuntu.com',
        0.172,
        0.01,
        1,
        (5200, 5400),
        (300, 304),
    )
for k in range(5):
    for a, r in (('200.160.0.8', 0.011), ('133.243.238.243', 0.27)):
        at = T0 + 9000 + 5 + k * 70 + r / 2
        put(5 + k * 70, ip(APP, a) / UDP(sport=123, dport=123) / Raw(b'\x23' + b'\0' * 47))
        put(
            5 + k * 70 + r,
            ip(a, APP, 52)
            / UDP(sport=123, dport=123)
            / Raw(
                b'\x24\1\6\xe9'
                + b'\0' * 8
                + b'NTP '
                + b'\0' * 24
                + struct.pack('>II', int(at) + 2208988800, int(at % 1 * 2**32))
            ),
        )
for k in range(8):
    dns(14 + k * 41, N1, ('8.8.8.8', '1.1.1.1')[k % 2], *WORLD[k * 3][:2], rt=0.013)
for k, (a, ua) in enumerate([('66.249.66.1', 'Googlebot/2.1'), ('157.55.39.1', 'bingbot/2.0')] * 4):
    http(
        20 + k * 39,
        a,
        WWW,
        'www.example.com',
        'GET',
        ['/robots.txt', '/', '/products', '/contact'][k // 2],
        200,
        b'<html>Example Corp</html>',
        0.02,
        0.13,
        hd=f'X-Note: {ua}\r\n',
        n=random.randint(800, 9000),
    )
# inside: a healthy network
WEB = [
    ('intranet.example.local', '10.20.0.71', 0.002),
    ('files.example.local', '10.20.0.72', 0.003),
    ('login.example.org', '203.0.113.40', 0.022),
]
CT = {h: cert(h, -200, 165) for h, _, _ in WEB}
t = 1
while t < END - 4:
    c = random.choice(CL + [V])
    h, s, r = random.choice(WEB)
    dns(t, c, N1, h, s)
    tls(t + 0.01, c, s, h, r, 0.02, random.randint(1, 2), ct=CT[h])
    t += random.expovariate(1 / 3.4)
SW = '02:bb:00:00:00:01'
[stp(k * 4 + 0.1, SW, SW) for k in range(88)]
[lldp(5 + k * 60, SW, b'sw-floor2', b'Gi1/0/24') for k in range(6)]
for k, x in enumerate((21, 33, 57)):
    dhcp(1.5 + k * 31, '192.168.10.%d' % x, N1)
for k in range(10):
    ldap(1.2 + k * 34, random.choice(CL), '10.20.0.10')
    krb(1 + k * 33, random.choice(CL[:6]), '10.20.0.10')
    mysql(4 + k * 34, '10.20.1.41', '10.20.0.33')
    pg(6 + k * 34, '10.20.1.41', '10.20.0.31', SQL[:3])
    smtp(8 + k * 34, APP, '10.20.0.25', b'team%d@example.com' % k)
for k in range(10):
    http(
        2.4 + k * 33,
        '10.20.1.41',
        APP,
        'api.example.local',
        'GET',
        '/v1/orders?page=%d' % (k + 1),
        200,
        b'{"orders":[{"id":4412,"total":"129.90"}]}',
        n=random.randint(100, 3000),
    )
rdp(12, '192.168.10.31', '10.20.0.15')
ping(20, '192.168.10.31', '10.20.0.1', 20)
[arpq(2 + k * 21, '192.168.10.1', c, am='02:aa:00:00:00:01') for k, c in enumerate(CL + [V])]
# 1. database behind a firewall that drops (SSH to the same host works)
f = Tcp(9, '192.168.10.31', '10.20.0.30', 22, 0.003).open()
say(f, b'SSH-2.0-OpenSSH_9.6\r\n', b'SSH-2.0-OpenSSH_9.6\r\n')
[f.req(pad(64), pad(120), 0.003) or setattr(f, 't', f.t + random.uniform(0.2, 0.9)) for _ in range(8)]
f.close()
for t in (14, 71, 133, 190, 262, 320):
    f = Tcp(t, APP, '10.20.0.30', 5432)
    [f.raw(0, 'S', t=t + d) for d in (0, 1.02, 3.05, 7.1)]
# 2. service down
for t in (6, 49, 88, 139, 201, 281, 331):
    f = Tcp(t, random.choice(CL[:3]), '10.20.0.26', 8080)
    f.raw(0, 'S')
    f.q[0] += 1
    f.t += 0.0021
    f.q[1] = 0
    f.raw(1, 'RA')
# 3. file server with packet loss
f = Tcp(100, '192.168.10.33', '10.20.0.50', 445, 0.006).open()
smbopen(f, r'\\files01\projects')
i = 0
while i < 220:
    lost = random.random() < 0.06
    seq = f.q[1]
    if lost and i < 210:
        f.q[1] = (seq + 1448) % 2**32
        f.raw(0, 'A', ack=seq)
        for _ in range(3):
            f.t += 0.0006
            f.send(1, pad(1448))
            f.t += 0.0002
            f.raw(0, 'A', ack=seq)
        f.t += 0.0065
        f.raw(1, 'A', pad(1448), seq=seq)
        f.t += 0.0003
        f.ackit(0)
        i += 4
    else:
        f.send(1, pad(1448))
        f.t += 0.0007
        i += 1
        (f.ackit(0) if i % 2 == 0 else None)
    f.t += random.uniform(0.001, 0.06)
f.close()
# 4. slow report and HTTP 504
for t, th, code in ((28, 3.8, 200), (95, 6.2, 504), (172, 5.1, 200), (247, 6.3, 504)):
    http(
        t,
        random.choice(CL),
        '10.20.0.60',
        'erp.example.local',
        'GET',
        '/reports/consolidated?month=12',
        code,
        b'<html>Gateway Time-out</html>' if code == 504 else b'{"rows":18233}',
        th,
        0.002,
    )
# 5. silent secondary DNS
for t in (17, 83, 149, 215, 290):
    dns(t, random.choice(CL), N2, random.choice(WEB)[0], drop=True)
# 6. tunnel MTU
for t in (56, 175):
    f = Tcp(t, '192.168.10.35', '10.30.0.15', 443, 0.028).open()
    f.send(0, hello('branch.example.local'))
    f.t += 0.03
    f.send(1, shello())
    f.t += 0.0005
    f.ackit(0)
    f.t += 0.01
    big = ip(f.c, f.d) / TCP(sport=f.cp, dport=443, flags='PA', seq=f.q[0], ack=f.q[1], window=501) / Raw(pad(1460))
    for k, d in enumerate((0, 0.25, 0.8, 1.9)):
        big[IP].id = ipid(f.c)
        put(f.t + d, big)
        if k < 3:
            put(
                f.t + d + 0.004,
                ip('10.20.0.1', f.c, 63) / ICMP(type=3, code=4, nexthopmtu=1400) / Raw(bytes(big[IP])[:28]),
            )
# 7. expired certificate
bad = cert('supplier.example.net', -368, -3)
for k in range(4):
    f = Tcp(34 + k * 78, APP, '203.0.113.77', 443, 0.018).open()
    f.send(0, hello('supplier.example.net'))
    f.t += 0.02
    f.send(1, shello() + bad)
    f.t += 0.001
    f.ackit(0)
    f.send(0, b'\x15\x03\x03\0\2\2\x2d')
    f.t += 0.0005
    f.close()
# 8. clock skew: Kerberos refuses
for t in (62, 63.5, 197, 198):
    krb(t, '192.168.10.64', '10.20.0.10', 37)
# 9. voice with loss in one direction
sip(110, '192.168.10.62', '10.20.0.45', [(0.02, '100 Trying'), (0.2, '180 Ringing'), (1.6, '200 OK')], '2077')
rtp(111.7, '192.168.10.62', '10.20.0.45', 400, 16400, 18200)
rtp(111.7, '10.20.0.45', '192.168.10.62', 400, 18200, 16400, 0.07, 88)
# 10. IP conflict
for t in (27, 99, 170, 245, 310):
    arpq(t, '192.168.10.1', '192.168.10.77', am='02:aa:00:00:00:01')
    put(
        t + 0.0014,
        Ether(src='02:5e:10:00:77:02', dst='02:aa:00:00:00:01')
        / ARP(op=2, hwsrc='02:5e:10:00:77:02', psrc='192.168.10.77', pdst='192.168.10.1'),
    )
# 11. rejected mail
for t in (45, 187):
    smtp(t, APP, '10.20.0.25', b'unknown@example.com', b'550 5.1.1 User unknown\r\n', False)
# what a sensor beside it would have said, for the logs of the security timeline. Same rule: only invented names, only documentation addresses
AL = []


def alert(f, cat, sev, sig, t=None):
    AL.append(
        {
            'timestamp': datetime.datetime.fromtimestamp(
                T0 + 9000 + (f.t if t is None else t), datetime.timezone.utc
            ).strftime('%Y-%m-%dT%H:%M:%S.%f+0000'),
            'event_type': 'alert',
            'src_ip': f.c,
            'src_port': f.cp,
            'dest_ip': f.d,
            'dest_port': f.p,
            'proto': 'TCP',
            'alert': {
                'action': 'allowed',
                'signature_id': 9000001 + len(AL),
                'signature': 'EXAMPLE ' + sig,
                'category': cat,
                'severity': sev,
            },
        }
    )


# the intrusion. 00:30 the site of the company is probed from outside
for k, u in enumerate(
    [
        "/item?id=1'%20UNION%20SELECT%20name,pass%20FROM%20users--",
        '/view?file=../../../../etc/passwd',
        '/search?q=%3Cscript%3Ealert(1)%3C/script%3E',
        '/item?id=1%20OR%201=1--',
        '/admin/../../../../etc/shadow',
    ]
):
    f = http(
        30 + k * 2.3, '198.51.100.66', WWW, 'www.example.com', 'GET', u, 403, b'<html>Forbidden</html>', 0.01, 0.09
    )
    if k < 2:
        alert(f, 'Web Application Attack', 1, ('SQL injection in the address', 'Path traversal in the address')[k])
# 00:58 download. The "executable" is plain text
dns(58, V, N1, 'files.invoice-portal.synthetic', '203.0.113.50', rt=0.04)
f = http(
    58.1,
    V,
    '203.0.113.50',
    'files.invoice-portal.synthetic',
    'GET',
    '/2026/invoice-viewer.exe',
    200,
    b'MZ\x90\0\3\0\0\0This program cannot be run in DOS mode. TRAINING SAMPLE, NOT EXECUTABLE. ' + b'sample ' * 4000,
    0.05,
    0.03,
    rh='Content-Disposition: attachment\r\n',
)
alert(f, 'Potentially Bad Traffic', 2, 'Program downloaded without encryption')
# 01:08 the control server, every 20 s, from a program that does not open TLS as the browsers do
plain = lib.hello
lib.hello = hello = lambda n: plain(n).replace(b'\x13\1\xc0\x2f', b'\xc0\x2f\xc0\x30', 1)
dns(67.8, V, N1, 'sync.status-cdn.synthetic', C2, rt=0.04)
cc = cert('sync.status-cdn.synthetic', -2, 88)
for k in range(14):
    f = tls(
        68 + k * 20 + random.uniform(-0.4, 0.4),
        V,
        C2,
        'sync.status-cdn.synthetic',
        0.04,
        0.01,
        1,
        (90, 120),
        (110, 130),
        ct=cc,
    )
    if not k:
        alert(f, 'A Network Trojan was detected', 1, 'Contact with a known control server')
# 01:18 made up names
for k in range(30):
    dns(
        78 + k * 0.45,
        V,
        N1,
        ''.join(random.choice('bcdfghjklmnpqrstvwxz0123456789') for _ in range(random.randint(11, 15))) + '.example',
        rc=3,
    )
# 02:00 looks for victims
t = 120
LIVE = [10, 15, 21, 22, 25, 30, 33, 50]
for h in range(1, 41):
    for p in (445, 3389):
        d = '10.20.0.%d' % h
        f = Tcp(t, V, d, p, 0.002)
        if h in LIVE and p == 445:
            f.open()
            f.raw(0, 'RA')
        elif h in LIVE:
            f.raw(0, 'S')
            f.q[0] += 1
            f.t += 0.002
            f.q[1] = 0
            f.raw(1, 'RA')
        else:
            f.raw(0, 'S')
        t += random.uniform(0.05, 0.2)
# 02:40 RDP password guessing, and in
for k in range(22):
    rdp(160 + k * 1.7, V, '10.20.0.15', True)
rdp(200, V, '10.20.0.15')
f.c, f.d, f.p = V, '10.20.0.15', 3389
f.cp = [
    struct.unpack('>H', b[34:36])[0] for t, b, _ in OUT if 200 <= t < 200.01 and b[36:38] == struct.pack('>H', 3389)
][0]
alert(f, 'Attempted Administrator Privilege Gain', 2, 'Many remote desktop logins in a row', 200)
# 03:35 from host to host over SMB, with NTLM and ADMIN$
for k, h in enumerate((15, 21, 22, 25, 30, 50)):
    f = Tcp(215 + k * 7, V, '10.20.0.%d' % h, 445, 0.002).open()
    smbopen(f, '\\\\10.20.0.%d\\%s' % (h, 'ADMIN$' if k < 4 else 'finance'), True)
    [
        say(f, smb2(9, 0, 0, n=1200), smb2(9, n=1200)) if k < 4 else say(f, smb2(8, 0, 0, n=60000), smb2(8, n=60000))
        for _ in range(3 if k < 4 else 5)
    ]
    f.close()
# 04:25 a tunnel inside DNS
for k in range(40):
    dns(
        265 + k * 0.7,
        V,
        N1,
        ''.join(random.choice('abcdefghijklmnopqrstuvwxyz234567') for _ in range(44)) + '.t.status-cdn.synthetic',
        '203.0.113.1',
        rt=0.05,
    )
# 05:00 12 MB leave
dns(299.9, V, N1, 'upload.status-cdn.synthetic', '203.0.113.120', rt=0.04)
f = Tcp(300, V, '203.0.113.120', 443, 0.03).open()
f.send(0, hello('upload.status-cdn.synthetic'))
f.t += 0.03
f.send(1, shello() + cert('upload.status-cdn.synthetic', -2, 88))
f.t += 0.001
f.ackit(0)
for k in range(200):
    f.send(0, pad(61000))
    f.t += 0.03
    f.ackit(1)
    f.t += random.uniform(0.05, 0.2)
f.close()
alert(f, 'Potential Corporate Privacy Violation', 1, 'Large upload to an address never seen before')
open('example-alerts.json', 'w').write(''.join(json.dumps(a) + '\n' for a in AL))
route()
dress(CL[:-1] + [V, '10.20.0.10', '10.20.0.15', '10.20.0.21', '10.20.0.22', '10.20.0.50'], [N1, N2, WWW])
print('company', save('company-incident.pcap', T0 + 9000, 1514))
