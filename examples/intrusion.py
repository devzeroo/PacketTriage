"""DFIR exercise: one compromised workstation, from download to exfiltration. All synthetic; the "executable" is plain text."""

from lib import *

random.seed(33)
V = '192.168.10.57'
DNS_ = '192.168.10.2'
C2 = '203.0.113.99'
CL = ['192.168.10.%d' % x for x in (21, 22, 23, 31, 35)]
END = 420
WEB = [
    ('intranet.example.local', '10.20.0.71', 0.002),
    ('mail.example.com', '198.51.100.25', 0.012),
    ('docs.example.com', '198.51.100.20', 0.016),
]
CT = {h: cert(h, -200, 165) for h, _, _ in WEB}
t = 1
while t < END - 4:
    c = random.choice(CL + [V])
    h, s, r = random.choice(WEB)
    dns(t, c, DNS_, h, s)
    tls(t + 0.01, c, s, h, r, 0.03, random.randint(1, 2), ct=CT[h])
    t += random.expovariate(1 / 6)
[ldap(5 + k * 40, random.choice(CL), '10.20.0.10') for k in range(10)]
[ntp(9 + k * 100, V, DNS_, T0=T0 + 50000) for k in range(4)]
[arpq(2 + k * 30, '192.168.10.1', c, am='02:aa:00:00:00:01') for k, c in enumerate(CL + [V])]
# 00:12 download
dns(12, V, DNS_, 'files.invoice-portal.example', '203.0.113.50')
http(
    12.1,
    V,
    '203.0.113.50',
    'files.invoice-portal.example',
    'GET',
    '/2026/invoice-viewer.exe',
    200,
    b'MZ\x90\0\3\0\0\0This program cannot be run in DOS mode. TRAINING SAMPLE, NOT EXECUTABLE. ' + b'sample ' * 4000,
    0.05,
    0.03,
    rh='Content-Disposition: attachment\r\n',
)
# 00:25 beacon every 20 s
dns(24.8, V, DNS_, 'sync.status-cdn.example', C2)
cc = cert('sync.status-cdn.example', -2, 88)
for k in range(19):
    tls(
        25 + k * 20 + random.uniform(-0.4, 0.4),
        V,
        C2,
        'sync.status-cdn.example',
        0.04,
        0.01,
        1,
        (90, 120),
        (110, 130),
        ct=cc,
    )
# 00:50 random domains (DGA)
for k in range(36):
    dns(
        50 + k * 0.45,
        V,
        DNS_,
        ''.join(random.choice('bcdfghjklmnpqrstvwxz0123456789') for _ in range(random.randint(11, 15)))
        + random.choice(['.com', '.net', '.info']),
        rc=3,
    )
# 01:30 internal scan
t = 90
LIVE = [10, 15, 21, 22, 25, 30, 33, 50]
for h in range(1, 61):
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
# 02:20 RDP password guessing
for k in range(26):
    rdp(140 + k * 1.7, V, '10.20.0.15', True)
rdp(188, V, '10.20.0.15')
# 03:30 lateral movement over SMB with NTLM and ADMIN$
for k, h in enumerate((15, 21, 22, 25, 30, 50)):
    f = Tcp(212 + k * 7, V, '10.20.0.%d' % h, 445, 0.002).open()
    smbopen(f, '\\\\10.20.0.%d\\%s' % (h, 'ADMIN$' if k < 4 else 'finance'), True)
    [
        say(f, smb2(9, 0, 0, n=1200), smb2(9, n=1200)) if k < 4 else say(f, smb2(8, 0, 0, n=60000), smb2(8, n=60000))
        for _ in range(3 if k < 4 else 5)
    ]
    f.close()
# 05:00 DNS tunnel
for k in range(45):
    dns(
        300 + k * 0.9,
        V,
        DNS_,
        ''.join(random.choice('abcdefghijklmnopqrstuvwxyz234567') for _ in range(44)) + '.t.status-cdn.example',
        '203.0.113.1',
        rt=0.05,
    )
# 05:45 14 MB leave the network
dns(344.9, V, DNS_, 'upload.status-cdn.example', '203.0.113.120')
f = Tcp(345, V, '203.0.113.120', 443, 0.03).open()
f.send(0, hello('upload.status-cdn.example'))
f.t += 0.03
f.send(1, shello() + cert('upload.status-cdn.example', -2, 88))
f.t += 0.001
f.ackit(0)
for k in range(230):
    f.send(0, pad(61000))
    f.t += 0.03
    f.ackit(1)
    f.t += random.uniform(0.05, 0.25)
f.close()
route()
dress(CL + [V, '10.20.0.10', '10.20.0.15', '10.20.0.21', '10.20.0.22', '10.20.0.30', '10.20.0.50'], [DNS_])
print('intrusion', save('intrusion-exercise.pcap', T0 + 50000, 1514))
