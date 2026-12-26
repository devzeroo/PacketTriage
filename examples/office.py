"""A bad day at the office: a healthy network with 14 faults of different kinds."""

from lib import *

random.seed(21)
N1, N2, APP = '192.168.10.2', '192.168.10.3', '10.20.1.40'
END = 118
CL = ['192.168.10.%d' % x for x in (21, 22, 23, 24, 31, 33, 35, 57, 62, 64)]
WEB = [
    ('intranet.example.local', '10.20.0.71', 0.002),
    ('mail.example.com', '198.51.100.25', 0.012),
    ('docs.example.com', '198.51.100.20', 0.016),
    ('cdn.example.net', '198.51.100.80', 0.009),
    ('login.example.org', '203.0.113.40', 0.022),
]
CT = {h: cert(h, -200, 165) for h, _, _ in WEB}
t = 0.3
while t < END - 3:
    c = random.choice(CL)
    h, s, r = random.choice(WEB)
    if random.random() < 0.55:
        dns(t, c, N1, h, s)
    tls(t + 0.01, c, s, h, r, random.uniform(0.01, 0.06), random.randint(1, 3), (400, 9000), ct=CT[h])
    t += random.expovariate(1 / 1.1)
# healthy infrastructure
SW = '02:bb:00:00:00:01'
[stp(k * 2 + 0.1, SW, SW) for k in range(59)]
[lldp(5 + k * 30, SW, b'sw-floor2', b'Gi1/0/24') for k in range(4)]
for k, c in enumerate((21, 33, 57)):
    dhcp(1.5 + k * 31, '192.168.10.%d' % c, N1)
[ntp(3 + k * 32, APP, '192.168.10.1', T0=T0) for k in range(4)]
[snmp(2 + k * 15, '10.20.1.90', '192.168.10.%d' % x) for k in range(8) for x in (1, 5)]
for k in range(12):
    ldap(1.2 + k * 9, random.choice(CL), '10.20.0.10')
    krb(1 + k * 9, random.choice(CL[:6]), '10.20.0.10')
for k in range(9):
    mysql(4 + k * 12, '10.20.1.41', '10.20.0.33')
    smtp(6 + k * 12.7, APP, '10.20.0.25', b'team%d@example.com' % k)
for k in range(14):
    http(
        2.4 + k * 8,
        '10.20.1.41',
        APP,
        'api.example.local',
        'GET',
        '/v1/orders?page=%d' % (k + 1),
        200,
        b'{"orders":[{"id":4412,"total":"129.90"},{"id":4413,"total":"87.00"}]}',
        n=random.randint(100, 3000),
    )
rdp(12, '192.168.10.31', '10.20.0.15')
ping(20, '192.168.10.31', '10.20.0.1', 20)
f = Tcp(9, '192.168.10.31', '10.20.0.30', 22, 0.003).open()
say(f, b'SSH-2.0-OpenSSH_9.6\r\n', b'SSH-2.0-OpenSSH_9.6\r\n')
[f.req(pad(64), pad(120), 0.003) or setattr(f, 't', f.t + random.uniform(0.2, 0.9)) for _ in range(10)]
f.close()
# 1. database behind a firewall that drops (SSH to the same host works)
for t in (4, 15, 31, 46, 63, 80, 97):
    f = Tcp(t, APP, '10.20.0.30', 5432)
    [f.raw(0, 'S', t=t + d) for d in (0, 1.02, 3.05, 7.1)]
# 2. service down
for t in (6, 11, 19, 28, 39, 52, 66, 81, 99):
    f = Tcp(t, random.choice(CL[:3]), '10.20.0.26', 8080)
    f.raw(0, 'S')
    f.q[0] += 1
    f.t += 0.0021
    f.q[1] = 0
    f.raw(1, 'RA')
# 3. file server with packet loss
for t0 in (18, 71):
    f = Tcp(t0, '192.168.10.33', '10.20.0.50', 445, 0.006).open()
    smbopen(f, r'\\files01\projects')
    i = 0
    while i < 200:
        lost = random.random() < 0.06
        seq = f.q[1]
        if lost and i < 190:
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
        f.t += random.uniform(0.001, 0.05)
    f.close()
# 4. slow report and HTTP 504
for t, th, code in ((8, 3.8, 200), (25, 4.6, 200), (41, 6.2, 504), (60, 5.1, 200), (84, 6.3, 504)):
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
# 5. silent secondary DNS and names that do not exist
for t in (3, 17, 33, 49, 68, 90):
    dns(t, random.choice(CL), N2, random.choice(WEB)[0], drop=True)
for t in (5, 24, 52, 86):
    dns(t, random.choice(CL), N1, random.choice(['old-server.example.local', 'printer7.example.local']), rc=3)
# 6. tunnel MTU
for t in (36, 75):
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
for k in range(5):
    f = Tcp(14 + k * 21, APP, '203.0.113.77', 443, 0.018).open()
    f.send(0, hello('supplier.example.net'))
    f.t += 0.02
    f.send(1, shello() + bad)
    f.t += 0.001
    f.ackit(0)
    f.send(0, b'\x15\x03\x03\0\2\2\x2d')
    f.t += 0.0005
    f.close()
# 8. clock skew: Kerberos refuses
for t in (22, 23.5, 57, 58):
    krb(t, '192.168.10.64', '10.20.0.10', 37)
# 9. ticket database out of connections
for t in (44, 47, 50, 53, 56):
    mysql(t, '10.20.1.41', '10.20.0.33', (1040, '#08004Too many connections'))
# 10. remote site over satellite: everything is slow
for k in range(9):
    tls(
        7 + k * 12,
        CL[k],
        '10.40.0.20',
        'remote-site.example.local',
        0.62,
        0.05,
        1,
        (400, 2500),
        ct=cert('remote-site.example.local', -90, 275),
    )
# 11. voice with loss in one direction
sip(30, '192.168.10.62', '10.20.0.45', [(0.02, '100 Trying'), (0.2, '180 Ringing'), (1.6, '200 OK')], '2077')
rtp(31.7, '192.168.10.62', '10.20.0.45', 500, 16400, 18200)
rtp(31.7, '10.20.0.45', '192.168.10.62', 500, 18200, 16400, 0.07, 88)
# 12. IP conflict
for t in (7, 29, 48, 70, 95):
    arpq(t, '192.168.10.1', '192.168.10.77', am='02:aa:00:00:00:01')
    put(
        t + 0.0014,
        Ether(src='02:5e:10:00:77:02', dst='02:aa:00:00:00:01')
        / ARP(op=2, hwsrc='02:5e:10:00:77:02', psrc='192.168.10.77', pdst='192.168.10.1'),
    )
[arpq(2 + k * 9.3, '192.168.10.1', c, am='02:aa:00:00:00:01') for k, c in enumerate(CL)]
# 13. backup server that cannot keep up
f = Tcp(61, '192.168.10.50', '10.20.0.70', 9000, 0.003).open()
for i in range(120):
    f.send(0, pad(1448))
    f.t += 0.0008
    if i % 2:
        f.ackit(1)
    if i in (40, 81):
        f.raw(1, 'A', win=0)
        f.t += 1.4
        f.raw(1, 'A', win=1024)
    f.t += 0.004
f.close()
# 14. rejected mail
for t in (35, 77):
    smtp(t, APP, '10.20.0.25', b'unknown@example.com', b'550 5.1.1 User unknown\r\n', False)
route()
dress(CL[:-1] + ['10.20.0.10', '10.20.0.50', '10.20.0.15'], [N1, N2])
print('office', save('office-incident.pcap', T0, 65535))
