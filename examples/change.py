"""Change window: firewall replaced and ERP migrated. Same usage script before and after."""

from lib import *


def lib(dep):
    random.seed(11)
    gen.IDS.clear()
    APP, CLI = '10.20.1.40', ['192.168.10.%d' % x for x in (21, 22, 23, 31, 35)]
    DC, DB, MQ, SMB, REDIS, MAIL = '10.20.0.10', '10.20.0.30', '10.20.0.35', '10.20.0.50', '10.20.0.26', '10.20.0.25'
    ERP = '10.20.0.61' if dep else '10.20.0.60'
    ce = cert('erp.example.local', -1, 364) if dep else cert('erp.example.local', -340, 25 + 30)
    cp = cert('api.partner.example', -100, 265)
    T = T0 + 21600 if dep else T0
    t = 0.5
    while t < 76:
        c = random.choice(CLI)
        dns(t, c, DC, 'erp.example.local', ERP)
        tls(t + 0.01, c, ERP, 'erp.example.local', 0.004, 0.47 if dep else 0.06, 2, ct=ce, sttl=58)
        t += random.uniform(1.5, 3)
    for k in range(12):
        t = 1 + k * 6
        if dep:
            f = Tcp(t, APP, DB, 5432)
            [f.raw(0, 'S', t=t + d) for d in (0, 1.02, 3.05)]
        else:
            pg(t, APP, DB, random.sample(SQL, 3))
    f = Tcp(5, '192.168.10.31', DB, 22, 0.003).open()
    say(f, b'SSH-2.0-OpenSSH_9.6\r\n', b'SSH-2.0-OpenSSH_9.6\r\n')
    [f.req(pad(64), pad(120), 0.003) or setattr(f, 't', f.t + random.uniform(0.2, 1)) for _ in range(9)]
    f.close()
    for k in range(9):
        t = 2 + k * 7.9
        f = Tcp(t, APP, MQ, 5672, 0.0015)
        if dep:
            f.raw(0, 'S')
            f.q[0] += 1
            f.t += 0.0016
            f.raw(1, 'RA', seq=0)
        else:
            f.open()
            say(f, b'AMQP\0\0\x09\1', b'\1\0\0\0\0\x18\0\x0a\0\x0a\0\x09\0\0\0\0\0\0\0\5PLAIN\0\0'[:31] + b'\xce')
            f.req(b'\1\0\1' + b'\0\0\0\xc0' + BLK * 2, b'\1\0\1\0\0\0\x0c' + b'\0' * 12 + b'\xce', 0.004)
            f.close()
        # internal API: the network works, the application returns 500 because it lost its database
        http(
            3.1 + k * 7.7,
            random.choice(CLI[:3]),
            APP,
            'api.example.local',
            'GET',
            '/v1/orders/44%02d' % k,
            500 if dep else 200,
            b'{"error":"database unavailable"}' if dep else b'{"id":4412,"total":"129.90"}',
            2.9 if dep else 0.02,
        )
        if not dep:
            f = Tcp(1.4 + k * 7, APP, REDIS, 6379, 0.001).open()
            say(f, b'*2\r\n$3\r\nGET\r\n$12\r\nsession:4412\r\n', b'$2\r\nok\r\n', 0.001)
            f.close()
        tls(
            4 + k * 7.5 + random.uniform(-2, 2),
            APP,
            '203.0.113.40',
            'api.partner.example',
            0.071 if dep else 0.018,
            0.05,
            1,
            ct=cp,
            sttl=52 if dep else 55,
            opt=[('MSS', 1360), ('SAckOK', b''), ('NOP', None), ('WScale', 7)] if dep else OPT,
        )
        smtp(5.2 + k * 7.4, APP, MAIL, b'team%d@example.com' % k)
        if dep:
            f = Tcp(2.2 + k * 7, '10.20.1.90', ERP, 10050, 0.001).open()
            say(f, b'ZBXD\1\x0a\0\0\0\0\0\0\0agent.ping', b'ZBXD\1\1\0\0\0\0\0\0\0001')
            f.close()
    for k in range(14):
        ldap(1.2 + k * 5, random.choice(CLI), DC)
    for k in range(5):
        f = Tcp(4 + k * 13, CLI[k], SMB, 445, 0.003).open()
        smbopen(f, r'\\files01\projects')
        [say(f, smb2(8, 0, 0, n=9000), smb2(8, n=9000)) for _ in range(3)]
        f.close()
    for k in range(4):
        f = Tcp(8 + k * 17, CLI[k], '10.20.0.90', 9100, 0.002).open()
        [
            f.send(0, b'%!PS-Adobe-3.0\n' + b'% page data ' * 110) or setattr(f, 't', f.t + 0.002) or f.ackit(1)
            for _ in range(6)
        ]
        f.close()
    for t in (6, 36, 66):
        ntp(t, APP, DC, T0=T)
    gm = '02:aa:00:00:00:99' if dep else '02:aa:00:00:00:01'
    for k, c in enumerate(CLI):
        arpq(0.2 + k * 13, c, '192.168.10.1', m=gm)
    route(gm=gm)
    return T


for d, n in ((False, 'before'), (True, 'after')):
    T = lib(d)
    print(n, save(f'{n}-change.pcap', T, 65535))
