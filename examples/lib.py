"""Shared parts of the example captures: readable, compressible payloads, whole packets, only private and RFC 5737 addresses."""

from gen import *
import gen, datetime

BLK = bytes(random.Random(5).getrandbits(8) for _ in range(96))


def pad(n):
    return b'\x17\x03\x03' + struct.pack('>H', max(0, n - 5)) + (BLK * (n // 96 + 1))[: n - 5] if n > 5 else b'\0' * n


gen.pad = pad
T0 = 1797940800
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

KEY = ec.derive_private_key(12345, ec.SECP256R1())
C_ = {}


def cert(cn, a, b, iss='Example Issuing CA'):
    if (cn, b) in C_:
        return C_[(cn, b)]
    n = lambda x: x509.Name(
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Example Corp'), x509.NameAttribute(NameOID.COMMON_NAME, x)]
    )
    D = lambda d: datetime.datetime.fromtimestamp(T0, datetime.timezone.utc) + datetime.timedelta(days=d)
    r = (
        x509.CertificateBuilder()
        .subject_name(n(cn))
        .issuer_name(n(iss))
        .public_key(KEY.public_key())
        .serial_number(1000 + len(C_))
        .not_valid_before(D(a))
        .not_valid_after(D(b))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
        .sign(KEY, hashes.SHA256())
    )
    from cryptography.hazmat.primitives.serialization import Encoding

    d = r.public_bytes(Encoding.DER)
    L = lambda n: struct.pack('>I', n)[1:]
    m = L(len(d)) + d
    m = b'\x0b' + L(len(m) + 3) + L(len(m)) + m
    C_[(cn, b)] = b'\x16\x03\x03' + struct.pack('>H', len(m)) + m
    return C_[(cn, b)]


def tls(t, c, s, sni, rtt=0.004, think=0.02, k=2, size=(600, 6000), up=(200, 600), ct=None, port=443, ver=0x0303, **kw):
    f = Tcp(t, c, s, port, rtt, **kw).open()
    f.send(0, hello(sni))
    f.t += rtt + 0.001
    f.send(1, shello(ver) + (ct or b''))
    f.t += 0.0004
    f.ackit(0)
    f.t += 0.002
    for _ in range(k):
        f.req(pad(random.randint(*up)), random.randint(*size), think * random.uniform(0.7, 1.5))
        f.t += random.uniform(0.03, 0.4)
    f.close()
    return f


def say(f, a, b, think=0.004):  # question and answer in clear text
    f.send(0, a)
    f.t += f.r + think
    for i in range(0, max(1, len(b)), 1448):
        f.send(1, b[i : i + 1448])
        f.t += 0.0003
    f.ackit(0)
    f.t += 0.002


def http(t, c, s, host, me, path, st, body=b'{"ok":true}', think=0.03, rtt=0.003, port=80, hd='', rh='', n=0):
    f = Tcp(t, c, s, port, rtt).open()
    R = {
        200: 'OK',
        201: 'Created',
        302: 'Found',
        401: 'Unauthorized',
        403: 'Forbidden',
        404: 'Not Found',
        500: 'Internal Server Error',
        502: 'Bad Gateway',
        503: 'Service Unavailable',
        504: 'Gateway Time-out',
    }[st]
    body = body + b'x' * n
    say(
        f,
        f'{me} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: ExampleClient/2.4\r\nAccept: */*\r\n{hd}\r\n'.encode(),
        f'HTTP/1.1 {st} {R}\r\nServer: nginx\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n{rh}\r\n'.encode()
        + body,
        think,
    )
    f.t += 0.01
    f.close()
    return f


pgm = lambda ty, b: ty + struct.pack('>I', len(b) + 4) + b


def pg(t, c, s, q, rtt=0.0015, think=0.006, db='erp'):
    f = Tcp(t, c, s, 5432, rtt).open()
    b = b'\0\3\0\0user\0app_erp\0database\0' + db.encode() + b'\0\0'
    say(
        f,
        struct.pack('>I', len(b) + 4) + b,
        pgm(b'R', b'\0\0\0\0') + pgm(b'S', b'server_version\x0016.4\0') + pgm(b'Z', b'I'),
    )
    for x in q:
        say(
            f,
            pgm(b'Q', x.encode() + b'\0'),
            pgm(b'T', b'\0\1id\0' + b'\0' * 18)
            + pgm(b'D', b'\0\1\0\0\0\x20' + b'row-data ' * 3 + b'     ') * random.randint(3, 40)
            + pgm(b'C', b'SELECT 40\0')
            + pgm(b'Z', b'I'),
            think * random.uniform(0.6, 2),
        )
        f.t += random.uniform(0.01, 0.2)
    f.send(0, pgm(b'X', b''))
    f.t += 0.001
    f.close()


SQL = [
    "SELECT id, total FROM orders WHERE status = 'open' LIMIT 40",
    'SELECT name FROM customers WHERE id = 4412',
    'SELECT sku, qty FROM stock WHERE warehouse = 3',
    'UPDATE sessions SET seen = now() WHERE id = 981',
]


def mysql(t, c, s, err=None, rtt=0.0015, q=('SELECT * FROM tickets WHERE queue = 7',)):
    f = Tcp(t, c, s, 3306, rtt).open()
    P = lambda n, b: struct.pack('<I', len(b))[:3] + bytes([n]) + b
    f.t += 0.001
    if err:
        f.send(1, P(0, b'\xff' + struct.pack('<H', err[0]) + err[1].encode()))
        f.t += 0.001
        f.ackit(0)
        f.t += 0.001
        f.close()
        return
    f.send(
        1,
        P(
            0,
            b'\x0a8.4.3\0\x2a\0\0\0abcdefgh\0\xff\xf7\xff\2\0\xff\xdf\x15'
            + b'\0' * 10
            + b'ijklmnopqrst\0caching_sha2_password\0',
        ),
    )
    f.t += 0.001
    f.ackit(0)
    say(f, P(1, b'\x85\xa6\xff\x01\0\0\0\1\xff' + b'\0' * 23 + b'helpdesk\0\x20' + b'*' * 32), P(2, b'\0\0\0\2\0\0\0'))
    for x in q:
        say(
            f,
            P(0, b'\3' + x.encode()),
            P(1, b'\2') + P(2, b'\3def\4desk' + b'\0' * 30) + P(3, b'\x08row data') * 20,
            0.004,
        )
    f.close()


FID = bytes(range(16))


def body2(cmd, resp, n=0):  # valid SMB2 body per command
    P = struct.pack
    if resp:
        return {
            0: P('<HHHH', 65, 1, 0x302, 0)
            + b'\x11' * 16
            + P('<IIIIQQHHI', 7, 1 << 20, 1 << 20, 1 << 20, 0, 0, 128, 0, 0),
            1: P('<HHHH', 9, 0, 72, 0),
            3: P('<HBBIII', 16, 1, 0, 0, 0, 0x1F01FF),
            8: P('<HBBIII', 17, 80, 0, n, 0, 0) + BLK * (n // 96) + b'\0' * (n % 96),
            9: P('<HHIIHH', 17, 0, n, 0, 0, 0),
        }.get(cmd, b'\x09\0\0\0\0\0\0\0')
    return {
        0: P('<HHHHI', 36, 2, 1, 0, 7) + b'\x22' * 16 + b'\0' * 8 + P('<HH', 0x210, 0x302),
        1: P('<HBBIIHHQ', 25, 0, 1, 1, 0, 88, 0, 0),
        8: P('<HBBIQ', 49, 80, 0, n, 0) + FID + P('<IIIHHB', 0, 0, 0, 0, 0, 0),
        9: P('<HHIQ', 49, 112, n, 0) + FID + P('<IIHHI', 0, 0, 0, 0, 0) + BLK * (n // 96) + b'\0' * (n % 96),
    }.get(cmd, b'\x04\0\0\0')


def smb2(cmd, st=0, resp=1, body=None, n=0):
    b = (
        b'\xfeSMB@\0\1\0'
        + struct.pack('<IHHIIQIIQ', st, cmd, 1, resp, 0, cmd + 1, 0xFEFF, 1, 7)
        + b'\0' * 16
        + (body if body is not None else body2(cmd, resp, n))
    )
    return b'\0' + struct.pack('>I', len(b))[1:] + b


def ntlm(k):
    return (
        struct.pack('<HBBIIHHQ', 25, 0, 1, 1, 0, 88, 32, 0)
        + b'NTLMSSP\0'
        + struct.pack('<II', 1, 0xE2088297)
        + b'\0' * 16
    )


def tree(p):
    p = p.encode('utf-16le')
    return b'\x09\0\0\0' + struct.pack('<HH', 72, len(p)) + p


def smbopen(f, path, nt=False):
    say(f, smb2(0, 0, 0), smb2(0))
    say(f, smb2(1, 0, 0, ntlm(1) if nt else None), smb2(1))
    say(f, smb2(3, 0, 0, tree(path)), smb2(3))


def ber(t, *b):
    b = b''.join(b)
    return bytes([t]) + (bytes([len(b)]) if len(b) < 128 else b'\x81' + bytes([len(b)])) + b


def ldap(t, c, s, rtt=0.002, ok=True, who=b'cn=svc-erp,dc=example,dc=local'):
    f = Tcp(t, c, s, 389, rtt).open()
    I = lambda n: ber(2, bytes([n]))
    done = lambda m, op, rc=0: ber(0x30, I(m), ber(op, ber(10, bytes([rc])), ber(4), ber(4)))
    say(
        f, ber(0x30, I(1), ber(0x60, I(3), ber(4, who), ber(0xA3, ber(4, b'EXTERNAL')))), done(1, 0x61, 0 if ok else 49)
    )
    say(
        f,
        ber(
            0x30,
            I(2),
            ber(
                0x63,
                ber(4, b'ou=people,dc=example,dc=local'),
                ber(10, b'\2'),
                ber(10, b'\0'),
                I(0),
                I(0),
                ber(1, b'\0'),
                ber(0x87, b'objectClass'),
                ber(0x30),
            ),
        ),
        done(2, 0x65),
    )
    f.close()


def krb(t, c, s, err=None):
    sp = random.randint(50000, 60000)
    put(
        t, ip(c, s) / UDP(sport=sp, dport=88) / Raw(b'\x6a\x81\x9e\x30\x81\x9b\xa1\3\2\1\5\xa2\3\2\1\x0a' + b'\0' * 140)
    )
    put(
        t + 0.002,
        ip(s, c)
        / UDP(sport=88, dport=sp)
        / Raw(
            b'\x7e\x3a\x30\x38\xa0\3\2\1\5\xa1\3\2\1\x1e\xa4\x11\x18\x0f20261222120000Z\xa5\5\2\3\1\0\0\xa6\3\2\1'
            + bytes([err])
            + b'\0' * 10
            if err
            else b'\x6b\x81\x9e\x30\x81\x9b\xa0\3\2\1\5\xa1\3\2\1\x0b' + b'\0' * 140
        ),
    )


def dhcp(t, c, s, new=False):
    x = random.randrange(2**32)
    hw = bytes.fromhex(mac(c).replace(':', ''))

    def m(tt, ty, srv):
        put(
            tt,
            (
                Ether(src=mac(s), dst=mac(c)) / IP(src=s, dst=c) / UDP(sport=67, dport=68)
                if srv
                else Ether(src=mac(c), dst='ff:ff:ff:ff:ff:ff')
                / IP(src='0.0.0.0', dst='255.255.255.255')
                / UDP(sport=68, dport=67)
            )
            / BOOTP(op=2 if srv else 1, xid=x, chaddr=hw, yiaddr=c if srv else '0.0.0.0')
            / DHCP(
                options=[('message-type', ty)]
                + (
                    [
                        ('server_id', s),
                        ('lease_time', 86400),
                        ('router', '192.168.10.1'),
                        ('name_server', '192.168.10.2'),
                    ]
                    if srv
                    else [('hostname', 'ws-' + c.split('.')[-1]), ('vendor_class_id', 'MSFT 5.0')]
                )
                + ['end']
            ),
        )

    m(t, 'discover', 0)
    m(t + 0.03, 'offer', 1)
    m(t + 0.04, 'request', 0)
    m(t + 0.06, 'ack', 1)


def arpq(t, a, b, m=None, am=None):
    put(t, Ether(src=am or mac(a), dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=am or mac(a), psrc=a, pdst=b))
    put(
        t + 0.0005,
        Ether(src=m or mac(b), dst=am or mac(a)) / ARP(op=2, hwsrc=m or mac(b), psrc=b, hwdst=am or mac(a), pdst=a),
    )


def lldp(t, m, name, port):
    T = lambda k, v: struct.pack('>H', k << 9 | len(v)) + v
    b = (
        T(1, b'\4' + bytes.fromhex(m.replace(':', '')))
        + T(2, b'\5' + port)
        + T(3, b'\0\x78')
        + T(5, name)
        + T(6, b'Example Switch OS 9.2')
        + T(0, b'')
    )
    put(t, Ether(src=m, dst='01:80:c2:00:00:0e', type=0x88CC) / Raw(b))


def stp(t, m, root, tc=0):
    r = bytes.fromhex(root.replace(':', ''))
    b = (
        b'\x42\x42\3\0\0\2\2'
        + bytes([0x3C | tc])
        + b'\x80\1'
        + r
        + b'\0\0\0\4\x80\1'
        + bytes.fromhex(m.replace(':', ''))
        + b'\x80\2\0\0\x14\0\2\0\x0f\0\0'
    )
    put(t, Dot3(src=m, dst='01:80:c2:00:00:00', len=len(b)) / Raw(b))


def snmp(t, c, s, comm=b'n3tm0n'):
    sp = random.randint(40000, 60000)
    q = b'\2\1\1\4' + bytes([len(comm)]) + comm
    v = lambda k, x: b'\x30' + bytes([len(q) + len(x) + 2]) + q + k + bytes([len(x)]) + x
    o = b'\2\1\1\2\1\0\2\1\0\x30\x0e\x30\x0c\6\x08\x2b\6\1\2\1\1\3\0'
    put(t, ip(c, s) / UDP(sport=sp, dport=161) / Raw(v(b'\xa0', o + b'\5\0')))
    put(
        t + 0.002,
        ip(s, c) / UDP(sport=161, dport=sp) / Raw(v(b'\xa2', o[:-12] + b'\x30\x0c\6\x08\x2b\6\1\2\1\1\3\0\5\0')),
    )


def ping(t, c, s, n, rtt=0.003, every=1, sz=48):
    for k in range(n):
        put(t + k * every, ip(c, s) / ICMP(type=8, id=77, seq=k) / Raw(b'abcdefgh' * (sz // 8)))
        put(t + k * every + rtt, ip(s, c, 63) / ICMP(type=0, id=77, seq=k) / Raw(b'abcdefgh' * (sz // 8)))


def rtp(t, a, b, n, sp, dp, drop=0, ssrc=77):
    q = random.randrange(1000)
    for k in range(n):
        if drop and random.random() < drop:
            continue
        put(
            t + k * 0.02 + random.uniform(0, 0.002),
            ip(a, b)
            / UDP(sport=sp, dport=dp)
            / Raw(b'\x80\x08' + struct.pack('>HII', (q + k) % 65536, k * 160, ssrc) + b'\xd5' * 160),
        )


def sip(t, a, b, first, num):
    m = lambda l: (
        l
        + f'\r\nVia: SIP/2.0/UDP {a}:5060\r\nFrom: <sip:2041@{b}>\r\nTo: <sip:{num}@{b}>\r\nCall-ID: {num}-{int(t * 10)}@{a}\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n'
    ).encode()
    put(t, ip(a, b) / UDP(sport=5060, dport=5060) / Raw(m(f'INVITE sip:{num}@{b} SIP/2.0')))
    for d, l in first:
        put(t + d, ip(b, a) / UDP(sport=5060, dport=5060) / Raw(m('SIP/2.0 ' + l)))


def smtp(t, c, s, rc, code=b'250 2.1.5 Ok\r\n', ok=True):
    f = Tcp(t, c, s, 25, 0.002).open()
    f.send(1, b'220 mail.example.local ESMTP\r\n')
    f.t += 0.001
    f.ackit(0)
    say(f, b'EHLO app01.example.local\r\n', b'250-mail.example.local\r\n250 SIZE 26214400\r\n')
    say(f, b'MAIL FROM:<erp@example.local>\r\n', b'250 2.1.0 Ok\r\n')
    say(f, b'RCPT TO:<' + rc + b'>\r\n', code)
    if ok:
        say(f, b'DATA\r\n', b'354 End data with <CR><LF>.<CR><LF>\r\n')
        say(f, b'Subject: Daily report\r\n\r\nReport attached.\r\n.\r\n', b'250 2.0.0 Ok: queued as 4F1C2\r\n')
    say(f, b'QUIT\r\n', b'221 2.0.0 Bye\r\n')
    f.close()


def rdp(t, c, s, fail=False, rtt=0.002):
    f = Tcp(t, c, s, 3389, rtt).open()
    say(
        f,
        b'\3\0\0\x2b\x26\xe0\0\0\0\0\0Cookie: mstshash=admin\r\n\1\0\x08\0\3\0\0\0',
        b'\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\x1f\x08\0\2\0\0\0',
    )
    if fail:
        f.send(0, hello('')[:120] if 0 else pad(180))
        f.t += 0.004
        f.send(1, pad(900))
        f.t += 0.02
        f.raw(1, 'RA')
        return
    [
        f.req(pad(120), random.randint(200, 2500), 0.01) or setattr(f, 't', f.t + random.uniform(0.1, 1.2))
        for _ in range(9)
    ]
    f.close()
