"""Exercise for Boss Mode: from outside, HTTPS that looks fine; inside, the faults and an attack. The TLS is real (made by OpenSSL), the
people, names and addresses are not. Each run makes new keys: the capture and boss-mode-exercise.keys go together.
  python3 examples/boss.py [folder]     writes there, with the private key of the old payroll server, which opens only its sessions"""

from lib import *
import os, pathlib, ssl, sys, tempfile, json
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PrivateFormat, NoEncryption

random.seed(77)
HERE = pathlib.Path(__file__).parent
TO = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
TMP = pathlib.Path(tempfile.mkdtemp())
LOG = TMP / 'keys'
DNS_ = '10.30.0.2'
CL = ['10.30.1.%d' % x for x in (21, 22, 23, 31, 34, 42)]
BAD = '10.30.1.66'


def pair(cn, a, b, old=False):
    k = rsa.generate_private_key(65537, 2048) if old else ec.generate_private_key(ec.SECP256R1())
    n = lambda x: x509.Name(
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Example Corp'), x509.NameAttribute(NameOID.COMMON_NAME, x)]
    )
    D = lambda d: datetime.datetime.fromtimestamp(T0, datetime.timezone.utc) + datetime.timedelta(days=d)
    c = (
        x509.CertificateBuilder()
        .subject_name(n(cn))
        .issuer_name(n('Example Issuing CA'))
        .public_key(k.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(D(a))
        .not_valid_after(D(b))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
        .sign(k, hashes.SHA256())
    )
    p = TMP / (cn + '.pem')
    p.write_bytes(k.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()) + c.public_bytes(Encoding.PEM))
    return p


# name: address, certificate, TLS, ciphers, protocol
def site(cn, ip_, ver='13', ciphers=None, h2=False, a=-200, b=165):
    s = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    s.load_cert_chain(pair(cn, a, b, ver == 'rsa'))
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    v = ssl.TLSVersion.TLSv1_3 if ver == '13' else ssl.TLSVersion.TLSv1_2
    for x in (s, c):
        x.minimum_version = x.maximum_version = v
        if ciphers:
            x.set_ciphers(ciphers + ':@SECLEVEL=0')
        x.set_alpn_protocols(['h2'] if h2 else ['http/1.1'])
    return dict(n=cn, ip=ip_, s=s, c=c)


class Talk:  # one connection: real TLS over the packets of gen.py
    def __init__(o, t, cl, w, port=443, rtt=0.004, log=True):
        w['c'].keylog_filename = str(LOG if log else TMP / 'lost')
        o.f = Tcp(t, cl, w['ip'], port, rtt).open()
        o.b = [ssl.MemoryBIO() for _ in range(4)]
        b = o.b
        o.e = [w['c'].wrap_bio(b[0], b[1], server_hostname=w['n']), w['s'].wrap_bio(b[2], b[3], server_side=True)]
        done = [0, 0]
        for _ in range(8):
            for d in (0, 1):
                if not done[d]:
                    try:
                        o.e[d].do_handshake()
                        done[d] = 1
                    except ssl.SSLWantReadError:
                        pass
                o.flush(d)
            if all(done):
                break
        assert all(done)

    def flush(o, d):
        x = o.b[1 if d == 0 else 3].read()
        if x:
            for i in range(0, len(x), 1448):
                o.f.send(d, x[i : i + 1448])
                o.f.t += 0.0001
            o.b[2 if d == 0 else 0].write(x)
            o.f.t += o.f.r / 2 + 0.0005

    def say(o, a, b, think=0.02):
        for d, x in ((0, a), (1, b)):
            if d:
                o.f.t += think
            for i in range(0, len(x), 16000):
                o.e[d].write(x[i : i + 16000])
                o.flush(d)
            while x:
                try:
                    x = x[len(o.e[1 - d].read(65536)) :]
                except ssl.SSLWantReadError:
                    break
        o.f.ackit(0)
        o.f.t += 0.001

    def end(o):
        o.f.close()


W = {
    200: 'OK',
    201: 'Created',
    302: 'Found',
    401: 'Unauthorized',
    404: 'Not Found',
    500: 'Internal Server Error',
    503: 'Service Unavailable',
}
UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Example/139.0'
TOK = 'eyJhbGciOiJIUzI1NiJ9.ZXhhbXBsZQ.c2lnbmF0dXJl'


def h1(k, host, me, path, st, body=b'', ask=b'', ct='application/json', ua=UA, hd='', rh='', think=0.02):
    k.say(
        f'{me} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{hd}'.encode()
        + (f'Content-Length: {len(ask)}\r\n'.encode() if ask else b'')
        + b'\r\n'
        + ask,
        f'HTTP/1.1 {st} {W[st]}\r\nServer: nginx\r\nContent-Type: {ct}\r\nContent-Length: {len(body)}\r\n{rh}\r\n'.encode()
        + body,
        think,
    )
    k.f.t += random.uniform(0.05, 0.5)


fr = lambda t, fl, sid, b: struct.pack('>I', len(b))[1:] + bytes([t, fl]) + struct.pack('>I', sid) + b


def hp(*h):
    return b''.join(b'\0' + bytes([len(a)]) + a.encode() + bytes([len(b)]) + b.encode() for a, b in h)


J = lambda o: json.dumps(o).encode()


def go(t, c, w, **k):
    dns(t - 0.05, c, DNS_, w['n'], w['ip'])
    return Talk(t, c, w, **k)


erp = site('erp.example.local', '10.30.0.20')
api = site('api.example.local', '10.30.0.21', ver='13', h2=True)
mail = site('mail.example.local', '10.30.0.25', ver='12', ciphers='ECDHE-ECDSA-AES256-GCM-SHA384')
files = site('files.example.local', '10.30.0.27', b=-4, a=-370)
pay = site('payroll.example.local', '10.30.0.30', ver='rsa', ciphers='AES128-GCM-SHA256')
old = site('scan.example.local', '10.30.0.31', ver='12', ciphers='ECDHE-ECDSA-AES128-SHA256')
dl = site('cdn.update-tools.example', '203.0.113.80', ver='12', ciphers='ECDHE-ECDSA-CHACHA20-POLY1305')
bank = site('bank.example.com', '198.51.100.30')
ad = site('dc01.example.local', '10.30.0.10', ver='12', ciphers='ECDHE-ECDSA-AES256-GCM-SHA384')
ORD = lambda n: J(
    [
        {
            'order': 4400 + i,
            'customer': 'Customer %d' % (i * 7 % 90),
            'total': round(90 + i * 13.7, 2),
            'status': 'open',
        }
        for i in range(n)
    ]
)
# what every day looks like
for t in range(2, 150, 5):
    c = random.choice(CL)
    k = go(t + random.random(), c, erp)
    ck = f'Cookie: session={random.randrange(16**16):016x}\r\n'
    h1(k, erp['n'], 'GET', '/orders?page=%d' % random.randint(1, 9), 200, ORD(random.randint(8, 60)), hd=ck)
    h1(k, erp['n'], 'GET', '/static/app.css', 200, b'body{margin:0}' * 40, ct='text/css', hd=ck)
    if t > 60 and t % 2:
        h1(
            k,
            erp['n'],
            'POST',
            '/api/orders',
            500,
            J(
                {
                    'error': 'could not save the order',
                    'detail': 'ORA-12514: listener does not know of service ERPDB',
                    'trace': '9f2c41',
                }
            ),
            J({'customer': 4412, 'items': [{'sku': 'A-100', 'qty': 3}], 'coupon_token': 'WELCOME-10'}),
            hd=ck + 'Content-Type: application/json\r\n',
            think=0.09,
        )  # after 01:00 the orders stop being saved
    k.end()
for t in range(4, 150, 16):
    k = go(t + random.random(), random.choice(CL), mail)
    h1(k, mail['n'], 'GET', '/inbox', 200, J({'unread': random.randint(0, 20)}))
    k.end()
for t in range(9, 150, 24):
    k = go(t, random.choice(CL), old)
    h1(k, old['n'], 'GET', '/queue', 200, J({'jobs': random.randint(0, 5)}))
    k.end()
for t in (18, 77, 131):
    k = go(t, random.choice(CL), bank, rtt=0.02, log=False)
    h1(k, bank['n'], 'GET', '/statement', 200, b'{}')
    k.end()  # these keys were not recorded
for t in (22, 58, 96):
    k = go(t, random.choice(CL), files)
    h1(k, files['n'], 'GET', '/shared/plan.txt', 200, b'Quarterly plan, draft.\n' * 12, ct='text/plain')
    k.end()
for n, t in enumerate((30, 64, 101, 139)):  # the old server, whose private key is enough
    k = go(t, CL[n], pay)
    h1(
        k,
        pay['n'],
        'POST',
        '/login',
        302,
        b'',
        b'user=ana.souza&password=Exercise-Only-1',
        hd='Content-Type: application/x-www-form-urlencoded\r\n',
        rh='Location: /slips\r\nSet-Cookie: PAYSESSION=4b1d09aa77; HttpOnly\r\n',
    )
    h1(
        k,
        pay['n'],
        'GET',
        '/slips?month=2026-11',
        200,
        J({'employee': 'Ana Souza', 'net': 1234.56, 'note': 'made up for this exercise'}),
    )
    k.end()
# HTTP/2: prices stop answering
for n, t in enumerate(range(12, 150, 11)):
    k = go(t, random.choice(CL), api)
    f = lambda p: hp(
        (':method', 'GET'),
        (':scheme', 'https'),
        (':authority', api['n']),
        (':path', p),
        ('user-agent', UA),
        ('authorization', 'Bearer ' + TOK),
    )
    r = lambda st, ct='application/json': hp((':status', str(st)), ('content-type', ct), ('server', 'envoy'))
    k.say(
        b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + fr(4, 0, 0, b'') + fr(1, 5, 1, f('/v2/stock?sku=A-100')),
        fr(4, 0, 0, b'')
        + fr(4, 1, 0, b'')
        + fr(1, 4, 1, r(200))
        + fr(0, 1, 1, J({'sku': 'A-100', 'qty': random.randint(0, 90)})),
    )
    bad = n > 5
    b = J({'message': 'no healthy upstream'}) if bad else J({'sku': 'A-100', 'price': 19.9})
    k.say(
        fr(4, 1, 0, b'') + fr(1, 5, 3, f('/v2/prices/A-100')),
        fr(1, 4, 3, r(503 if bad else 200)) + fr(0, 1, 3, b),
        0.03,
    )
    k.end()
# LDAPS: a service with an old password
I = lambda n: ber(2, bytes([n]))
for t in range(15, 150, 20):
    k = go(t, '10.30.0.20', ad, port=636, rtt=0.001)
    k.say(
        ber(0x30, I(1), ber(0x60, I(3), ber(4, b'cn=svc-erp,dc=example,dc=local'), ber(0x80, b'Exercise-Only-2'))),
        ber(
            0x30,
            I(1),
            ber(
                0x61,
                ber(10, bytes([49])),
                ber(4),
                ber(4, b'80090308: LdapErr: DSID-0C09, comment: AcceptSecurityContext error, data 532, v4f7c'),
            ),
        ),
    )
    k.end()
# someone attacks the ERP from the inside
k = go(84, BAD, erp)
A = 'python-requests/2.32'
for x in range(24):
    h1(
        k,
        erp['n'],
        'POST',
        '/login',
        401,
        J({'error': 'wrong user or password'}),
        f'user=admin&password=guess{x:03d}'.encode(),
        ua=A,
        hd='Content-Type: application/x-www-form-urlencoded\r\n',
        think=0.01,
    )
k.end()
k = go(104, BAD, erp)
for p in (
    "/report?id=1'%20OR%201=1--",
    '/report?id=1%20UNION%20SELECT%20user,hash%20FROM%20users--',
    '/download?file=../../../../etc/passwd',
    '/.env',
):
    h1(k, erp['n'], 'GET', p, 404 if 'env' in p else 200, b'{}' if 'env' in p else J({'rows': 312}), ua=A)
k.end()
# a program comes in through an encrypted download
k = go(118, CL[4], dl, rtt=0.03)
h1(
    k,
    dl['n'],
    'GET',
    '/agent/updater.exe',
    200,
    b'MZ\x90\0\3\0\0\0This program cannot be run in DOS mode. TRAINING SAMPLE, NOT EXECUTABLE. ' + b'filler ' * 9000,
    ct='application/octet-stream',
    ua='updater/1.0',
)
k.end()
route('10.30.1.')
dress(CL + [BAD], [DNS_], '10.30.1.')
print('boss', save(TO / 'boss-mode-exercise.pcap', T0 + 30000, 65535))
(TO / 'boss-mode-exercise.keys').write_text(
    '# TLS keys of boss-mode-exercise.pcap (SSLKEYLOGFILE). Made for the exercise: they open nothing else.\n'
    + ''.join(l for l in LOG.read_text().splitlines(True) if not l.startswith(('#', 'EXPORTER')))
)
if TO != HERE:
    p = (TMP / 'payroll.example.local.pem').read_text()
    (TO / 'payroll-private-key.pem').write_text(p[: p.index('-----BEGIN CERT')])
