"""Exercise for Boss Mode with HTTP/3: from outside, UDP 443 that looks fine; inside, the faults. The QUIC is real (made by aioquic, with
both ends in memory and the clock of the capture), the people, names and addresses are not. Each run makes new keys: the capture and
http3-exercise.keys go together. Needs scapy, cryptography and aioquic.
  python3 examples/http3.py [folder]"""

import io, json, pathlib, socket, ssl, sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from lib import *
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.connection import QuicConnection
from aioquic.quic.packet import QuicProtocolVersion as V, encode_quic_retry
from aioquic.h3.connection import H3Connection
from aioquic.tls import CipherSuite as S
from cryptography.hazmat.primitives import serialization

J = lambda o: json.dumps(o).encode()
KEYS = io.StringIO()
LOST = io.StringIO()
CERTS = {}


def pair(cn, a=-60, b=120):
    if (cn, b) not in CERTS:
        k = ec.generate_private_key(ec.SECP256R1())
        n = lambda x: x509.Name(
            [x509.NameAttribute(NameOID.ORGANIZATION_NAME, 'Example Corp'), x509.NameAttribute(NameOID.COMMON_NAME, x)]
        )
        D = lambda d: datetime.datetime.fromtimestamp(T0, datetime.timezone.utc) + datetime.timedelta(days=d)
        CERTS[(cn, b)] = (
            x509.CertificateBuilder()
            .subject_name(n(cn))
            .issuer_name(n('Example Issuing CA'))
            .public_key(k.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(D(a))
            .not_valid_after(D(b))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
            .sign(k, hashes.SHA256()),
            k,
        )
    return CERTS[(cn, b)]


class Quic:  # one connection. e: client and server, x: their addresses
    def __init__(
        o,
        t,
        cl,
        sv,
        name,
        port=443,
        rtt=0.02,
        ver=V.VERSION_1,
        vers=None,
        suite=None,
        alpn='h3',
        days=120,
        log=True,
        tickets=None,
        retry=False,
        early=False,
    ):
        a = QuicConfiguration(
            is_client=True,
            alpn_protocols=[alpn],
            server_name=name,
            secrets_log_file=KEYS if log else LOST,
            verify_mode=ssl.CERT_NONE,
        )
        b = QuicConfiguration(is_client=False, alpn_protocols=[alpn])
        b.certificate, b.private_key = pair(name, -60 if days > 0 else -400, days)
        a.original_version = ver
        a.supported_versions = b.supported_versions = vers or [ver]
        o.tickets = {} if tickets is None else tickets
        if suite:
            a.cipher_suites = [suite]
        if early:
            a.session_ticket = o.tickets['client']
        o.t = t
        o.r = rtt
        o.n = name
        o.sc = b
        o.retry = retry
        o.x = [(cl, random.randint(49200, 64900)), (sv, port)]
        c = QuicConnection(configuration=a, session_ticket_handler=lambda k: o.tickets.__setitem__('client', k))
        o.e = [c, None]
        o.h = [H3Connection(c) if alpn == 'h3' else None, None]
        c.connect(o.x[1], now=T0 + t)
        if not early:
            o.run()

    def server(o, d):
        dc, sc = d[6 : 6 + d[5]], d[7 + d[5] : 7 + d[5] + d[6 + d[5]]]
        if o.retry is True:  # the server asks for proof of the address before anything else
            o.retry = (dc, b'scid-new')
            o.wire(
                1,
                encode_quic_retry(
                    version=V.VERSION_1,
                    source_cid=o.retry[1],
                    destination_cid=sc,
                    original_destination_cid=dc,
                    retry_token=b'token' * 6,
                ),
            )
            return False
        if o.retry and dc != o.retry[1]:
            return False  # still from before the question
        k = (
            dict(original_destination_connection_id=o.retry[0], retry_source_connection_id=o.retry[1])
            if o.retry
            else dict(original_destination_connection_id=dc)
        )
        o.e[1] = QuicConnection(
            configuration=o.sc,
            session_ticket_fetcher=o.tickets.get,
            session_ticket_handler=lambda k: o.tickets.__setitem__(k.ticket, k),
            **k,
        )
        return True

    def wire(o, d, x):
        a, b = o.x[d], o.x[1 - d]
        put(o.t, ip(a[0], b[0], 64 if d == 0 else 52) / UDP(sport=a[1], dport=b[1]) / Raw(x))
        o.t += 0.00008
        if d == 0 and not o.e[1] and not o.server(x):
            return
        o.e[1 - d].receive_datagram(x, o.x[d], now=T0 + o.t + o.r / 2)
        while (v := o.e[1 - d].next_event()) is not None:
            if d == 0 and not o.h[1] and o.h[0] and type(v).__name__ != 'ConnectionTerminated':
                o.h[1] = H3Connection(o.e[1])
            if o.h[1 - d]:
                o.h[1 - d].handle_event(v)

    def run(o, rounds=400):  # until both sides have nothing to say
        for _ in range(rounds):
            said = False
            for d in (0, 1):
                if o.e[d]:
                    for x, _a in o.e[d].datagrams_to_send(now=T0 + o.t):
                        said = True
                        o.wire(d, x)
                o.t += o.r / 2
            if not said:
                w = [e.get_timer() for e in o.e if e and e.get_timer()]
                w = [x for x in w if x < T0 + o.t + 0.03]
                if not w:
                    return
                o.t = max(o.t, min(w) - T0)
                for e in o.e:
                    if e and e.get_timer() and e.get_timer() <= T0 + o.t:
                        e.handle_timer(now=T0 + o.t)

    def ask(o, me, path, st=200, body=b'', up=b'', ct='application/json', hd=(), rh=(), think=0.02):
        i = o.e[0].get_next_available_stream_id()
        B = lambda L: [(a.encode(), b.encode()) for a, b in L]
        o.h[0].send_headers(
            i,
            B(
                [
                    (':method', me),
                    (':scheme', 'https'),
                    (':authority', o.n),
                    (':path', path),
                    ('user-agent', UA),
                    ('accept', '*/*'),
                    *hd,
                ]
            ),
            not up,
        )
        if up:
            o.h[0].send_data(i, up, True)
        o.run()
        o.t += think
        o.h[1].send_headers(
            i,
            B(
                [
                    (':status', str(st)),
                    ('server', 'edge'),
                    ('content-type', ct),
                    ('content-length', str(len(body))),
                    *rh,
                ]
            ),
            not body,
        )
        if body:
            o.h[1].send_data(i, body, True)
        o.run()
        o.t += random.uniform(0.05, 0.4)

    def move(o, cl):
        o.x[0] = (cl, random.randint(49200, 64900))
        o.e[0].change_connection_id()

    def end(o, code=0x100, app=True, who=0):
        o.e[who].close(code, None if app else 0, '')
        o.run()


UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Example/139.0'
A = 'python-requests/2.32'


def write(to, name, snap=65535):
    n = save(pathlib.Path(to) / (name + '.pcap'), T0 + 30000, snap)
    (pathlib.Path(to) / (name + '.keys')).write_text(
        '# TLS keys of '
        + name
        + '.pcap (SSLKEYLOGFILE). Made for the exercise: they open nothing else.\n'
        + KEYS.getvalue()
    )
    return n


if __name__ == '__main__':
    random.seed(99)
    TO = sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).parent
    DNS_ = '10.40.0.2'
    CL = ['10.40.1.%d' % x for x in (21, 22, 25, 33, 38)]
    BAD = '10.40.1.77'
    HOST = {
        'shop.example.com': '198.51.100.40',
        'api.example.com': '198.51.100.41',
        'static.example.net': '198.51.100.60',
        'partner.example.org': '203.0.113.25',
        'reports.example.com': '198.51.100.42',
        'get.update-tools.example': '203.0.113.81',
        'bank.example.com': '198.51.100.30',
    }

    def go(t, c, n, **k):
        dns(t - 0.05, c, DNS_, n, HOST[n])
        return Quic(t, c, HOST[n], n, **k)

    css = b'body{margin:0;font:16px sans-serif}\n' * 60
    page = b'<!doctype html><title>Shop</title><p>Made for this exercise.</p>\n' * 30
    # what every day looks like: pages, a connection that resumes with 0-RTT, one that changes network in the middle, a change of keys
    for n, t in enumerate(range(3, 150, 11)):
        k = go(
            t + random.random(),
            CL[n % 5],
            'shop.example.com',
            suite=[None, S.CHACHA20_POLY1305_SHA256, S.AES_128_GCM_SHA256][n % 3],
        )
        ck = [('cookie', 'session=%016x' % random.randrange(16**16))]
        k.ask('GET', '/', 200, page, ct='text/html', hd=ck)
        k.ask('GET', '/cart', 200, J({'items': n % 4, 'total': 19.9 * (n % 4)}), hd=ck)
        if n == 4:
            k.e[0].request_key_update()
            k.ask('GET', '/after-the-new-keys', 200, b'{"ok":true}', hd=ck)
        if n == 6:
            k.move('10.40.9.12')
            k.ask('GET', '/orders/4412', 200, J({'order': 4412, 'status': 'sent'}), hd=ck)
            k.ask('POST', '/orders/4412/note', 201, b'{"ok":true}', up=J({'note': 'leave at the door'}), hd=ck)
        k.end()
    for n, t in enumerate((6, 46, 86)):
        T = {}
        k = go(t, CL[n], 'static.example.net', tickets=T)
        k.ask('GET', '/app.css', 200, css, ct='text/css')
        k.end()
        k = go(t + 9, CL[n], 'static.example.net', tickets=T, early=True)
        k.ask('GET', '/app.css?v=2', 200, css, ct='text/css')
        k.ask('GET', '/photo.jpg', 200, b'\xff\xd8\xff\xe0' + random.randbytes(40000), ct='image/jpeg')
        k.end()
    for t in (31, 99):
        k = go(t, CL[3], 'bank.example.com', log=False)
        k.ask('GET', '/statement', 200, b'{}')
        k.end()  # these keys were not recorded
    # prices stop answering after some time, a certificate that ran out, a report that takes long
    for n, t in enumerate(range(8, 150, 13)):
        k = go(t, random.choice(CL), 'api.example.com', ver=V.VERSION_2 if n % 4 == 1 else V.VERSION_1)
        auth = [('authorization', 'Bearer eyJhbGciOiJIUzI1NiJ9.ZXhhbXBsZQ.c2lnbmF0dXJl')]
        k.ask('GET', '/v3/stock?sku=A-100', 200, J({'sku': 'A-100', 'qty': random.randint(0, 90)}), hd=auth)
        bad = n > 5
        k.ask(
            'GET',
            '/v3/prices/A-100',
            503 if bad else 200,
            J({'message': 'no healthy upstream'}) if bad else J({'sku': 'A-100', 'price': 19.9}),
            hd=auth,
        )
        k.end()
    for t in (27, 71, 120):
        k = go(t, random.choice(CL), 'partner.example.org', days=-6)
        k.ask('GET', '/feed', 200, b'{"items":[]}')
        k.end()
    for t in (40, 90, 135):
        k = go(t, CL[1], 'reports.example.com')
        k.ask('GET', '/reports/month?m=2026-11', 200, J({'rows': 1200}), think=4.2 + t / 100)
        k.end()
    # someone guesses passwords and attacks the shop, and a program comes in
    k = go(84, BAD, 'shop.example.com')
    for x in range(24):
        k.ask(
            'POST',
            '/login',
            401,
            J({'error': 'wrong user or password'}),
            up=f'user=admin&password=guess{x:03d}'.encode(),
            hd=[('content-type', 'application/x-www-form-urlencoded')],
            think=0.01,
        )
    for p in (
        "/search?q=1'%20OR%201=1--",
        '/search?q=1%20UNION%20SELECT%20user,hash%20FROM%20users--',
        '/download?file=../../../../etc/passwd',
    ):
        k.ask('GET', p, 200, J({'rows': 312}))
    k.end()
    k = go(118, CL[4], 'get.update-tools.example', rtt=0.03)
    k.ask(
        'GET',
        '/agent/updater.exe',
        200,
        b'MZ\x90\0\3\0\0\0This program cannot be run in DOS mode. TRAINING SAMPLE, NOT EXECUTABLE. '
        + b'filler ' * 9000,
        ct='application/octet-stream',
    )
    k.end()
    route('10.40.1.')
    dress(CL + [BAD], [DNS_], '10.40.1.')
    print('http3', write(TO, 'http3-exercise'))
