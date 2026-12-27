"""Scenes 56 to 60: encrypted, and delivered with the keys that open them. The TLS is real, so each run makes other keys: never mix two runs."""

from mixed import *
import keyed
from keyed import J

LOCK = 'Encrypted, with the keys'
FORM = 'Content-Type: application/x-www-form-urlencoded\r\n'
AES = 'ECDHE-ECDSA-AES256-GCM-SHA384'


def around(o, k):
    k['DNS_'] = o.dns
    return lambda t, c, w, **a: k['go'](t, c, w, **a)


@scene(56, 'tls13-shop-checkout', 'The checkout fails, and TLS hides why', LOCK, M, '2026-11-23T20:10:00',
    'From the outside, every connection of the shop opens, exchanges data and closes. All you can see is that some answers take three seconds. Sales stopped at 20:11. Open it with the key log.',
    [('What fails inside?', 'POST /api/checkout, with 500, from about one minute into the capture.', 'http.response.code == 500'),
     ('What is the reason?', 'The payment service does not answer: "payment gateway timeout after 3000 ms".', 'json.value.string contains "payment gateway"'),
     ('Is something wrong as well in the prices API, over HTTP/2?', 'No. All of its answers are 200.', 'http2.headers.status == 200')],
    ['http-500'], key='log')  # fmt: skip
def _():
    o = office('2026-11-23T20:10:00', 170, 4)
    k = keyed.space('2026-11-23T20:10:00')
    go, h1 = around(o, k), k['h1']
    shop, api = (
        k['site']('shop.example.com', '198.51.100.40'),
        k['site']('prices.example.com', '198.51.100.41', h2=True),
    )
    for n in range(26):
        t = 3 + n * 6 + random.random()
        q = go(t, random.choice(o.c), shop, rtt=0.012)
        ck = 'Cookie: session=%016x\r\n' % random.randrange(16**16)
        h1(q, shop['n'], 'GET', '/', 200, page('Shop', n=random.randint(900, 4000)), ct=HTML, hd=ck)
        h1(q, shop['n'], 'GET', '/api/cart', 200, J({'items': n % 4 + 1, 'total': round(39.9 * (n % 4 + 1), 2)}), hd=ck)
        ask = J({'cart': 8800 + n, 'method': 'card', 'installments': n % 3 + 1})
        if n % 2:
            bad = t > 62
            h1(
                q,
                shop['n'],
                'POST',
                '/api/checkout',
                500 if bad else 201,
                J({'error': 'payment gateway timeout after 3000 ms', 'trace': '%08x' % random.randrange(2**32)})
                if bad
                else J({'order': 51000 + n, 'status': 'paid'}),
                ask,
                hd=ck + 'Content-Type: application/json\r\n',
                think=3.0 if bad else 0.2,
            )
        q.end()
    fr, hp = k['fr'], k['hp']
    for n in range(11):
        q = go(8 + n * 14, random.choice(o.c), api, rtt=0.012)
        f = hp(
            (':method', 'GET'),
            (':scheme', 'https'),
            (':authority', api['n']),
            (':path', '/v3/prices/A-%d' % (100 + n)),
            ('user-agent', CHROME),
        )
        q.say(
            b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + fr(4, 0, 0, b'') + fr(1, 5, 1, f),
            fr(4, 0, 0, b'')
            + fr(4, 1, 0, b'')
            + fr(1, 4, 1, hp((':status', '200'), ('content-type', 'application/json')))
            + fr(0, 1, 1, J({'sku': 'A-%d' % (100 + n), 'price': 19.9 + n})),
        )
        q.end()
    o.done()
    return {'.keys': keyed.keys(k, 'pt-56-tls13-shop-checkout.pcap')}


@scene(57, 'tls12-password-guessing', 'Password guessing behind the padlock', LOCK, M, '2026-11-27T01:40:00',
    'The administration page only accepts HTTPS, so the network sensor saw nothing. The administrator swears that they were asleep. Open it with the key log.',
    [('How many wrong passwords came before the right one?', '36, all for the user admin, from 203.0.113.145.', 'http.response.code == 401'),
     ('Which password worked?', 'Example-Only-2026. The answer to it is a 302 to /admin, with a session cookie.', 'http.response.code == 302'),
     ('What was taken?', '/admin/export?table=customers, a CSV file with 300 lines.', 'http.request.uri contains "export"')],
    ['web-brute'], key='log')  # fmt: skip
def _():
    o = office('2026-11-27T01:40:00', 170, 7)
    k = keyed.space('2026-11-27T01:40:00')
    go, h1 = around(o, k), k['h1']
    w, bad, ua = (
        k['site']('admin.example.com', '198.51.100.45', ver='12', ciphers=AES),
        '203.0.113.145',
        'python-requests/2.32',
    )
    for n in range(6):
        q = go(4 + n * 27, o.c[n % 4], w, rtt=0.012)
        h1(q, w['n'], 'GET', '/status', 200, J({'ok': True}))
        q.end()
    n = 0
    for c in range(4):
        q = k['Talk'](31 + c * 14, bad, w, rtt=0.13)
        for _ in range(9):
            h1(
                q,
                w['n'],
                'POST',
                '/login',
                401,
                page('Wrong user or password'),
                b'user=admin&password=%s' % (b'admin', b'123456', b'Example%d' % n, b'password%d' % n)[n % 4],
                HTML,
                ua,
                FORM,
            )
            n += 1
        q.end()
    q = k['Talk'](92, bad, w, rtt=0.13)
    ck = 'Cookie: ADMINSESSION=5be0c1d2a7; path=/\r\n'
    h1(
        q,
        w['n'],
        'POST',
        '/login',
        302,
        b'',
        b'user=admin&password=Example-Only-2026',
        HTML,
        ua,
        FORM,
        'Location: /admin\r\nSet-Cookie: ADMINSESSION=5be0c1d2a7; HttpOnly\r\n',
    )
    h1(q, w['n'], 'GET', '/admin', 200, page('Administration', n=2200), ct=HTML, ua=ua, hd=ck)
    q.f.t += 4
    h1(
        q,
        w['n'],
        'GET',
        '/admin/export?table=customers',
        200,
        '\n'.join(CSV.splitlines()[:300]).encode() + b'\n',
        ct='text/csv',
        ua=ua,
        hd=ck,
        rh='Content-Disposition: attachment; filename="customers.csv"\r\n',
    )
    q.end()
    o.done()
    return {'.keys': keyed.keys(k, 'pt-57-tls12-password-guessing.pcap')}


@scene(58, 'tls12-rsa-private-key', 'The old payroll server and its private key', LOCK, H, '2026-11-30T14:25:00',
    'The payroll server is so old that its own private key opens the traffic. This time the key is a PEM file, and not a key log.',
    [('Why is the private key enough here?', 'The server chooses TLS_RSA_WITH_AES_128_GCM_SHA256. Without forward secrecy, whoever has the key opens everything, also what was recorded in the past.', 'tls.handshake.ciphersuite == 0x009c && tls.handshake.type == 2'),
     ('What is the complaint about?', 'The payslip of November returns 500, "division by zero in overtime". The other months open.', 'http.response.code == 500'),
     ('Would it work on a modern server?', 'No. With ECDHE or TLS 1.3 the private key opens nothing, and you need the key log.', None)],
    ['http-500'], key='pem')  # fmt: skip
def _():
    o = office('2026-11-30T14:25:00', 150, 4)
    k = keyed.space('2026-11-30T14:25:00')
    go, h1 = around(o, k), k['h1']
    w = k['site']('payroll.example.local', '10.20.0.90', ver='rsa', ciphers='AES128-GCM-SHA256')
    for n, u in enumerate(('ana.souza', 'rui.alves', 'eva.castro', 'ivo.pinto', 'lia.matos', 'gil.nobre')):
        q = go(5 + n * 23, o.c[n], w, rtt=0.002)
        ck = 'Cookie: PAYSESSION=%010x\r\n' % random.randrange(16**10)
        h1(
            q,
            w['n'],
            'POST',
            '/login',
            302,
            b'',
            b'user=%s&password=Example-Only-%d' % (u.encode(), 20 + n),
            hd=FORM,
            rh='Location: /slips\r\nSet-' + ck,
        )
        for m in ('2026-09', '2026-10', '2026-11'):
            bad = m == '2026-11'
            h1(
                q,
                w['n'],
                'GET',
                '/slips?month=' + m,
                500 if bad else 200,
                J({'error': 'division by zero in overtime'})
                if bad
                else J({'employee': u, 'month': m, 'net': 2000 + n * 137.5, 'note': 'made up for this exercise'}),
                hd=ck,
            )
        q.end()
    o.done()
    p = (k['TMP'] / 'payroll.example.local.pem').read_text()
    return {'.pem': p[: p.index('-----BEGIN CERT')]}


@scene(59, 'http3-over-quic', 'HTTP/3: not even the TCP is there', LOCK, H, '2026-11-30T11:00:00',
    'The new site uses HTTP/3, over QUIC. There is no handshake to look at and no status code: only UDP on port 443. Open it with the key log.',
    [('What do people see?', 'The search answers 503 in half of the requests: "search index is being rebuilt".', 'http3 && quic.stream_data contains "being rebuilt"'),
     ('What else is slow?', '/reports/sales takes more than four seconds to answer.', 'http3'),
     ('Can you see all of this without the keys?', 'No. Only the addresses, the sizes, the pace and the name of the site in the first packet.', 'quic.long.packet_type == 0')],
    ['http-503', 'app-slow'], key='log')  # fmt: skip
def _():
    import http3 as h

    h.T0 = lib.T0
    o = office('2026-11-30T11:00:00', 130, 4)
    n, a = 'www.example.com', '198.51.100.60'
    for i in range(15):
        t, c = 3 + i * 8, o.c[i % 7]
        dns(t - 0.05, c, o.dns, n, a)
        q = h.Quic(t, c, a, n, suite=[None, h.S.CHACHA20_POLY1305_SHA256, h.S.AES_128_GCM_SHA256][i % 3], rtt=0.016)
        q.ask('GET', '/', 200, page('Example', n=5000), ct=HTML)
        bad = i % 2
        q.ask(
            'GET',
            '/search?q=pump+%d' % i,
            503 if bad else 200,
            J({'error': 'search index is being rebuilt'}) if bad else J({'hits': 12 + i}),
        )
        if i % 5 == 2:
            q.ask('GET', '/reports/sales?month=11', 200, J({'rows': 1200 + i}), think=4.3)
        q.end()
    o.done()
    return {
        '.keys': '# TLS keys of pt-59-http3-over-quic.pcap (SSLKEYLOGFILE). Made for the PCAP Dataset of PacketTriage: they open nothing else.\n'
        + h.KEYS.getvalue()
    }


@scene(60, 'encrypted-command-channel', 'What the visitor said inside TLS', LOCK, H, '2026-11-26T22:05:00',
    'A computer talks to an unknown site every 25 seconds, always over TLS 1.3. The team got the session keys from the memory of the machine. Read the conversation.',
    [('What came first?', 'The download of /pkg/helper.exe, from cdn.tool-mirror.example.', 'http.request.uri == "/pkg/helper.exe"'),
     ('Which orders did the computer receive?', 'whoami, then ipconfig, then the file C:\\Finance\\forecast.txt.', 'json.value.string == "whoami"'),
     ('What did it send back?', 'The answers of the two commands and the whole text of the file, in base64, with POST /v1/result.', 'http.request.uri == "/v1/result"')],
    ['exe-http'], key='log')  # fmt: skip
def _():
    o = office('2026-11-26T22:05:00', 330, 9)
    k = keyed.space('2026-11-26T22:05:00')
    go, h1 = around(o, k), k['h1']
    v, ua = '192.168.10.33', 'helper/1.0'
    dl, c2 = (
        k['site']('cdn.tool-mirror.example', '203.0.113.80'),
        k['site']('api.status-page.example', '203.0.113.99', a=-3, b=87),
    )
    q = go(18, v, dl, rtt=0.04)
    h1(
        q,
        dl['n'],
        'GET',
        '/pkg/helper.exe',
        200,
        b'MZ\x90\0\3\0\0\0This program cannot be run in DOS mode. TRAINING SAMPLE, NOT EXECUTABLE. '
        + b'filler ' * 5000,
        ct='application/octet-stream',
    )
    q.end()
    b64 = lambda s: base64.b64encode(s.encode()).decode()
    jobs = {3: ('whoami', 'example\\carlos.lima\r\n'), 5: ('ipconfig', 'Ethernet adapter:\r\n   IPv4 Address: 192.168.10.33\r\n   Default Gateway: 192.168.10.1\r\n'),
            8: ('get C:\\Finance\\forecast.txt', 'Forecast 2027, made up for this exercise.\r\n' + ''.join('Month %02d: %d\r\n' % (m, 90000 + m * 1371) for m in range(1, 13)))}  # fmt: skip
    for n in range(12):
        q = go(36 + n * 25 + random.uniform(-1, 1), v, c2, rtt=0.045)
        job = jobs.get(n)
        h1(
            q,
            c2['n'],
            'POST',
            '/v1/check',
            200,
            J({'id': n, 'task': job[0] if job else 'sleep'}),
            J({'host': 'FIN-12', 'seq': n}),
            ua=ua,
            hd='Content-Type: application/json\r\n',
        )
        if job:
            h1(
                q,
                c2['n'],
                'POST',
                '/v1/result',
                200,
                J({'ok': True}),
                J({'host': 'FIN-12', 'id': n, 'output': b64(job[1])}),
                ua=ua,
                hd='Content-Type: application/json\r\n',
            )
        q.end()
    o.done()
    return {'.keys': keyed.keys(k, 'pt-60-encrypted-command-channel.pcap')}
