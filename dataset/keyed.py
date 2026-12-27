"""Real TLS made by OpenSSL, for the scenes that need it. What is loaded from examples/boss.py works on the packets of gen.py."""

from kit import *
import ssl, tempfile

import json

J = lambda o: json.dumps(o).encode()


def space(when):
    k = borrow('examples/boss.py')
    k['TMP'] = pathlib.Path(tempfile.mkdtemp())
    k['LOG'] = k['TMP'] / 'keys'
    k['T0'] = stamp(when)
    return k


def keys(k, name):
    t = ''.join(l for l in k['LOG'].read_text().splitlines(True) if not l.startswith(('#', 'EXPORTER')))
    return (
        '# TLS keys of %s (SSLKEYLOGFILE). Made for the PCAP Dataset of PacketTriage: they open nothing else.\n' % name
        + t
    )


def mutual(k, t, c, good):
    """TLS 1.2 in which the server asks for the certificate of the client"""
    n, a = 'pay.bank.example', '203.0.113.60'
    if 'bank' not in k:
        k['bank'], k['me'] = k['pair'](n, -100, 265), k['pair']('payments.example.com', -100, 265)
    s, u = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER), ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    s.load_cert_chain(k['bank'])
    s.verify_mode = ssl.CERT_REQUIRED
    s.load_verify_locations(k['me'])
    s.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    u.check_hostname = False
    u.verify_mode = ssl.CERT_NONE
    if good:
        u.load_cert_chain(k['me'])
    for x in (s, u):
        x.minimum_version = x.maximum_version = ssl.TLSVersion.TLSv1_2
    b = [ssl.MemoryBIO() for _ in range(4)]
    e = [u.wrap_bio(b[0], b[1], server_hostname=n), s.wrap_bio(b[2], b[3], server_side=True)]
    f = Tcp(t, c, a, 443, 0.019).open()
    done = [0, 0]

    def flush(d):
        x = b[1 if d == 0 else 3].read()
        for i in range(0, len(x), 1448):
            f.send(d, x[i : i + 1448])
            f.t += 0.0002
        if x:
            b[2 if d == 0 else 0].write(x)
            f.t += 0.0099

    bad = False
    for _ in range(6):
        for d in (0, 1):
            if not done[d] and not bad:
                try:
                    e[d].do_handshake()
                    done[d] = 1
                except ssl.SSLWantReadError:
                    pass
                except ssl.SSLError:
                    bad = d == 1
            flush(d)
    assert all(done) == good
    if good:
        for a_, r in (
            (
                b'POST /v1/payments HTTP/1.1\r\nHost: pay.bank.example\r\nContent-Length: 2\r\n\r\n{}',
                b'HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}',
            ),
        ) * 2:
            e[0].write(a_)
            flush(0)
            e[1].write(r)
            f.t += 0.04
            flush(1)
        f.ackit(0)
        f.close()
    else:
        f.raw(1, 'FA')
        f.q[1] += 1
        f.t += 0.01
        f.raw(0, 'FA')
        f.q[0] += 1
        f.t += 0.01
        f.raw(1, 'A')
