"""What the scenes of the PCAP Dataset share: everyday traffic, the small faults, and the writer of the files.
The builders come from examples/ and from the planted captures of tests/, whose cases are not run here: only their functions are loaded."""

import ast, contextlib, datetime, pathlib, random, struct, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'examples'))
import gen, lib


def pad(n):  # an encrypted record looks like noise, so here it is noise
    return b'\x17\x03\x03' + struct.pack('>H', n - 5) + random.randbytes(n - 5) if n > 5 else b'\0' * n


gen.pad = lib.pad = pad
from lib import *

pad = gen.pad
_sign = x509.CertificateBuilder.sign
x509.CertificateBuilder.sign = lambda s, k, h: _sign(
    s, k, h, **({'ecdsa_deterministic': True} if isinstance(k, ec.EllipticCurvePrivateKey) else {})
)  # the same bytes in each run
SCENES = {}


class Space(dict):
    __getattr__ = dict.__getitem__

    @contextlib.contextmanager
    def at(s, **k):  # the same builder, between other machines
        old = {x: s[x] for x in k}
        s.update(k)
        yield s
        s.update(old)


def borrow(path, only=()):
    """the functions and constants of a script, without running what it does"""
    src = (ROOT / path).read_text(encoding='utf-8')
    was = gen.OUT[:]
    ns = Space(__file__=str(ROOT / path), __name__='borrowed', _=None)
    for n in ast.parse(src).body:
        s = ast.get_source_segment(src, n)
        if isinstance(n, (ast.Assign, ast.FunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)):
            if isinstance(n, ast.Assign) and any(x in s for x in ('save(', 'open(', 'site(', 'mkdtemp')):
                continue
            try:
                exec(compile(ast.Module([n], []), path, 'exec'), ns)
            except Exception:
                pass
    gen.OUT[:] = was
    return ns


def scene(no, slug, title, group, level, when, story, asks, sigs, snap=65535, ng=False, key=None, quiet=False, tip=''):
    """story: what the person is told. asks: (question, answer, filter that shows it). sigs: what the app must find"""

    def keep(f):
        SCENES[no] = dict(
            no=no, slug=slug, title=title, group=group, level=level, when=when, story=story, asks=asks, sigs=sigs,
            snap=snap, ng=ng, key=key, quiet=quiet, tip=tip, make=f,
        )  # fmt: skip
        return f

    return keep


def stamp(when):
    return int(datetime.datetime.fromisoformat(when + '+00:00').timestamp())


def write(path, t0, snap=65535, ng=False, clock=0.0):
    """pcap, or pcapng with the interface and the comment of who captured"""
    o = sorted(gen.OUT, key=lambda x: x[0])
    with open(path, 'wb') as f:
        if ng:
            op = lambda c, v: struct.pack('<HH', c, len(v)) + v + b'\0' * (-len(v) % 4)
            blk = lambda ty, b: struct.pack('<II', ty, len(b) + 12) + b + struct.pack('<I', len(b) + 12)
            f.write(
                blk(
                    0x0A0D0D0A,
                    struct.pack('<IHHq', 0x1A2B3C4D, 1, 0, -1) + op(4, b'PacketTriage PCAP Dataset') + op(0, b''),
                )
            )
            f.write(blk(1, struct.pack('<HHI', 1, 0, snap) + op(2, ng.encode()) + op(9, b'\x06') + op(0, b'')))
            for t, b, l in o:
                u = int(round((t0 + t) * 1e6))
                b = b[:snap]
                f.write(
                    blk(6, struct.pack('<IIIII', 0, u >> 32, u & 0xFFFFFFFF, len(b), l) + b + b'\0' * (-len(b) % 4))
                )
        else:
            f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, snap, 1))
            for t, b, l in o:
                u = int(round(t * 1e6))
                f.write(struct.pack('<IIII', t0 + u // 1000000, u % 1000000, min(l, snap), l) + b[:snap])
    n = len(o)
    gen.OUT.clear()
    return n


OUTSIDE = [
    ('mail.example.com', '198.51.100.25', 0.012),
    ('docs.example.com', '198.51.100.20', 0.016),
    ('cdn.example.net', '198.51.100.80', 0.009),
    ('news.example.org', '198.51.100.140', 0.031),
    ('login.example.org', '203.0.113.40', 0.022),
    ('video.example.net', '203.0.113.90', 0.027),
]
INSIDE = [
    ('intranet.example.local', '10.20.0.71', 0.002),
    ('hr.example.local', '10.20.0.72', 0.003),
    ('wiki.example.local', '10.20.0.73', 0.002),
]


class Office:
    """a healthy network. lan: its first three numbers, with the dot"""

    def __init__(
        s, lan='192.168.10.', people=(21, 22, 23, 24, 31, 33, 35, 57), dns=2, gm='02:aa:00:00:00:01', dc='10.20.0.10'
    ):
        s.lan, s.gm, s.dc = lan, gm, dc
        s.c = [lan + str(x) for x in people]
        s.dns = lan + str(dns)
        s.gw = lan + '1'
        s.sw = '02:bb:00:00:00:01'

    def web(s, t, c=None, site=None, k=None, size=(300, 4200)):
        c = c or random.choice(s.c)
        h, a, r = site or random.choice(OUTSIDE + INSIDE)
        if random.random() < 0.7:
            dns(t, c, s.dns, h, a, rt=random.uniform(0.001, 0.02))
        return tls(
            t + 0.03, c, a, h, r, random.uniform(0.01, 0.06), k or random.randint(1, 3), size, ct=cert(h, -200, 165)
        )

    def life(s, a, b, every=1.5, ad=True, lan=True, sites=None, size=(300, 4200)):
        t = a + 0.4
        while t < b - 3:
            s.web(t, site=random.choice(sites) if sites else None, size=size)
            t += random.expovariate(1 / every)
        n = b - a
        if lan:
            [stp(a + 0.1 + k * 2, s.sw, s.sw) for k in range(int(n / 2))]
            [lldp(a + 5 + k * 30, s.sw, b'sw-floor2', b'Gi1/0/24') for k in range(int(n / 30) + 1) if 5 + k * 30 < n]
            for k in range(int(n / 9)):
                arpq(a + 2 + k * 9, s.gw, s.c[k % len(s.c)], am=s.gm)
        if ad:
            for k in range(int(n / 14)):
                ldap(a + 1.2 + k * 14, random.choice(s.c), s.dc)
                krb(a + 1 + k * 14, random.choice(s.c), s.dc)
            [ntp(a + 3 + k * 64, random.choice(s.c), s.dc, T0=s.t0) for k in range(int(n / 64) + 1) if 3 + k * 64 < n]
        return s

    def done(s, linux=(), more=()):
        route(s.lan, s.gm)
        dress(s.c + [s.dc] + list(more), [s.dns] + list(linux), s.lan, s.gm)


def syns(t, c, s, port, gaps=(0, 1.02, 3.05, 7.1)):
    f = Tcp(t, c, s, port)
    [f.raw(0, 'S', t=t + d) for d in gaps]
    return f


def refuse(t, c, s, port, rtt=0.002):
    f = Tcp(t, c, s, port)
    f.raw(0, 'S')
    f.q[0] += 1
    f.t += rtt
    f.q[1] = 0
    f.raw(1, 'RA')
    return f


def ssh(t, c, s, n=8, rtt=0.003, port=22):
    f = Tcp(t, c, s, port, rtt).open()
    say(f, b'SSH-2.0-OpenSSH_9.6\r\n', b'SSH-2.0-OpenSSH_9.6\r\n')
    for _ in range(n):
        f.req(random.randbytes(64), random.randbytes(120), 0.003)
        f.t += random.uniform(0.2, 0.9)
    f.close()
    return f


def bulk(f, n, loss=0.0, gap=(0.0006, 0.004), back=1, lost=None):
    """n segments, from the server when back is 1. The lost ones come back after three repeated confirmations"""
    a = 1 - back
    i = 0
    while i < n:
        seq = f.q[back]
        if loss and random.random() < loss and i < n - 6:
            f.q[back] = (seq + 1448) % 2**32
            f.raw(a, 'A', ack=seq)
            for _ in range(3):
                f.t += 0.0006
                f.send(back, pad(1448))
                f.t += 0.0002
                f.raw(a, 'A', ack=seq)
            f.t += f.r + 0.0005
            f.raw(back, 'A', pad(1448), seq=seq)
            f.t += 0.0003
            f.ackit(a)
            i += 4
        else:
            f.send(back, pad(1448))
            f.t += 0.0004
            i += 1
            if i % 2 == 0:
                f.ackit(a)
        f.t += random.uniform(*gap)
    f.ackit(a)


def page(title, body='', n=0):
    b = '<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1>%s</body></html>' % (title, title, body)
    return (b + '<!-- %s -->' % ('.' * n) if n else b).encode()


HTML = 'text/html; charset=utf-8'
CHROME = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Example/139.0'


def hreq(me, path, host, ua=CHROME, hd='', body=b''):
    return (
        f'{me} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{hd}'
        + (f'Content-Length: {len(body)}\r\n' if body else '')
        + '\r\n'
    ).encode() + body


WORDS = {200: 'OK', 201: 'Created', 204: 'No Content', 301: 'Moved Permanently', 302: 'Found', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout'}  # fmt: skip


def hres(st, body=b'', ct=HTML, rh='', sv='nginx'):
    return (
        f'HTTP/1.1 {st} {WORDS[st]}\r\nServer: {sv}\r\nContent-Type: {ct}\r\nContent-Length: {len(body)}\r\n{rh}\r\n'.encode()
        + body
    )


def web(t, c, s, msgs, rtt=0.003, port=80, think=0.03, stay=0.05):
    """one connection with several questions: msgs is a list of (request, reply) or (request, reply, seconds)"""
    f = Tcp(t, c, s, port, rtt).open()
    for m in msgs:
        for i in range(0, len(m[0]), 1448):
            f.send(0, m[0][i : i + 1448])
            f.t += 0.0002
        f.t += f.r + (m[2] if len(m) > 2 else think * random.uniform(0.6, 1.6))
        for i in range(0, max(1, len(m[1])), 1448):
            f.send(1, m[1][i : i + 1448])
            f.t += 0.0003
            if i // 1448 % 2:
                f.ackit(0)
        f.ackit(0)
        f.t += random.uniform(0.3, 1.7) * stay
    f.close()
    return f


def lines(t, c, s, port, msgs, rtt=0.003, close=True, gap=0.05):
    """a protocol of text lines: (who, bytes). who: 0 the client, 1 the server"""
    f = Tcp(t, c, s, port, rtt).open()
    for w, b in msgs:
        for i in range(0, len(b), 1448):
            f.send(w, b[i : i + 1448])
            f.t += 0.0003
        f.t += rtt / 2 + 0.0008
        f.ackit(1 - w)
        f.t += random.uniform(0.4, 1.6) * gap
    if close:
        f.close()
    return f
