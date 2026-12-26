"""Packet building helpers. Only private and documentation addresses (RFC 5737)."""

import random, struct, gzip, sys
from scapy.all import *

OUT = []
SNAP = 200
GW = '02:00:00:00:00:01'


def mac(ip):
    h = [int(x) for x in ip.split('.')]
    return '02:42:%02x:%02x:%02x:%02x' % tuple(h)


IDS = {}


def ipid(s):
    IDS[s] = (IDS.get(s, random.randint(1000, 40000)) + 1) & 0xFFFF or 1
    return IDS[s]


def put(t, p):
    OUT.append((t, bytes(p), len(p)))


def ip(s, d, ttl=64):
    return Ether(src=mac(s), dst=mac(d)) / IP(src=s, dst=d, ttl=ttl, id=ipid(s))


def pad(n):
    return (
        b'\x17\x03\x03' + bytes(random.getrandbits(8) for _ in range(min(n, 190))) + b'\0' * max(0, n - 193)
        if n > 3
        else b'\0' * n
    )


def hello(sni):
    n = sni.encode()
    e = struct.pack('>HHHBH', 0, len(n) + 5, len(n) + 3, 0, len(n)) + n
    b = (
        b'\x03\x03'
        + random.randbytes(32)
        + b'\0'
        + struct.pack('>H', 4)
        + b'\x13\x01\xc0\x2f'
        + b'\x01\0'
        + struct.pack('>H', len(e))
        + e
    )
    h = b'\x01' + struct.pack('>I', len(b))[1:] + b
    return b'\x16\x03\x01' + struct.pack('>H', len(h)) + h


def shello(ver=0x0303):
    b = struct.pack('>H', ver) + random.randbytes(32) + b'\0\xc0\x2f\0'
    h = b'\x02' + struct.pack('>I', len(b))[1:] + b
    return b'\x16' + struct.pack('>H', ver) + struct.pack('>H', len(h)) + h


OPT = [('MSS', 1460), ('SAckOK', b''), ('NOP', None), ('WScale', 7)]


class Tcp:
    def __init__(s, t, c, d, port, rtt=0.012, opt=OPT, sttl=None, cttl=None):
        pv = lambda x: x.startswith(('10.', '192.168.', '172.16.'))
        sttl = sttl or (63 if pv(d) else 52)
        cttl = cttl or (64 if pv(c) else 51)
        s.o = opt
        s.st = sttl
        s.ct = cttl
        s.t = t
        s.c = c
        s.d = d
        s.cp = random.randint(49200, 64900)
        s.p = port
        s.r = rtt
        s.q = [random.randrange(2**32), random.randrange(2**32)]

    def raw(s, w, fl, data=b'', seq=None, ack=None, win=None, t=None, ttl=None):
        a, b, x, y = (s.c, s.d, s.cp, s.p) if w == 0 else (s.d, s.c, s.p, s.cp)
        p = ip(a, b, ttl or (s.ct if w == 0 else s.st)) / TCP(
            sport=x,
            dport=y,
            flags=fl,
            seq=s.q[w] if seq is None else seq,
            ack=(s.q[1 - w] if ack is None else ack) if 'A' in fl else 0,
            window=win if win is not None else (501 if w == 0 else 1024),
            options=s.o if 'S' in fl else [],
        )
        put(s.t if t is None else t, p / Raw(data) if data else p)

    def open(s):
        s.raw(0, 'S')
        s.q[0] = (s.q[0] + 1) % 2**32
        s.t += s.r * random.uniform(0.9, 1.1)
        s.raw(1, 'SA')
        s.q[1] = (s.q[1] + 1) % 2**32
        s.t += 0.0003
        s.raw(0, 'A')
        s.t += 0.0004
        return s

    def send(s, w, data):
        s.raw(w, 'PA', data)
        s.q[w] = (s.q[w] + len(data)) % 2**32

    def ackit(s, w):
        s.raw(w, 'A')

    def req(s, a, b, think=0.02):
        s.send(0, a)
        s.t += s.r + think
        n = b if isinstance(b, int) else 0
        if n:
            k = 0
            while n > 0:
                s.send(1, pad(min(n, 1448)))
                n -= 1448
                s.t += 0.0004
                k += 1
                if k % 2 == 0 or n <= 0:
                    s.t += 0.0001
                    s.ackit(0)
        else:
            s.send(1, b)
            s.t += 0.0004
            s.ackit(0)
        s.t += 0.002

    def close(s):
        s.raw(0, 'FA')
        s.q[0] += 1
        s.t += s.r
        s.raw(1, 'FA')
        s.q[1] += 1
        s.t += 0.0003
        s.raw(0, 'A')


def dns(t, c, srv, name, a=None, rc=0, rt=0.004, drop=False):
    i = random.randrange(65536)
    sp = random.randint(50000, 64000)
    put(t, ip(c, srv) / UDP(sport=sp, dport=53) / DNS(id=i, rd=1, qd=DNSQR(qname=name)))
    if drop:
        return
    q = DNS(
        id=i, qr=1, rd=1, ra=1, rcode=rc, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=a, ttl=60) if a else None
    )
    put(t + rt, ip(srv, c) / UDP(sport=53, dport=sp) / q)


N1, N2 = '192.168.10.2', '192.168.10.3'
sites = [
    ('portal.example.com.br', '198.51.100.20'),
    ('api.example.com.br', '198.51.100.21'),
    ('cdn.example.net', '198.51.100.80'),
    ('mail.example.com.br', '198.51.100.25'),
    ('login.example.org', '203.0.113.40'),
    ('git.example.net', '203.0.113.12'),
]
clients = ['192.168.10.%d' % x for x in (21, 22, 23, 24, 31, 33, 35, 57)]
END = 88


def save(path, T0=1797940800, snap=None):
    global OUT
    snap = snap or SNAP
    o = sorted(OUT, key=lambda x: x[0])
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, snap, 1))
        for t, b, l in o:
            f.write(struct.pack('<IIII', T0 + int(t), int((t % 1) * 1e6), min(l, snap), l) + b[:snap])
    n = len(OUT)
    OUT.clear()
    return n


def ntp(t, c, s, off=0, st=2, T0=1797940800):
    put(t, ip(c, s) / UDP(sport=123, dport=123) / Raw(b'\x23' + b'\0' * 47))
    put(
        t + 0.001,
        ip(s, c)
        / UDP(sport=123, dport=123)
        / Raw(
            b'\x24'
            + bytes([st])
            + b'\x06\xe9'
            + b'\0' * 8
            + b'\xc0\0\x02\x01'
            + b'\0' * 24
            + struct.pack('>II', int(T0 + t + off) + 2208988800, int(((t + off) % 1) * 2**32))
        ),
    )


def route(lan='192.168.10.', gm='02:aa:00:00:00:01'):
    """inter-network traffic leaves through the gateway: use its MAC for the remote side, as a LAN capture would see"""
    g = bytes.fromhex(gm.replace(':', ''))
    for i, (t, b, l) in enumerate(OUT):
        if b[12:14] != b'\x08\0':
            continue
        s = '.'.join(map(str, b[26:30]))
        d = '.'.join(map(str, b[30:34]))
        x, y = s.startswith(lan), d.startswith(lan)
        if x and not y:
            OUT[i] = (t, g + b[6:], l)
        elif y and not x:
            OUT[i] = (t, b[:6] + g + b[12:], l)
        elif not x and not y and not b[0] & 1:
            OUT[i] = (t, g + b[6:], l)


def dress(windows, linux=(), lan='192.168.10.', gm='02:aa:00:00:00:01'):
    """gives the hosts of an example the marks real ones have: vendor prefix, starting TTL and the way Windows opens a connection"""
    hx = lambda ip: bytes.fromhex(mac(ip).replace(':', ''))
    W = set(windows)
    M = {hx(i): bytes.fromhex('1866da') + hx(i)[3:] for i in W if i.startswith(lan)}
    M.update({hx(i): bytes.fromhex('005056') + hx(i)[3:] for i in linux})
    M[bytes.fromhex(gm.replace(':', ''))] = bytes.fromhex('001b54aa0001')

    def ck(b):
        n = (
            sum(struct.unpack('>%dH' % (len(b) // 2), b))
            if len(b) % 2 == 0
            else sum(struct.unpack('>%dH' % ((len(b) + 1) // 2), b + b'\0'))
        )
        n = (n & 65535) + (n >> 16)
        n = (n & 65535) + (n >> 16)
        return struct.pack('>H', ~n & 65535)

    for i, (t, b, l) in enumerate(OUT):
        for o in (0, 6, 22, 32, 70):  # Ethernet, ARP and the client address in DHCP
            if b[o : o + 6] in M and (
                o < 12 or o in (22, 32) and b[12:14] == b'\x08\x06' or o == 70 and b[34:38] in (b'\0D\0C', b'\0C\0D')
            ):
                b = b[:o] + M[b[o : o + 6]] + b[o + 6 :]
        if b[12:14] == b'\x08\0' and '.'.join(map(str, b[26:30])) in W and b[14] == 0x45:
            b = bytearray(b)
            b[22] = {64: 128, 63: 127}.get(b[22], b[22])
            b[24:26] = b'\0\0'
            b[24:26] = ck(bytes(b[14:34]))
            if b[23] == 6 and b[47] & 0x3F == 2 and b[46] >> 4 == 8:
                b[48:50] = struct.pack('>H', 64240)
                b[54:66] = bytes([2, 4, 5, 0xB4, 1, 3, 3, 8, 1, 1, 4, 2])
                b[50:52] = b'\0\0'
                b[50:52] = ck(bytes(b[26:34]) + struct.pack('>HH', 6, len(b) - 34) + bytes(b[34:]))
            b = bytes(b)
        OUT[i] = (t, b, l)
