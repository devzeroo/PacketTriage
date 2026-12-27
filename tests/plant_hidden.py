"""Data hidden in the headers: letters in the first number of TCP and in the number of the IP packet, fields that should be empty,
and the knock of SYNful Knock. Imported at the end of plant.py, and uses its helpers. No text here is of a real system."""

import sys, random, base64, codecs

P = sys.modules['__main__']
globals().update({k: v for k, v in vars(P).items() if not k.startswith('__')})
random.seed(23)
OUTSIDE = '203.0.113.99'
NOTE = b'exercise: user=ana.lima; host=files-01; the quick brown fox jumps over the lazy dog'
ROT = codecs.encode(NOTE.decode(), 'rot13').encode()
B64 = base64.b64encode(NOTE)
HEX = NOTE[:40].hex().encode()
SEALED = base64.b64encode(random.randbytes(60))


def word(b, n):  # the letters as the numbers that will carry them. A space fills the last one
    return [int.from_bytes(b[i : i + n].ljust(n), 'big') for i in range(0, len(b), n)]


def dial(L, back=0, step=2.0, port=443, flags='S'):  # one connection for each number, refused by the other side
    for k, v in enumerate(L):
        f = Tcp(1 + k * step, C, OUTSIDE, port, 0.03)
        f.q[back] = v
        f.raw(0, flags)
        f.q[0] = (f.q[0] + 1) % 2**32
        f.raw(1, 'SA' if back else 'RA', t=f.t + 0.03)


def stamp(L, step=0.5):  # one small datagram for each number
    for k, v in enumerate(L):
        x = ip(C, OUTSIDE)
        x[IP].id = v
        put(1 + k * step, x / UDP(sport=40123, dport=5000) / Raw(b'status ok'))


# letters in the first number of each connection
for n, b in (
    ('', NOTE),
    ('--rot13', ROT),
    ('--base64', B64),
    ('--hexadecimal', HEX),
    ('--encrypted-and-then-base64', SEALED),
):
    dial(word(b, 4))
    case('isn-text' + n, fin=100)
dial([c << 24 for c in NOTE[:30]])  # one letter in each connection, as the oldest tools do
case('isn-text--one-letter-at-a-time', fin=100)
dial(word(NOTE, 4), back=1)
case('isn-text--in-the-answers', fin=100)

dial([random.randrange(2**32) for _ in range(400)], step=0.2)
near('isn-text--random-numbers', fin=100)
dial([0x6B657930 + (k & 7) for k in range(40)], step=0.2)  # a scanner writes the number of the attempt in the last bits
near('isn-text--scanner-with-almost-the-same-number', fin=100)
dial([0x61616161 + k * 0x00010101 for k in range(24)])  # an old system adds a little for each connection
near('isn-text--counter-that-goes-by-letters', fin=100)
dial([v if k % 5 < 4 else random.randrange(2**31, 2**32) for k, v in enumerate(word(NOTE * 2, 4))])
near('isn-text--four-in-a-row-by-chance', fin=100)

# letters in the number of the packet
for n, b in (('', NOTE), ('--base64', B64), ('--rot13', ROT), ('--hexadecimal', HEX)):
    stamp(word(b, 2))
    case('ipid-text' + n, fin=60)
stamp([c << 8 for c in NOTE[:40]])
case('ipid-text--one-letter-at-a-time', fin=60)

stamp([0x4120 + k for k in range(90)])
near('ipid-text--counter-that-goes-by-letters', fin=60)
stamp([(0x6B25 if k % 2 else 0x4131) + k // 2 for k in range(80)])
near('ipid-text--two-counters-mixed', fin=60)
stamp([((0x20 + k) << 8) | 0x41 for k in range(90)])
near('ipid-text--counter-with-the-bytes-changed', fin=60)
stamp([random.randrange(65536) for _ in range(3000)], step=0.01)
near('ipid-text--random-numbers', fin=60)


# fields that should be empty
def fields(n, **k):
    f = Tcp(1, C, OUTSIDE, 80, 0.03).open()
    for i in range(n):
        x = {a: v(i) for a, v in k.items()}
        f.t += 0.2
        p = ip(C, OUTSIDE) / TCP(sport=f.cp, dport=80, flags=x.pop('fl', 'PA'), seq=f.q[0], ack=f.q[1], window=501, **x)
        put(f.t, p / Raw(b'ping'))
        f.q[0] += 4
        f.t += 0.03
        f.ackit(1)
    f.close()


L = word(NOTE, 2)
fields(20, urgptr=lambda i: L[i])
case('tcp-rsvd')
fields(20, reserved=lambda i: 1 + NOTE[i] % 7)
case('tcp-rsvd--reserved-bits')
fields(4, urgptr=lambda i: L[i])
near('tcp-rsvd--four-packets')
fields(20, urgptr=lambda i: 7)
near('tcp-rsvd--always-the-same-value')
fields(20, urgptr=lambda i: 1 + i % 4, fl=lambda i: 'PAU')
near('tcp-rsvd--urgent-data')
fields(20, fl=lambda i: ('PA', 'PAE', 'PACN', 'PAECN')[i % 4])
near('tcp-rsvd--congestion-marks')


# the knock: the sequence is 0xC123D ahead of the number that it confirms
def knock(gap, answer):
    f = Tcp(1, '198.51.100.66', '203.0.113.1', 80, 0.03)
    a = 0x1A2B3C4D
    x = ip(f.c, f.d) / TCP(sport=f.cp, dport=80, flags='S', seq=a + gap, ack=a, window=8192)
    put(1, x)
    s, u = (a, 1) if answer else (0x5D0C77A1, 0)
    o = [('MSS', 1460), ('NOP', None), ('NOP', None), ('SAckOK', b''), ('NOP', None), ('WScale', 5)]
    x = ip(f.d, f.c) / TCP(sport=80, dport=f.cp, flags='SA', seq=s, ack=a + gap + 1, window=4128, urgptr=u, options=o)
    put(1.03, x)
    put(1.06, ip(f.c, f.d) / TCP(sport=f.cp, dport=80, flags='A', seq=a + gap + 1, ack=s + 1, window=8192))


knock(0xC123D, 1)
case('synful')
knock(0xC123D, 0)
case('synful--only-the-knock')
knock(0xC123C, 0)
near('synful--one-less')
