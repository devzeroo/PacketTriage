"""Pairs around a limit that the other captures do not come close to: with the first value the signature speaks, with the second it is quiet.
Imported at the end of plant.py, and uses its helpers and the ones of plant_net.py."""

import sys, random, plant_net

P = sys.modules['__main__']
globals().update({k: v for k, v in vars(P).items() if not k.startswith('__')})
globals().update({k: v for k, v in vars(plant_net).items() if not k.startswith('__')})
random.seed(17)


def pair(sig, over, under, f, a, b, fin=30):
    f(a)
    case(sig + '--just-above-' + over, fin=fin)
    f(b)
    near(sig + '--just-below-' + under, fin=fin)


# rates
def order(k):
    plant_net.gen.OUT.clear()
    P.bulk(9089, 600, swap=range(20, 20 + k * 30, 30))


pair('tcp-ooo', 'one-in-a-hundred', 'one-in-a-hundred', order, 8, 5)


def lose(k):
    P.bulk(9087, 600, resent=range(20, 20 + k * 40, 40))


pair('tcp-loss', 'one-in-a-hundred', 'one-in-a-hundred', lose, 9, 4)


def voice(k):
    for d, (a, b, sp, dp) in enumerate([(C, S, 16000, 16002), (S, C, 16002, 16000)]):
        for i in range(700):
            if not d and i in {60 + j * 60 for j in range(k)}:
                continue
            put(
                1 + i * 0.02,
                ip(a, b)
                / UDP(sport=sp, dport=dp)
                / Raw(b'\x80\0' + struct.pack('>HII', i + 100, i * 160, 77) + b'\xd5' * 160),
            )


pair('voip-loss', 'one-in-a-hundred', 'one-in-a-hundred', voice, 9, 5)


def shake(j):
    P.rtp(1, C, S, 300, 0, j)
    P.rtp(1, S, C, 300, 0, 0, 16002, 16000)


pair('voip-jit', '30-ms', '30-ms', shake, 0.085, 0.045)
pair(
    'voip-oneway',
    '100-packets-of-the-answer',
    '100-packets-of-the-answer',
    lambda n: P.rtp(1, S, C, n, 0, 0, 16002, 16000),
    130,
    80,
)
pair(
    'beacon',
    'the-variation-of-a-clock',
    'the-variation-of-a-clock',
    lambda j: visits([1 + k * 60 + 60 * j * sum((-1, -0.5, 0, 0.5, 1)[i % 5] for i in range(k)) for k in range(10)]),
    0.12,
    0.2,
    fin=700,
)


# times
def date(d):
    P.tls(1, 1, extra=P.crt(b'250101000000Z', d))


pair('tls-soon', 'a-month', 'a-month', date, b'270115000000Z', b'270130000000Z')
pair('ntp-off', '2-s', '2-s', lambda o: P.ntp(1, C, S, off=o), 2.7, 1.4)


def guess(gap, up=200, stay=0):
    for k in range(10):
        f = Tcp(1 + k * gap, C, S, 22).open()
        f.req(b'SSH-2.0-x\r\n', b'SSH-2.0-y\r\n')
        f.req(pad(200), pad(up))
        f.t += stay
        f.close()


pair('brute', 'ten-in-half-an-hour', 'ten-in-half-an-hour', guess, 150, 240, fin=2300)
guess(20, 1100 * 12)
case('brute--just-below-20-kB-each')
guess(20, 2000 * 12)
near('brute--just-above-20-kB-each')
guess(30, 200, 12)
case('brute--just-below-15-s-each', fin=330)
guess(30, 200, 18)
near('brute--just-above-15-s-each', fin=330)


def forge(gap):
    i = 77
    n = 'bank.example.com'
    qd = DNSQR(qname=n)
    udp(1, C, N1, 50777, 53, bytes(DNS(id=i, rd=1, qd=qd)))
    [
        udp(1.004 + k * gap, N1, C, 53, 50777, bytes(DNS(id=i, qr=1, qd=qd, an=DNSRR(rrname=n, rdata=a))))
        for k, a in enumerate(['198.51.100.9', '203.0.113.7'])
    ]


def wait(s):
    f = Tcp(1, C, S, 80, 0.004).open()
    f.send(0, b'GET /a HTTP/1.1\r\nHost: app.example.local\r\n\r\n')
    f.t += 0.004
    f.ackit(1)
    okc(1 + s, 8443)


wait(9.5)
save(D + 'app-none--just-above-8-s.pcap', snap=1600)
wait(6.5)
save(NEAR + 'app-none--just-below-8-s.pcap', snap=1600)


# counts and sizes
def flood(n):
    for k in range(n):
        f = Tcp(1 + k * 0.02, '203.0.113.%d' % (10 + k % 3), S, 443)
        f.raw(0, 'S')
        f.q[0] += 1
        f.raw(1, 'SA', t=f.t + 0.001)


pair('syn-flood', '100-from-three-addresses', '100-from-three-addresses', flood, 120, 80)


def tunnel(n):
    for k in range(30):
        put(1 + k * 0.5, ip(C, E1) / ICMP(type=8, id=9, seq=k) / Raw(P.hid(k, 0)[:n]))
        put(1.03 + k * 0.5, ip(E1, C) / ICMP(type=0, id=9, seq=k) / Raw(P.hid(k, 1)[:n]))


pair('icmp-tun', '200-bytes', '200-bytes', tunnel, 240, 160)
pair(
    'isis-mtu',
    '8-bytes',
    '8-bytes',
    lambda d: [(isi(1 + k * 5, 0, size=1497), isi(3 + k * 5, 1, size=1497 - d)) for k in range(3)],
    10,
    6,
)


def tries(n):
    [conv(1 + k * 0.5, 445, [(0, P.nt3('ana', 150)), (1, P.smb2(0xC000006D))]) for k in range(n)]


pair('ntlm-spray', 'ten-of-one-user', 'ten-of-one-user', tries, 12, 8)


def reply(t, name, c, s, sp, ty, an):
    i = random.randrange(65536)
    qd = DNSQR(qname=name, qtype=ty)
    put(t, ip(c, s) / UDP(sport=sp, dport=53) / DNS(id=i, rd=1, qd=qd))
    put(t + 0.004, ip(s, c) / UDP(sport=53, dport=sp) / DNS(id=i, qr=1, rd=1, ra=1, qd=qd, an=an))


def resolver(n, srv):
    [
        reply(
            1 + k * 0.1,
            'n%d.example.org' % (k % n),
            N1,
            '203.0.113.%d' % (50 + k % srv),
            53053,
            'A',
            DNSRR(rrname='n%d.example.org' % (k % n), rdata=E2, ttl=300),
        )
        for k in range(50)
    ]


resolver(12, 3)
case('dns-port--just-above-ten-names')
resolver(7, 3)
near('dns-port--just-below-ten-names')
resolver(50, 2)
near('dns-port--two-servers')


def names(n):
    [
        reply(
            1 + k * 0.05,
            'example%d.org' % (k % n),
            E1,
            '203.0.113.53',
            50000 + k,
            'TXT',
            DNSRR(rrname='example%d.org' % (k % n), type='TXT', rdata=['x' * 250] * 5, ttl=60),
        )
        for k in range(40)
    ]


pair('dns-amp', 'the-same-three-names', 'five-names', names, 3, 5)
probe(503, [5, 5.4] * 5)
case('lb-probe--almost-a-clock', fin=70)
probe(503, [5, 6, 4.2, 5, 6.2, 5, 4, 5, 5.9, 5])
near('lb-probe--almost-a-clock', fin=70)
chg(110, 3)
case('smb-mass-write--just-above-three-folders')
chg(110, 2)
near('smb-mass-write--two-folders')
upload = lambda up, down: conv(
    1, 7788, [(0, pad(1400)) for _ in range(up)] + [(1, pad(1400)) for _ in range(down)], s=E1
)
upload(80, 1)
case('odd-up--just-above-100-kB')
upload(62, 1)
near('odd-up--just-below-100-kB')
upload(130, 22)
case('odd-up--just-above-five-times')
upload(130, 34)
near('odd-up--just-below-five-times')
sends(every, 12, 2)
case('exfil--just-above-10-MB')
sends(every, 9, 1)
near('exfil--just-below-10-MB')
pair('dns-poison', '5-s', '5-s', forge, 4, 6.5)


def both(gap):
    asks(1, 'files01', 71)
    said(1.002, W2, 'files01', W2, 71)
    said(1.002 + gap, W1, 'files01', W1, 71)


pair('name-conflict-local', '2-s', '2-s', both, 1.6, 2.6)


def guessed(each, last, stay=0, hold=0):  # twelve tries of these many bytes, and then one session that is larger
    for k in range(13):
        f = Tcp(1 + k * 25, C, S, 22).open()
        f.req(b'SSH-2.0-x\r\n', b'SSH-2.0-y\r\n')
        f.req(pad(200), pad(each if k < 12 else last))
        f.t += stay if k < 12 else hold
        f.close()


guessed(7500, 36000)
case('login-won--just-above-30-kB', fin=340)
guessed(7500, 25000)
near('login-won--just-below-30-kB', fin=340)
guessed(11000, 60000)
near('login-won--tries-just-above-9-kB', fin=340)
guessed(300, 6000, 12, 36)
case('login-won--tries-just-below-15-s', fin=390)
guessed(300, 6000, 18, 36)
near('login-won--tries-just-above-15-s', fin=390)
guessed(300, 6000, 0, 24)
near('login-won--session-just-below-30-s', fin=390)


def note(n):
    chg(n, n, act=2, name='docs\\team%02d\\how-to-restore%.0s.txt')


pair('smb-ransom', 'eight-folders', 'eight-folders', note, 10, 6)
conv(
    1,
    445,
    nego(3)
    + edits(40, 10, act=2, name='src\\part%02d\\file%04d.ts')
    + edits(10, 10, act=2, name='src\\part%02d\\package%.0s.json', mids=400),
)
near('smb-ransom--copy-of-a-project')
sends(every, 27, 2)
case('exfil--uploads-just-below-2-MB')
sends(every, 38, 2)
near('exfil--uploads-just-above-2-MB')


def shared(n, gap):
    [sends([1 + gap * k], n, 3, s, '203.0.113.%d' % (20 + k)) for k, s in enumerate(PL)]


shared(60, 200)
case('exfil--shared-just-above-20-MB')
shared(46, 200)
near('exfil--shared-just-below-20-MB')
shared(80, 650)
case('exfil--shared-in-just-less-than-an-hour')
shared(80, 1000)
near('exfil--shared-in-more-than-an-hour')


def big_page(n):
    [web(1 + k * 5, '/health', 503, body=b'x' * n, s=S2, port=8080, c='10.20.0.5') for k in range(10)]


pair('lb-probe', 'a-small-answer', 'a-small-answer', big_page, 15000, 26000, fin=70)


def low(port):
    conv(1, port, [(0, pad(1400)) for _ in range(130)] + [(1, pad(100))], s=E1)


pair('odd-up', 'the-ports-of-the-system', 'the-ports-of-the-system', low, 1100, 900)


def oneside(n):  # n of three conversations show only the client
    for k in range(3):
        mark = len(gen.OUT)
        okc(1 + k, 8000 + k, n=2)
        k < n and gen.OUT.__setitem__(
            slice(mark, None), [x for x in gen.OUT[mark:] if IP in Ether(x[1]) and Ether(x[1])[IP].src == C]
        )


oneside(2)
save(D + 'cap-oneway--just-above-six-in-ten.pcap', snap=1600)
oneside(1)
save(NEAR + 'cap-oneway--just-below-six-in-ten.pcap', snap=1600)

# the same faults over IPv6
A6, B6, R6 = '2001:db8:1::21', '2001:db8:2::80', '2001:db8:1::1'
m6 = lambda a: '02:06:00:00:00:%02x' % (sum(a.encode()) & 255)
p6 = lambda a, b, h=64: Ether(src=m6(a), dst=m6(b)) / IPv6(src=a, dst=b, hlim=h)


def echo(ans):
    for k in range(6):
        put(1 + k, p6(A6, B6) / ICMPv6EchoRequest(id=5, seq=k, data=b'a' * 32))
        ans and put(1.01 + k, p6(B6, A6) / ICMPv6EchoReply(id=5, seq=k, data=b'a' * 32))


echo(0)
case('ping-dead--ipv6')
echo(1)
near('ping-dead+ping-loss--ipv6')
for k in range(4):
    x = p6(A6, B6, 9) / ICMPv6EchoRequest(id=5, seq=k, data=b'a' * 32)
    put(1 + k, x)
    put(1.01 + k, p6(R6, A6) / ICMPv6TimeExceeded() / x[IPv6])
case('route-loop--ipv6')
for k in range(6):
    x = p6(A6, B6, k + 1) / ICMPv6EchoRequest(id=5, seq=k, data=b'a' * 32)
    put(1 + k, x)
    put(1.01 + k, p6('2001:db8:%x::1' % (k + 9), A6) / ICMPv6TimeExceeded() / x[IPv6])
case('route-trace--ipv6')
