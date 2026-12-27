"""Plants one fault per capture: tests/captures/<signature>.pcap must trigger <signature>."""

import os, sys, hashlib

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'examples'))
from gen import *
import gen

random.seed(3)
D = os.path.join(os.path.dirname(__file__), 'captures', '')
os.makedirs(D, exist_ok=True)
C, S = '192.168.10.21', '10.20.0.80'
W = []


def end(t=30):  # ends the capture away from the fault, with healthy traffic
    for k in range(4):
        f = Tcp(t + k, '192.168.10.99', '10.20.9.9', 443, 0.004).open()
        f.req(pad(300), pad(500), 0.01)
        f.close()


def case(n, snap=None, fin=30):
    end(fin)
    save(D + n + '.pcap', snap=snap)


def okc(t, port=8000, s=S, c=C, rtt=0.004, n=1, **k):
    f = Tcp(t, c, s, port, rtt, **k).open()
    for _ in range(n):
        f.req(pad(200), pad(300), 0.01)
    f.close()


def again(x):
    pad(len(x) - 3)
    return x  # what is sent again is the same data. The draw is thrown away, so that the captures after this one stay as they were


REASON = {
    400: 'Bad Request',
    405: 'Method Not Allowed',
    408: 'Request Timeout',
    413: 'Content Too Large',
    302: 'Found',
    401: 'Unauthorized',
    404: 'Not Found',
    429: 'Too Many Requests',
    500: 'Internal Server Error',
    503: 'Service Unavailable',
    504: 'Gateway Timeout',
}


def http(t, st, url='/a', hdr='', c=C, s=S, port=80, close=True):
    f = Tcp(t, c, s, port, 0.004).open()
    f.send(0, ('GET %s HTTP/1.1\r\nHost: app.example.local\r\n%s\r\n' % (url, hdr)).encode())
    f.t += 0.02
    f.send(
        1,
        (
            'HTTP/1.1 %s %s\r\n%sContent-Length: 0\r\n\r\n'
            % (st, REASON.get(st, 'OK'), 'Location: /x\r\n' if 300 <= st < 400 else '')
        ).encode(),
    )
    f.t += 0.001
    f.ackit(0)
    f.close()


def whole(
    b,
):  # the reply says its size, as real servers do. Without it, Wireshark only shows the reply when the connection closes
    h, x, body = b.partition(b'\r\n\r\n')
    return (
        b
        if not x or not re.match(rb'HTTP/1\.[01] [2-5]', b) or re.search(rb'(?i)content-length|transfer-encoding', h)
        else h + b'\r\nContent-Length: %d' % len(body) + x + body
    )


def srv(t, port, cd, sd):
    sd = whole(sd)
    f = Tcp(t, C, S, port, 0.004).open()
    f.send(0, cd)
    f.t += 0.01
    f.send(1, sd)
    f.t += 0.001
    f.ackit(0)
    f.close()


# connection
f = Tcp(1, C, S, 5432)
[f.raw(0, 'S', t=1 + d) for d in (0, 1, 3)]
okc(2, 22)
case('tcp-timeout')
for p in (80, 443):
    f = Tcp(1, C, S, p)
    [f.raw(0, 'S', t=1 + d) for d in (0, 1, 3)]
case('tcp-host')
okc(1)
f = Tcp(3, C, S, 8000)
[f.raw(0, 'S', t=3 + d) for d in (0, 1, 3)]
case('tcp-interm')
f = Tcp(1, C, S, 81)
f.raw(0, 'S')
f.q[0] += 1
f.t += 0.002
f.raw(1, 'RA', seq=0)
case('tcp-refused')
f = Tcp(1, C, S, 82)
f.raw(0, 'S')
f.q[0] += 1
[f.raw(1, 'SA', t=1.01 + d) for d in (0, 1, 3)]
case('tcp-half')
f = Tcp(1, C, S, 83).open()
f.send(0, pad(200))
f.t += 0.5
f.raw(1, 'RA')
case('tcp-reset')
f = Tcp(1, C, S, 84).open()
f.req(pad(200), pad(300))
f.send(0, pad(200))
f.t += 0.01
f.raw(1, 'RA', ttl=61)
case('tcp-rst-ttl')
f = Tcp(1, C, S, 1521).open()
f.req(pad(200), pad(300))
f.t += 900
x = pad(100)
[f.raw(0, 'PA', again(x) if d else x, t=f.t + d) for d in (0, 0.3, 0.9, 2)]
case('tcp-idle', fin=930)
f = Tcp(1, C, S, 85).open()
f.req(pad(200), pad(300))
[f.raw(0, 'A', b'\0', seq=f.q[0] - 1, t=f.t + 5 * k) for k in range(1, 5)]
case('tcp-kadead')
for k in range(6):
    f = Tcp(1 + k, C, S, 86).open()
    f.close()
case('tcp-empty')
# performance
f = Tcp(1, C, S, 87, 0.006).open()
for i in range(150):
    s = f.q[1]
    if i % 20 == 9:
        f.q[1] += 1448
        f.raw(0, 'A', ack=s)
        for _ in range(3):
            f.t += 0.001
            f.send(1, pad(1448))
            f.raw(0, 'A', ack=s, t=f.t + 0.0002)
        f.t += 0.01
        f.raw(1, 'A', pad(1448), seq=s)
        f.t += 0.001
        f.ackit(0)
    else:
        f.send(1, pad(1448))
        f.t += 0.001
        f.ackit(0)
    f.t += 0.005
f.close()
case('tcp-loss')
f = Tcp(1, C, S, 88 if 0 else 9088, 0.006).open()
f.req(pad(100), pad(200))
s = f.q[0]
x = pad(300)
[f.raw(0, 'PA', again(x) if d else x, seq=s, t=f.t + d) for d in (0, 0.3, 0.9, 2.1, 4.5)]
case('tcp-stuck')
f = Tcp(1, C, S, 9089, 0.006).open()
for i in range(120):
    if i % 12 == 5:
        s = f.q[1]
        f.raw(1, 'A', pad(1448), seq=s + 1448)
        f.raw(1, 'A', pad(1448), seq=s, t=f.t + 0.0004)
        f.q[1] += 2896
    else:
        f.send(1, pad(1448))
    f.t += 0.001
    f.ackit(0)
    f.t += 0.005
f.close()
case('tcp-ooo')
f = Tcp(1, C, S, 9090, 0.006).open()
for i in range(60):
    s = f.q[1]
    x = pad(1448)
    f.send(1, x)
    f.t += 0.001
    f.ackit(0)
    f.t += 0.02
    if i % 8 == 3:
        f.raw(1, 'A', again(x), seq=s)
        f.t += 0.02
f.close()
case('tcp-spur')
f = Tcp(1, C, S, 9091, 0.003).open()
f.send(0, pad(1448))
f.t += 0.001
f.raw(1, 'A', win=0)
f.t += 1
f.raw(1, 'A', win=900)
f.close()
case('tcp-zero')
f = Tcp(1, C, S, 9093, 0.003).open()
for i in range(8):
    f.send(0, pad(80))
    f.t += 0.2
    f.ackit(1)
    f.t += 0.0005
f.req(pad(80), pad(80))
f.close()
case('tcp-dack')
f = Tcp(1, C, S, 9094, 0.03, opt=[('MSS', 1460)]).open()
for i in range(800):
    f.send(1, pad(1448))
    f.t += 0.0005
    (f.ackit(0) if i % 2 else None)
f.close()
case('tcp-nows')
okc(1, 9095, rtt=0.35)
case('rtt-high')
for k in range(8):
    okc(1 + k, 9096, rtt=0.004 if k != 5 else 0.19)
case('rtt-jit')
# MTU
f = Tcp(1, C, S, 9097).open()
big = ip(C, S) / TCP(sport=f.cp, dport=9097, flags='PA', seq=f.q[0], ack=f.q[1]) / Raw(pad(1460))
put(f.t, big)
put(f.t + 0.01, ip('10.20.0.1', C, 63) / ICMP(type=3, code=4, nexthopmtu=1400) / Raw(bytes(big[IP])[:28]))
case('mtu-icmp')
f = Tcp(1, C, S, 9098).open()
f.req(pad(200), pad(200))
f.req(pad(200), pad(200))
s = f.q[0]
x = pad(1448)
[f.raw(0, 'A', again(x) if d else x, seq=s, t=f.t + d) for d in (0, 0.3, 0.9, 2.1, 4.5)]
case('mtu-hole')
okc(1, 9099, opt=[('MSS', 1240), ('WScale', 7)])
case('mss-low')
for k in range(15):
    for fr in fragment(IP(src=C, dst=S, id=700 + k) / UDP(sport=2049, dport=9100) / Raw(b'x' * 3500), 1480):
        put(1 + k * 0.1, Ether(src=mac(C), dst=mac(S)) / fr)
case('ip-frag')
# application
f = Tcp(1, C, S, 9101).open()
f.req(pad(200), pad(300), 2.5)
f.close()
case('app-slow')
f = Tcp(1, C, S, 9102).open()
f.send(0, pad(200))
f.t += 0.01
f.ackit(1)
f.t += 10
f.close()
case('app-none')
http(1, 500)
case('http-500')
http(1, 504)
case('http-gw')
http(1, 503)
case('http-503')
http(1, 401)
case('http-auth')
[http(1 + k, 404) for k in range(4)]
case('http-404')
http(1, 429)
case('http-429')
[http(1 + k * 0.2, 302) for k in range(7)]
case('http-loop')
http(1, 200, hdr='Authorization: Basic dGVzdGU6dGVzdGU=\r\n')
case('clear-auth')
pg = lambda c, m: (
    b'E' + struct.pack('>I', 4 + len(b'SFATAL\0C' + c + b'\0M' + m + b'\0\0')) + b'SFATAL\0C' + c + b'\0M' + m + b'\0\0'
)
srv(1, 5432, b'\0\0\0\x20\0\x03\0\0user\0app\0\0', pg(b'28P01', b'password authentication failed for user "app"'))
case('db-auth')
srv(1, 3306, b'x' * 30, b'\x17\0\0\0\xff\x10\x04Too many connections')
case('db-full')
srv(1, 5432, b'Q\0\0\0\x0dselect\0', pg(b'42P01', b'relation "x" does not exist'))
case('db-err')


def smb2(st, resp=1, cmd=1):
    b = (
        b'\xfeSMB@\0\0\0'
        + struct.pack('<I', st)
        + bytes([cmd, 0, 1, 0])
        + struct.pack('<I', resp)
        + b'\0' * 44
        + (
            b'\x19\0\0\1' + b'\0' * 8 + b'\x58\0\0\0' + b'\0' * 8
            if not resp
            else b'\x09\0\0\0\x48\0\0\0'
            if st in (0, 0xC0000016)
            else b'\x09' + b'\0' * 8
        )
    )
    return b'\0' + struct.pack('>I', len(b))[1:] + b


srv(1, 445, smb2(0, 0), smb2(0xC000006D))
case('smb-logon')
srv(1, 445, b'\0\0\0\x23\xffSMBr' + b'\0' * 30, b'\0\0\0\x23\xffSMBr' + b'\0' * 30)
case('smb1')
srv(
    1,
    389,
    b'\x30\x1a\x02\x01\x01\x60\x15\x02\x01\x03\x04\x08cn=admin\x80\x06segred',
    b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x31\x04\0\x04\0',
)
case('ldap-auth')
put(1, ip(C, S) / UDP(sport=50001, dport=88) / Raw(b'\x6a' + b'\0' * 60))
put(
    1.01,
    ip(S, C)
    / UDP(sport=88, dport=50001)
    / Raw(
        b'\x7e\x3a\x30\x38\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\xa4\x11\x18\x0f20261222120000Z\xa5\x05\x02\x03\x01\0\0\xa6\x03\x02\x01\x25'
        + b'\0' * 10
    ),
)
case('krb-skew')
srv(1, 25, b'MAIL FROM:<a@example.com>\r\n', b'550 5.7.1 Relay denied\r\n')
case('smtp-rej')
put(1, ip(C, S) / UDP(sport=5060, dport=5060) / Raw(b'INVITE sip:100@example.com SIP/2.0\r\n\r\n'))
put(1.1, ip(S, C) / UDP(sport=5060, dport=5060) / Raw(b'SIP/2.0 503 Service Unavailable\r\n\r\n'))
case('sip-err')


# TLS
def tls(t, sd, ver=0x0303, name='app.example.com.br', alert=None, extra=b'', port=443):
    f = Tcp(t, C, S, port).open()
    f.send(0, hello(name))
    f.t += 0.01
    if sd:
        f.send(1, shello(ver) + extra)
        f.t += 0.001
        f.ackit(0)
    if alert:
        f.send(0, b'\x15\x03\x03\0\x02\x02' + bytes([alert]))
        f.t += 0.001
    if sd and not alert:
        f.req(pad(200), pad(300))
        f.close()
    elif alert:
        f.close()


tls(1, 1, alert=48)
case('tls-cert')
tls(1, 1, alert=40)
case('tls-hs')
f = Tcp(1, C, S, 443).open()
f.send(0, hello('x.example.com'))
f.t += 0.01
f.ackit(1)
case('tls-mute')
crt = lambda a, b: (
    b'\x16\x03\x03\x01\x00\x0b\0\0\xfc\0\0\xf9\0\0\xf6\x30\x82\0\xf2\x30\x1e\x17\x0d' + a + b'\x17\x0d' + b + b'\0' * 60
)
tls(1, 1, extra=crt(b'250101000000Z', b'261201000000Z'))
case('tls-exp', snap=1500)
tls(1, 1, extra=crt(b'250101000000Z', b'270105000000Z'))
case('tls-soon', snap=1500)
tls(1, 1, ver=0x0301)
case('tls-old')
f = Tcp(1, C, S, 8443).open()
f.req(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n', b'HTTP/1.1 400 Bad Request\r\n\r\n')
f.close()
case('tls-mix')
# DNS
for k in range(3):
    dns(1 + k, C, N2, 'a%d.example.com' % k, drop=True)
case('dns-none')
dns(1, C, N1, 'nao.example.com', rc=3)
case('dns-nx')
dns(1, C, N1, 'f.example.com', rc=2)
case('dns-fail')
dns(1, C, N1, 'r.example.com', rc=5)
case('dns-refused')
dns(1, C, N1, 'l.example.com', '10.1.1.1', rt=0.9)
case('dns-slow')
[dns(1 + k, C, N1, 'v%d.example.com' % k) for k in range(4)]
case('dns-empty')
put(1, ip(C, N1) / UDP(sport=50555, dport=53) / DNS(id=9, rd=1, qd=DNSQR(qname='g.example.com')))
put(1.01, ip(N1, C) / UDP(sport=53, dport=50555) / DNS(id=9, qr=1, tc=1, qd=DNSQR(qname='g.example.com')))
case('dns-trunc')
dns(1, C, N1, 's.example.local', '10.1.1.1')
dns(2, C, N2, 's.example.local', rc=3)
case('dns-split')
import base64

[
    dns(
        1 + k * 0.1,
        C,
        N1,
        base64.b32encode(random.randbytes(24)).decode().strip('=').lower() + '.t.example.com',
        '10.1.1.1',
    )
    for k in range(40)
]
case('dns-tun')


# ICMP and IP
def ue(t, code, proto='tcp', src='10.20.0.1', dst=S, dp=9103, ty=3):
    q = ip(C, dst) / (
        TCP(sport=50111, dport=dp, flags='S', options=OPT)
        if proto == 'tcp'
        else UDP(sport=50111, dport=dp) / Raw(b'x' * 20)
    )
    put(t, q)
    put(t + 0.005, ip(src, C, 63) / ICMP(type=ty, code=code) / Raw(bytes(q[IP])[:28]))


ue(1, 13)
case('icmp-filter')
ue(1, 1)
case('icmp-unreach')
ue(1, 3, 'udp', src=S, dp=514)
case('icmp-port')
[ue(1 + k, 0, ty=11, src=['10.20.0.1', '10.20.0.2'][k % 2]) for k in range(4)]
case('route-loop')
q = ip(C, '10.55.0.9') / UDP(sport=5000, dport=9104) / Raw(b'x' * 30)
for k in range(6):
    q[IP].ttl = 60 - 2 * k
    put(1 + k * 0.002, q)
case('route-loop2')
for k in range(5):
    q = ip(C, '198.51.100.9', k + 1) / ICMP(type=8, id=5, seq=k) / Raw(b'a' * 32)
    put(1 + k, q)
    put(1.01 + k, ip('10.9.%d.1' % k, C, 60) / ICMP(type=11, code=0) / Raw(bytes(q[IP])[:28]))
case('route-trace')
q = ip(C, S) / UDP(sport=5000, dport=9105) / Raw(b'x' * 30)
put(1, ip('192.168.10.1', C) / ICMP(type=5, code=1, gw='192.168.10.254') / Raw(bytes(q[IP])[:28]))
case('route-redir')
f = Tcp(1, C, S, 9106).open()
f.req(pad(99), pad(99))
f.st = 55
f.req(pad(99), pad(99))
f.close()
case('route-change')
for k in range(15):
    q = ip(C, S) / UDP(sport=5000, dport=9107) / Raw(b'x' * 30)
    q[IP].tos = 3
    put(1 + k * 0.1, q)
case('ip-ecn')
for k in range(5):
    q = ip(C, S) / UDP(sport=5000, dport=9108) / Raw(b'x' * 30)
    q[IP].chksum = 0x1234
    put(1 + k * 0.1, q)
case('ip-sum')


def ping(t, s, ok=True, q=0):
    put(t, ip(C, s) / ICMP(type=8, id=7, seq=q) / Raw(b'a' * 32))
    ok and put(t + 0.003, ip(s, C) / ICMP(type=0, id=7, seq=q) / Raw(b'a' * 32))


[ping(1 + k, S, False, k) for k in range(5)]
case('ping-dead')
[ping(1 + k, S, k % 3 > 0, k) for k in range(9)]
case('ping-loss')
put(1, ip(C, S) / UDP(sport=50123, dport=161) / Raw(b'0' * 40))
put(2, ip(C, S) / UDP(sport=50123, dport=161) / Raw(b'0' * 40))
case('udp-none')
# local network
B = 'ff:ff:ff:ff:ff:ff'
rq = lambda t, s, d: put(t, Ether(src=mac(s), dst=B) / ARP(op=1, hwsrc=mac(s), psrc=s, pdst=d))
rp = lambda t, s, m, d: put(t, Ether(src=m, dst=mac(d)) / ARP(op=2, hwsrc=m, psrc=s, hwdst=mac(d), pdst=d))
for k in range(3):
    rq(1 + k, C, '192.168.10.7')
    rp(1.001 + k, '192.168.10.7', '02:00:00:00:00:0a', C)
    rp(1.002 + k, '192.168.10.7', '02:00:00:00:00:0b', C)
case('arp-dup')
rp(1, '192.168.10.1', '02:00:00:00:00:0c', C)
rp(2, '192.168.10.8', '02:00:00:00:00:0c', C)
case('arp-multi')
[rq(1 + k, C, '192.168.10.9') for k in range(4)]
case('arp-none')
[rq(1 + k * 0.05, C, '192.168.10.%d' % (100 + k)) for k in range(40)]
case('arp-scan')
for k in range(700):
    put(
        1 + k * 0.001,
        Ether(src=mac(C), dst=B)
        / IP(src=C, dst='192.168.10.255', id=k + 1)
        / UDP(sport=138, dport=138)
        / Raw(b'x' * 40),
    )
case('l2-storm')
for k in range(8):
    put(
        1 + k * 0.02,
        Ether(src=mac(C), dst=B) / IP(src=C, dst='192.168.10.255', id=77) / UDP(sport=138, dport=138) / Raw(b'x' * 40),
    )
case('l2-loop')


def bpdu(t, root, fl=0):
    put(
        t,
        Dot3(src='02:11:00:00:00:01', dst='01:80:c2:00:00:00')
        / LLC(dsap=0x42, ssap=0x42, ctrl=3)
        / Raw(b'\0\0\0\0' + bytes([fl]) + struct.pack('>H', 0x8000) + bytes.fromhex(root) + b'\0' * 24),
    )


bpdu(1, '021100000001')
bpdu(3, '021100000001', 1)
case('stp-tc')
bpdu(1, '021100000001')
bpdu(3, '021100000002')
case('stp-root')
for t, s in ((1, '192.168.10.2'), (2, '192.168.10.2'), (3, '192.168.10.3')):
    put(
        t,
        Ether(src=mac(s), dst='01:00:5e:00:00:12')
        / IP(src=s, dst='224.0.0.18', proto=112, ttl=255)
        / Raw(b'\x21\x0a\x64\x01\0\x01\0\0' + b'\xc0\xa8\x0a\x01'),
    )
case('fhrp')
f = Tcp(1, '10.0.0.1', '10.0.0.2', 179).open()
f.send(0, b'\xff' * 16 + b'\0\x15\x03\x04\0')
f.t += 0.01
f.ackit(1)
f.close()
case('bgp')


def dh(t, ty, s='0.0.0.0', x=1, sv=None, yi='0.0.0.0'):
    srvr = ty in ('offer', 'ack', 'nak')
    put(
        t,
        Ether(src=mac(s) if srvr else '02:00:00:00:00:99', dst=B)
        / IP(src=s, dst='255.255.255.255')
        / UDP(sport=67 if srvr else 68, dport=68 if srvr else 67)
        / BOOTP(op=2 if srvr else 1, xid=x, yiaddr=yi)
        / DHCP(options=[('message-type', ty)] + ([('server_id', s)] if srvr else []) + ['end']),
    )


[dh(1 + k, 'discover') for k in range(3)]
case('dhcp-none', snap=600)
dh(1, 'request')
dh(1.1, 'nak', '192.168.10.1')
case('dhcp-nak', snap=600)
dh(1, 'discover')
dh(1.1, 'offer', '192.168.10.1')
dh(1.2, 'offer', '192.168.10.66')
case('dhcp-rogue', snap=600)
dh(1, 'decline')
case('dhcp-dec', snap=600)
put(1, ip('169.254.7.7', '169.254.255.255') / UDP(sport=137, dport=137) / Raw(b'x' * 50))
case('apipa')
ntp(1, C, S, st=16)
case('ntp-bad')
ntp(1, C, S, off=400)
case('ntp-off')
# security
X = '203.0.113.66'
for k in range(30):
    f = Tcp(1 + k * 0.2, X, S, 1000 + k)
    f.raw(0, 'S')
case('scan-port')
for k in range(30):
    f = Tcp(1 + k * 0.2, X, '10.20.0.%d' % (10 + k), 445)
    f.raw(0, 'S')
case('scan-host')
f = Tcp(1, X, S, 443)
f.raw(0, 'FPU')
f.raw(0, 'SF', t=1.2)
case('scan-flag')
for k in range(60):
    f = Tcp(1 + k * 0.02, '203.0.113.%d' % (10 + k), S, 443)
    f.raw(0, 'S')
    f.q[0] += 1
    f.raw(1, 'SA', t=f.t + 0.001)
case('syn-flood')
for k in range(14):
    f = Tcp(1 + k, X, S, 22).open()
    f.req(b'SSH-2.0-x\r\n', b'SSH-2.0-y\r\n')
    f.req(pad(300), pad(200))
    f.close()
case('brute')
okc(1, 23)
case('clear-proto')
[
    put(
        1 + k,
        Ether(src=mac(C), dst='01:00:5e:00:00:fc')
        / IP(src=C, dst='224.0.0.252', ttl=1, id=k + 5)
        / UDP(sport=50000 + k, dport=5355)
        / DNS(id=k, rd=0, qd=DNSQR(qname='srv%d' % k)),
    )
    for k in range(4)
]
case('llmnr')
# capture
for k in range(4):
    f = Tcp(1 + k, C, S, 9110).open()
    f.send(0, pad(200))
    f.t += 0.01
    f.q[1] += 500
    f.ackit(0)
o = [x for x in gen.OUT if IP(x[1][14:]).src == C]
gen.OUT[:] = o
save(D + 'cap-oneway.pcap')
okc(1)
gen.OUT[:] = [y for x in gen.OUT for y in (x, (x[0] + 0.0002, x[1], x[2]))]
case('cap-dup')
f = Tcp(1, C, S, 9111).open()
for k in range(30):
    f.send(1, pad(1000)) if k % 3 else f.q.__setitem__(1, f.q[1] + 1000)
    f.t += 0.002
    f.ackit(0)
    f.t += 0.01
f.close()
case('cap-lost')

# ---- applications, identity, voice, forensics ----
f = Tcp(1, C, S, 9200)
f.raw(0, 'S')
f.raw(0, 'S', t=2.0)
f.t = 2.0
f.q[0] += 0
f.open()
f.req(pad(100), pad(100))
f.close()
case('tcp-synretry')
V6C, V6S = '2001:db8::10', '2001:db8:1::80'
dnsa = lambda t, n, a, ty: (
    put(t, ip(C, N1) / UDP(sport=51000, dport=53) / DNS(id=int(t * 100), rd=1, qd=DNSQR(qname=n, qtype=ty))),
    put(
        t + 0.004,
        ip(N1, C)
        / UDP(sport=53, dport=51000)
        / DNS(id=int(t * 100), qr=1, qd=DNSQR(qname=n, qtype=ty), an=DNSRR(rrname=n, type=ty, rdata=a)),
    ),
)
dnsa(1, 'duplo.example.com', V6S, 'AAAA')
dnsa(1.1, 'duplo.example.com', S, 'A')
for d in (0, 1, 3):
    put(1.2 + d, Ether() / IPv6(src=V6C, dst=V6S) / TCP(sport=50500, dport=443, flags='S', seq=5, options=OPT))
okc(5, 443)
case('v6-fallback')


def web(t, req, resp, port=80, s=S):
    f = Tcp(t, C, s, port, 0.004).open()
    f.send(0, req)
    f.t += 0.02
    f.send(1, whole(resp))
    f.t += 0.001
    f.ackit(0)
    f.close()


for st, k in ((400, 'http-400'), (413, 'http-big'), (405, 'http-method'), (408, 'http-timeout')):
    http(1, st)
    case(k)
web(
    1, b'OPTIONS /api HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://x\r\n\r\n', b'HTTP/1.1 403 Forbidden\r\n\r\n'
)
case('http-cors')
web(
    1,
    b'GET /ws HTTP/1.1\r\nHost: api.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n',
    b'HTTP/1.1 400 Bad Request\r\n\r\n',
)
case('ws-fail')
web(
    1,
    b'CONNECT site.example.com:443 HTTP/1.1\r\nHost: site.example.com:443\r\n\r\n',
    b'HTTP/1.1 403 Forbidden\r\n\r\n',
    3128,
)
case('proxy-deny')
[http(1 + k * 0.3, 200) for k in range(25)]
case('http-noka')
srv(1, 5432, b'Q\0\0\0\x0dselect\0', pg(b'40P01', b'deadlock detected'))
case('db-dead')
srv(1, 3306, b'x' * 30, b'\x33\0\0\1\xff\xb5\x04#HY000Lock wait timeout exceeded; try restarting transaction')
case('db-lock')
srv(1, 6379, b'*3\r\n$3\r\nSET\r\n', b"-READONLY You can't write against a read only replica.\r\n")
case('db-ro')


def tns(t, body):
    b = bytes([len(body) + 8 >> 8, len(body) + 8 & 255, 0, 0, 4, 0, 0, 0]) + body
    srv(t, 1521, b'\0\x3a\0\0\1\0\0\0' + b'\0' * 50, b)


tns(1, b'\x22\0\0\x40(DESCRIPTION=(TMP=)(VSNNUM=0)(ERR=12514)(ERROR_STACK=(ERROR=(CODE=12514)(EMFI=4))))')
case('db-list')
f = Tcp(1, C, S, 1433).open()
f.req(pad(200), pad(300), 2.4)
f.close()
case('db-slow')


def tds(num, msg):
    m = msg.encode('utf-16le')
    tok = struct.pack('<IBBH', num, 1, 14, len(msg)) + m + b'\0\0\0\0\0\0'
    body = b'\xaa' + struct.pack('<H', len(tok)) + tok
    return b'\x04\x01' + struct.pack('>H', len(body) + 8) + b'\0\0\1\0' + body


srv(1, 1433, b'\x10\1\0\x40\0\0\1\0' + b'x' * 50, tds(18456, "Login failed for user 'app'."))
case('db-auth-mssql')
srv(
    1,
    27017,
    b'\0' * 40,
    b'\x90\0\0\0'
    + b'\0' * 12
    + b'\x02errmsg\0\x17\0\0\0Authentication failed.\0\x10code\0\x12\0\0\0\x02codeName\0\x15\0\0\0AuthenticationFailed\0\0',
)
case('db-auth-mongo')


def krb(c):
    put(1, ip(C, S) / UDP(sport=50001, dport=88) / Raw(b'\x6a' + b'\0' * 60))
    put(
        1.01,
        ip(S, C)
        / UDP(sport=88, dport=50001)
        / Raw(
            b'\x7e\x3a\x30\x38\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\xa4\x11\x18\x0f20261222120000Z\xa5\x05\x02\x03\x01\0\0\xa6\x03\x02\x01'
            + bytes([c])
            + b'\0' * 10
        ),
    )


for c, k in ((24, 'krb-pass'), (7, 'krb-spn'), (14, 'krb-enc'), (32, 'krb-err')):
    krb(c)
    case(k)
put(1, ip(C, S) / UDP(sport=50100, dport=1812) / Raw(b'\1\1\0\x30' + b'\0' * 44))
put(1.02, ip(S, C) / UDP(sport=1812, dport=50100) / Raw(b'\3\1\0\x14' + b'\0' * 16))
case('radius-rej')
srv(1, 3389, b'\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\0\0\0\0', b'\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\3\0\x08\0\5\0\0\0')
case('rdp-nego')
srv(1, 445, smb2(0, 0), smb2(0xC0000022, 1, 3))
case('smb-denied')
srv(1, 445, smb2(0, 0), smb2(0xC00000CC, 1, 3))
case('smb-path')
srv(1, 3260, b'\x43\x87' + b'\0' * 60, b'\x23\x87' + b'\0' * 34 + b'\x02\x01' + b'\0' * 10)
case('iscsi-login')
srv(1, 21, b'PASS x\r\n', b'530 Login incorrect.\r\n')
case('ftp-login')
srv(1, 21, b'LIST\r\n', b"425 Can't open data connection.\r\n")
case('ftp-data')
srv(1, 25, b'RCPT TO:<b@example.com>\r\n', b'451 4.7.1 Greylisted, try again later\r\n')
case('smtp-temp')
srv(1, 143, b'a1 LOGIN u p\r\n', b'a1 NO [AUTHENTICATIONFAILED] Authentication failed.\r\n')
case('mail-login')
m = b'ACCESS_REFUSED - Login was refused using authentication mechanism PLAIN'
srv(
    1,
    5672,
    b'AMQP\0\0\x09\x01',
    b'\1\0\0'
    + struct.pack('>I', len(m) + 11)
    + b'\0\x0a\0\x32'
    + struct.pack('>H', 403)
    + bytes([len(m)])
    + m
    + b'\0\0\0\0\xce',
)
case('amqp-close')
srv(1, 1883, b'\x10\x20\0\4MQTT\4\2\0\x3c' + b'\0' * 20, b'\x20\2\0\5')
case('mqtt-ref')


def rtp(t, a, b, n, drop=0, jit=0, sp=16000, dp=16002):
    for k in range(n):
        if drop and k % drop == 7:
            continue
        put(
            t + k * 0.02 + (random.uniform(0, jit) if jit else 0),
            ip(a, b)
            / UDP(sport=sp, dport=dp)
            / Raw(b'\x80\0' + struct.pack('>HII', k + 100, k * 160, 77) + b'\xd5' * 160),
        )


rtp(1, C, S, 300, 20)
rtp(1, S, C, 300, 0, 0, 16002, 16000)
case('voip-loss')
rtp(1, C, S, 300)
case('voip-oneway')
rtp(1, C, S, 300, 0, 0.18)
rtp(1, S, C, 300, 0, 0, 16002, 16000)
case('voip-jit')
f = Tcp(1, C, S, 443).open()
f.send(0, hello('mtls.example.com'))
f.t += 0.01
f.send(1, shello())
f.t += 0.01
f.send(1, b'\x15\x03\x03\0\x02\x02\x74')
f.close()
case('tls-mtls')
f = Tcp(1, C, S, 443).open()
f.send(0, hello('bloqueado.example.com'))
f.t += 0.01
f.raw(1, 'RA')
case('tls-reset')
nm = lambda cn: (lambda a: b'\x30' + bytes([len(a)]) + a)(
    b'\x31'
    + bytes([len(cn) + 9])
    + b'\x30'
    + bytes([len(cn) + 7])
    + b'\x06\x03\x55\x04\x03\x0c'
    + bytes([len(cn)])
    + cn
)
self = nm(b'printer.local')
body = self + b'\x30\x1e\x17\x0d250101000000Z\x17\x0d350101000000Z' + self + b'\0' * 40
tls(1, 1, extra=b'\x16\x03\x03' + struct.pack('>H', len(body) + 10) + b'\x0b\0\0\x80\0\0\x7d\0\0\x7a' + body)
case('tls-self', snap=1500)
sh = shello()
sh = sh.replace(b'\0\xc0\x2f\0', b'\0\0\x05\0')
f = Tcp(1, C, S, 443).open()
f.send(0, hello('velho.example.com'))
f.t += 0.01
f.send(1, sh)
f.t += 0.01
f.req(pad(99), pad(99))
f.close()
case('tls-weak')
dns(1, C, N1, 'www.example.com', '10.1.1.1')
dns(0.5, C, N1, 'www.example.com.corp.local', rc=3)
dns(0.8, C, N1, 'www.example.com.local', rc=3)
case('dns-search')
dnsa(1, 'v4.example.com', S, 'A')
[
    put(
        1.1 + k,
        ip(C, N1) / UDP(sport=51001, dport=53) / DNS(id=900 + k, rd=1, qd=DNSQR(qname='v4.example.com', qtype='AAAA')),
    )
    for k in range(2)
]
case('dns-aaaa')
dns(1, C, '8.8.8.8', 'www.example.com', '10.1.1.1')
case('dns-public')
put(1, ip(C, '198.51.100.7') / UDP(sport=50123, dport=443) / Raw(b'\xc0' + b'\0' * 1200))
put(1.5, ip(C, '198.51.100.7') / UDP(sport=50123, dport=443) / Raw(b'\xc0' + b'\0' * 1200))
case('quic-none')
osp = lambda t, s, h, d, a=0: put(
    t,
    Ether(src=mac(s), dst='01:00:5e:00:00:05')
    / IP(src=s, dst='224.0.0.5', proto=89, ttl=1)
    / Raw(
        b'\2\1\0\x2c'
        + bytes(map(int, s.split('.')))
        + struct.pack('>I', a)
        + b'\0' * 12
        + b'\xff\xff\xff\0'
        + struct.pack('>H', h)
        + b'\2\1'
        + struct.pack('>I', d)
        + b'\0' * 8
    ),
)
osp(1, '10.0.0.1', 10, 40)
osp(2, '10.0.0.2', 30, 120)
case('ospf-mis')
put(1, ip('10.0.0.1', '10.0.0.2') / UDP(sport=49152, dport=3784) / Raw(b'\x20\x40\3\x18' + b'\0' * 20))
case('bfd-down')
for s in ('fe80::1', 'fe80::66'):
    put(1, Ether(dst='33:33:00:00:00:01') / IPv6(src=s, dst='ff02::1', hlim=255) / ICMPv6ND_RA())
case('ra-multi')
E1 = '203.0.113.99'
for k in range(12):
    f = Tcp(1 + k * 30 + random.uniform(-0.5, 0.5), C, E1, 443, 0.03).open()
    f.send(0, hello('cdn-a.example.net'))
    f.t += 0.03
    f.send(1, shello())
    f.t += 0.01
    f.req(pad(120), pad(90))
    f.close()
case('beacon', fin=380)
[
    dns(1 + k * 0.2, C, N1, ''.join(random.choice('bcdfghjklmnpqrstvwxz0123456789') for _ in range(13)) + '.com', rc=3)
    for k in range(30)
]
case('dns-dga')
hid = lambda *a: b''.join(hashlib.sha256(repr((a, i)).encode()).digest() for i in range(29))[
    :900
]  # what goes in a tunnel changes in each packet
for k in range(30):
    put(1 + k * 0.5, ip(C, E1) / ICMP(type=8, id=9, seq=k) / Raw(hid(k, 0)))
    put(1.03 + k * 0.5, ip(E1, C) / ICMP(type=0, id=9, seq=k) / Raw(hid(k, 1)))
case('icmp-tun', snap=1500)
f = Tcp(1, C, E1, 443, 0.02).open()
f.send(0, hello('drop.example.net'))
f.t += 0.02
f.send(1, shello())
f.t += 0.001
f.ackit(0)
for k in range(200):
    f.send(0, b'\x17\3\3' + b'q' * 61000)
    f.t += 0.02
    f.ackit(1)
f.close()
case('exfil')
for k in range(6):
    f = Tcp(1 + k, C, '10.20.0.%d' % (10 + k), 445).open()
    f.req(pad(100), pad(100))
    f.close()
case('lateral')
p = '\\\\10.20.0.80\\ADMIN$'.encode('utf-16le')
tr = b'\xfeSMB@\0\0\0\0\0\0\0\3\0\x01\0' + b'\0' * 48 + b'\x09\0\0\0' + struct.pack('<HH', 72, len(p)) + p
srv(1, 445, b'\0' + struct.pack('>I', len(tr))[1:] + tr, smb2(0))
case('smb-admin')
web(
    1,
    b'GET /upd/setup.exe HTTP/1.1\r\nHost: arquivos.example.net\r\n\r\n',
    b'HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\r\nMZ\x90\0' + b'\0' * 100,
)
case('exe-http')
web(
    1,
    b'GET /p?id=1%20UNION%20SELECT%20senha HTTP/1.1\r\nHost: loja.example.com\r\n\r\n',
    b'HTTP/1.1 403 Forbidden\r\n\r\n',
)
case('web-attack')
srv(1, 3333, b'{"id":1,"method":"mining.subscribe","params":["x/1.0"]}\n', b'{"id":1,"result":[]}\n')
case('miner')
web(
    1,
    b'POST /login HTTP/1.1\r\nHost: antigo.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 23\r\n\r\nuser=a&password=segredo',
    b'HTTP/1.1 302 Found\r\n\r\n',
)
case('clear-form')
srv(
    1,
    389,
    b'\x30\x1a\x02\x01\x01\x60\x15\x02\x01\x03\x04\x08cn=admin\x80\x06segred',
    b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\0\x04\0\x04\0',
)
case('clear-ldap')
b = (
    b'\xfeSMB@\0\0\0\0\0\0\0\1\0\x01\0'
    + b'\0' * 48
    + b'\x19\0\0\1'
    + b'\0' * 8
    + struct.pack('<HH', 88, 40)
    + b'\0' * 8
    + b'NTLMSSP\0\1\0\0\0'
    + b'\0' * 28
)
srv(1, 445, b'\0' + struct.pack('>I', len(b))[1:] + b, smb2(0))
case('ntlm')
sn = lambda c: b'\x30' + bytes([len(c) + 20]) + b'\2\1\1\4' + bytes([len(c)]) + c + b'\xa0\x0d' + b'\0' * 13
put(1, ip(C, S) / UDP(sport=50200, dport=161) / Raw(sn(b'public')))
put(1.01, ip(S, C) / UDP(sport=161, dport=50200) / Raw(sn(b'public')))
case('snmp-weak')
dns(1, C, N1, 'wpad.example.local', '10.1.1.1')
case('wpad')
srv(1, 2222, b'SSH-2.0-OpenSSH_9\r\n', b'SSH-2.0-OpenSSH_8\r\n')
case('ssh-odd')
okc(1)
case('clean')
n = save(D + 'cap-cut.pcap') if okc(1) else save(D + 'cap-cut.pcap')
b = open(D + 'cap-cut.pcap', 'rb').read()
open(D + 'cap-cut.pcap', 'wb').write(b[:-20])
okc(1)
gen.OUT.append((2, bytes(ip(C, S) / UDP(sport=1, dport=9112) / Raw(b'x' * 900)), 942))
case('cap-snap')

# ---- near misses: almost the fault, and yet healthy. tests/near/<signature>[+<signature>]--<why>.pcap must NOT trigger it ----
NEAR = os.path.join(os.path.dirname(__file__), 'near', '')
os.makedirs(NEAR, exist_ok=True)


def near(n, snap=None, fin=30):
    end(fin)
    save(NEAR + n + '.pcap', snap=snap)


f = Tcp(1, C, S, 9200)
f.raw(0, 'S')
f.t = 2
f.open()
f.req(pad(100), pad(100))
f.close()
near('tcp-timeout+tcp-interm+tcp-host--answered-on-retry')
end(5)
f = Tcp(7.8, C, S, 9201)
f.raw(0, 'S')
save(NEAR + 'tcp-timeout--capture-ended.pcap')
f = Tcp(1, C, S, 9202).open()
f.req(pad(100), pad(100))
f.close()
f.q[1] += 0
f.raw(1, 'RA')
near('tcp-refused+tcp-reset--reset-after-close')
f = Tcp(1, C, S, 9203)
f.raw(0, 'S')
f.q[0] += 1
f.raw(1, 'SA', t=1.01)
f.raw(1, 'SA', t=2.01)
f.q[1] += 1
f.t = 2.02
f.raw(0, 'A')
f.req(pad(100), pad(100))
f.close()
near('tcp-half--ack-came-late')
f = Tcp(1, C, S, 9204).open()
f.req(pad(200), pad(300))
f.send(0, pad(200))
f.t += 0.01
f.raw(1, 'RA')
near('tcp-rst-ttl--same-distance')
f = Tcp(1, C, S, 1521).open()
f.req(pad(200), pad(300))
f.t += 900
f.req(pad(200), pad(300))
f.close()
near('tcp-idle--idle-and-alive', fin=930)
f = Tcp(1, C, S, 9205).open()
f.req(pad(200), pad(300))
[(f.raw(0, 'A', b'\0', seq=f.q[0] - 1, t=f.t + 5 * k), f.raw(1, 'A', t=f.t + 5 * k + 0.01)) for k in range(1, 5)]
near('tcp-kadead--keepalive-answered')
for k in range(4):
    f = Tcp(1 + k, C, S, 9206).open()
    f.close()
near('tcp-empty--only-four')


def bulk(port, n, resent=(), swap=(), rtt=0.006, **k):
    f = Tcp(1, C, S, port, rtt, **k).open()
    for i in range(n):
        s = f.q[1]
        if i in swap:
            f.raw(1, 'A', pad(1448), seq=s + 1448)
            f.raw(1, 'A', pad(1448), seq=s, t=f.t + 0.0004)
            f.q[1] += 2896
        else:
            x = pad(1448)
            f.send(1, x)
            if i in resent:
                f.raw(1, 'A', again(x), seq=s, t=f.t + 0.3)
                f.t += 0.3
        f.t += 0.001
        f.ackit(0)
        f.t += 0.005
    f.close()


bulk(9207, 300, resent=(40, 200))
near('tcp-loss+tcp-spur--two-in-three-hundred')
bulk(9208, 200, swap=(50, 120))
near('tcp-ooo--two-swaps')
f = Tcp(1, C, S, 9209, 0.003).open()
f.send(0, pad(1448))
f.t += 0.001
f.raw(1, 'A', win=40)
f.t += 1
f.raw(1, 'A', win=900)
f.close()
near('tcp-zero--small-window')
bulk(9210, 40, rtt=0.03, opt=[('MSS', 1460)])
near('tcp-nows--short-transfer')
okc(1, 9211, rtt=0.15)
near('rtt-high--150-ms')
[okc(1 + k, 9212, rtt=0.15) for k in range(8)]
near('rtt-jit--steady-distance')
okc(1, 9213, opt=[('MSS', 1360), ('WScale', 7)])
near('mss-low--vpn-1360')
for k in range(4):
    for fr in fragment(IP(src=C, dst=S, id=700 + k) / UDP(sport=2049, dport=9100) / Raw(b'x' * 3500), 1480):
        put(1 + k * 0.1, Ether(src=mac(C), dst=mac(S)) / fr)
near('ip-frag--a-few')
f = Tcp(1, C, S, 9214).open()
f.send(0, pad(200))
f.t += 0.01
f.ackit(1)
s = f.q[0]
x = pad(1448)
[f.raw(0, 'A', again(x) if d else x, seq=s, t=f.t + d) for d in (0, 0.3)]
f.q[0] += 1448
f.t += 0.35
f.ackit(1)
f.req(pad(99), pad(99))
f.close()
near('mtu-hole+mtu-icmp--one-loss')
f = Tcp(1, C, S, 9215).open()
f.req(pad(200), pad(300), 0.8)
f.close()
near('app-slow+app-none--800-ms')
f = Tcp(1, C, S, 5432).open()
f.req(pad(200), pad(300), 0.8)
f.close()
near('db-slow--800-ms')
[http(1 + k, 404) for k in range(2)]
near('http-404--twice')
[http(1 + k * 0.2, 302) for k in range(7)]
http(3, 200)
near('http-loop--arrived')
[http(1 + k * 0.3, 200) for k in range(12)]
near('http-noka--twelve')
http(1, 200, url='/reports/500/404')
near('http-500+http-404+http-400--numbers-in-the-path')
web(
    1,
    b'GET /ws HTTP/1.1\r\nHost: a.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n',
    b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n',
)
near('ws-fail--accepted')
web(
    1,
    b'OPTIONS /api HTTP/1.1\r\nHost: api.example.com\r\nOrigin: https://x\r\n\r\n',
    b'HTTP/1.1 204 No Content\r\n\r\n',
)
near('http-cors--allowed')
http(1, 200, hdr='Authorization: Bearer abc.def.ghi\r\n')
near('clear-auth--token')
row = lambda t: b'D' + struct.pack('>IHI', len(t) + 10, 1, len(t)) + t + b'C\0\0\0\x0dSELECT 1\0Z\0\0\0\5I'
srv(
    1,
    5432,
    b'Q\0\0\0\x0dselect\0',
    row(b'FATAL: password authentication failed for user "app"; sorry, too many clients already; deadlock detected'),
)
near('db-auth+db-full+db-dead+db-err--words-inside-a-row')
srv(1, 3306, b'\7\0\0\0\3select', b'\x15\0\0\1\x14Too many connections')
near('db-full+db-lock--words-inside-a-row')
srv(1, 6379, b'*2\r\n$3\r\nGET\r\n$1\r\na\r\n', b'$20\r\n-READONLY You can not\r\n')
near('db-ro--words-inside-a-value')
srv(1, 445, smb2(0, 0), smb2(0xC0000016))
near('smb-logon+smb-denied--more-processing')
srv(1, 25, b'MAIL FROM:<a@example.com>\r\n', b'250 OK, queue id 550-451\r\n')
near('smtp-rej+smtp-temp--accepted')
srv(1, 21, b'PASS x\r\n', b'230 User logged in, 530 files.\r\n')
near('ftp-login+ftp-data--logged-in')
srv(1, 143, b'a1 LOGIN u p\r\n', b'a1 OK Logged in, NO new mail\r\n')
near('mail-login--logged-in')
krb(25)
near('krb-err+krb-pass+krb-skew--preauthentication')
srv(1, 3389, b'\3\0\0\x13\x0e\xe0\0\0\0\0\0\1\0\x08\0\0\0\0\0', b'\3\0\0\x13\x0e\xd0\0\0\x12\x34\0\2\0\x08\0\2\0\0\0')
near('rdp-nego--agreed')
srv(1, 1883, b'\x10\x20\0\4MQTT\4\2\0\x3c' + b'\0' * 20, b'\x20\2\0\0')
near('mqtt-ref--accepted')
f = Tcp(1, C, S, 443).open()
f.send(0, hello('app.example.com'))
f.t += 0.01
f.send(1, shello())
f.t += 0.001
f.ackit(0)
f.req(pad(200), pad(300))
f.send(0, b'\x15\x03\x03\0\x02\x01\0')
f.close()
near('tls-cert+tls-hs+tls-mute+tls-reset+tls-old+tls-weak--normal-close')
tls(1, 1, extra=crt(b'250101000000Z', b'271201000000Z'))
near('tls-exp+tls-soon+tls-self--one-year-left', snap=1500)
put(1, ip(C, N1) / UDP(sport=50555, dport=53) / DNS(id=9, rd=1, qd=DNSQR(qname='g.example.com')))
put(2, ip(C, N1) / UDP(sport=50555, dport=53) / DNS(id=9, rd=1, qd=DNSQR(qname='g.example.com')))
put(
    2.01,
    ip(N1, C)
    / UDP(sport=53, dport=50555)
    / DNS(id=9, qr=1, qd=DNSQR(qname='g.example.com'), an=DNSRR(rrname='g.example.com', rdata='10.1.1.1')),
)
near('dns-none--answered-on-retry')
dns(1, C, N1, 'l.example.com', '10.1.1.1', rt=0.4)
near('dns-slow--400-ms')
[dns(1 + k, C, N1, 'v%d.example.com' % k) for k in range(2)]
near('dns-empty--twice')
dns(1, C, N1, 's.example.local', '10.1.1.1')
dns(2, C, N2, 's.example.local', '10.1.1.2')
near('dns-split--both-know-it')
[
    dns(
        1 + k * 0.1,
        C,
        N1,
        base64.b32encode(random.randbytes(24)).decode().strip('=').lower() + '.cdn%d.example' % k,
        '10.1.1.1',
    )
    for k in range(40)
]
near('dns-tun--many-domains')
[
    dns(1 + k * 0.2, C, N1, 'mail%s.com' % w, rc=3)
    for k, w in enumerate(
        'avenida banana caneta dourado escola futebol girafa horario inverno janela laranja marinha natureza oliveira padaria quadro roupa salada telefone universo'.split()
        * 1
    )
]
near('dns-dga--readable-names')
dns(1, C, N1, 'wpadmin.example.com', '10.1.1.1')
near('wpad--similar-name')
dns(1, C, N1, 'www.example.com', '10.1.1.1')
near('dns-public--own-server')
put(1, ip(C, S) / UDP(sport=50123, dport=514) / Raw(b'<13>hello'))
near('udp-none--syslog-never-answers')
end(5)
ping(1, S)
ping(7.5, S, False, 1)
save(NEAR + 'ping-dead+ping-loss--capture-ended.pcap')
for k in range(3):
    rp(1 + k, '192.168.10.7', mac('192.168.10.7'), C)
near('arp-dup+arp-multi--same-address-announced')
[(rq(1 + k, C, '192.168.10.9'), rp(1.001 + k, '192.168.10.9', mac('192.168.10.9'), C)) for k in range(4)]
near('arp-none--answered')
[
    (
        rq(1 + k * 0.05, C, '192.168.10.%d' % (100 + k)),
        rp(1.001 + k * 0.05, '192.168.10.%d' % (100 + k), mac('192.168.10.%d' % (100 + k)), C),
    )
    for k in range(40)
]
near('arp-scan--everybody-answers')
for k in range(400):
    put(
        1 + k * 0.002,
        Ether(src=mac(C), dst=B)
        / IP(src=C, dst='192.168.10.255', id=k + 1)
        / UDP(sport=138, dport=138)
        / Raw(b'x' * 40),
    )
near('l2-storm+l2-loop--400-a-second')
bpdu(1, '021100000001')
bpdu(3, '021100000001')
near('stp-tc+stp-root--stable')
for t in (1, 2, 3):
    put(
        t,
        Ether(src=mac('192.168.10.2'), dst='01:00:5e:00:00:12')
        / IP(src='192.168.10.2', dst='224.0.0.18', proto=112, ttl=255)
        / Raw(b'\x21\x0a\x64\x01\0\x01\0\0' + b'\xc0\xa8\x0a\x01'),
    )
near('fhrp--one-gateway')
dh(1, 'discover')
dh(1.1, 'offer', '192.168.10.1')
dh(1.2, 'offer', '192.168.10.1')
near('dhcp-none+dhcp-rogue--one-server', snap=600)
ntp(1, C, S, off=1)
near('ntp-off+ntp-bad--one-second')
osp(1, '10.0.0.1', 10, 40)
osp(2, '10.0.0.2', 10, 40)
near('ospf-mis--same-timers')
rtp(1, C, S, 300, 250)
rtp(1, S, C, 300, 0, 0.004, 16002, 16000)
near('voip-loss+voip-jit+voip-oneway--good-call')
for k in range(12):
    f = Tcp(1 + k * 0.2, X, S, 1000 + k)
    f.raw(0, 'S')
near('scan-port--twelve-ports')
for k in range(12):
    f = Tcp(1 + k * 0.2, X, '10.20.0.%d' % (10 + k), 445)
    f.raw(0, 'S')
near('scan-host--twelve-hosts')
for k in range(60):
    okc(1 + k * 0.02, 443, c='203.0.113.%d' % (10 + k))
near('syn-flood--busy-server')
for k in range(8):
    f = Tcp(1 + k, X, S, 22).open()
    f.req(b'SSH-2.0-x\r\n', b'SSH-2.0-y\r\n')
    f.req(pad(300), pad(200))
    f.close()
near('brute+ssh-odd--eight-sessions')


def poll(ts, d=E1):
    for t in ts:
        f = Tcp(t, C, d, 443, 0.03).open()
        f.send(0, hello('news.example.net'))
        f.t += 0.03
        f.send(1, shello())
        f.t += 0.01
        f.req(pad(120), pad(90))
        f.close()


poll([1 + sum(random.uniform(5, 60) for _ in range(k)) for k in range(12)])
near('beacon--person-browsing', fin=900)
poll([1 + 30 * k for k in range(7)])
near('beacon--seven-times', fin=240)
poll([1 + 30 * k for k in range(12)], S)
near('beacon--internal-monitoring', fin=380)
for k in range(30):
    put(1 + k * 0.5, ip(C, E1) / ICMP(type=8, id=9, seq=k) / Raw(b'z' * 56))
    put(1.03 + k * 0.5, ip(E1, C) / ICMP(type=0, id=9, seq=k) / Raw(b'z' * 56))
near('icmp-tun--common-ping')


def up(n, m, d=E1):
    f = Tcp(1, C, d, 443, 0.02).open()
    f.send(0, hello('files.example.net'))
    f.t += 0.02
    f.send(1, shello())
    f.t += 0.001
    f.ackit(0)
    for k in range(n):
        f.send(0, b'\x17\3\3' + b'q' * 61000)
        f.t += 0.02
        f.ackit(1)
    for k in range(m):
        f.send(1, b'\x17\3\3' + b'q' * 61000)
        f.t += 0.02
        f.ackit(0)
    f.close()


up(100, 0)
near('exfil--six-megabytes')
up(200, 60)
near('exfil--both-ways')
up(200, 0, S)
near('exfil--internal-backup')
for k in range(4):
    f = Tcp(1 + k, C, '10.20.0.%d' % (10 + k), 445).open()
    f.req(pad(100), pad(100))
    f.close()
near('lateral--four-servers')
p = '\\\\10.20.0.80\\ADMINISTRATIVO'.encode('utf-16le')
tr = b'\xfeSMB@\0\0\0\0\0\0\0\3\0\x01\0' + b'\0' * 48 + b'\x09\0\0\0' + struct.pack('<HH', 72, len(p)) + p
srv(1, 445, b'\0' + struct.pack('>I', len(tr))[1:] + tr, smb2(0))
near('smb-admin--ordinary-share')
web(
    1,
    b'GET /upd/setup.exe HTTP/1.1\r\nHost: files.example.net\r\n\r\n',
    b'HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n<html>MZ</html>',
)
near('exe-http--not-found')
web(1, b'GET /s?q=union+station+select+hotel HTTP/1.1\r\nHost: travel.example.com\r\n\r\n', b'HTTP/1.1 200 OK\r\n\r\n')
near('web-attack--search-for-a-hotel')
srv(1, 8332, b'{"id":1,"method":"system.listMethods","params":[]}\n', b'{"id":1,"result":[]}\n')
near('miner--other-json-rpc')
web(
    1,
    b'POST /search HTTP/1.1\r\nHost: a.example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 25\r\n\r\nq=how+to+reset+a+password',
    b'HTTP/1.1 200 OK\r\n\r\n',
)
near('clear-form--word-in-a-search')
srv(
    1,
    389,
    b'\x30\x0c\x02\x01\x01\x60\x07\x02\x01\x03\x04\0\x80\0',
    b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\0\x04\0\x04\0',
)
near('clear-ldap+ldap-auth--anonymous')
put(1, ip(C, S) / UDP(sport=50200, dport=161) / Raw(sn(b'k9-Trn0q')))
put(1.01, ip(S, C) / UDP(sport=161, dport=50200) / Raw(sn(b'k9-Trn0q')))
near('snmp-weak--own-community')

# ---- containers, tunnels, queues, storage, VPN, identity and industrial networks. Each fault has its healthy twin ----
P4 = struct.Struct('>I').pack
P2 = struct.Struct('>H').pack


def conv(t, port, msgs, c=C, s=S, close=True):  # msgs: (direction, bytes) over TCP
    f = Tcp(t, c, s, port, 0.004).open()
    for w, b in msgs:
        f.send(w, b)
        f.t += 0.01
        f.ackit(1 - w)
        f.t += 0.005
    if close:
        f.close()
    return f


def udp(t, a, b, sp, dp, data):
    put(t, ip(a, b) / UDP(sport=sp, dport=dp) / Raw(data))


# Kubernetes DNS
[dns(1 + k, C, N1, 'orders.shop.svc.cluster.local', rc=2) for k in range(2)]
case('k8s-dns')
dns(1, C, N1, 'www.example.com.default.svc.cluster.local', rc=3)
dns(1.1, C, N1, 'www.example.com.svc.cluster.local', rc=3)
dns(1.2, C, N1, 'example.net.svc.cluster.local', rc=3)
dns(1.3, C, N1, 'example.net', '10.1.1.1')
dns(1.4, C, N1, 'orders.shop.svc.cluster.local', '10.96.0.9')
near('k8s-dns--search-path-of-outside-names')
# overlay networks: the inner packet travels inside UDP between two nodes
V1, V2 = '10.20.1.11', '10.20.1.12'
PA, PB = '10.244.1.7', '10.244.2.9'


def tun(vni, gen=False, rev=None, wrong=None):  # wraps what is in OUT
    o = gen_out()
    for t, b, l in o:
        i = Ether(b)
        r = i.haslayer(IP) and i[IP].src == PB
        a, z = (V2, V1) if r else (V1, V2)
        v = rev if r and rev else vni
        h = (b'\0\0\x65\x58' if gen else b'\x08\0\0\0') + P4(v)[1:] + b'\0'
        put(t, ip(a, z) / UDP(sport=51000, dport=6081 if gen else 4789) / Raw(h + b))


def gen_out():
    o = list(gen.OUT)
    gen.OUT.clear()
    return o


f = Tcp(1, PA, PB, 8080)
[f.raw(0, 'S', t=1 + d) for d in (0, 1, 3)]
tun(5001)
case('pod-none')
okc(1, 8080, s=PB, c=PA)
tun(5001, True)
near('pod-none+vni-mix+vxlan-mtu--healthy-geneve')
okc(1, 8080, s=PB, c=PA)
tun(5001, rev=5002)
case('vni-mix')
okc(1, 8080, s=PB, c=PA)
tun(5001)
for k in range(4):
    q = ip(PA, PB) / UDP(sport=700, dport=9120) / Raw(b'x' * 1450)
    big = IP(src=V1, dst=V2, id=900 + k) / UDP(sport=51000, dport=4789) / Raw(b'\x08\0\0\0\0\x13\x89\0' + bytes(q))
    for fr in fragment(big, 1480):
        put(2 + k * 0.1, Ether(src=mac(V1), dst=mac(V2)) / fr)
case('vxlan-mtu', snap=1600)
# HTTP/2 and gRPC in the clear
fr = lambda ty, fl, sid, b: P4(len(b))[1:] + bytes([ty, fl]) + P4(sid) + b
lit = lambda n, v: b'\0' + bytes([len(n)]) + n.encode() + bytes([len(v)]) + v.encode()
PRI = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n' + fr(4, 0, 0, b'')


def h2(t, rsp, path='/shop.Orders/Get', ct='application/grpc', port=50051, n=1):
    q = b'\x83\x86' + lit(':path', path) + lit(':authority', 'orders.example.local') + lit('content-type', ct)
    conv(
        t,
        port,
        [(0, PRI), (1, fr(4, 0, 0, b'') + fr(4, 1, 0, b''))]
        + [
            x
            for k in range(n)
            for x in ((0, fr(1, 4, 1 + 2 * k, q) + fr(0, 1, 1 + 2 * k, b'\0\0\0\0\5hello')), (1, rsp(1 + 2 * k)))
        ],
    )


gr = lambda c: (
    lambda s: (
        fr(1, 4, s, b'\x88' + lit('content-type', 'application/grpc'))
        + (fr(0, 0, s, b'\0\0\0\0\2ok') if not c else b'')
        + fr(1, 5, s, lit('grpc-status', str(c)))
    )
)
h2(1, gr(14))
case('grpc-down')
h2(1, gr(16))
case('grpc-auth')
h2(1, gr(12))
case('grpc-err')
h2(1, gr(0), n=3)
near('grpc-down+grpc-auth+grpc-err+h2-goaway+h2-rst+h2-proto--calls-that-work')
h2(1, lambda s: fr(7, 0, 0, P4(1) + P4(11) + b'too_many_pings'))
case('h2-goaway')
h2(1, lambda s: fr(3, 0, s, P4(7)))
case('h2-rst')
h2(1, lambda s: fr(7, 0, 0, P4(1) + P4(1)))
case('h2-proto')
h2(1, lambda s: fr(3, 0, s, P4(8)) + fr(7, 0, 0, P4(1) + P4(0)))
near('h2-goaway+h2-rst+h2-proto--cancel-and-normal-end')
h2(1, lambda s: fr(1, 5, s, b'\x88'), path='/', ct='text/html', port=8081)
near('http-500+http-404--http2-page')
# QUIC
QI = b'\xc3\0\0\0\1\x08' + b'\x11' * 8 + b'\0\0\x44\x9e' + b'\x5a' * 1180
QH = b'\xe3\0\0\0\1\0\x08' + b'\x22' * 8 + b'\x40\x75' + b'\x5a' * 117
Q1 = b'\x4a' + b'\x5a' * 60
E2 = '198.51.100.7'
udp(1, C, E2, 50123, 443, b'\xc3\x1a\x2a\x3a\x4a\x08' + b'\x11' * 8 + b'\0' + b'\0' * 1180)
udp(1.02, E2, C, 443, 50123, b'\x8a\0\0\0\0\0\x08' + b'\x11' * 8 + b'\0\0\0\1\x6b\x33\x43\xcf')
case('quic-ver')
RT = b'\xf0\0\0\0\1\0\x08' + b'\x33' * 8 + b'\x5a' * 60
for k in range(3):
    udp(1 + k * 0.1, C, E2, 50124, 443, QI)
    udp(1.02 + k * 0.1, E2, C, 443, 50124, RT)
case('quic-retry')
for k in range(4):
    udp(1 + k * 0.5, C, E2, 50125, 443, QI)
    udp(1.02 + k * 0.5, E2, C, 443, 50125, QH)
case('quic-fail')
udp(1, C, E2, 50126, 443, QI)
udp(1.02, E2, C, 443, 50126, RT)
udp(1.03, C, E2, 50126, 443, QI)
udp(1.05, E2, C, 443, 50126, QH)
udp(1.06, C, E2, 50126, 443, QI)
[udp(1.1 + k * 0.02, *((C, E2, 50126, 443) if k % 2 else (E2, C, 443, 50126)), Q1) for k in range(8)]
near('quic-ver+quic-retry+quic-fail+quic-none--opens-after-one-retry')
# Kafka
ks = lambda s: P2(len(s)) + s.encode()
km = lambda b: P4(len(b)) + b
kq = lambda key, ver, cor, b=b'': km(P2(key) + P2(ver) + P4(cor) + ks('app') + b)
kr = lambda cor, b: km(P4(cor) + b)
KQ = {
    36: P4(8) + b'\0app\0pw1',
    0: b'\xff\xff'
    + P2(1)
    + P4(30000)
    + P4(1)
    + ks('orders')
    + P4(1)
    + P4(0)
    + P4(69)
    + b'\0' * 8
    + P4(57)
    + P4(0)
    + b'\2'
    + b'\0' * 4
    + b'\0' * 2
    + b'\0' * 4
    + b'\0' * 16
    + b'\xff' * 14
    + P4(1)
    + b'\x0e\0\0\0\1\2x\0',
}


def kafka(key, ver, b, n=1):
    conv(1, 9092, [x for k in range(n) for x in ((0, kq(key, ver, k + 1, KQ[key])), (1, kr(k + 1, b)))])


prod = lambda err, thr: P4(1) + ks('orders') + P4(1) + P4(0) + P2(err) + b'\0' * 8 + b'\xff' * 8 + P4(thr)
kafka(36, 0, P2(58) + ks('Authentication failed') + P4(0))
case('kafka-auth')
kafka(0, 3, prod(6, 0))
case('kafka-broker')
kafka(0, 3, prod(0, 2500), 3)
case('kafka-throttle')
kafka(0, 3, prod(10, 0))
case('kafka-err')
conv(
    1,
    9092,
    [
        (0, kq(18, 3, 1)),
        (1, kr(1, P2(35) + P4(0))),
        (0, kq(18, 0, 2)),
        (1, kr(2, P2(0) + P4(1) + P2(0) + P2(0) + P2(9))),
        (0, kq(0, 3, 3)),
        (1, kr(3, prod(0, 0))),
    ],
)
near('kafka-auth+kafka-broker+kafka-throttle+kafka-err--versions-agreed')
# NFS
nq = lambda x, proc=1: P4(0x80000028) + P4(x) + P4(0) + P4(2) + P4(100003) + P4(3) + P4(proc) + b'\0' * 16
na = lambda x, st: P4(0x8000001C) + P4(x) + P4(1) + b'\0' * 16 + P4(st)
conv(1, 2049, [(0, nq(1)), (1, na(1, 70))])
case('nfs-err')
conv(1, 2049, [(0, nq(1)), (1, na(1, 10011))])
case('nfs-sess')
f = Tcp(1, C, S, 2049).open()
f.send(0, nq(1))
f.t += 0.01
f.send(1, na(1, 0))
f.t += 0.01
f.send(0, nq(2) + nq(3))
f.t += 0.01
f.ackit(1)
case('nfs-none')
conv(1, 2049, [(0, nq(1) + nq(2)), (1, na(2, 2)), (1, na(1, 0))])
near('nfs-err+nfs-sess+nfs-none--file-not-found-and-out-of-order')


# TLS names
def hel(sni, alpn=()):
    n = sni.encode()
    e = P2(0) + P2(len(n) + 5) + P2(len(n) + 3) + b'\0' + P2(len(n)) + n
    if alpn:
        a = b''.join(bytes([len(x)]) + x for x in alpn)
        e += P2(16) + P2(len(a) + 2) + P2(len(a)) + a
    b = b'\x03\x03' + random.randbytes(32) + b'\0' + b'\0\4\x13\1\xc0\x2f' + b'\1\0' + P2(len(e)) + e
    h = b'\1' + P4(len(b))[1:] + b
    return b'\x16\3\1' + P2(len(h)) + h


conv(1, 443, [(0, hel('grpc.example.com', [b'h2'])), (1, b'\x15\3\3\0\2\2\x78')])
case('tls-alpn')
conv(1, 443, [(0, hel('ghost.example.com')), (1, b'\x15\3\3\0\2\2\x70')])
case('tls-sni')
dl = lambda t, b: bytes([t]) + (bytes([len(b)]) if len(b) < 128 else b'\x82' + P2(len(b))) + b


def named(names):
    san = dl(0x30, b''.join(dl(0x82, x) for x in names))
    ext = dl(0xA3, dl(0x30, dl(0x30, b'\6\3\x55\x1d\x11' + dl(4, san))))
    alg = dl(0x30, b'\6\x09\x2a\x86\x48\x86\xf7\x0d\1\1\x0b\5\0')
    cn = lambda x: dl(0x30, dl(0x31, dl(0x30, b'\6\3\x55\4\3' + dl(0x0C, x))))
    tbs = dl(
        0x30,
        b'\xa0\3\2\1\2\2\1\7'
        + alg
        + cn(b'Test CA')
        + b'\x30\x1e\x17\x0d250101000000Z\x17\x0d350101000000Z'
        + cn(names[0])
        + dl(0x30, alg + dl(3, b'\0' * 40))
        + ext,
    )
    der = dl(0x30, tbs + alg + dl(3, b'\0' * 40))
    b = P4(len(der) + 3)[1:] + P4(len(der))[1:] + der
    h = b'\x0b' + P4(len(b))[1:] + b
    return b'\x16\3\3' + P2(len(h)) + h


for n, o in (([b'other.example.net'], case), ([b'shop.example.com', b'*.example.com'], near)):
    conv(
        1,
        443,
        [(0, hel('www.example.com', [b'h2', b'http/1.1'])), (1, shello() + named(n)), (0, pad(200)), (1, pad(200))],
    )
    o('tls-name' if o is case else 'tls-name+tls-alpn+tls-sni+tls-self--wildcard', snap=1500)
# IPv6 neighbors and fragments
L6 = 'fe80::21'
T6 = '2001:db8::77'
e6 = lambda m, d='33:33:ff:00:00:77': Ether(src=m, dst=d)
nsol = lambda t, s=L6, m='02:00:00:00:00:21': put(
    t, e6(m) / IPv6(src=s, dst='ff02::1:ff00:77', hlim=255) / ICMPv6ND_NS(tgt=T6) / ICMPv6NDOptSrcLLAddr(lladdr=m)
)
nadv = lambda t, m: put(
    t,
    e6(m, '02:00:00:00:00:21')
    / IPv6(src=T6, dst=L6, hlim=255)
    / ICMPv6ND_NA(tgt=T6, S=1)
    / ICMPv6NDOptDstLLAddr(lladdr=m),
)
[nsol(1 + k) for k in range(4)]
case('nd-none')
nsol(1)
nadv(1.01, '02:00:00:00:00:77')
nadv(1.02, '02:00:00:00:00:78')
case('nd-dup')
for k in range(4):
    nsol(1 + k)
    nadv(1.01 + k, '02:00:00:00:00:77')
near('nd-none+nd-dup--answered-by-one')


def f6(lose):
    for k in range(5):
        p = fragment6(
            IPv6(src='2001:db8::10', dst=T6)
            / IPv6ExtHdrFragment(id=k + 9)
            / UDP(sport=700, dport=9121)
            / Raw(b'x' * 3000),
            1400,
        )
        for j, q in enumerate(p):
            (lose and j == 1) or put(1 + k * 0.1 + j * 0.001, Ether() / q)


f6(1)
case('v6-frag', snap=1500)
f6(0)
near('v6-frag--all-pieces', snap=1500)
# BGP
bm = lambda t, b: b'\xff' * 16 + P2(len(b) + 19) + bytes([t]) + b
BO = bm(1, b'\4\xfd\xe8\0\xb4\x0a\0\0\1\0')
wd = bm(2, b'\0\4\x18\xc6\x33\x64\0\0')
an = bm(2, b'\0\0\0\x14\x40\1\1\0\x40\2\6\2\1\0\0\xfd\xe8\x40\3\4\x0a\0\0\1\x18\xc6\x33\x64')


def bgp(t, m):
    conv(t, 179, [(0, BO), (1, BO)] + m, '10.0.0.1', '10.0.0.2')


[bgp(1 + k * 8, []) for k in range(4)]
case('bgp-flap', fin=60)
bgp(1, [(1, an), (1, wd)])
case('bgp-wd')
bgp(1, [(1, an), (1, wd), (1, an)])
near('bgp-wd+bgp-flap--route-came-back')
# VPN
G1, G2 = '198.51.100.1', '203.0.113.2'


def ike(t, a, b, x, spi, rsp=0, pl=b'\x21', body=b'\0\0\0\x2c' + b'\0' * 40, mid=0):
    h = (
        P4(spi) * 2
        + (P4(9) * 2 if rsp or x != 34 else b'\0' * 8)
        + pl
        + b'\x20'
        + bytes([x, 0x20 if rsp else 8])
        + P4(mid)
        + P4(28 + len(body))
        + body
    )
    udp(t, a, b, 500, 500, h)


[ike(1 + k * 2, G1, G2, 34, 7) for k in range(4)]
case('ike-none')
ike(1, G1, G2, 34, 7)
ike(1.02, G2, G1, 34, 7, 1, b'\x29', b'\0\0\0\x08\0\0\0\x0e')
case('ike-prop')
enc = b'\0\0\0\x40' + b'\x5a' * 60
for k in range(4):
    ike(1 + k * 4, G1, G2, 34, 7 + k)
    ike(1.02 + k * 4, G2, G1, 34, 7 + k, 1)
    ike(1.04 + k * 4, G1, G2, 35, 7 + k, 0, b'\x2e', enc, 1)
case('ike-auth')
esp = lambda t, a, b, k: put(
    t,
    ip(a, b) / IP(proto=50) / Raw(b'')
    if 0
    else Ether(src=mac(a), dst=mac(b))
    / IP(src=a, dst=b, proto=50, id=k + 1)
    / Raw(P4(0x1234) + P4(k + 1) + b'\x5a' * 80),
)
[esp(1 + k * 0.1, G1, G2, k) for k in range(40)]
case('esp-oneway')
ike(1, G1, G2, 34, 7)
ike(1.02, G2, G1, 34, 7, 1)
ike(1.04, G1, G2, 35, 7, 0, b'\x2e', enc, 1)
ike(1.06, G2, G1, 35, 7, 1, b'\x2e', enc, 1)
[esp(2 + k * 0.1, *((G1, G2) if k % 2 else (G2, G1)), k) for k in range(40)]
near('ike-none+ike-prop+ike-auth+esp-oneway+udp-none--tunnel-up')
# SNMP
sp = lambda v, com, pdu, st: dl(
    0x30,
    b'\2\1'
    + bytes([v])
    + dl(4, com)
    + dl(pdu, b'\2\1\7\2\1' + bytes([st]) + b'\2\1\0' + dl(0x30, dl(0x30, b'\6\5\x2b\6\1\2\1\5\0'))),
)


def snmp(st, com=b'k9-Trn0q'):
    udp(1, C, S, 50200, 161, sp(1, com, 0xA0, 0))
    udp(1.01, S, C, 161, 50200, sp(1, com, 0xA2, st))


snmp(16)
case('snmp-err')
snmp(0)
case('snmp-clear')
snmp(0, b'public')
near('snmp-clear+snmp-err+snmp-auth--default-community-has-its-own-finding')
s3 = lambda oid: dl(
    0x30,
    b'\2\1\3'
    + dl(0x30, b'\2\1\1\2\2\5\xdc\4\1\0\2\1\3')
    + dl(4, dl(0x30, b'\4\5\x80\0\0\0\1\2\1\1\2\1\1\4\0\4\0\4\0'))
    + dl(
        0x30,
        b'\4\5\x80\0\0\0\1\4\0'
        + (
            dl(
                0xA8,
                b'\2\1\7\2\1\0\2\1\0'
                + dl(0x30, dl(0x30, b'\6\x0a\x2b\6\1\6\3\x0f\1\1' + bytes([oid]) + b'\0\x41\1\1')),
            )
            if oid
            else dl(0xA0, b'\2\1\7\2\1\0\2\1\0\x30\0')
        ),
    ),
)
udp(1, C, S, 50201, 161, s3(0))
udp(1.01, S, C, 161, 50201, s3(3))
case('snmp-auth')
udp(1, C, S, 50201, 161, s3(0))
udp(1.01, S, C, 161, 50201, s3(4))
near('snmp-auth+snmp-clear--engine-discovery')
# industrial
mb = lambda b, t=1: P2(t) + b'\0\0' + P2(len(b) + 1) + b'\1' + b
conv(1, 502, [(0, mb(b'\3\0\x64\0\2')), (1, mb(b'\x83\2'))])
case('ot-modbus')
conv(1, 502, [(0, mb(b'\6\0\x64\0\2')), (1, mb(b'\6\0\x64\0\2'))])
case('ot-write')
conv(1, 502, [(0, mb(b'\3\0\x64\0\2')), (1, mb(b'\3\4\0\1\0\2'))])
near('ot-modbus+ot-write+ot-public--reading')
conv(1, 502, [(0, mb(b'\3\0\x64\0\2')), (1, mb(b'\3\4\0\1\0\2'))], '203.0.113.50')
case('ot-public')
conv(1, 502, [(0, mb(b'\3\0\x64\0\2')), (1, mb(b'\3\4\0\1\0\2'))], '203.0.113.50', '203.0.113.9')
near('ot-public--both-in-one-local-network')
conv(1, 9092, [(0, b'\0\0\0\x11\3\1a\x08c0000001x')])
near('kafka-err+ot-public--other-protocol-on-the-port')


def crc(b):
    c = 0
    for x in b:
        c ^= x
        for _ in range(8):
            c = c >> 1 ^ 0xA6BC if c & 1 else c >> 1
    return struct.pack('<H', ~c & 0xFFFF)


def dnp(ud, dst, src, ctl):
    h = b'\5\x64' + bytes([len(ud) + 5, ctl]) + struct.pack('<HH', dst, src)
    return h + crc(h) + b''.join(ud[i : i + 16] + crc(ud[i : i + 16]) for i in range(0, len(ud), 16))


rd = dnp(b'\xc0\xc0\1\x3c\1\6', 4, 3, 0xC4)
conv(1, 20000, [(0, rd), (1, dnp(b'\xc0\xc0\x81\0\2', 3, 4, 0x44))])
case('ot-dnp3')
conv(1, 20000, [(0, rd), (1, dnp(b'\xc0\xc0\x81\x80\0\1\2\0\0\0\1', 3, 4, 0x44))])
near('ot-dnp3+ot-write--restart-bit-only')
s7 = lambda t, par, dat=b'', err=b'': (lambda b: b'\3\0' + P2(len(b) + 4) + b)(
    b'\2\xf0\x80\x32' + bytes([t]) + b'\0\0\0\1' + P2(len(par)) + P2(len(dat)) + err + par + dat
)
rv = s7(1, b'\4\1\x12\x0a\x10\2\0\1\0\1\x84\0\0\0')
conv(1, 102, [(0, rv), (1, s7(3, b'\4\1', b'', b'\x87\4'))])
case('ot-s7')
conv(1, 102, [(0, rv), (1, s7(3, b'\4\1', b'\xff\4\0\x08\1', b'\0\0'))])
near('ot-s7+ot-write--reading')
bn = lambda b: b'\x81\x0a' + P2(len(b) + 6) + b'\1\4' + b
udp(1, C, S, 47808, 47808, bn(b'\0\5\1\x0c\x0c\0\0\0\1\x19\x55'))
udp(1.01, S, C, 47808, 47808, b'\x81\x0a\0\x0d\1\0\x50\1\x0c\x91\1\x91\x1f')
case('ot-bacnet')
udp(1, C, S, 47808, 47808, bn(b'\0\5\1\x0c\x0c\0\0\0\1\x19\x55'))
udp(1.01, S, C, 47808, 47808, b'\x81\x0a\0\x14\1\0\x30\1\x0c\x0c\0\0\0\1\x19\x55\x3e\x44\0\0\0\0\x3f')
near('ot-bacnet+ot-write--reading')
# Active Directory
xt = lambda n, b: dl(0xA0 | n, b)
num = lambda n: b'\2\1' + bytes([n])
pn = lambda t, s: dl(0x30, xt(0, num(t)) + xt(1, dl(0x30, b''.join(dl(0x1B, x.encode()) for x in s.split('/')))))
en = lambda e: dl(0x30, xt(0, num(e)) + xt(2, dl(4, b'\x5a' * 90)))


def kdc(t, user, spn=None, et=18, pa=True, err=0):
    sn = spn or 'krbtgt/EXAMPLE.LOCAL'
    tg = spn is not None
    pad_ = xt(3, dl(0x30, dl(0x30, xt(1, num(1 if tg else 2)) + xt(2, dl(4, b'\x5a' * 40))))) if pa or tg else b''
    body = dl(
        0x30,
        xt(0, b'\3\5\0\x40\0\0\0')
        + (b'' if tg else xt(1, pn(1, user)))
        + xt(2, dl(0x1B, b'EXAMPLE.LOCAL'))
        + xt(3, pn(2, sn))
        + xt(5, dl(0x18, b'20370913024805Z'))
        + xt(7, num(9))
        + xt(8, dl(0x30, num(et))),
    )
    udp(
        t,
        C,
        S,
        random.randint(50000, 60000),
        88,
        dl(0x6C if tg else 0x6A, dl(0x30, xt(1, num(5)) + xt(2, num(12 if tg else 10)) + pad_ + xt(4, body))),
    )
    p = gen.OUT[-1]
    q = Ether(p[1])[UDP].sport
    if err:
        r = dl(
            0x7E,
            dl(
                0x30,
                xt(0, num(5))
                + xt(1, num(30))
                + xt(4, dl(0x18, b'20261222120000Z'))
                + xt(5, num(0))
                + xt(6, num(err))
                + xt(9, dl(0x1B, b'EXAMPLE.LOCAL'))
                + xt(10, pn(2, sn)),
            ),
        )
    else:
        r = dl(
            0x6D if tg else 0x6B,
            dl(
                0x30,
                xt(0, num(5))
                + xt(1, num(13 if tg else 11))
                + xt(3, dl(0x1B, b'EXAMPLE.LOCAL'))
                + xt(4, pn(1, user))
                + xt(
                    5,
                    dl(
                        0x61,
                        dl(0x30, xt(0, num(5)) + xt(1, dl(0x1B, b'EXAMPLE.LOCAL')) + xt(2, pn(2, sn)) + xt(3, en(et))),
                    ),
                )
                + xt(6, en(et)),
            ),
        )
    udp(t + 0.003, S, C, 88, q, r)


K = [(1, 'krb')]
SP = ['MSSQLSvc/db%d.example.local' % k for k in range(7)]
[kdc(1 + k * 0.2, 'ana', s, 23) for k, s in enumerate(SP)]
case('krb-roast', snap=900)
[kdc(1 + k * 0.2, 'ana', s, 18) for k, s in enumerate(SP)]
[kdc(4 + k * 0.2, 'ana', s, 23) for k, s in enumerate(SP[:3])]
near('krb-roast--aes-and-three-old-ones', snap=900)
kdc(1, 'svc-old', pa=False, et=23)
case('krb-asrep', snap=900)
kdc(1, 'ana', pa=False, err=25)
kdc(1.1, 'ana')
near('krb-asrep--proof-asked-and-given', snap=900)
[kdc(1 + k * 0.5, 'user%02d' % k, err=24) for k in range(12)]
case('krb-spray', snap=900)
[kdc(1 + k * 0.5, 'ana', err=24) for k in range(9)]
near('krb-spray--one-person-insisting', snap=900)


def nt3(user, l):
    u = user.encode('utf-16le')
    m = (
        b'NTLMSSP\0\3\0\0\0'
        + struct.pack('<HHI', 24, 24, 88 + len(u))
        + struct.pack('<HHI', l, l, 112 + len(u))
        + struct.pack('<HHI', 0, 0, 88)
        + struct.pack('<HHI', len(u), len(u), 88)
        + struct.pack('<HHI', 0, 0, 88)
        + struct.pack('<HHI', 0, 0, 88)
        + b'\1\2\x88\xa2'
        + b'\0' * 24
        + u
        + b'\x5a' * 24
        + b'\x5a' * l
    )
    b = (
        b'\xfeSMB@\0\0\0\0\0\0\0\1\0\x01\0'
        + b'\0' * 48
        + b'\x19\0\0\1'
        + b'\0' * 8
        + struct.pack('<HH', 88, len(m))
        + b'\0' * 8
        + m
    )
    return b'\0' + P4(len(b))[1:] + b


[conv(1 + k * 0.5, 445, [(0, nt3('user%d' % k, 150)), (1, smb2(0xC000006D))]) for k in range(7)]
case('ntlm-spray', snap=900)
[conv(1 + k * 0.5, 445, [(0, nt3('ana', 150)), (1, smb2(0xC000006D))]) for k in range(4)]
near('ntlm-spray+ntlm-v1--four-tries-of-one-user', snap=900)
conv(1, 445, [(0, nt3('ana', 24)), (1, smb2(0))])
case('ntlm-v1', snap=900)


# DNS answers
def two(b):
    i = 77
    q = DNSQR(qname='bank.example.com')
    udp(1, C, N1, 50777, 53, bytes(DNS(id=i, rd=1, qd=q)))
    [
        udp(
            1.004 + k * 0.01,
            N1,
            C,
            53,
            50777,
            bytes(DNS(id=i, qr=1, qd=q, an=DNSRR(rrname='bank.example.com', rdata=a))),
        )
        for k, a in enumerate(['198.51.100.9', b])
    ]


two('203.0.113.9')
case('dns-poison')
two('198.51.100.9')
near('dns-poison--same-answer-twice')
dns(1, C, N1, 'portal.example.com', '198.51.100.9')
dns(2, C, N2, 'portal.example.com', '10.1.1.9')
case('dns-mixed')
dns(1, C, N1, 'portal.example.com', '198.51.100.9')
dns(2, C, N2, 'portal.example.com', '203.0.113.9')
near('dns-mixed--two-public-addresses')

# ---- weak signs: a working day in an office of ten people, with a backup server and one person of the support team. Nobody attacks, and yet
# there is a lot that looks bad. Each fault adds one habit of a careful intruder to the same day
FS, DC, BK, ERP = '10.20.0.13', '10.20.0.10', '10.20.0.15', '10.20.0.41'
PC = ['192.168.20.%d' % k for k in range(31, 41)]
BAD = PC[6]
OPS = PC[1]
H = 3600
SITES = [
    ('www.example.com', '198.51.100.20'),
    ('mail.example.com', '198.51.100.25'),
    ('docs.example.net', '198.51.100.80'),
    ('news.example.org', '203.0.113.40'),
]


def talk(
    t, c, name, s, up, dn, port=443
):  # one TLS conversation with these volumes, in large segments to keep the file small
    f = Tcp(t, c, s, port, 0.02).open()
    f.send(0, hello(name))
    f.t += 0.02
    f.send(1, shello())
    f.t += 0.001
    f.ackit(0)
    for w, n in ((0, up), (1, dn)):
        while n > 0:
            f.send(w, b'\x17\3\3' + b'q' * min(n, 61000))
            n -= 61000
            f.t += 0.01
            f.ackit(1 - w)
    f.close()


def files(t, c, n, s=FS, sign=None):  # reads n bytes over SMB
    f = Tcp(t, c, s, 445, 0.002).open()
    if sign:
        f.send(0, nt3(sign, 150))
        f.t += 0.01
        f.send(1, smb2(0))
        f.t += 0.01
    while n > 0:
        f.send(1, b'\0' + b'q' * min(n, 61000))
        n -= 61000
        f.t += 0.01
        f.ackit(0)
    f.close()


def rdp(t, c, s, port=3389):
    f = Tcp(t, c, s, port, 0.002).open()
    f.req(pad(400), pad(900))
    f.close()


def day(sites=True):
    for i, c in enumerate(PC):
        files(60 + i * 7, c, 300000, sign='user%d' % i)
        t = 100 + i
        while sites and t < 8 * H:  # a person opens several pages at once and then stops to read
            n, s = random.choice(SITES)
            for _ in range(random.randint(1, 4)):
                talk(t, c, n, s, 2000, 40000)
                t += random.uniform(0.5, 6)
            t += random.expovariate(1 / 2400)
        files(4 * H + i * 60, c, random.randint(1, 4) * 10**6)
    for k in range(3):
        files(600 + k * 2 * H, BK, 30 * 10**6, sign='svc-backup')
        talk(900 + k * 2 * H, BK, 'backup.example.net', '203.0.113.113', 28 * 10**6, 20000)
    rdp(1 + H // 2, PC[3], ERP)
    rdp(900 + H // 2, '10.20.0.12', ERP)  # works on this server every day
    for k in range(7):
        rdp(5000 + k * 60, OPS, '10.20.0.%d' % (20 + k))  # support team
    p = '\\\\10.20.0.20\\C$'.encode('utf-16le')
    f = Tcp(5100, OPS, '10.20.0.20', 445, 0.002).open()
    f.send(0, nt3('user1', 150))
    f.t += 0.01
    f.send(1, smb2(0))
    f.t += 0.01
    q = b'\xfeSMB@\0\0\0\0\0\0\0\3\0\x01\0' + b'\0' * 48 + b'\x09\0\0\0' + struct.pack('<HH', 72, len(p)) + p
    f.send(0, b'\0' + struct.pack('>I', len(q))[1:] + q)
    f.t += 0.01
    f.send(1, smb2(0))
    f.t += 0.01
    f.close()
    for k in range(60):
        talk(
            30 + k * 300, PC[8], 'agent.example.org', '198.51.100.138', 300, 300
        )  # monitoring agent, every five minutes
    talk(5 * H, PC[4], 'share.example.net', '203.0.113.104', 18 * 10**6, 30000)  # a person sends a video to a customer


def calls():
    t = 1.5 * H
    for _ in range(30):
        talk(t, BAD, 'api.quiet.example', '203.0.113.77', 700, 900)
        t += random.uniform(420, 1140)


def sign():
    files(2.4 * H, BAD, 200000, sign='svc-backup')


def first():
    rdp(2.9 * H, BAD, ERP, 5985)


def take():
    for k in range(3):
        files(3.2 * H + k * 300, BAD, 28 * 10**6)


def send():
    for k in range(18):
        talk(
            4.5 * H + k * 400,
            BAD,
            'up.example.net',
            ('203.0.113.201', '203.0.113.202', '203.0.113.203')[k % 3],
            14 * 10**5,
            9000,
        )


end8 = 8 * H + 60
day()
DAY = list(gen.OUT)
gen.OUT.clear()  # the same day for all, because making it is slow


def habits(n, *a, to=case):
    gen.OUT.extend(DAY)
    [f() for f in a]
    to(n, snap=700, fin=end8)


habits('far-calls+acct-odd+admin-new+host-risk--working-day', to=near)
files(4000, C, 28 * 10**6)
talk(100, C, 'up.example.net', E1, 28 * 10**6, 9000)
talk(5000, C, 'up.example.net', E1, 2 * 10**6, 9000)
near('stage-out--uploaded-before-reading', snap=700, fin=6000)
habits('far-calls', calls)
habits('acct-odd', sign)
habits('admin-new', first)
habits('stage-out', take, send)
habits('peer-odd', take)
habits('host-risk', calls, sign, first, take, send)
import plant_net  # noqa: F401 (the second part: local network, routers, balancers, firewalls, Windows, Linux, mail and the plant floor)
import plant_edge  # noqa: F401 (and pairs around the limits that the others do not come close to)
import plant_hidden  # noqa: F401 (and data hidden in the headers)
