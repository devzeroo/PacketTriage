"""Scenes 61 to 80: clouds, names, web, applications and storage. What the first sixty did not have."""

import base64, contextlib, hashlib, json, zlib

from kit import *
from faults import A, E, M, H, APP, CON, NAM, WEB, office

CLD = 'Cloud, containers and VPN'
P2, P4 = (lambda n: struct.pack('>H', n)), (lambda n: struct.pack('>I', n))


def later(t, f, *a, **k):
    """a planted fault begins at second 1: here it begins when the scene needs it"""
    n = len(gen.OUT)
    r = f(*a, **k)
    gen.OUT[n:] = [(x + t - 1, b, l) for x, b, l in gen.OUT[n:]]
    return r


@contextlib.contextmanager
def between(c, s):
    """the borrowed builders of a conversation, between these two machines"""
    was = A['conv'].__defaults__
    A['conv'].__defaults__ = (c, s, *was[2:])
    try:
        with A.at(C=c, S=s):
            yield
    finally:
        A['conv'].__defaults__ = was


def udp(t, a, b, sp, dp, data, ttl=64):
    put(t, ip(a, b, ttl) / UDP(sport=sp, dport=dp) / Raw(data))


# ---- cloud, containers and VPN ----
PODS = [
    ('catalog.shop.svc.cluster.local', '10.96.14.11', 0.002),
    ('sessions.shop.svc.cluster.local', '10.96.14.12', 0.002),
    ('images.shop.svc.cluster.local', '10.96.14.13', 0.003),
    ('metrics.tools.svc.cluster.local', '10.96.31.7', 0.002),
]


def pods(end, every=1.5):
    o = Office('10.244.1.', (11, 12, 13, 14, 15))
    o.dns = '10.96.0.10'
    t = 0.4
    while t < end - 3:
        o.web(t, site=random.choice(PODS))
        t += random.expovariate(1 / every)
    for k in range(end // 10):
        web(
            1 + k * 10,
            '10.244.1.1',
            o.c[k % 5],
            [(hreq('GET', '/healthz', o.c[k % 5] + ':8080', 'kube-probe/1.31'), hres(200, b'ok', 'text/plain'))],
            0.0004,
            8080,
        )
    return o


@scene(61, 'kubernetes-wrong-service-name', 'The new version starts, and no order is accepted', CLD, M, '2026-11-24T19:20:00',
    'A new version went to the cluster. All the pods are green, but the orders stop at the payment and at the reservation of stock. The capture was made at the node.',
    [('Which name does the orders pod ask for, and what is the answer?', 'payment.shop.svc.cluster.local. CoreDNS says that it does not exist.', 'dns.flags.rcode == 3'),
     ('What is the right name?', 'payments, with an s. Another pod asks for it and gets 10.96.14.20.', 'dns.qry.name == "payments.shop.svc.cluster.local" && dns.a'),
     ('And the reservation of stock?', 'The gRPC service answers with status 14, UNAVAILABLE. The network reaches it: the program behind it is not ready.', 'tcp.srcport == 50051 && tcp.len > 40')],
    ['k8s-dns', 'grpc-down'])  # fmt: skip
def _():
    o = pods(120)
    for k in range(9):
        t = 12 + k * 11.3 + random.uniform(0, 3)
        dns(t, o.c[1], o.dns, 'payment.shop.svc.cluster.local', rc=3)
        dns(t + 0.006, o.c[1], o.dns, 'payment.shop.svc.cluster.local', rc=3)
        with between(o.c[1], '10.96.14.30'):
            A.h2(t + 1.1, A.gr(14), '/shop.Inventory/Reserve')
    for k in range(4):
        dns(9 + k * 27, o.c[3], o.dns, 'payments.shop.svc.cluster.local', '10.96.14.20')
        tls(
            9.03 + k * 27,
            o.c[3],
            '10.96.14.20',
            'payments.shop.svc.cluster.local',
            0.002,
            ct=cert('payments.shop.svc.cluster.local', -40, 325),
        )
    o.done()


def tunnel(n, vni, port=4789, mtu=0):
    """puts each packet since the n-th inside VXLAN, from the node of who sends to the node of who receives"""
    o = gen.OUT[n:]
    del gen.OUT[n:]
    node = lambda a: '10.20.1.1%d' % a[2]
    for t, b, l in o:
        s, d = b[26:30], b[30:34]
        v = vni(s, d) if callable(vni) else vni
        x = (
            IP(src=node(s), dst=node(d), id=ipid(node(s)), flags=0 if mtu else 'DF')
            / UDP(sport=49152 + zlib.crc32(s + d) % 16000, dport=port, chksum=0)
            / Raw(b'\x08\0\0\0' + P4(v)[1:] + b'\0' + b)
        )
        for i, f in enumerate(fragment(x, mtu - 20) if mtu and len(x) > mtu else [x]):
            put(t + i * 0.00001, Ether(src=mac(node(s)), dst=mac(node(d))) / f)


@scene(62, 'overlay-with-two-networks', 'Pods that answer into the wrong network', CLD, H, '2026-11-25T08:15:00',
    'One node of the cluster was built again during the night. Since then, the pods of that node are alone: nobody talks to them, and they talk to nobody. The nodes ping each other.',
    [('Which tunnel network does each node use?', 'Node 10.20.1.11 sends in VXLAN network 5001. Node 10.20.1.12, the new one, answers in 5002.', 'vxlan.vni == 5002'),
     ('Is the pod on the new node working?', 'Yes. It receives the SYN and answers, again and again. The other side never accepts the answer, because it comes from another network.', 'vxlan.vni == 5002 && tcp.flags == 0x012'),
     ('Do the other nodes work?', 'Yes. Nodes 11 and 13 use 5001 on both sides, and their pods talk normally.', 'ip.addr == 10.20.1.13 && tcp.len > 0')],
    ['vni-mix'])  # fmt: skip
def _():
    n = len(gen.OUT)
    for k in range(40):
        http(
            1 + k * 2.9 + random.uniform(0, 1),
            '10.244.1.%d' % random.randint(5, 9),
            '10.244.3.%d' % random.choice((7, 8)),
            'catalog',
            'GET',
            '/v1/items?page=%d' % k,
            200,
            port=8080,
            n=random.randint(200, 900),
        )
    for k in range(14):
        f = Tcp(4 + k * 7.7, '10.244.1.%d' % (5 + k % 4), '10.244.2.9', 8080, 0.002)
        for d in (0, 1.01, 3.03):
            f.raw(0, 'S', t=f.t + d)
            f.raw(1, 'SA', ack=f.q[0] + 1, t=f.t + d + 0.0012)
    tunnel(n, lambda s, d: 5002 if s[2] == 2 else 5001)
    for k in range(20):
        ping(3 + k * 5.5, '10.20.1.11', '10.20.1.12', 1, 0.0006)


@scene(63, 'node-firewall-blocks-the-pods', 'Half of the cluster cannot see the other half', CLD, M, '2026-11-26T15:05:00',
    'A security update turned on the firewall of one node. The node is Ready, its pods run, and every call to them ends in timeout. This was recorded on node 10.20.1.11.',
    [('What happens to the calls to the pods of node 12?', 'The SYN leaves inside the tunnel, is repeated, and nothing comes back.', 'ip.dst == 10.20.1.12 && vxlan && tcp.flags.syn == 1'),
     ('Is the node itself reachable?', 'Yes. The ping and the kubelet on port 10250 answer.', 'ip.src == 10.20.1.12 && !vxlan'),
     ('What has to be opened?', 'UDP port 4789 between the nodes, which carries VXLAN.', 'udp.dstport == 4789 && ip.dst == 10.20.1.12')],
    ['pod-none'])  # fmt: skip
def _():
    n = len(gen.OUT)
    for k in range(44):
        http(
            1 + k * 2.6 + random.uniform(0, 1),
            '10.244.1.%d' % random.randint(5, 9),
            '10.244.3.%d' % random.choice((7, 8)),
            'catalog',
            'GET',
            '/v1/items?page=%d' % k,
            200,
            port=8080,
            n=random.randint(200, 900),
        )
    for k in range(13):
        syns(3 + k * 8.1, '10.244.1.%d' % (5 + k % 4), '10.244.2.%d' % (9 + k % 2), 8080, (0, 1.02, 3.05))
    tunnel(n, 5001)
    for k in range(22):
        ping(2 + k * 5, '10.20.1.11', '10.20.1.12', 1, 0.0006)
    for k in range(8):
        tls(
            6 + k * 14,
            '10.20.1.11',
            '10.20.1.12',
            'node-12.example.local',
            0.0008,
            port=10250,
            ct=cert('node-12.example.local', -90, 275),
        )


G1, G2, G3 = '198.51.100.1', '203.0.113.2', '203.0.113.77'


def ike(t, a, b, exch, spi, body, reply=False, mid=0, first=33):
    """one message of IKEv2, from a to b"""
    udp(
        t,
        a,
        b,
        500,
        500,
        spi[0]
        + (spi[1] if reply or exch != 34 else b'\0' * 8)
        + bytes([first, 0x20, exch, 0x20 if reply else 8])
        + P4(mid)
        + P4(28 + len(body))
        + body,
        58,
    )


def part(nxt, b):
    return bytes([nxt, 0]) + P2(len(b) + 4) + b


def offer(enc, bits, prf, integ, dh):
    tr = [(1, enc, b'\x80\x0e' + P2(bits)), (2, prf, b''), (3, integ, b''), (4, dh, b'')]
    x = b''.join(
        bytes([3 if i < 3 else 0, 0]) + P2(8 + len(z)) + bytes([k, 0]) + P2(n) + z for i, (k, n, z) in enumerate(tr)
    )
    return bytes([0, 0]) + P2(8 + len(x)) + bytes([1, 1, 0, 4]) + x


def init(sa, dh, size=256):
    return part(34, sa) + part(40, P2(dh) + b'\0\0' + random.randbytes(size)) + part(0, random.randbytes(32))


def esp(t, a, b, spi, seq, n):
    put(
        t,
        Ether(src=mac(a), dst=mac(b))
        / IP(src=a, dst=b, proto=50, ttl=58, id=ipid(a))
        / Raw(P4(spi) + P4(seq) + random.randbytes(n)),
    )


@scene(64, 'vpn-proposals-do-not-match', 'The VPN with the new partner does not come up', CLD, M, '2026-11-27T14:10:00',
    'Two tunnels were created today, one for the partner and one for the new branch. Both sides swear that the configuration is the same. The tunnel of the old branch works.',
    [('What does the partner, 203.0.113.2, answer?', 'NO_PROPOSAL_CHOSEN: it accepts none of the algorithms that were offered.', 'isakmp.notify.msgtype == 14'),
     ('What was offered?', 'AES-CBC with 128 bits, SHA-1 and Diffie-Hellman group 2, which many devices no longer accept.', 'isakmp.tf.id.dh == 2'),
     ('Is the problem of the new branch the same?', 'No. 203.0.113.77 does not answer at all: wrong address, device off, or a filter on UDP port 500.', 'isakmp && ip.dst == 203.0.113.77')],
    ['ike-prop', 'ike-none'])  # fmt: skip
def _():
    for k in range(9):
        t, spi = 5 + k * 12.4, (random.randbytes(8), b'\0' * 8)
        ike(t, G1, G2, 34, spi, init(offer(12, 128, 2, 2, 2), 2, 128))
        ike(t + 0.021, G2, G1, 34, spi, part(0, b'\0\0\0\x0e'), True, first=41)
    for k in range(4):
        spi, x = (random.randbytes(8), b'\0' * 8), init(offer(12, 256, 5, 12, 14), 14)
        for d in (0, 2, 6, 14):
            ike(8 + k * 27 + d, G1, G3, 34, spi, x)
    t, q = 0.2, [0, 0]
    while t < 118:  # the tunnel of the old branch, healthy
        w = random.random() < 0.6
        q[w] += 1
        esp(
            t,
            '203.0.113.30' if w else G1,
            G1 if w else '203.0.113.30',
            0xC1A20011 if w else 0xC77E0042,
            q[w],
            random.choice((84, 132, 452, 1412)),
        )
        t += random.expovariate(16)


@scene(65, 'vpn-one-way', 'The tunnel is up, and the branch hears nothing', CLD, H, '2026-11-30T09:40:00',
    'Both devices show the VPN in green. From the head office, every ping to the branch is lost. The branch says that it receives the pings and answers them.',
    [('Did the negotiation finish?', 'Yes. IKE_SA_INIT and IKE_AUTH have question and answer.', 'isakmp.exchangetype == 35'),
     ('What crosses after that?', 'ESP from 198.51.100.1 to 203.0.113.2, and nothing in the other direction.', 'esp'),
     ('Where is the fault, then?', 'On the way back: a rule that lets UDP port 500 in and does not let protocol 50 (ESP) in, or a wrong route at the branch. Encapsulation in UDP 4500 avoids the first one.', 'esp && ip.dst == 203.0.113.2')],
    ['esp-oneway'])  # fmt: skip
def _():
    spi = random.randbytes(8), random.randbytes(8)
    sa = offer(12, 256, 5, 12, 14)
    ike(2, G1, G2, 34, spi, init(sa, 14))
    ike(2.018, G2, G1, 34, spi, init(sa, 14), True)
    sk = lambda n: part(35, random.randbytes(n))
    ike(2.03, G1, G2, 35, spi, sk(204), mid=1, first=46)
    ike(2.052, G2, G1, 35, spi, sk(188), True, 1, 46)
    t, n = 3, 0
    while t < 148:
        n += 1
        esp(t, G1, G2, 0xC40D1177, n, random.choice((116, 116, 132, 196)))
        t += random.expovariate(5)
    for k in range(7):  # the devices still see each other
        ike(22 + k * 20, G1, G2, 37, spi, sk(60), mid=2 + k, first=46)
        ike(22.017 + k * 20, G2, G1, 37, spi, sk(60), True, 2 + k, 46)
    for k in range(18):
        tls(
            4 + k * 8,
            G1,
            random.choice(('198.51.100.80', '198.51.100.140')),
            'cdn.example.net',
            0.011,
            ct=cert('cdn.example.net', -90, 275),
        )


# ---- names and addresses ----
def ask4(t, m, name, x, secs=0):
    put(t, Ether(src=m, dst='ff:ff:ff:ff:ff:ff') / IP(src='0.0.0.0', dst='255.255.255.255', id=random.randrange(65536)) / UDP(sport=68, dport=67)
        / BOOTP(op=1, xid=x, secs=secs, chaddr=bytes.fromhex(m.replace(':', '')) + b'\0' * 10) / DHCP(options=[('message-type', 'discover'), ('client_id', b'\1' + bytes.fromhex(m.replace(':', ''))), ('hostname', name), ('vendor_class_id', 'MSFT 5.0'), ('param_req_list', [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121]), 'end']))  # fmt: skip


@scene(66, 'dhcp-does-not-answer', 'The new floor has no network', NAM, E, '2026-12-01T07:45:00',
    'The third floor opened today. The cables are connected and the lights blink, but no computer opens anything. The rest of the building works. The capture was made on a port of that floor.',
    [('What do the computers ask for, and who answers?', 'An address, with DHCP Discover. Nobody makes an offer.', 'dhcp.option.dhcp == 1'),
     ('Which addresses do they use in the end?', 'Addresses that begin with 169.254, which the computer invents when it gives up waiting.', 'ip.src == 169.254.0.0/16'),
     ('What was forgotten?', 'The DHCP relay (ip helper-address) of the new VLAN, or its range on the server. The broadcast does not leave the VLAN alone.', None)],
    ['dhcp-none', 'apipa'])  # fmt: skip
def _():
    for i in range(9):
        m, a = '02:42:a9:fe:%02x:%02x' % (20 + i, 40 + i * 7), '169.254.%d.%d' % (20 + i, 40 + i * 7)
        t, n = 2 + i * 5.1 + random.uniform(0, 3), 'floor3-%02d' % (i + 1)
        for r in range(2):
            x = random.randrange(2**32)
            for d, s in ((0, 0), (4, 4), (12, 12), (28, 28)):
                if t + r * 62 + d < 148:
                    ask4(t + r * 62 + d + random.uniform(0, 0.4), m, n, x, s)
        for d in (32, 33, 34):
            put(t + d, Ether(src=m, dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=m, psrc='0.0.0.0', pdst=a))
        put(t + 35, Ether(src=m, dst='ff:ff:ff:ff:ff:ff') / ARP(op=1, hwsrc=m, psrc=a, pdst=a))
        for d in (36, 37.5, 39, 60, 75):
            if t + d < 148:
                q = bytes(DNS(id=0, rd=0, qd=DNSQR(qname='intranet.local')))
                put(
                    t + d,
                    Ether(src=m, dst='01:00:5e:00:00:fb')
                    / IP(src=a, dst='224.0.0.251', ttl=255, id=random.randrange(65536))
                    / UDP(sport=5353, dport=5353)
                    / Raw(q),
                )
    [stp(0.3 + k * 2, '02:bb:00:00:03:01', '02:bb:00:00:00:01') for k in range(74)]
    [lldp(4 + k * 30, '02:bb:00:00:03:01', b'sw-floor3', b'Gi1/0/12') for k in range(5)]


def clock(t, c, s, t0, off=0.0, st=2, ref=b'\x0a\x14\0\x0a'):
    f = lambda x: P4(int(x) + 2208988800) + P4(int((x % 1) * 2**32))
    q = f(t0 + t)
    udp(t, c, s, 123, 123, b'\x23\0\x06\xe9' + b'\0' * 36 + q)
    r = f(t0 + t + off + 0.0008)
    h = (
        (b'\xe4' if st == 16 else b'\x24')
        + bytes([st, 6, 0xE9])
        + P4(0 if st == 16 else 1200)
        + P4(65536 if st == 16 else 2100)
        + (b'INIT' if st == 16 else ref)
    )
    udp(t + 0.0015, s, c, 123, 123, h + (b'\0' * 8 if st == 16 else f(t0 + t + off - 300)) + q + r + r, 63)


@scene(67, 'clocks-that-do-not-agree', 'The logs tell two different stories', NAM, M, '2026-12-02T03:30:00',
    'During an investigation, the log of the database shows the answer seven minutes before the question. Somebody deleted something, or somebody has the wrong time.',
    [('Which time server is wrong, and by how much?', '10.20.0.15. It answers about 420 seconds ahead of the capture.', 'ntp.flags.mode == 4 && ip.src == 10.20.0.15'),
     ('What is the problem of 10.20.0.14?', 'It says that it has no reference: stratum 16, not synchronized. Whoever asks it keeps its own clock.', 'ntp.flags.mode == 4 && ntp.flags.li == 3'),
     ('Who is still right?', '10.20.0.10, the domain controller, stratum 2, with the same time as the capture.', 'ntp.stratum == 2 && ip.src == 10.20.0.10')],
    ['ntp-off', 'ntp-bad'])  # fmt: skip
def _():
    o = office('2026-12-02T03:30:00', 260, 3)
    for k in range(16):
        clock(5 + k * 16, o.c[k % 3], '10.20.0.15', o.t0, 420.3)
        clock(9 + k * 16, o.c[3 + k % 3], '10.20.0.14', o.t0, 0, 16)
        clock(12 + k * 16, o.c[6 + k % 2], '10.20.0.10', o.t0)
    o.done()


@scene(68, 'ipv6-routers-nobody-ordered', 'Some computers lose the network, and only with IPv6', NAM, H, '2026-12-03T10:20:00',
    'The company does not use IPv6, says the network team. Even so, since a visitor connected a small router, some sites stopped opening on some computers.',
    [('How many IPv6 routers announce themselves?', 'Two: fe80::1, of the company, and fe80::66, which nobody knows.', 'icmpv6.type == 134'),
     ('What does the second one offer?', 'Another prefix, 2001:db8:66::/64, and itself as the way out. The computers accept both, because the announcement asks for no password.', 'icmpv6.opt.prefix == 2001:db8:66::'),
     ('What else is wrong with 2001:db8:10::77?', 'Two machines answer for it, with different MAC addresses.', 'icmpv6.type == 136 && icmpv6.nd.na.target_address == 2001:db8:10::77')],
    ['ra-multi', 'nd-dup'])  # fmt: skip
def _():
    o = office('2026-12-03T10:20:00', 120)
    ll = lambda m: 'fe80::' + m
    for k in range(12):
        for d, s, m, px, pr in (
            (0, '1', '02:aa:00:00:00:01', '2001:db8:10::', 0),
            (3.7, '66', '02:66:00:00:00:66', '2001:db8:66::', 1),
        ):
            put(
                2 + k * 10 + d,
                Ether(src=m, dst='33:33:00:00:00:01')
                / IPv6(src=ll(s), dst='ff02::1', hlim=255)
                / ICMPv6ND_RA(prf=pr, routerlifetime=1800, chlim=64)
                / ICMPv6NDOptPrefixInfo(prefix=px, prefixlen=64)
                / ICMPv6NDOptSrcLLAddr(lladdr=m),
            )
    T = '2001:db8:10::77'
    for k in range(8):
        c, cm = 'fe80::%d' % (21 + k % 4), '02:42:c0:a8:0a:%02x' % (21 + k % 4)
        put(
            5 + k * 13,
            Ether(src=cm, dst='33:33:ff:00:00:77')
            / IPv6(src=c, dst='ff02::1:ff00:77', hlim=255)
            / ICMPv6ND_NS(tgt=T)
            / ICMPv6NDOptSrcLLAddr(lladdr=cm),
        )
        for d, m in ((0.001, '02:42:0a:14:00:77'), (0.0024, '02:9c:1f:00:41:0b')):
            put(
                5 + k * 13 + d,
                Ether(src=m, dst=cm)
                / IPv6(src=T, dst=c, hlim=255)
                / ICMPv6ND_NA(tgt=T, R=0, S=1, O=1)
                / ICMPv6NDOptDstLLAddr(lladdr=m),
            )
    o.done()


@scene(69, 'dnssec-signature-expired', 'The site of the bank exists only outside the company', NAM, H, '2026-12-04T09:15:00',
    'bank.example.com opens on the phone and does not open in the office. The other sites are fine. The DNS server of the office was updated last week and is proud of its security.',
    [('What does the DNS server answer?', 'Server failure (SERVFAIL) for that name, at once and every time.', 'dns.flags.rcode == 2'),
     ('Does it say why?', 'Yes, in the extended error: DNSSEC, "signature expired".', 'dns.opt.ext_error.info_code == 7'),
     ('Who has to act?', 'The owner of the domain, who has to sign the zone again. The phone opens it because its DNS does not check signatures.', None)],
    ['dns-dnssec'])  # fmt: skip
def _():
    o = office('2026-12-04T09:15:00', 120)
    for k in range(13):
        i, sp = random.randrange(65536), random.randint(50000, 64000)
        t, c, q = 6 + k * 8.4, o.c[k % 5], DNSQR(qname='bank.example.com')
        put(t, ip(c, o.dns) / UDP(sport=sp, dport=53) / DNS(id=i, rd=1, qd=q, ar=DNSRROPT(rclass=1232)))
        put(
            t + 0.002,
            ip(o.dns, c)
            / UDP(sport=53, dport=sp)
            / DNS(
                id=i,
                qr=1,
                rd=1,
                ra=1,
                rcode=2,
                qd=q,
                ar=DNSRROPT(rclass=1232, rdata=[EDNS0TLV(optcode=15, optdata=P2(7) + b'signature expired')]),
            ),
        )
    o.done()


# ---- web ----
@scene(70, 'api-limit-reached', 'The integration works in the morning and stops in the afternoon', WEB, E, '2026-12-07T15:10:00',
    'A job sends the invoices to the API of the government agency. After lunch it begins to fail, and the supplier of the job says that the API is unstable.',
    [('What does the API answer?', '429, Too Many Requests.', 'http.response.code == 429'),
     ('Does it say how long to wait?', 'Yes. Retry-After: 60, and the limit of 100 requests in a minute.', 'http.response.line contains "Retry-After"'),
     ('What does the job do with that?', 'It ignores it, and asks again within one second. It never gets out of the limit.', 'http.request.uri == "/v2/invoices"')],
    ['http-429'])  # fmt: skip
def _():
    o = office('2026-12-07T15:10:00', 120)
    app, api, t, n = '10.20.1.44', '198.51.100.61', 2, 0
    while t < 112:
        n += 1
        b = json.dumps({'invoice': 88000 + n, 'total': round(random.uniform(40, 900), 2)}).encode()
        ok = n <= 100
        web(t, app, api, [(hreq('POST', '/v2/invoices', 'api.invoices.example.org', 'invoice-job/3.1', 'Content-Type: application/json\r\n', b), hres(201, b'{"status":"received"}', 'application/json') if ok else
            b'HTTP/1.1 429 Too Many Requests\r\nServer: nginx\r\nContent-Type: application/json\r\nRetry-After: 60\r\nX-RateLimit-Limit: 100\r\nX-RateLimit-Remaining: 0\r\nContent-Length: 31\r\n\r\n{"error":"rate limit exceeded"}')], 0.014, think=0.02)  # fmt: skip
        t += random.uniform(0.35, 0.7) if ok else random.uniform(0.5, 1)
    o.done()


@scene(71, 'proxy-refuses-the-chat', 'The support chat opens at home and not in the office', WEB, M, '2026-12-08T11:05:00',
    'The company hired a support chat. The page opens, and the conversation never starts. The supplier tested it from home and says that there is nothing wrong.',
    [('Who refuses the address of the chat?', 'The proxy of the company, 10.20.0.8. It answers 403 to CONNECT chat.example.net.', 'http.request.method == "CONNECT" && http.host contains "chat"'),
     ('And the attempt without encryption?', 'The WebSocket passes through the proxy and comes back with 400, because the proxy removes the Upgrade header.', 'http.upgrade == "websocket"'),
     ('Do the other sites pass?', 'Yes. The same proxy opens the other addresses with 200.', 'http.response.code == 200 && ip.src == 10.20.0.8')],
    ['proxy-deny', 'ws-fail'])  # fmt: skip
def _():
    o = office('2026-12-08T11:05:00', 120, 4)
    P = '10.20.0.8'
    con = lambda h: (
        f'CONNECT {h}:443 HTTP/1.1\r\nHost: {h}:443\r\nUser-Agent: {CHROME}\r\nProxy-Connection: keep-alive\r\n\r\n'.encode()
    )
    no = page('Access denied', '<p>Category: Chat and messaging. Policy: Office.</p>')
    for k in range(10):
        web(
            5 + k * 11,
            o.c[k % 4],
            P,
            [(con('chat.example.net'), hres(403, no, rh='Via: 1.1 proxy.example.local\r\n', sv='proxy'))],
            port=3128,
        )
        web(7.5 + k * 11, o.c[k % 4], P, [(hreq('GET', 'http://chat.example.net/ws', 'chat.example.net', hd='Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n' % base64.b64encode(random.randbytes(16)).decode()),
            b'HTTP/1.1 400 Bad Request\r\nServer: chat\r\nVia: 1.1 proxy.example.local\r\nContent-Type: text/plain\r\nContent-Length: 27\r\n\r\nExpected a WebSocket client')], port=3128)  # fmt: skip
    for k in range(24):
        h = random.choice(OUTSIDE)[0]
        f = Tcp(3 + k * 4.7, o.c[k % 8], P, 3128, 0.002).open()
        say(f, con(h), b'HTTP/1.1 200 Connection established\r\nVia: 1.1 proxy.example.local\r\n\r\n', 0.02)
        say(f, hello(h), shello() + cert(h, -200, 165), 0.02)
        [f.req(pad(random.randint(200, 600)), random.randint(600, 9000)) for _ in range(2)]
        f.close()
    o.done()


def middle(cn, org, who):
    """a certificate for cn, made by the device in the middle"""
    from cryptography.hazmat.primitives.serialization import Encoding

    n = lambda o, c: x509.Name(
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, o), x509.NameAttribute(NameOID.COMMON_NAME, c)]
    )
    D = lambda d: datetime.datetime.fromtimestamp(lib.T0, datetime.timezone.utc) + datetime.timedelta(days=d)
    r = (
        x509.CertificateBuilder()
        .subject_name(n('Example Corp', cn))
        .issuer_name(n(org, who))
        .public_key(lib.KEY.public_key())
        .serial_number(zlib.crc32(cn.encode()) + 1)
    )
    d = (
        r.not_valid_before(D(-30))
        .not_valid_after(D(335))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(cn)]), False)
        .sign(lib.KEY, hashes.SHA256())
        .public_bytes(Encoding.DER)
    )
    L = lambda n: P4(n)[1:]
    m = b'\x0b' + L(len(d) + 6) + L(len(d) + 3) + L(len(d)) + d
    return b'\x16\x03\x03' + P2(len(m)) + m


@scene(72, 'firewall-opens-the-tls', 'The browser is happy and the program is not', WEB, H, '2026-12-09T16:40:00',
    'Since yesterday the backup program cannot reach its supplier: "certificate not trusted". On the same computer, the browser opens the same address with the padlock.',
    [('Who signed the certificate that arrives?', 'Not a public authority: Fortinet, FG100ETK0000001. The firewall of the company opens the TLS and signs again.', 'x509sat.printableString contains "FG100" || x509sat.uTF8String contains "FG100"'),
     ('What does the program do when it sees it?', 'It ends the connection with the alert "unknown CA".', 'tls.alert_message.desc == 48'),
     ('Why does the browser accept it?', 'The computers of the company trust the certificate of the firewall. The program carries its own list, and needs an exception in the inspection.', None)],
    ['tls-inspect'])  # fmt: skip
def _():
    o = office('2026-12-09T16:40:00', 120, ad=True, sites=INSIDE)
    F = 'Fortinet', 'FG100ETK0000001'
    for k in range(34):
        h, a, r = random.choice(OUTSIDE + [('vault.backup.example.net', '198.51.100.90', 0.014)])
        dns(2 + k * 3.3, o.c[k % 8], o.dns, h, a)
        tls(2.02 + k * 3.3, o.c[k % 8], a, h, r, ct=middle(h, *F))
    for k in range(9):
        f = Tcp(8 + k * 12 + random.uniform(-5, 5), o.c[2], '198.51.100.90', 443, 0.014).open()
        say(f, hello('vault.backup.example.net'), shello() + middle('vault.backup.example.net', *F), 0.01)
        f.send(0, b'\x15\x03\x03\0\2\2\x30')
        f.close()
    o.done()


@scene(73, 'waf-refuses-the-form', 'Only customers with an apostrophe cannot register', WEB, M, '2026-12-10T13:25:00',
    'Mr. O\'Brien and Ms. D\'Angelo cannot register on the site. The developers find no error in the log of the application: it never received the forms.',
    [('What do the refused forms receive?', 'A page with 200 and the title "Request Rejected", with a support ID.', 'http.response && http.file_data contains "Request Rejected"'),
     ('What do they have in common?', 'The apostrophe in the surname, %27 in the form.', 'urlencoded-form.value contains "\'"'),
     ('Who answers?', 'The application firewall in front of the site, which takes the apostrophe for SQL injection. The rule needs an exception for the field of the surname.', None)],
    ['waf-block'])  # fmt: skip
def _():
    o = office('2026-12-10T13:25:00', 120, 3)
    W, H_ = '10.20.0.70', 'register.example.com'
    P = [
        'maria+silva',
        'john+o%27brien',
        'ana+costa',
        'paul+smith',
        'giulia+d%27angelo',
        'rafael+souza',
        'sean+o%27neill',
        'lia+prado',
        'kate+o%27hara',
        'ivo+ramos',
    ]
    for k in range(20):
        c, who = '203.0.113.%d' % (20 + k * 7), P[k % 10]
        n = 4824615790236174902 + k * 977
        bad = page(
            'Request Rejected',
            'The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: %d<br>'
            % n,
        )
        body = ('name=%s&surname=%s&city=Recife' % tuple(who.split('+'))).encode()
        web(4 + k * 5.6, c, W, [(hreq('GET', '/', H_), hres(200, page('Register', '<form method=post action=/new>...</form>', 900))),
            (hreq('POST', '/new', H_, hd='Content-Type: application/x-www-form-urlencoded\r\n', body=body), hres(200, bad if '%27' in who else page('Welcome', '<p>Your account is ready.</p>'), sv='' if '%27' in who else 'nginx'))], 0.03)  # fmt: skip
    o.done(linux=[W])


@scene(74, 'load-balancer-probe-fails', 'One of the two servers never works', CON, M, '2026-12-11T14:30:00',
    'The load balancer has two servers in the pool, and all the visits go to only one of them. The other one is on, has memory to spare, and nobody complains about it.',
    [('What does the balancer, 10.20.0.5, ask every five seconds?', 'GET /health, to both servers.', 'http.request.uri == "/health"'),
     ('What does server 10.20.0.52 answer?', '503, always. That is why the balancer takes it out of the pool.', 'ip.src == 10.20.0.52 && http.response.code == 503'),
     ('Is the server really bad?', 'The body says which part is missing: the cache at 10.20.0.36. The network and the web server are fine.', 'http.file_data contains "cache"')],
    ['lb-probe'])  # fmt: skip
def _():
    o = office('2026-12-11T14:30:00', 120, 3)
    L, H_ = '10.20.0.5', 'shop.example.com'
    for k in range(23):
        web(
            2 + k * 5,
            L,
            '10.20.0.51',
            [
                (
                    hreq('GET', '/health', '10.20.0.51', 'lb-check/1.0'),
                    hres(200, b'{"db":"ok","cache":"ok"}', 'application/json'),
                )
            ],
            0.0006,
            8080,
            0.002,
        )
        web(
            2.4 + k * 5,
            L,
            '10.20.0.52',
            [
                (
                    hreq('GET', '/health', '10.20.0.52', 'lb-check/1.0'),
                    hres(503, b'{"db":"ok","cache":"10.20.0.36:6379 unreachable"}', 'application/json'),
                )
            ],
            0.0006,
            8080,
            0.002,
        )
    for k in range(60):
        web(
            1 + k * 1.9 + random.uniform(0, 1),
            L,
            '10.20.0.51',
            [
                (
                    hreq(
                        'GET',
                        random.choice(('/', '/item/%d' % (900 + k), '/cart')),
                        H_,
                        hd='X-Forwarded-For: 203.0.113.%d\r\n' % random.randint(5, 250),
                    ),
                    hres(200, page('Shop', n=random.randint(400, 5000))),
                )
            ],
            0.0006,
            8080,
        )
    o.done(linux=[L, '10.20.0.51', '10.20.0.52'])


@scene(75, 'accept-queue-full', 'It connects, and then nothing happens', CON, H, '2026-12-14T10:55:00',
    'At the peak, the stock service stops for minutes. The monitoring opens the port, sees it open and stays green. Restarting the service solves it until the next day.',
    [('Does the handshake finish?', 'For the client, yes: SYN, SYN-ACK and ACK. The client even sends its request.', 'tcp.port == 8081 && tcp.flags == 0x012'),
     ('What does the server do next?', 'It sends the same SYN-ACK again, as if the ACK had never arrived, and never confirms the request.', 'tcp.port == 8081 && tcp.analysis.retransmission'),
     ('What does that mean?', 'The queue of connections waiting for the program is full. The system answers, and the program does not accept anybody: stuck threads, or a backlog that is too small.', None)],
    ['tcp-backlog'])  # fmt: skip
def _():
    o = office('2026-12-14T10:55:00', 120)
    S = '10.20.0.81'
    for k in range(10):
        web(
            1 + k * 3.1,
            o.c[k % 8],
            S,
            [
                (
                    hreq('GET', '/stock/%d' % (400 + k), 'stock.example.local'),
                    hres(200, b'{"qty":%d}' % (k * 3), 'application/json'),
                )
            ],
            port=8081,
        )
    for k in range(16):
        f = Tcp(36 + k * 4.6, o.c[k % 8], S, 8081, 0.002)
        s1 = f.q[1]
        f.open()
        q, s = hreq('GET', '/stock/%d' % (500 + k), 'stock.example.local'), f.q[0]
        f.send(0, q)
        [f.raw(0, 'PA', q, seq=s, t=f.t + d) for d in (0.21, 0.63, 1.5, 3.2, 6.6) if f.t + d < 119]
        [f.raw(1, 'SA', seq=s1, ack=s, t=f.t + d) for d in (1.01, 3.03, 7.05) if f.t + d < 119]
    o.done(linux=[S])


# ---- applications and storage ----
@scene(76, 'kafka-without-a-leader', 'The events arrive late, and some never arrive', APP, H, '2026-12-15T17:15:00',
    'One of the three Kafka servers was restarted. Since then the orders program shows errors, and another program, which nobody touched, is slow.',
    [('What does the broker answer to the orders program, 10.20.1.45?', 'Error 6, NOT_LEADER_OR_FOLLOWER: it is asking the wrong server for that partition, and does not refresh its list.', 'kafka.error == 6'),
     ('And why is the program at 10.20.1.46 slow?', 'The broker tells it to wait: throttle of 2500 ms, because it is above its quota.', 'kafka.throttle_time > 1000'),
     ('Is the network involved?', 'No. The answers come in milliseconds, without loss.', 'tcp.port == 9092 && tcp.len > 0')],
    ['kafka-broker', 'kafka-throttle'])  # fmt: skip
def _():
    o = office('2026-12-15T17:15:00', 120, 2)
    for k in range(12):
        with between('10.20.1.45', '10.20.0.91'):
            later(4 + k * 9.3, A.kafka, 0, 3, A.prod(6, 0), 2)
        with between('10.20.1.46', '10.20.0.91'):
            later(7 + k * 9.1, A.kafka, 0, 3, A.prod(0, 2500), 1)
        with between('10.20.1.47', '10.20.0.92'):
            later(2 + k * 9.5, A.kafka, 0, 3, A.prod(0, 0), 3)
    o.done()


@scene(77, 'sensors-with-the-old-password', 'The cold room sensors went silent', APP, E, '2026-12-16T06:10:00',
    'The passwords of the platform of sensors were changed at night. In the morning, the panel of the cold rooms shows the temperature of yesterday.',
    [('Do the sensors reach the MQTT server?', 'Yes. They connect to 10.20.0.93, port 1883, and introduce themselves.', 'mqtt.msgtype == 1'),
     ('What does it answer?', 'Return code 5, not authorized, and it closes the connection.', 'mqtt.conack.val == 5'),
     ('Is any sensor working?', 'Yes, dock-07, which got the new password. It is accepted and publishes the temperature.', 'mqtt.topic == "cold/dock-07/temperature"')],
    ['mqtt-ref'])  # fmt: skip
def _():
    o = office('2026-12-16T06:10:00', 180, 3)
    s = lambda x: P2(len(x)) + x
    m = lambda ty, b: bytes([ty, len(b)]) + b
    M_ = '10.20.0.93'
    for i in range(9):
        c, n = '10.20.7.%d' % (11 + i), b'dock-%02d' % (i + 1)
        hi = m(0x10, s(b'MQTT') + b'\4\xc2\0\x3c' + s(n) + s(n) + s(b'Example-Only-%d' % (12 if i == 6 else 11)))
        if i == 6:
            f = Tcp(3, c, M_, 1883, 0.004).open()
            say(f, hi, b'\x20\2\0\0')
            while f.t < 170:
                f.t += random.uniform(8, 12)
                f.send(0, m(0x30, s(b'cold/dock-07/temperature') + b'{"c":%.1f}' % random.uniform(-19.5, -17.8)))
                f.t += 0.004
                f.ackit(1)
        else:
            t = 2 + i * 1.7
            while t < 172:
                lines(t, c, M_, 1883, [(0, hi), (1, b'\x20\2\0\5')], gap=0.002)
                t += random.uniform(14, 24)
    o.done()


def nfs(x, proc, body, prog=100003):
    b = (
        P4(x)
        + P4(0)
        + P4(2)
        + P4(prog)
        + P4(3)
        + P4(proc)
        + P4(1)
        + P4(28)
        + P4(x)
        + P4(5)
        + b'app01\0\0\0'
        + P4(1000)
        + P4(1000)
        + P4(0)
        + P4(0) * 2
        + body
    )
    return b


def nfr(x, body):
    return P4(x) + P4(1) + P4(0) + P4(0) * 2 + P4(0) + body


rec = lambda b: P4(0x80000000 | len(b)) + b


@scene(78, 'nfs-stale-handle', 'The folder is there, and it cannot be opened', APP, H, '2026-12-17T21:05:00',
    'The storage was migrated to a new disk with the same name and the same address. One application server lists the folder and receives "Stale file handle". Another one cannot even mount it.',
    [('What does the storage answer to 10.20.1.40?', 'NFS3ERR_STALE: the reference that the client keeps is from the old disk. It has to mount the folder again.', 'nfs.status3 == 70'),
     ('Why does 10.20.1.41 not mount the folder?', 'The storage refuses with "permission denied": that server is not in the list of the export.', 'mount.status == 13'),
     ('Does anybody work normally?', '10.20.1.42, which mounted after the migration.', 'ip.dst == 10.20.1.42 && nfs.status3 == 0')],
    ['nfs-err', 'nfs-mount'])  # fmt: skip
def _():
    o = office('2026-12-17T21:05:00', 120, 3)
    S, fh = '10.20.0.95', lambda k: P4(32) + hashlib.sha256(b'%d' % k).digest()
    at = (
        P4(2)
        + P4(0o755)
        + P4(2)
        + P4(1000) * 2
        + b'\0\0\0\0\0\0\x10\0' * 2
        + b'\0' * 8
        + b'\0' * 7
        + b'\2'
        + b'\0' * 7
        + b'\x40'
        + (P4(1797000000) + P4(0)) * 3
    )
    for c, bad, n in (('10.20.1.40', 1, 1), ('10.20.1.42', 0, 2)):
        f = Tcp(2 + n, c, S, 2049, 0.001).open()
        f.cp = 700 + n
        x = 7000 * n
        gen.OUT[-3:] = []
        f = Tcp(2 + n, c, S, 2049, 0.001)
        f.cp = 700 + n
        f.open()
        while f.t < 112:
            x += 1
            say(f, rec(nfs(x, 1, fh(bad))), rec(nfr(x, P4(70) if bad else P4(0) + at)), 0.001)
            f.t += random.uniform(0.6, 3)
    path = b'/export/reports\0'
    for k in range(7):
        t, x = 9 + k * 15, 300 + k * 2
        udp(
            t,
            '10.20.1.41',
            S,
            901,
            111,
            P4(x) + P4(0) + P4(2) + P4(100000) + P4(2) + P4(3) + b'\0' * 16 + P4(100005) + P4(3) + P4(17) + P4(0),
        )
        udp(t + 0.001, S, '10.20.1.41', 111, 901, nfr(x, P4(20048)))
        udp(t + 0.002, '10.20.1.41', S, 902, 20048, nfs(x + 1, 1, P4(15) + path, 100005))
        udp(t + 0.004, S, '10.20.1.41', 20048, 902, nfr(x + 1, P4(13)))
    o.done()


@scene(79, 'iscsi-refuses-the-login', 'The virtual machines lost their disks', APP, M, '2026-12-18T05:50:00',
    'After an exchange of a network card, one of the virtualization servers starts without its disks. The storage is on, and the other server uses it normally.',
    [('How far does the server 10.30.0.12 get?', 'It opens port 3260 and sends the iSCSI login. The network is fine.', 'iscsi.opcode == 0x03 && ip.src == 10.30.0.12'),
     ('What does the storage answer?', 'Class 2, detail 2: authorization failure. This initiator may not use the target.', 'iscsi.login.status == 0x0202'),
     ('What changed?', 'The name of the initiator ends in "newcard". The storage only knows the old one, and has to be told about the new one.', 'iscsi.keyvalue contains "newcard"')],
    ['iscsi-login'])  # fmt: skip
def _():
    S = '10.30.0.5'

    def req(name, itt):
        d = (
            b'InitiatorName='
            + name
            + b'\0InitiatorAlias=hv\0TargetName=iqn.2026-01.example.storage:vmstore\0SessionType=Normal\0AuthMethod=None\0'
        )
        return (
            b'\x43\x81\0\0\0'
            + P4(len(d))[1:]
            + b'\x80\0\0\0\0\1'
            + b'\0\0'
            + P4(itt)
            + P4(0)
            + P4(1)
            + P4(0)
            + b'\0' * 16
            + d
            + b'\0' * (-len(d) % 4)
        )

    def rsp(itt, st, d=b''):
        return (
            b'\x23\x81\0\0\0'
            + P4(len(d))[1:]
            + b'\x80\0\0\0\0\1'
            + (b'\0\0' if st else b'\0\7')
            + P4(itt)
            + P4(0)
            + P4(1)
            + P4(1)
            + P4(33)
            + P2(st)
            + b'\0' * 10
            + d
            + b'\0' * (-len(d) % 4)
        )

    for k in range(12):
        lines(
            3 + k * 9.6,
            '10.30.0.12',
            S,
            3260,
            [(0, req(b'iqn.1998-01.example:hv02-newcard', 1)), (1, rsp(1, 0x0202))],
            0.0004,
            gap=0.002,
        )
    f = Tcp(1, '10.30.0.11', S, 3260, 0.0004).open()
    say(f, req(b'iqn.1998-01.example:hv01', 1), rsp(1, 0, b'AuthMethod=None\0TargetPortalGroupTag=1\0'), 0.001)
    sn = 1
    while f.t < 118:
        sn += 1  # NOP-Out and NOP-In: the session is alive
        nop = lambda op, a, b, c, d: bytes([op, 0x80, 0, 0]) + b'\0' * 12 + a + b + c + d + b'\0' * 16
        say(
            f,
            nop(0x40, P4(sn), b'\xff' * 4, P4(sn), P4(sn)),
            nop(0x20, P4(sn), b'\xff' * 4, P4(sn), P4(sn + 1)),
            0.0005,
        )
        f.t += random.uniform(0.6, 1.4)
    for k in range(60):
        arpq(0.5 + k * 1.9, '10.30.0.1%d' % (1 + k % 2), S)


@scene(80, 'database-deadlock', 'Two reports that hate each other', APP, H, '2026-12-21T18:20:00',
    'When accounting and stock close the month at the same time, one of the two always fails. Alone, each of them works.',
    [('What does PostgreSQL say?', 'deadlock detected, code 40P01: each one waits for what the other has locked, and the database ends one of them.', 'pgsql.code == "40P01"'),
     ('And the old MySQL system?', 'Error 1205, lock wait timeout exceeded, for the same kind of reason.', 'mysql.error_code == 1205'),
     ('How long did they wait?', 'About one second in PostgreSQL, and fifty in MySQL: the default limits of each one.', 'tcp.time_delta > 40 && mysql.error_code')],
    ['db-dead', 'db-lock'])  # fmt: skip
def _():
    o = office('2026-12-21T18:20:00', 240, 2)
    P = lambda n, b: struct.pack('<I', len(b))[:3] + bytes([n]) + b
    err = lambda c, m: (
        pgm(
            b'E',
            b'SERROR\0VERROR\0C'
            + c
            + b'\0M'
            + m
            + b'\0DProcess 4112 waits for ShareLock on transaction 88121; blocked by process 4120.\0\0',
        )
        + pgm(b'Z', b'E')
    )
    up = b'\0\3\0\0user\0closing\0database\0erp\0\0'
    for k in range(7):
        f = Tcp(8 + k * 31, '10.20.1.4%d' % (k % 2), '10.20.0.31', 5432, 0.0015).open()
        say(f, P4(len(up) + 4) + up, pgm(b'R', b'\0\0\0\0') + pgm(b'S', b'server_version\x0016.4\0') + pgm(b'Z', b'I'))
        say(f, pgm(b'Q', b'BEGIN\0'), pgm(b'C', b'BEGIN\0') + pgm(b'Z', b'T'))
        say(
            f,
            pgm(b'Q', b'UPDATE stock SET closed = true WHERE month = 11\0'),
            pgm(b'C', b'UPDATE 812\0') + pgm(b'Z', b'T'),
        )
        say(
            f,
            pgm(b'Q', b'UPDATE ledger SET closed = true WHERE month = 11\0'),
            err(b'40P01', b'deadlock detected'),
            1.004,
        )
        say(f, pgm(b'Q', b'ROLLBACK\0'), pgm(b'C', b'ROLLBACK\0') + pgm(b'Z', b'I'))
        f.close()
        pg(12 + k * 31, '10.20.1.42', '10.20.0.31', SQL[:3])
    for k in range(3):
        f = Tcp(15 + k * 58, '10.20.1.43', '10.20.0.33', 3306, 0.0015).open()
        f.send(
            1,
            P(
                0,
                b'\x0a8.4.3\0\x2a\0\0\0abcdefgh\0\xff\xf7\xff\2\0\xff\xdf\x15'
                + b'\0' * 10
                + b'ijklmnopqrst\0caching_sha2_password\0',
            ),
        )
        f.t += 0.001
        f.ackit(0)
        say(
            f,
            P(1, b'\x85\xa6\xff\x01\0\0\0\1\xff' + b'\0' * 23 + b'closing\0\x20' + b'*' * 32),
            P(2, b'\0\0\0\2\0\0\0'),
        )
        q = P(0, b'\3UPDATE balances SET total = total + 1 WHERE branch = 7')
        f.send(0, q)
        f.t += 0.001
        f.ackit(1)
        f.t += 50.02
        f.send(1, P(1, b'\xff\xb5\x04#HY000Lock wait timeout exceeded; try restarting transaction'))
        f.t += 0.001
        f.ackit(0)
        f.close()
    o.done()
