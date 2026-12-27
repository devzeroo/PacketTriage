"""Scenes 81 to 100: voice, switches, routers, plant floor, attacks, and one capture that has a problem itself."""

import base64, json

from kit import *
from faults import A, B, E, M, H, APP, CON, LAN, call, kdc, office, sdp
from attacks import SEC, rpc
from mixed import VAR
from more import P2, P4, udp

L2, L4 = (lambda n: struct.pack('<H', n)), (lambda n: struct.pack('<I', n))
DC = '10.20.0.10'


def fetch(f, n):
    """reads n bytes of a file, in segments of the size that the wire takes"""
    b = smb2(8, n=n)
    f.send(0, smb2(8, 0, 0, n=n))
    f.t += f.r + 0.004
    for i in range(0, len(b), 1448):
        f.send(1, b[i : i + 1448])
        f.t += 0.0003
        if i // 1448 % 2:
            f.ackit(0)
    f.ackit(0)


# ---- voice, files and access to the network ----
@scene(81, 'trunk-out-of-lines', 'Calls inside work, calls to the street do not', APP, E, '2026-12-17T09:40:00',
    'Since nine o\'clock nobody can call customers. Between the desks the telephones work. The operator says that its side is fine.',
    [('What does the operator answer to the calls?', '503 Service Unavailable, with the reason "Trunk group busy".', 'sip.Status-Code == 503'),
     ('Which device answers this?', '198.51.100.60, the operator itself. The PBX, 10.20.0.45, only repeats its refusal to the telephone.', 'sip.Status-Code == 503 && ip.src == 198.51.100.60'),
     ('What proves that the telephones and the PBX are fine?', 'A call from desk to desk, at the same time, rings, is answered and has voice in both directions.', 'sip.Status-Code == 200')],
    ['sip-err'])  # fmt: skip
def _():
    o = office('2026-12-17T09:40:00', 120)
    X, T_ = '10.20.0.45', '198.51.100.60'

    def m(first, a, num, cid, more=''):
        return (
            f'{first}\r\nVia: SIP/2.0/UDP {a}:5060;branch=z9hG4bK{cid}\r\nFrom: <sip:2041@example.local>;tag=1c{cid[:4]}\r\nTo: <sip:{num}@example.local>\r\nCall-ID: {cid}@{a}\r\nCSeq: 1 INVITE\r\n'
        ).encode() + more.encode()

    for k in range(14):
        t, p, num = 4 + k * 8, '192.168.10.%d' % (61 + k % 5), '+5541555%04d' % (1200 + k * 37)
        for tt, a, b in ((t, p, X), (t + 0.02, X, T_)):
            cid, body = '%08x' % random.randrange(2**32), sdp(a, 16500 + k * 2)
            u = lambda x, s, d, data: put(x, ip(s, d) / UDP(sport=5060, dport=5060) / Raw(data))
            u(
                tt,
                a,
                b,
                m(
                    f'INVITE sip:{num}@example.local SIP/2.0',
                    a,
                    num,
                    cid,
                    f'Contact: <sip:2041@{a}:5060>\r\nContent-Type: application/sdp\r\nContent-Length: {len(body)}\r\n\r\n{body}',
                ),
            )
            u(tt + 0.004, b, a, m('SIP/2.0 100 Trying', a, num, cid, 'Content-Length: 0\r\n\r\n'))
            e = t + (0.075 if b == T_ else 0.081)
            u(
                e,
                b,
                a,
                m(
                    'SIP/2.0 503 Service Unavailable',
                    a,
                    num,
                    cid,
                    'Reason: Q.850;cause=34;text="Trunk group busy"\r\nRetry-After: 30\r\nContent-Length: 0\r\n\r\n',
                ),
            )
            u(
                e + 0.003,
                a,
                b,
                m(f'ACK sip:{num}@example.local SIP/2.0', a, num, cid, 'Content-Length: 0\r\n\r\n').replace(
                    b'1 INVITE', b'1 ACK'
                ),
            )
    call(50, '192.168.10.66', '192.168.10.67', '2077', 16400, 18200, 22)
    o.done()


@scene(82, 'shares-after-the-migration', 'Half of the drives did not come back', APP, M, '2026-12-18T08:05:00',
    'The file server was replaced during the night. In the morning some people open their folders, some see "access denied", and others see "the network name cannot be found".',
    [('Which folder has a problem of permission?', 'finance. The server answers STATUS_ACCESS_DENIED when it is opened.', 'smb2.nt_status == 0xc0000022'),
     ('Which one does not exist?', 'scans. The server answers STATUS_BAD_NETWORK_NAME: that share was not created on the new server.', 'smb2.nt_status == 0xc00000cc'),
     ('Is anybody typing the wrong password?', 'No. All the logins are accepted. What is missing is one permission and one share.', 'smb2.cmd == 1 && smb2.nt_status == 0')],
    ['smb-denied', 'smb-path'])  # fmt: skip
def _():
    o = office('2026-12-18T08:05:00', 120)
    F = '10.20.0.27'
    for k in range(18):
        c, what = o.c[k % 8], ('public', 'finance', 'public', 'scans')[k % 4]
        f = Tcp(3 + k * 6.2, c, F, 445, 0.002).open()
        say(f, smb2(0, 0, 0), smb2(0))
        say(f, smb2(1, 0, 0), smb2(1))
        say(
            f,
            smb2(3, 0, 0, tree('\\\\files02\\' + what)),
            smb2(3, {'finance': 0xC0000022, 'scans': 0xC00000CC}.get(what, 0)),
        )
        if what == 'public':
            for _ in range(3):
                n = random.randint(2000, 9000)
                fetch(f, n)
                f.t += 0.3
        f.t += 0.1
        f.close()
    o.done()


def eap(t, s, d, code, i, ty=None, x=b''):
    b = bytes([code, i]) + P2(4 + (0 if ty is None else 1 + len(x))) + (b'' if ty is None else bytes([ty]) + x)
    put(t, Ether(src=s, dst=d, type=0x888E) / Raw(b'\2\0' + P2(len(b)) + b + b'\0' * max(0, 42 - len(b))))
    return b


@scene(83, 'printer-refused-by-the-network', 'The new printers never get an address', LAN, M, '2026-12-21T10:10:00',
    'Two printers of a new model were connected, and the lights of the port go on and off. The DHCP team swears that no request arrives there. The capture has the port of the printer and the authentication server.',
    [('Why does no DHCP request arrive?', 'The port asks for authentication (802.1X) and ends in EAP Failure. Until it is accepted, the switch does not let anything pass.', 'eap.code == 4'),
     ('Who refuses?', 'The RADIUS server, 10.20.0.12, with Access-Reject. The switch only delivers the message.', 'radius.code == 3'),
     ('Which name does the printer use?', 'host/printer-new.example.local. The computers with the right account receive Access-Accept.', 'eap.identity contains "printer-new" || radius.User_Name contains "printer-new"')],
    ['dot1x-fail', 'radius-rej'])  # fmt: skip
def _():
    o = office('2026-12-21T10:10:00', 120)
    SW, PAE, R, N = o.sw, '01:80:c2:00:00:03', '10.20.0.12', '192.168.10.250'
    at = lambda ty, v: bytes([ty, len(v) + 2]) + v

    def login(t, m, who, good, i):
        eap(t, SW, m, 1, i, 1)
        e = eap(t + 0.03, m, PAE, 2, i, 1, who)
        sp, x = 41200 + i, i
        for k, (q, a) in enumerate(((e, 'more'), (None, 'end'))):
            tt = t + 0.04 + k * 0.05
            q = q or eap(tt - 0.004, m, PAE, 2, i + 1, 25, b'\0')
            au = random.randbytes(16)
            b = (
                at(1, who)
                + at(4, bytes(map(int, N.split('.'))))
                + at(5, P4(24))
                + at(61, P4(15))
                + at(31, m.upper().replace(':', '-').encode())
                + at(79, q)
                + at(80, random.randbytes(16))
            )
            udp(tt, N, R, sp, 1812, bytes([1, x + k]) + P2(20 + len(b)) + au + b)
            if a == 'more':
                r = bytes([1, i + 1]) + P2(6) + b'\x19\x20'
                code = 11
            else:
                code = 2 if good else 3
                r = bytes([3 if good else 4, i + 1]) + P2(4)
            b = at(79, r) + at(80, random.randbytes(16))
            udp(tt + 0.006, R, N, 1812, sp, bytes([code, x + k]) + P2(20 + len(b)) + random.randbytes(16) + b)
            eap(tt + 0.009, SW, m, 1, i + 1, 25, b'\x20') if a == 'more' else eap(tt + 0.009, SW, m, r[0], i + 1)

    for k in range(5):
        login(6 + k * 21, '02:50:00:00:07:01', b'host/printer-new.example.local', False, 10 + k * 4)
        login(13 + k * 21, '02:50:00:00:07:02', b'host/printer-new.example.local', False, 60 + k * 4)
        login(18 + k * 21, mac(o.c[k]), b'host/pc%d.example.local' % (k + 1), True, 110 + k * 4)
    o.done()


# ---- switches and routers ----
@scene(84, 'two-cables-two-switches', 'Two cables, and the speed of half of one', LAN, H, '2026-12-22T19:30:00',
    'The backup server got two cables in one link aggregation, to have twice the speed. It has been unstable since then: some packets arrive, some are lost.',
    [('Are the two cables on the same switch?', 'No. In LACP, port 1 of the server hears system 02:bb:00:00:00:20, and port 2 hears 02:bb:00:00:00:30.', 'lacp.partner.sysid == 02:bb:00:00:00:30'),
     ('Is that always a mistake?', 'It is only right when the two switches work as one (stack, MLAG or vPC), and then they show the same system. Here each one is alone.', 'lacp'),
     ('And what is the cable of port 3?', 'It is in the group too, and nobody answers LACP on the other side: that port was not configured.', 'lacp.actor.port == 3')],
    ['lacp-split', 'lacp-down'])  # fmt: skip
def _():
    o = office('2026-12-22T19:30:00', 120, 3)
    A1, B1, B2 = (B[x] for x in ('A1', 'B1', 'B2'))
    for k in range(115):
        t = 1 + k + random.uniform(0, 0.05)
        B['lac'](t, A1, 1, 0x3D, B1, 1, 0x3D)
        B['lac'](t + 0.2, B1, 1, 0x3D, A1, 1, 0x3D)
        B['lac'](t + 0.4, A1, 2, 0x3D, B2, 1, 0x3D)
        B['lac'](t + 0.6, B2, 1, 0x3D, A1, 2, 0x3D)
        B['lac'](t + 0.8, A1, 3, 0x45)
    o.done()


@scene(85, 'old-switch-becomes-the-root', 'The network stopped because of a decorated table', LAN, M, '2026-12-22T14:20:00',
    'At 14:21 the whole floor stopped for some seconds. At that minute, somebody was only connecting a decorated table in the reception, with "a little switch that was in the store room".',
    [('What changes at 14:21?', 'The root of the spanning tree. It was 02:bb:00:00:00:01 and becomes 02:0a:00:00:00:07.', 'stp.root.hw == 02:0a:00:00:00:07'),
     ('Why does a small switch win?', 'All of them have the default priority, 32768, and then the lowest MAC wins: old equipment has low numbers.', 'stp.root.prio == 32768'),
     ('Why did the network stop?', 'With a new root, all the paths are calculated again, and the switches forget the addresses they knew (topology change).', 'stp.flags.tc == 1')],
    ['stp-root', 'stp-tc'])  # fmt: skip
def _():
    o = Office()
    o.t0 = stamp('2026-12-22T14:20:00')
    o.life(0, 63, lan=False)
    o.life(76, 150, lan=False)
    old = '02:0a:00:00:00:07'
    for k in range(75):
        t = 0.1 + k * 2
        new = t > 63
        stp(t, o.sw, old if new else o.sw, 1 if 63 < t < 80 else 0)
        if new:
            stp(t - 0.4, old, old, 1 if t < 80 else 0)
            a, b, l = gen.OUT[-1]
            i = b.index(bytes.fromhex(old.replace(':', '')), 17) + 6
            gen.OUT[-1] = a, b[:i] + b'\0\0\0\0' + b[i + 4 :], l  # the root is at no distance from itself
    for k in range(5):
        lldp(5 + k * 30, o.sw, b'sw-floor2', b'Gi1/0/24')
    for k in range(6):
        syns(63.5 + k * 1.7, o.c[k], '198.51.100.20', 443, (0, 1.02, 3.05))
    o.done()


@scene(86, 'five-neighbors-that-do-not-talk', 'One new router, five silent neighbors', LAN, H, '2026-12-23T01:30:00',
    'A new core router, 10.0.0.1, was installed at night. None of its five neighbors came up, and each one speaks a different protocol. The cables were tested. The window ends at four.',
    [('EIGRP, 10.0.0.2: what is different?', 'The K values. One side uses 1,0,1,0,0 and the other 1,1,1,0,0.', 'eigrp.par.k2 == 1'),
     ('OSPF, 10.0.0.6: what is different?', 'The new router sends without authentication, and the neighbor sends with MD5.', 'ospf.auth.type == 2'),
     ('BGP, 10.0.0.10: what is different?', 'The new router signs its packets with MD5 (TCP option 19), and the neighbor does not have the password: the connection never opens.', 'tcp.port == 179 && tcp.option_kind == 19'),
     ('And IS-IS and BFD?', 'IS-IS has authentication on one side only. BFD, with 10.0.0.14, says that its state is Down.', 'isis || bfd.sta == 1')],
    ['eigrp-mis', 'ospf-auth', 'bgp-md5', 'isis-auth', 'bfd-down'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-12-23T01:30:00')
    I = '10.0.0.1'
    for k in range(24):
        t = 1 + k * 5 + random.uniform(0, 0.3)
        with B.at(R1=I, R2='10.0.0.2'):
            B['eig'](t, I)
            B['eig'](t + 1.3, '10.0.0.2', k=(1, 1, 1, 0, 0))
        with B.at(R1=I, R2='10.0.0.9'):
            B['isi'](t + 2, 0)
            B['isi'](t + 3.1, 1, au=54)
        if k % 2 == 0:
            B['osp'](t + 0.5, I)
            B['osp'](t + 4, '10.0.0.6', au=2, pw=b'\0\0\1\x10' + P4(7000 + k))
    for k in range(10):
        f = Tcp(3 + k * 11.5 + random.uniform(-2, 2) * (k > 0), I, '10.0.0.10', 179, 0.001, sttl=1)
        f.o = B['OPT'] + [(19, random.randbytes(16))]
        [f.raw(0, 'S', t=f.t + d) for d in (0, 2.0, 6.0)]
    for k in range(118):
        a, b = (I, '10.0.0.14') if k % 2 else ('10.0.0.14', I)
        put(
            1 + k + random.uniform(0, 0.1),
            ip(a, b, 255)
            / UDP(sport=49152, dport=3784)
            / Raw(b'\x20\x40\3\x18' + P4(1 + k % 2) + P4(0) + P4(1000000) * 2 + P4(0)),
        )
    for k in range(40):
        ssh(2 + k * 2.9, '10.0.0.200', I, 1) if k % 13 == 0 else ping(2 + k * 2.9, '10.0.0.200', I, 1)


@scene(87, 'multicast-without-a-querier', 'The screens freeze after four minutes', LAN, H, '2026-12-23T11:00:00',
    'The menu screens of the restaurant receive the picture by multicast. They work when they are switched on, freeze after about four minutes, and work again when somebody restarts them. The capture is at the switch, with the port of one screen.',
    [('Until when does the picture arrive?', 'For 260 seconds after the report of the screen. Then the stream stops, without an error.', 'ip.dst == 239.10.0.1 && udp'),
     ('What does the screen send?', 'A report: "I want the group 239.10.0.1". It sends one when it starts, and repeats it only if it is asked.', 'igmp.type == 0x16'),
     ('Who asks who still wants the group?', 'Nobody. In seven minutes there is no IGMP query. The switch, which only listens, forgets the screen after 260 seconds. One device of the VLAN has to be the querier.', 'igmp')],
    ['igmp-none'])  # fmt: skip
def _():
    o = office('2026-12-23T11:00:00', 420, 2.2)
    src = '10.20.5.9'
    for a, b in ((12, 272), (331, 419)):
        for k in range(2):
            B['ig'](a + k * 1.7, '192.168.10.31', 0x16, '239.10.0.1')
        t = a + 0.05
        while t < b:
            put(
                t,
                Ether(src=o.gm, dst='01:00:5e:0a:00:01')
                / IP(src=src, dst='239.10.0.1', ttl=12, id=ipid(src))
                / UDP(sport=33000, dport=1234)
                / Raw(b'\0' + random.randbytes(1315)),
            )
            t += random.uniform(0.17, 0.23)
    B['ig'](40, '192.168.10.33', 0x16, '239.10.0.2')
    B['ig'](200, '192.168.10.35', 0x16, '239.10.0.3')
    o.done()


@scene(88, 'the-firewall-wrote-it-down', 'The answer was in the logs all the time', CON, E, '2026-12-24T08:50:00',
    'The new report does not open the database, and the team of the firewall says that nothing is blocked. The capture is at the log server, with the port of the user.',
    [('What does the firewall write to the log server?', 'Deny, policy 12, from 192.168.10.31 to 10.20.0.80 port 5432.', 'syslog && ip.src == 192.168.10.1'),
     ('Does it match what is on the wire?', 'Yes. The same attempts are there, by address and port, and none receives an answer.', 'ip.addr == 10.20.0.80 && tcp.flags.syn == 1'),
     ('Is any other equipment complaining?', 'The switch 192.168.10.2 reports the failure of one power supply and an interface that went down. That is not the cause of this case, and it cannot wait either.', 'syslog.level <= 3')],
    ['fw-log', 'syslog-err'])  # fmt: skip
def _():
    o = office('2026-12-24T08:50:00', 120)
    G, S, W = '10.20.0.50', '10.20.0.80', '192.168.10.31'
    log = lambda t, a, x: udp(t, a, G, 514, 514, x.encode())
    hm = lambda t: '08:%02d:%02d' % (50 + int(t) // 60, int(t) % 60)
    line = lambda t, act, c, sp, d, dp, sv, pol: log(
        t,
        '192.168.10.1',
        f'<189>date=2026-12-24 time={hm(t)} devname="FG100" devid="FG100ETK0000001" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip={c} srcport={sp} srcintf="lan" dstip={d} dstport={dp} dstintf="dmz" policyid={pol} action="{act}" service="{sv}"',
    )
    for k in range(9):
        t = 6 + k * 12 + random.uniform(-4, 4)
        f = syns(t, W, S, 5432, (0, 1.01, 3.03))
        [line(t + 0.004 + d, 'deny', W, f.cp, S, 5432, 'PGSQL', 12) for d in (0, 1.01, 3.03)]
    for k in range(40):
        line(2 + k * 2.8, 'accept', random.choice(o.c), 50000 + k * 13, '198.51.100.20', 443, 'HTTPS', 4)
    sw = lambda t, n, x: log(t, '192.168.10.2', f'<{n}>{4500 + int(t)}: *Dec 24 {hm(t)}.123: {x}')
    sw(31, 187, '%LINK-3-UPDOWN: Interface GigabitEthernet0/14, changed state to down')
    sw(32, 189, '%LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/14, changed state to down')
    [sw(20 + k * 30, 185, '%PLATFORM_ENV-1-PSU: Power supply 2 is not functioning') for k in range(3)]
    o.done()


# ---- plant floor and buildings ----
CTRL, D1, D2, D3 = ('00:1b:1b:00:00:%02x' % x for x in (16, 33, 34, 35))


def dcp(t, m, name, xid, a=None):
    """PROFINET DCP: who is the device with this name? And the answer of each one that has it"""
    n = b'\2\2' + P2(len(name) + (2 if a else 0)) + (b'\0\0' if a else b'') + name + b'\0' * (len(name) % 2)
    if a:
        n += b'\1\2' + P2(14) + b'\0\1' + bytes(map(int, a.split('.'))) + b'\xff\xff\xff\0' + b'\xc0\xa8\x28\1'
    b = P2(0xFEFF if a else 0xFEFE) + (b'\5\1' if a else b'\5\0') + P4(xid) + P2(0 if a else 1) + P2(len(n)) + n
    put(t, Ether(src=m, dst=CTRL if a else '01:0e:cf:00:00:00', type=0x8892) / Raw(b + b'\0' * max(0, 46 - len(b))))


@scene(89, 'two-devices-with-one-name', 'The conveyor stopped after a simple exchange', LAN, H, '2026-11-25T13:10:00',
    'A module of the conveyor was exchanged for an identical one, and it did not work. While the team was looking at it, the whole line went to STOP.',
    [('How many devices have the name conveyor-1?', 'Two: 00:1b:1b:00:00:21 and 00:1b:1b:00:00:22. The new module received the name of its neighbor, and not conveyor-2.', 'pn_dcp.suboption_device_nameofstation == "conveyor-1" && eth.dst == 00:1b:1b:00:00:10'),
     ('Who asks for the name?', 'The controller, 00:1b:1b:00:00:10. In PROFINET the name is the identity of the device, before any IP address.', 'pn_dcp && eth.dst == 01:0e:cf:00:00:00'),
     ('When does the line stop?', 'At 70 seconds the frames of the controller change from RUN to STOP: the data still arrives, marked as not valid for the outputs.', 'pn_rt.ds_operate == 0')],
    ['pn-name', 'pn-stop'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-11-25T13:10:00')
    for k in range(int(119 / 0.064)):
        t = 0.5 + k * 0.064
        run = t < 70.5
        for d, i in ((D1, 0x8001), (D3, 0x8003)):
            put(
                t + (i & 3) * 0.001,
                Ether(src=CTRL, dst=d, type=0x8892)
                / Raw(
                    P2(i)
                    + (random.randbytes(4) if run else b'\0' * 4)
                    + b'\0' * 36
                    + P2(k * 2048 & 0xFFFF)
                    + bytes([0x35 if run else 0x25, 0])
                ),
            )
            put(
                t + (i & 3) * 0.001 + 0.0006,
                Ether(src=d, dst=CTRL, type=0x8892)
                / Raw(P2(i + 16) + random.randbytes(4) + b'\0' * 36 + P2(k * 2048 & 0xFFFF) + b'\x35\0'),
            )
    for k in range(20):
        t, x = 14 + k * 5.2, 0x3000 + k
        dcp(t, CTRL, b'conveyor-2', x)
        dcp(t + 1, CTRL, b'conveyor-1', x + 100)
        dcp(t + 1.012, D1, b'conveyor-1', x + 100, '192.168.40.33')
        dcp(t + 1.019, D2, b'conveyor-1', x + 100, '192.168.40.34')
    [stp(k * 2 + 0.3, '02:cc:00:00:00:01', '02:cc:00:00:00:01') for k in range(58)]
    [
        arpq(3 + k * 10, '192.168.40.16', '192.168.40.%d' % (33 + k % 2 * 2), D1 if k % 2 == 0 else D3, CTRL)
        for k in range(11)
    ]


@scene(90, 'opc-ua-certificate', 'The new system does not connect, the old one connects too easily', LAN, H, '2026-11-26T09:15:00',
    'A new monitoring system does not connect to the server of the plant floor. The old one works "without any configuration", and the supplier suggests copying its settings.',
    [('Why does the new system not connect?', 'It uses the policy Basic256Sha256, and the server answers BadCertificateUntrusted. Somebody has to accept its certificate on the server.', 'opcua.transport.error || frame contains "not trusted"'),
     ('And how does the old one connect?', 'With the policy None: no signature, no encryption, and an anonymous user. Whoever is in the network reads the values, and can write them.', 'opcua.security.spu contains "None"'),
     ('Is it a good idea to copy the settings?', 'No. Accept the certificate of the new system, move the old one to the same policy, and turn None off.', None)],
    ['opcua-none', 'ot-opcua'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-11-26T09:15:00')
    srv, old, new = '192.168.40.20', '192.168.40.11', '192.168.40.12'
    s_, ua = B['s_'], B['ua']
    no, U = b'\xff\xff\xff\xff', 'opc.tcp://192.168.40.20:4840'.encode()
    now = lambda t: struct.pack('<q', int((lib.T0 + t + 11644473600) * 1e7))
    ask = lambda t, h: b'\0\0' + now(t) + L4(h) + L4(0) + no + L4(10000) + b'\0\0\0'
    ans = lambda t, h: now(t) + L4(h) + L4(0) + b'\0' + L4(0) + b'\0\0\0'
    pol = lambda p: s_(b'http://opcfoundation.org/UA/SecurityPolicy#' + p)
    node = lambda n: b'\1\0' + L2(n)
    f = Tcp(2, old, srv, 4840, 0.002).open()
    hi = lambda: (
        ua(b'HELF', L4(0) + L4(65535) * 2 + L4(0) * 2 + s_(U)),
        ua(b'ACKF', L4(0) + L4(65535) * 2 + L4(0) * 2),
    )
    say(f, *hi())
    say(f, ua(b'OPNF', L4(0) + pol(b'None') + no * 2 + L4(1) * 2 + node(446) + ask(f.t, 1) + L4(0) * 2 + L4(1) + no + L4(3600000)),
        ua(b'OPNF', L4(3) + pol(b'None') + no * 2 + L4(1) * 2 + node(449) + ans(f.t, 1) + L4(0) + L4(3) + L4(1) + now(f.t) + L4(3600000) + no))  # fmt: skip
    h = [1]

    def m(q, r, qb, rb):
        h[0] += 1
        n = h[0]
        x = lambda b: ua(b'MSGF', L4(3) + L4(1) + L4(n) * 2 + b)
        say(f, x(node(q) + ask(f.t, n) + qb), x(node(r) + ans(f.t, n) + rb), 0.003)

    m(461, 464, s_(b'urn:old-monitor') + s_(b'urn:example:monitor') + b'\2' + s_(b'Old monitor') + L4(1) + no * 2 + L4(0) + no + s_(U) + s_(b'session-1') + no * 2 + struct.pack('<d', 1200000) + L4(0),
        node(701) + node(702) + struct.pack('<d', 1200000) + no * 2 + L4(0) * 2 + no * 2 + L4(0))  # fmt: skip
    m(467, 470, no * 2 + L4(0) * 2 + b'\1\0' + L2(321) + b'\1' + s_(s_(b'anonymous')) + no * 2, no + L4(0) * 2)
    while f.t < 116:
        ids = [b'\2\2\0' + L4(4001 + i) + L4(13) + no + L2(0) + no for i in range(3)]
        m(
            631,
            634,
            struct.pack('<d', 0) + L4(3) + L4(3) + b''.join(ids),
            L4(3) + b''.join(b'\1\x0b' + struct.pack('<d', random.uniform(18, 90)) for _ in range(3)) + L4(0),
        )
        f.t += random.uniform(0.8, 1.2)
    f.ackit(0)
    for k in range(9):
        g = Tcp(9 + k * 12, new, srv, 4840, 0.002).open()
        say(g, *hi())
        d = cert('new-monitor.example.local', -10, 355)[15:]
        say(
            g,
            ua(b'OPNF', L4(0) + pol(b'Basic256Sha256') + s_(d) + s_(random.randbytes(20)) + random.randbytes(512)),
            ua(b'ERRF', L4(0x801A0000) + s_(b'The certificate of the client is not trusted')),
        )
        g.close()
    for k in range(11):
        arpq(3 + k * 10, old, srv)
    [stp(k * 2 + 0.3, '02:cc:00:00:00:01', '02:cc:00:00:00:01') for k in range(58)]


@scene(91, 'substation-refuses-the-command', 'The breaker does not obey the control room', LAN, H, '2026-11-27T04:35:00',
    'The control room orders a breaker to open, and nothing happens. The measurements of the same substation arrive normally. A second station has some readings missing.',
    [('Does the order arrive at the substation, 10.60.1.11?', 'Yes, by IEC 104: single command, type 45, address 4097.', 'iec60870_asdu.typeid == 45'),
     ('What does it answer?', 'It confirms with the negative bit: "I received it, and I will not do it". The usual reasons are the switch in local mode or an interlock.', 'iec60870_asdu.nega == 1'),
     ('And the second station, 10.60.1.12?', 'It speaks DNP3 and answers "object unknown" to one of the questions: the list of points of the control room does not match its own.', 'dnp3.al.iin.obju == 1')],
    ['ot-iec104', 'ot-dnp3'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-11-27T04:35:00')
    C, R1, R2 = '10.60.0.5', '10.60.1.11', '10.60.1.12'
    f = Tcp(1, C, R1, 2404, 0.02).open()
    say(f, b'\x68\4\7\0\0\0', b'\x68\4\x0b\0\0\0', 0.01)
    n = [0, 0]

    def i(w, ty, ct, obj, val):
        b = bytes([ty, 1, ct, 0, 1, 0]) + struct.pack('<I', obj)[:3] + val
        f.send(w, b'\x68' + bytes([4 + len(b)]) + L2(n[w] << 1) + L2(n[1 - w] << 1) + b)
        n[w] += 1
        f.t += 0.03
        f.ackit(1 - w)

    i(0, 100, 6, 0, b'\x14')
    i(1, 100, 7, 0, b'\x14')
    [i(1, 1, 20, 100 + x, b'\1') for x in range(6)]
    i(1, 100, 10, 0, b'\x14')
    nxt = [22, 41, 66, 95]
    while f.t < 117:
        i(1, 13, 3, 700 + n[1] % 5, struct.pack('<f', random.uniform(13.6, 13.9)) + b'\0')
        if nxt and f.t > nxt[0]:
            nxt.pop(0)
            i(0, 45, 6, 4097, b'\1')
            i(1, 45, 0x47, 4097, b'\1')
        f.t += random.uniform(0.6, 1.3)
    g = Tcp(2, C, R2, 20000, 0.025).open()
    dnp, k = A['dnp'], 0
    while g.t < 117:
        s = bytes([0xC0 | k % 16])
        odd = k % 6 == 5
        say(
            g,
            dnp(s * 2 + b'\1' + (b'\x1e\5\6' if odd else b'\x3c\2\6'), 4, 3, 0xC4),
            dnp(s * 2 + b'\x81\0' + (b'\2' if odd else b'\0'), 3, 4, 0x44),
            0.02,
        )
        g.t += random.uniform(1.6, 2.4)
        k += 1
    g.ackit(0)
    for k in range(3):
        ping(5 + k * 35, C, '10.60.1.%d' % (11 + k), 4, 0.022)


@scene(92, 'building-panel-with-dashes', 'The third floor shows only dashes', LAN, M, '2026-11-30T07:20:00',
    'The panel of the air conditioning shows "---" for the third floor. The maintenance team exchanged the controller of that floor on Saturday and says that it is working.',
    [('Does the new controller answer?', 'Yes, 10.70.0.13 answers in a few milliseconds. The network is fine.', 'bacnet && ip.src == 10.70.0.13'),
     ('What does it answer?', 'BACnet error: class object, code unknown-object. The panel asks for analog inputs 101 to 104, and they do not exist in it.', 'bacapp.error_code == 31'),
     ('What is the difference from the other floors?', 'They answer the same question with the temperature. The points of the new controller have to be created, or the panel has to use the new numbers.', 'bacapp.type == 3')],
    ['ot-bacnet'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-11-30T07:20:00')
    P, n = '10.70.0.5', 0
    bn = lambda npdu, x: b'\x81\x0a' + P2(4 + len(npdu) + len(x)) + npdu + x
    for k in range(29):
        for fl in range(4):
            c = '10.70.0.%d' % (11 + fl)
            for j in range(4):
                t, i = 1 + k * 4.05 + fl * 0.9 + j * 0.05, n & 255
                o = b'\x0c' + P4(101 + j) + b'\x19\x55'
                udp(t, P, c, 47808, 47808, bn(b'\1\4', bytes([0, 5, i, 12]) + o))
                udp(
                    t + 0.004,
                    c,
                    P,
                    47808,
                    47808,
                    bn(
                        b'\1\0',
                        bytes([0x50, i, 12]) + b'\x91\1\x91\x1f'
                        if fl == 2
                        else bytes([0x30, i, 12])
                        + o
                        + b'\x3e\x44'
                        + struct.pack('>f', random.uniform(20.5, 24.5))
                        + b'\x3f',
                    ),
                )
                n += 1
    for k in range(12):
        arpq(2 + k * 9, P, '10.70.0.%d' % (11 + k % 4))
    [stp(k * 2 + 0.3, '02:cc:00:00:00:01', '02:cc:00:00:00:01') for k in range(58)]


# ---- security ----
@scene(93, 'the-controller-knocks-on-the-wrong-door', 'The domain controller signs in to a notebook', SEC, H, '2026-12-19T22:15:00',
    'At 22:15 the domain controller opened a connection to the notebook of a visitor. Controllers do not do that. Find who asked for it, and what was gained.',
    [('What comes before the connection of the controller?', '192.168.10.66 calls the encrypted files service (MS-EFSR) of 10.20.0.10. This call makes the server sign in to the address that the caller gives.', 'efs || dcerpc.cn_bind_to_uuid == c681d488-d850-11d0-8c52-00c04fd90f7e'),
     ('What does the notebook do with the login that arrives?', 'It passes it on. The same NTLM challenge appears in two conversations: with the certificate server, 10.20.0.17, and with the controller.', 'ntlmssp.ntlmserverchallenge == 6b:1f:93:c4:20:7e:d8:55'),
     ('What was gained?', 'The page /certsrv/ accepts the login and delivers a certificate in the name of the controller. With it, the whole domain is open.', 'http.request.uri contains "certfnsh"')],
    ['win-coerce', 'ntlm-relay'])  # fmt: skip
def _():
    o = office('2026-12-19T22:15:00', 120, 3)
    MID, CA, N8 = '192.168.10.66', '10.20.0.17', bytes.fromhex('6b1f93c4207ed855')
    rpc(48, 'efs', [(0, 180, 40)], MID, DC, 445 + 49222)
    b64 = lambda x: base64.b64encode(x).decode()
    ty1 = b'NTLMSSP\0\1\0\0\0' + struct.pack('<I', 0xE2088297) + b'\0' * 16 + b'\x0a\0\x63\x45\0\0\0\x0f'
    ty3 = B['nt']('SRV-DC01$')
    f = Tcp(48.12, DC, MID, 445, 0.0009).open()
    sm = B['sm']
    au = lambda b, i: (0, sm(1, 0, b'\x19\0\0\1' + b'\0' * 8 + struct.pack('<HH', 88, len(b)) + b'\0' * 8 + b, mid=i))
    B['conv'](0, 445, B['nego'](1) + [au(ty1, 2)], f=f, close=0)
    g = Tcp(f.t + 0.002, MID, CA, 80, 0.0009).open()
    H_ = 'ca01.example.local'
    req = lambda me, p, b, body=b'': hreq(me, p, H_, 'Mozilla/5.0', 'Authorization: NTLM %s\r\n' % b64(b), body)
    say(
        g,
        req('GET', '/certsrv/certfnsh.asp', ty1),
        hres(401, b'', rh='WWW-Authenticate: NTLM %s\r\n' % b64(B['ch'](N8)), sv='Microsoft-IIS/10.0'),
        0.002,
    )
    f.t = g.t + 0.001
    B['conv'](
        0,
        445,
        [(1, sm(1, 1, struct.pack('<HHHH', 9, 0, 72, len(B['ch'](N8))) + B['ch'](N8), 0xC0000016, mid=2)), au(ty3, 3)],
        f=f,
        close=0,
    )
    g.t = f.t + 0.001
    csr = b'Mode=newreq&CertRequest=TRAINING-SAMPLE&CertAttrib=CertificateTemplate:DomainController'
    say(
        g,
        req('POST', '/certsrv/certfnsh.asp', ty3, csr),
        hres(
            200,
            page(
                'Microsoft Active Directory Certificate Services',
                '<p>The certificate you requested was issued to you. TRAINING SAMPLE</p>',
            ),
            sv='Microsoft-IIS/10.0',
        ),
        0.05,
    )
    g.close()
    f.t = g.t
    B['conv'](0, 445, [(1, sm(1, 1, b'\x09\0\0\0\0\0\0\0', 0xC0000022, mid=3))], f=f)
    o.done(linux=[MID], more=[CA])


@scene(94, 'one-password-for-everybody', 'No account was locked, and one was lost', SEC, M, '2026-12-20T02:10:00',
    'Nobody was locked out on Sunday, so nobody received an alert. On Monday there is one more administrator in the server of the warehouse.',
    [('What did 192.168.10.57 do at the controller?', 'It tried one password on many accounts, one time on each. In this way no account reaches the limit that locks it.', 'kerberos.error_code == 24'),
     ('Did any of them work?', 'Yes. After the refusals there is a ticket for warehouse.scan.', 'kerberos.msg_type == 11 && kerberos.CNameString == "warehouse.scan"'),
     ('What happened on the server 10.20.0.15?', 'A scheduled task was created, and then an account was put in a local group. The contents are encrypted, but the numbers of the operations are not.', 'dcerpc.opnum && ip.src == 192.168.10.57 && ip.dst == 10.20.0.15')],
    ['krb-spray', 'win-task', 'acct-new'])  # fmt: skip
def _():
    o = office('2026-12-20T02:10:00', 150, 4)
    bad, U = (
        '192.168.10.57',
        'maria.lopes joao.reis carla.dias ana.costa rafael.souza lia.prado ivo.ramos bruno.alves erp.service print.service reception1 reception2 training gate.camera meeting.room warehouse.scan'.split(),
    )
    with A.at(C=bad, S=DC):
        for k, u in enumerate(U):
            kdc(20 + k * 1.3 + random.uniform(0, 0.4), u, err=0 if u == 'warehouse.scan' else 24)
        kdc(58, 'warehouse.scan', 'host/srv-warehouse.example.local')
    rpc(61, 'task', [(1, 900, 40)], bad, '10.20.0.15')
    rpc(82, 'samr', [(64, 60, 40), (5, 60, 40), (50, 140, 60), (31, 90, 24)], bad, '10.20.0.15')
    o.done(more=['10.20.0.15'])


@scene(95, 'the-computer-that-never-rests', 'The fan of this computer does not stop', SEC, E, '2026-12-21T16:00:00',
    'A designer complains that the computer is hot and slow, even with nothing open. The antivirus is green.',
    [('What was downloaded, and by which program?', 'The file /u/update.ps1, from 203.0.113.61. It was not the browser: the request says WindowsPowerShell.', 'http.user_agent contains "PowerShell"'),
     ('What does the computer do since then?', 'It mines cryptocurrency. It subscribes to a pool, receives jobs, and delivers results.', 'frame contains "mining.notify"'),
     ('How do you find other computers in the same situation?', 'Look for connections to 203.0.113.77 port 3333, and for the methods mining.subscribe and mining.submit.', 'tcp.port == 3333')],
    ['miner', 'agent-odd'])  # fmt: skip
def _():
    o = office('2026-12-21T16:00:00', 180)
    c = o.c[4]
    dns(12, c, o.dns, 'cdn.update.example.net', '203.0.113.61', rt=0.03)
    web(
        12.05,
        c,
        '203.0.113.61',
        [
            (
                hreq(
                    'GET',
                    '/u/update.ps1',
                    'cdn.update.example.net',
                    'Mozilla/5.0 (Windows NT 10.0; en-US) WindowsPowerShell/5.1.20348.558',
                ),
                hres(200, b'# TRAINING SAMPLE. There is no program here.\r\n' * 20, 'text/plain'),
            )
        ],
        0.04,
    )
    dns(20, c, o.dns, 'pool.example.net', '203.0.113.77', rt=0.03)
    f = Tcp(20.05, c, '203.0.113.77', 3333, 0.04).open()
    j = lambda **k: json.dumps(k).encode() + b'\n'
    say(
        f,
        j(id=1, method='mining.subscribe', params=['example/1.0']),
        j(id=1, result=[['mining.notify', 'ae68'], '08000002', 4], error=None),
    )
    say(f, j(id=2, method='mining.authorize', params=['worker.31', 'x']), j(id=2, result=True, error=None))
    n = 3
    while f.t < 172:
        f.send(
            1,
            j(
                id=None,
                method='mining.notify',
                params=[
                    '%x' % n,
                    random.randbytes(32).hex(),
                    random.randbytes(60).hex(),
                    random.randbytes(40).hex(),
                    [],
                    '20000000',
                    '1a05db8b',
                    '%08x' % (stamp('2026-12-21T16:00:00') + int(f.t)),
                    False,
                ],
            ),
        )
        f.t += 0.02
        f.ackit(0)
        for _ in range(random.randint(0, 2)):
            f.t += random.uniform(3, 11)
            say(
                f,
                j(
                    id=n,
                    method='mining.submit',
                    params=[
                        'worker.31',
                        '%x' % n,
                        '%08x' % random.randrange(2**32),
                        '00000001',
                        '%08x' % random.randrange(2**32),
                    ],
                ),
                j(id=n, result=True, error=None),
            )
            n += 1
        f.t += random.uniform(4, 16)
    o.done()


@scene(96, 'syn-flood-on-the-shop', 'The shop is full of customers who never enter', SEC, M, '2026-12-22T20:00:00',
    'At 20:00 the shop stopped for almost everybody. The processor of the server is calm and the link is not full.',
    [('What arrives at 10.20.0.70 port 443?', 'Thousands of SYN in one minute, from hundreds of different addresses. None of them finishes the handshake.', 'tcp.flags == 0x002 && ip.dst == 10.20.0.70'),
     ('Does the server answer?', 'Yes, it sends the SYN-ACK, repeats it, and keeps the place reserved. Nobody answers, because the addresses are probably false.', 'tcp.flags == 0x012 && ip.src == 10.20.0.70'),
     ('What happens to the real customers?', 'Their SYN stays without an answer when the queue is full, and the browser waits. SYN cookies, or a filter before the server, solve it.', 'tcp.analysis.retransmission && ip.dst == 10.20.0.70')],
    ['syn-flood'])  # fmt: skip
def _():
    o = office('2026-12-22T20:00:00', 120, 3)
    S, net = '10.20.0.70', ('192.0.2.%d', '198.51.100.%d', '203.0.113.%d')
    for k in range(32):
        t = 2 + k * 3.6
        a = '203.0.113.%d' % (2 + k)
        if 42 < t < 101 and k % 4:
            syns(t, a, S, 443, (0, 1.02, 3.05, 7.1))
        else:
            tls(t, a, S, 'shop.example.com', 0.03, k=2, ct=cert('shop.example.com', -60, 305))
    t = 40
    while t < 100:
        a = random.choice(net) % random.randint(40, 254)
        f = Tcp(t, a, S, 443, 0.0004, opt=[('MSS', 1460)])
        f.raw(0, 'S', win=512)
        f.q[0] += 1
        if random.random() < 0.3:
            f.raw(1, 'SA', t=t + 0.0003)
            for d in (1.01, 3.03):
                f.raw(1, 'SA', t=t + d) if t + d < 119 and random.random() < 0.7 else None
        t += random.expovariate(70)
    o.done(linux=[S])


@scene(97, 'our-dns-in-the-attack', 'The provider says that we are attacking somebody', SEC, H, '2026-12-23T18:30:00',
    'The provider sent a warning: from our public DNS server, 192.0.2.53, comes an attack against 198.51.100.77. The server was examined and has nothing strange installed.',
    [('Who asks the questions?', 'They come with the address 198.51.100.77, the victim. The real author writes this address on the packets and never sees the answer.', 'dns.flags.response == 0 && ip.src == 198.51.100.77'),
     ('Why is this useful for an attack?', 'Each question is small and asks for everything (type ANY). The answer is many times larger, and goes to the victim.', 'dns.qry.type == 255 && dns.flags.response == 1'),
     ('Is the server invaded?', 'No. It is only too generous. Refuse ANY, limit the rate of answers (RRL), and do not resolve names of others for the Internet.', None)],
    ['dns-amp'])  # fmt: skip
def _():
    lib.T0 = gen.T0 = stamp('2026-12-23T18:30:00')
    S, V = '192.0.2.53', '198.51.100.77'
    R = lambda n, **k: DNSRR(rrname=n, ttl=300, **k)
    big = [R('example.org', type='TXT', rdata=[random.randbytes(120).hex()]) for _ in range(5)]
    for k in range(260):
        t = 1 + k * 0.45 + random.uniform(0, 0.3)
        h, a, r = random.choice(OUTSIDE)
        dns(
            t,
            '203.0.113.%d' % random.randint(5, 250),
            S,
            random.choice(('www', 'mail', 'shop', 'ns1', 'api')) + '.example.org',
            '192.0.2.%d' % random.randint(60, 90),
            rt=0.0006,
        )
    t = 25
    while t < 112:
        B['q'](t, 'example.org', 'ALL', c=V, s=S, rt=0.0008, an=big, opt=2)
        t += random.expovariate(14)


@scene(98, 'three-doors-without-a-key', 'The auditor needed only ten minutes', SEC, M, '2026-12-24T10:05:00',
    'The auditor, 192.168.10.90, plugged a notebook into a meeting room and delivered a list with three findings. No password was guessed. Write the same list.',
    [('What did the DNS server give?', 'The whole zone example.local, with a zone transfer (AXFR): every name and every address of the company.', 'dns.qry.type == 252'),
     ('What did 10.20.0.36 give?', 'The administration of Redis, without a password: CONFIG GET is answered.', 'resp && ip.addr == 10.20.0.36'),
     ('What did 10.20.0.61 give?', 'The screen of the computer. VNC offers the security type "None" and opens.', 'vnc.security_type == 1 || vnc.server_security_type == 1')],
    ['dns-axfr', 'svc-open', 'desk-open'])  # fmt: skip
def _():
    o = office('2026-12-24T10:05:00', 180)
    a, zone = '192.168.10.90', 'example.local'
    R = lambda n, ip_: DNSRR(rrname=n + '.' + zone, type='A', rdata=ip_, ttl=3600)
    soa = DNSRRSOA(
        rrname=zone,
        mname='dc01.' + zone,
        rname='admin.' + zone,
        serial=2026122401,
        refresh=900,
        retry=600,
        expire=86400,
        minimum=3600,
    )
    names = (
        'dc01 intranet hr wiki files02 mail erp backup warehouse cache reception camera1 camera2 vpn payroll'.split()
    )
    w = lambda x: P2(len(bytes(x))) + bytes(x)
    q = DNSQR(qname=zone, qtype='AXFR')
    lines(
        24,
        a,
        o.dns,
        53,
        [
            (0, w(DNS(id=4711, rd=0, qd=q))),
            (
                1,
                w(
                    DNS(
                        id=4711,
                        qr=1,
                        aa=1,
                        qd=q,
                        an=[soa] + [R(n, '10.20.0.%d' % (10 + i * 5)) for i, n in enumerate(names)] + [soa],
                    )
                ),
            ),
        ],
    )
    red = lambda *x: b'*%d\r\n' % len(x) + b''.join(b'$%d\r\n%s\r\n' % (len(y), y) for y in x)
    lines(
        70,
        a,
        '10.20.0.36',
        6379,
        [
            (0, red(b'PING')),
            (1, b'+PONG\r\n'),
            (0, red(b'CONFIG', b'GET', b'dir')),
            (1, red(b'dir', b'/var/lib/redis')),
            (0, red(b'DBSIZE')),
            (1, b':48211\r\n'),
        ],
        gap=0.01,
    )
    RFB = b'RFB 003.008\n'
    ini = P2(1024) + P2(768) + b'\x20\x18\0\1\0\xff\0\xff\0\xff\x10\x08\0\0\0\0' + P4(9) + b'reception'
    lines(
        110,
        a,
        '10.20.0.61',
        5900,
        [(1, RFB), (0, RFB), (1, b'\1\1'), (0, b'\1'), (1, b'\0\0\0\0'), (0, b'\1'), (1, ini)],
        gap=0.2,
    )
    o.done(linux=['10.20.0.36', a])


# ---- mixed ----
@scene(99, 'the-capture-has-the-problem', 'Before you blame the network, look at the capture', VAR, H, '2026-12-28T10:00:00',
    'Somebody sent this file with the message "look at the number of retransmissions, the network is terrible". The users have not complained about anything.',
    [('Is each packet really sent twice?', 'No. The copies arrive a few microseconds later, with the same IP identification: the mirror port copies the packet when it comes in and when it goes out.', 'tcp.analysis.retransmission || tcp.analysis.duplicate_ack'),
     ('Are packets lost in the network?', 'No. Wireshark says "ACKed unseen segment": the receiver confirms data that is not in the file. It received them. Who lost them was the capture.', 'tcp.analysis.ack_lost_segment'),
     ('What do you do before the diagnosis?', 'Capture again, only with one direction of the mirror or with a TAP, and on a port that can take the traffic. Remove the copies with editcap -d.', None)],
    ['cap-dup', 'cap-lost'], quiet=True)  # fmt: skip
def _():
    o = office('2026-12-28T10:00:00', 120, 1.2)
    for k in range(5):
        f = Tcp(8 + k * 21, o.c[k], '10.20.0.27', 445, 0.002).open()
        smbopen(f, '\\\\files02\\public')
        for _ in range(6):
            fetch(f, 60000)
            f.t += 0.2
        f.close()
    o.done()
    gen.OUT.sort(key=lambda x: x[0])
    keep, two = [], []
    for t, b, l in gen.OUT:
        busy = len(b) > 1200 and b[12:14] == b'\x08\0'
        if busy and random.random() < 0.05:
            continue
        keep.append((t, b, l))
        if b[12:14] == b'\x08\0' and random.random() < 0.6:
            two.append((t + random.uniform(0.000006, 0.00003), b, l))
    gen.OUT[:] = keep + two


@scene(100, 'two-ways-out', 'The firewall allows only what is necessary', VAR, H, '2026-12-28T23:20:00',
    'The network of the laboratory reaches the Internet only by DNS and ping, "to make tests easier". Something left that network at night anyway.',
    [('What does 192.168.10.44 look for first?', 'Names without any sense, one after the other, until one exists. It is a program that calculates the name of its server.', 'dns.flags.rcode == 3 && ip.dst == 192.168.10.44'),
     ('Which one exists?', 'qzkf8d2mwx7tp.example. It points to 203.0.113.199.', 'dns.a == 203.0.113.199'),
     ('How does the data leave?', 'Inside the ping: hundreds of echo requests with 900 bytes that change every time. A normal ping repeats the same letters.', 'icmp.type == 8 && data.len > 200')],
    ['dns-dga', 'icmp-tun'])  # fmt: skip
def _():
    o = office('2026-12-28T23:20:00', 180, 3)
    c, X = '192.168.10.44', '203.0.113.199'
    for k in range(46):
        dns(
            14 + k * 0.7 + random.uniform(0, 0.3),
            c,
            o.dns,
            ''.join(random.choice('bcdfghjklmnpqrstvwxz0123456789') for _ in range(13)) + '.example',
            rc=3,
            rt=0.03,
        )
    dns(47, c, o.dns, 'qzkf8d2mwx7tp.example', X, rt=0.03)
    t = 49
    for k in range(380):
        up = random.random() < 0.85
        put(t, ip(c, X) / ICMP(type=8, id=771, seq=k) / Raw(random.randbytes(900 if up else 300)))
        put(t + 0.041, ip(X, c, 49) / ICMP(type=0, id=771, seq=k) / Raw(random.randbytes(300)))
        t += random.uniform(0.12, 0.52)
    for k in range(4):
        ping(10 + k * 40, o.c[2], '198.51.100.20', 4, 0.016)
    o.done(more=[c])
