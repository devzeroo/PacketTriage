#!/usr/bin/env python3
"""Rebuilds src/oui.txt, the table of hardware makers, from the IEEE list packaged in npm "oui-data" (BSD-2-Clause).

  npm pack oui-data && tar xf oui-data-*.tgz && python3 tools/oui.py package/index.json

One line per maker: name, a tab, and its prefixes sorted, each as the base 36 distance from the previous one.
Only makers that are common in networks are kept; the page says so when a prefix is not in the table.
"""

import json, pathlib, re, sys

MAKERS = """Apple|apple, inc
Huawei|huawei
Honor|honor device
Cisco Meraki|cisco meraki
Cisco|cisco|linksys
Samsung|samsung
Intel|^intel corp
ZTE|^zte
Texas Instruments|texas instruments
Espressif|espressif
CommScope|commscope|arris group
Ruckus|ruckus
Xiaomi|xiaomi
Juniper|juniper networks|mist systems
Sagemcom|sagemcom
FiberHome|fiberhome
Amazon|^amazon tech|annapurna|eero inc|ring llc
Oppo|oppo mobile
Vivo|vivo mobile
Realme|realme
OnePlus|oneplus
Dell|^dell |^dell$|dell emc|wyse
HPE|hewlett packard enterprise
Aruba|aruba
HP|hewlett packard|^hp inc
TP-Link|tp-link
Silicon Labs|silicon laboratories
Nokia|nokia|alcatel-lucent
H3C|h3c tech
Motorola|motorola
Foxconn|hon hai|foxconn|cloud network technology
Google|^google|nest labs
Microsoft|^microsoft
Extreme|extreme networks
Technicolor|vantiva|technicolor
Mellanox|mellanox
ASUS|asustek
Arcadyan|arcadyan
Sony|^sony
Hikvision|hikvision|ezviz
Dahua|dahua
AzureWave|azurewave
Murata|murata manu
Netgear|^netgear
LG|^lg elec|^lg innotek
Quectel|quectel
Zyxel|zyxel
Avaya|avaya|nortel
Lite-On|liteon|lite-on
Nintendo|nintendo
D-Link|d-link
Arista|arista net
Wistron|wistron|wnc corp
Askey|askey
Ubiquiti|ubiquiti
Tuya|tuya
Palo Alto|palo alto net
Buffalo|^buffalo
Ruijie|ruijie
Humax|humax
AVM|^avm 
Compal|compal
Lenovo|lenovo|lcfc
Ericsson|ericsson
HTC|^htc 
Fortinet|fortinet
Canon|^canon inc
Pegatron|pegatron
Broadcom|broadcom|brocade
MikroTik|routerboard|mikrotik
Epson|seiko epson
IBM|^ibm
Fujitsu|^fujitsu
Gigabyte|giga-byte
Quanta|quanta comp
Roku|^roku
3Com|^3com
Elitegroup|elitegroup
Mercury|mercury com
Intelbras|intelbras
Microchip|microchip tech
Belkin|belkin
Vizio|vizio
Edgecore|edgecore|accton
Oracle|^oracle corp|sun microsystems
NEC|^nec 
Sharp|^sharp corp
Garmin|garmin
Rockwell Automation|rockwell automation|allen-bradley
Siemens|^siemens
Schneider Electric|schneider electric|telemecanique
ABB|^abb 
Omron|^omron
Mitsubishi Electric|mitsubishi electric
Beckhoff|beckhoff
WAGO|^wago
Phoenix Contact|phoenix contact
Moxa|^moxa
Honeywell|^honeywell
Emerson|^emerson
Yokogawa|yokogawa
Advantech|advantech
Bosch|^bosch|robert bosch
Axis|^axis comm
Hanwha|hanwha
BlackBerry|blackberry|^rim$
Bose|^bose
Sonos|sonos
Philips|^philips|signify
Meta|meta platforms|oculus
Toshiba|^toshiba
Xerox|^xerox
Brother|^brother ind
Kyocera|^kyocera
Ricoh|^ricoh
Lexmark|^lexmark
Zebra|^zebra tech
Honeywell Scanners|^hand held
Polycom|^polycom|^poly 
Yealink|yealink
Grandstream|grandstream
Snom|^snom
Digium|digium
Synology|synology
QNAP|qnap
Western Digital|western digital
NetApp|netapp
Pure Storage|pure storage
EMC|^emc corp
Supermicro|super micro
Raspberry Pi|raspberry
VMware|^vmware
VirtualBox|pcs systemtechnik
Xen|xensource
Parallels|^parallels
Nutanix|nutanix
Realtek|realtek
Nvidia|^nvidia
AMD|^advanced micro
Check Point|check point|checkpoint
SonicWall|sonicwall
Sophos|sophos
WatchGuard|watchguard
F5|^f5 
A10|^a10 net
Citrix|^citrix|netscaler
Barracuda|barracuda
Riverbed|riverbed
Cradlepoint|cradlepoint
Sierra Wireless|sierra wireless
Teltonika|teltonika
Digi|^digi int
Lantronix|lantronix
Allied Telesis|allied tele
DrayTek|draytek
Tenda|tenda
Peplink|peplink|pepwave
Cambium|cambium
Datacom|^datacom|parks s
Multilaser|multilaser|multi laser
Positivo|positivo
Gree|gree elec
Midea|midea
Hisense|hisense
TCL|^tcl|tct mobile
Skyworth|skyworth
Infinix|infinix|tecno mobile|itel mobile
Ingenico|ingenico
Verifone|verifone
PAX|^pax comp
Shelly|allterco|shelly
Sercomm|sercomm
Gemtek|gemtek
Private|^private$"""


def main(src):
    data = json.load(open(src, encoding='utf-8'))
    rules = [(l.split('|')[0], re.compile('|'.join(l.split('|')[1:]), re.I)) for l in MAKERS.split('\n')]
    by = {}
    for k, v in data.items():
        if len(k) != 6:
            continue
        n = next((n for n, r in rules if r.search(v.split('\n')[0].strip())), None)
        if n:
            by.setdefault(n, []).append(int(k, 16))
    by.setdefault('QEMU/KVM', []).append(0x525400)  # chosen by the project, not an IEEE prefix

    def b36(n):
        s = ''
        while True:
            n, r = divmod(n, 36)
            s = '0123456789abcdefghijklmnopqrstuvwxyz'[r] + s
            if not n:
                return s

    out = []
    for n in sorted(by):
        a, p = [], 0
        for x in sorted(by[n]):
            a.append(b36(x - p))
            p = x
        out.append(n + '\t' + ' '.join(a))
    f = pathlib.Path(__file__).resolve().parent.parent / 'src/oui.txt'
    f.write_text('\n'.join(out) + '\n', encoding='utf-8')
    print(len(by), 'makers', sum(map(len, by.values())), 'prefixes', f.stat().st_size, 'bytes')


if __name__ == '__main__':
    main(sys.argv[1])
