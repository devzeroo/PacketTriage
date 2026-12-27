# PCAP Dataset

The source of the 100 captures of [packettriage.com/dataset.html](https://packettriage.com/dataset.html). Each scene has a case, questions, answers and the Wireshark filter that proves each answer. Five are encrypted and come with the key. The files themselves are on the page: they are not kept in this repository.

All the traffic is generated. No attack touches a real address, no program is real, and the names and passwords are invented.

## Build and check

It needs Python 3.12, `scapy`, `cryptography`, `aioquic`, Node.js and `tshark`. From the root of the repository:

```bash
python3 build.py                              # the app that the check uses
python3 dataset/build.py FOLDER               # all of them, or only some: dataset/build.py FOLDER 12 61
python3 dataset/check.py FOLDER               # the same numbers can go here
```

The check fails when PacketTriage does not find what the scene promises, when a filter shows no packet, or when a healthy capture shows something broken.

Almost all come out the same in each run. Scenes 19 and 56 to 60 create new keys, so a capture and its key always have to come from the same run.

## Where each scene is

| File | Scenes |
| --- | --- |
| `faults.py` | 1 to 33: connections, names, web, applications, LAN and plant floor |
| `attacks.py` | 34 to 43: security |
| `mixed.py` | 44 to 55: several things at once, healthy traffic and pairs to compare |
| `locked.py`, `keyed.py` | 56 to 60: encrypted, with the keys |
| `more.py` | 61 to 80: cloud, VPN, names, web, applications and storage |
| `more2.py` | 81 to 100: voice, switches, routers, plant floor, security and capture quality |
| `kit.py` | what the scenes share: everyday traffic, small faults and the writer of the files |

## License

The code has the license of this repository. The captures are under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): use them, share them and change them, and say that they come from PacketTriage.
