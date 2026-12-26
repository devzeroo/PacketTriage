# Install and host

In the browser, from the disk, from the source or on your own site. [All the guides](README.md)

**In the browser.** Go to [packettriage.com](https://packettriage.com) and click **Launch app**. Your capture is read by the page itself and is never uploaded. The app can be installed from the browser and then works without internet.

**On your computer.** Download the `.html` file of the [latest release](https://github.com/devzeroo/PacketTriage/releases) and open it. It is the whole program in one file, and it works from the disk, with no server and no internet connection.

**From the source.** You need only Python 3:

```bash
git clone https://github.com/devzeroo/PacketTriage.git
cd PacketTriage
python3 build.py
```

Then open `dist/index.html`.

No capture at hand? Open one of the four examples. To make your own:

```bash
tcpdump -i eth0 -s 0 -w capture.pcap
```

It opens **pcap**, **pcapng**, either of them compressed with **gzip**, and the pasted text of **`tcpdump -n`**. Large files are read in parts, so the size on disk is not a limit. **Several files can be opened together** and are read as one capture, in the order of their clocks. A packet that two of them saw is counted once.

### Host it

The site is static: copy `dist/` to any web host. With `--app`, visitors can install it as an app from the browser, open captures from the file manager and use it without internet. If you pass the address of the site, the build also writes the canonical links, social image and sitemap:

```bash
python3 build.py --app
python3 build.py --url https://your-domain.example
```

The built-in GeoIP database is about 60% of the page. `python3 build.py --no-geoip` leaves it out, and the person then opens one. `tools/geoip.py` writes a newer one from the CSV files of DB-IP Lite.

The [releases](https://github.com/devzeroo/PacketTriage/releases) also bring this copy and the command line ready to use, with their SHA-256.
