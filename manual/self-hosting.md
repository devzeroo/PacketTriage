title: Offline and self-hosting
lead: Install it, keep it in one file, or serve your own copy inside your network.
code: build.py tools/vt-relay.js tools/geoip.py

## Install it from the browser

In Chrome or Edge, open the [app](app:traffic) and use the install icon in the address bar, or [[b.ins]] at the bottom of the page. The installed app:

- works without internet
- opens in its own window
- opens captures from the file manager
- updates itself when a new version is published and you are connected

## One file

Each [release](https://github.com/devzeroo/PacketTriage/releases) brings one `.html` file with the whole program. Save it and open it with a double click. It needs no server and no internet, which makes it good for a machine that is isolated from the network. Check the SHA-256 written in the release.

Two things need a hosted copy: installing it as an app, and [VirusTotal](virustotal), which uses the server of packettriage.com when the page is opened from the disk.

## Build it from the source

You need only Python 3:

```bash
git clone https://github.com/devzeroo/PacketTriage.git
cd PacketTriage
python3 build.py
```

| Command | What it writes to `dist/` |
|---|---|
| `python3 build.py` | The page in one file, and the command line in `dist/cli/` |
| `python3 build.py --app` | A copy to host, that can be installed and works offline |
| `python3 build.py --url https://your-domain.example` | The same page, with links, social image and sitemap for your address |
| `python3 build.py --no-geoip` | Without the built-in database, about 60% smaller |

## Host it

The app is static. Copy `dist/` to any web server, on HTTPS. Do not remove the security policy that is written in the page.

### VirusTotal on your own server

VirusTotal does not answer pages directly. This serves `dist/` with the lookup working:

```bash
node tools/vt-relay.js
```

The file also explains how to add the relay to another server in Node.js. Without it, everything else works.

## Update the database of countries

`tools/geoip.py` writes a new one from the CSV files of [DB-IP Lite](https://db-ip.com/db/lite.php). Keep the link "IP Geolocation by DB-IP", which its license requires.

## License

PacketTriage is under the [AGPL-3.0](repo:LICENSE). You may use it, also at work, study it, change it and share it. If you share it, or let other people use a **changed** version through a network, you must offer them its complete source code under the same license. For other terms, [get in touch](site:contact.html).
