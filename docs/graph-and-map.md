# Investigation graph and global traffic

Who talks to whom, and where the traffic goes. [All the guides](README.md)

**Investigation graph.** It has three views:

- **Conversations.** Networks become areas, and similar addresses become one block, such as "31 web servers". What stands out in the findings has a block of its own. Select a block to see its links, with the service of each one, and select it again to open it.
- **Path.** Routers, who is on the same link as the capture, and how many hops away each network is, from the MAC addresses, the TTL and ICMP.
- **Changes.** What broke, got worse, is gone or is new between the two captures of **Compare**.

Each link says whether it was **seen** in packets, and opens them, or **inferred**, and says why. A name resolves to an address only when a DNS answer says so, and two certificates are the same only when their whole content is the same. Search, filter, look around one entity, bookmark it, and export what is selected in JSON or CSV, or the drawing as an image. The table below the graph has the same content, for the keyboard and for screen readers.

<img src="media/heatmap.png" alt="Heatmap of the traffic by country, from a synthetic capture. IP Geolocation by DB-IP">

**Global traffic.** The map is part of the page and needs no internet. So is the database that says where an address is: countries and operators from [DB-IP Lite](https://db-ip.com/db/lite.php), of 2026-12-11. Nobody is asked about an address, and nothing has to be opened first.

Addresses change hands, so the database gets old. To use a newer one, or one with cities, open your own. The files are read only in the browser, never stored:

1. Download a country database and, if you want the operators, an ASN one: [DB-IP Lite](https://db-ip.com/db/lite.php) (no account), [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) or [IPinfo Lite](https://ipinfo.io/lite). Prefer MMDB, which covers IPv6 too. CSV works for IPv4. Read the license of the one you choose.
2. If the file ends in `.gz`, `.zip` or `.tar.gz`, extract it.
3. In **Global traffic**, click **Open databases** and choose one or more files. Yours answer first and the built-in one fills what they do not know. Disagreements between yours are shown, and you can change the order or remove any of them.

A place is an estimate about a point of the network, never about a person. Private, documentation and other special addresses never go to the map. When the database knows only the country, the mark is a ring at a point that stands for the country, not a location. The place of your own network is never guessed: you can declare it.

Limits: records of NetFlow are not in these two views, the direction of the bytes between two public addresses is not known, and the layouts by connection and by type draw at most 1,000 entities at a time. The files export all that the filters select.
