title: Global traffic
lead: The outside addresses of the capture on a map, by country and by network operator, without asking anyone on the internet.
open: global
texts: gm. geo.
code: src/geo.js src/geo-view.js

![Global traffic. IP Geolocation by DB-IP](tour:global)

[IP Geolocation by DB-IP](https://db-ip.com).

## Flows and heatmap

- [[gm.flow]] draws an arc for each pair of place and network. The width is the chosen metric, and the arrow shows where most bytes went. The map draws the 150 strongest and says how many there are.
- [[gm.heat]] colors each country by the same metric.

![Heatmap. IP Geolocation by DB-IP](media:heatmap)

A full dot is an approximate point from the database. A **ring** means that only the country is known: it is drawn at a point that stands for the whole country.

## Filters

Choose the protocol, the direction ([[gm.out]] or [[gm.inn]]), the severity, and the metric ([[gm.vol]] or [[gm.ses]]). Click a country in the list, or an operator, to see only its addresses. Everything on the screen follows the filters.

## External contacts

The table lists each address with country, city when known, operator, protocols, volume, conversations and severity. Open a line to see the precision, the source, the findings, and buttons to [investigate it in the graph](graph) or in [Traffic](traffic).

## Databases

The app comes with **{{geoip}}**, with countries and operators. It works without internet, and nobody is asked about an address.

Addresses change hands, so a database gets old. To use a newer one, or one with cities:

1. Download it from [DB-IP Lite](https://db-ip.com/db/lite.php), [MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data/) or [IPinfo Lite](https://ipinfo.io/lite). Prefer the MMDB format, which covers IPv6. CSV works for IPv4.
2. Extract it, if it ends in `.gz`, `.zip` or `.tar.gz`.
3. Click [[gm.g.open]] and choose one or more files.

Yours answer first, in the order of the list, and the built-in one fills what they do not know. When two of yours disagree, both answers are shown. The files stay in the browser and are forgotten when the page closes. In [Security](security#external-connections), [[geo.off]] takes them all out, and [[geo.own]] brings the built-in one back.

## Where is your network?

The app never guesses it. Fill in [[gm.home]] if you want the arcs to start from a place. It is marked as declared by you.

## What a place on the map means

> [!NOTE]
> GeoIP estimates where a network endpoint is. **It is not the location of a person, nor the origin of an attack.** A cloud, a VPN or a content network shows the place of its server. The arcs show who talked to whom, not the path of the packets.

Private, documentation, test and other special addresses never go to the map. The page says how many addresses have a known country, so that you know how much of the traffic the map covers.

## Save

[[gr.json]] and [[gr.csv]], at the top, save every address that the filters select, with country, operator, volume and findings.
