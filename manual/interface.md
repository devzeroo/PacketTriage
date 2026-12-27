title: Find your way around
lead: The menu, the top bar, the tables and the keyboard.
texts: x. cy. b.ins b.site t1 t2 t3 t5 t6 t7 t8 t9 t10
code: src/app.js src/page.html

## The menu

| Group | Screens |
|---|---|
| **Analysis workspace** | [Traffic](traffic), [Diagnosis](diagnosis), [Signatures](signatures), [Assets](assets), [Security and timeline](security) |
| **Content** | [Search](search), with the [Strings](search#strings) of the capture, [Files](files), [E-mails](emails), [Credentials](credentials) |
| **Visual intelligence** | [Investigation graph](graph), [Global traffic](global-traffic) |
| **Case & evidence** | [Compare](compare), [Reports](reports) |
| **Integrations** | [VirusTotal Analysis](virustotal), [Ask Flima AI](flima-ai), [Boss Mode](boss-mode). Gray until you give a key |

A number beside a name says how much there is to see. In red, it is something serious.

The logo, above the menu, opens [packettriage.com](site:) in a new tab. The capture stays open in this one.

At the bottom are [[vt.add]], [[ai.add]] and [[bm.add]], where you give the keys, the link to the source code and [[x.about]]. On a phone, they are at the end of the page.

## The top

- **The capture that is open**: its name, how many packets and conversations it has, how long it lasts and when it starts, in the time zone of your computer.
- **Examples**, a list of captures to practice with. [[x.dl]] saves the one that is open.
- [[x.open]], for your own file.
- [[x.local]] reminds you that the data stays in the browser. Click it to read more.
- **Language**: English, Portuguese (Brazil) or Spanish. Changing it does not analyze the file again.
- **Light or dark**. The app starts dark.
- [[cy.on]], at the bottom of the menu, changes the look of the app and plays a short animation. [[cy.off]] goes back. It changes no result.

## Tables

Click the title of a column to sort. A second click reverses the order, and a third brings back the original one. Long lists show the first lines and a button, [[x.more]]. The list of cases has pages of 200.

## Keyboard

| Key | What it does |
|---|---|
| `Space` | Plays and pauses the traffic |
| `←` `→` on the timeline | Moves 2% |
| `Page Up` `Page Down` on the timeline | Moves 10% |
| `Home` `End` on the timeline | Goes to the start or the end |
| `↑` `↓` in the menu | Goes to the screen above or below |
| `←` `→` with a packet open | Previous or next packet |
| `←` `→` `↑` `↓` on the graph or map | Moves the drawing |
| `+` `-` `0` on the graph or map | Zooms in, zooms out, fits |
| `Enter` in the search of the graph | Selects the first match |
| `Esc` | Closes a window |

What the graph and the map draw is also written in a table below them, for the keyboard and for screen readers.

## Links to a screen

Each screen has an address, such as `packettriage.com/app/#diagnosis`. The link opens the screen, never your capture: a capture is not in any address.

## Install it as an app

Chrome and Edge show an icon to install PacketTriage in the address bar. The installed app opens in its own window, opens captures from the file manager and works without internet. See [Offline and self-hosting](self-hosting).
