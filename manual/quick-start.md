title: Quick start
lead: From nothing to your first diagnosis, with a capture that is already in the app.
open: diagnosis
texts: x.ex

## See it work, without a capture

1. Open [the app](app:traffic). It starts with an invented capture, **{{ex.company}}**: a company on the internet, with faults planted in it and one intrusion.
2. Click [[t2]] in the menu. At the top, [[dv.start]] says what to open first and why. Below it, on the left, is the list of cases in the same order. On the right, the one that is open.
3. Read the case from top to bottom: what happened, how sure it is, and [[dc.act]].
4. Open [[dc.ev]] to see how it should go and what happened here, side by side.
5. Click [[x.see]]. The [Traffic](traffic) screen shows only the conversations of that case.

![The Diagnosis screen, with the case that deserves attention first](tour:diagnosis)

## Open your own

1. Click [[x.open]], at the top.
2. Choose a `.pcap` or `.pcapng` file, or drop it on the page. It is read in your browser and stays on your computer.
3. It opens in [[t2]], and [[dv.start]] shows what to look at first.

No capture yet? This is enough for most problems. Start it, repeat what fails, and stop it with Ctrl+C:

```bash
tcpdump -i eth0 -s 0 -w capture.pcap
```

[Make a good capture](capturing) explains where to capture and for how long, which matters more than any option.

## The examples

All of them are invented and use private and documentation addresses. Choose one in the list beside [[x.open]].

| Example | What is in it |
|---|---|
| **{{ex.company}}** | The one that opens first. Traffic to 26 countries, planted faults, and one intrusion from the first probe to the upload of files |
| **{{ex.office}}** | A busy office, from a duplicate IP to choppy voice |
| **{{ex.intrusion}}** | One compromised workstation, from the download to the upload |
| **{{ex.before}}** | Everything works, minutes before a change |
| **{{ex.after}}** | The firewall was replaced and the ERP moved. Three integrations broke |

[[x.dl]] saves the example, so you can open it in Wireshark too.

## Next steps

- Learn [how to verify a finding](trust-but-verify). It takes two minutes.
- [Find your way around](interface): the menu, the language, the theme and the keyboard.
- Investigating a machine? Go to [Security and timeline](security).
