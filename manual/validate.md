title: Approve a change
lead: A verdict for the change window: each service measured in the same way before and after, against limits that you set.
open: compare
texts: va. bl.
code: src/validate.js

It is in [[t5]], when both captures are open. The verdict is the line at the top, and the table has each service.

## The verdict

| Verdict | Meaning |
|---|---|
| [[va.pass]] | [[va.passd]] |
| [[va.degr]] | [[va.degrd]] |
| [[va.fail]] | [[va.faild]] |
| [[va.nov]] | The captures do not have enough in common to say. It is not an approval |

Each service shows how much of it worked and the time that got worse, before and after. Click it to see each client. Rates and percentiles are used, so captures of different lengths can be compared.

## What is measured, and the default limits

| Check | May get worse by up to |
|---|---|
| Network round trip (RTT) | {{limit.rtt}} |
| Server response (first byte) | {{limit.ttfb}} |
| DNS answer | {{limit.dns}} |
| Data sent again | {{limit.loss}} |
| Conversations that worked | {{limit.ok}} |

For the times, a change only counts when it passes **both** limits, the percentage and the milliseconds. This way, going from 1 ms to 2 ms is not a failure. The percentile is P{{limit.q}}, and a measure with fewer than {{limit.min}} samples on one side is not judged.

## Change the criteria

Click [[bd.m.crit]], below the table:

- **Limits**, for each check.
- [[va.strict]]: a service that is slower than the limit rejects the change, instead of approving it with degradation.
- [[va.need]]: services that must be seen working after the change, even if they did not appear before. Examples: `10.20.0.15:443`, `intranet.example:443`, `*:53`.
- [[va.map]]: servers that moved, such as `10.0.0.5 -> 10.9.0.5`.

[[va.apply]] judges the captures again, and [[va.reset]] brings back the ones in the table. The limits stay in this browser. The required services and the address map do not, because they belong to one change.

> [!NOTE]
> A service that nobody used after the change cannot be judged. Write what must work in the list of required services, and use each one while you capture.

## Save the result

Click [[bd.m.x]] and choose [[va.html]], [[va.pdf]] or [[va.json]]. The report has the verdict, the limits that were used, and the reason for each service.

## Keep a baseline

[[bl.save]] writes a small JSON file with the measures of a good capture, **without its packets**. Months later, use it in [[m.a]]. It is also the way to keep a reference when the capture itself cannot be stored.

A baseline still holds addresses and names of your network. It only fits as the "before", and it cannot be used with [two points](two-points).

## In a pipeline

```bash
node packettriage.js validate before.pcap after.pcap --require 10.20.0.30:5432 --out acceptance.pdf
```

The exit code is 0 when approved, 1 when it failed, 3 when approved with degradation and 4 when the captures cannot be compared. `--print-criteria` writes the limits as JSON, to change and give back with `--criteria`. See [Command line](command-line).
