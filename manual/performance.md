title: Performance
lead: Round trip, response time, loss and throughput, with percentiles, over time and by service.
open: diagnosis
texts: pf. sl.
code: src/intel.js

Open [[t2]] and choose [[dv.perf]].

![The Performance tab](media:performance)

## Read this first

The first lines say **where the capture seems to have been made**. That changes how to read every time below:

- **Close to the clients**: the times include the whole path, as people feel it.
- **Close to the servers**: they show little of the network that people cross.
- **In the middle**: they cover part of the path, and do not equal what people feel.

They also say how long the capture is and how many packets were measured. A percentile with few samples is marked, because it says little.

## The metrics

| Metric | What it measures |
|---|---|
| [[pf.rtt]] | [[pf.rttd]] |
| [[pf.est]] | [[pf.estd]] |
| [[pf.ttfb]] | [[pf.ttfbd]] |
| [[pf.dns]] | [[pf.dnsd]] |
| [[pf.thr]] | Bytes of the capture divided by its duration |
| [[pf.re]] | Segments sent more than once, in percent |
| [[pf.zw]] | How often a receiver said that it could take no more |

The four times appear as P50, P95, P99 and the longest. **P95** means that 95% of the samples took up to that value. Prefer it to an average, which hides the bad cases.

## How to read them together

| What you see | What it suggests |
|---|---|
| High RTT | Distance, or a queue on the path |
| Low RTT and high TTFB | The network is fine, and the server or something behind it is slow |
| Opening much longer than the RTT | The first packet was lost and sent again |
| Resent data | Loss on the path. See the service and the hour in which it grows |
| Window zero | The program that receives does not read fast enough |
| Slow DNS | Every first access waits for it |

## The delay grows when the network is busy

When the round trip is short in the quiet seconds and long in the busy ones, packets are probably waiting in a long queue of a router, a modem or an access point. This is called bufferbloat. The page shows both numbers, and says what else can look the same.

## Over time and by service

[[pf.time]] draws throughput, first byte, resent data and failures along the capture. Look for the moment in which two of them change together.

[[pf.serv]] is ordered by the total time that clients spent waiting, which is where a fix pays off the most.

## Largest transfers

For each transfer above 100 kB:

- [[pf.good]] leaves out what was sent again.
- [[pf.need]] is how much has to be in transit to fill the path: speed times round trip.
- [[pf.window]] is how much the receiver accepts at a time.
- [[pf.limit]] names the brake.

| The brake | What to look at |
|---|---|
| [[pf.l.win]] | The TCP window settings of the receiver, or a device that removes the window scale |
| [[pf.l.loss]] | The path: cables, queues, a limit of speed |
| [[pf.l.recv]] | The receiving machine: disk, CPU, the program |
| [[pf.l.app]] | The sending program, or the speed of the link |
| [[pf.l.unk]] | Capture again, from the start of the connection |

## Who used the network most

The machines with more traffic, with what each one sent and received. Click one to see its card in [Assets](assets).
