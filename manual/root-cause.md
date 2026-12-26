title: Root cause
lead: When several findings may come from the same problem, this tab draws the chain and shows why each link was made.
open: diagnosis
texts: rc. hy. ry. dt. cn. ri.
code: src/causes.js src/intel.js

Open [[t2]] and choose [[dv.root]].

![A chain from the probable cause to the possible impact](media:root-cause)

## What the chain shows

- [[rc.cause]]: the finding that may explain the others.
- [[rc.effect]]: what was seen after it, or because of it.

Below the cause are the first thing to do, where to capture next, and the impact: how many clients and services are involved, and what people may feel.

For a security story the words change to [[rc.first]] and [[rc.then]], because a sequence of events is not a cause.

Findings that share nothing with the others are counted apart: they need their own fix.

## How a link is made

A pair of findings only becomes a link when one is known to cause the other **and** the capture ties them: the same conversations, the same server, the same client, or a server that depends on another. The order in time has to agree.

Each link opens to explain itself:

| Section | What it has |
|---|---|
| [[hy.why]] | What ties the two findings |
| [[hy.up]] | The evidence that supports it, with the numbers |
| [[hy.dn]] | The evidence against it |
| [[hy.miss]] | What this capture could not show |
| [[hy.alt]] | The candidates that fit less, and why |
| [[hy.tell]] | A test that separates one cause from the other |
| [[hy.ruled]] | The causes that the numbers rule out |

## The state of a link

| State | Meaning |
|---|---|
| [[hy.st.supported]] | The numbers of this capture agree with it |
| [[hy.st.plausible]] | It fits, and something limits the conclusion |
| [[hy.st.undetermined]] | The capture does not have what is needed to decide |
| [[hy.st.tie]] | Two causes fit equally well. The page does not choose for you |
| [[hy.st.seq]] | One came after the other, and that is all that is known |
| [[hy.st.contradicted]] | The numbers say that it is not this one |

There are no percentages. Nothing here was calibrated, and a number would promise more than it has.

## Where to capture next

[[cn.t]] says which capture would settle the question: on the server, on the client, on both ends at the same time, or on a mirror port. When the answer is already in the packets, it says that no other capture is needed.

> [!BETA]
> A link is a hypothesis built from shared evidence and order in time. A cause is only confirmed when you fix it and the effects go away. Fix one thing at a time, and capture again.
