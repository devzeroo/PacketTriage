title: Ask Flima AI
lead: An AI model writes a report about the capture and answers your questions, with links to the evidence, on your own key.
open: ai
texts: ai.
code: src/ai.js

Optional. The diagnosis of PacketTriage does not depend on it. Until you save a key, the screen stays gray and nothing is sent.

![A conversation about a capture. Example answer](tour:ai)

> [!BETA]
> **An AI can be wrong, and sound sure.** It writes from the findings of PacketTriage, which are already leads to confirm. Open the findings that it cites before you use an answer.

## Turn it on

1. Click [[ai.add]], at the bottom of the menu.
2. Choose the provider and paste a key of yours. Create one only for this, with a spending limit.
3. Choose if this browser should keep it.

{{aiModels}}

[[ai.chg]], at the top of the screen, changes the provider or the model. [[ai.del]] turns it off.

You pay the provider directly for what you use. The screen shows an estimate for each report and question, and how much was used with this capture.

## Conversation

Ask about the capture, such as "What should I fix first?" or "What can this capture not tell?". Each finding that is cited is a link to its evidence. The model is told to decline other subjects. [[ai.new]] starts again.

## Report

Choose the kind and click [[ai.go]]:

- [[ai.r.tech]]
- [[ai.r.exec]]
- [[ai.r.dfir]]

Save it in PDF, HTML or Markdown.

## What is sent

A **text summary** of the analysis, and your question. Never the packets or the file. In [[ai.what]] you choose the parts:

- [[ai.s.f]]
- [[ai.s.h]]
- [[ai.s.x]]
- [[ai.s.c]]

[[ai.see]] shows the text before you send it. A question can also add the conversations that match it, and the answer says how many.

### Labels

With [[ai.mask]] turned on, private addresses, MAC addresses and internal names leave as labels, such as `HOST_1`, and are restored in the answer on your screen.

> [!WARNING]
> Labels reduce what is exposed. They do not make it anonymous. Public addresses and names, users and texts found in the packets can remain. With [Boss Mode](boss-mode) turned on, the summary can also carry what was encrypted. Read it before you send it.

Passwords found in the capture and TLS keys are never sent.

## Where it goes

Your browser talks **directly** to the provider that you chose. The key and the text do not pass through a server of PacketTriage. Each provider has its own rules about how long it keeps what you send, and in which country. Read them before you send data of a customer.
