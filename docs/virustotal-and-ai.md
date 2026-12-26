# VirusTotal and Flima AI

The two optional features that ask someone outside, and exactly what each one sends. [All the guides](README.md)

Two optional features ask someone outside, each with an API key of yours. Until you save a key, their tabs are gray and PacketTriage works without them. The capture itself is never sent.

### Ask Flima AI

Click **+ Flima AI**, at the bottom of the menu, choose Claude, OpenAI or DeepSeek, and save an API key of yours. That turns on the **Ask Flima AI** tab, which writes a report of the capture and answers questions about it. The model is told to refuse other subjects, and each finding it cites is a link to the evidence.

- **Three kinds of report:** technical, for the network team; a summary for managers; and one for a security incident. Save it in PDF, HTML or Markdown.
- **What leaves:** a text summary of the analysis and your questions, sent to the provider you chose. Never the capture or the packets. You choose the parts, and **See exactly what is sent** shows the text first.
- **With Boss Mode on**, the summary can carry what was inside the encrypted traffic, such as addresses of pages and names of files. Both screens warn you.
- **Labels are not anonymity.** Private addresses, MAC addresses and internal names are replaced by labels such as `HOST_1` and restored on your screen. Public addresses and names, users and other text found in the packets can remain, so read the summary before you send it.
- **How:** the browser talks to the provider directly, with no server in between. The app still cannot connect to anything: a small page apart, `ai/`, loaded only when you ask, can reach those three addresses and nothing else. The single page opened from the disk loads it from packettriage.com, which receives neither your key nor the text.
- **Your key** lasts until the tab closes, unless you choose to keep it in this browser. The provider bills you, and the tab shows an estimate.
- **An AI can be wrong.** Check the findings it cites. The diagnosis of PacketTriage does not depend on it.

### VirusTotal Analysis

Click **+ VirusTotal**, at the bottom of the menu, and save an API key of yours. That turns on the **VirusTotal Analysis** tab, which is gray until then. It lists the public addresses and domain names of the capture, the ones worth checking first at the top, each with its reason. Mark what you want to check. Private addresses and internal names are never listed.

- **What leaves:** the addresses, names and SHA-256 of [files](content.md#files-that-crossed-the-network) that you mark, and your key. Never the capture or a file. A name can reveal a customer, so look at the list first.
- **How:** VirusTotal does not answer pages directly, so each question passes through the server that hosts the app, which hands it over and records nothing. The app still cannot connect to anything: a small page apart, `vt/`, loaded only when you click, does the asking. The file opened from the disk uses the server of packettriage.com.
- **Your key** stays in this browser, or only until the tab closes, and can be deleted. The app reads its limits and keeps to the pace: 4 questions per minute with a free key, which [cannot be used in commercial products or services](https://docs.virustotal.com/reference/public-vs-premium-api).
- **To host it yourself:** `node tools/vt-relay.js` serves `dist/` with the lookup working, and the file also says how to add it to another server in Node.js. Without it, everything else works.
