# Gallery

Every screen, with the example captures. [All the guides](README.md)

<table>
  <tr>
    <td width="50%"><img src="media/diagnosis.png" alt="Diagnosis tab"></td>
    <td width="50%"><img src="media/case.png" alt="A case explained"></td>
  </tr>
  <tr>
    <td><b>What is wrong?</b> Four numbers sum up the capture, and the first case of the queue is where to start.</td>
    <td><b>One case at a time.</b> What to verify first, what the packets prove and what is still a hypothesis. The causes and the evidence open below.</td>
  </tr>
  <tr>
    <td><img src="media/root-cause.png" alt="Root cause of an intrusion"></td>
    <td><img src="media/performance.png" alt="Network performance"></td>
  </tr>
  <tr>
    <td><b>From the finding to the cause.</b> Findings that share evidence become a chain, and each link says why it was made.</td>
    <td><b>Performance in numbers.</b> Round trip, connection setup, first byte and DNS at P50, P95 and P99, over time and by service.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/graph.png" alt="Investigation graph"></td>
    <td width="50%"><img src="media/map.png" alt="Map of the external communication"></td>
  </tr>
  <tr>
    <td><b>Follow the evidence.</b> The investigation graph groups the addresses by network and by role, puts what has a finding on its own, and writes the service on each link.</td>
    <td><b>Where the traffic goes.</b> Countries and operators on a map that works without internet. Synthetic traffic. <a href="https://db-ip.com/">IP Geolocation by DB-IP</a>.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/flima-ai.png" alt="Conversation with Flima AI about a capture"></td>
    <td width="50%"><img src="media/virustotal.png" alt="VirusTotal Analysis tab"></td>
  </tr>
  <tr>
    <td><b>Ask Flima AI.</b> Questions and reports about the capture, with Claude, OpenAI or DeepSeek and your own key. Each finding it cites opens the evidence. <a href="virustotal-and-ai.md">Optional</a>. Example answer.</td>
    <td><b>Check on VirusTotal.</b> The addresses and names worth checking first, each with its reason. Only what you mark is sent. <a href="virustotal-and-ai.md">Optional</a>. Invented names and results.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/boss-mode.png" alt="Boss Mode tab"></td>
    <td width="50%"><img src="media/boss-contents.png" alt="The contents of a TLS conversation opened with its keys"></td>
  </tr>
  <tr>
    <td><b>Open TLS with your keys.</b> Boss Mode makes the analysis again with the traffic open, and lists what could not be seen before. <a href="boss-mode.md">Optional</a>. Synthetic traffic.</td>
    <td><b>Read what was said.</b> Each request with its reply. Passwords, cookies and tokens stay covered until you ask to see them.</td>
  </tr>
  <tr>
    <td><img src="media/assets.png" alt="Assets tab"></td>
    <td><img src="media/security.png" alt="Security tab"></td>
  </tr>
  <tr>
    <td><b>Who is on the network.</b> Likely system and role, card maker, services and findings of every host that spoke.</td>
    <td><b>Triage of an intrusion.</b> Everything on one time axis, with the time between the events, MITRE ATT&CK, indicators, outside contacts, DNS names and TLS fingerprints.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/files.png" alt="Files tab"></td>
    <td width="50%"><img src="media/search.png" alt="Search tab"></td>
  </tr>
  <tr>
    <td><b>Files that crossed the network.</b> Real type, size and SHA-256 of each one, with a preview of pictures, to download alone or in a .zip with a password.</td>
    <td><b>Search inside the packets.</b> Text, patterns and bytes, even when they are cut between two packets, compressed or attached to an e-mail. <b>Strings</b> lists every text of the capture.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/emails.png" alt="E-mails tab"></td>
    <td width="50%"><img src="media/credentials.png" alt="Credentials tab"></td>
  </tr>
  <tr>
    <td><b>Read the e-mails safely.</b> Plain text only: no link opens and nothing is loaded. Signs of a fake message are pointed out. Invented messages.</td>
    <td><b>Logins in the clear.</b> Who, where and whether the server accepted. Passwords stay covered until you click. Invented users.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/signatures.png" alt="Signatures tab"></td>
    <td width="50%"><img src="media/reports.png" alt="Reports tab"></td>
  </tr>
  <tr>
    <td><b>330 signatures.</b> What matched comes first, by severity. The result is apart from the coverage, which says how much of the check this capture allowed. Each one also says [what kind of finding it is](diagnosis.md#types-of-finding).</td>
    <td><b>Evidence you can trace.</b> What the capture lets you conclude, SHA-256, case data, notes, and a look at each report before it is saved.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/compare.png" alt="Compare tab"></td>
    <td width="50%"><img src="media/path.png" alt="Investigation graph, network path"></td>
  </tr>
  <tr>
    <td><b>What did the change break?</b> Every service, before and after, with a verdict against your limits.</td>
    <td><b>The network path, from the packets.</b> Which router leads out, who shares the link of the capture, and how many hops away each network is.</td>
  </tr>
  <tr>
    <td width="50%"><img src="media/packet.png" alt="A packet with its fields"></td>
    <td width="50%"><img src="media/points.png" alt="Two capture points"></td>
  </tr>
  <tr>
    <td><b>Down to the packet.</b> Fields, bytes and the Wireshark filter of each one, without leaving the page.</td>
    <td><b>Where are packets lost?</b> The same traffic captured in two places: loss, delay and what was changed on the way.</td>
  </tr>
</table>
