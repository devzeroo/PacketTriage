# Security policy

PacketTriage parses untrusted files, so parsing bugs matter. The page runs without network access, except for two optional features, each kept in a page apart: the lookup on VirusTotal (`src/vt.html` and `tools/vt-relay.js`) and Flima AI (`src/ai.html`). It escapes every value read from a capture.

Please report a vulnerability privately through **Security → Report a vulnerability** in this repository. Do not open a public issue, and do not send captures from real networks.

Only the latest version receives fixes while the project is in beta.
