# Security policy

PacketTriage parses untrusted files, so parsing bugs matter. The page runs without network access, except for the optional lookup on VirusTotal, kept in a page apart (`src/vt.html` and `tools/vt-relay.js`), and escapes every value read from a capture.

Please report a vulnerability privately through **Security → Report a vulnerability** in this repository. Do not open a public issue, and do not send captures from real networks.

Only the latest version receives fixes while the project is in beta.
