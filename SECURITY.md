# Security policy

This project is a honeypot: it is meant to be attacked. A bug that lets a visitor do more than get
text back is a real vulnerability. Examples: anything that executes visitor input, reads or writes
the real filesystem outside `/logs`, makes an outbound connection, or crashes or exhausts the
process.

Please report such bugs privately with GitHub's **Report a vulnerability** button (on this
repository's Security tab), not in a public issue. Include the request or script that triggers it.

Things that are **not** vulnerabilities:

* Ways to tell the honeypot apart from a real ARTEX console (see "Known limitations" in README.md).
  Issues and pull requests that make it more convincing are welcome.
* The default password, and the "leaked" JWT secret in the fake shell. Both are deliberate.
