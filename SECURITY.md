# Security policy

Password Vault is a password manager: a vulnerability here can expose everything a user stores. Please
report security problems **privately**, not in a public issue, pull request or discussion.

## Reporting a vulnerability

Use **GitHub private vulnerability reporting**: on this repository's page on GitHub, open the
**Security** tab and choose **Report a vulnerability**. The report is visible only to you and the
maintainer. There is no e-mail address for reports.

Please include:

- what is affected (the server, the Linux desktop app or daemon, the browser extension, the core
  library, or one of the experimental clients), and the commit or version;
- what an attacker needs (network position, a malicious web page, local access, a malicious server)
  and what they gain;
- steps to reproduce, or a proof of concept. Use synthetic data only: never send real passwords,
  vault files, recovery keys or server databases.

Please give the maintainer reasonable time to fix the problem before you publish details.

## Scope

- **In scope:** the code and the specification in this repository. The parts of the first release are the
  server, the Linux desktop app and the browser extension; reports about the experimental clients (Android,
  iOS, Windows) are welcome too.
- **Design flaws count.** The threat model is [docs/spec/threat-model.md](docs/spec/threat-model.md)
  and the cryptographic design is [docs/spec/crypto.md](docs/spec/crypto.md). A report that the design
  itself is wrong is as valuable as an implementation bug. The limits the project already knows about
  are listed in the README ("Known limits") and in the threat model.
- **Out of scope:** somebody's own deployment (their server, reverse proxy, network or devices), and
  findings that need an already compromised client device, unless the specification claims to
  protect against it.

## Review status

The security review so far consists of two AI-assisted audits, whose confirmed findings were fixed.
No independent human cryptographer has reviewed the design or the code. See the README, section
"Security review".

## Supported versions

Only the latest state of the default branch is maintained. There are no backports.
