# Security policy

## Reporting a vulnerability

Please report vulnerabilities in MCPAudit privately, through the repository
host's private vulnerability reporting (for GitHub: **Security → Report a
vulnerability**). Do not open a public issue or pull request for an
unpatched problem.

Include the affected version or commit, the steps to reproduce (synthetic
inputs only, please), and the impact you observed. We aim to acknowledge
reports within 7 days and to agree on a disclosure date with you.

## Supported versions

MCPAudit has not had a release yet. Security fixes go to the default branch.
After the first release, the latest minor version will receive fixes.

## Scope

In scope: anything that breaks the guarantees in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) Part B. That includes, for
example:

* code execution, file writes outside the requested output, or network access
  caused by scanning a file
* a secret from a scanned file appearing unmasked in any output, log,
  database or AI request
* script or escape-sequence injection in the terminal, reports or dashboard
* bypassing the API's Host, Origin, CSRF or token checks
* a malformed input that crashes or hangs the scanner beyond its documented
  limits
* a scanned repository suppressing its own findings

Out of scope: missed detections and false positives (open a normal issue;
heuristics have documented limits in
[docs/DETECTION_RULES.md](docs/DETECTION_RULES.md)), and findings that need an
attacker who already controls the operator's account.

## Security design summary

* Static analysis only. Scanned commands are never run, and static scans make
  no network calls.
* Layered secret redaction at detection, per document, in serialisers and in
  log handlers. The history database stores redacted data only (mode 0600,
  `secure_delete`).
* The API binds to loopback by default, requires a token for any other bind,
  and uses a Host allow-list, a CSRF header plus Origin check, no CORS and a
  strict CSP.
* Optional AI explanations are off by default. They send rule metadata only
  unless evidence is opted in, and they cannot change findings or severities.
* Supply chain: locked and hash-pinned Python dependencies, exact npm pins
  installed without scripts, pip-audit and npm audit, Semgrep, actions pinned
  by commit SHA, and Dependabot.
