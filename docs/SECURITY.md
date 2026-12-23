# Security policy

Heimdall has not been independently audited. Do not rely on it as
the only control protecting an agent.

## Reporting

Report vulnerabilities [privately on GitHub](https://github.com/BrunoAwdd/heimdall/security/advisories/new)
rather than in a public issue. Include the version (`heim --version`), the document and `.sig` involved,
and the state Heimdall reported versus the state you expected.

## Invariant

Only the state `TRUSTED` may grant instructional authority. Any failure to read,
parse or verify must yield a non-trusted state (fail closed). A report showing a
path to `TRUSTED` that bypasses signature, digest, revocation, expiry or scope
checks is a security bug. The same holds for signatures in other formats
(`FORMATS.md`), where the signer must also be a configured publisher.

## Out of scope (documented limits)

See `THREAT-MODEL.md`: same-user access to the private key or trust store,
advisory-mode obedience, prompt injection inside signed documents, TOCTOU
between verification and use.
