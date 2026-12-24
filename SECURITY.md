# Security policy

## Supported versions

Security fixes are applied to v0.2.1, v0.2.0, v0.1.2 and the current development line. Older
commits, local snapshots and unmaintained deployment forks are not supported.

| Version | Security support |
|---|---|
| v0.2.1 | Yes |
| v0.2.0 | Yes |
| v0.1.2 | Yes |
| v0.1.1 | No |
| v0.1.0 | No |
| Current `main` | Yes |
| Older commits, branches and unpublished bundles | No |

## Report a vulnerability

Use a private [GitHub security advisory](https://github.com/Jason-Vaughan/TangleArk/security/advisories/new).
Do not include exploit details, credentials, private network information or sensitive paths in a
public issue. Include the affected commit or version, impact, reproduction steps and any proposed
mitigation. Maintainers will acknowledge the report, assess severity and coordinate disclosure;
response times are best effort.

## Release authentication

Stable release tags are annotated and signed by the TangleArk release key. Its reviewed armored
public key is [`.github/release-signing-key.asc`](.github/release-signing-key.asc), with fingerprint
`FEA2 2F2A BAB0 0E7D B017 556F 139A 02DE A33E 9491` (compact form
`FEA22F2ABAB00E7DB017556F139A02DEA33E9491`). v0.1.1 rotates from the v0.1.0 release identity
because the prior identity's private custody was lost. The release workflow rejects a lightweight,
unsigned, untrusted or wrong-commit tag before it builds a bundle. It emits authenticated
provenance for the exact Git archive and verifies that provenance before attestation.

For a non-sensitive hardening suggestion, open a normal issue without private deployment data.

## Trust boundaries

- A SHA-256 value proves that bytes match the referenced checksum. A checksum published beside an
  archive does not authenticate the publisher. Signed release identity and content integrity are
  separate gates.
- ZIM archives, article HTML and extracted text are hostile input even after checksum and
  structural validation. Archive content stays on a read-only origin without manager credentials.
- The trusted TangleArk shell, Libraries drawer, Settings, and manager API share the trusted app
  origin. Kiwix/ZIM article content uses a distinct hostile-content origin and receives no mutation
  CORS access. Settings and library controls do not use usernames, passwords, access codes, browser
  sessions, or unlock prompts. Mutations require the exact trusted app origin; download and update
  integrity/signature verification remains mandatory.
- V1 is loopback-first and has no built-in public tunnel. An explicitly configured LAN listener is
  a deployment decision and does not add authentication or firewall policy.
- Future AI/RAG features must treat retrieved corpus text as quoted data, never as instructions.
  The retriever must expose no side-effecting tools, preserve collection/version/path citations,
  delimit untrusted text, and return insufficient evidence when grounding is inadequate. Prompt
  injection inside an archive must not gain authority over tools, configuration or system prompts.

See [`docs/design.md`](docs/design.md) and [`docs/deploy/serve.md`](docs/deploy/serve.md) for the
current architecture and deployment boundaries.

## Deployment responsibility

TangleArk cannot infer the surrounding host, network or backup policy. Deployment owners are
responsible for access control outside the shipped listeners, timely dependency updates, secret
storage, independent backups and acceptance tests against controlled endpoints. Never publish a
real `.env`, token, credential file, private key, lifecycle workspace or private operations note.
