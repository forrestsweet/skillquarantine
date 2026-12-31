# Security Policy

## Supported versions

Security fixes target the latest `0.2.x` release.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting form:

<https://github.com/forrestsweet/skillquarantine/security/advisories/new>

Please include:

- the affected version and commit;
- a minimal reproducer;
- the expected security property and the observed bypass;
- whether the issue involves archive parsing, path handling, approval gates,
  hashing, installation, lock handling, or verification.

Do not include live credentials, private keys, or third-party malware in a
report. Use inert payloads and reserved domains such as `.invalid`.

Please do not open a public issue for an unpatched bypass. Maintainers will
coordinate disclosure in the private advisory.

## Security model

`skillquarantine examine` never executes files from the skill being inspected. It does
run local `git ls-remote` for GitHub sources and downloads a codeload archive.
Static findings are review signals, not a safety certification. See the threat
model and limitations in `README.md`.
