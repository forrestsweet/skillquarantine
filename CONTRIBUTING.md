# Contributing

SkillQuarantine is intentionally small: Node.js 20+, no runtime dependencies, and no
telemetry.

## Development

```sh
npm test
npm run check
npm run smoke
npm pack --dry-run
```

Tests use the built-in `node:test` runner. Add a focused test for every parser,
approval-gate, installation, diff, or verification change.

## Fixtures

Never commit a working credential stealer, live command-and-control address,
real private key, or executable malware. Intentional risky examples must:

1. be clearly labeled as inert test fixtures;
2. use reserved domains such as `.example` or `.invalid`;
3. avoid real side effects if a file is opened or accidentally run;
4. keep tests narrowly targeted at the rule being exercised.

## Pull requests

Describe the security property affected, the failure mode without the change,
and the exact checks you ran. Keep unrelated refactors out of the patch.

If Codex, OpenAI, or another AI tool materially assisted with a contribution,
disclose it in the pull request using a line such as:

```text
Assisted-by: Codex (OpenAI)
```
