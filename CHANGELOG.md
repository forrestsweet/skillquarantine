# Changelog

All notable changes are documented here. Releases and commits retain the
project's Codex (OpenAI) assistance disclosure.

## 0.2.0 - 2027-01-01

- Rename the repository, package, CLI, skill, error types, environment
  variables, temporary paths, and lock file from SkillGate to SkillQuarantine.
- Use the `sq1_` manifest ID prefix so manifests cannot be confused with the
  earlier unrelated SkillGate project.
- Preserve the `v0.1.0` tag and the `v0.1.1` release as historical records.
  `v0.1.0` was a tag without a GitHub Release. Version `0.2.0` intentionally
  has no `0.1.x` quarantine or lock compatibility.

## 0.1.1 - 2027-01-01

- Resolve annotated GitHub tags to their peeled commit before building a
  manifest.
- Publish checkpointing, exact manifest approval, static analysis, install
  verification, and rollback tests.

## 0.1.0 - 2027-01-01

- Initial public release.
