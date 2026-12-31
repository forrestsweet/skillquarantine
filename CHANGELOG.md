# Changelog

All notable changes are documented here. Releases and commits retain the
project's Codex (OpenAI) assistance disclosure.

## 0.3.0 - 2027-01-01

- Add a dependency-free `node20` GitHub Action for read-only inspection of a
  pinned public GitHub source or a workspace-local directory.
- Publish manifest, risk, gate, recommendation, and JSON-path outputs; append a
  controlled static summary and return exit code 2 when `fail-on` is met.
- Document pinned Action usage and keep installation outside the Action.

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
