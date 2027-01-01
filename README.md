# SkillQuarantine

[![CI](https://github.com/forrestsweet/skillquarantine/actions/workflows/ci.yml/badge.svg)](https://github.com/forrestsweet/skillquarantine/actions/workflows/ci.yml)

Treat third-party Agent Skills like untrusted executable packages.

SkillQuarantine quarantines a skill, hashes every file, reports static risk signals,
and installs only the exact file tree a reviewer approved. By default, active
files stay out. After installation, it re-hashes the installed folder and
reports modified, missing, or added files.

Zero runtime dependencies. Node.js 20+. No telemetry. Inspection never executes
skill files.

> Static analysis is not a safety certificate. SkillQuarantine reports evidence and
> uncertainty; a determined attacker can evade every static rule. Read the
> [threat model and limitations](#threat-model-and-limitations).

## Naming history

Version `0.2.0` renames the project from SkillGate to SkillQuarantine before
external adoption. An earlier, unrelated security tool and an academic paper
already use the SkillGate name, which would make search results and approvals
ambiguous. The `v0.1.0` tag and the `v0.1.1` release remain available as
historical records; `v0.1.0` was published as a tag only. Version `0.2.0` also
uses new `sq1_` manifest IDs, a new `SKILLQUARANTINE_HOME`, and
`.skillquarantine-lock.json`; locks and quarantine manifests from `0.1.x` are
not compatible.

## Why

Agent Skills combine natural-language instructions with files that an agent may
read or run. A repository can be mutable, a release can add a lifecycle hook,
or a seemingly harmless update can add a shell script. Reviewing a branch once
does not prove that the bytes installed later are the same bytes.

SkillQuarantine adds a small review boundary:

1. **Resolve** a GitHub branch or tag to an immutable commit.
2. **Quarantine** the content and reject symlinks, path traversal, duplicate
   paths, oversized archives, and unsupported tar entry types.
3. **Hash** every file and compute a portable manifest ID.
4. **Analyze** static capability and prompt-risk signals without executing code.
5. **Diff** an update against a previously quarantined manifest.
6. **Approve** the exact manifest ID before installation.
7. **Install** inert files only unless executable content is explicitly allowed.
8. **Verify** installed bytes against the lock record on later runs.

## Quick start

SkillQuarantine is not published to npm, but npm can run a reviewed Git
commit directly. This first command needs Node.js 20+ and Git, and does not
install SkillQuarantine globally:

```sh
npx --yes github:forrestsweet/skillquarantine#c38a723ffac46d4e502b76c64730eef079fb05e1 examine forrestsweet/skillquarantine@v0.3.0 --path examples/clean-skill --fail-on high
```

The second `@v0.3.0` identifies the skill source being inspected;
SkillQuarantine resolves it to the immutable commit shown in the report.
Replace the commit after `#` with the reviewed SkillQuarantine release
commit when upgrading the tool itself.

To run from a local checkout instead:

```sh
git clone https://github.com/forrestsweet/skillquarantine.git
cd skillquarantine
chmod +x bin/skillquarantine.mjs
```

Use a temporary quarantine for this walkthrough:

```sh
export SKILLQUARANTINE_HOME="$PWD/.skillquarantine-demo"

node bin/skillquarantine.mjs examine examples/clean-skill
```

The command prints a manifest ID such as `sq1_...`. The ID is derived from the
canonical file tree, not from a branch name, timestamp, or local absolute path.
Approve that exact value:

```sh
ID=sq1_REPLACE_WITH_PRINTED_ID
node bin/skillquarantine.mjs install "$ID" \
  --dest .demo-skills \
  --approve "$ID"

node bin/skillquarantine.mjs verify --dest .demo-skills
```

The clean example installs without code or risk flags. Now inspect the bundled
unsafe fixture:

```sh
node bin/skillquarantine.mjs examine examples/risky-skill
```

Its manifest has critical and high findings plus executable and lifecycle
files. Installation is refused unless both the exact risk and code gates are
explicitly opened:

```sh
# Expected to fail: neither gate is satisfied.
node bin/skillquarantine.mjs install sq1_REPLACE_WITH_RISKY_ID \
  --dest .demo-skills \
  --approve sq1_REPLACE_WITH_RISKY_ID

# What an explicit override looks like:
# --allow-code accepts executable/binary/lifecycle content.
# --accept-risk <id> accepts high/critical static findings.
```

Never run files in `examples/risky-skill`. The fixture uses `.invalid` targets
and exists only to exercise deterministic review signals.

## GitHub Actions

Use the read-only inspection Action to gate a third-party skill at a pinned
GitHub commit. It never executes skill files and does not install them:

```yaml
- uses: forrestsweet/skillquarantine@v0.3.0
  with:
    source: vendor/example-skill@<commit>
    path: skills/example
    fail-on: high
```

`source` accepts `owner/repo`, `owner/repo@ref`, or a workspace-relative local
directory. For a GitHub source, `ref` can supply a branch, tag, or commit
instead of `@ref`, and `path` selects a subdirectory inside that repository.
Local sources must stay inside `GITHUB_WORKSPACE`.

The Action resolves GitHub refs through `git ls-remote` and downloads the
immutable commit archive from codeload, using the same size limits and
inspection rules as the CLI. It stores the manifest and quarantined bytes under
`RUNNER_TEMP`, writes a safe static summary, and exposes `manifest-id`,
`risk-level`, `finding-count`, `requires-code-consent`, `requires-risk-approval`,
`recommendation`, `failed`, `exit-code`, and `manifest-json` as step outputs.
The default `fail-on: high` exits 2 when a high or critical signal is present;
set `fail-on: none` for report-only use. Pin the Action to a reviewed release or
full commit SHA according to your workflow policy.

Static findings still support human review rather than certify safety. The
Action does not install, approve, or execute a skill; use the CLI gates after
review when installation is appropriate.

## Commands

### Examine

```sh
skillquarantine examine <local-dir | owner/repo[@ref]> \
  [--ref <ref>] [--path <skill-subdir>] \
  [--fail-on info|low|medium|high|critical] [--json]
```

Examples:

```sh
skillquarantine examine ./my-untrusted-skill
skillquarantine examine forrestsweet/skillquarantine@v0.2.0 \
  --path examples/clean-skill --fail-on high --json
```

For GitHub input, SkillQuarantine first resolves the requested ref to a commit with
`git ls-remote`, then downloads that commit's archive from codeload. Private
repositories are not supported.

Limits per skill:

| Resource | Limit |
| --- | ---: |
| Files | 2,000 |
| Single file | 2 MiB |
| Total uncompressed skill | 25 MiB |
| Compressed GitHub archive | 25 MiB |
| Expanded tar stream | 80 MiB |

### Inspect and diff

```sh
skillquarantine show <manifest-id> [--json]
skillquarantine diff <old-id> <new-id> [--json] [--fail-on-risk]
```

`diff --fail-on-risk` exits with code 2 when an update adds active content, adds
a high/critical finding, or raises the manifest risk level. Use it in a review
workflow before approving an update.

### Install, verify, and remove

```sh
skillquarantine install <id> --dest <skills-dir> --approve <id> \
  [--allow-code] [--accept-risk <id>] [--name <folder-name>] [--json]

skillquarantine verify --dest <skills-dir> [--name <folder-name>] [--json]

skillquarantine uninstall <folder-name> --dest <skills-dir> \
  --approve <id> [--json]
```

Safety gates:

- `--approve <exact-id>` is always required.
- Scripts, source code, binaries, active markup, archives, and package lifecycle
  hooks require `--allow-code`.
- High or critical static findings require `--accept-risk <exact-id>`.
- SkillQuarantine refuses to overwrite an unmanaged folder.
- An existing managed folder must pass verification before an update replaces it.
- Installation strips execute permission from installed files.
- File writes are staged inside the destination and atomically renamed.

`verify` compares installed paths, sizes, SHA-256 values, and execute bits with
`.skillquarantine-lock.json`. It reports missing, modified, added, mode-changed, and
symlinked content. Exit code 2 means verification failed.

## Manifest ID and lock

For each file, SkillQuarantine computes SHA-256 over its exact bytes. The content
digest is SHA-256 over canonical JSON containing:

```text
path, byte length, and SHA-256 for every file in sorted order
```

The manifest ID is `sq1_` plus the first 128 bits of that digest. Source labels,
timestamps, findings, and the rules version do not change the ID. Re-running
`examine` against the same bytes therefore produces the same approval target.

The destination's `.skillquarantine-lock.json` records the approved manifest ID,
source revision, file digests, and consent flags. Treat the lock as an integrity
baseline: if an attacker can rewrite both installed files and the lock before
`verify`, they can replace the baseline. Commit or otherwise protect the lock
where that matters.

## Threat model and limitations

### SkillQuarantine is designed to catch

- a branch or tag changing between review and download;
- symlinks, path traversal, archive bombs, duplicate/case-colliding paths, and
  unsupported tar entries;
- hidden Unicode, instruction override, concealment, and HTML-comment payloads;
- remote scripts piped to interpreters, dynamic execution primitives, encoded
  execution, credential access, destructive commands, and persistence;
- network capability, active SVG/HTML, package lifecycle hooks, and embedded
  binary or archive payloads;
- accidental installation of active content;
- unapproved updates and post-install file changes when the lock is intact.

### SkillQuarantine does not claim

- that a skill with zero findings is safe;
- to sandbox the Agent that later reads an approved skill;
- to detect every obfuscation, logic bug, dependency attack, or natural-language
  manipulation;
- to review remote content downloaded later by an allowed script;
- to provide code signing, a public transparency log, or operating-system
  isolation;
- to support private GitHub repositories or mutable local files under concurrent
  adversarial writes.

Inspect findings in context, read every executable file, and prefer skills whose
behavior matches a narrow purpose. For high-assurance use, review and run skills
inside a separate operating-system sandbox or disposable environment.

## Privacy

- Quarantined manifests omit local absolute paths; local sources store only
  `{ "type": "local" }`.
- GitHub manifests record the repository, requested ref, resolved ref, commit,
  and optional subdirectory.
- No telemetry, analytics, accounts, or remote SkillQuarantine service are used.
- The default quarantine is `~/.skillquarantine`; override it with `SKILLQUARANTINE_HOME`.

## Development

```sh
npm test
npm run check
npm run smoke
npm pack --dry-run
```

The project has no runtime dependencies. Tests cover safe tar parsing, archive
limits, analyzer signals, manifest determinism, exact approval gates, install
rollback, update diffs, tamper detection, and CLI exit codes.

## AI assistance disclosure

SkillQuarantine is being created from scratch with **Codex (OpenAI)** assistance. AI
participation is disclosed here and in public collaboration where it materially
helped produce the work. The project does not impersonate a human maintainer,
hide automation, buy or exchange engagement, or claim that static analysis
proves safety.

## License

[MIT](LICENSE)
