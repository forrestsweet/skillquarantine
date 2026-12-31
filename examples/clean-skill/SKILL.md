---
name: release-checklist
description: Turn a draft software release into a concise, evidence-backed checklist.
---

# Release Checklist

Use this skill before publishing a release. Keep the output short enough to scan
during a release review, and distinguish verified evidence from assumptions.

1. State the proposed version and target channel.
2. Link the changelog entry and confirm that user-visible changes are included.
3. Record the exact commit being released.
4. List the checks that actually ran, with their results.
5. Mark every untested platform or upgrade path as unverified.
6. Confirm that installation and rollback instructions are present.
7. Ask a maintainer to confirm the final checklist before publication.

Use the fields in `references/checklist.md` when a structured draft is useful.
This skill requests decisions from a human and performs no publication action.
