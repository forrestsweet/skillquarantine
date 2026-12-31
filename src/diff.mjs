import { severityRank } from "./util.mjs";

function fileMap(manifest) {
  return new Map(manifest.files.map((entry) => [entry.path, entry]));
}

function findingKey(item) {
  return `${item.ruleId}:${item.file}`;
}

export function diffManifests(before, after) {
  const oldFiles = fileMap(before);
  const newFiles = fileMap(after);
  const added = [];
  const removed = [];
  const changed = [];
  const unchanged = [];

  for (const [filePath, entry] of newFiles) {
    const previous = oldFiles.get(filePath);
    if (!previous) {
      added.push(entry);
    } else if (
      previous.sha256 !== entry.sha256 ||
      previous.size !== entry.size ||
      previous.kind !== entry.kind ||
      previous.executable !== entry.executable
    ) {
      changed.push({
        path: filePath,
        before: previous,
        after: entry
      });
    } else {
      unchanged.push(filePath);
    }
  }
  for (const [filePath, entry] of oldFiles) {
    if (!newFiles.has(filePath)) {
      removed.push(entry);
    }
  }

  const oldCapabilities = new Set(before.capabilities);
  const newCapabilities = new Set(after.capabilities);
  const addedCapabilities = [...newCapabilities]
    .filter((item) => !oldCapabilities.has(item))
    .sort();
  const removedCapabilities = [...oldCapabilities]
    .filter((item) => !newCapabilities.has(item))
    .sort();

  const oldHigh = new Set(
    before.findings
      .filter((item) => severityRank(item.severity) >= severityRank("high"))
      .map(findingKey)
  );
  const newHighFindings = after.findings.filter(
    (item) =>
      severityRank(item.severity) >= severityRank("high") &&
      !oldHigh.has(findingKey(item))
  );

  const addsActiveContent =
    added.some((entry) => entry.executable) ||
    changed.some((entry) => !entry.before.executable && entry.after.executable);

  const riskIncreased =
    severityRank(after.summary.riskLevel) > severityRank(before.summary.riskLevel);
  const requiresReview =
    addsActiveContent || newHighFindings.length > 0 || riskIncreased;

  return {
    before: { id: before.id, riskLevel: before.summary.riskLevel },
    after: { id: after.id, riskLevel: after.summary.riskLevel },
    added: added.sort((left, right) => left.path.localeCompare(right.path)),
    removed: removed.sort((left, right) => left.path.localeCompare(right.path)),
    changed: changed.sort((left, right) => left.path.localeCompare(right.path)),
    unchanged,
    capabilities: {
      added: addedCapabilities,
      removed: removedCapabilities
    },
    newHighRiskFindings: newHighFindings,
    addsActiveContent,
    riskIncreased,
    requiresReview
  };
}
