import { analyzeFiles, classifyFile } from "./analyzer.mjs";
import { IntegrityError } from "./errors.mjs";
import {
  SCHEMA_VERSION,
  canonicalJson,
  sha256Buffer,
  sha256Text
} from "./util.mjs";
import { validateFileCollection } from "./source.mjs";

export const TOOL_VERSION = "0.3.0";
export const RULES_VERSION = 1;

export function contentDigestForFiles(files) {
  const normalized = validateFileCollection(files);
  const canonical = canonicalJson({
    schemaVersion: SCHEMA_VERSION,
    files: normalized
      .map((entry) => ({
        path: entry.path,
        size: entry.bytes.length,
        sha256: sha256Buffer(entry.bytes)
      }))
      .sort((left, right) => (left.path < right.path ? -1 : left.path > right.path ? 1 : 0))
  });
  return sha256Text(canonical);
}

export function manifestIdForDigest(contentDigest) {
  if (!/^[0-9a-f]{64}$/.test(contentDigest)) {
    throw new IntegrityError("Invalid content digest");
  }
  return `sq1_${contentDigest.slice(0, 32)}`;
}

export function manifestIdForFiles(files) {
  return manifestIdForDigest(contentDigestForFiles(files));
}

export function buildManifest(source, rawFiles) {
  const files = validateFileCollection(rawFiles).map((entry) => {
    const sha256 = sha256Buffer(entry.bytes);
    const classified = classifyFile(entry.path, entry.bytes);
    return {
      ...entry,
      sha256,
      kind: classified.kind,
      language: classified.language,
      executable: classified.executable
    };
  });
  const analysis = analyzeFiles(files);
  const contentDigest = contentDigestForFiles(files);
  const id = manifestIdForDigest(contentDigest);

  return {
    schemaVersion: SCHEMA_VERSION,
    id,
    contentDigest,
    createdAt: new Date().toISOString(),
    tool: {
      name: "skillquarantine",
      version: TOOL_VERSION,
      rulesVersion: RULES_VERSION
    },
    source,
    skill: analysis.skill,
    files: files.map((entry) => ({
      path: entry.path,
      size: entry.bytes.length,
      sha256: entry.sha256,
      kind: entry.kind,
      language: entry.language,
      executable: entry.executable
    })),
    capabilities: analysis.capabilities,
    findings: analysis.findings,
    summary: analysis.summary
  };
}
