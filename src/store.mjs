import { homedir } from "node:os";
import path from "node:path";
import { lstat, mkdir, readdir } from "node:fs/promises";

import { IntegrityError } from "./errors.mjs";
import {
  LIMITS,
  SCHEMA_VERSION,
  atomicWriteFile,
  canonicalJson,
  pathExists,
  readJsonFile,
  readRegularFileNoFollow,
  safeRelativePath,
  sha256Buffer,
  sha256Text
} from "./util.mjs";
import { manifestIdForDigest } from "./manifest.mjs";

export function skillquarantineHome(env = process.env) {
  if (env.SKILLQUARANTINE_HOME) {
    return path.resolve(env.SKILLQUARANTINE_HOME);
  }
  return path.join(homedir(), ".skillquarantine");
}

export function manifestDirectory(id, env = process.env) {
  if (!/^sq1_[0-9a-f]{32}$/.test(id)) {
    throw new IntegrityError("Manifest ID must look like sq1_ followed by 32 lowercase hex digits");
  }
  return path.join(skillquarantineHome(env), "manifests", id);
}

function manifestPath(id, env) {
  return path.join(manifestDirectory(id, env), "manifest.json");
}

function contentPath(id, env) {
  return path.join(manifestDirectory(id, env), "content");
}

export async function storeManifest(manifest, files, env = process.env) {
  const directory = manifestDirectory(manifest.id, env);
  const content = contentPath(manifest.id, env);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await mkdir(content, { recursive: true, mode: 0o700 });

  for (const entry of files) {
    const relative = safeRelativePath(entry.path, "manifest file path");
    const target = path.join(content, ...relative.split("/"));
    await atomicWriteFile(target, entry.bytes, 0o600);
  }
  await atomicWriteFile(
    manifestPath(manifest.id, env),
    `${JSON.stringify(manifest, null, 2)}\n`,
    0o600
  );
  return directory;
}

export async function loadManifest(id, env = process.env) {
  const filePath = manifestPath(id, env);
  if (!(await pathExists(filePath))) {
    throw new IntegrityError(`Unknown quarantined manifest: ${id}`);
  }
  const manifest = await readJsonFile(filePath);
  if (manifest.schemaVersion !== SCHEMA_VERSION || manifest.id !== id) {
    throw new IntegrityError(`Manifest metadata is inconsistent: ${id}`);
  }
  if (
    !Array.isArray(manifest.files) ||
    manifest.files.length === 0 ||
    manifest.files.length > LIMITS.maxFiles
  ) {
    throw new IntegrityError(`Manifest has no file records: ${id}`);
  }
  const seen = new Set();
  let total = 0;
  for (const entry of manifest.files) {
    if (typeof entry?.path !== "string") {
      throw new IntegrityError(`Manifest contains an invalid file path: ${id}`);
    }
    const safePath = safeRelativePath(entry.path, "manifest file path");
    if (safePath !== entry.path) {
      throw new IntegrityError(`Manifest contains a non-canonical path: ${id}`);
    }
    const key = safePath.normalize("NFC").toLowerCase();
    if (seen.has(key)) {
      throw new IntegrityError(`Manifest contains duplicate paths: ${id}`);
    }
    seen.add(key);
    if (
      !Number.isSafeInteger(entry.size) ||
      entry.size < 0 ||
      entry.size > LIMITS.maxFileBytes
    ) {
      throw new IntegrityError(`Manifest contains an invalid file size: ${id}`);
    }
    if (!/^[0-9a-f]{64}$/.test(entry.sha256)) {
      throw new IntegrityError(`Manifest contains an invalid file digest: ${id}`);
    }
    if (
      typeof entry.kind !== "string" ||
      !(typeof entry.language === "string" || entry.language === null) ||
      typeof entry.executable !== "boolean"
    ) {
      throw new IntegrityError(`Manifest contains invalid file metadata: ${id}`);
    }
    total += entry.size;
    if (total > LIMITS.maxTotalBytes) {
      throw new IntegrityError(`Manifest content exceeds the total limit: ${id}`);
    }
  }
  return manifest;
}

export async function loadQuarantine(id, env = process.env) {
  const manifest = await loadManifest(id, env);
  const root = contentPath(id, env);
  let rootInfo;
  try {
    rootInfo = await lstat(root);
  } catch (error) {
    throw new IntegrityError(`Quarantined content is missing for ${id}`, { cause: error });
  }
  if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) {
    throw new IntegrityError(`Quarantined content directory is unsafe: ${id}`);
  }

  const expected = new Set(manifest.files.map((entry) => entry.path));
  const recordsByPath = new Map(manifest.files.map((entry) => [entry.path, entry]));
  const files = [];
  const seen = new Set();

  async function walk(directory, relativeDirectory) {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      const absolute = path.join(directory, entry.name);
      const relative = safeRelativePath(
        relativeDirectory
        ? `${relativeDirectory}/${entry.name}`
        : entry.name,
        "quarantined path"
      );
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) {
        throw new IntegrityError(`Symlink found inside quarantine: ${relative}`);
      }
      if (info.isDirectory()) {
        await walk(absolute, relative);
        continue;
      }
      if (!info.isFile()) {
        throw new IntegrityError(`Special file found inside quarantine: ${relative}`);
      }
      if (!expected.has(relative) || seen.has(relative)) {
        throw new IntegrityError(`Unexpected file inside quarantine: ${relative}`);
      }
      seen.add(relative);
      const record = recordsByPath.get(relative);
      const { bytes } = await readRegularFileNoFollow(
        absolute,
        `quarantined file: ${relative}`,
        record.size
      );
      files.push({ path: relative, bytes });
    }
  }

  await walk(root, "");
  if (seen.size !== expected.size) {
    throw new IntegrityError(`Quarantine is missing one or more files: ${id}`);
  }

  for (const record of manifest.files) {
    const actual = files.find((entry) => entry.path === record.path);
    if (!actual || actual.bytes.length !== record.size) {
      throw new IntegrityError(`Quarantine size mismatch: ${record.path}`);
    }
    const digest = sha256Buffer(actual.bytes);
    if (digest !== record.sha256) {
      throw new IntegrityError(`Quarantine digest mismatch: ${record.path}`);
    }
    actual.mode = 0o644;
  }

  const canonical = canonicalJson({
    schemaVersion: manifest.schemaVersion,
    files: manifest.files
      .map((entry) => ({
        path: entry.path,
        size: entry.size,
        sha256: entry.sha256
      }))
      .sort((left, right) => (left.path < right.path ? -1 : 1))
  });
  const contentDigest = sha256Text(canonical);
  if (
    contentDigest !== manifest.contentDigest ||
    manifestIdForDigest(contentDigest) !== manifest.id
  ) {
    throw new IntegrityError(`Manifest content digest does not match its ID: ${id}`);
  }
  return { manifest, files: files.sort((left, right) => (left.path < right.path ? -1 : 1)) };
}
