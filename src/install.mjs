import { randomBytes } from "node:crypto";
import {
  lstat,
  mkdir,
  readdir,
  rename,
  rm
} from "node:fs/promises";
import path from "node:path";

import { IntegrityError, UsageError } from "./errors.mjs";
import { manifestIdForDigest } from "./manifest.mjs";
import { loadQuarantine } from "./store.mjs";
import {
  LIMITS,
  SCHEMA_VERSION,
  assertSafeSkillName,
  atomicWriteFile,
  canonicalJson,
  pathExists,
  readJsonFile,
  readRegularFileNoFollow,
  safeRelativePath,
  sha256Buffer,
  sha256Text
} from "./util.mjs";

const LOCK_FILE = ".skillquarantine-lock.json";
const MAX_VERIFY_FILES = 10_000;

export function lockFilePath(destination) {
  return path.join(path.resolve(destination), LOCK_FILE);
}

async function ensureRealDirectory(directory) {
  await mkdir(directory, { recursive: true });
  const info = await lstat(directory);
  if (info.isSymbolicLink() || !info.isDirectory()) {
    throw new IntegrityError(`Destination is not a real directory: ${directory}`);
  }
}

function validateLock(lock) {
  if (
    !lock ||
    lock.schemaVersion !== SCHEMA_VERSION ||
    typeof lock.skills !== "object" ||
    Array.isArray(lock.skills)
  ) {
    throw new IntegrityError("Invalid .skillquarantine-lock.json schema");
  }
  for (const [name, record] of Object.entries(lock.skills)) {
    assertSafeSkillName(name);
    if (
      !record ||
      typeof record !== "object" ||
      Array.isArray(record) ||
      typeof record.id !== "string" ||
      typeof record.contentDigest !== "string" ||
      !/^sq1_[0-9a-f]{32}$/.test(record.id) ||
      !/^[0-9a-f]{64}$/.test(record.contentDigest) ||
      !Array.isArray(record.files) ||
      record.files.length === 0 ||
      record.files.length > LIMITS.maxFiles
    ) {
      throw new IntegrityError(`Invalid lock record for skill: ${name}`);
    }
    const seen = new Set();
    let total = 0;
    for (const entry of record.files) {
      if (
        !entry ||
        typeof entry !== "object" ||
        Array.isArray(entry) ||
        typeof entry.path !== "string" ||
        typeof entry.kind !== "string" ||
        entry.kind.length === 0 ||
        typeof entry.executable !== "boolean"
      ) {
        throw new IntegrityError(`Invalid lock record for skill: ${name}`);
      }
      let safePath;
      try {
        safePath = safeRelativePath(entry.path, "lock file path");
      } catch (error) {
        throw new IntegrityError(`Invalid lock file path for skill: ${name}`, {
          cause: error
        });
      }
      if (safePath !== entry.path) {
        throw new IntegrityError(`Invalid non-canonical lock path for skill: ${name}`);
      }
      const collisionKey = safePath.normalize("NFC").toLowerCase();
      if (seen.has(collisionKey)) {
        throw new IntegrityError(`Duplicate lock file path for skill: ${name}`);
      }
      seen.add(collisionKey);
      if (
        !Number.isSafeInteger(entry.size) ||
        entry.size < 0 ||
        entry.size > LIMITS.maxFileBytes ||
        !/^[0-9a-f]{64}$/.test(entry.sha256)
      ) {
        throw new IntegrityError(`Invalid lock file metadata for skill: ${name}`);
      }
      total += entry.size;
      if (total > LIMITS.maxTotalBytes) {
        throw new IntegrityError(`Lock file content exceeds the total limit: ${name}`);
      }
    }
  }
  return lock;
}

export async function loadLock(destination) {
  const filePath = lockFilePath(destination);
  if (!(await pathExists(filePath))) {
    return { schemaVersion: SCHEMA_VERSION, destination: ".", skills: {} };
  }
  const info = await lstat(filePath);
  if (info.isSymbolicLink() || !info.isFile()) {
    throw new IntegrityError("Refusing symbolic link or non-file lock path");
  }
  return validateLock(await readJsonFile(filePath));
}

async function saveLock(destination, lock) {
  const sorted = {};
  for (const name of Object.keys(lock.skills).sort()) {
    sorted[name] = lock.skills[name];
  }
  const value = {
    schemaVersion: SCHEMA_VERSION,
    destination: ".",
    skills: sorted
  };
  await atomicWriteFile(
    lockFilePath(destination),
    `${JSON.stringify(value, null, 2)}\n`,
    0o644
  );
}

async function copySkillToStaging(staging, files) {
  await mkdir(staging, { recursive: true, mode: 0o755 });
  for (const entry of files) {
    const relative = safeRelativePath(entry.path, "install path");
    const target = path.join(staging, ...relative.split("/"));
    await atomicWriteFile(target, entry.bytes, 0o644);
  }
}

async function moveManagedDirectoryToTrash(destination, target) {
  const trash = path.join(
    destination,
    `.skillquarantine-remove-${randomBytes(8).toString("hex")}`
  );
  await rename(target, trash);
  return trash;
}

export async function installSkill(options, env = process.env) {
  const approve = options.approve;
  if (approve !== options.id) {
    throw new UsageError(
      `Installation requires --approve ${options.id || "<manifest-id>"}`
    );
  }

  const destination = path.resolve(options.dest);
  const { manifest, files } = await loadQuarantine(options.id, env);
  const skillName = assertSafeSkillName(
    options.name || manifest.skill?.name || ""
  );

  if (manifest.summary.requiresCodeConsent && !options.allowCode) {
    throw new IntegrityError(
      `Manifest ${manifest.id} contains active or executable content. Review it, then rerun with --allow-code`
    );
  }
  if (
    manifest.summary.requiresRiskApproval &&
    options.acceptRisk !== manifest.id
  ) {
    throw new IntegrityError(
      `Manifest ${manifest.id} has high-risk static signals. Review the findings, then rerun with --accept-risk ${manifest.id}`
    );
  }

  await ensureRealDirectory(destination);
  const lock = await loadLock(destination);
  const target = path.join(destination, skillName);
  const hadExistingTarget = await pathExists(target);
  const previousRecord = lock.skills[skillName] || null;

  if (hadExistingTarget) {
    const targetInfo = await lstat(target);
    if (targetInfo.isSymbolicLink() || !targetInfo.isDirectory()) {
      throw new IntegrityError(
        `Refusing to replace non-directory or symlink: ${skillName}`
      );
    }
    if (!previousRecord) {
      throw new IntegrityError(
        `Refusing to overwrite unmanaged directory: ${target}`
      );
    }
    const current = await inspectInstalledSkill(destination, skillName, previousRecord);
    if (!current.ok) {
      throw new IntegrityError(
        `Existing managed skill ${skillName} fails its recorded integrity check; inspect it before replacing`
      );
    }
  } else if (previousRecord) {
    throw new IntegrityError(
      `Lock records ${skillName}, but its directory is missing`
    );
  }

  const random = randomBytes(8).toString("hex");
  const staging = path.join(destination, `.skillquarantine-stage-${random}`);
  const backup = path.join(destination, `.skillquarantine-backup-${random}`);
  let movedExisting = false;
  let installedNew = false;
  try {
    await copySkillToStaging(staging, files);
    if (hadExistingTarget) {
      await rename(target, backup);
      movedExisting = true;
    }
    await rename(staging, target);
    installedNew = true;
    lock.skills[skillName] = {
      id: manifest.id,
      contentDigest: manifest.contentDigest,
      source: manifest.source,
      skill: manifest.skill,
      installedAt: new Date().toISOString(),
      allowCode: Boolean(options.allowCode),
      acceptedRisk: Boolean(options.acceptRisk === manifest.id),
      files: manifest.files.map((entry) => ({
        path: entry.path,
        size: entry.size,
        sha256: entry.sha256,
        kind: entry.kind,
        executable: entry.executable
      }))
    };
    await saveLock(destination, lock);
  } catch (error) {
    await rm(staging, { recursive: true, force: true }).catch(() => {});
    if (installedNew) {
      await rm(target, { recursive: true, force: true }).catch(() => {});
    }
    if (movedExisting && (await pathExists(backup))) {
      await rename(backup, target).catch(() => {});
    }
    throw error;
  }
  if (movedExisting) {
    // The new directory and lock are already committed. A cleanup failure must
    // not roll back only one side and leave the other pointing at stale data.
    await rm(backup, { recursive: true, force: true }).catch(() => {});
  }
  return {
    name: skillName,
    destination,
    target,
    manifest,
    allowCode: Boolean(options.allowCode),
    acceptedRisk: Boolean(options.acceptRisk === manifest.id)
  };
}

export async function inspectInstalledSkill(destination, skillName, record) {
  assertSafeSkillName(skillName);
  const target = path.join(path.resolve(destination), skillName);
  const issues = [];
  const actual = new Map();

  let rootInfo;
  try {
    rootInfo = await lstat(target);
  } catch {
    return {
      name: skillName,
      ok: false,
      issues: [{ code: "missing-skill", path: ".", detail: "Installed directory is missing" }]
    };
  }
  if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) {
    return {
      name: skillName,
      ok: false,
      issues: [
        {
          code: "unsafe-root",
          path: ".",
          detail: "Installed skill root is a symlink or not a directory"
        }
      ]
    };
  }

  let visited = 0;
  async function walk(directory, relativeDirectory) {
    const entries = await readdir(directory, { withFileTypes: true });
    for (const entry of entries) {
      visited += 1;
      if (visited > MAX_VERIFY_FILES) {
        issues.push({
          code: "too-many-files",
          path: relativeDirectory || ".",
          detail: "Installed tree exceeds the verification file limit"
        });
        return;
      }
      const absolute = path.join(directory, entry.name);
      const relative = relativeDirectory
        ? `${relativeDirectory}/${entry.name}`
        : entry.name;
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) {
        issues.push({
          code: "symlink",
          path: relative,
          detail: "Installed tree contains a symbolic link"
        });
        continue;
      }
      if (info.isDirectory()) {
        await walk(absolute, relative);
        continue;
      }
      if (!info.isFile()) {
        issues.push({
          code: "special-file",
          path: relative,
          detail: "Installed tree contains a special file"
        });
        continue;
      }
      actual.set(relative, { size: info.size, executable: Boolean(info.mode & 0o111) });
    }
  }

  await walk(target, "");

  const expected = new Map(record.files.map((entry) => [entry.path, entry]));
  for (const [filePath, file] of actual) {
    const expectedFile = expected.get(filePath);
    if (!expectedFile) {
      issues.push({
        code: "added",
        path: filePath,
        detail: `Unexpected file was added (${file.size} bytes)`
      });
      continue;
    }
    if (file.size !== expectedFile.size) {
      issues.push({
        code: "modified",
        path: filePath,
        detail: `Size changed from ${expectedFile.size} to ${file.size} bytes`
      });
      continue;
    }
    if (file.executable) {
      issues.push({
        code: "mode-changed",
        path: filePath,
        detail: "Expected an inert data file without execute permission"
      });
    }
    let bytes;
    try {
      ({ bytes } = await readRegularFileNoFollow(
        path.join(target, ...filePath.split("/")),
        `installed file: ${filePath}`,
        expectedFile.size
      ));
    } catch (error) {
      issues.push({
        code: "modified",
        path: filePath,
        detail:
          error instanceof IntegrityError
            ? error.message
            : "File could not be read safely during verification"
      });
      continue;
    }
    if (bytes.length !== expectedFile.size) {
      issues.push({
        code: "modified",
        path: filePath,
        detail: "File size changed during verification"
      });
      continue;
    }
    const digest = sha256Buffer(bytes);
    if (digest !== expectedFile.sha256) {
      issues.push({
        code: "modified",
        path: filePath,
        detail: "SHA-256 does not match the approved lock record"
      });
    }
  }
  for (const [filePath] of expected) {
    if (!actual.has(filePath)) {
      issues.push({
        code: "missing",
        path: filePath,
        detail: "Approved file is missing"
      });
    }
  }

  const canonical = canonicalJson({
    schemaVersion: SCHEMA_VERSION,
    files: record.files
      .map((entry) => ({
        path: entry.path,
        size: entry.size,
        sha256: entry.sha256
      }))
      .sort((left, right) => (left.path < right.path ? -1 : 1))
  });
  const computedDigest = sha256Text(canonical);
  const computedId = manifestIdForDigest(computedDigest);
  if (
    record.contentDigest !== computedDigest ||
    record.id !== computedId
  ) {
    issues.push({
      code: "invalid-lock-digest",
      path: ".",
      detail: "Lock record ID does not match its recorded file manifest"
    });
  }

  return {
    name: skillName,
    id: record.id,
    ok: issues.length === 0,
    issues
  };
}

export async function verifyInstalledSkills(destination, options = {}) {
  const resolvedDestination = path.resolve(destination);
  const lock = await loadLock(resolvedDestination);
  const names = options.name
    ? [assertSafeSkillName(options.name)]
    : Object.keys(lock.skills).sort();
  const results = [];
  for (const name of names) {
    const record = lock.skills[name];
    if (!record) {
      results.push({
        name,
        ok: false,
        issues: [{ code: "not-managed", path: ".", detail: "No matching lock record" }]
      });
      continue;
    }
    results.push(await inspectInstalledSkill(resolvedDestination, name, record));
  }
  return {
    destination: resolvedDestination,
    ok: results.length > 0 && results.every((result) => result.ok),
    results
  };
}

export async function uninstallSkill(options) {
  const destination = path.resolve(options.dest);
  const skillName = assertSafeSkillName(options.name);
  const lock = await loadLock(destination);
  const record = lock.skills[skillName];
  if (!record) {
    throw new IntegrityError(`Skill is not managed in this destination: ${skillName}`);
  }
  if (options.approve !== record.id) {
    throw new UsageError(
      `Removal requires --approve ${record.id}`
    );
  }
  const current = await inspectInstalledSkill(destination, skillName, record);
  if (!current.ok) {
    throw new IntegrityError(
      `Refusing to remove tampered skill ${skillName}; run verify and inspect the issues`
    );
  }
  const target = path.join(destination, skillName);
  const trash = await moveManagedDirectoryToTrash(destination, target);
  try {
    delete lock.skills[skillName];
    await saveLock(destination, lock);
  } catch (error) {
    try {
      await rename(trash, target);
    } catch (rollbackError) {
      throw new IntegrityError(
        `Removal failed and could not restore ${skillName}`,
        { cause: rollbackError }
      );
    }
    throw error;
  }
  // The lock no longer references the skill. Trash cleanup is best-effort;
  // restoring the directory after a cleanup failure would desynchronize it.
  await rm(trash, { recursive: true, force: true }).catch(() => {});
  return { name: skillName, destination, removedId: record.id };
}

