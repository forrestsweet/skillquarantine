import { createHash, randomBytes } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import {
  access,
  lstat,
  mkdir,
  open,
  rename,
  rm
} from "node:fs/promises";
import path from "node:path";

import { IntegrityError, UsageError } from "./errors.mjs";

export const SCHEMA_VERSION = 1;

export const LIMITS = Object.freeze({
  maxFiles: 2000,
  maxFileBytes: 2 * 1024 * 1024,
  maxTotalBytes: 25 * 1024 * 1024,
  maxArchiveCompressedBytes: 25 * 1024 * 1024,
  maxArchiveExpandedBytes: 80 * 1024 * 1024
});

export function sha256Buffer(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function sha256Text(value) {
  return sha256Buffer(Buffer.from(value, "utf8"));
}

function canonicalValue(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalValue(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  return `{${keys
    .map((key) => `${JSON.stringify(key)}:${canonicalValue(value[key])}`)
    .join(",")}}`;
}

export function canonicalJson(value) {
  return canonicalValue(value);
}

export function toPosixPath(value) {
  return value.split(path.sep).join("/");
}

export function safeRelativePath(value, label = "path") {
  if (typeof value !== "string" || value.length === 0) {
    throw new UsageError(`${label} must be a non-empty relative path`);
  }
  if (value.includes("\0") || value.includes("\\") || value.includes(":")) {
    throw new IntegrityError(`${label} contains an unsafe character`);
  }
  if (value.startsWith("/") || /^[A-Za-z]:/.test(value)) {
    throw new IntegrityError(`${label} must be relative`);
  }
  const trimmed = value.replace(/\/+$/, "");
  const rawParts = trimmed.split("/");
  if (rawParts.some((part) => part === "" || part === "." || part === "..")) {
    throw new IntegrityError(`${label} contains an unsafe path segment`);
  }
  const normalized = path.posix.normalize(trimmed);
  if (
    normalized === "." ||
    normalized !== trimmed ||
    normalized.startsWith("../")
  ) {
    throw new IntegrityError(`${label} contains an unsafe path segment`);
  }
  return normalized;
}

export function assertSafeSkillName(value) {
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value)) {
    throw new UsageError(
      "Skill name must be 1-64 lowercase letters, digits, dots, underscores, or hyphens"
    );
  }
  if (value === "." || value === "..") {
    throw new UsageError("Skill name cannot be . or ..");
  }
  return value;
}

export function atomicWriteFile(target, bytes, mode = 0o600) {
  const parent = path.dirname(target);
  const temp = `${target}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
  return mkdir(parent, { recursive: true })
    .then(() => open(temp, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, mode))
    .then(async (handle) => {
      try {
        await handle.writeFile(bytes);
        await handle.sync();
      } finally {
        await handle.close();
      }
      await rename(temp, target);
    })
    .catch(async (error) => {
      await rm(temp, { force: true }).catch(() => {});
      throw error;
    });
}

export async function pathExists(value) {
  try {
    await access(value, fsConstants.F_OK);
    return true;
  } catch {
    return false;
  }
}

export async function readJsonFile(filePath, options = {}) {
  const maxBytes = options.maxBytes ?? 4 * 1024 * 1024;
  let bytes;
  try {
    ({ bytes } = await readRegularFileNoFollow(
      filePath,
      `JSON file: ${filePath}`,
      maxBytes
    ));
  } catch (error) {
    if (error instanceof IntegrityError) {
      throw error;
    }
    throw new IntegrityError(`Cannot read JSON file: ${filePath}`, { cause: error });
  }
  try {
    return JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    throw new IntegrityError(`Invalid JSON in ${filePath}`, { cause: error });
  }
}

export async function readRegularFileNoFollow(filePath, label, maxBytes) {
  let handle;
  try {
    handle = await open(
      filePath,
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0)
    );
  } catch (error) {
    if (error?.code === "ELOOP") {
      throw new IntegrityError(`Refusing symbolic link: ${label}`);
    }
    throw error;
  }
  try {
    const info = await handle.stat();
    if (!info.isFile()) {
      throw new IntegrityError(`Refusing special file: ${label}`);
    }
    if (info.size > maxBytes) {
      throw new IntegrityError(`File exceeds size limit: ${label}`);
    }
    const chunks = [];
    const buffer = Buffer.allocUnsafe(Math.min(64 * 1024, maxBytes + 1));
    let total = 0;
    while (true) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) {
        break;
      }
      total += bytesRead;
      if (total > maxBytes) {
        throw new IntegrityError(`File exceeds size limit: ${label}`);
      }
      chunks.push(Buffer.from(buffer.subarray(0, bytesRead)));
    }
    return { bytes: Buffer.concat(chunks, total), info };
  } finally {
    await handle.close();
  }
}

export function severityRank(value) {
  return { info: 0, low: 1, medium: 2, high: 3, critical: 4 }[value] ?? -1;
}

export function normalizeSeverity(value) {
  const severity = String(value || "").toLowerCase();
  if (!(severity in { info: 0, low: 1, medium: 2, high: 3, critical: 4 })) {
    throw new UsageError("Severity must be info, low, medium, high, or critical");
  }
  return severity;
}

export function sanitizeExcerpt(value, maxLength = 160) {
  const compact = value
    .replace(/[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]|[\u{e0000}-\u{e007f}]/gu, "[hidden]")
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (compact.length <= maxLength) {
    return compact;
  }
  return `${compact.slice(0, maxLength - 3)}...`;
}

export function lineNumberAt(text, index) {
  return text.slice(0, index).split("\n").length;
}
