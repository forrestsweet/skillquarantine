import { gunzipSync } from "node:zlib";

import { IntegrityError } from "./errors.mjs";
import { LIMITS, safeRelativePath } from "./util.mjs";

const BLOCK_SIZE = 512;

function readString(buffer, start, length) {
  const slice = buffer.subarray(start, start + length);
  const zero = slice.indexOf(0);
  return slice.subarray(0, zero === -1 ? slice.length : zero).toString("utf8");
}

function parseInteger(buffer, start, length, label) {
  const field = buffer.subarray(start, start + length);
  if ((field[0] & 0x80) !== 0) {
    let value = 0;
    for (const byte of field.subarray(1)) {
      value = value * 256 + byte;
    }
    return value;
  }
  const text = readString(buffer, start, length).trim();
  if (text.length === 0) {
    return 0;
  }
  if (!/^[0-7]+$/.test(text)) {
    throw new IntegrityError(`Invalid ${label} in tar header`);
  }
  const value = Number.parseInt(text, 8);
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new IntegrityError(`Invalid ${label} in tar header`);
  }
  return value;
}

function verifyChecksum(header) {
  const recorded = parseInteger(header, 148, 8, "tar checksum");
  let sum = 0;
  for (let index = 0; index < header.length; index += 1) {
    sum += index >= 148 && index < 156 ? 32 : header[index];
  }
  if (sum !== recorded) {
    throw new IntegrityError("Tar header checksum mismatch");
  }
}

function parsePax(data) {
  const output = {};
  let offset = 0;
  while (offset < data.length) {
    const space = data.indexOf(0x20, offset);
    if (space === -1) {
      throw new IntegrityError("Invalid PAX record");
    }
    const lengthText = data.subarray(offset, space).toString("ascii");
    if (!/^[0-9]+$/.test(lengthText)) {
      throw new IntegrityError("Invalid PAX record length");
    }
    const length = Number.parseInt(lengthText, 10);
    if (length <= space - offset + 1 || offset + length > data.length) {
      throw new IntegrityError("Invalid PAX record boundary");
    }
    const record = data.subarray(space + 1, offset + length - 1).toString("utf8");
    const equals = record.indexOf("=");
    if (equals <= 0) {
      throw new IntegrityError("Invalid PAX key/value record");
    }
    output[record.slice(0, equals)] = record.slice(equals + 1);
    offset += length;
  }
  return output;
}

function paddedSize(size) {
  return Math.ceil(size / BLOCK_SIZE) * BLOCK_SIZE;
}

function parseTar(buffer) {
  const entries = [];
  let offset = 0;
  let pendingLongName = null;
  let pendingPax = {};

  while (offset + BLOCK_SIZE <= buffer.length) {
    const header = buffer.subarray(offset, offset + BLOCK_SIZE);
    if (header.every((byte) => byte === 0)) {
      break;
    }
    verifyChecksum(header);

    const type = String.fromCharCode(header[156] || 0x30);
    let size = parseInteger(header, 124, 12, "entry size");
    if (pendingPax.size !== undefined) {
      if (!/^[0-9]+$/.test(pendingPax.size)) {
        throw new IntegrityError("Invalid PAX size");
      }
      size = Number.parseInt(pendingPax.size, 10);
    }
    if (size > LIMITS.maxArchiveExpandedBytes) {
      throw new IntegrityError("Tar entry exceeds the expanded byte limit");
    }

    const dataStart = offset + BLOCK_SIZE;
    const dataEnd = dataStart + size;
    if (dataEnd > buffer.length) {
      throw new IntegrityError("Truncated tar entry");
    }
    const data = buffer.subarray(dataStart, dataEnd);
    offset = dataStart + paddedSize(size);

    if (type === "L") {
      pendingLongName = readString(data, 0, data.length);
      continue;
    }
    if (type === "x") {
      pendingPax = { ...pendingPax, ...parsePax(data) };
      continue;
    }
    if (type === "g") {
      // Global PAX values are metadata only; reject path overrides for clarity.
      const values = parsePax(data);
      if (values.path || values.linkpath) {
        throw new IntegrityError("Global PAX path overrides are not supported");
      }
      continue;
    }

    const prefix = readString(header, 345, 155);
    const baseName = readString(header, 0, 100);
    const headerName = prefix ? `${prefix}/${baseName}` : baseName;
    const name = pendingPax.path ?? pendingLongName ?? headerName;
    const linkName = pendingPax.linkpath ?? readString(header, 157, 100);
    const mode = parseInteger(header, 100, 8, "entry mode");

    pendingLongName = null;
    pendingPax = {};

    if (name.length === 0) {
      throw new IntegrityError("Tar entry has an empty path");
    }
    const normalized = name.replace(/^\.\//, "").replace(/\/+$/, "");
    const isDirectory = type === "5";

    if (type === "1" || type === "2") {
      throw new IntegrityError(`Refusing tar link entry: ${normalized || "(unnamed)"}`);
    }
    if (!["0", "\0", "5"].includes(type)) {
      throw new IntegrityError(`Unsupported tar entry type: ${JSON.stringify(type)}`);
    }
    if (!isDirectory) {
      entries.push({
        path: normalized,
        type: "file",
        mode,
        bytes: Buffer.from(data)
      });
    }
  }

  if (pendingLongName || Object.keys(pendingPax).length > 0) {
    throw new IntegrityError("Dangling tar metadata record");
  }
  return entries;
}

function stripArchiveRoot(entries, expectedRoot) {
  const output = [];
  for (const entry of entries) {
    const slash = entry.path.indexOf("/");
    if (slash === -1 || entry.path.slice(0, slash) !== expectedRoot) {
      throw new IntegrityError("Archive entry escapes its top-level directory");
    }
    const relative = entry.path.slice(slash + 1);
    if (!relative) {
      continue;
    }
    output.push({ ...entry, path: safeRelativePath(relative, "archive path") });
  }
  return output;
}

export function extractTarGz(compressed, options = {}) {
  if (!Buffer.isBuffer(compressed)) {
    throw new TypeError("compressed must be a Buffer");
  }
  if (compressed.length > LIMITS.maxArchiveCompressedBytes) {
    throw new IntegrityError("Compressed archive exceeds the size limit");
  }

  let expanded;
  try {
    expanded = gunzipSync(compressed, {
      maxOutputLength: LIMITS.maxArchiveExpandedBytes
    });
  } catch (error) {
    throw new IntegrityError("Archive is not a valid gzip stream or exceeds limits", {
      cause: error
    });
  }

  let entries = parseTar(expanded);
  if (options.archiveRoot) {
    entries = stripArchiveRoot(entries, options.archiveRoot);
  }

  const seen = new Set();
  for (const entry of entries) {
    entry.path = safeRelativePath(entry.path, "archive path");
    const folded = entry.path.normalize("NFC").toLowerCase();
    if (seen.has(folded)) {
      throw new IntegrityError(`Duplicate or case-colliding archive path: ${entry.path}`);
    }
    seen.add(folded);
    if (entry.bytes.length > LIMITS.maxFileBytes) {
      throw new IntegrityError(`Archive file exceeds per-file limit: ${entry.path}`);
    }
  }
  if (entries.length > LIMITS.maxFiles) {
    throw new IntegrityError("Archive contains too many files");
  }
  const total = entries.reduce((sum, entry) => sum + entry.bytes.length, 0);
  if (total > LIMITS.maxTotalBytes) {
    throw new IntegrityError("Archive content exceeds the total byte limit");
  }
  return entries
    .map((entry) => ({
      path: entry.path,
      mode: entry.mode & 0o111 ? 0o755 : 0o644,
      bytes: entry.bytes
    }))
    .sort((left, right) => (left.path < right.path ? -1 : 1));
}
