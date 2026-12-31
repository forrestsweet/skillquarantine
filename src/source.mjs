import { execFile } from "node:child_process";
import { lstat, readdir } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import { IntegrityError, UsageError } from "./errors.mjs";
import { extractTarGz } from "./tar.mjs";
import {
  LIMITS,
  pathExists,
  readRegularFileNoFollow,
  safeRelativePath,
  toPosixPath
} from "./util.mjs";

const execFileAsync = promisify(execFile);

function collisionKey(filePath) {
  return filePath.normalize("NFC").toLowerCase();
}

export function validateFileCollection(files) {
  if (files.length > LIMITS.maxFiles) {
    throw new IntegrityError("Skill contains too many files");
  }
  const seen = new Set();
  let total = 0;
  const normalized = [];
  for (const file of files) {
    const safePath = safeRelativePath(file.path, "file path");
    const key = collisionKey(safePath);
    if (seen.has(key)) {
      throw new IntegrityError(`Duplicate or case-colliding path: ${safePath}`);
    }
    seen.add(key);
    if (!Buffer.isBuffer(file.bytes)) {
      throw new IntegrityError(`File content is not bytes: ${safePath}`);
    }
    if (file.bytes.length > LIMITS.maxFileBytes) {
      throw new IntegrityError(`File exceeds per-file limit: ${safePath}`);
    }
    total += file.bytes.length;
    if (total > LIMITS.maxTotalBytes) {
      throw new IntegrityError("Skill content exceeds the total byte limit");
    }
    normalized.push({
      path: safePath,
      mode: file.mode === 0o755 ? 0o755 : 0o644,
      bytes: file.bytes
    });
  }
  if (normalized.length === 0) {
    throw new IntegrityError("Source contains no files");
  }
  return normalized.sort((left, right) => (left.path < right.path ? -1 : 1));
}

async function walkLocal(root) {
  const files = [];
  let totalBytes = 0;

  async function visit(directory, relativeDirectory) {
    const names = await readdir(directory, { withFileTypes: true });
    names.sort((left, right) => left.name.localeCompare(right.name));
    for (const dirent of names) {
      if (dirent.name === ".git") {
        continue;
      }
      const absolute = path.join(directory, dirent.name);
      const relative = relativeDirectory
        ? `${relativeDirectory}/${dirent.name}`
        : dirent.name;
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) {
        throw new IntegrityError(`Refusing symbolic link in local skill: ${relative}`);
      }
      if (info.isDirectory()) {
        await visit(absolute, relative);
        continue;
      }
      if (!info.isFile()) {
        throw new IntegrityError(`Refusing special file in local skill: ${relative}`);
      }
      if (files.length >= LIMITS.maxFiles) {
        throw new IntegrityError("Local skill contains too many files");
      }
      if (info.size > LIMITS.maxFileBytes) {
        throw new IntegrityError(`File exceeds per-file limit: ${relative}`);
      }
      const { bytes, info: openedInfo } = await readRegularFileNoFollow(
        absolute,
        `local file: ${relative}`,
        LIMITS.maxFileBytes
      );
      totalBytes += bytes.length;
      if (totalBytes > LIMITS.maxTotalBytes) {
        throw new IntegrityError("Local skill exceeds the total byte limit");
      }
      files.push({
        path: safeRelativePath(toPosixPath(relative), "local path"),
        mode: openedInfo.mode & 0o111 ? 0o755 : 0o644,
        bytes
      });
    }
  }

  await visit(root, "");
  return validateFileCollection(files);
}

export function parseGithubReference(value) {
  const match =
    /^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})?)\/([A-Za-z0-9._-]{1,100})(?:@([^\s]+))?$/.exec(
      value
    );
  if (!match) {
    return null;
  }
  return {
    owner: match[1],
    repo: match[2].replace(/\.git$/, ""),
    ref: match[3] || null
  };
}

function validateRef(ref) {
  if (
    typeof ref !== "string" ||
    ref.length === 0 ||
    ref.length > 255 ||
    ref.startsWith("-") ||
    /[\u0000-\u0020\u007f]/.test(ref) ||
    ref.includes("..") ||
    ref.includes("@{")
  ) {
    throw new UsageError("Git ref contains disallowed characters");
  }
  return ref;
}

function parseLsRemote(stdout) {
  const refs = new Map();
  let symref = null;
  for (const rawLine of stdout.split("\n")) {
    const line = rawLine.trim();
    if (!line) {
      continue;
    }
    if (line.startsWith("ref: ")) {
      const tab = line.indexOf("\t");
      if (tab !== -1) {
        symref = line.slice(5, tab);
      }
      continue;
    }
    const parts = line.split("\t");
    if (parts.length === 2 && /^[0-9a-f]{40,64}$/.test(parts[0])) {
      refs.set(parts[1], parts[0]);
    }
  }
  return { refs, symref };
}

function expandLsRemotePatterns(patterns) {
  const expanded = [];
  for (const pattern of patterns) {
    expanded.push(pattern);
    if (pattern.startsWith("refs/tags/") && !pattern.endsWith("^{}")) {
      expanded.push(`${pattern}^{}`);
    }
  }
  return [...new Set(expanded)];
}

async function gitLsRemote(repositoryUrl, options, patterns = []) {
  try {
    const { stdout } = await execFileAsync(
      "git",
      ["ls-remote", ...options, repositoryUrl, ...patterns],
      {
        env: { ...process.env, GIT_TERMINAL_PROMPT: "0" },
        maxBuffer: 8 * 1024 * 1024,
        timeout: 45_000
      }
    );
    return parseLsRemote(stdout);
  } catch (error) {
    const detail =
      error?.stderr?.trim() ||
      error?.stdout?.trim() ||
      error?.message ||
      "git ls-remote failed";
    throw new IntegrityError(`Could not resolve GitHub ref: ${detail}`);
  }
}

export async function resolveGithubRef(owner, repo, requestedRef, options = {}) {
  const repositoryUrl =
    options.repositoryUrl || `https://github.com/${owner}/${repo}.git`;
  if (!requestedRef) {
    const result = await gitLsRemote(repositoryUrl, ["--symref"], ["HEAD"]);
    const commit = result.refs.get("HEAD");
    if (!commit) {
      throw new IntegrityError("Could not resolve the repository default branch");
    }
    return {
      commit,
      resolvedRef: result.symref || "HEAD",
      requestedRef: null
    };
  }

  const ref = validateRef(requestedRef);
  if (/^[0-9a-f]{40}$/.test(ref)) {
    return { commit: ref, resolvedRef: ref, requestedRef: ref };
  }

  const candidates = ref.startsWith("refs/")
    ? [ref]
    : [ref, `refs/heads/${ref}`, `refs/tags/${ref}`];
  const result = await gitLsRemote(
    repositoryUrl,
    [],
    expandLsRemotePatterns(candidates)
  );

  if (!ref.startsWith("refs/")) {
    const branch = result.refs.get(`refs/heads/${ref}`);
    const tag = result.refs.get(`refs/tags/${ref}`);
    const peeled = result.refs.get(`refs/tags/${ref}^{}`);
    if (branch && (tag || peeled)) {
      throw new IntegrityError(
        `Ref "${ref}" is both a branch and a tag; pass refs/heads/${ref} or refs/tags/${ref}`
      );
    }
    if (branch) {
      return {
        commit: branch,
        resolvedRef: `refs/heads/${ref}`,
        requestedRef: ref
      };
    }
    if (tag) {
      return {
        commit: peeled || tag,
        resolvedRef: `refs/tags/${ref}`,
        requestedRef: ref
      };
    }
  }

  if (ref.startsWith("refs/tags/")) {
    const commit = result.refs.get(`${ref}^{}`) || result.refs.get(ref);
    if (commit) {
      return { commit, resolvedRef: ref, requestedRef: ref };
    }
  } else {
    const commit = result.refs.get(ref);
    if (commit) {
      return { commit, resolvedRef: ref, requestedRef: ref };
    }
  }
  throw new IntegrityError(`GitHub ref was not found: ${ref}`);
}

async function readResponseLimited(response, maxBytes) {
  const declared = Number.parseInt(response.headers.get("content-length") || "0", 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new IntegrityError("Remote archive exceeds the compressed size limit");
  }
  if (!response.body) {
    throw new IntegrityError("Remote response has no body");
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    total += chunk.length;
    if (total > maxBytes) {
      throw new IntegrityError("Remote archive exceeds the compressed size limit");
    }
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks, total);
}

async function downloadGithubArchive(owner, repo, commit) {
  const url = `https://codeload.github.com/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/tar.gz/${commit}`;
  let response;
  try {
    response = await fetch(url, {
      redirect: "error",
      headers: {
        "user-agent": "skillquarantine/0.3.0 (+https://github.com/forrestsweet/skillquarantine)",
        accept: "application/gzip",
        "accept-encoding": "identity"
      },
      signal: AbortSignal.timeout(45_000)
    });
  } catch (error) {
    throw new IntegrityError(`Could not download GitHub archive: ${error.message}`, {
      cause: error
    });
  }
  if (!response.ok) {
    throw new IntegrityError(
      `GitHub archive download failed with HTTP ${response.status}; private repositories are not supported`
    );
  }
  return readResponseLimited(response, LIMITS.maxArchiveCompressedBytes);
}

function selectSkillSubdirectory(entries, subdirectory) {
  if (!subdirectory) {
    return entries;
  }
  const directory = safeRelativePath(subdirectory, "--path").replace(/\/+$/, "");
  const prefix = `${directory}/`;
  return entries
    .filter((entry) => entry.path.startsWith(prefix))
    .map((entry) => ({ ...entry, path: entry.path.slice(prefix.length) }))
    .filter((entry) => entry.path.length > 0);
}

export async function ingestGithubSource(owner, repo, options = {}) {
  const requestedRef = options.ref || options.sourceRef || null;
  if (options.ref && options.sourceRef) {
    throw new UsageError("Specify the ref either in owner/repo@ref or with --ref, not both");
  }
  const resolved = await resolveGithubRef(owner, repo, requestedRef);
  const archive = await downloadGithubArchive(owner, repo, resolved.commit);
  const extracted = extractTarGz(archive, {
    archiveRoot: `${repo}-${resolved.commit}`
  });
  const selected = selectSkillSubdirectory(extracted, options.subdirectory);
  const files = validateFileCollection(selected);
  return {
    files,
    source: {
      type: "github",
      repository: `${owner}/${repo}`,
      requestedRef: resolved.requestedRef,
      resolvedRef: resolved.resolvedRef,
      commit: resolved.commit,
      path: options.subdirectory || null
    }
  };
}

export async function ingestSource(sourceValue, options = {}) {
  const localPath = path.resolve(sourceValue);
  if (await pathExists(localPath)) {
    if (options.ref || options.sourceRef) {
      throw new UsageError("--ref can only be used with a GitHub owner/repo source");
    }
    if (options.subdirectory) {
      throw new UsageError("--path can only be used with a GitHub owner/repo source");
    }
    const rootInfo = await lstat(localPath);
    if (rootInfo.isSymbolicLink() || !rootInfo.isDirectory()) {
      throw new IntegrityError("Local source must be a real directory, not a file or symlink");
    }
    const files = await walkLocal(localPath);
    return {
      files,
      source: {
        type: "local"
      }
    };
  }

  const parsed = parseGithubReference(sourceValue);
  if (!parsed) {
    throw new UsageError(
      "Source must be a local directory or a GitHub repository in owner/repo[@ref] form"
    );
  }
  return ingestGithubSource(parsed.owner, parsed.repo, {
    ref: options.ref,
    sourceRef: parsed.ref,
    subdirectory: options.subdirectory
  });
}
