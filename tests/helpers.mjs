import { execFile } from "node:child_process";
import { gzipSync } from "node:zlib";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";

const execFileAsync = promisify(execFile);
const BLOCK = 512;

function writeAscii(target, offset, text) {
  target.write(text, offset, Math.min(Buffer.byteLength(text), target.length - offset), "ascii");
}

function writeOctal(target, offset, length, value) {
  const text = value.toString(8).padStart(length - 1, "0");
  if (text.length > length - 1) {
    throw new Error("octal value does not fit");
  }
  target.write(`${text}\0`, offset, length, "ascii");
}

export function tarHeader({
  name,
  size = 0,
  type = "0",
  mode = 0o644,
  linkName = ""
}) {
  if (Buffer.byteLength(name) > 100) {
    throw new Error("test helper header name is too long; use a long-name entry");
  }
  const header = Buffer.alloc(BLOCK, 0);
  writeAscii(header, 0, name);
  writeOctal(header, 100, 8, mode);
  writeOctal(header, 108, 8, 0);
  writeOctal(header, 116, 8, 0);
  writeOctal(header, 124, 12, size);
  writeOctal(header, 136, 12, 0);
  header.fill(0x20, 148, 156);
  header[156] = Buffer.from(type, "ascii")[0];
  writeAscii(header, 157, linkName);
  writeAscii(header, 257, "ustar\0");
  writeAscii(header, 263, "00");
  let checksum = 0;
  for (const byte of header) {
    checksum += byte;
  }
  header.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

function padData(bytes) {
  const padding = (BLOCK - (bytes.length % BLOCK)) % BLOCK;
  return padding ? Buffer.concat([bytes, Buffer.alloc(padding, 0)]) : bytes;
}

export function makeTar(entries) {
  const blocks = [];
  for (const entry of entries) {
    const bytes = Buffer.isBuffer(entry.bytes)
      ? entry.bytes
      : Buffer.from(entry.bytes || "", "utf8");
    blocks.push(tarHeader({ ...entry, size: bytes.length }));
    if (bytes.length > 0) {
      blocks.push(padData(bytes));
    }
  }
  blocks.push(Buffer.alloc(BLOCK * 2, 0));
  return Buffer.concat(blocks);
}

export function makeTarGz(entries) {
  return gzipSync(makeTar(entries));
}

export function paxRecord(key, value) {
  const payload = ` ${key}=${value}\n`;
  let length = Buffer.byteLength(payload) + 1;
  while (true) {
    const next = Buffer.byteLength(`${length}${payload}`);
    if (next === length) {
      return Buffer.from(`${length}${payload}`, "utf8");
    }
    length = next;
  }
}

export async function makeTempDir(prefix = "skillquarantine-test-") {
  return mkdtemp(path.join(tmpdir(), prefix));
}

export async function writeTree(root, files) {
  for (const [relative, content] of Object.entries(files)) {
    const target = path.join(root, ...relative.split("/"));
    await mkdir(path.dirname(target), { recursive: true });
    await writeFile(target, content);
  }
}

export async function cleanupTemp(t, root) {
  t.after(async () => {
    await rm(root, { recursive: true, force: true });
  });
}

export const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  ".."
);
export const cliPath = path.join(projectRoot, "bin", "skillquarantine.mjs");
export const cleanExample = path.join(projectRoot, "examples", "clean-skill");
export const riskyExample = path.join(projectRoot, "examples", "risky-skill");

export async function runCli(args, options = {}) {
  try {
    const result = await execFileAsync(process.execPath, [cliPath, ...args], {
      cwd: options.cwd || projectRoot,
      env: { ...process.env, ...options.env }
    });
    return { exitCode: 0, stdout: result.stdout, stderr: result.stderr };
  } catch (error) {
    return {
      exitCode: typeof error.code === "number" ? error.code : 1,
      stdout: error.stdout || "",
      stderr: error.stderr || ""
    };
  }
}
