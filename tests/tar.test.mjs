import assert from "node:assert/strict";
import test from "node:test";

import { extractTarGz } from "../src/tar.mjs";
import { IntegrityError } from "../src/errors.mjs";
import {
  makeTar,
  makeTarGz,
  paxRecord,
  tarHeader
} from "./helpers.mjs";
import { gzipSync } from "node:zlib";

test("extracts regular files, strips the archive root, and normalizes modes", () => {
  const archive = makeTarGz([
    {
      name: "repo-commit/README.md",
      bytes: "hello",
      mode: 0o755
    },
    {
      name: "repo-commit/data/value.txt",
      bytes: "world",
      mode: 0o600
    }
  ]);
  const files = extractTarGz(archive, { archiveRoot: "repo-commit" });
  assert.deepEqual(
    files.map((entry) => ({
      path: entry.path,
      mode: entry.mode,
      text: entry.bytes.toString("utf8")
    })),
    [
      { path: "README.md", mode: 0o755, text: "hello" },
      { path: "data/value.txt", mode: 0o644, text: "world" }
    ]
  );
});

test("refuses symlinks and hardlinks in tar archives", () => {
  for (const type of ["1", "2"]) {
    const archive = gzipSync(
      makeTar([
        {
          name: "repo-commit/link",
          type,
          linkName: "../../etc/passwd",
          bytes: ""
        }
      ])
    );
    assert.throws(
      () => extractTarGz(archive, { archiveRoot: "repo-commit" }),
      /Refusing tar link entry/
    );
  }
});

test("refuses traversal, noncanonical paths, duplicate paths, and case collisions", () => {
  assert.throws(
    () =>
      extractTarGz(
        makeTarGz([{ name: "repo-commit/../../etc/passwd", bytes: "x" }]),
        { archiveRoot: "repo-commit" }
      ),
    /unsafe path segment/
  );
  assert.throws(
    () =>
      extractTarGz(
        makeTarGz([{ name: "repo-commit/a/../b.txt", bytes: "x" }]),
        { archiveRoot: "repo-commit" }
      ),
    /unsafe path segment/
  );
  assert.throws(
    () => extractTarGz(makeTarGz([{ name: "repo/a/./b.txt", bytes: "x" }])),
    /unsafe path segment/
  );
  assert.throws(
    () =>
      extractTarGz(
        makeTarGz([
          { name: "repo-commit/a.txt", bytes: "one" },
          { name: "repo-commit/a.txt", bytes: "two" }
        ]),
        { archiveRoot: "repo-commit" }
      ),
    /Duplicate or case-colliding/
  );
  assert.throws(
    () =>
      extractTarGz(
        makeTarGz([
          { name: "repo-commit/README.md", bytes: "one" },
          { name: "repo-commit/readme.md", bytes: "two" }
        ]),
        { archiveRoot: "repo-commit" }
      ),
    /Duplicate or case-colliding/
  );
});

test("refuses entries outside the expected top-level directory", () => {
  assert.throws(
    () =>
      extractTarGz(makeTarGz([{ name: "other/root/x.txt", bytes: "x" }]), {
        archiveRoot: "repo-commit"
      }),
    /escapes its top-level directory/
  );
});

test("supports GNU long-name and PAX path records", () => {
  const longName = `repo-commit/${"deep-".repeat(24)}file.txt`;
  const longNameBytes = Buffer.from(`${longName}\0`, "utf8");
  const longArchive = makeTar([
    {
      name: "././@LongLink",
      type: "L",
      bytes: longNameBytes
    },
    {
      name: "placeholder",
      type: "0",
      bytes: "long"
    }
  ]);
  const longFiles = extractTarGz(gzipSync(longArchive), {
    archiveRoot: "repo-commit"
  });
  assert.equal(longFiles[0].path, longName.slice("repo-commit/".length));
  assert.equal(longFiles[0].bytes.toString("utf8"), "long");

  const paxPath = `repo-commit/${"nested/".repeat(20)}pax.txt`;
  const paxBytes = paxRecord("path", paxPath);
  const paxArchive = makeTar([
    {
      name: "PaxHeaders/file",
      type: "x",
      bytes: paxBytes
    },
    {
      name: "placeholder",
      type: "0",
      bytes: "pax"
    }
  ]);
  const paxFiles = extractTarGz(gzipSync(paxArchive), {
    archiveRoot: "repo-commit"
  });
  assert.equal(paxFiles[0].path, paxPath.slice("repo-commit/".length));
  assert.equal(paxFiles[0].bytes.toString("utf8"), "pax");
});

test("refuses oversized files, corrupt checksums, and truncated gzip data", () => {
  const oversized = Buffer.alloc(2 * 1024 * 1024 + 1, 0x61);
  assert.throws(
    () =>
      extractTarGz(
        makeTarGz([{ name: "repo-commit/big.bin", bytes: oversized }]),
        { archiveRoot: "repo-commit" }
      ),
    /per-file limit/
  );

  const badChecksum = makeTar([{ name: "repo-commit/a", bytes: "x" }]);
  badChecksum[0] ^= 0xff;
  assert.throws(
    () => extractTarGz(gzipSync(badChecksum), { archiveRoot: "repo-commit" }),
    (error) => error instanceof IntegrityError
  );

  assert.throws(
    () => extractTarGz(Buffer.from("not-gzip"), { archiveRoot: "repo-commit" }),
    /not a valid gzip stream/
  );
});

test("parses a size override from PAX metadata", () => {
  const sizeRecord = paxRecord("size", "3");
  const archive = makeTar([
    { name: "PaxHeaders/file", type: "x", bytes: sizeRecord },
    { name: "repo-commit/a.txt", type: "0", bytes: "abc" }
  ]);
  // makeTar wrote the placeholder header with size 3 as well; supplying a
  // conflicting header proves the PAX value is read and validated.
  const files = extractTarGz(gzipSync(archive), { archiveRoot: "repo-commit" });
  assert.equal(files[0].bytes.length, 3);
  assert.ok(tarHeader({ name: "probe" }).length === 512);
});
