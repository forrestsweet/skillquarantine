import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import test from "node:test";
import {
  chmod,
  lstat,
  mkdir,
  readFile,
  readdir,
  symlink,
  writeFile
} from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

import { diffManifests } from "../src/diff.mjs";
import { UsageError } from "../src/errors.mjs";
import {
  installSkill,
  loadLock,
  uninstallSkill,
  verifyInstalledSkills
} from "../src/install.mjs";
import { resolveGithubRef } from "../src/source.mjs";
import {
  loadManifest,
  loadQuarantine,
  manifestDirectory
} from "../src/store.mjs";
import { LIMITS, readJsonFile, readRegularFileNoFollow } from "../src/util.mjs";
import { examineSource } from "../src/workflow.mjs";
import {
  cleanupTemp,
  cleanExample,
  makeTempDir,
  riskyExample,
  runCli,
  writeTree
} from "./helpers.mjs";

const execFileAsync = promisify(execFile);

async function git(args, cwd) {
  const { stdout } = await execFileAsync("git", args, {
    cwd,
    env: { ...process.env, GIT_TERMINAL_PROMPT: "0" }
  });
  return stdout.trim();
}

test("examine stores a portable manifest and loadQuarantine verifies all bytes", async (t) => {
  const home = await makeTempDir();
  await cleanupTemp(t, home);
  const env = { SKILLQUARANTINE_HOME: home };
  const { manifest } = await examineSource(cleanExample, {}, env);
  const loaded = await loadManifest(manifest.id, env);
  assert.equal(loaded.id, manifest.id);
  assert.equal(loaded.source.type, "local");
  assert.equal("label" in loaded.source, false);

  const quarantine = await loadQuarantine(manifest.id, env);
  assert.equal(quarantine.files.length, manifest.files.length);
  assert.equal(
    quarantine.files.find((item) => item.path === "SKILL.md").bytes.toString("utf8"),
    await readFile(path.join(cleanExample, "SKILL.md"), "utf8")
  );
});

test("0.2 manifest storage rejects the legacy SkillGate ID prefix", () => {
  assert.throws(
    () => manifestDirectory(`sg1_${"0".repeat(32)}`, {}),
    /sq1_/
  );
});

test("local ingestion refuses symlinks and invalid path roots", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  await writeTree(root, {
    "SKILL.md": "---\nname: a\ndescription: A negative symlink fixture.\n---\n"
  });
  await symlink("/etc/passwd", path.join(root, "leak"));
  await assert.rejects(
    () => examineSource(root, {}, { SKILLQUARANTINE_HOME: path.join(root, "home") }),
    /Refusing symbolic link/
  );
  await assert.rejects(
    () => examineSource(path.join(root, "SKILL.md"), {}),
    /real directory/
  );
});

test("no-follow reader rejects symbolic links and files above its byte limit", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const target = path.join(root, "target.txt");
  const link = path.join(root, "link.txt");
  await writeFile(target, "123456");
  await symlink(target, link);
  await assert.rejects(
    () => readRegularFileNoFollow(link, "test link", 1024),
    /Refusing symbolic link/
  );
  await assert.rejects(
    () => readRegularFileNoFollow(target, "test target", 5),
    /exceeds size limit/
  );
});

test("JSON reader rejects symbolic links, oversized files, and malformed input", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const target = path.join(root, "data.json");
  const link = path.join(root, "link.json");
  const invalid = path.join(root, "invalid.json");
  await writeFile(target, '{"ok":true}\n');
  await symlink(target, link);
  await writeFile(invalid, "not json");

  assert.deepEqual(await readJsonFile(target, { maxBytes: 12 }), { ok: true });
  await assert.rejects(
    () => readJsonFile(link, { maxBytes: 1024 }),
    /Refusing symbolic link/
  );
  await assert.rejects(
    () => readJsonFile(target, { maxBytes: 4 }),
    /exceeds size limit/
  );
  await assert.rejects(
    () => readJsonFile(invalid, { maxBytes: 1024 }),
    /Invalid JSON/
  );
});

test("install requires exact approval, installs without execute bits, and verifies", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const { manifest } = await examineSource(cleanExample, {}, env);

  await assert.rejects(
    () =>
      installSkill(
        {
          id: manifest.id,
          dest: destination,
          approve: "sq1_00000000000000000000000000000000"
        },
        env
      ),
    (error) => error instanceof UsageError
  );

  const installed = await installSkill(
    { id: manifest.id, dest: destination, approve: manifest.id },
    env
  );
  assert.equal(installed.name, "release-checklist");
  const skillBytes = await readFile(path.join(installed.target, "SKILL.md"), "utf8");
  assert.match(skillBytes, /Release Checklist/);
  const info = await lstat(path.join(installed.target, "SKILL.md"));
  assert.equal(Boolean(info.mode & 0o111), false);

  const lock = await loadLock(destination);
  assert.equal(lock.skills["release-checklist"].id, manifest.id);
  const verification = await verifyInstalledSkills(destination);
  assert.equal(verification.ok, true);
  assert.equal(verification.results[0].issues.length, 0);
});

test("high-risk and active-content skill remains blocked until both exact gates are supplied", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const { manifest } = await examineSource(riskyExample, {}, env);

  await assert.rejects(
    () => installSkill({ id: manifest.id, dest: destination, approve: manifest.id }, env),
    /contains active or executable content/
  );
  await assert.rejects(
    () =>
      installSkill(
        {
          id: manifest.id,
          dest: destination,
          approve: manifest.id,
          allowCode: true
        },
        env
      ),
    /--accept-risk/
  );

  const installed = await installSkill(
    {
      id: manifest.id,
      dest: destination,
      approve: manifest.id,
      allowCode: true,
      acceptRisk: manifest.id
    },
    env
  );
  assert.equal(installed.allowCode, true);
  assert.equal(installed.acceptedRisk, true);
  const scriptInfo = await lstat(path.join(installed.target, "scripts/install.sh"));
  assert.equal(Boolean(scriptInfo.mode & 0o111), false);
});

test("verify reports modified, added, missing, mode-changed, and symlinked files", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const { manifest } = await examineSource(cleanExample, {}, env);
  const installed = await installSkill(
    { id: manifest.id, dest: destination, approve: manifest.id },
    env
  );

  await writeFile(
    path.join(installed.target, "references/checklist.md"),
    "changed content that is longer\n"
  );
  await writeFile(path.join(installed.target, "unexpected.txt"), "unexpected");
  await writeFile(path.join(installed.target, "assets/checklist-template.json"), "{}");
  await import("node:fs/promises").then(({ unlink }) =>
    unlink(path.join(installed.target, "references/checklist.md"))
  );
  await import("node:fs/promises").then(({ chmod }) =>
    chmod(path.join(installed.target, "SKILL.md"), 0o755)
  );
  await symlink("/etc/passwd", path.join(installed.target, "link"));

  const result = await verifyInstalledSkills(destination);
  assert.equal(result.ok, false);
  const codes = new Set(result.results[0].issues.map((issue) => issue.code));
  for (const expected of ["missing", "added", "mode-changed", "symlink"]) {
    assert.ok(codes.has(expected), `expected ${expected}`);
  }

  await assert.rejects(
    () =>
      uninstallSkill(
        { name: installed.name, dest: destination, approve: manifest.id }
      ),
    /tampered skill/
  );
});

test("updated managed skill installs only if the old installation still verifies", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const source = path.join(root, "source");
  await writeTree(source, {
    "SKILL.md":
      "---\nname: evolving-skill\ndescription: A clean fixture used for update tests.\n---\n\n# Version One\n",
    "notes.md": "Initial notes.\n"
  });
  const first = await examineSource(source, {}, env);
  await installSkill(
    { id: first.manifest.id, dest: destination, approve: first.manifest.id },
    env
  );
  const firstInstall = await loadLock(destination);
  assert.equal(firstInstall.skills["evolving-skill"].id, first.manifest.id);

  await writeTree(source, {
    "SKILL.md":
      "---\nname: evolving-skill\ndescription: A clean fixture used for update tests.\n---\n\n# Version Two\n",
    "notes.md": "Updated notes.\n"
  });
  const second = await examineSource(source, {}, env);
  assert.notEqual(first.manifest.id, second.manifest.id);
  const update = await installSkill(
    { id: second.manifest.id, dest: destination, approve: second.manifest.id },
    env
  );
  assert.equal(update.manifest.id, second.manifest.id);
  assert.match(await readFile(path.join(update.target, "SKILL.md"), "utf8"), /Version Two/);

  await writeTree(source, {
    "SKILL.md":
      "---\nname: evolving-skill\ndescription: A clean fixture used for update tests.\n---\n\n# Version Three\n",
    "notes.md": "Third notes.\n"
  });
  const third = await examineSource(source, {}, env);
  await writeFile(path.join(update.target, "notes.md"), "tampered\n");
  await assert.rejects(
    () =>
      installSkill(
        { id: third.manifest.id, dest: destination, approve: third.manifest.id },
        env
      ),
    /fails its recorded integrity check/
  );
});

test("committed install stays consistent when backup cleanup fails", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const source = path.join(root, "source");
  await writeTree(source, {
    "SKILL.md":
      "---\nname: cleanup-skill\ndescription: A fixture for committed transaction cleanup.\n---\n\n# Version One\n",
    "protected/note.md": "Kept inside an unwritable backup subdirectory.\n"
  });
  const first = await examineSource(source, {}, env);
  const installed = await installSkill(
    { id: first.manifest.id, dest: destination, approve: first.manifest.id },
    env
  );

  await writeTree(source, {
    "SKILL.md":
      "---\nname: cleanup-skill\ndescription: A fixture for committed transaction cleanup.\n---\n\n# Version Two\n",
    "protected/note.md": "Kept inside an unwritable backup subdirectory.\n"
  });
  const second = await examineSource(source, {}, env);

  await chmod(path.join(installed.target, "protected"), 0o555);
  const update = await installSkill(
    { id: second.manifest.id, dest: destination, approve: second.manifest.id },
    env
  );
  assert.equal(update.manifest.id, second.manifest.id);
  assert.match(await readFile(path.join(update.target, "SKILL.md"), "utf8"), /Version Two/);
  assert.equal(
    (await loadLock(destination)).skills["cleanup-skill"].id,
    second.manifest.id
  );

  const backups = (await readdir(destination)).filter((name) =>
    name.startsWith(".skillquarantine-backup-")
  );
  assert.equal(backups.length, 1);
  for (const name of backups) {
    await chmod(path.join(destination, name, "protected"), 0o700);
  }
});

test("committed uninstall ignores trash cleanup failure after updating the lock", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const source = path.join(root, "source");
  await writeTree(source, {
    "SKILL.md":
      "---\nname: trash-skill\ndescription: A fixture for committed uninstall cleanup.\n---\n",
    "protected/note.md": "Cannot be removed while its parent stays unwritable.\n"
  });
  const { manifest } = await examineSource(source, {}, env);
  const installed = await installSkill(
    { id: manifest.id, dest: destination, approve: manifest.id },
    env
  );
  await chmod(path.join(installed.target, "protected"), 0o555);

  const removed = await uninstallSkill({
    name: installed.name,
    dest: destination,
    approve: manifest.id
  });
  assert.equal(removed.removedId, manifest.id);
  assert.equal((await loadLock(destination)).skills[installed.name], undefined);

  const trash = (await readdir(destination)).filter((name) =>
    name.startsWith(".skillquarantine-remove-")
  );
  assert.equal(trash.length, 1);
  await chmod(path.join(destination, trash[0], "protected"), 0o700);
});

test("lock loader rejects unsafe, duplicate, and oversized file records", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  const { manifest } = await examineSource(cleanExample, {}, env);
  await installSkill(
    { id: manifest.id, dest: destination, approve: manifest.id },
    env
  );

  const lockPath = path.join(destination, ".skillquarantine-lock.json");
  const valid = await loadLock(destination);
  const record = valid.skills["release-checklist"];
  const cases = [
    [
      "traversal path",
      (lock) => {
        lock.skills["release-checklist"].files[0].path = "../escape.txt";
      }
    ],
    [
      "non-canonical path",
      (lock) => {
        lock.skills["release-checklist"].files[0].path = "nested/../escape.txt";
      }
    ],
    [
      "case-colliding paths",
      (lock) => {
        lock.skills["release-checklist"].files = [
          { ...record.files[0], path: "Guide.md" },
          { ...record.files[0], path: "guide.md" }
        ];
      }
    ],
    [
      "too many files",
      (lock) => {
        lock.skills["release-checklist"].files = Array.from(
          { length: LIMITS.maxFiles + 1 },
          (_, index) => ({
            ...record.files[0],
            path: `files/${index}.txt`,
            size: 0
          })
        );
      }
    ],
    [
      "oversized file",
      (lock) => {
        lock.skills["release-checklist"].files[0].size = LIMITS.maxFileBytes + 1;
      }
    ],
    [
      "oversized total",
      (lock) => {
        lock.skills["release-checklist"].files = Array.from(
          { length: 13 },
          (_, index) => ({
            ...record.files[0],
            path: `large/${index}.bin`,
            size: LIMITS.maxFileBytes
          })
        );
      }
    ]
  ];

  for (const [label, mutate] of cases) {
    await t.test(label, async () => {
      const candidate = structuredClone(valid);
      mutate(candidate);
      await writeFile(lockPath, `${JSON.stringify(candidate)}\n`);
      await assert.rejects(() => loadLock(destination), /lock|Duplicate/i);
    });
  }
});

test("refuses to overwrite an unmanaged target and supports approved uninstall", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = { SKILLQUARANTINE_HOME: path.join(root, "home") };
  const destination = path.join(root, "skills");
  await mkdir(path.join(destination, "release-checklist"), { recursive: true });
  const { manifest } = await examineSource(cleanExample, {}, env);
  await assert.rejects(
    () =>
      installSkill(
        { id: manifest.id, dest: destination, approve: manifest.id },
        env
      ),
    /unmanaged directory/
  );

  const differentDestination = path.join(root, "managed");
  const installed = await installSkill(
    { id: manifest.id, dest: differentDestination, approve: manifest.id },
    env
  );
  await assert.rejects(
    () =>
      uninstallSkill({
        name: installed.name,
        dest: differentDestination,
        approve: "wrong"
      }),
    (error) => error instanceof UsageError
  );
  const removed = await uninstallSkill({
    name: installed.name,
    dest: differentDestination,
    approve: manifest.id
  });
  assert.equal(removed.removedId, manifest.id);
  const verification = await verifyInstalledSkills(differentDestination);
  assert.equal(verification.ok, false);
  assert.equal(verification.results.length, 0);
});

test("diff reports active additions, capability changes, and new high-risk findings", async (t) => {
  const home = await makeTempDir();
  await cleanupTemp(t, home);
  const env = { SKILLQUARANTINE_HOME: home };
  const clean = await examineSource(cleanExample, {}, env);
  const risky = await examineSource(riskyExample, {}, env);
  const diff = diffManifests(clean.manifest, risky.manifest);
  assert.equal(diff.addsActiveContent, true);
  assert.equal(diff.requiresReview, true);
  assert.ok(diff.newHighRiskFindings.length > 0);
  assert.ok(diff.capabilities.added.includes("network"));
  assert.ok(diff.added.some((item) => item.path === "scripts/install.sh"));
});

test("GitHub reference parser validates owner/repo shapes", async () => {
  const { parseGithubReference } = await import("../src/source.mjs");
  assert.deepEqual(parseGithubReference("forrestsweet/skillquarantine@v0.1.0"), {
    owner: "forrestsweet",
    repo: "skillquarantine",
    ref: "v0.1.0"
  });
  assert.equal(parseGithubReference("../local/path"), null);
  assert.equal(parseGithubReference("-bad/repo"), null);
  assert.equal(parseGithubReference("owner/repo with space"), null);
});

test("annotated tags resolve to their peeled commit", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const source = path.join(root, "source");
  const remote = path.join(root, "remote.git");
  await execFileAsync("git", ["init", "-q", source]);
  await writeTree(source, {
    "SKILL.md": "---\nname: tag-test\ndescription: Annotated tag fixture.\n---\n"
  });
  const identity = [
    "-c",
    "user.name=SkillQuarantine Test",
    "-c",
    "user.email=skillquarantine@example.invalid"
  ];
  await git([...identity, "add", "SKILL.md"], source);
  await git([...identity, "commit", "-q", "-m", "fixture"], source);
  await git([...identity, "tag", "-a", "v0.1.1", "-m", "annotated fixture"], source);
  const commit = await git(["rev-parse", "HEAD"], source);
  const tagObject = await git(["rev-parse", "refs/tags/v0.1.1"], source);
  await execFileAsync("git", ["init", "--bare", "-q", remote]);
  await git(
    ["push", "-q", remote, "HEAD:refs/heads/main", "refs/tags/v0.1.1"],
    source
  );

  assert.notEqual(commit, tagObject);
  for (const ref of ["v0.1.1", "refs/tags/v0.1.1"]) {
    const resolved = await resolveGithubRef("example", "fixture", ref, {
      repositoryUrl: remote
    });
    assert.equal(resolved.commit, commit);
    assert.equal(resolved.resolvedRef, "refs/tags/v0.1.1");
    assert.equal(resolved.requestedRef, ref);
  }
});

test("CLI enforces risk exit codes, JSON output, approval, verification, and tamper exit 2", async (t) => {
  const root = await makeTempDir();
  await cleanupTemp(t, root);
  const env = {
    SKILLQUARANTINE_HOME: path.join(root, "home")
  };
  const rules = await runCli(["rules", "--json"], { env });
  assert.equal(rules.exitCode, 0);
  assert.ok(JSON.parse(rules.stdout).some((rule) => rule.id === "SQ003"));

  const risky = await runCli(
    ["examine", riskyExample, "--json", "--fail-on", "high"],
    { env }
  );
  assert.equal(risky.exitCode, 2);
  const riskyManifest = JSON.parse(risky.stdout);
  assert.equal(riskyManifest.summary.requiresRiskApproval, true);

  const clean = await runCli(["examine", cleanExample, "--json"], { env });
  assert.equal(clean.exitCode, 0);
  const cleanManifest = JSON.parse(clean.stdout);
  const destination = path.join(root, "skills");

  const badInstall = await runCli(
    [
      "install",
      cleanManifest.id,
      "--dest",
      destination,
      "--approve",
      "sq1_00000000000000000000000000000000"
    ],
    { env }
  );
  assert.equal(badInstall.exitCode, 2);
  assert.match(badInstall.stderr, /requires --approve/);

  const install = await runCli(
    [
      "install",
      cleanManifest.id,
      "--dest",
      destination,
      "--approve",
      cleanManifest.id,
      "--json"
    ],
    { env }
  );
  assert.equal(install.exitCode, 0);
  assert.equal(JSON.parse(install.stdout).manifestId, cleanManifest.id);

  const verify = await runCli(["verify", "--dest", destination, "--json"], { env });
  assert.equal(verify.exitCode, 0);
  assert.equal(JSON.parse(verify.stdout).ok, true);

  await writeFile(
    path.join(destination, "release-checklist", "unexpected.md"),
    "not in the approval\n"
  );
  const tampered = await runCli(["verify", "--dest", destination, "--json"], { env });
  assert.equal(tampered.exitCode, 2);
  const verified = JSON.parse(tampered.stdout);
  assert.equal(verified.ok, false);
  assert.ok(verified.results[0].issues.some((issue) => issue.code === "added"));

  const diff = await runCli(
    ["diff", cleanManifest.id, riskyManifest.id, "--json", "--fail-on-risk"],
    { env }
  );
  assert.equal(diff.exitCode, 2);
  assert.equal(JSON.parse(diff.stdout).requiresReview, true);
});
