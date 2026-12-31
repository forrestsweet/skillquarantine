import assert from "node:assert/strict";
import { access, mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import { resolveActionSource, runAction } from "../action/run.mjs";
import { cleanExample, projectRoot, riskyExample } from "./helpers.mjs";

function actionEnvironment(source, runnerTemp, overrides = {}) {
  return {
    GITHUB_WORKSPACE: projectRoot,
    RUNNER_TEMP: runnerTemp,
    GITHUB_OUTPUT: path.join(runnerTemp, "github-output.txt"),
    GITHUB_STEP_SUMMARY: path.join(runnerTemp, "step-summary.md"),
    INPUT_SOURCE: source,
    INPUT_REF: "",
    INPUT_PATH: "",
    "INPUT_FAIL-ON": "high",
    INPUT_SUMMARY: "true",
    ...overrides
  };
}

test("action examines a clean workspace skill and writes outputs and a summary", async () => {
  const temporary = await mkdtemp(path.join(os.tmpdir(), "skillquarantine-action-"));
  try {
    const runnerTemp = path.join(temporary, "runner");
    await mkdir(runnerTemp, { recursive: true });
    const relativeSource = path.relative(projectRoot, cleanExample);
    const environment = actionEnvironment(relativeSource, runnerTemp);

    const result = await runAction(environment);

    assert.equal(result.exitCode, 0);
    assert.equal(result.outputs.failed, "false");
    assert.equal(result.outputs["exit-code"], "0");
    assert.equal(result.outputs["finding-count"], "0");
    assert.match(result.outputs["manifest-id"], /^sq1_[0-9a-f]{32}$/);
    await access(result.paths.json);

    const manifest = JSON.parse(await readFile(result.paths.json, "utf8"));
    assert.equal(manifest.id, result.outputs["manifest-id"]);
    assert.equal(manifest.source.type, "local");
    assert.match(await readFile(environment.GITHUB_OUTPUT, "utf8"), /^failed=false$/m);
    const summary = await readFile(environment.GITHUB_STEP_SUMMARY, "utf8");
    assert.match(summary, /## SkillQuarantine review/);
    assert.match(summary, /No static findings were reported\./);
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});

test("action exits 2 when static findings meet fail-on and can be switched to report-only", async () => {
  const temporary = await mkdtemp(path.join(os.tmpdir(), "skillquarantine-action-risk-"));
  try {
    const runnerTemp = path.join(temporary, "runner");
    await mkdir(runnerTemp, { recursive: true });
    const relativeSource = path.relative(projectRoot, riskyExample);

    const gated = await runAction(actionEnvironment(relativeSource, runnerTemp));
    assert.equal(gated.exitCode, 2);
    assert.equal(gated.outputs.failed, "true");
    assert.match(gated.outputs["risk-level"], /high|critical/);
    assert.ok(Number(gated.outputs["finding-count"]) > 0);

    const reportOnlyEnvironment = actionEnvironment(relativeSource, runnerTemp, {
      "INPUT_FAIL-ON": "none",
      INPUT_SUMMARY: "false",
      GITHUB_OUTPUT: path.join(runnerTemp, "report-only-output.txt"),
      GITHUB_STEP_SUMMARY: path.join(runnerTemp, "report-only-summary.md")
    });
    const reportOnly = await runAction(reportOnlyEnvironment);
    assert.equal(reportOnly.exitCode, 0);
    assert.equal(reportOnly.outputs.failed, "false");
    await assert.rejects(access(reportOnlyEnvironment.GITHUB_STEP_SUMMARY));
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});

test("action resolves GitHub source, ref, and subdirectory without a shell", () => {
  assert.deepEqual(
    resolveActionSource({
      GITHUB_WORKSPACE: projectRoot,
      INPUT_SOURCE: "vendor/example-skill@v1.2.3",
      INPUT_REF: "",
      INPUT_PATH: "skills/demo"
    }),
    {
      value: "vendor/example-skill@v1.2.3",
      options: { subdirectory: "skills/demo" }
    }
  );
  assert.deepEqual(
    resolveActionSource({
      GITHUB_WORKSPACE: projectRoot,
      INPUT_SOURCE: "vendor/example-skill",
      INPUT_REF: "refs/tags/v2.0.0",
      INPUT_PATH: ""
    }),
    {
      value: "vendor/example-skill",
      options: { ref: "refs/tags/v2.0.0" }
    }
  );
});

test("action rejects duplicate refs, invalid severity, and workspace escapes", async () => {
  assert.throws(
    () =>
      resolveActionSource({
        GITHUB_WORKSPACE: projectRoot,
        INPUT_SOURCE: "vendor/example-skill@v1",
        INPUT_REF: "v2",
        INPUT_PATH: ""
      }),
    /not both/
  );
  assert.throws(
    () =>
      resolveActionSource({
        GITHUB_WORKSPACE: projectRoot,
        INPUT_SOURCE: "../outside",
        INPUT_REF: "",
        INPUT_PATH: ""
      }),
    /must stay inside GITHUB_WORKSPACE/
  );

  const temporary = await mkdtemp(path.join(os.tmpdir(), "skillquarantine-action-invalid-"));
  try {
    await mkdir(path.join(temporary, "runner"), { recursive: true });
    await assert.rejects(
      runAction(
        actionEnvironment(
          path.relative(projectRoot, cleanExample),
          path.join(temporary, "runner"),
          { "INPUT_FAIL-ON": "severe" }
        )
      ),
      /Severity must be/
    );
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});
