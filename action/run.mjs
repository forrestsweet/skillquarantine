#!/usr/bin/env node

import { appendFile, mkdir, mkdtemp, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseGithubReference } from "../src/source.mjs";
import { normalizeSeverity, severityRank } from "../src/util.mjs";
import { examineSource } from "../src/workflow.mjs";
import { TOOL_VERSION } from "../src/manifest.mjs";

function readInput(environment, name, fallback = "") {
  const key = `INPUT_${name.replace(/ /g, "_").toUpperCase()}`;
  const value = environment[key];
  return value === undefined ? fallback : String(value).trim();
}

export function parseBoolean(value, label) {
  const normalized = String(value).trim().toLowerCase();
  if (["true", "1", "yes"].includes(normalized)) return true;
  if (["false", "0", "no"].includes(normalized)) return false;
  throw new Error(`${label} must be true or false.`);
}

function resolveWorkspacePath(workspace, inputPath) {
  const root = path.resolve(workspace || process.cwd());
  const resolved = path.resolve(root, inputPath);
  const relative = path.relative(root, resolved);
  if (
    relative === ".." ||
    relative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relative)
  ) {
    throw new Error("source must stay inside GITHUB_WORKSPACE when it is a local path.");
  }
  return resolved;
}

export function resolveActionSource(environment = process.env) {
  const workspace = path.resolve(environment.GITHUB_WORKSPACE || process.cwd());
  const source = readInput(environment, "source");
  const ref = readInput(environment, "ref");
  const subdirectory = readInput(environment, "path");
  if (!source) {
    throw new Error("source is required.");
  }

  const github = parseGithubReference(source);
  if (github) {
    if (github.ref && ref) {
      throw new Error("specify ref either in source owner/repo@ref or in the ref input, not both.");
    }
    return {
      value: source,
      options: {
        ...(ref ? { ref } : {}),
        ...(subdirectory ? { subdirectory } : {})
      }
    };
  }

  if (ref) {
    throw new Error("ref can only be used with a GitHub owner/repo source.");
  }
  if (subdirectory) {
    throw new Error("path can only be used with a GitHub owner/repo source.");
  }
  return {
    value: resolveWorkspacePath(workspace, source),
    options: {}
  };
}

function oneLine(value) {
  return String(value).replace(/[\r\n]+/g, " ").trim();
}

function formatSummary(manifest, failOn, failed) {
  const source =
    manifest.source.type === "github"
      ? `GitHub commit \`${manifest.source.commit}\``
      : "Local workspace directory";
  const lines = [
    "## SkillQuarantine review",
    "",
    `- Manifest: \`${manifest.id}\``,
    `- Source: ${source}`,
    `- Files: ${manifest.summary.fileCount}`,
    `- Total bytes: ${manifest.summary.totalBytes}`,
    `- Static risk level: **${manifest.summary.riskLevel}**`,
    `- Findings: ${manifest.findings.length}`,
    `- Code consent required: ${manifest.summary.requiresCodeConsent ? "yes" : "no"}`,
    `- High-risk approval required: ${manifest.summary.requiresRiskApproval ? "yes" : "no"}`,
    `- Gate: fail on \`${failOn}\` (${failed ? "threshold met" : "not met"})`,
    "",
    "### Static findings",
    ""
  ];

  if (manifest.findings.length === 0) {
    lines.push("No static findings were reported.");
  } else {
    for (const finding of manifest.findings) {
      lines.push(
        `- **${finding.severity}** \`${oneLine(finding.ruleId)}\`: ${oneLine(finding.title)}`
      );
    }
  }

  lines.push(
    "",
    "Static signals support review and do not prove that a skill is safe. SkillQuarantine inspection does not execute skill files."
  );
  return `${lines.join("\n")}\n`;
}

function outputValues(manifest, exitCode, jsonPath, failOn, failed) {
  return {
    "manifest-id": manifest.id,
    "risk-level": manifest.summary.riskLevel,
    "finding-count": String(manifest.findings.length),
    "requires-code-consent": String(manifest.summary.requiresCodeConsent),
    "requires-risk-approval": String(manifest.summary.requiresRiskApproval),
    recommendation: manifest.summary.recommendation,
    "fail-on": failOn,
    failed: String(failed),
    "exit-code": String(exitCode),
    "manifest-json": jsonPath
  };
}

async function appendOutputs(environment, values) {
  if (!environment.GITHUB_OUTPUT) return;
  const lines = [];
  for (const [name, value] of Object.entries(values)) {
    const text = String(value);
    if (/[\r\n]/.test(text)) {
      throw new Error(`Action output ${name} cannot contain a newline.`);
    }
    lines.push(`${name}=${text}`);
  }
  await appendFile(environment.GITHUB_OUTPUT, `${lines.join("\n")}\n`, "utf8");
}

export async function runAction(environment = process.env, dependencies = {}) {
  const source = resolveActionSource(environment);
  const failOnInput = readInput(environment, "fail-on", "high").toLowerCase();
  const failOn = failOnInput === "none" ? "none" : normalizeSeverity(failOnInput);
  const shouldWriteSummary = parseBoolean(
    readInput(environment, "summary", "true"),
    "summary"
  );

  const runnerTemp = environment.RUNNER_TEMP || os.tmpdir();
  await mkdir(runnerTemp, { recursive: true });
  const quarantineHome =
    environment.SKILLQUARANTINE_HOME || path.join(runnerTemp, "skillquarantine-home");
  await mkdir(quarantineHome, { recursive: true });

  const examine = dependencies.examine || examineSource;
  const result = await examine(source.value, source.options, {
    ...environment,
    SKILLQUARANTINE_HOME: quarantineHome
  });
  const manifest = result.manifest;

  const failed =
    failOn !== "none" &&
    manifest.findings.some(
      (item) => severityRank(item.severity) >= severityRank(failOn)
    );
  const exitCode = failed ? 2 : 0;

  const reportDirectory = await mkdtemp(
    path.join(runnerTemp, "skillquarantine-action-")
  );
  const jsonPath = path.join(reportDirectory, "manifest.json");
  await writeFile(jsonPath, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

  if (shouldWriteSummary && environment.GITHUB_STEP_SUMMARY) {
    await appendFile(
      environment.GITHUB_STEP_SUMMARY,
      formatSummary(manifest, failOn, failed),
      "utf8"
    );
  }

  const outputs = outputValues(manifest, exitCode, jsonPath, failOn, failed);
  await appendOutputs(environment, outputs);

  console.log(
    `SkillQuarantine ${TOOL_VERSION}: ${manifest.id}; static risk ${manifest.summary.riskLevel}; ${manifest.findings.length} finding(s).`
  );
  console.log(`Manifest JSON: ${jsonPath}`);
  if (failed) {
    console.log(`Static findings met the fail-on threshold "${failOn}"; exit code 2.`);
  }

  return {
    exitCode,
    manifest,
    paths: { json: jsonPath },
    outputs
  };
}

const invokedPath = process.argv[1] ? path.resolve(process.argv[1]) : "";
const modulePath = fileURLToPath(import.meta.url);

if (invokedPath === modulePath) {
  try {
    const result = await runAction();
    process.exitCode = result.exitCode;
  } catch (error) {
    const message = oneLine(error?.message || error);
    console.error(`skillquarantine action: ${message}`);
    process.exitCode =
      Number.isInteger(error?.exitCode) && error.exitCode !== 0
        ? error.exitCode
        : 1;
  }
}
