import { TOOL_VERSION } from "./manifest.mjs";
import { RULES } from "./analyzer.mjs";
import { diffManifests } from "./diff.mjs";
import { SkillQuarantineError, UsageError } from "./errors.mjs";
import {
  installSkill,
  uninstallSkill,
  verifyInstalledSkills
} from "./install.mjs";
import { loadManifest } from "./store.mjs";
import {
  normalizeSeverity,
  severityRank
} from "./util.mjs";
import { examineSource } from "./workflow.mjs";

const HELP = `SkillQuarantine ${TOOL_VERSION}
Quarantine and inspect third-party Agent Skills before installation.

Usage:
  skillquarantine examine <local-dir | owner/repo[@ref]> [options]
  skillquarantine show <manifest-id> [--json]
  skillquarantine diff <old-manifest-id> <new-manifest-id> [--json] [--fail-on-risk]
  skillquarantine install <manifest-id> --dest <skills-dir> --approve <manifest-id>
                    [--allow-code] [--accept-risk <manifest-id>] [--name <name>] [--json]
  skillquarantine verify --dest <skills-dir> [--name <name>] [--json]
  skillquarantine uninstall <name> --dest <skills-dir> --approve <manifest-id> [--json]
  skillquarantine rules [--json]

Examine options:
  --ref <ref>             GitHub branch, tag, or commit
  --path <subdir>         Skill directory inside a GitHub repository
  --fail-on <severity>    Exit 2 if a finding reaches info|low|medium|high|critical
  --json                  Print machine-readable JSON

Install gates:
  Executable, binary, or lifecycle content requires --allow-code.
  High or critical static findings require --accept-risk <exact-manifest-id>.
  Installation always requires --approve <exact-manifest-id>.

Environment:
  SKILLQUARANTINE_HOME          Quarantine directory (default: ~/.skillquarantine)

Static signals support review; they do not prove that a skill is safe.
`;

function parseOptions(tokens, schema) {
  const output = { positional: [] };
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (!token.startsWith("--")) {
      output.positional.push(token);
      continue;
    }
    const equals = token.indexOf("=");
    const name = equals === -1 ? token.slice(2) : token.slice(2, equals);
    const inlineValue = equals === -1 ? null : token.slice(equals + 1);
    const type = schema[name];
    if (!type) {
      throw new UsageError(`Unknown option: --${name}`);
    }
    if (Object.hasOwn(output, name.replaceAll("-", "_"))) {
      throw new UsageError(`Option specified more than once: --${name}`);
    }
    const key = name.replaceAll("-", "_");
    if (type === "boolean") {
      if (inlineValue !== null) {
        throw new UsageError(`--${name} does not take a value`);
      }
      output[key] = true;
      continue;
    }
    let value = inlineValue;
    if (value === null) {
      index += 1;
      if (index >= tokens.length || tokens[index].startsWith("--")) {
        throw new UsageError(`--${name} requires a value`);
      }
      value = tokens[index];
    }
    if (value.length === 0) {
      throw new UsageError(`--${name} requires a non-empty value`);
    }
    output[key] = value;
  }
  return output;
}

function requirePositional(options, count, usage) {
  if (options.positional.length !== count) {
    throw new UsageError(usage);
  }
}

function printJson(value) {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function severityLine(summary) {
  const counts = summary.severityCounts;
  return `critical=${counts.critical} high=${counts.high} medium=${counts.medium} low=${counts.low} info=${counts.info}`;
}

function printManifest(manifest) {
  const lines = [];
  lines.push(`Manifest: ${manifest.id}`);
  lines.push(`Skill: ${manifest.skill.name || "(missing)"}${manifest.skill.description ? ` - ${manifest.skill.description}` : ""}`);
  const source =
    manifest.source.type === "github"
      ? `${manifest.source.repository}@${manifest.source.commit}${manifest.source.path ? `:${manifest.source.path}` : ""}`
      : "local directory (portable path omitted)";
  lines.push(`Source: ${source}`);
  lines.push(
    `Files: ${manifest.summary.fileCount}, ${manifest.summary.totalBytes} bytes, active=${manifest.summary.codeFiles.length}`
  );
  lines.push(
    `Capabilities: ${manifest.capabilities.length ? manifest.capabilities.join(", ") : "none detected"}`
  );
  lines.push(`Static risk level: ${manifest.summary.riskLevel} (${severityLine(manifest.summary)})`);
  lines.push(`Recommendation: ${manifest.summary.recommendation}`);
  lines.push(
    `Install gates: approve=${manifest.id}; code-consent=${manifest.summary.requiresCodeConsent}; risk-approval=${manifest.summary.requiresRiskApproval}`
  );
  lines.push(`Findings: ${manifest.findings.length}`);
  for (const item of manifest.findings) {
    const location = item.line > 0 ? `${item.file}:${item.line}` : item.file;
    lines.push(`  [${item.severity}] ${item.ruleId} ${item.title}`);
    lines.push(`    at ${location}`);
    if (item.excerpt) {
      lines.push(`    excerpt: ${item.excerpt}`);
    }
    lines.push(`    ${item.message}`);
  }
  lines.push(`Statement: ${manifest.summary.statement}`);
  process.stdout.write(`${lines.join("\n")}\n`);
}

function printRules(rules) {
  const lines = rules.map(
    (rule) => `${rule.id} [${rule.severity}] ${rule.title} (${rule.category})`
  );
  process.stdout.write(`${lines.join("\n")}\n`);
}

function printDiff(result) {
  const lines = [];
  lines.push(`Before: ${result.before.id} (${result.before.riskLevel})`);
  lines.push(`After:  ${result.after.id} (${result.after.riskLevel})`);
  lines.push(`Files added: ${result.added.length}`);
  for (const item of result.added) {
    lines.push(`  + ${item.path} [${item.kind}${item.executable ? ", active" : ""}]`);
  }
  lines.push(`Files removed: ${result.removed.length}`);
  for (const item of result.removed) {
    lines.push(`  - ${item.path}`);
  }
  lines.push(`Files changed: ${result.changed.length}`);
  for (const item of result.changed) {
    const transition = `${item.before.kind}${item.before.executable ? "/active" : ""} -> ${item.after.kind}${item.after.executable ? "/active" : ""}`;
    lines.push(`  ~ ${item.path} (${transition})`);
  }
  lines.push(
    `Capabilities added: ${result.capabilities.added.length ? result.capabilities.added.join(", ") : "none"}`
  );
  lines.push(
    `Capabilities removed: ${result.capabilities.removed.length ? result.capabilities.removed.join(", ") : "none"}`
  );
  lines.push(`New high-risk findings: ${result.newHighRiskFindings.length}`);
  lines.push(
    `Review required: ${result.requiresReview ? "yes" : "no"} (active content added: ${result.addsActiveContent ? "yes" : "no"})`
  );
  process.stdout.write(`${lines.join("\n")}\n`);
}

function printInstall(result) {
  process.stdout.write(
    `Installed ${result.name} from ${result.manifest.id} at ${result.target}\n` +
      `Code consent: ${result.allowCode ? "yes" : "no"}; risk acceptance: ${result.acceptedRisk ? "yes" : "no"}\n`
  );
}

function printVerify(result) {
  if (result.results.length === 0) {
    process.stdout.write(`No managed skills found under ${result.destination}\n`);
    return;
  }
  for (const item of result.results) {
    if (item.ok) {
      process.stdout.write(`OK ${item.name} ${item.id}\n`);
      continue;
    }
    process.stdout.write(`FAILED ${item.name}${item.id ? ` ${item.id}` : ""}\n`);
    for (const issue of item.issues) {
      process.stdout.write(`  [${issue.code}] ${issue.path}: ${issue.detail}\n`);
    }
  }
}

async function commandRules(tokens) {
  const options = parseOptions(tokens, { json: "boolean" });
  requirePositional(options, 0, "Usage: skillquarantine rules [--json]");
  if (options.json) {
    printJson(RULES);
  } else {
    printRules(RULES);
  }
  return 0;
}

async function commandExamine(tokens) {
  const options = parseOptions(tokens, {
    ref: "value",
    path: "value",
    "fail-on": "value",
    json: "boolean"
  });
  requirePositional(
    options,
    1,
    "Usage: skillquarantine examine <local-dir | owner/repo[@ref]> [options]"
  );
  const failOn = options.fail_on ? normalizeSeverity(options.fail_on) : null;
  const result = await examineSource(options.positional[0], {
    ref: options.ref,
    subdirectory: options.path
  });
  if (options.json) {
    printJson(result.manifest);
  } else {
    printManifest(result.manifest);
  }
  if (
    failOn &&
    result.manifest.findings.some(
      (item) => severityRank(item.severity) >= severityRank(failOn)
    )
  ) {
    return 2;
  }
  return 0;
}

async function commandShow(tokens) {
  const options = parseOptions(tokens, { json: "boolean" });
  requirePositional(options, 1, "Usage: skillquarantine show <manifest-id> [--json]");
  const manifest = await loadManifest(options.positional[0]);
  if (options.json) {
    printJson(manifest);
  } else {
    printManifest(manifest);
  }
  return 0;
}

async function commandDiff(tokens) {
  const options = parseOptions(tokens, {
    json: "boolean",
    "fail-on-risk": "boolean"
  });
  requirePositional(
    options,
    2,
    "Usage: skillquarantine diff <old-manifest-id> <new-manifest-id> [--json]"
  );
  const before = await loadManifest(options.positional[0]);
  const after = await loadManifest(options.positional[1]);
  const result = diffManifests(before, after);
  if (options.json) {
    printJson(result);
  } else {
    printDiff(result);
  }
  return options.fail_on_risk && result.requiresReview ? 2 : 0;
}

async function commandInstall(tokens) {
  const options = parseOptions(tokens, {
    dest: "value",
    approve: "value",
    "allow-code": "boolean",
    "accept-risk": "value",
    name: "value",
    json: "boolean"
  });
  requirePositional(
    options,
    1,
    "Usage: skillquarantine install <manifest-id> --dest <skills-dir> --approve <manifest-id>"
  );
  if (!options.dest) {
    throw new UsageError("install requires --dest <skills-dir>");
  }
  const result = await installSkill({
    id: options.positional[0],
    dest: options.dest,
    approve: options.approve,
    allowCode: Boolean(options.allow_code),
    acceptRisk: options.accept_risk,
    name: options.name
  });
  if (options.json) {
    printJson({
      name: result.name,
      destination: result.destination,
      target: result.target,
      manifestId: result.manifest.id,
      contentDigest: result.manifest.contentDigest,
      allowCode: result.allowCode,
      acceptedRisk: result.acceptedRisk
    });
  } else {
    printInstall(result);
  }
  return 0;
}

async function commandVerify(tokens) {
  const options = parseOptions(tokens, {
    dest: "value",
    name: "value",
    json: "boolean"
  });
  requirePositional(options, 0, "Usage: skillquarantine verify --dest <skills-dir> [--name <name>]");
  if (!options.dest) {
    throw new UsageError("verify requires --dest <skills-dir>");
  }
  const result = await verifyInstalledSkills(options.dest, { name: options.name });
  if (options.json) {
    printJson(result);
  } else {
    printVerify(result);
  }
  return result.ok ? 0 : 2;
}

async function commandUninstall(tokens) {
  const options = parseOptions(tokens, {
    dest: "value",
    approve: "value",
    json: "boolean"
  });
  requirePositional(
    options,
    1,
    "Usage: skillquarantine uninstall <name> --dest <skills-dir> --approve <manifest-id>"
  );
  if (!options.dest || !options.approve) {
    throw new UsageError("uninstall requires --dest and --approve");
  }
  const result = await uninstallSkill({
    name: options.positional[0],
    dest: options.dest,
    approve: options.approve
  });
  if (options.json) {
    printJson(result);
  } else {
    process.stdout.write(`Uninstalled ${result.name} (${result.removedId}) from ${result.destination}\n`);
  }
  return 0;
}

export async function main(argv) {
  try {
    if (argv.length === 0 || argv[0] === "--help" || argv[0] === "-h" || argv[0] === "help") {
      process.stdout.write(HELP);
      return 0;
    }
    if (argv[0] === "--version" || argv[0] === "-v") {
      process.stdout.write(`${TOOL_VERSION}\n`);
      return 0;
    }
    const [command, ...tokens] = argv;
    switch (command) {
      case "rules":
        return await commandRules(tokens);
      case "examine":
        return await commandExamine(tokens);
      case "show":
        return await commandShow(tokens);
      case "diff":
        return await commandDiff(tokens);
      case "install":
        return await commandInstall(tokens);
      case "verify":
        return await commandVerify(tokens);
      case "uninstall":
        return await commandUninstall(tokens);
      default:
        throw new UsageError(`Unknown command: ${command}`);
    }
  } catch (error) {
    if (error instanceof SkillQuarantineError) {
      process.stderr.write(`skillquarantine: error: ${error.message}\n`);
      return error.exitCode;
    }
    process.stderr.write(`skillquarantine: unexpected error: ${error?.message || String(error)}\n`);
    if (process.env.SKILLQUARANTINE_DEBUG && error?.stack) {
      process.stderr.write(`${error.stack}\n`);
    }
    return 1;
  }
}
