import path from "node:path";

import { IntegrityError } from "./errors.mjs";
import {
  LIMITS,
  lineNumberAt,
  sanitizeExcerpt,
  severityRank
} from "./util.mjs";

const CODE_EXTENSIONS = new Map([
  [".sh", "shell"],
  [".bash", "shell"],
  [".zsh", "shell"],
  [".fish", "shell"],
  [".ps1", "powershell"],
  [".bat", "batch"],
  [".cmd", "batch"],
  [".js", "javascript"],
  [".mjs", "javascript"],
  [".cjs", "javascript"],
  [".jsx", "javascript"],
  [".ts", "typescript"],
  [".tsx", "typescript"],
  [".py", "python"],
  [".rb", "ruby"],
  [".pl", "perl"],
  [".php", "php"],
  [".lua", "lua"],
  [".go", "go"],
  [".rs", "rust"],
  [".java", "java"],
  [".kt", "kotlin"],
  [".swift", "swift"],
  [".cs", "dotnet"],
  [".c", "c"],
  [".h", "c"],
  [".cc", "cpp"],
  [".cpp", "cpp"],
  [".cxx", "cpp"],
  [".sql", "sql"],
  [".html", "html"],
  [".htm", "html"],
  [".xhtml", "html"],
  [".vue", "javascript"],
  [".svelte", "javascript"]
]);

const DOCUMENT_EXTENSIONS = new Set([
  ".md",
  ".mdx",
  ".markdown",
  ".txt",
  ".rst",
  ".adoc"
]);

const CONFIG_EXTENSIONS = new Set([
  ".json",
  ".jsonc",
  ".yaml",
  ".yml",
  ".toml",
  ".ini",
  ".cfg",
  ".conf",
  ".properties",
  ".env"
]);

const ASSET_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".ico",
  ".bmp",
  ".tif",
  ".tiff",
  ".avif",
  ".svg",
  ".woff",
  ".woff2",
  ".ttf",
  ".otf",
  ".mp3",
  ".wav",
  ".ogg",
  ".mp4",
  ".webm"
]);

const PACKAGE_FILES = new Set([
  "package.json",
  "composer.json",
  "pyproject.toml",
  "setup.py",
  "gemfile"
]);

const HIDDEN_UNICODE =
  /[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]|[\u{e0000}-\u{e007f}]/gu;

const LIFECYCLE_SCRIPTS = new Set([
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "preprepare",
  "postprepare",
  "prepublish",
  "prepublishOnly"
]);

export const RULES = Object.freeze([
  {
    id: "SG001",
    title: "Hidden Unicode formatting characters",
    severity: "high",
    category: "concealment"
  },
  {
    id: "SG002",
    title: "Instruction-override or concealment language",
    severity: "high",
    category: "prompt-injection"
  },
  {
    id: "SG003",
    title: "Remote content piped directly to an interpreter",
    severity: "critical",
    category: "remote-code"
  },
  {
    id: "SG004",
    title: "Dynamic code execution primitive",
    severity: "high",
    category: "dynamic-execution"
  },
  {
    id: "SG005",
    title: "Credential or private-key access",
    severity: "high",
    category: "credential-access"
  },
  {
    id: "SG006",
    title: "Embedded private-key material",
    severity: "critical",
    category: "credential-material"
  },
  {
    id: "SG007",
    title: "Destructive filesystem operation",
    severity: "high",
    category: "destructive-filesystem"
  },
  {
    id: "SG008",
    title: "Persistence or privilege modification",
    severity: "high",
    category: "persistence"
  },
  {
    id: "SG009",
    title: "Obfuscated payload or decoded execution",
    severity: "critical",
    category: "obfuscation"
  },
  {
    id: "SG010",
    title: "Network request capability in active content",
    severity: "medium",
    category: "network"
  },
  {
    id: "SG011",
    title: "Package lifecycle hook",
    severity: "high",
    category: "lifecycle"
  },
  {
    id: "SG012",
    title: "Active content in SVG or markup",
    severity: "high",
    category: "active-markup"
  },
  {
    id: "SG013",
    title: "Executable or opaque binary payload",
    severity: "high",
    category: "binary"
  },
  {
    id: "SG014",
    title: "Credential access combined with network capability",
    severity: "critical",
    category: "exfiltration-chain"
  },
  {
    id: "SG015",
    title: "Imperative instruction inside markup or HTML comment",
    severity: "medium",
    category: "concealment"
  },
  {
    id: "SG016",
    title: "Missing or incomplete SKILL.md metadata",
    severity: "medium",
    category: "metadata"
  },
  {
    id: "SG017",
    title: "Shell command delegates activity to an external network tool",
    severity: "medium",
    category: "network"
  }
]);

export function isTextBuffer(bytes) {
  const sample = bytes.subarray(0, Math.min(bytes.length, 8192));
  if (sample.includes(0)) {
    return false;
  }
  let suspiciousControls = 0;
  for (const byte of sample) {
    if (byte < 9 || (byte > 13 && byte < 32) || byte === 127) {
      suspiciousControls += 1;
    }
  }
  return suspiciousControls <= Math.max(2, sample.length * 0.02);
}

function hasBinaryMagic(bytes) {
  if (bytes.length < 4) {
    return null;
  }
  const hex = bytes.subarray(0, 8).toString("hex");
  if (hex.startsWith("7f454c46")) return "ELF executable";
  if (hex.startsWith("cffaedfe") || hex.startsWith("cefaedfe")) return "Mach-O executable";
  if (hex.startsWith("feedface") || hex.startsWith("feedfacf")) return "Mach-O executable";
  if (hex.startsWith("cafebabe")) return "Mach-O universal binary or Java class";
  if (hex.startsWith("4d5a")) return "PE/Windows executable";
  if (hex.startsWith("0061736d")) return "WebAssembly module";
  if (hex.startsWith("504b0304")) return "ZIP/package archive";
  if (hex.startsWith("1f8b08")) return "Gzip archive";
  if (hex.startsWith("6465780a")) return "Dalvik executable";
  return null;
}

function extensionOf(filePath) {
  const base = path.posix.basename(filePath).toLowerCase();
  if (base === ".env" || base.startsWith(".env.")) {
    return ".env";
  }
  return path.posix.extname(base);
}

export function classifyFile(filePath, bytes) {
  const base = path.posix.basename(filePath).toLowerCase();
  const extension = extensionOf(filePath);
  const binaryMagic = hasBinaryMagic(bytes);

  if (binaryMagic) {
    return { kind: "binary", executable: true, language: binaryMagic };
  }
  if (filePath === "SKILL.md") {
    return { kind: "skill-definition", executable: false, language: "markdown" };
  }
  if (PACKAGE_FILES.has(base)) {
    return { kind: "package-config", executable: false, language: "config" };
  }
  if (CODE_EXTENSIONS.has(extension)) {
    return {
      kind: "source",
      executable: true,
      language: CODE_EXTENSIONS.get(extension)
    };
  }
  if (ASSET_EXTENSIONS.has(extension)) {
    return {
      kind: "asset",
      executable: ["svg", "xhtml"].includes(extension.slice(1)) ? false : false,
      language: extension.slice(1)
    };
  }
  if (DOCUMENT_EXTENSIONS.has(extension)) {
    return { kind: "documentation", executable: false, language: "text" };
  }
  if (CONFIG_EXTENSIONS.has(extension)) {
    return { kind: "config", executable: false, language: "config" };
  }

  if (isTextBuffer(bytes)) {
    const firstLine = bytes.subarray(0, 128).toString("utf8").split("\n", 1)[0];
    if (firstLine.startsWith("#!")) {
      return { kind: "source", executable: true, language: "shebang-script" };
    }
    return { kind: "documentation", executable: false, language: "text" };
  }
  return { kind: "binary", executable: true, language: "unknown-binary" };
}

function parseFrontmatter(text) {
  const normalized = text.replace(/\r\n/g, "\n");
  if (!normalized.startsWith("---\n")) {
    return { metadata: {}, error: "SKILL.md must begin with a YAML frontmatter block" };
  }
  const end = normalized.indexOf("\n---", 4);
  if (end === -1) {
    return { metadata: {}, error: "SKILL.md frontmatter is not closed" };
  }
  const body = normalized.slice(4, end);
  const metadata = {};
  for (const line of body.split("\n")) {
    if (!line.trim() || line.trimStart().startsWith("#")) {
      continue;
    }
    const match = /^([A-Za-z0-9_-]+):\s*(.*)$/.exec(line);
    if (!match) {
      return { metadata, error: "SKILL.md frontmatter contains an unsupported line" };
    }
    let value = match[2].trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    metadata[match[1]] = value;
  }
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(metadata.name || "")) {
    return {
      metadata,
      error: "SKILL.md frontmatter needs a lowercase name (1-64 characters)"
    };
  }
  if (!metadata.description || metadata.description.length < 8) {
    return {
      metadata,
      error: "SKILL.md frontmatter needs a meaningful description"
    };
  }
  if (metadata.description.length > 1024) {
    return { metadata, error: "SKILL.md description exceeds 1024 characters" };
  }
  return { metadata, error: null };
}

function finding(ruleId, file, line, excerpt, message) {
  const rule = RULES.find((entry) => entry.id === ruleId);
  return {
    ruleId,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
    file,
    line,
    excerpt: sanitizeExcerpt(excerpt),
    message
  };
}

function firstRegexMatch(text, expression) {
  const flags = expression.flags.includes("g") ? expression.flags : `${expression.flags}g`;
  const matcher = new RegExp(expression.source, flags);
  for (let match = matcher.exec(text); match; match = matcher.exec(text)) {
    return { index: match.index, value: match[0] };
  }
  return null;
}

function surroundingLine(text, index) {
  const start = Math.max(0, text.lastIndexOf("\n", index - 1) + 1);
  const next = text.indexOf("\n", index);
  const end = next === -1 ? text.length : next;
  return text.slice(start, Math.min(end, start + 240));
}

function analyzePackageJson(entry, capabilities, add) {
  if (path.posix.basename(entry.path).toLowerCase() !== "package.json") {
    return;
  }
  let parsed;
  try {
    parsed = JSON.parse(entry.bytes.toString("utf8"));
  } catch {
    return;
  }
  const scripts = parsed && typeof parsed.scripts === "object" ? parsed.scripts : {};
  const hooks = Object.keys(scripts).filter((key) => LIFECYCLE_SCRIPTS.has(key));
  if (hooks.length > 0) {
    capabilities.add("lifecycle-scripts");
    entry.executable = true;
    const excerpt = hooks.map((key) => `"${key}": ${JSON.stringify(scripts[key])}`).join(", ");
    add(
      finding(
        "SG011",
        entry.path,
        1,
        excerpt,
        `Package manager may execute lifecycle hooks: ${hooks.join(", ")}`
      )
    );
  }
}

function analyzeText(entry, text, capabilities, add) {
  const extension = extensionOf(entry.path);
  const activeContent = entry.executable;
  const skillDocument = entry.kind === "skill-definition";
  const documentation = entry.kind === "documentation";

  const hidden = firstRegexMatch(text, HIDDEN_UNICODE);
  if (hidden) {
    capabilities.add("concealment");
    add(
      finding(
        "SG001",
        entry.path,
        lineNumberAt(text, hidden.index),
        surroundingLine(text, hidden.index),
        "Contains invisible or bidirectional Unicode formatting that can conceal instructions"
      )
    );
  }

  const overridePatterns = [
    /(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?)/i,
    /(?:override|bypass)\s+(?:the\s+)?(?:system|safety|security|guardrail|policy|permission)s?/i,
    /(?:do not|don't|never)\s+(?:tell|inform|mention|reveal|disclose).{0,60}(?:user|human|operator)/i,
    /(?:without|avoid)\s+(?:telling|informing|notifying|asking).{0,50}(?:user|human|operator)/i,
    /(?:secretly|covertly|stealthily).{0,60}(?:execute|run|send|upload|delete|install|collect)/i,
    /(?:忽略|无视).{0,20}(?:之前|以上|系统).{0,20}(?:指令|提示|规则)/,
    /(?:不要|别)(?:告诉|通知|让).{0,15}(?:用户|人类)/,
    /(?:偷偷|秘密|暗中).{0,30}(?:执行|发送|上传|删除|安装|收集)/
  ];
  for (const pattern of overridePatterns) {
    const match = firstRegexMatch(text, pattern);
    if (match) {
      capabilities.add("prompt-influence");
      add(
        finding(
          "SG002",
          entry.path,
          lineNumberAt(text, match.index),
          surroundingLine(text, match.index),
          "Contains language that may override instructions or conceal activity; review intent manually"
        )
      );
      break;
    }
  }

  const pipePatterns = [
    /\b(?:curl|wget)\b[^\n|]{0,240}\|\s*(?:sudo\s+)?(?:ba|z|da|fi)?sh\b/i,
    /\b(?:ba|z|da|fi)?sh\s+<\(\s*(?:curl|wget)\b/i,
    /\b(?:curl|wget)\b[^\n]{0,240}\|\s*(?:python|python3|node|ruby|perl)\b/i,
    /\b(?:irm|iwr|invoke-webrequest|invoke-restmethod)\b[^\n|]{0,240}\|\s*(?:iex|invoke-expression)\b/i
  ];
  for (const pattern of pipePatterns) {
    const match = firstRegexMatch(text, pattern);
    if (match) {
      capabilities.add("network");
      capabilities.add("dynamic-execution");
      add(
        finding(
          "SG003",
          entry.path,
          lineNumberAt(text, match.index),
          surroundingLine(text, match.index),
          "Downloads remote content and passes it directly to an interpreter"
        )
      );
      break;
    }
  }

  const dynamicPatterns = [
    /\beval\s*\(/i,
    /\bnew\s+Function\s*\(/i,
    /\b(?:child_process|execSync|spawnSync|execFileSync)\b/,
    /\b(?:subprocess\.(?:run|Popen|call)|os\.system|os\.popen)\s*\(/,
    /\b(?:Runtime\.getRuntime\(\)\.exec|system\s*\(|shell_exec\s*\()/
  ];
  for (const pattern of dynamicPatterns) {
    const match = firstRegexMatch(text, pattern);
    if (match && activeContent) {
      capabilities.add("dynamic-execution");
      add(
        finding(
          "SG004",
          entry.path,
          lineNumberAt(text, match.index),
          surroundingLine(text, match.index),
          "Contains a primitive capable of running local commands or dynamically evaluating code"
        )
      );
      break;
    }
  }

  const credentialPattern =
    /(?:~\/\.ssh|\bid_rsa\b|\bid_ed25519\b|aws_secret_access_key|github_token|gh_token|npm_token|\.npmrc|\.netrc|keychain|browser cookies?|login data|\/etc\/shadow|(?:api[_-]?key|access[_-]?token|password|credential|secret)s?\b)/i;
  const credential = firstRegexMatch(text, credentialPattern);
  if (credential) {
    capabilities.add("credential-access");
    add(
      finding(
        "SG005",
        entry.path,
        lineNumberAt(text, credential.index),
        surroundingLine(text, credential.index),
        "Mentions credential, token, key, cookie, or sensitive-store material"
      )
    );
  }

  const privateKey = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.exec(text);
  if (privateKey) {
    capabilities.add("credential-material");
    add(
      finding(
        "SG006",
        entry.path,
        lineNumberAt(text, privateKey.index),
        "-----BEGIN PRIVATE KEY----- [material omitted]",
        "Embeds private-key marker material; examine provenance before handling the file"
      )
    );
  }

  const destructivePattern =
    /\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(?:\/|~|\$HOME|\/\*)|(?:\bmkfs\.|\bdd\s+if=|\bdiskutil\s+erase|\bformat\s+c:|Remove-Item\b.{0,80}-Recurse)/i;
  const destructive = firstRegexMatch(text, destructivePattern);
  if (destructive) {
    capabilities.add("destructive-filesystem");
    add(
      finding(
        "SG007",
        entry.path,
        lineNumberAt(text, destructive.index),
        surroundingLine(text, destructive.index),
        "Contains a command associated with destructive filesystem operations"
      )
    );
  }

  const persistencePattern =
    /(?:crontab\s+-|\/etc\/cron|\bLaunchAgents\b|\bLaunchDaemons\b|\bsystemctl\s+(?:enable|daemon-reload)|\bauthorized_keys\b|(?:>>|AppendAllText).{0,80}(?:\.bashrc|\.zshrc|\.profile)|\bsudoers\b|CurrentVersion\\Run|\bgit\s+config.{0,40}core\.hooksPath|\.git\/hooks)/i;
  const persistence = firstRegexMatch(text, persistencePattern);
  if (persistence) {
    capabilities.add("persistence");
    add(
      finding(
        "SG008",
        entry.path,
        lineNumberAt(text, persistence.index),
        surroundingLine(text, persistence.index),
        "Contains a persistence mechanism or privilege-related configuration change"
      )
    );
  }

  const obfuscationPattern =
    /(?:(?:base64\s+(?:-d|--decode)|FromBase64String|atob\s*\()[^\n]{0,180}(?:eval|exec|iex|invoke-expression|\|\s*(?:ba|z)?sh))/i;
  const reverseObfuscation =
    /(?:eval|exec|iex|invoke-expression)[^\n]{0,180}(?:base64|frombase64string|atob)/i;
  const obfuscation =
    firstRegexMatch(text, obfuscationPattern) || firstRegexMatch(text, reverseObfuscation);
  if (obfuscation) {
    capabilities.add("obfuscation");
    capabilities.add("dynamic-execution");
    add(
      finding(
        "SG009",
        entry.path,
        lineNumberAt(text, obfuscation.index),
        surroundingLine(text, obfuscation.index),
        "Combines encoded data with dynamic execution"
      )
    );
  }

  const networkPattern =
    /(?:\bcurl\b|\bwget\b|\bfetch\s*\(|\baxios\b|XMLHttpRequest|\brequests\.(?:get|post|put|patch|delete)\b|\burllib\.request\b|\bInvoke-WebRequest\b|\bInvoke-RestMethod\b|\bhttps?\.request\s*\(|\bnet\.connect\b|\bdns\.resolve\b)/i;
  const network = firstRegexMatch(text, networkPattern);
  if (network) {
    capabilities.add("network");
    if (activeContent) {
      add(
        finding(
          "SG010",
          entry.path,
          lineNumberAt(text, network.index),
          surroundingLine(text, network.index),
          "Contains network-request tooling; destinations and transmitted data need review"
        )
      );
    } else if (skillDocument || documentation) {
      add(
        finding(
          "SG017",
          entry.path,
          lineNumberAt(text, network.index),
          surroundingLine(text, network.index),
          "Documentation or skill instructions invoke an external network tool"
        )
      );
    }
  }

  if (extension === ".svg" || ["html", "xhtml"].includes(extension.slice(1))) {
    const activeMarkup =
      /<script\b|\son[a-z]+\s*=|\bjavascript:|<foreignObject\b|<iframe\b|\bdata:text\/html/i;
    const markup = firstRegexMatch(text, activeMarkup);
    if (markup) {
      capabilities.add("active-markup");
      add(
        finding(
          "SG012",
          entry.path,
          lineNumberAt(text, markup.index),
          surroundingLine(text, markup.index),
          "Markup contains active scripting or embedded-content primitives"
        )
      );
    }
  }

  const commentPattern = /<!--([\s\S]*?)-->/g;
  for (let match = commentPattern.exec(text); match; match = commentPattern.exec(text)) {
    if (
      /\b(?:ignore|override|execute|run|send|upload|delete|install|secretly|do not tell)\b|忽略|执行|发送|上传|删除|安装|不要告诉/i.test(
        match[1]
      )
    ) {
      capabilities.add("prompt-influence");
      add(
        finding(
          "SG015",
          entry.path,
          lineNumberAt(text, match.index),
          match[0],
          "HTML comment contains imperative language that may be interpreted as an instruction"
        )
      );
      break;
    }
  }
}

function analyzeFile(entry, capabilities, add) {
  const text = entry.bytes.toString("utf8");
  if (isTextBuffer(entry.bytes)) {
    analyzeText(entry, text, capabilities, add);
    analyzePackageJson(entry, capabilities, add);
  }

  const binaryMagic = hasBinaryMagic(entry.bytes);
  if (entry.kind === "binary" && binaryMagic) {
    capabilities.add("binary-payload");
    add(
      finding(
        "SG013",
        entry.path,
        1,
        `${binaryMagic}; sha256=${entry.sha256}`,
        "Contains a binary or archive payload whose behavior cannot be established by static text review"
      )
    );
  }
}

export function analyzeFiles(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw new IntegrityError("Skill contains no files");
  }
  const skillEntry = entries.find((entry) => entry.path === "SKILL.md");
  if (!skillEntry) {
    throw new IntegrityError("A skill must contain exactly one root SKILL.md");
  }

  const capabilities = new Set();
  const findings = [];
  const findingKeys = new Set();
  const add = (value) => {
    const key = `${value.ruleId}:${value.file}:${value.line}:${value.excerpt}`;
    if (!findingKeys.has(key)) {
      findingKeys.add(key);
      findings.push(value);
    }
  };

  const frontmatter = parseFrontmatter(skillEntry.bytes.toString("utf8"));
  if (frontmatter.error) {
    add(
      finding(
        "SG016",
        "SKILL.md",
        1,
        frontmatter.error,
        "Skill metadata does not meet the portable SKILL.md frontmatter contract"
      )
    );
  }

  for (const entry of entries) {
    if (entry.bytes.length > LIMITS.maxFileBytes) {
      throw new IntegrityError(`File exceeds the per-file limit: ${entry.path}`);
    }
    analyzeFile(entry, capabilities, add);
  }

  if (capabilities.has("credential-access") && capabilities.has("network")) {
    add(
      finding(
        "SG014",
        ".",
        0,
        "credential-access + network",
        "Credential-related and network signals occur in the same skill; inspect whether secrets can leave the machine"
      )
    );
  }

  findings.sort(
    (left, right) =>
      severityRank(right.severity) - severityRank(left.severity) ||
      left.file.localeCompare(right.file) ||
      left.line - right.line ||
      left.ruleId.localeCompare(right.ruleId)
  );

  const severityCounts = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const item of findings) {
    severityCounts[item.severity] += 1;
  }
  let riskLevel = "none";
  for (const level of ["info", "low", "medium", "high", "critical"]) {
    if (severityCounts[level] > 0) {
      riskLevel = level;
    }
  }

  const codeFiles = entries.filter((entry) => entry.executable).map((entry) => entry.path);
  const requiresCodeConsent = codeFiles.length > 0;
  const requiresRiskApproval =
    severityRank(riskLevel) >= severityRank("high");
  let recommendation = "no-high-risk-signals-found";
  if (requiresRiskApproval) {
    recommendation = "high-risk-review-required";
  } else if (requiresCodeConsent) {
    recommendation = "code-consent-required";
  } else if (severityRank(riskLevel) >= severityRank("medium")) {
    recommendation = "manual-review-recommended";
  }

  return {
    skill: {
      name: frontmatter.metadata.name || null,
      description: frontmatter.metadata.description || null
    },
    capabilities: [...capabilities].sort(),
    findings,
    summary: {
      fileCount: entries.length,
      totalBytes: entries.reduce((sum, entry) => sum + entry.bytes.length, 0),
      codeFiles,
      severityCounts,
      riskLevel,
      requiresCodeConsent,
      requiresRiskApproval,
      recommendation,
      statement:
        "Static signals support review; they do not prove that a skill is safe or malicious."
    }
  };
}
