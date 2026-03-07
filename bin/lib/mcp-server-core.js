#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

const { McpServer } = require("@modelcontextprotocol/sdk/server/mcp.js");
const { StdioServerTransport } = require("@modelcontextprotocol/sdk/server/stdio.js");
const z4 = require("zod/v4");
const {
  loadEnterprisePolicy,
  evaluateMutationPolicy,
  verifyGovernanceChain
} = require("./enterprise-controls.js");

const z = z4.z || z4;
const pkg = require("../../package.json");

const CLI_SCRIPT_PATH = path.join(__dirname, "..", "mcp-aws-manager.js");
const DEFAULT_TIMEOUT_SEC = 300;
const DEFAULT_STDIO_TEXT_LIMIT = 16000;
const DEFAULT_JSON_TEXT_LIMIT = 120000;
const DEFAULT_SURFACE = "all";
const DEFAULT_TOOL_MODEL = "gateway";
const DEFAULT_BINARY_NAME = "mcp-aws-manager-mcp";
const DEFAULT_SERVER_NAME = "mcp-aws-manager";
const DEFAULT_HELP_DESCRIPTION = "MCP stdio wrapper for the mcp-aws-manager CLI.";
const ENV_LOG_LEVEL = "LOG_LEVEL";
const ENV_WORKDIR_ALLOWLIST = "MCP_AWS_ALLOWED_WORKDIRS";
const ENV_ENTERPRISE_POLICY = "MCP_AWS_ENTERPRISE_POLICY";
const ENV_MUTATION_JOURNAL = "MCP_AWS_MUTATION_JOURNAL";
const ENV_GOVERNANCE_LOG = "MCP_AWS_GOVERNANCE_LOG";
const TOOL_RESPONSE_SCHEMA_VERSION = "2026-03-05";
const TOOL_RESPONSE_COMPATIBILITY = "text+structuredContent";
const DETAIL_RESOURCE_TYPES = [
  "ec2",
  "lambda",
  "alb",
  "target_group",
  "asg",
  "rds",
  "elasticache",
  "route53_zone",
  "vpc",
  "subnet",
  "security_group",
  "ecs_cluster",
  "ecs_service",
  "s3_bucket",
  "iam_role",
  "kms_key",
  "cloudwatch_alarm",
  "cloudtrail_trail",
  "config_recorder",
  "secret",
  "ssm_parameter",
  "ecr_repository",
  "dynamodb_table",
  "sns_topic",
  "eventbridge_bus",
  "sqs_queue",
  "acm_certificate",
  "kinesis_stream",
  "msk_cluster",
  "budget",
  "cost_anomaly",
  "ebs_volume",
  "efs_filesystem",
  "eks_cluster",
  "apigateway_rest_api",
  "apigatewayv2_api",
  "cloudfront_distribution",
  "waf_web_acl",
  "shield_protection",
  "sfn_state_machine",
  "cloudwatch_log_group",
  "xray_group",
  "inspector2_finding",
  "redshift_cluster",
  "opensearch_domain",
  "organizations_account",
  "controltower_landing_zone"
];
const POLICY_PACK_NAMES = ["balanced", "strict_change", "readonly_only"];
const AUTH_MODE_VALUES = ["auto", "profile", "web-identity"];
const DEFAULT_MUTATION_JOURNAL_NAME = "mcp-aws-mutation-journal.jsonl";
const DEFAULT_GOVERNANCE_LOG_NAME = "mcp-aws-governance-log.jsonl";
const ENTERPRISE_POLICY_CACHE = new Map();
const REQUIRED_ACTION_SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const LOG_LEVEL_ORDER = {
  error: 0,
  warn: 1,
  info: 2,
  debug: 3
};

function parseCsv(value) {
  if (!value) return [];
  return String(value)
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function normalizeLogLevel(value) {
  const text = String(value == null ? "" : value).trim().toLowerCase();
  if (text === "error" || text === "warn" || text === "info" || text === "debug") return text;
  return "info";
}

function shouldLog(level) {
  const current = normalizeLogLevel(process.env[ENV_LOG_LEVEL] || "info");
  const target = normalizeLogLevel(level);
  return LOG_LEVEL_ORDER[target] <= LOG_LEVEL_ORDER[current];
}

function writeStructuredLog(level, event, fields = {}) {
  if (!shouldLog(level)) return;
  const payload = {
    ts: new Date().toISOString(),
    level: normalizeLogLevel(level),
    event: String(event || "event"),
    ...fields
  };
  try {
    process.stderr.write(`${JSON.stringify(payload)}\n`);
  } catch {
    // Never block tool responses for logging failures.
  }
}

function createRunId(prefix) {
  return `${String(prefix || "run")}_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
}

function expandHome(rawPath) {
  const value = String(rawPath == null ? "" : rawPath).trim();
  if (!value) return null;
  if (value === "~") return os.homedir();
  if (value.startsWith("~/") || value.startsWith("~\\")) {
    return path.join(os.homedir(), value.slice(2));
  }
  return value;
}

function resolveDefaultRuntimePath(fileName) {
  const candidates = [
    process.env.MCP_AWS_WORKSPACE_DIR,
    process.env.PWD,
    process.env.INIT_CWD,
    process.cwd(),
    os.homedir()
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    try {
      const dir = path.resolve(expandHome(candidate));
      if (!fs.existsSync(dir)) continue;
      const stat = fs.statSync(dir);
      if (!stat.isDirectory()) continue;
      return path.join(dir, fileName);
    } catch {
      continue;
    }
  }
  return path.resolve(process.cwd(), fileName);
}

function normalizeRuntimeOptions(raw = {}) {
  const options = raw && typeof raw === "object" ? raw : {};
  const surface = String(options.surface || DEFAULT_SURFACE).trim().toLowerCase();
  const normalizedSurface = surface === "readonly" || surface === "mutate" || surface === "all" ? surface : DEFAULT_SURFACE;
  const allowlistFromEnv = parseCsv(process.env[ENV_WORKDIR_ALLOWLIST]);
  const allowlistFromOptions = Array.isArray(options.allowedWorkingDirectories)
    ? options.allowedWorkingDirectories
    : [];

  return {
    binaryName: String(options.binaryName || DEFAULT_BINARY_NAME),
    serverName: String(options.serverName || DEFAULT_SERVER_NAME),
    surface: normalizedSurface,
    toolModel: DEFAULT_TOOL_MODEL,
    helpDescription: String(options.helpDescription || DEFAULT_HELP_DESCRIPTION),
    exposeBasicDiscover: options.exposeBasicDiscover !== false,
    exposeAdvancedDiscover: options.exposeAdvancedDiscover !== false,
    requireUserConfirmation: options.requireUserConfirmation !== false,
    allowedWorkingDirectories: [...allowlistFromOptions, ...allowlistFromEnv],
    enterprisePolicyPath: options.enterprisePolicyPath
      ? path.resolve(expandHome(options.enterprisePolicyPath))
      : (process.env[ENV_ENTERPRISE_POLICY] ? path.resolve(expandHome(process.env[ENV_ENTERPRISE_POLICY])) : null),
    mutationJournalPath: options.mutationJournalPath
      ? path.resolve(expandHome(options.mutationJournalPath))
      : (process.env[ENV_MUTATION_JOURNAL] ? path.resolve(expandHome(process.env[ENV_MUTATION_JOURNAL])) : resolveDefaultRuntimePath(DEFAULT_MUTATION_JOURNAL_NAME)),
    governanceLogPath: options.governanceLogPath
      ? path.resolve(expandHome(options.governanceLogPath))
      : (process.env[ENV_GOVERNANCE_LOG] ? path.resolve(expandHome(process.env[ENV_GOVERNANCE_LOG])) : resolveDefaultRuntimePath(DEFAULT_GOVERNANCE_LOG_NAME))
  };
}

function usageText(options) {
  const runtime = normalizeRuntimeOptions(options);
  return [
    runtime.binaryName,
    "",
    runtime.helpDescription,
    `Surface: ${runtime.surface}`,
    `ToolModel: ${DEFAULT_TOOL_MODEL} (fixed)`,
    "",
    "Usage:",
    `  ${runtime.binaryName}`,
    `  ${runtime.binaryName} --help`,
    "",
    "Notes:",
    "  - This process is an MCP stdio server.",
    `  - Exposes ${runtime.surface} tool surface.`,
    "  - workingDirectory is restricted by allowlist policy.",
    `  - Set ${ENV_WORKDIR_ALLOWLIST}=path1,path2 to extend allowed roots.`,
    ""
  ].join("\n");
}

function shouldShowHelp(argv) {
  return argv.includes("-h") || argv.includes("--help");
}

function toCsvArg(values) {
  if (!Array.isArray(values) || !values.length) return null;
  return values.map((v) => String(v).trim()).filter(Boolean).join(",");
}

function truncateText(value, maxLength = DEFAULT_STDIO_TEXT_LIMIT) {
  const text = String(value || "");
  if (text.length <= maxLength) return text;
  const suffix = `\n... [truncated ${text.length - maxLength} chars]`;
  return text.slice(0, maxLength) + suffix;
}

function parseStderr(stderrText) {
  const lines = String(stderrText || "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const warnings = [];
  const requiredActions = [];
  let summaryLine = null;

  for (const line of lines) {
    if (line.startsWith("WARNING: ")) {
      warnings.push(line.slice("WARNING: ".length));
      continue;
    }
    if (line.startsWith("Summary: ")) {
      summaryLine = line;
      continue;
    }
    if (line.startsWith("ACTION_REQUIRED: ")) {
      const payload = line.slice("ACTION_REQUIRED: ".length).trim();
      const m = /^\[(.+?)\]\s*(.*)$/.exec(payload);
      requiredActions.push({
        code: m ? m[1] : "UNKNOWN",
        message: m ? m[2] : payload,
        hint: null
      });
      continue;
    }
    if (line.startsWith("ACTION_HINT: ")) {
      if (requiredActions.length) {
        requiredActions[requiredActions.length - 1].hint = line.slice("ACTION_HINT: ".length);
      }
      continue;
    }
    if (line.startsWith("ACTION_META: ")) {
      let parsedMeta = null;
      try {
        parsedMeta = JSON.parse(line.slice("ACTION_META: ".length));
      } catch {
        parsedMeta = null;
      }
      if (!parsedMeta || typeof parsedMeta !== "object" || !requiredActions.length) {
        continue;
      }
      const targetCode = parsedMeta.code ? String(parsedMeta.code) : null;
      let target = requiredActions[requiredActions.length - 1];
      if (targetCode) {
        for (let i = requiredActions.length - 1; i >= 0; i -= 1) {
          if (String(requiredActions[i].code || "") === targetCode) {
            target = requiredActions[i];
            break;
          }
        }
      }
      if (parsedMeta.severity != null) target.severity = String(parsedMeta.severity);
      if (parsedMeta.owner != null) target.owner = String(parsedMeta.owner);
      if (parsedMeta.autoFixable != null) target.autoFixable = Boolean(parsedMeta.autoFixable);
    }
  }

  return { lines, warnings, requiredActions, summaryLine };
}

function normalizePathSafe(value) {
  try {
    return path.resolve(String(value || "").trim());
  } catch {
    return null;
  }
}

function buildAllowedWorkingDirectories(options) {
  const runtime = normalizeRuntimeOptions(options);
  const roots = new Set();
  const cwd = normalizePathSafe(process.cwd());
  if (cwd) roots.add(cwd);
  const home = normalizePathSafe(os.homedir());
  if (home) roots.add(home);

  for (const raw of runtime.allowedWorkingDirectories) {
    const normalized = normalizePathSafe(raw);
    if (!normalized) continue;
    if (!fs.existsSync(normalized)) continue;
    let stat = null;
    try {
      stat = fs.statSync(normalized);
    } catch {
      stat = null;
    }
    if (!stat || !stat.isDirectory()) continue;
    roots.add(normalized);
  }

  return Array.from(roots);
}

function isPathWithinRoot(root, target) {
  const rel = path.relative(root, target);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function resolveWorkingDirectory(input, options) {
  const requested = input && input.workingDirectory
    ? normalizePathSafe(input.workingDirectory)
    : normalizePathSafe(process.cwd());

  if (!requested) {
    return {
      ok: false,
      code: "WORKING_DIRECTORY_INVALID",
      message: "workingDirectory is invalid.",
      hint: "Provide an absolute or valid relative path."
    };
  }

  if (!fs.existsSync(requested)) {
    return {
      ok: false,
      code: "WORKING_DIRECTORY_NOT_FOUND",
      message: `workingDirectory not found: ${requested}`,
      hint: "Create the directory or use an existing allowed path."
    };
  }

  const stat = fs.statSync(requested);
  if (!stat.isDirectory()) {
    return {
      ok: false,
      code: "WORKING_DIRECTORY_NOT_DIRECTORY",
      message: `workingDirectory is not a directory: ${requested}`,
      hint: "Use a directory path for workingDirectory."
    };
  }

  const allowedRoots = buildAllowedWorkingDirectories(options);
  const allowed = allowedRoots.some((root) => isPathWithinRoot(root, requested));
  if (!allowed) {
    return {
      ok: false,
      code: "WORKING_DIRECTORY_NOT_ALLOWED",
      message: `workingDirectory is outside allowlist: ${requested}`,
      hint: `Use a path under one of: ${allowedRoots.join(", ")}`,
      allowlist: allowedRoots
    };
  }

  return { ok: true, workingDirectory: requested, allowlist: allowedRoots };
}

function normalizeConfirmationValue(value) {
  const text = String(value == null ? "" : value).trim().toLowerCase();
  if (!text) return "missing";
  if (["yes", "y", "true", "1", "confirm", "confirmed"].includes(text)) return "yes";
  if (["no", "n", "false", "0", "deny", "denied", "cancel"].includes(text)) return "no";
  return "invalid";
}

function normalizeText(value) {
  const text = String(value == null ? "" : value).trim();
  return text || null;
}

function pickEnterprisePolicyPath(runtime, args) {
  const fromArgs = normalizeText(args && args.enterprisePolicyPath);
  if (fromArgs) return path.resolve(expandHome(fromArgs));
  const fromRuntime = normalizeText(runtime && runtime.enterprisePolicyPath);
  if (fromRuntime) return path.resolve(expandHome(fromRuntime));
  return null;
}

function loadPolicyFromCacheOrDisk(policyPath) {
  if (!policyPath) {
    return { ok: true, path: null, policy: null };
  }
  const cached = ENTERPRISE_POLICY_CACHE.get(policyPath);
  if (cached) return cached;
  const loaded = loadEnterprisePolicy(policyPath);
  if (loaded.ok) {
    ENTERPRISE_POLICY_CACHE.set(policyPath, loaded);
  }
  return loaded;
}

function mutationPolicyGate(runtime, args, context = {}) {
  const policyPath = pickEnterprisePolicyPath(runtime, args);
  const loaded = loadPolicyFromCacheOrDisk(policyPath);
  if (!loaded.ok) {
    return {
      allowed: false,
      policyPath: loaded.path || policyPath,
      requiredActions: [{
        code: loaded.errorCode || "ENTERPRISE_POLICY_INVALID",
        message: loaded.message || "Failed to load enterprise policy.",
        hint: loaded.detail || "Fix enterprise policy file path and JSON structure.",
        severity: "critical",
        owner: "platform",
        autoFixable: false
      }],
      check: {
        passed: false,
        violated: true,
        policyFile: loaded.path || policyPath || null,
        mode: "load_failed",
        errorCode: loaded.errorCode || "ENTERPRISE_POLICY_INVALID"
      }
    };
  }

  if (!loaded.policy) {
    return {
      allowed: true,
      policyPath: null,
      requiredActions: [],
      check: {
        passed: true,
        violated: false,
        policyFile: null,
        mode: "disabled",
        errorCode: null
      }
    };
  }

  const decision = evaluateMutationPolicy(loaded.policy, context);
  const violations = Array.isArray(decision.violations) ? decision.violations : [];
  for (let i = 0; i < violations.length; i += 1) {
    const violation = violations[i];
    if (!violation || typeof violation !== "object") continue;
    violations[i] = {
      severity: "critical",
      owner: "platform",
      autoFixable: false,
      ...violation
    };
  }
  return {
    allowed: decision.allowed,
    policyPath: loaded.path || policyPath,
    requiredActions: violations,
    check: {
      passed: decision.allowed === true,
      violated: decision.allowed !== true,
      policyFile: loaded.path || policyPath || null,
      mode: "enforced",
      errorCode: decision.allowed === true ? null : "ENTERPRISE_POLICY_VIOLATION"
    }
  };
}

function attachPolicyCheckMeta(payload, policyGate) {
  const base = payload && typeof payload === "object" ? { ...payload } : { value: payload };
  const existingMeta = base.meta && typeof base.meta === "object" ? { ...base.meta } : {};
  const check = policyGate && policyGate.check
    ? policyGate.check
    : {
        passed: true,
        violated: false,
        policyFile: null,
        mode: "not_evaluated",
        errorCode: null
      };
  base.meta = {
    ...existingMeta,
    policyCheck: {
      passed: check.passed === true,
      violated: check.violated === true,
      policyFile: check.policyFile || null,
      mode: check.mode || "not_evaluated",
      errorCode: check.errorCode || null
    }
  };
  return base;
}

function ensureParentDirectory(filePath) {
  if (!filePath) return;
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
}

function appendMutationJournal(runtime, entry) {
  const targetPath = normalizeText(entry && entry.journalPath)
    ? path.resolve(expandHome(entry.journalPath))
    : runtime.mutationJournalPath;
  if (!targetPath) {
    return { ok: false, path: null, error: "mutation journal path is empty" };
  }
  try {
    ensureParentDirectory(targetPath);
    fs.appendFileSync(targetPath, JSON.stringify(entry) + "\n", "utf8");
    return { ok: true, path: targetPath };
  } catch (error) {
    return {
      ok: false,
      path: targetPath,
      error: error && error.message ? error.message : String(error)
    };
  }
}

function readMutationJournalEntries(targetPath) {
  if (!targetPath || !fs.existsSync(targetPath)) return [];
  try {
    const lines = fs.readFileSync(targetPath, "utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const out = [];
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line);
        if (parsed && typeof parsed === "object") out.push(parsed);
      } catch {
        continue;
      }
    }
    return out;
  } catch {
    return [];
  }
}

function findLatestRollbackCandidate(entries, filters = {}) {
  const rolledBackIds = new Set();
  for (const item of entries) {
    if (item && item.eventType === "rollback" && item.targetActionId) {
      rolledBackIds.add(String(item.targetActionId));
    }
  }

  const profileFilter = normalizeText(filters.profile);
  const regionFilter = normalizeText(filters.region);
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    const item = entries[i];
    if (!item || item.eventType !== "mutation") continue;
    if (!item.inverseAction) continue;
    const reversible = item.reversible === true || (item.reversible == null && Boolean(item.inverseAction));
    if (!reversible) continue;
    if (!item.instanceIds || !Array.isArray(item.instanceIds) || item.instanceIds.length === 0) continue;
    if (item.actionId && rolledBackIds.has(String(item.actionId))) continue;
    if (profileFilter && String(item.profile || "") !== profileFilter) continue;
    if (regionFilter && String(item.region || "") !== regionFilter) continue;
    return item;
  }
  return null;
}

function buildCliArgs(input) {
  const args = [CLI_SCRIPT_PATH, "--format", "json"];

  const profiles = toCsvArg(input.profiles);
  if (profiles) args.push("--profiles", profiles);

  const regions = toCsvArg(input.regions);
  if (regions) args.push("--regions", regions);
  if (input.profileShard && input.profileShard.index != null && input.profileShard.total != null) {
    args.push("--profile-shard", `${input.profileShard.index}/${input.profileShard.total}`);
  }
  if (input.regionShard && input.regionShard.index != null && input.regionShard.total != null) {
    args.push("--region-shard", `${input.regionShard.index}/${input.regionShard.total}`);
  }
  if (input.orgRoleName) args.push("--org-role-name", String(input.orgRoleName));
  const orgAccountIds = toCsvArg(input.orgAccountIds);
  if (orgAccountIds) args.push("--org-account-ids", orgAccountIds);
  if (input.orgIncludeAllAccounts === true) args.push("--org-include-all-accounts");
  if (input.orgMaxAccounts != null) args.push("--org-max-accounts", String(input.orgMaxAccounts));

  const instanceIds = toCsvArg(input.instanceIds);
  if (instanceIds) args.push("--instance-ids", instanceIds);

  if (input.includeLambda === true) args.push("--include-lambda");
  if (input.includeLambda === false) args.push("--no-include-lambda");
  if (input.includeEc2 === true) args.push("--include-ec2");
  if (input.includeEc2 === false) args.push("--no-ec2");
  if (input.includeAlb === true) args.push("--include-alb");
  if (input.includeAlb === false) args.push("--no-include-alb");
  if (input.includeAsg === true) args.push("--include-asg");
  if (input.includeAsg === false) args.push("--no-include-asg");
  if (input.includeRds === true) args.push("--include-rds");
  if (input.includeRds === false) args.push("--no-include-rds");
  if (input.includeElastiCache === true) args.push("--include-elasticache");
  if (input.includeElastiCache === false) args.push("--no-include-elasticache");
  if (input.includeRoute53 === true) args.push("--include-route53");
  if (input.includeRoute53 === false) args.push("--no-include-route53");
  if (input.includeVpc === true) args.push("--include-vpc");
  if (input.includeVpc === false) args.push("--no-include-vpc");
  if (input.includeEcs === true) args.push("--include-ecs");
  if (input.includeEcs === false) args.push("--no-include-ecs");
  if (input.includeS3 === true) args.push("--include-s3");
  if (input.includeS3 === false) args.push("--no-include-s3");
  if (input.includeIam === true) args.push("--include-iam");
  if (input.includeIam === false) args.push("--no-include-iam");
  if (input.includeKms === true) args.push("--include-kms");
  if (input.includeKms === false) args.push("--no-include-kms");
  if (input.includeCloudwatch === true) args.push("--include-cloudwatch");
  if (input.includeCloudwatch === false) args.push("--no-include-cloudwatch");
  if (input.includeCloudtrail === true) args.push("--include-cloudtrail");
  if (input.includeCloudtrail === false) args.push("--no-include-cloudtrail");
  if (input.includeConfig === true) args.push("--include-config");
  if (input.includeConfig === false) args.push("--no-include-config");
  if (input.includeSecrets === true) args.push("--include-secrets");
  if (input.includeSecrets === false) args.push("--no-include-secrets");
  if (input.includeParameterStore === true) args.push("--include-parameter-store");
  if (input.includeParameterStore === false) args.push("--no-include-parameter-store");
  if (input.includeEcr === true) args.push("--include-ecr");
  if (input.includeEcr === false) args.push("--no-include-ecr");
  if (input.includeDynamodb === true) args.push("--include-dynamodb");
  if (input.includeDynamodb === false) args.push("--no-include-dynamodb");
  if (input.includeSns === true) args.push("--include-sns");
  if (input.includeSns === false) args.push("--no-include-sns");
  if (input.includeEventbridge === true) args.push("--include-eventbridge");
  if (input.includeEventbridge === false) args.push("--no-include-eventbridge");
  if (input.includeSqs === true) args.push("--include-sqs");
  if (input.includeSqs === false) args.push("--no-include-sqs");
  if (input.includeAcm === true) args.push("--include-acm");
  if (input.includeAcm === false) args.push("--no-include-acm");
  if (input.includeKinesis === true) args.push("--include-kinesis");
  if (input.includeKinesis === false) args.push("--no-include-kinesis");
  if (input.includeMsk === true) args.push("--include-msk");
  if (input.includeMsk === false) args.push("--no-include-msk");
  if (input.includeBudgets === true) args.push("--include-budgets");
  if (input.includeBudgets === false) args.push("--no-include-budgets");
  if (input.includeCostAnomaly === true) args.push("--include-cost-anomaly");
  if (input.includeCostAnomaly === false) args.push("--no-include-cost-anomaly");
  if (input.includeEbs === true) args.push("--include-ebs");
  if (input.includeEbs === false) args.push("--no-include-ebs");
  if (input.includeEfs === true) args.push("--include-efs");
  if (input.includeEfs === false) args.push("--no-include-efs");
  if (input.includeEks === true) args.push("--include-eks");
  if (input.includeEks === false) args.push("--no-include-eks");
  if (input.includeApiGateway === true) args.push("--include-apigateway");
  if (input.includeApiGateway === false) args.push("--no-include-apigateway");
  if (input.includeApiGatewayV2 === true) args.push("--include-apigatewayv2");
  if (input.includeApiGatewayV2 === false) args.push("--no-include-apigatewayv2");
  if (input.includeCloudfront === true) args.push("--include-cloudfront");
  if (input.includeCloudfront === false) args.push("--no-include-cloudfront");
  if (input.includeWaf === true) args.push("--include-waf");
  if (input.includeWaf === false) args.push("--no-include-waf");
  if (input.includeShield === true) args.push("--include-shield");
  if (input.includeShield === false) args.push("--no-include-shield");
  if (input.includeStepFunctions === true) args.push("--include-step-functions");
  if (input.includeStepFunctions === false) args.push("--no-include-step-functions");
  if (input.includeCloudwatchLogs === true) args.push("--include-cloudwatch-logs");
  if (input.includeCloudwatchLogs === false) args.push("--no-include-cloudwatch-logs");
  if (input.includeXray === true) args.push("--include-xray");
  if (input.includeXray === false) args.push("--no-include-xray");
  if (input.includeInspector2 === true) args.push("--include-inspector2");
  if (input.includeInspector2 === false) args.push("--no-include-inspector2");
  if (input.includeRedshift === true) args.push("--include-redshift");
  if (input.includeRedshift === false) args.push("--no-include-redshift");
  if (input.includeOpensearch === true) args.push("--include-opensearch");
  if (input.includeOpensearch === false) args.push("--no-include-opensearch");
  if (input.includeOrganizations === true) args.push("--include-organizations");
  if (input.includeOrganizations === false) args.push("--no-include-organizations");
  if (input.includeControlTower === true) args.push("--include-controltower");
  if (input.includeControlTower === false) args.push("--no-include-controltower");
  if (input.includeIac === true) args.push("--include-iac");
  if (input.includeIac === false) args.push("--no-include-iac");
  if (input.includeCicd === true) args.push("--include-cicd");
  if (input.includeCicd === false) args.push("--no-include-cicd");
  if (input.includeBackupDr === true) args.push("--include-backup-dr");
  if (input.includeBackupDr === false) args.push("--no-include-backup-dr");
  if (input.includeSecurity === true) args.push("--include-security");
  if (input.includeSecurity === false) args.push("--no-include-security");
  if (input.includeFinops === true) args.push("--include-finops");
  if (input.includeFinops === false) args.push("--no-include-finops");
  if (input.includeApplication === true) args.push("--include-application");
  if (input.includeApplication === false) args.push("--no-include-application");
  if (input.includeIncident === true) args.push("--include-incident");
  if (input.includeIncident === false) args.push("--no-include-incident");
  if (input.incidentForceEscalate === true) args.push("--incident-force-escalate");
  if (input.mode) args.push("--mode", String(input.mode));
  if (input.schemaTier) args.push("--schema-tier", String(input.schemaTier));
  if (input.authMode) args.push("--auth-mode", String(input.authMode));
  if (input.webIdentityRoleArn) args.push("--web-identity-role-arn", String(input.webIdentityRoleArn));
  if (input.webIdentityTokenFile) args.push("--web-identity-token-file", String(input.webIdentityTokenFile));
  if (input.webIdentitySessionName) args.push("--web-identity-session-name", String(input.webIdentitySessionName));
  if (input.userConfirmation) args.push("--user-confirmation", String(input.userConfirmation));
  if (input.enterprisePolicyPath) args.push("--enterprise-policy", String(input.enterprisePolicyPath));
  if (input.approvalTicket) args.push("--approval-ticket", String(input.approvalTicket));
  if (input.changeReason) args.push("--change-reason", String(input.changeReason));
  if (input.policyPack) args.push("--policy-pack", String(input.policyPack));
  if (input.policyOverride === true) args.push("--policy-override");
  if (input.integrationConfigPath) args.push("--integration-config", String(input.integrationConfigPath));
  if (input.integrationTimeoutMs != null) args.push("--integration-timeout-ms", String(input.integrationTimeoutMs));

  if (input.publicOnly) args.push("--public-only");
  if (input.managedOnly) args.push("--managed-only");

  if (input.autoRemediateSsm) args.push("--auto-remediate-ssm");
  if (input.ssmInstanceProfileName) args.push("--ssm-instance-profile-name", input.ssmInstanceProfileName);
  if (input.ssmInstanceProfileArn) args.push("--ssm-instance-profile-arn", input.ssmInstanceProfileArn);
  if (input.allowReplaceProfile) args.push("--allow-replace-profile");
  if (input.remediationWaitSec != null) args.push("--remediation-wait", String(input.remediationWaitSec));

  if (input.runtimeSnapshot === false) args.push("--no-runtime-snapshot");
  if (input.runtimeSnapshot === true) args.push("--runtime-snapshot");
  if (input.snapshotProfile) args.push("--snapshot-profile", String(input.snapshotProfile));
  if (input.snapshotTimeoutSec != null) args.push("--snapshot-timeout", String(input.snapshotTimeoutSec));
  if (input.snapshotConcurrency != null) args.push("--snapshot-concurrency", String(input.snapshotConcurrency));
  if (input.snapshotMaxKb != null) args.push("--snapshot-max-kb", String(input.snapshotMaxKb));
  if (input.outputProfile) args.push("--output-profile", String(input.outputProfile));
  const includeFields = toCsvArg(input.includeFields);
  if (includeFields) args.push("--include-fields", includeFields);
  const excludeFields = toCsvArg(input.excludeFields);
  if (excludeFields) args.push("--exclude-fields", excludeFields);
  const sections = toCsvArg(input.sections);
  if (sections) args.push("--sections", sections);
  if (input.clientProfile) args.push("--client-profile", String(input.clientProfile));
  if (input.rendererTemplate) args.push("--renderer-template", String(input.rendererTemplate));

  if (input.manualServerListPath) args.push("--manual-server-list", input.manualServerListPath);
  const pemPaths = toCsvArg(input.pemPaths);
  if (pemPaths) args.push("--pem-paths", pemPaths);
  if (input.sshUser) args.push("--ssh-user", input.sshUser);
  if (input.sshPort != null) args.push("--ssh-port", String(input.sshPort));
  if (input.sshConnectTimeoutSec != null) args.push("--ssh-connect-timeout", String(input.sshConnectTimeoutSec));
  if (input.sshProxyJump) args.push("--ssh-proxy-jump", String(input.sshProxyJump));
  if (input.sshBastionHost) args.push("--ssh-bastion-host", String(input.sshBastionHost));
  if (input.sshBastionUser) args.push("--ssh-bastion-user", String(input.sshBastionUser));
  if (input.sshBastionPort != null) args.push("--ssh-bastion-port", String(input.sshBastionPort));
  if (input.sshBastionPemPath) args.push("--ssh-bastion-pem-path", String(input.sshBastionPemPath));
  if (input.htmlOutPath) args.push("--html-out", input.htmlOutPath);
  if (input.topologyOutPath) args.push("--topology-out", input.topologyOutPath);
  if (input.relationshipsOutPath) args.push("--relationships-out", input.relationshipsOutPath);
  if (input.governanceLogPath) args.push("--governance-log", input.governanceLogPath);
  if (input.verifyGovernanceChain === true) args.push("--verify-governance-chain");
  if (input.verifyGovernanceChain === false) args.push("--no-verify-governance-chain");
  if (input.incidentWebhookUrl) args.push("--incident-webhook-url", input.incidentWebhookUrl);
  if (input.incidentWebhookTimeoutMs != null) args.push("--incident-webhook-timeout-ms", String(input.incidentWebhookTimeoutMs));
  if (input.incidentWebhookAuthHeader) args.push("--incident-webhook-auth-header", input.incidentWebhookAuthHeader);
  if (input.incidentWebhookToken) args.push("--incident-webhook-token", input.incidentWebhookToken);
  if (input.incidentOutPath) args.push("--incident-out", input.incidentOutPath);
  if (input.openHtml === true) args.push("--open-html");
  if (input.openHtml === false) args.push("--no-open-html");

  if (input.autoSsoLogin === false) args.push("--no-auto-sso-login");
  if (input.autoSsoLogin === true) args.push("--auto-sso-login");

  if (input.noProgress !== false) args.push("--no-progress");

  return args;
}

function runDiscoverCli(input) {
  const timeoutSec =
    typeof input.timeoutSec === "number" && Number.isFinite(input.timeoutSec)
      ? input.timeoutSec
      : DEFAULT_TIMEOUT_SEC;
  const timeoutMs = Math.max(1, Math.round(timeoutSec * 1000));

  return new Promise((resolve) => {
    const child = spawn(process.execPath, buildCliArgs(input), {
      cwd: input._resolvedWorkingDirectory || input.workingDirectory || process.cwd(),
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let exited = false;

    if (child.stdout) {
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk) => {
        stdout += chunk;
      });
    }
    if (child.stderr) {
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk) => {
        stderr += chunk;
      });
    }

    const timer = setTimeout(() => {
      if (exited) return;
      timedOut = true;
      try { child.kill("SIGTERM"); } catch {}
      setTimeout(() => {
        if (!exited) {
          try { child.kill("SIGKILL"); } catch {}
        }
      }, 3000).unref();
    }, timeoutMs);
    timer.unref();

    child.on("error", (error) => {
      clearTimeout(timer);
      exited = true;
      resolve({
        ok: false,
        exitCode: null,
        signal: null,
        stdout,
        stderr,
        timedOut,
        spawnError: error && error.message ? error.message : String(error)
      });
    });

    child.on("close", (code, signal) => {
      clearTimeout(timer);
      exited = true;
      resolve({
        ok: true,
        exitCode: typeof code === "number" ? code : null,
        signal: signal || null,
        stdout,
        stderr,
        timedOut,
        spawnError: null
      });
    });
  });
}

let mutationAwsModules = null;
function loadMutationAwsModules() {
  if (mutationAwsModules) return mutationAwsModules;
  try {
    const ec2 = require("@aws-sdk/client-ec2");
    const ecs = require("@aws-sdk/client-ecs");
    const autoScaling = require("@aws-sdk/client-auto-scaling");
    const rds = require("@aws-sdk/client-rds");
    const eks = require("@aws-sdk/client-eks");
    const creds = require("@aws-sdk/credential-providers");
    mutationAwsModules = { ec2, ecs, autoScaling, rds, eks, creds };
    return mutationAwsModules;
  } catch {
    throw new Error("Missing AWS SDK dependencies. Run: npm install");
  }
}

function normalizeAuthMode(value) {
  const mode = String(value == null ? "auto" : value).trim().toLowerCase();
  if (!mode) return "auto";
  return AUTH_MODE_VALUES.includes(mode) ? mode : "auto";
}

function resolveAwsAuthInput(input, options = {}) {
  const payload = input && typeof input === "object" ? input : {};
  const explicitProfile = normalizeText(payload.profile);
  const defaultProfile = normalizeText(options.defaultProfile) || "default";
  const profile = explicitProfile || defaultProfile;
  const authMode = normalizeAuthMode(
    normalizeText(payload.authMode)
    || normalizeText(process.env.MCP_AWS_AUTH_MODE)
    || "auto"
  );
  const webIdentityRoleArn = normalizeText(payload.webIdentityRoleArn)
    || normalizeText(process.env.MCP_AWS_WEB_IDENTITY_ROLE_ARN)
    || normalizeText(process.env.AWS_ROLE_ARN);
  const webIdentityTokenFileRaw = normalizeText(payload.webIdentityTokenFile)
    || normalizeText(process.env.MCP_AWS_WEB_IDENTITY_TOKEN_FILE)
    || normalizeText(process.env.AWS_WEB_IDENTITY_TOKEN_FILE);
  const webIdentityTokenFile = webIdentityTokenFileRaw
    ? path.resolve(expandHome(webIdentityTokenFileRaw))
    : null;
  const webIdentitySessionName = normalizeText(payload.webIdentitySessionName)
    || normalizeText(process.env.MCP_AWS_WEB_IDENTITY_SESSION_NAME)
    || normalizeText(process.env.AWS_ROLE_SESSION_NAME);
  return {
    profile,
    explicitProfile,
    authMode,
    webIdentityRoleArn,
    webIdentityTokenFile,
    webIdentitySessionName,
    hasWebIdentity: Boolean(webIdentityRoleArn && webIdentityTokenFile)
  };
}

function buildTokenFileCredentialsProvider(creds, authInput) {
  if (!authInput.hasWebIdentity) {
    throw new Error("web-identity auth mode requires webIdentityRoleArn and webIdentityTokenFile.");
  }
  if (typeof creds.fromTokenFile !== "function") {
    throw new Error("AWS SDK credential provider fromTokenFile is unavailable.");
  }
  const params = {
    roleArn: authInput.webIdentityRoleArn,
    webIdentityTokenFile: authInput.webIdentityTokenFile
  };
  if (authInput.webIdentitySessionName) {
    params.roleSessionName = authInput.webIdentitySessionName;
  }
  return creds.fromTokenFile(params);
}

function resolveAwsCredentialProvider(creds, authInput) {
  if (authInput.authMode === "web-identity") {
    return buildTokenFileCredentialsProvider(creds, authInput);
  }
  if (authInput.authMode === "profile") {
    return creds.fromIni({ profile: authInput.profile });
  }
  if (authInput.hasWebIdentity && (!authInput.explicitProfile || authInput.explicitProfile === "default")) {
    return buildTokenFileCredentialsProvider(creds, authInput);
  }
  return creds.fromIni({ profile: authInput.profile });
}

function mutationAwsConfig(inputOrProfile, regionArg) {
  const { creds } = loadMutationAwsModules();
  const input = inputOrProfile && typeof inputOrProfile === "object"
    ? inputOrProfile
    : { profile: inputOrProfile, region: regionArg };
  const region = String(input && input.region ? input.region : (regionArg || "")).trim();
  const authInput = resolveAwsAuthInput(input);
  const config = { region };
  config.credentials = resolveAwsCredentialProvider(creds, authInput);
  return config;
}

let aiReadAwsModules = null;
function loadAiReadAwsModules() {
  if (aiReadAwsModules) return aiReadAwsModules;
  try {
    const bedrock = require("@aws-sdk/client-bedrock");
    const sagemaker = require("@aws-sdk/client-sagemaker");
    const cloudwatch = require("@aws-sdk/client-cloudwatch");
    const creds = require("@aws-sdk/credential-providers");
    aiReadAwsModules = { bedrock, sagemaker, cloudwatch, creds };
    return aiReadAwsModules;
  } catch {
    throw new Error("Missing AI/ML AWS SDK dependencies. Run: npm install");
  }
}

function aiReadAwsConfig(inputOrProfile, regionArg) {
  const { creds } = loadAiReadAwsModules();
  const input = inputOrProfile && typeof inputOrProfile === "object"
    ? inputOrProfile
    : { profile: inputOrProfile, region: regionArg };
  const region = String(input && input.region ? input.region : (regionArg || "")).trim();
  const authInput = resolveAwsAuthInput(input);
  const config = { region };
  config.credentials = resolveAwsCredentialProvider(creds, authInput);
  return config;
}

function mutationErrorMeta(error, profile, region, authInput = null) {
  const detail = `${error && error.name ? error.name : "Error"}: ${error && error.message ? error.message : String(error)}`;
  const text = detail.toLowerCase();
  const usingWebIdentity = authInput && authInput.authMode === "web-identity";
  if (
    text.includes("credential") ||
    text.includes("sso") ||
    text.includes("token") ||
    text.includes("unable to locate credentials")
  ) {
    return {
      code: "AWS_CREDENTIALS_REQUIRED",
      message: `AWS authentication failed for profile=${profile || "default"} region=${region}.`,
      hint: usingWebIdentity
        ? "Set authMode=web-identity with webIdentityRoleArn + webIdentityTokenFile (or MCP_AWS_WEB_IDENTITY_* / AWS_ROLE_ARN + AWS_WEB_IDENTITY_TOKEN_FILE)."
        : (profile
          ? `Run 'aws sso login --profile ${profile}' or configure access key; then retry.`
          : "Configure AWS credentials (SSO, access key, or web identity) and retry.")
    };
  }
  if (text.includes("accessdenied") || text.includes("not authorized")) {
    return {
      code: "IAM_PERMISSION_REQUIRED",
      message: `Missing AWS IAM permission for profile=${profile || "default"} region=${region}.`,
      hint: detail
    };
  }
  return {
    code: "AWS_OPERATION_FAILED",
    message: `AWS operation failed for profile=${profile || "default"} region=${region}.`,
    hint: detail
  };
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function isRetryableAwsError(error) {
  const code = String(
    (error && (error.name || error.Code || error.code || error.CodeName)) || ""
  ).toLowerCase();
  const message = String(error && error.message ? error.message : "").toLowerCase();
  if (code.includes("throttl")) return true;
  if (code.includes("toomanyrequests")) return true;
  if (code.includes("requestlimitexceeded")) return true;
  if (code.includes("serviceunavailable")) return true;
  if (code.includes("internalfailure")) return true;
  if (code.includes("timeout")) return true;
  if (message.includes("rate exceeded")) return true;
  if (message.includes("temporarily unavailable")) return true;
  return false;
}

async function sendAwsWithRetry(sendFn, options = {}) {
  const maxAttempts = Number.isFinite(Number(options.maxAttempts))
    ? Math.max(1, Math.round(Number(options.maxAttempts)))
    : 3;
  const baseDelayMs = Number.isFinite(Number(options.baseDelayMs))
    ? Math.max(10, Math.round(Number(options.baseDelayMs)))
    : 250;

  let attempt = 0;
  while (attempt < maxAttempts) {
    try {
      const output = await sendFn();
      return { output, retryCount: attempt };
    } catch (error) {
      const canRetry = isRetryableAwsError(error) && attempt + 1 < maxAttempts;
      if (!canRetry) {
        if (error && typeof error === "object") {
          error.retryCount = attempt;
        }
        throw error;
      }
      const jitterMs = Math.floor(Math.random() * 120);
      const delayMs = baseDelayMs * (2 ** attempt) + jitterMs;
      await sleepMs(delayMs);
      attempt += 1;
    }
  }
  return { output: null, retryCount: 0 };
}

function normalizeProfile(profile) {
  const value = String(profile == null ? "" : profile).trim();
  return value || "default";
}

async function runEc2InstanceAction(input, action) {
  const { ec2 } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const instanceIds = Array.isArray(input.instanceIds) ? input.instanceIds.map((v) => String(v).trim()).filter(Boolean) : [];
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!instanceIds.length) {
    return { ok: false, error: "instanceIds is required", requiredAction: null };
  }

  let client = null;
  try {
    client = new ec2.EC2Client(mutationAwsConfig(input));
    if (action === "start") {
      const call = await sendAwsWithRetry(() => client.send(new ec2.StartInstancesCommand({
        InstanceIds: instanceIds,
        DryRun: input.dryRun === true
      })));
      const output = call.output;
      return {
        ok: true,
        action,
        profile,
        region,
        instanceIds,
        retryCount: call.retryCount || 0,
        response: {
          startingInstances: output && output.StartingInstances ? output.StartingInstances : []
        }
      };
    }

    if (action === "stop") {
      const call = await sendAwsWithRetry(() => client.send(new ec2.StopInstancesCommand({
        InstanceIds: instanceIds,
        Force: input.force === true,
        DryRun: input.dryRun === true
      })));
      const output = call.output;
      return {
        ok: true,
        action,
        profile,
        region,
        instanceIds,
        retryCount: call.retryCount || 0,
        response: {
          stoppingInstances: output && output.StoppingInstances ? output.StoppingInstances : []
        }
      };
    }

    if (action === "reboot") {
      const call = await sendAwsWithRetry(() => client.send(new ec2.RebootInstancesCommand({
        InstanceIds: instanceIds,
        DryRun: input.dryRun === true
      })));
      return {
        ok: true,
        action,
        profile,
        region,
        instanceIds,
        retryCount: call.retryCount || 0,
        response: { rebootRequested: true }
      };
    }

    return { ok: false, error: `unsupported action: ${action}`, requiredAction: null };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

async function applyInstanceProfile(input) {
  const { ec2 } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const instanceId = String(input.instanceId || "").trim();
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!instanceId) {
    return { ok: false, error: "instanceId is required", requiredAction: null };
  }

  const name = input.instanceProfileName ? String(input.instanceProfileName).trim() : "";
  const arn = input.instanceProfileArn ? String(input.instanceProfileArn).trim() : "";
  if (!name && !arn) {
    return { ok: false, error: "instanceProfileName or instanceProfileArn is required", requiredAction: null };
  }
  const target = arn ? { Arn: arn } : { Name: name };

  let client = null;
  try {
    client = new ec2.EC2Client(mutationAwsConfig(input));
    let retryCount = 0;
    const associationsCall = await sendAwsWithRetry(() => client.send(new ec2.DescribeIamInstanceProfileAssociationsCommand({
      Filters: [{ Name: "instance-id", Values: [instanceId] }]
    })));
    retryCount += associationsCall.retryCount || 0;
    const associations = associationsCall.output;
    const list = Array.isArray(associations && associations.IamInstanceProfileAssociations)
      ? associations.IamInstanceProfileAssociations
      : [];
    const active = list.find((item) => {
      const state = item && item.State ? String(item.State).toLowerCase() : "";
      return state === "associated" || state === "associating";
    });

    if (!active) {
      const associateCall = await sendAwsWithRetry(() => client.send(new ec2.AssociateIamInstanceProfileCommand({
        InstanceId: instanceId,
        IamInstanceProfile: target
      })));
      retryCount += associateCall.retryCount || 0;
      const out = associateCall.output;
      return {
        ok: true,
        action: "associate",
        profile,
        region,
        instanceId,
        retryCount,
        response: {
          associationId: out && out.IamInstanceProfileAssociation ? out.IamInstanceProfileAssociation.AssociationId : null
        }
      };
    }

    if (!input.allowReplaceProfile) {
      return {
        ok: true,
        requiresUserAction: true,
        requiredAction: {
          code: "INSTANCE_HAS_PROFILE",
          message: `Instance ${instanceId} already has an instance profile.`,
          hint: "Set allowReplaceProfile=true to replace existing association."
        },
        action: "skipped-existing-profile",
        profile,
        region,
        instanceId,
        retryCount
      };
    }

    const replaceCall = await sendAwsWithRetry(() => client.send(new ec2.ReplaceIamInstanceProfileAssociationCommand({
      AssociationId: active.AssociationId,
      IamInstanceProfile: target
    })));
    retryCount += replaceCall.retryCount || 0;
    const out = replaceCall.output;
    return {
      ok: true,
      action: "replace",
      profile,
      region,
      instanceId,
      retryCount,
      response: {
        associationId: out && out.IamInstanceProfileAssociation ? out.IamInstanceProfileAssociation.AssociationId : active.AssociationId
      }
    };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

function normalizeInteger(value, fallback = null) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.round(n);
}

async function updateEcsServiceDesiredCount(input) {
  const { ecs } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const cluster = String(input.cluster || "").trim();
  const service = String(input.service || "").trim();
  const desiredCount = normalizeInteger(input.desiredCount, null);
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!cluster) {
    return { ok: false, error: "cluster is required", requiredAction: null };
  }
  if (!service) {
    return { ok: false, error: "service is required", requiredAction: null };
  }
  if (desiredCount == null || desiredCount < 0) {
    return { ok: false, error: "desiredCount must be a non-negative integer", requiredAction: null };
  }

  let client = null;
  try {
    client = new ecs.ECSClient(mutationAwsConfig(input));
    let retryCount = 0;
    let previousDesiredCount = null;
    try {
      const beforeCall = await sendAwsWithRetry(() => client.send(new ecs.DescribeServicesCommand({
        cluster,
        services: [service]
      })));
      retryCount += beforeCall.retryCount || 0;
      const before = beforeCall.output;
      const first = Array.isArray(before && before.services) ? before.services[0] : null;
      previousDesiredCount = Number.isFinite(Number(first && first.desiredCount))
        ? Number(first.desiredCount)
        : null;
    } catch {
      previousDesiredCount = null;
    }

    const updateCall = await sendAwsWithRetry(() => client.send(new ecs.UpdateServiceCommand({
      cluster,
      service,
      desiredCount,
      forceNewDeployment: input.forceNewDeployment === true
    })));
    retryCount += updateCall.retryCount || 0;
    const output = updateCall.output;
    const updated = output && output.service ? output.service : null;
    return {
      ok: true,
      action: "ecs_update_service_desired_count",
      profile,
      region,
      targetIds: [`${cluster}/${service}`],
      retryCount,
      inverseAction: previousDesiredCount != null ? "ecs_update_service_desired_count" : null,
      inverseInput: previousDesiredCount != null
        ? { cluster, service, desiredCount: previousDesiredCount }
        : null,
      response: {
        cluster,
        service,
        desiredCount,
        previousDesiredCount,
        serviceArn: updated && updated.serviceArn ? updated.serviceArn : null,
        status: updated && updated.status ? updated.status : null,
        runningCount: updated && Number.isFinite(Number(updated.runningCount)) ? Number(updated.runningCount) : null,
        pendingCount: updated && Number.isFinite(Number(updated.pendingCount)) ? Number(updated.pendingCount) : null
      }
    };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

async function setAsgDesiredCapacity(input) {
  const { autoScaling } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const autoScalingGroupName = String(input.autoScalingGroupName || "").trim();
  const desiredCapacity = normalizeInteger(input.desiredCapacity, null);
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!autoScalingGroupName) {
    return { ok: false, error: "autoScalingGroupName is required", requiredAction: null };
  }
  if (desiredCapacity == null || desiredCapacity < 0) {
    return { ok: false, error: "desiredCapacity must be a non-negative integer", requiredAction: null };
  }

  let client = null;
  try {
    client = new autoScaling.AutoScalingClient(mutationAwsConfig(input));
    let retryCount = 0;
    let previousDesiredCapacity = null;
    try {
      const beforeCall = await sendAwsWithRetry(() => client.send(new autoScaling.DescribeAutoScalingGroupsCommand({
        AutoScalingGroupNames: [autoScalingGroupName]
      })));
      retryCount += beforeCall.retryCount || 0;
      const before = beforeCall.output;
      const first = Array.isArray(before && before.AutoScalingGroups) ? before.AutoScalingGroups[0] : null;
      previousDesiredCapacity = Number.isFinite(Number(first && first.DesiredCapacity))
        ? Number(first.DesiredCapacity)
        : null;
    } catch {
      previousDesiredCapacity = null;
    }

    const setCall = await sendAwsWithRetry(() => client.send(new autoScaling.SetDesiredCapacityCommand({
      AutoScalingGroupName: autoScalingGroupName,
      DesiredCapacity: desiredCapacity,
      HonorCooldown: input.honorCooldown === true
    })));
    retryCount += setCall.retryCount || 0;
    return {
      ok: true,
      action: "asg_set_desired_capacity",
      profile,
      region,
      targetIds: [autoScalingGroupName],
      retryCount,
      inverseAction: previousDesiredCapacity != null ? "asg_set_desired_capacity" : null,
      inverseInput: previousDesiredCapacity != null
        ? { autoScalingGroupName, desiredCapacity: previousDesiredCapacity }
        : null,
      response: {
        autoScalingGroupName,
        desiredCapacity,
        previousDesiredCapacity,
        honorCooldown: input.honorCooldown === true
      }
    };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

async function runRdsInstanceAction(input, action) {
  const { rds } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const dbInstanceIdentifiers = Array.isArray(input.dbInstanceIdentifiers)
    ? input.dbInstanceIdentifiers.map((v) => String(v).trim()).filter(Boolean)
    : [];
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!dbInstanceIdentifiers.length) {
    return { ok: false, error: "dbInstanceIdentifiers is required", requiredAction: null };
  }

  let client = null;
  try {
    client = new rds.RDSClient(mutationAwsConfig(input));
    const results = [];
    let retryCount = 0;
    for (const identifier of dbInstanceIdentifiers) {
      if (action === "start") {
        const call = await sendAwsWithRetry(() => client.send(new rds.StartDBInstanceCommand({
          DBInstanceIdentifier: identifier
        })));
        retryCount += call.retryCount || 0;
        const out = call.output;
        results.push({
          dbInstanceIdentifier: identifier,
          dbInstanceStatus: out && out.DBInstance ? out.DBInstance.DBInstanceStatus || null : null
        });
        continue;
      }
      if (action === "stop") {
        const call = await sendAwsWithRetry(() => client.send(new rds.StopDBInstanceCommand({
          DBInstanceIdentifier: identifier
        })));
        retryCount += call.retryCount || 0;
        const out = call.output;
        results.push({
          dbInstanceIdentifier: identifier,
          dbInstanceStatus: out && out.DBInstance ? out.DBInstance.DBInstanceStatus || null : null
        });
        continue;
      }
      if (action === "reboot") {
        const call = await sendAwsWithRetry(() => client.send(new rds.RebootDBInstanceCommand({
          DBInstanceIdentifier: identifier,
          ForceFailover: input.forceFailover === true
        })));
        retryCount += call.retryCount || 0;
        const out = call.output;
        results.push({
          dbInstanceIdentifier: identifier,
          dbInstanceStatus: out && out.DBInstance ? out.DBInstance.DBInstanceStatus || null : null
        });
        continue;
      }
      return { ok: false, error: `unsupported action: ${action}`, requiredAction: null };
    }
    const inverseAction = action === "start"
      ? "rds_stop_instances"
      : (action === "stop" ? "rds_start_instances" : null);
    return {
      ok: true,
      action: `rds_${action}_instances`,
      profile,
      region,
      targetIds: dbInstanceIdentifiers,
      retryCount,
      inverseAction,
      response: {
        dbInstanceIdentifiers,
        action,
        results
      }
    };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

async function updateEksNodegroupScaling(input) {
  const { eks } = loadMutationAwsModules();
  const authInput = resolveAwsAuthInput(input);
  const profile = normalizeProfile(input.profile);
  const region = String(input.region || "").trim();
  const clusterName = String(input.clusterName || "").trim();
  const nodegroupName = String(input.nodegroupName || "").trim();
  if (!region) {
    return { ok: false, error: "region is required", requiredAction: null };
  }
  if (!clusterName) {
    return { ok: false, error: "clusterName is required", requiredAction: null };
  }
  if (!nodegroupName) {
    return { ok: false, error: "nodegroupName is required", requiredAction: null };
  }

  const desiredSize = input.desiredSize == null ? null : normalizeInteger(input.desiredSize, null);
  const minSize = input.minSize == null ? null : normalizeInteger(input.minSize, null);
  const maxSize = input.maxSize == null ? null : normalizeInteger(input.maxSize, null);
  if (desiredSize == null && minSize == null && maxSize == null) {
    return { ok: false, error: "At least one of desiredSize|minSize|maxSize is required", requiredAction: null };
  }
  if (desiredSize != null && desiredSize < 0) {
    return { ok: false, error: "desiredSize must be >= 0", requiredAction: null };
  }
  if (minSize != null && minSize < 0) {
    return { ok: false, error: "minSize must be >= 0", requiredAction: null };
  }
  if (maxSize != null && maxSize < 0) {
    return { ok: false, error: "maxSize must be >= 0", requiredAction: null };
  }
  if (minSize != null && maxSize != null && minSize > maxSize) {
    return { ok: false, error: "minSize cannot be greater than maxSize", requiredAction: null };
  }
  if (desiredSize != null && minSize != null && desiredSize < minSize) {
    return { ok: false, error: "desiredSize cannot be less than minSize", requiredAction: null };
  }
  if (desiredSize != null && maxSize != null && desiredSize > maxSize) {
    return { ok: false, error: "desiredSize cannot be greater than maxSize", requiredAction: null };
  }

  let client = null;
  try {
    client = new eks.EKSClient(mutationAwsConfig(input));
    let retryCount = 0;
    let previousScaling = null;
    try {
      const describeCall = await sendAwsWithRetry(() => client.send(new eks.DescribeNodegroupCommand({
        clusterName,
        nodegroupName
      })));
      retryCount += describeCall.retryCount || 0;
      const describe = describeCall.output;
      previousScaling = describe && describe.nodegroup && describe.nodegroup.scalingConfig
        ? describe.nodegroup.scalingConfig
        : null;
    } catch {
      previousScaling = null;
    }

    const updateCall = await sendAwsWithRetry(() => client.send(new eks.UpdateNodegroupConfigCommand({
      clusterName,
      nodegroupName,
      scalingConfig: {
        minSize: minSize == null ? undefined : minSize,
        maxSize: maxSize == null ? undefined : maxSize,
        desiredSize: desiredSize == null ? undefined : desiredSize
      }
    })));
    retryCount += updateCall.retryCount || 0;
    const output = updateCall.output;
    const update = output && output.update ? output.update : null;
    return {
      ok: true,
      action: "eks_update_nodegroup_scaling",
      profile,
      region,
      targetIds: [`${clusterName}/${nodegroupName}`],
      retryCount,
      inverseAction: previousScaling ? "eks_update_nodegroup_scaling" : null,
      inverseInput: previousScaling
        ? {
            clusterName,
            nodegroupName,
            desiredSize: previousScaling.desiredSize,
            minSize: previousScaling.minSize,
            maxSize: previousScaling.maxSize
          }
        : null,
      response: {
        clusterName,
        nodegroupName,
        desiredSize,
        minSize,
        maxSize,
        previousScaling,
        updateId: update && update.id ? update.id : null,
        updateStatus: update && update.status ? update.status : null
      }
    };
  } catch (error) {
    return {
      ok: false,
      error: error && error.message ? error.message : String(error),
      requiredAction: mutationErrorMeta(error, profile, region, authInput)
    };
  } finally {
    if (client && typeof client.destroy === "function") client.destroy();
  }
}

function tryParseDiscoverPayload(text) {
  const trimmed = String(text || "").trim();
  if (!trimmed) {
    return { ok: false, error: "Empty stdout" };
  }
  try {
    const parsed = JSON.parse(trimmed);
    if (Array.isArray(parsed)) {
      return {
        ok: true,
        rawRecords: parsed,
        viewRecords: parsed,
        bundle: null
      };
    }
    if (parsed && typeof parsed === "object") {
      if (Array.isArray(parsed.rawNormalized)) {
        const viewRecords = parsed.view && Array.isArray(parsed.view.records)
          ? parsed.view.records
          : parsed.rawNormalized;
        return {
          ok: true,
          rawRecords: parsed.rawNormalized,
          viewRecords,
          bundle: parsed
        };
      }
      if (Array.isArray(parsed.records)) {
        return {
          ok: true,
          rawRecords: parsed.records,
          viewRecords: parsed.records,
          bundle: parsed
        };
      }
    }
    return { ok: false, error: "CLI JSON output was not an array/object with rawNormalized" };
  } catch (error) {
    return { ok: false, error: error && error.message ? error.message : String(error) };
  }
}

function summarizeRecords(records) {
  const summary = {
    totalRecords: 0,
    ec2Records: 0,
    lambdaRecords: 0,
    albRecords: 0,
    targetGroupRecords: 0,
    asgRecords: 0,
    rdsRecords: 0,
    elasticacheRecords: 0,
    route53ZoneRecords: 0,
    vpcRecords: 0,
    subnetRecords: 0,
    securityGroupRecords: 0,
    ecsClusterRecords: 0,
    ecsServiceRecords: 0,
    s3BucketRecords: 0,
    iamRoleRecords: 0,
    kmsKeyRecords: 0,
    cloudwatchAlarmRecords: 0,
    cloudtrailTrailRecords: 0,
    configRecorderRecords: 0,
    secretRecords: 0,
    ssmParameterRecords: 0,
    ecrRepositoryRecords: 0,
    dynamodbTableRecords: 0,
    snsTopicRecords: 0,
    eventbridgeBusRecords: 0,
    sqsQueueRecords: 0,
    budgetRecords: 0,
    costAnomalyRecords: 0,
    publicIpRecords: 0,
    ssmManagedCount: 0,
    ssmOnlineCount: 0,
    runtimeSnapshotCount: 0,
    runtimeSnapshotSuccessCount: 0,
    profiles: [],
    regions: []
  };

  const profileSet = new Set();
  const regionSet = new Set();

  for (const item of Array.isArray(records) ? records : []) {
    summary.totalRecords += 1;
    const resourceType = item && item.resourceType ? String(item.resourceType).toLowerCase() : null;
    if (resourceType === "ec2") summary.ec2Records += 1;
    if (resourceType === "lambda") summary.lambdaRecords += 1;
    if (resourceType === "alb") summary.albRecords += 1;
    if (resourceType === "target_group") summary.targetGroupRecords += 1;
    if (resourceType === "asg") summary.asgRecords += 1;
    if (resourceType === "rds") summary.rdsRecords += 1;
    if (resourceType === "elasticache") summary.elasticacheRecords += 1;
    if (resourceType === "route53_zone") summary.route53ZoneRecords += 1;
    if (resourceType === "vpc") summary.vpcRecords += 1;
    if (resourceType === "subnet") summary.subnetRecords += 1;
    if (resourceType === "security_group") summary.securityGroupRecords += 1;
    if (resourceType === "ecs_cluster") summary.ecsClusterRecords += 1;
    if (resourceType === "ecs_service") summary.ecsServiceRecords += 1;
    if (resourceType === "s3_bucket") summary.s3BucketRecords += 1;
    if (resourceType === "iam_role") summary.iamRoleRecords += 1;
    if (resourceType === "kms_key") summary.kmsKeyRecords += 1;
    if (resourceType === "cloudwatch_alarm") summary.cloudwatchAlarmRecords += 1;
    if (resourceType === "cloudtrail_trail") summary.cloudtrailTrailRecords += 1;
    if (resourceType === "config_recorder") summary.configRecorderRecords += 1;
    if (resourceType === "secret") summary.secretRecords += 1;
    if (resourceType === "ssm_parameter") summary.ssmParameterRecords += 1;
    if (resourceType === "ecr_repository") summary.ecrRepositoryRecords += 1;
    if (resourceType === "dynamodb_table") summary.dynamodbTableRecords += 1;
    if (resourceType === "sns_topic") summary.snsTopicRecords += 1;
    if (resourceType === "eventbridge_bus") summary.eventbridgeBusRecords += 1;
    if (resourceType === "sqs_queue") summary.sqsQueueRecords += 1;
    if (resourceType === "budget") summary.budgetRecords += 1;
    if (resourceType === "cost_anomaly") summary.costAnomalyRecords += 1;
    if (item && item.publicIp) summary.publicIpRecords += 1;
    if (item && item.ssmManaged === true) summary.ssmManagedCount += 1;
    if (item && item.ssmOnline === true) summary.ssmOnlineCount += 1;
    if (item && item.runtimeSnapshot) {
      summary.runtimeSnapshotCount += 1;
      if (item.runtimeSnapshot.status === "Success") {
        summary.runtimeSnapshotSuccessCount += 1;
      }
    }
    if (item && item.profile) profileSet.add(String(item.profile));
    if (item && item.region) regionSet.add(String(item.region));
  }

  summary.profiles = Array.from(profileSet).sort();
  summary.regions = Array.from(regionSet).sort();
  return summary;
}

function firstProfileArg(args) {
  if (args && Array.isArray(args.profiles) && args.profiles.length > 0) {
    return String(args.profiles[0]);
  }
  return "default";
}

function inferSsoLoginCommand(action, args) {
  const hint = action && action.hint ? String(action.hint) : "";
  const matched = /aws sso login --profile\s+[^\s'"]+/i.exec(hint);
  if (matched) {
    return matched[0];
  }
  return `aws sso login --profile ${firstProfileArg(args)}`;
}

function guidanceForAction(action, args) {
  const code = action && action.code ? String(action.code) : "UNKNOWN";
  const defaultItem = {
    code,
    title: "Manual action required",
    steps: [
      action && action.message ? action.message : "A manual action is required.",
      action && action.hint ? action.hint : "After completing the action, reply '????썹땟?? to continue."
    ],
    confirmText: "??됰슦????잙?猷뉓떋? ????썹땟???????'????썹땟??????維◈?????筌롫똻??????? ??醫딆┻?? ???됰Ŋ??????Β?????嶺????????꾣뤃管逾??????泥??????딅젩."
  };

  switch (code) {
    case "SSO_LOGIN_NEEDED":
    case "SSO_REAUTH_REQUIRED": {
      const cmd = inferSsoLoginCommand(action, args);
      return {
        code,
        title: "AWS SSO login required",
        steps: [
          `Run: ${cmd}`,
          "Complete browser SSO login and MFA.",
          "Alternative: if SSO/access key cannot be used, switch to manual fallback with manualServerListPath (JSON/CSV server list + PEM)."
        ],
        confirmText: "After completing one path (SSO/access key or manual fallback), reply 'completed' and retry."
      };
    }
    case "AWS_CREDENTIALS_REQUIRED":
      return {
        code,
        title: "AWS credentials required",
        steps: [
          "Configure AWS auth first (SSO recommended, or access key).",
          "SSO example: aws configure sso --profile <profile> then aws sso login --profile <profile>.",
          "Alternative: if auth cannot be issued in this environment, switch to manual fallback with manualServerListPath (JSON/CSV server list + PEM)."
        ],
        confirmText: "After completing one path (auth setup or manual fallback), reply 'completed' and retry."
      };
    case "SET_SSM_INSTANCE_PROFILE":
      return {
        code,
        title: "SSM remediation target missing",
        steps: [
          "???嶺???⑤슢?뽫뵓嫄붋??ш낄??????????鈺곕〕??instance profile ??????????ARN???꿔꺂????癲ル슢怡??щ쨫????嶺뚮ㅎ????",
          "???繹먮굞???????嚥????β뼯援η뙴????壤굿??좊㎧ ????썹땟????嶺뚮슣堉??? --ssm-instance-profile-name ?????--ssm-instance-profile-arn",
          "????썹땟????'????썹땟??????維◈?????筌롫똻???????"
        ],
        confirmText: "????썹땟怨⒲뀋???????????쇨덫???꿔꺂????癲ル슢怡??몃춣????ル봾諭?'????썹땟??????維◈?????筌롫똻???????"
      };
    case "SSM_ROLE_OR_AGENT_REQUIRED":
      return {
        code,
        title: "Instance is not SSM managed",
        steps: [
          "?癲ル슢???吏????ㅿ폍筌??????AmazonSSMManagedInstanceCore???????嶺뚮슣堉???",
          "SSM Agent?? ?????됱뎽????ㅼ뒩??SSM endpoint/?癲ル슢?뤸뤃????嚥▲굧???뚪뜮???醫딆쓧? ?癲ル슢캉??낆춹?癲? ?癲ル슢캉?????嶺뚮슣堉???",
          "????썹땟????'????썹땟??????維◈?????筌롫똻???????"
        ],
        confirmText: "SSM ???援온??????븐뻤?????됰슦????????딅젩??'????썹땟??????維◈?????筌롫똻???????"
      };
    case "INSTANCE_HAS_PROFILE":
      return {
        code,
        title: "Existing instance profile detected",
        steps: [
          "???뚯?????癲ル슢???吏????ㅿ폍筌?????썹땟怨⒲뀋????????????????딅젩.",
          "????ｋ??1: ???뚯?????????癲ル슢캉????SSM ???????????ㅻ쿋????嶺뚮ㅎ????",
          "????ｋ??2: ???嶺???????怨뺤툋嶺???沃섃뫂??먮뎨???allowReplaceProfile=true ?????????꾣뤃??????딅젩."
        ],
        confirmText: "????쇨덫????熬곣뫖?삥납??????癲ル슢怡??몃춣????ル봾諭?'????썹땟??????維◈?????筌롫똻???????"
      };
    case "IAM_PROFILE_ASSOCIATION_FAILED":
    case "IAM_PROFILE_REPLACE_FAILED":
      return {
        code,
        title: "Missing IAM permission for remediation",
        steps: [
          "?????덊떀 ???녿뮝???낆뇢??EC2 ?癲ル슢???吏????ㅿ폍筌?????썹땟怨⒲뀋?????????쇰뮚???????????????????낇뀘?????癲ル슢????",
          "????썹땟????????? ec2:AssociateIamInstanceProfile, ec2:ReplaceIamInstanceProfileAssociation(????????, iam:PassRole",
          "????썹땟????'????썹땟??????維◈?????筌롫똻???????"
        ],
        confirmText: "IAM ????????熬곣뫖利??????嶺뚮∥梨?????ル봾諭?'????썹땟??????維◈?????筌롫똻???????"
      };
    case "SSM_RUNCOMMAND_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing SSM RunCommand permission",
        steps: [
          "?????덊떀 ???녿뮝???낆뇢??SSM ?꿔꺂??琉몃쨨??????????????낇뀘?????癲ル슢????",
          "????썹땟????????? ssm:SendCommand, ssm:GetCommandInvocation",
          "????썹땟????'????썹땟??????維◈?????筌롫똻???????"
        ],
        confirmText: "SSM ????????熬곣뫖利??????嶺뚮∥梨?????ル봾諭?'????썹땟??????維◈?????筌롫똻???????"
      };
    case "LAMBDA_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing Lambda list permission",
        steps: [
          "????덈틖 ??낆뒩??딅쇊??Lambda ?釉뚰?????援???????딅텑??釉뚰?轅대쑏?????덊렡.",
          "??ш끽維????援???? lambda:ListFunctions",
          "??援?????袁⑸즵?????'???ш끽維??????뫢???????뜏??????"
        ],
        confirmText: "Lambda ??援?????袁⑸즵??????筌롫챶猷롳┼?'???ш끽維??????뫢???????뜏??????"
      };
    case "ELBV2_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing ELBv2 list permission",
        steps: [
          "Grant permissions to list load balancers and target groups.",
          "Required: elasticloadbalancing:DescribeLoadBalancers and elasticloadbalancing:DescribeTargetGroups.",
          "Retry after permission update."
        ],
        confirmText: "After ELBv2 permission update, reply 'completed' and retry."
      };
    case "ASG_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing Auto Scaling list permission",
        steps: [
          "Grant permission to read Auto Scaling Groups.",
          "Required: autoscaling:DescribeAutoScalingGroups.",
          "Retry after permission update."
        ],
        confirmText: "After Auto Scaling permission update, reply 'completed' and retry."
      };
    case "RDS_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing RDS list permission",
        steps: [
          "Grant permission to list RDS DB instances.",
          "Required: rds:DescribeDBInstances.",
          "Retry after permission update."
        ],
        confirmText: "After RDS permission update, reply 'completed' and retry."
      };
    case "ELASTICACHE_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing ElastiCache list permission",
        steps: [
          "Grant permission to list ElastiCache clusters.",
          "Required: elasticache:DescribeCacheClusters.",
          "Retry after permission update."
        ],
        confirmText: "After ElastiCache permission update, reply 'completed' and retry."
      };
    case "ROUTE53_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing Route53 list permission",
        steps: [
          "Grant permission to list Route53 hosted zones.",
          "Required: route53:ListHostedZones (and route53:ListResourceRecordSets for record counts).",
          "Retry after permission update."
        ],
        confirmText: "After Route53 permission update, reply 'completed' and retry."
      };
    case "CLOUDTRAIL_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing CloudTrail list permission",
        steps: [
          "Grant permission to read CloudTrail trails.",
          "Required: cloudtrail:DescribeTrails.",
          "Retry after permission update."
        ],
        confirmText: "After CloudTrail permission update, reply 'completed' and retry."
      };
    case "CONFIG_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing AWS Config read permission",
        steps: [
          "Grant permissions to read AWS Config recorders and delivery channels.",
          "Required: config:DescribeConfigurationRecorders, config:DescribeConfigurationRecorderStatus, config:DescribeDeliveryChannels.",
          "Retry after permission update."
        ],
        confirmText: "After AWS Config permission update, reply 'completed' and retry."
      };
    case "SECRETS_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing Secrets Manager list permission",
        steps: [
          "Grant permission to list secrets.",
          "Required: secretsmanager:ListSecrets.",
          "Retry after permission update."
        ],
        confirmText: "After Secrets Manager permission update, reply 'completed' and retry."
      };
    case "SSM_PARAMETER_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing SSM Parameter Store list permission",
        steps: [
          "Grant permission to describe SSM parameters.",
          "Required: ssm:DescribeParameters.",
          "Retry after permission update."
        ],
        confirmText: "After SSM Parameter Store permission update, reply 'completed' and retry."
      };
    case "ECR_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing ECR list permission",
        steps: [
          "Grant permission to read ECR repositories.",
          "Required: ecr:DescribeRepositories.",
          "Retry after permission update."
        ],
        confirmText: "After ECR permission update, reply 'completed' and retry."
      };
    case "DYNAMODB_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing DynamoDB read permission",
        steps: [
          "Grant permissions to list and describe DynamoDB tables.",
          "Required: dynamodb:ListTables and dynamodb:DescribeTable.",
          "Retry after permission update."
        ],
        confirmText: "After DynamoDB permission update, reply 'completed' and retry."
      };
    case "SNS_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing SNS list permission",
        steps: [
          "Grant permission to list SNS topics.",
          "Required: sns:ListTopics.",
          "Retry after permission update."
        ],
        confirmText: "After SNS permission update, reply 'completed' and retry."
      };
    case "EVENTBRIDGE_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing EventBridge list permission",
        steps: [
          "Grant permission to list EventBridge event buses.",
          "Required: events:ListEventBuses.",
          "Retry after permission update."
        ],
        confirmText: "After EventBridge permission update, reply 'completed' and retry."
      };
    case "SQS_LIST_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing SQS list permission",
        steps: [
          "Grant permission to list queues (and queue attributes for richer inventory).",
          "Required: sqs:ListQueues; recommended: sqs:GetQueueAttributes.",
          "Retry after permission update."
        ],
        confirmText: "After SQS permission update, reply 'completed' and retry."
      };
    case "BUDGETS_READ_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing AWS Budgets read permission",
        steps: [
          "Grant permission to read account budgets.",
          "Required: budgets:ViewBudget (or equivalent budgets read permissions).",
          "Retry after permission update."
        ],
        confirmText: "After Budgets permission update, reply 'completed' and retry."
      };
    case "COST_ANOMALY_READ_PERMISSION_REQUIRED":
      return {
        code,
        title: "Missing Cost Explorer anomaly permission",
        steps: [
          "Grant permission to read Cost Explorer anomalies.",
          "Required: ce:GetAnomalies.",
          "Retry after permission update."
        ],
        confirmText: "After Cost Explorer permission update, reply 'completed' and retry."
      };
    case "MANUAL_SERVER_LIST_EMPTY":
      return {
        code,
        title: "Manual server list is empty",
        steps: [
          "Provide at least one server row in JSON or CSV format.",
          "Minimum fields: host/publicIp/privateIp, optional pemPath/keyName.",
          "Retry after updating the file."
        ],
        confirmText: "After updating the server list file, reply 'completed' and retry."
      };
    case "MANUAL_SERVER_HOST_REQUIRED":
      return {
        code,
        title: "Server host is required",
        steps: [
          "At least one of host/publicIp/privateIp/publicDns is required per server row.",
          "Update the manual server list row(s) that are missing host info.",
          "Retry with the same manual list path."
        ],
        confirmText: "After fixing host fields, reply 'completed' and retry."
      };
    case "PEM_KEY_NOT_FOUND":
      return {
        code,
        title: "PEM key file not found",
        steps: [
          "Check pemPath in server rows or --pem-paths input.",
          "Use absolute paths or valid relative paths from the working directory.",
          "Retry after fixing key paths."
        ],
        confirmText: "After fixing PEM paths, reply 'completed' and retry."
      };
    case "PEM_MAPPING_REQUIRED":
      return {
        code,
        title: "PEM mapping required",
        steps: [
          "Set pemPath per server row, or pass --pem-paths.",
          "If multiple PEM files are used, include keyName per server for deterministic mapping.",
          "Retry after mapping PEM keys."
        ],
        confirmText: "After PEM mapping is configured, reply 'completed' and retry."
      };
    case "SSH_CLIENT_NOT_FOUND":
      return {
        code,
        title: "SSH client missing",
        steps: [
          "Install OpenSSH client on this machine.",
          "Verify with: ssh -V",
          "Retry after SSH is available."
        ],
        confirmText: "After OpenSSH is installed, reply 'completed' and retry."
      };
    case "SSH_AUTH_OR_CONNECT_FAILED":
      return {
        code,
        title: "SSH authentication or connectivity failed",
        steps: [
          "Verify security group/NACL, host reachability, and target SSH port.",
          "Check SSH user and PEM key permissions.",
          "Retry after connectivity/auth fix."
        ],
        confirmText: "After fixing SSH access, reply 'completed' and retry."
      };
    case "APPROVAL_TICKET_REQUIRED":
    case "APPROVAL_TICKET_INVALID":
    case "CHANGE_REASON_REQUIRED":
    case "ENTERPRISE_POLICY_NOT_FOUND":
    case "ENTERPRISE_POLICY_INVALID":
    case "ENTERPRISE_POLICY_BLOCKED_ACTION":
    case "ENTERPRISE_POLICY_DISCOVER_REMEDIATION_BLOCKED":
    case "ENTERPRISE_POLICY_BLOCKED_PROFILE":
    case "ENTERPRISE_POLICY_BLOCKED_REGION":
    case "ENTERPRISE_POLICY_BATCH_TOO_LARGE":
      return {
        code,
        title: "Enterprise policy gate blocked mutable action",
        steps: [
          "Check enterprise policy path, approval ticket, and change reason inputs.",
          "Confirm profile/region/action/target count are allowed by policy.",
          "Fix policy input or request approved exception, then retry."
        ],
        confirmText: "After policy requirements are satisfied, reply 'completed' and retry."
      };
    case "MUTATION_JOURNAL_WRITE_FAILED":
      return {
        code,
        title: "Mutation journal write failed",
        steps: [
          "Verify journal path permissions and available disk space.",
          "Set a writable journalPath input if needed.",
          "Retry the operation after fixing persistence path."
        ],
        confirmText: "After journal path is fixed, reply 'completed' and retry."
      };
    case "NO_ROLLBACK_CANDIDATE":
      return {
        code,
        title: "No rollback candidate found",
        steps: [
          "Check mutation journal path and history.",
          "Run a reversible mutation first (start/stop), then retry rollback.",
          "Optionally set targetActionId to a specific journal action."
        ],
        confirmText: "After rollback target is available, reply 'completed' and retry."
      };
    case "GOVERNANCE_CHAIN_BROKEN":
    case "GOVERNANCE_LOG_NOT_FOUND":
    case "GOVERNANCE_LOG_INVALID_JSON":
    case "GOVERNANCE_CHAIN_HASH_MISMATCH":
    case "GOVERNANCE_CHAIN_PREV_HASH_MISMATCH":
      return {
        code,
        title: "Governance chain verification failed",
        steps: [
          "Run verify_governance_chain (or CLI governance verify) to inspect failure details.",
          "Restore governance log integrity from trusted backup/evidence if tampered.",
          "Re-run verification in strict mode before proceeding with mutable operations."
        ],
        confirmText: "After governance chain is valid, reply 'completed' and retry."
      };
    default:
      return defaultItem;
  }
}

function buildAgentGuidance(requiredActions, toolName, args) {
  const items = Array.isArray(requiredActions)
    ? requiredActions.map((action) => guidanceForAction(action, args))
    : [];

  if (!items.length) {
    return {
      mode: "none",
      autoRetryRecommended: false,
      retryTool: toolName,
      retryArgs: args,
      userChecklist: [],
      assistantMessageTemplate: "?怨밴묶 鈺곌퀬?뜹첎? ?袁⑥┷??뤿???щ빍??"
    };
  }

  const firstItem = items[0];
  const lines = [];
  lines.push("AWS ?怨밴묶 鈺곌퀬?띄몴??④쑴???롮젻筌??袁⑥삋 鈺곌퀣?귛첎? ?袁⑹뒄??몃빍??");
  lines.push(`1. [${firstItem.code}] ${firstItem.title}`);
  for (let i = 0; i < firstItem.steps.length; i += 1) {
    lines.push(`${i + 1}. ${firstItem.steps[i]}`);
  }
  lines.push(firstItem.confirmText);

  return {
    mode: "human_in_the_loop",
    autoRetryRecommended: true,
    retryTool: toolName,
    retryArgs: args,
    completionTrigger: "User replies that the required action is completed.",
    userChecklist: items,
    assistantMessageTemplate: lines.join("\n")
  };
}

function buildToolTextResponse(payload) {
  return truncateText(JSON.stringify(payload, null, 2), DEFAULT_JSON_TEXT_LIMIT);
}

function withToolContract(payload, responseType) {
  const base = payload && typeof payload === "object" ? { ...payload } : { value: payload };
  const existingMeta = base.meta && typeof base.meta === "object" ? { ...base.meta } : {};
  base.meta = {
    schemaVersion: TOOL_RESPONSE_SCHEMA_VERSION,
    compatibility: TOOL_RESPONSE_COMPATIBILITY,
    responseType,
    ...existingMeta
  };
  return base;
}

function inferRequiredActionSeverity(action) {
  const text = String(
    (action && (action.severity || action.code || action.id || action.message || action.description)) || ""
  ).trim().toLowerCase();
  if (REQUIRED_ACTION_SEVERITIES.has(text)) return text;
  if (
    text.includes("invalid") ||
    text.includes("blocked") ||
    text.includes("denied") ||
    text.includes("permission") ||
    text.includes("validation")
  ) {
    return "critical";
  }
  if (text.includes("timeout") || text.includes("throttl") || text.includes("retry")) return "high";
  if (text.includes("warning") || text.includes("candidate")) return "medium";
  return "high";
}

function normalizeRequiredAction(action, index) {
  const input = action && typeof action === "object" ? action : { message: String(action || "") };
  const codeText = String(input.code || input.id || `REQUIRED_ACTION_${index + 1}`).trim();
  const code = codeText || `REQUIRED_ACTION_${index + 1}`;
  const messageText = String(input.message || input.description || input.detail || code).trim();
  const message = messageText || code;
  const severity = inferRequiredActionSeverity(input);
  const owner = String(input.owner || "operator").trim() || "operator";
  const autoFixable = input.autoFixable === true;
  const pathText = input.path == null ? null : String(input.path).trim();
  const hintText = input.hint == null ? null : String(input.hint).trim();
  return {
    id: String(input.id || code).trim() || code,
    code,
    severity,
    owner,
    autoFixable,
    description: message,
    message,
    path: pathText || null,
    hint: hintText || null
  };
}

function normalizeRequiredActionsPayload(payload, isError) {
  const base = payload && typeof payload === "object" ? { ...payload } : { value: payload };
  const aliasArray = base.actionRequired || base.actions || null;
  const raw = Array.isArray(base.requiredActions)
    ? base.requiredActions
    : (Array.isArray(aliasArray) ? aliasArray : []);
  const requiredActions = raw.map((item, index) => normalizeRequiredAction(item, index));
  if (requiredActions.length > 0) {
    base.requiredActions = requiredActions;
  } else {
    delete base.requiredActions;
  }
  delete base.actionRequired;
  delete base.actions;

  if (isError && typeof base.ok !== "boolean") {
    base.ok = false;
  }
  return base;
}

function enforceToolResultContract(payload, { isError, responseType }) {
  const normalizedPayload = normalizeRequiredActionsPayload(payload, isError);
  const withContract = withToolContract(normalizedPayload, responseType);
  if (!withContract.meta || typeof withContract.meta !== "object") {
    withContract.meta = {};
  }
  const contractOk = typeof withContract.ok === "boolean" || withContract.ok == null;
  withContract.meta.contractCheck = {
    ok: contractOk,
    checkedAt: new Date().toISOString()
  };
  if (!contractOk) {
    withContract.ok = isError ? false : Boolean(withContract.ok);
  }
  return withContract;
}

function buildToolResult(payload, { isError = false, responseType = "generic" } = {}) {
  const structuredContent = enforceToolResultContract(payload, { isError, responseType });
  return {
    content: [{ type: "text", text: buildToolTextResponse(structuredContent) }],
    structuredContent,
    isError
  };
}

function compactSelectorHints(records, sampleSize = 12) {
  const profileSet = new Set();
  const regionSet = new Set();
  const typeSet = new Set();
  const sampleIds = [];

  const limit = Math.max(0, Math.min(50, Number(sampleSize || 0)));
  for (const item of Array.isArray(records) ? records : []) {
    if (item && item.profile) profileSet.add(String(item.profile));
    if (item && item.region) regionSet.add(String(item.region));
    if (item && item.resourceType) typeSet.add(String(item.resourceType));
    if (sampleIds.length < limit) {
      const resourceId = item && (item.resourceId || item.instanceId) ? String(item.resourceId || item.instanceId) : null;
      if (resourceId) sampleIds.push(resourceId);
    }
  }

  return {
    profiles: Array.from(profileSet).sort(),
    regions: Array.from(regionSet).sort(),
    resourceTypes: Array.from(typeSet).sort(),
    sampleResourceIds: sampleIds
  };
}

function toLowerSet(values) {
  const set = new Set();
  for (const value of Array.isArray(values) ? values : []) {
    const text = String(value == null ? "" : value).trim().toLowerCase();
    if (text) set.add(text);
  }
  return set;
}

function filterDetailRecords(records, args = {}) {
  const typeSet = toLowerSet(args.resourceTypes);
  const idSet = toLowerSet(args.resourceIds);
  const profileSet = toLowerSet(args.profiles);
  const regionSet = toLowerSet(args.regions);

  let filtered = Array.isArray(records) ? records.slice() : [];
  if (typeSet.size) {
    filtered = filtered.filter((item) => typeSet.has(String(item && item.resourceType ? item.resourceType : "").trim().toLowerCase()));
  }
  if (idSet.size) {
    filtered = filtered.filter((item) => {
      const candidates = [
        item && item.resourceId ? item.resourceId : null,
        item && item.instanceId ? item.instanceId : null,
        item && item.name ? item.name : null
      ];
      for (const candidate of candidates) {
        const text = String(candidate == null ? "" : candidate).trim().toLowerCase();
        if (text && idSet.has(text)) return true;
      }
      return false;
    });
  }
  if (profileSet.size) {
    filtered = filtered.filter((item) => profileSet.has(String(item && item.profile ? item.profile : "").trim().toLowerCase()));
  }
  if (regionSet.size) {
    filtered = filtered.filter((item) => regionSet.has(String(item && item.region ? item.region : "").trim().toLowerCase()));
  }

  const offset = Number.isFinite(args.offset) ? Math.max(0, Math.round(args.offset)) : 0;
  const limit = Number.isFinite(args.limit) ? Math.max(1, Math.min(2000, Math.round(args.limit))) : 200;
  const page = filtered.slice(offset, offset + limit);
  return {
    offset,
    limit,
    matchedRecords: filtered.length,
    returnedRecords: page.length,
    hasMore: offset + page.length < filtered.length,
    records: page
  };
}

async function executeDiscoverCore(args, runtime, toolName) {
  const safeArgs = args && typeof args === "object" ? args : {};
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const runId = createRunId("discover");
  writeStructuredLog("info", "discover.start", {
    runId,
    tool: toolName,
    region: Array.isArray(safeArgs.regions) && safeArgs.regions.length ? String(safeArgs.regions[0]) : null
  });
  const cwdCheck = resolveWorkingDirectory(safeArgs, runtime);
  if (!cwdCheck.ok) {
    writeStructuredLog("warn", "discover.reject_workdir", {
      runId,
      tool: toolName,
      durationMs: Date.now() - startedMs,
      code: cwdCheck.code
    });
    return {
      errorResult: buildToolResult(
        {
          ok: false,
          error: "workingDirectory policy violation",
          requiredActions: [
            {
              code: cwdCheck.code,
              message: cwdCheck.message,
              hint: cwdCheck.hint
            }
          ],
          allowlist: cwdCheck.allowlist || buildAllowedWorkingDirectories(runtime)
        },
        { isError: true, responseType: "discover" }
      )
    };
  }

  const discoverInput = {
    ...safeArgs,
    _resolvedWorkingDirectory: cwdCheck.workingDirectory
  };
  const cliResult = await runDiscoverCli(discoverInput);
  const logInfo = parseStderr(cliResult.stderr);

  if (cliResult.spawnError) {
    writeStructuredLog("error", "discover.spawn_error", {
      runId,
      tool: toolName,
      durationMs: Date.now() - startedMs,
      error: cliResult.spawnError
    });
    const requiredActions = [{
      code: "DISCOVER_CLI_SPAWN_FAILED",
      message: "Failed to start discovery CLI subprocess.",
      hint: cliResult.spawnError,
      severity: "critical",
      owner: "platform",
      autoFixable: false
    }];
    return {
      errorResult: buildToolResult(
        {
          ok: false,
          error: "Failed to start CLI subprocess",
          detail: cliResult.spawnError,
          requiredActions,
          guidance: buildAgentGuidance(requiredActions, toolName, safeArgs)
        },
        { isError: true, responseType: "discover" }
      )
    };
  }

  if (cliResult.timedOut) {
    writeStructuredLog("warn", "discover.timeout", {
      runId,
      tool: toolName,
      durationMs: Date.now() - startedMs,
      timeoutSec: typeof safeArgs.timeoutSec === "number" ? safeArgs.timeoutSec : DEFAULT_TIMEOUT_SEC
    });
    const requiredActions = [{
      code: "DISCOVER_CLI_TIMEOUT",
      message: "Discovery CLI timed out before producing a valid response.",
      hint: "Increase timeoutSec or reduce discovery scope.",
      severity: "high",
      owner: "operator",
      autoFixable: true
    }];
    return {
      errorResult: buildToolResult(
        {
          ok: false,
          error: "CLI process timed out",
          startedAt,
          timeoutSec: typeof safeArgs.timeoutSec === "number" ? safeArgs.timeoutSec : DEFAULT_TIMEOUT_SEC,
          exitCode: cliResult.exitCode,
          signal: cliResult.signal,
          stderr: truncateText(cliResult.stderr),
          requiredActions,
          guidance: buildAgentGuidance(requiredActions, toolName, safeArgs)
        },
        { isError: true, responseType: "discover" }
      )
    };
  }

  const parsed = tryParseDiscoverPayload(cliResult.stdout);
  if (!parsed.ok) {
    writeStructuredLog("error", "discover.parse_error", {
      runId,
      tool: toolName,
      durationMs: Date.now() - startedMs,
      exitCode: cliResult.exitCode,
      parseError: parsed.error
    });
    const requiredActions = [{
      code: "DISCOVER_CLI_JSON_PARSE_FAILED",
      message: "Discovery CLI returned invalid JSON output.",
      hint: "Inspect stderr/stdout snippets and retry after fixing CLI failure.",
      severity: "critical",
      owner: "platform",
      autoFixable: false
    }];
    return {
      errorResult: buildToolResult(
        {
          ok: false,
          error: "Failed to parse CLI JSON output",
          parseError: parsed.error,
          exitCode: cliResult.exitCode,
          signal: cliResult.signal,
          stderr: truncateText(cliResult.stderr),
          stdout: truncateText(cliResult.stdout),
          requiredActions,
          guidance: buildAgentGuidance(requiredActions, toolName, safeArgs)
        },
        { isError: true, responseType: "discover" }
      )
    };
  }

  const allRecords = parsed.rawRecords;
  const viewRecords = parsed.viewRecords;
  const maxRecords =
    typeof safeArgs.maxRecords === "number" && Number.isFinite(safeArgs.maxRecords)
      ? safeArgs.maxRecords
      : null;
  const responseRecords = maxRecords && viewRecords.length > maxRecords ? viewRecords.slice(0, maxRecords) : viewRecords;
  const acceptedExitCodes = new Set([0, 2, 3]);
  const requiresUserAction = logInfo.requiredActions.length > 0 || cliResult.exitCode === 3;
  const guidance = buildAgentGuidance(logInfo.requiredActions, toolName, safeArgs);

  const responseBase = {
    ok: acceptedExitCodes.has(cliResult.exitCode),
    startedAt,
    finishedAt: new Date().toISOString(),
    exitCode: cliResult.exitCode,
    signal: cliResult.signal,
    requiresUserAction,
    requiredActions: logInfo.requiredActions,
    guidance,
    summary: {
      ...summarizeRecords(allRecords),
      returnedRecords: responseRecords.length,
      truncated: responseRecords.length !== viewRecords.length,
      warningCount: logInfo.warnings.length,
      summaryLine: logInfo.summaryLine
    },
    records: responseRecords,
    rawNormalized: allRecords
  };

  if (parsed.bundle && typeof parsed.bundle === "object") {
    responseBase.presentation = {
      outputProfile: parsed.bundle.outputProfile || null,
      outputProfileSource: parsed.bundle.outputProfileSource || null,
      clientProfile: parsed.bundle.clientProfile || null,
      sections: parsed.bundle.sections || null,
      fields: parsed.bundle.fields || null,
      schema: parsed.bundle.schema || null,
      schemaVersion: parsed.bundle.schemaVersion || null,
      runMeta: parsed.bundle.runMeta || null
    };
    if (parsed.bundle.view && parsed.bundle.view.summary) {
      responseBase.summary = {
        ...responseBase.summary,
        viewSummary: parsed.bundle.view.summary
      };
    }
  }

  if (safeArgs.includeStderr) {
    responseBase.stderr = truncateText(cliResult.stderr);
  }

  if (!acceptedExitCodes.has(cliResult.exitCode)) {
    writeStructuredLog("warn", "discover.exit_nonzero", {
      runId,
      tool: toolName,
      durationMs: Date.now() - startedMs,
      exitCode: cliResult.exitCode
    });
    const requiredActions = [
      ...logInfo.requiredActions,
      {
        code: "DISCOVER_CLI_EXIT_NON_ZERO",
        message: `Discovery CLI exited with unsupported code: ${cliResult.exitCode}`,
        hint: "Review stderr and retry after resolving upstream CLI error.",
        severity: "high",
        owner: "operator",
        autoFixable: true
      }
    ];
    return {
      errorResult: buildToolResult(
        {
          ...responseBase,
          ok: false,
          stderr: truncateText(cliResult.stderr),
          requiredActions,
          guidance: buildAgentGuidance(requiredActions, toolName, safeArgs)
        },
        { isError: true, responseType: "discover" }
      )
    };
  }

  return {
    allRecords,
    responseBase,
    runMeta: {
      runId,
      durationMs: Date.now() - startedMs
    }
  };
}

function toolSchemaBasic() {
  return {
    profiles: z.array(z.string().min(1)).optional().describe("Optional AWS profiles."),
    regions: z.array(z.string().min(1)).optional().describe("Optional AWS regions."),
    profileShard: z.object({
      index: z.number().int().positive(),
      total: z.number().int().positive()
    }).optional().describe("Optional profile shard selector ({index,total})."),
    regionShard: z.object({
      index: z.number().int().positive(),
      total: z.number().int().positive()
    }).optional().describe("Optional region shard selector ({index,total})."),
    orgRoleName: z.string().min(1).optional().describe("Optional org member assume-role name for fan-out."),
    orgAccountIds: z.array(z.string().min(1)).optional().describe("Optional org account allow-list for fan-out."),
    orgIncludeAllAccounts: z.boolean().optional().describe("If true, fan-out across all ACTIVE org accounts (requires orgRoleName)."),
    orgMaxAccounts: z.number().int().positive().optional().describe("Max org accounts to fan-out."),
    includeLambda: z.boolean().optional().describe("If true, include Lambda inventory."),
    includeEc2: z.boolean().optional().describe("If false, skip EC2 inventory."),
    includeAlb: z.boolean().optional().describe("If true, include ALB/NLB and target group inventory."),
    includeAsg: z.boolean().optional().describe("If true, include Auto Scaling Group inventory."),
    includeRds: z.boolean().optional().describe("If true, include RDS DB instance inventory."),
    includeElastiCache: z.boolean().optional().describe("If true, include ElastiCache cluster inventory."),
    includeRoute53: z.boolean().optional().describe("If true, include Route53 hosted zone inventory."),
    includeVpc: z.boolean().optional().describe("If true, include VPC/subnet/security-group inventory."),
    includeEcs: z.boolean().optional().describe("If true, include ECS cluster/service inventory."),
    includeS3: z.boolean().optional().describe("If true, include S3 bucket inventory."),
    includeIam: z.boolean().optional().describe("If true, include IAM role inventory."),
    includeKms: z.boolean().optional().describe("If true, include KMS key inventory."),
    includeCloudwatch: z.boolean().optional().describe("If true, include CloudWatch alarm inventory."),
    includeCloudtrail: z.boolean().optional().describe("If true, include CloudTrail trail inventory."),
    includeConfig: z.boolean().optional().describe("If true, include AWS Config recorder inventory."),
    includeSecrets: z.boolean().optional().describe("If true, include Secrets Manager inventory."),
    includeParameterStore: z.boolean().optional().describe("If true, include SSM Parameter Store inventory."),
    includeEcr: z.boolean().optional().describe("If true, include ECR repository inventory."),
    includeDynamodb: z.boolean().optional().describe("If true, include DynamoDB table inventory."),
    includeSns: z.boolean().optional().describe("If true, include SNS topic inventory."),
    includeEventbridge: z.boolean().optional().describe("If true, include EventBridge bus inventory."),
    includeSqs: z.boolean().optional().describe("If true, include SQS queue inventory."),
    includeAcm: z.boolean().optional().describe("If true, include ACM certificate inventory."),
    includeKinesis: z.boolean().optional().describe("If true, include Kinesis stream inventory."),
    includeMsk: z.boolean().optional().describe("If true, include MSK cluster inventory."),
    includeBudgets: z.boolean().optional().describe("If true, include AWS Budgets inventory."),
    includeCostAnomaly: z.boolean().optional().describe("If true, include Cost Explorer anomaly inventory."),
    includeEbs: z.boolean().optional().describe("If true, include EBS volume inventory."),
    includeEfs: z.boolean().optional().describe("If true, include EFS file system inventory."),
    includeEks: z.boolean().optional().describe("If true, include EKS cluster inventory."),
    includeApiGateway: z.boolean().optional().describe("If true, include API Gateway REST API inventory."),
    includeApiGatewayV2: z.boolean().optional().describe("If true, include API Gateway v2 API inventory."),
    includeCloudfront: z.boolean().optional().describe("If true, include CloudFront distribution inventory."),
    includeWaf: z.boolean().optional().describe("If true, include WAF Web ACL inventory."),
    includeShield: z.boolean().optional().describe("If true, include Shield protection inventory."),
    includeStepFunctions: z.boolean().optional().describe("If true, include Step Functions state machine inventory."),
    includeCloudwatchLogs: z.boolean().optional().describe("If true, include CloudWatch Logs group inventory."),
    includeXray: z.boolean().optional().describe("If true, include X-Ray group inventory."),
    includeInspector2: z.boolean().optional().describe("If true, include Inspector2 findings inventory."),
    includeRedshift: z.boolean().optional().describe("If true, include Redshift cluster inventory."),
    includeOpensearch: z.boolean().optional().describe("If true, include OpenSearch domain inventory."),
    includeOrganizations: z.boolean().optional().describe("If true, include Organizations account inventory."),
    includeControlTower: z.boolean().optional().describe("If true, include ControlTower landing zone inventory."),
    includeIac: z.boolean().optional().describe("If true, enable IaC drift analysis."),
    includeCicd: z.boolean().optional().describe("If true, enable CI/CD signal analysis."),
    includeBackupDr: z.boolean().optional().describe("If true, enable backup/DR analysis."),
    includeSecurity: z.boolean().optional().describe("If true, enable security posture analysis."),
    includeFinops: z.boolean().optional().describe("If true, enable FinOps/cost analysis."),
    includeApplication: z.boolean().optional().describe("If true, enable application layer analysis."),
    includeIncident: z.boolean().optional().describe("If true, enable incident severity evaluation."),
    incidentForceEscalate: z.boolean().optional().describe("Force incident escalation path (validation/testing mode)."),
    mode: z.enum(["auto", "observe", "change", "incident"]).optional().describe("Workflow mode hint for policy-based routing."),
    schemaTier: z.enum(["auto", "basic", "advanced"]).optional().describe("Schema tier hint for surface router."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit confirmation for mutable discover operations."),
    enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy JSON path for mutate governance."),
    approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id; can be required by enterprise policy."),
    changeReason: z.string().min(1).optional().describe("Optional mutable change reason; can be required by enterprise policy."),
    policyPack: z.enum(POLICY_PACK_NAMES).optional().describe("Optional policy pack for mutable gating."),
    policyOverride: z.boolean().optional().describe("Allow strict_change override for mutable operations."),
    integrationConfigPath: z.string().min(1).optional().describe("Optional integration state path."),
    integrationTimeoutMs: z.number().int().positive().optional().describe("Integration dispatch timeout in milliseconds."),
    outputProfile: z.enum(["operator", "audit", "exec", "finops", "incident", "compact", "auditable"]).optional().describe("Output view profile preset."),
    includeFields: z.array(z.string().min(1)).optional().describe("Optional field allow-list for projected view records."),
    excludeFields: z.array(z.string().min(1)).optional().describe("Optional field deny-list for projected view records."),
    sections: z.array(z.enum(["overview", "inventory", "runtime", "application", "iac", "cicd", "backupDr", "security", "finops", "incident", "actions", "governance"])).optional().describe("Optional output section selectors."),
    clientProfile: z.enum(["codex", "claude", "cursor", "operator"]).optional().describe("Optional client profile hint used for default output layout."),
    rendererTemplate: z.enum(["default", "compact"]).optional().describe("Optional renderer template for markdown/html output."),
    publicOnly: z.boolean().optional().describe("If true, include only public IPv4 instances."),
    managedOnly: z.boolean().optional().describe("If true, include only SSM-managed instances."),
    autoSsoLogin: z.boolean().optional().describe("Enable/disable automatic aws sso login retry."),
    topologyOutPath: z.string().min(1).optional().describe("Optional topology artifact JSON output path."),
    relationshipsOutPath: z.string().min(1).optional().describe("Optional relationship artifact JSON output path."),
    governanceLogPath: z.string().min(1).optional().describe("Optional governance JSONL log output path."),
    verifyGovernanceChain: z.boolean().optional().describe("Verify governance hash-chain after run (default: true)."),
    incidentWebhookUrl: z.string().min(1).optional().describe("Optional incident webhook URL for escalation dispatch."),
    incidentWebhookTimeoutMs: z.number().int().positive().optional().describe("Incident webhook timeout in milliseconds."),
    incidentWebhookAuthHeader: z.string().min(1).optional().describe("Incident webhook auth header name."),
    incidentWebhookToken: z.string().min(1).optional().describe("Incident webhook token value."),
    incidentOutPath: z.string().min(1).optional().describe("Optional local incident payload output path."),
    noProgress: z.boolean().optional().describe("Suppress CLI progress logs."),
    timeoutSec: z.number().positive().max(3600).optional().describe("Wrapper timeout for CLI process."),
    maxRecords: z.number().int().positive().max(10000).optional().describe("Optional max records in MCP response."),
    includeStderr: z.boolean().optional().describe("Include stderr logs in response.")
  };
}

function toolSchemaAdvanced() {
  return {
    profiles: z.array(z.string().min(1)).optional().describe("Optional AWS profiles."),
    regions: z.array(z.string().min(1)).optional().describe("Optional AWS regions."),
    profileShard: z.object({
      index: z.number().int().positive(),
      total: z.number().int().positive()
    }).optional().describe("Optional profile shard selector ({index,total})."),
    regionShard: z.object({
      index: z.number().int().positive(),
      total: z.number().int().positive()
    }).optional().describe("Optional region shard selector ({index,total})."),
    orgRoleName: z.string().min(1).optional().describe("Optional org member assume-role name for fan-out."),
    orgAccountIds: z.array(z.string().min(1)).optional().describe("Optional org account allow-list for fan-out."),
    orgIncludeAllAccounts: z.boolean().optional().describe("If true, fan-out across all ACTIVE org accounts (requires orgRoleName)."),
    orgMaxAccounts: z.number().int().positive().optional().describe("Max org accounts to fan-out."),
    instanceIds: z.array(z.string().min(1)).optional().describe("Optional EC2 instance ids."),
    includeLambda: z.boolean().optional().describe("If true, include Lambda inventory."),
    includeEc2: z.boolean().optional().describe("If false, skip EC2 inventory."),
    includeAlb: z.boolean().optional().describe("If true, include ALB/NLB and target group inventory."),
    includeAsg: z.boolean().optional().describe("If true, include Auto Scaling Group inventory."),
    includeRds: z.boolean().optional().describe("If true, include RDS DB instance inventory."),
    includeElastiCache: z.boolean().optional().describe("If true, include ElastiCache cluster inventory."),
    includeRoute53: z.boolean().optional().describe("If true, include Route53 hosted zone inventory."),
    includeVpc: z.boolean().optional().describe("If true, include VPC/subnet/security-group inventory."),
    includeEcs: z.boolean().optional().describe("If true, include ECS cluster/service inventory."),
    includeS3: z.boolean().optional().describe("If true, include S3 bucket inventory."),
    includeIam: z.boolean().optional().describe("If true, include IAM role inventory."),
    includeKms: z.boolean().optional().describe("If true, include KMS key inventory."),
    includeCloudwatch: z.boolean().optional().describe("If true, include CloudWatch alarm inventory."),
    includeCloudtrail: z.boolean().optional().describe("If true, include CloudTrail trail inventory."),
    includeConfig: z.boolean().optional().describe("If true, include AWS Config recorder inventory."),
    includeSecrets: z.boolean().optional().describe("If true, include Secrets Manager inventory."),
    includeParameterStore: z.boolean().optional().describe("If true, include SSM Parameter Store inventory."),
    includeEcr: z.boolean().optional().describe("If true, include ECR repository inventory."),
    includeDynamodb: z.boolean().optional().describe("If true, include DynamoDB table inventory."),
    includeSns: z.boolean().optional().describe("If true, include SNS topic inventory."),
    includeEventbridge: z.boolean().optional().describe("If true, include EventBridge bus inventory."),
    includeSqs: z.boolean().optional().describe("If true, include SQS queue inventory."),
    includeAcm: z.boolean().optional().describe("If true, include ACM certificate inventory."),
    includeKinesis: z.boolean().optional().describe("If true, include Kinesis stream inventory."),
    includeMsk: z.boolean().optional().describe("If true, include MSK cluster inventory."),
    includeBudgets: z.boolean().optional().describe("If true, include AWS Budgets inventory."),
    includeCostAnomaly: z.boolean().optional().describe("If true, include Cost Explorer anomaly inventory."),
    includeEbs: z.boolean().optional().describe("If true, include EBS volume inventory."),
    includeEfs: z.boolean().optional().describe("If true, include EFS file system inventory."),
    includeEks: z.boolean().optional().describe("If true, include EKS cluster inventory."),
    includeApiGateway: z.boolean().optional().describe("If true, include API Gateway REST API inventory."),
    includeApiGatewayV2: z.boolean().optional().describe("If true, include API Gateway v2 API inventory."),
    includeCloudfront: z.boolean().optional().describe("If true, include CloudFront distribution inventory."),
    includeWaf: z.boolean().optional().describe("If true, include WAF Web ACL inventory."),
    includeShield: z.boolean().optional().describe("If true, include Shield protection inventory."),
    includeStepFunctions: z.boolean().optional().describe("If true, include Step Functions state machine inventory."),
    includeCloudwatchLogs: z.boolean().optional().describe("If true, include CloudWatch Logs group inventory."),
    includeXray: z.boolean().optional().describe("If true, include X-Ray group inventory."),
    includeInspector2: z.boolean().optional().describe("If true, include Inspector2 findings inventory."),
    includeRedshift: z.boolean().optional().describe("If true, include Redshift cluster inventory."),
    includeOpensearch: z.boolean().optional().describe("If true, include OpenSearch domain inventory."),
    includeOrganizations: z.boolean().optional().describe("If true, include Organizations account inventory."),
    includeControlTower: z.boolean().optional().describe("If true, include ControlTower landing zone inventory."),
    includeIac: z.boolean().optional().describe("If true, enable IaC drift analysis."),
    includeCicd: z.boolean().optional().describe("If true, enable CI/CD signal analysis."),
    includeBackupDr: z.boolean().optional().describe("If true, enable backup/DR analysis."),
    includeSecurity: z.boolean().optional().describe("If true, enable security posture analysis."),
    includeFinops: z.boolean().optional().describe("If true, enable FinOps/cost analysis."),
    includeApplication: z.boolean().optional().describe("If true, enable application layer analysis."),
    includeIncident: z.boolean().optional().describe("If true, enable incident severity evaluation."),
    incidentForceEscalate: z.boolean().optional().describe("Force incident escalation path (validation/testing mode)."),
    mode: z.enum(["auto", "observe", "change", "incident"]).optional().describe("Workflow mode hint for policy-based routing."),
    schemaTier: z.enum(["auto", "basic", "advanced"]).optional().describe("Schema tier hint for surface router."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit confirmation for mutable discover operations."),
    enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy JSON path for mutate governance."),
    approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id; can be required by enterprise policy."),
    changeReason: z.string().min(1).optional().describe("Optional mutable change reason; can be required by enterprise policy."),
    policyPack: z.enum(POLICY_PACK_NAMES).optional().describe("Optional policy pack for mutable gating."),
    policyOverride: z.boolean().optional().describe("Allow strict_change override for mutable operations."),
    integrationConfigPath: z.string().min(1).optional().describe("Optional integration state path."),
    integrationTimeoutMs: z.number().int().positive().optional().describe("Integration dispatch timeout in milliseconds."),
    outputProfile: z.enum(["operator", "audit", "exec", "finops", "incident", "compact", "auditable"]).optional().describe("Output view profile preset."),
    includeFields: z.array(z.string().min(1)).optional().describe("Optional field allow-list for projected view records."),
    excludeFields: z.array(z.string().min(1)).optional().describe("Optional field deny-list for projected view records."),
    sections: z.array(z.enum(["overview", "inventory", "runtime", "application", "iac", "cicd", "backupDr", "security", "finops", "incident", "actions", "governance"])).optional().describe("Optional output section selectors."),
    clientProfile: z.enum(["codex", "claude", "cursor", "operator"]).optional().describe("Optional client profile hint used for default output layout."),
    rendererTemplate: z.enum(["default", "compact"]).optional().describe("Optional renderer template for markdown/html output."),
    publicOnly: z.boolean().optional().describe("If true, include only public IPv4 instances."),
    managedOnly: z.boolean().optional().describe("If true, include only SSM-managed instances."),
    autoRemediateSsm: z.boolean().optional().describe("If true, try attaching/replacing instance profile for unmanaged instances."),
    ssmInstanceProfileName: z.string().min(1).optional().describe("Instance profile name used for remediation."),
    ssmInstanceProfileArn: z.string().min(1).optional().describe("Instance profile ARN used for remediation."),
    allowReplaceProfile: z.boolean().optional().describe("Allow replacement when instance already has a profile."),
    remediationWaitSec: z.number().positive().optional().describe("Seconds to wait before post-remediation SSM recheck."),
    runtimeSnapshot: z.boolean().optional().describe("Enable/disable runtime snapshot collection."),
    snapshotProfile: z.enum(["quick", "standard", "deep"]).optional().describe("Snapshot quality profile: quick, standard, or deep."),
    snapshotTimeoutSec: z.number().positive().optional().describe("SSM command timeout in seconds."),
    snapshotConcurrency: z.number().int().positive().optional().describe("Parallel workers for runtime snapshots."),
    snapshotMaxKb: z.number().int().positive().optional().describe("Max runtime snapshot output size per instance in KB."),
    manualServerListPath: z.string().min(1).optional().describe("JSON/CSV manual server list path (fallback when AWS auth is unavailable)."),
    pemPaths: z.array(z.string().min(1)).optional().describe("Optional PEM key paths for SSH runtime snapshot in manual mode."),
    sshUser: z.string().min(1).optional().describe("Default SSH username for manual mode (default: ec2-user)."),
    sshPort: z.number().int().positive().optional().describe("Default SSH port for manual mode (default: 22)."),
    sshConnectTimeoutSec: z.number().positive().optional().describe("SSH connect timeout seconds (default: 8)."),
    sshProxyJump: z.string().min(1).optional().describe("Optional OpenSSH ProxyJump value (user@host[:port], comma chain allowed)."),
    sshBastionHost: z.string().min(1).optional().describe("Optional bastion host for ProxyCommand routing."),
    sshBastionUser: z.string().min(1).optional().describe("Optional bastion SSH user override."),
    sshBastionPort: z.number().int().positive().optional().describe("Optional bastion SSH port (default: 22)."),
    sshBastionPemPath: z.string().min(1).optional().describe("Optional bastion PEM key path."),
    htmlOutPath: z.string().min(1).optional().describe("Optional HTML GUI report output path."),
    topologyOutPath: z.string().min(1).optional().describe("Optional topology artifact JSON output path."),
    relationshipsOutPath: z.string().min(1).optional().describe("Optional relationship artifact JSON output path."),
    governanceLogPath: z.string().min(1).optional().describe("Optional governance JSONL log output path."),
    verifyGovernanceChain: z.boolean().optional().describe("Verify governance hash-chain after run (default: true)."),
    incidentWebhookUrl: z.string().min(1).optional().describe("Optional incident webhook URL for escalation dispatch."),
    incidentWebhookTimeoutMs: z.number().int().positive().optional().describe("Incident webhook timeout in milliseconds."),
    incidentWebhookAuthHeader: z.string().min(1).optional().describe("Incident webhook auth header name."),
    incidentWebhookToken: z.string().min(1).optional().describe("Incident webhook token value."),
    incidentOutPath: z.string().min(1).optional().describe("Optional local incident payload output path."),
    openHtml: z.boolean().optional().describe("Control HTML auto-open (default: true)."),
    autoSsoLogin: z.boolean().optional().describe("Enable/disable automatic aws sso login retry."),
    noProgress: z.boolean().optional().describe("Suppress CLI progress logs."),
    timeoutSec: z.number().positive().max(3600).optional().describe("Wrapper timeout for CLI process."),
    workingDirectory: z.string().min(1).optional().describe("Optional working directory for subprocess."),
    maxRecords: z.number().int().positive().max(10000).optional().describe("Optional max records in MCP response."),
    includeStderr: z.boolean().optional().describe("Include stderr logs in response.")
  };
}

function toolSchema(tier = "advanced") {
  return tier === "basic" ? toolSchemaBasic() : toolSchemaAdvanced();
}

function toolSchemaSummary() {
  return {
    ...toolSchemaBasic(),
    sampleSize: z.number().int().min(0).max(50).optional().describe("How many resource ids to include as selector samples (default: 12).")
  };
}

function toolSchemaDetail() {
  return {
    ...toolSchemaAdvanced(),
    resourceTypes: z.array(z.enum(DETAIL_RESOURCE_TYPES)).optional().describe("Optional resource type filter for detail selection."),
    resourceIds: z.array(z.string().min(1)).optional().describe("Optional resourceId/instanceId/name selectors."),
    offset: z.number().int().min(0).optional().describe("Detail pagination offset (default: 0)."),
    limit: z.number().int().positive().max(2000).optional().describe("Detail pagination limit (default: 200).")
  };
}

function aiBedrockReadSchema() {
  return {
    profile: z.string().min(1).optional().describe("AWS profile name (default: default)."),
    region: z.string().min(1).describe("AWS region, e.g. us-east-1."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    maxResults: z.number().int().min(1).max(100).optional().describe("Max number of Bedrock provisioned endpoints to return."),
    metricWindowMinutes: z.number().int().min(5).max(1440).optional().describe("CloudWatch metric lookback window in minutes (default: 60)."),
    errorRateThresholdPct: z.number().min(0).max(100).optional().describe("Alert threshold for Bedrock invocation error-rate percent (default: 5).")
  };
}

function aiSagemakerReadSchema() {
  return {
    profile: z.string().min(1).optional().describe("AWS profile name (default: default)."),
    region: z.string().min(1).describe("AWS region, e.g. us-east-1."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    maxResults: z.number().int().min(1).max(200).optional().describe("Max number of SageMaker endpoints to return."),
    endpointNames: z.array(z.string().min(1)).optional().describe("Optional endpoint name filter list.")
  };
}

function listRuntimeExposedTools(runtime) {
  return [
    "capabilities_summary",
    "capabilities_detail",
    "gateway_execute"
  ];
}

function annotateToolResult(toolResult, extra = {}) {
  if (!toolResult || typeof toolResult !== "object") return toolResult;
  const baseStructured = toolResult.structuredContent && typeof toolResult.structuredContent === "object"
    ? toolResult.structuredContent
    : {};
  const merged = { ...baseStructured, ...extra };
  const responseType = baseStructured.meta && baseStructured.meta.responseType
    ? String(baseStructured.meta.responseType)
    : "generic";
  return buildToolResult(merged, {
    isError: Boolean(toolResult.isError),
    responseType
  });
}

async function executeDiscoverBasicOperation(args, runtime, toolName = "discover_aws_inventory_basic") {
  const result = await executeDiscoverCore(args, runtime, toolName);
  if (result.errorResult) return result.errorResult;
  const payload = {
    ...result.responseBase,
    meta: {
      runId: result.runMeta && result.runMeta.runId ? result.runMeta.runId : null,
      durationMs: result.runMeta && Number.isFinite(result.runMeta.durationMs) ? result.runMeta.durationMs : null
    }
  };
  writeStructuredLog("info", "discover.success", {
    runId: result.runMeta && result.runMeta.runId ? result.runMeta.runId : null,
    tool: toolName,
    durationMs: result.runMeta && Number.isFinite(result.runMeta.durationMs) ? result.runMeta.durationMs : null,
    records: payload && payload.summary ? payload.summary.totalRecords : null
  });
  return buildToolResult(payload, { isError: false, responseType: "discover" });
}

async function executeDiscoverSummaryOperation(args, runtime, toolName = "discover_aws_inventory_summary") {
  const safeArgs = args && typeof args === "object" ? args : {};
  const result = await executeDiscoverCore(safeArgs, runtime, toolName);
  if (result.errorResult) return result.errorResult;

  const sampleSize = Number.isFinite(safeArgs.sampleSize) ? safeArgs.sampleSize : 12;
  const hints = compactSelectorHints(result.allRecords, sampleSize);
  const payload = {
    ...result.responseBase,
    meta: {
      runId: result.runMeta && result.runMeta.runId ? result.runMeta.runId : null,
      durationMs: result.runMeta && Number.isFinite(result.runMeta.durationMs) ? result.runMeta.durationMs : null
    },
    records: [],
    selectorHints: hints,
    nextStep: {
      tool: "discover_aws_inventory_detail",
      hint: "Call detail tool with resourceTypes/resourceIds filters from selectorHints."
    }
  };
  return buildToolResult(payload, { isError: false, responseType: "discover_summary" });
}

async function executeDiscoverDetailOperation(args, runtime, toolName = "discover_aws_inventory_detail") {
  const safeArgs = args && typeof args === "object" ? args : {};
  const result = await executeDiscoverCore(safeArgs, runtime, toolName);
  if (result.errorResult) return result.errorResult;

  const detail = filterDetailRecords(result.allRecords, safeArgs);
  const payload = {
    ...result.responseBase,
    meta: {
      runId: result.runMeta && result.runMeta.runId ? result.runMeta.runId : null,
      durationMs: result.runMeta && Number.isFinite(result.runMeta.durationMs) ? result.runMeta.durationMs : null
    },
    detail: {
      offset: detail.offset,
      limit: detail.limit,
      matchedRecords: detail.matchedRecords,
      returnedRecords: detail.returnedRecords,
      hasMore: detail.hasMore,
      appliedFilters: {
        resourceTypes: Array.isArray(safeArgs.resourceTypes) ? safeArgs.resourceTypes : [],
        resourceIds: Array.isArray(safeArgs.resourceIds) ? safeArgs.resourceIds : [],
        profiles: Array.isArray(safeArgs.profiles) ? safeArgs.profiles : [],
        regions: Array.isArray(safeArgs.regions) ? safeArgs.regions : []
      }
    },
    records: detail.records
  };
  return buildToolResult(payload, { isError: false, responseType: "discover_detail" });
}

function buildRuntimeStatePayload(runtime) {
  const policyLoad = loadPolicyFromCacheOrDisk(runtime.enterprisePolicyPath);
  return {
    ok: true,
    serverName: runtime.serverName,
    version: pkg.version,
    surface: runtime.surface,
    toolModel: runtime.toolModel,
    mutableEnabled: runtime.surface !== "readonly",
    requireUserConfirmation: runtime.requireUserConfirmation,
    enterprisePolicyPath: runtime.enterprisePolicyPath || null,
    enterprisePolicyLoaded: policyLoad.ok && !!policyLoad.policy,
    mutationJournalPath: runtime.mutationJournalPath || null,
    governanceLogPath: runtime.governanceLogPath || null,
    exposeBasicDiscover: runtime.exposeBasicDiscover,
    exposeAdvancedDiscover: runtime.exposeAdvancedDiscover,
    responseContract: {
      schemaVersion: TOOL_RESPONSE_SCHEMA_VERSION,
      compatibility: TOOL_RESPONSE_COMPATIBILITY
    },
    discoveryModes: ["full", "summary", "detail"],
    snapshotProfiles: ["quick", "standard", "deep"],
    outputProfiles: ["operator", "audit", "exec", "finops", "incident", "compact", "auditable"],
    outputFormats: ["json", "csv", "markdown", "html"],
    rendererTemplates: ["default", "compact"],
    outputSections: ["overview", "inventory", "runtime", "application", "iac", "cicd", "backupDr", "security", "finops", "incident", "actions", "governance"],
    routingModes: ["auto", "observe", "change", "incident"],
    schemaTiers: ["auto", "basic", "advanced"],
    sharding: {
      profileShard: "index/total",
      regionShard: "index/total"
    },
    orgFanout: {
      supported: true,
      options: ["orgRoleName", "orgAccountIds", "orgIncludeAllAccounts", "orgMaxAccounts"]
    },
    policyPacks: POLICY_PACK_NAMES,
    discoverMutationConfirmation: ["yes", "no"],
    governancePersistence: true,
    governanceChainVerification: true,
    rollbackSupport: true,
    incidentDispatch: "webhook-optional + connector-dispatch",
    topologyArtifacts: true,
    exposedTools: listRuntimeExposedTools(runtime)
  };
}

function executeRuntimeStateOperation(runtime) {
  return buildToolResult(buildRuntimeStatePayload(runtime), { isError: false, responseType: "runtime" });
}

function executeGovernanceVerifyOperation(runtime, args) {
  const targetPath = normalizeText(args && args.governanceLogPath)
    ? path.resolve(expandHome(args.governanceLogPath))
    : runtime.governanceLogPath;
  const verification = verifyGovernanceChain(targetPath);
  const payload = {
    ok: verification.ok,
    valid: verification.valid,
    path: verification.path || targetPath || null,
    totalEntries: verification.totalEntries || 0,
    lastEntryHash: verification.lastEntryHash || null,
    errorCode: verification.errorCode || null,
    message: verification.message || null,
    detail: verification.detail || null
  };
  const strict = args && args.strict === true;
  const isError = strict ? verification.valid !== true : false;
  return buildToolResult(payload, { isError, responseType: "governance_verify" });
}

async function executeCliHelpOperation() {
  const child = await new Promise((resolve) => {
    const proc = spawn(process.execPath, [CLI_SCRIPT_PATH, "--help"], {
      cwd: process.cwd(),
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    if (proc.stdout) {
      proc.stdout.setEncoding("utf8");
      proc.stdout.on("data", (c) => { stdout += c; });
    }
    if (proc.stderr) {
      proc.stderr.setEncoding("utf8");
      proc.stderr.on("data", (c) => { stderr += c; });
    }

    proc.on("close", (code, signal) => {
      resolve({ code: code == null ? null : code, signal, stdout, stderr });
    });
    proc.on("error", (error) => {
      resolve({ code: null, signal: null, stdout, stderr: String(error && error.message ? error.message : error) });
    });
  });

  const payload = {
    ok: child.code === 0,
    exitCode: child.code,
    signal: child.signal || null,
    stdout: truncateText(child.stdout, DEFAULT_JSON_TEXT_LIMIT),
    stderr: truncateText(child.stderr)
  };

  return buildToolResult(payload, { isError: child.code !== 0, responseType: "help" });
}

function sumMetricDataValues(results, id) {
  const list = Array.isArray(results) ? results : [];
  const row = list.find((item) => String(item && item.Id ? item.Id : "") === String(id)) || null;
  const values = Array.isArray(row && row.Values) ? row.Values : [];
  return values.reduce((acc, value) => acc + (Number.isFinite(Number(value)) ? Number(value) : 0), 0);
}

function avgMetricDataValues(results, id) {
  const list = Array.isArray(results) ? results : [];
  const row = list.find((item) => String(item && item.Id ? item.Id : "") === String(id)) || null;
  const values = Array.isArray(row && row.Values) ? row.Values.filter((v) => Number.isFinite(Number(v))).map((v) => Number(v)) : [];
  if (!values.length) return 0;
  const total = values.reduce((acc, value) => acc + value, 0);
  return total / values.length;
}

async function fetchBedrockInvocationMetrics(cloudwatchClient, args = {}) {
  const { cloudwatch } = loadAiReadAwsModules();
  const windowMinutesRaw = Number(args.metricWindowMinutes);
  const windowMinutes = Number.isFinite(windowMinutesRaw)
    ? Math.max(5, Math.min(1440, Math.round(windowMinutesRaw)))
    : 60;
  const thresholdRaw = Number(args.errorRateThresholdPct);
  const errorRateThresholdPct = Number.isFinite(thresholdRaw)
    ? Math.max(0, Math.min(100, thresholdRaw))
    : 5;
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - (windowMinutes * 60 * 1000));
  const periodSec = windowMinutes >= 180 ? 900 : 300;

  try {
    const metricCall = await sendAwsWithRetry(() => cloudwatchClient.send(new cloudwatch.GetMetricDataCommand({
      StartTime: startTime,
      EndTime: endTime,
      MetricDataQueries: [
        {
          Id: "invocations",
          MetricStat: {
            Metric: { Namespace: "AWS/Bedrock", MetricName: "Invocations" },
            Period: periodSec,
            Stat: "Sum"
          },
          ReturnData: true
        },
        {
          Id: "clienterrors",
          MetricStat: {
            Metric: { Namespace: "AWS/Bedrock", MetricName: "InvocationClientErrors" },
            Period: periodSec,
            Stat: "Sum"
          },
          ReturnData: true
        },
        {
          Id: "servererrors",
          MetricStat: {
            Metric: { Namespace: "AWS/Bedrock", MetricName: "InvocationServerErrors" },
            Period: periodSec,
            Stat: "Sum"
          },
          ReturnData: true
        },
        {
          Id: "latency",
          MetricStat: {
            Metric: { Namespace: "AWS/Bedrock", MetricName: "InvocationLatency" },
            Period: periodSec,
            Stat: "Average"
          },
          ReturnData: true
        }
      ],
      ScanBy: "TimestampDescending"
    })));
    const results = Array.isArray(metricCall.output && metricCall.output.MetricDataResults)
      ? metricCall.output.MetricDataResults
      : [];
    const invocations = sumMetricDataValues(results, "invocations");
    const clientErrors = sumMetricDataValues(results, "clienterrors");
    const serverErrors = sumMetricDataValues(results, "servererrors");
    const latencyMs = avgMetricDataValues(results, "latency");
    const errorRatePct = invocations > 0 ? ((clientErrors + serverErrors) / invocations) * 100 : 0;
    const requiredActions = [];
    if (invocations > 0 && errorRatePct >= errorRateThresholdPct) {
      requiredActions.push({
        code: "BEDROCK_ERROR_RATE_HIGH",
        severity: "high",
        owner: "mlops",
        autoFixable: false,
        message: `Bedrock invocation error-rate ${errorRatePct.toFixed(2)}% exceeds threshold ${errorRateThresholdPct.toFixed(2)}%.`,
        hint: "Inspect endpoint health, recent model deployment changes, and throttling/permission failures."
      });
    }
    return {
      ok: true,
      windowMinutes,
      errorRateThresholdPct,
      invocations,
      clientErrors,
      serverErrors,
      latencyMs,
      errorRatePct,
      retryCount: metricCall.retryCount || 0,
      requiredActions
    };
  } catch (error) {
    return {
      ok: false,
      windowMinutes,
      errorRateThresholdPct,
      invocations: 0,
      clientErrors: 0,
      serverErrors: 0,
      latencyMs: 0,
      errorRatePct: 0,
      retryCount: Number(error && error.retryCount ? error.retryCount : 0),
      requiredActions: [{
        code: "BEDROCK_METRICS_UNAVAILABLE",
        severity: "medium",
        owner: "mlops",
        autoFixable: true,
        message: "Unable to read CloudWatch Bedrock metrics.",
        hint: error && error.message ? String(error.message) : String(error)
      }]
    };
  }
}

async function executeListBedrockEndpointsOperation(args = {}) {
  const runId = createRunId("aiml");
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const authInput = resolveAwsAuthInput(args);
  const profile = normalizeProfile(args && args.profile);
  const region = String(args && args.region ? args.region : "").trim();
  if (!region) {
    return buildToolResult(
      {
        ok: false,
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: { runId, durationMs: Date.now() - startedMs },
        requiredActions: [{
          code: "INPUT_REQUIRED",
          severity: "critical",
          owner: "operator",
          autoFixable: true,
          message: "region is required.",
          hint: "Provide region in args, e.g. {\"region\":\"us-east-1\"}."
        }]
      },
      { isError: true, responseType: "aiml_read" }
    );
  }

  writeStructuredLog("info", "aiml.bedrock.start", { runId, profile, region });
  let bedrockClient = null;
  let cloudwatchClient = null;
  try {
    const { bedrock, cloudwatch } = loadAiReadAwsModules();
    bedrockClient = new bedrock.BedrockClient(aiReadAwsConfig(args));
    cloudwatchClient = new cloudwatch.CloudWatchClient(aiReadAwsConfig(args));
    const maxResultsRaw = Number(args && args.maxResults);
    const maxResults = Number.isFinite(maxResultsRaw)
      ? Math.max(1, Math.min(100, Math.round(maxResultsRaw)))
      : 50;
    const pageSize = Math.min(20, maxResults);
    let nextToken = null;
    let page = 0;
    let retryCount = 0;
    const endpoints = [];
    do {
      const pageCall = await sendAwsWithRetry(() => bedrockClient.send(new bedrock.ListProvisionedModelThroughputsCommand({
        maxResults: pageSize,
        nextToken: nextToken || undefined
      })));
      retryCount += pageCall.retryCount || 0;
      const out = pageCall.output || {};
      const rows = Array.isArray(out.provisionedModelSummaries)
        ? out.provisionedModelSummaries
        : (Array.isArray(out.provisionedModelThroughputs) ? out.provisionedModelThroughputs : []);
      for (const row of rows) {
        endpoints.push({
          endpointId: row && (row.provisionedModelArn || row.provisionedModelId || row.modelId || null),
          provisionedModelArn: row && row.provisionedModelArn ? row.provisionedModelArn : null,
          modelId: row && row.modelId ? row.modelId : null,
          status: row && row.status ? row.status : null,
          desiredModelUnits: Number.isFinite(Number(row && row.desiredModelUnits)) ? Number(row.desiredModelUnits) : null,
          commitmentDuration: row && row.commitmentDuration ? row.commitmentDuration : null,
          createdAt: row && row.creationTime ? row.creationTime : null,
          updatedAt: row && row.lastModifiedTime ? row.lastModifiedTime : null
        });
        if (endpoints.length >= maxResults) break;
      }
      nextToken = out.nextToken || out.NextToken || null;
      page += 1;
    } while (nextToken && endpoints.length < maxResults && page < 20);

    const statusCounts = {};
    const requiredActions = [];
    const unhealthyStatuses = new Set(["failed", "outofservice", "error"]);
    for (const endpoint of endpoints) {
      const status = String(endpoint && endpoint.status ? endpoint.status : "unknown");
      statusCounts[status] = (statusCounts[status] || 0) + 1;
      const statusKey = status.toLowerCase();
      if (unhealthyStatuses.has(statusKey)) {
        requiredActions.push({
          code: "BEDROCK_ENDPOINT_UNHEALTHY",
          severity: "high",
          owner: "mlops",
          autoFixable: false,
          message: `Bedrock endpoint ${endpoint.endpointId || "(unknown)"} is ${status}.`,
          hint: "Inspect provisioning events and recent model deployment/activity logs."
        });
      }
    }

    const metric = await fetchBedrockInvocationMetrics(cloudwatchClient, args);
    retryCount += metric.retryCount || 0;
    if (Array.isArray(metric.requiredActions) && metric.requiredActions.length) {
      requiredActions.push(...metric.requiredActions);
    }

    const finishedAt = new Date().toISOString();
    writeStructuredLog("info", "aiml.bedrock.success", {
      runId,
      profile,
      region,
      durationMs: Date.now() - startedMs,
      endpoints: endpoints.length
    });
    return buildToolResult(
      {
        ok: true,
        service: "bedrock",
        profile,
        region,
        startedAt,
        finishedAt,
        summary: {
          totalEndpoints: endpoints.length,
          statusCounts
        },
        metrics: {
          ok: metric.ok,
          windowMinutes: metric.windowMinutes,
          errorRateThresholdPct: metric.errorRateThresholdPct,
          invocations: metric.invocations,
          invocationClientErrors: metric.clientErrors,
          invocationServerErrors: metric.serverErrors,
          invocationLatencyMs: metric.latencyMs,
          errorRatePct: metric.errorRatePct
        },
        endpoints,
        requiredActions,
        meta: {
          runId,
          durationMs: Date.now() - startedMs,
          retryCount
        }
      },
      { isError: false, responseType: "aiml_read" }
    );
  } catch (error) {
    const finishedAt = new Date().toISOString();
    writeStructuredLog("error", "aiml.bedrock.failed", {
      runId,
      profile,
      region,
      durationMs: Date.now() - startedMs,
      error: error && error.message ? error.message : String(error)
    });
    return buildToolResult(
      {
        ok: false,
        service: "bedrock",
        profile,
        region,
        startedAt,
        finishedAt,
        error: error && error.message ? error.message : String(error),
        requiredActions: [mutationErrorMeta(error, profile, region, authInput)],
        meta: {
          runId,
          durationMs: Date.now() - startedMs,
          retryCount: Number(error && error.retryCount ? error.retryCount : 0)
        }
      },
      { isError: true, responseType: "aiml_read" }
    );
  } finally {
    if (bedrockClient && typeof bedrockClient.destroy === "function") bedrockClient.destroy();
    if (cloudwatchClient && typeof cloudwatchClient.destroy === "function") cloudwatchClient.destroy();
  }
}

async function executeListSagemakerEndpointsOperation(args = {}) {
  const runId = createRunId("aiml");
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const authInput = resolveAwsAuthInput(args);
  const profile = normalizeProfile(args && args.profile);
  const region = String(args && args.region ? args.region : "").trim();
  if (!region) {
    return buildToolResult(
      {
        ok: false,
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: { runId, durationMs: Date.now() - startedMs },
        requiredActions: [{
          code: "INPUT_REQUIRED",
          severity: "critical",
          owner: "operator",
          autoFixable: true,
          message: "region is required.",
          hint: "Provide region in args, e.g. {\"region\":\"us-east-1\"}."
        }]
      },
      { isError: true, responseType: "aiml_read" }
    );
  }

  writeStructuredLog("info", "aiml.sagemaker.start", { runId, profile, region });
  let sagemakerClient = null;
  try {
    const { sagemaker } = loadAiReadAwsModules();
    sagemakerClient = new sagemaker.SageMakerClient(aiReadAwsConfig(args));
    const maxResultsRaw = Number(args && args.maxResults);
    const maxResults = Number.isFinite(maxResultsRaw)
      ? Math.max(1, Math.min(200, Math.round(maxResultsRaw)))
      : 100;
    const nameFilter = new Set(
      (Array.isArray(args && args.endpointNames) ? args.endpointNames : [])
        .map((name) => String(name).trim())
        .filter(Boolean)
    );

    let nextToken = null;
    let page = 0;
    let retryCount = 0;
    const endpoints = [];
    do {
      const pageCall = await sendAwsWithRetry(() => sagemakerClient.send(new sagemaker.ListEndpointsCommand({
        MaxResults: Math.min(100, maxResults),
        NextToken: nextToken || undefined
      })));
      retryCount += pageCall.retryCount || 0;
      const out = pageCall.output || {};
      const rows = Array.isArray(out.Endpoints) ? out.Endpoints : [];
      for (const row of rows) {
        const endpointName = row && row.EndpointName ? String(row.EndpointName) : null;
        if (nameFilter.size && (!endpointName || !nameFilter.has(endpointName))) continue;
        endpoints.push({
          endpointName,
          endpointArn: row && row.EndpointArn ? row.EndpointArn : null,
          status: row && row.EndpointStatus ? row.EndpointStatus : null,
          createdAt: row && row.CreationTime ? row.CreationTime : null,
          updatedAt: row && row.LastModifiedTime ? row.LastModifiedTime : null
        });
        if (endpoints.length >= maxResults) break;
      }
      nextToken = out.NextToken || null;
      page += 1;
    } while (nextToken && endpoints.length < maxResults && page < 20);

    const statusCounts = {};
    const requiredActions = [];
    const criticalStatuses = new Set(["failed", "outofservice"]);
    for (const endpoint of endpoints) {
      const status = String(endpoint && endpoint.status ? endpoint.status : "Unknown");
      statusCounts[status] = (statusCounts[status] || 0) + 1;
      const normalized = status.toLowerCase();
      if (criticalStatuses.has(normalized)) {
        requiredActions.push({
          code: "SAGEMAKER_ENDPOINT_UNHEALTHY",
          severity: "high",
          owner: "mlops",
          autoFixable: false,
          message: `SageMaker endpoint ${endpoint.endpointName || "(unknown)"} is ${status}.`,
          hint: "Review endpoint deployment logs and recent model/container changes."
        });
      }
    }

    const finishedAt = new Date().toISOString();
    writeStructuredLog("info", "aiml.sagemaker.success", {
      runId,
      profile,
      region,
      durationMs: Date.now() - startedMs,
      endpoints: endpoints.length
    });
    return buildToolResult(
      {
        ok: true,
        service: "sagemaker",
        profile,
        region,
        startedAt,
        finishedAt,
        summary: {
          totalEndpoints: endpoints.length,
          statusCounts
        },
        endpoints,
        requiredActions,
        meta: {
          runId,
          durationMs: Date.now() - startedMs,
          retryCount
        }
      },
      { isError: false, responseType: "aiml_read" }
    );
  } catch (error) {
    const finishedAt = new Date().toISOString();
    writeStructuredLog("error", "aiml.sagemaker.failed", {
      runId,
      profile,
      region,
      durationMs: Date.now() - startedMs,
      error: error && error.message ? error.message : String(error)
    });
    return buildToolResult(
      {
        ok: false,
        service: "sagemaker",
        profile,
        region,
        startedAt,
        finishedAt,
        error: error && error.message ? error.message : String(error),
        requiredActions: [mutationErrorMeta(error, profile, region, authInput)],
        meta: {
          runId,
          durationMs: Date.now() - startedMs,
          retryCount: Number(error && error.retryCount ? error.retryCount : 0)
        }
      },
      { isError: true, responseType: "aiml_read" }
    );
  } finally {
    if (sagemakerClient && typeof sagemakerClient.destroy === "function") sagemakerClient.destroy();
  }
}

function ec2ActionSchema(extra = {}) {
  return {
    profile: z.string().min(1).optional().describe("AWS profile name (default: default)."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    region: z.string().min(1).describe("AWS region, e.g. ap-southeast-1."),
    instanceIds: z.array(z.string().min(1)).min(1).describe("Target EC2 instance ids."),
    dryRun: z.boolean().optional().describe("If true, AWS DryRun is used where supported."),
    userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit user confirmation before mutable action. Use 'yes' to execute."),
    approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id for enterprise governance."),
    changeReason: z.string().min(1).optional().describe("Optional change reason for enterprise governance."),
    enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy file path override."),
    journalPath: z.string().min(1).optional().describe("Optional mutation journal path override."),
    changeScope: z.string().min(1).optional().describe("Optional change scope label for audit context."),
    ...extra
  };
}

async function executeEc2MutationActionTool(runtime, name, action, args) {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const runId = createRunId("mutation");
  writeStructuredLog("info", "mutation.start", {
    runId,
    tool: name,
    action,
    region: args && args.region ? String(args.region) : null
  });
  if (runtime.requireUserConfirmation) {
    const confirmation = normalizeConfirmationValue(args && args.userConfirmation);
    if (confirmation !== "yes") {
      const code = confirmation === "no" ? "CHANGE_NOT_CONFIRMED" : "CHANGE_CONFIRMATION_REQUIRED";
      const message = confirmation === "no"
        ? "User declined mutable action."
        : "Explicit user confirmation is required for mutable action.";
      return buildToolResult(
        {
          ok: false,
          action,
          startedAt,
          finishedAt: new Date().toISOString(),
          meta: {
            runId,
            tool: name,
            durationMs: Date.now() - startedMs
          },
          requiredActions: [{
            code,
            message,
            hint: "Set userConfirmation='yes' to execute or userConfirmation='no' to cancel."
          }]
        },
        { isError: true, responseType: "mutation" }
      );
    }
  }

  const instanceIds = Array.isArray(args && args.instanceIds)
    ? args.instanceIds.map((v) => String(v).trim()).filter(Boolean)
    : [];
  const policyGate = mutationPolicyGate(runtime, args, {
    action: name,
    profiles: [args && args.profile ? String(args.profile) : "default"],
    regions: args && args.region ? [String(args.region)] : [],
    targetCount: instanceIds.length,
    approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
    changeReason: args && args.changeReason ? args.changeReason : null
  });
  if (!policyGate.allowed) {
    writeStructuredLog("warn", "mutation.policy_blocked", {
      runId,
      tool: name,
      action,
      durationMs: Date.now() - startedMs,
      policyFile: policyGate.policyPath || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action,
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: {
          runId,
          tool: name,
          durationMs: Date.now() - startedMs
        },
        enterprisePolicyPath: policyGate.policyPath || null,
        requiredActions: policyGate.requiredActions
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const result = await runEc2InstanceAction(args, action);
  if (!result.ok) {
    writeStructuredLog("error", "mutation.failed", {
      runId,
      tool: name,
      action,
      durationMs: Date.now() - startedMs,
      error: result.error || null
    });
    const payload = attachPolicyCheckMeta({
      ok: false,
      action,
      startedAt,
      finishedAt: new Date().toISOString(),
      error: result.error,
      meta: {
        runId,
        tool: name,
        durationMs: Date.now() - startedMs,
        retryCount: Number(result && result.retryCount ? result.retryCount : 0)
      },
      requiredActions: result.requiredAction ? [result.requiredAction] : []
    }, policyGate);
    return buildToolResult(payload, { isError: true, responseType: "mutation" });
  }
  const finishedAt = new Date().toISOString();
  const inverseAction = action === "start" ? "stop" : (action === "stop" ? "start" : null);
  const actionId = `mut_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
  const journalWrite = appendMutationJournal(runtime, {
    journalPath: args && args.journalPath ? args.journalPath : null,
    eventType: "mutation",
    actionId,
    recordedAt: finishedAt,
    tool: name,
    action,
    inverseAction,
    reversible: Boolean(inverseAction),
    preState: {
      instanceIds: result.instanceIds || instanceIds,
      expectedStatusBefore: action === "start" ? "stopped" : (action === "stop" ? "running" : "unknown")
    },
    postState: result.response || null,
    profile: result.profile || (args && args.profile ? String(args.profile) : "default"),
    region: result.region || (args && args.region ? String(args.region) : null),
    instanceIds: result.instanceIds || instanceIds,
    dryRun: args && args.dryRun === true,
    approvalTicket: args && args.approvalTicket ? String(args.approvalTicket) : null,
    changeReason: args && args.changeReason ? String(args.changeReason) : null,
    changeScope: args && args.changeScope ? String(args.changeScope) : null
  });
  const successRequiredActions = [];
  if (!journalWrite.ok) {
    successRequiredActions.push({
      code: "MUTATION_JOURNAL_WRITE_FAILED",
      message: "Failed to persist mutation journal entry.",
      hint: journalWrite.error || "Check journal path permissions."
    });
  }
  writeStructuredLog("info", "mutation.success", {
    runId,
    tool: name,
    action,
    durationMs: Date.now() - startedMs,
    region: result && result.region ? result.region : null
  });
  return buildToolResult(
    attachPolicyCheckMeta({
      ok: true,
      action,
      startedAt,
      finishedAt,
      ...result,
      meta: {
        runId,
        tool: name,
        durationMs: Date.now() - startedMs,
        retryCount: Number(result && result.retryCount ? result.retryCount : 0)
      },
      userConfirmation: args && args.userConfirmation ? args.userConfirmation : null,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null,
      changeScope: args && args.changeScope ? args.changeScope : null,
      requiredActions: successRequiredActions,
      journal: {
        actionId,
        persisted: journalWrite.ok,
        path: journalWrite.path || runtime.mutationJournalPath || null,
        error: journalWrite.ok ? null : journalWrite.error
      }
    }, policyGate),
    { isError: false, responseType: "mutation" }
  );
}

async function executeEc2ProfileMutationTool(runtime, args) {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const runId = createRunId("mutation");
  writeStructuredLog("info", "mutation.start", {
    runId,
    tool: "ec2_apply_instance_profile",
    action: "ec2_apply_instance_profile",
    region: args && args.region ? String(args.region) : null
  });
  if (runtime.requireUserConfirmation) {
    const confirmation = normalizeConfirmationValue(args && args.userConfirmation);
    if (confirmation !== "yes") {
      const code = confirmation === "no" ? "CHANGE_NOT_CONFIRMED" : "CHANGE_CONFIRMATION_REQUIRED";
      const message = confirmation === "no"
        ? "User declined mutable action."
        : "Explicit user confirmation is required for mutable action.";
      return buildToolResult(
        {
          ok: false,
          action: "ec2_apply_instance_profile",
          startedAt,
          finishedAt: new Date().toISOString(),
          meta: {
            runId,
            tool: "ec2_apply_instance_profile",
            durationMs: Date.now() - startedMs
          },
          requiredActions: [{
            code,
            message,
            hint: "Set userConfirmation='yes' to execute or userConfirmation='no' to cancel."
          }]
        },
        { isError: true, responseType: "mutation" }
      );
    }
  }

  const policyGate = mutationPolicyGate(runtime, args, {
    action: "ec2_apply_instance_profile",
    profiles: [args && args.profile ? String(args.profile) : "default"],
    regions: args && args.region ? [String(args.region)] : [],
    targetCount: 1,
    approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
    changeReason: args && args.changeReason ? args.changeReason : null
  });
  if (!policyGate.allowed) {
    writeStructuredLog("warn", "mutation.policy_blocked", {
      runId,
      tool: "ec2_apply_instance_profile",
      durationMs: Date.now() - startedMs,
      policyFile: policyGate.policyPath || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action: "ec2_apply_instance_profile",
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: {
          runId,
          tool: "ec2_apply_instance_profile",
          durationMs: Date.now() - startedMs
        },
        enterprisePolicyPath: policyGate.policyPath || null,
        requiredActions: policyGate.requiredActions
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const result = await applyInstanceProfile(args);
  if (!result.ok) {
    writeStructuredLog("error", "mutation.failed", {
      runId,
      tool: "ec2_apply_instance_profile",
      durationMs: Date.now() - startedMs,
      error: result.error || null
    });
    const payload = attachPolicyCheckMeta({
      ok: false,
      action: "ec2_apply_instance_profile",
      startedAt,
      finishedAt: new Date().toISOString(),
      error: result.error,
      meta: {
        runId,
        tool: "ec2_apply_instance_profile",
        durationMs: Date.now() - startedMs,
        retryCount: Number(result && result.retryCount ? result.retryCount : 0)
      },
      requiredActions: result.requiredAction ? [result.requiredAction] : []
    }, policyGate);
    return buildToolResult(payload, { isError: true, responseType: "mutation" });
  }
  const finishedAt = new Date().toISOString();
  const actionId = `mut_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
  const journalWrite = appendMutationJournal(runtime, {
    journalPath: args && args.journalPath ? args.journalPath : null,
    eventType: "mutation",
    actionId,
    recordedAt: finishedAt,
    tool: "ec2_apply_instance_profile",
    action: "ec2_apply_instance_profile",
    inverseAction: null,
    reversible: false,
    preState: {
      instanceIds: [result.instanceId || (args && args.instanceId ? String(args.instanceId) : "")].filter(Boolean),
      note: "Existing profile association is not captured before replace/associate."
    },
    postState: result.response || null,
    profile: result.profile || (args && args.profile ? String(args.profile) : "default"),
    region: result.region || (args && args.region ? String(args.region) : null),
    instanceIds: [result.instanceId || (args && args.instanceId ? String(args.instanceId) : "")].filter(Boolean),
    dryRun: false,
    approvalTicket: args && args.approvalTicket ? String(args.approvalTicket) : null,
    changeReason: args && args.changeReason ? String(args.changeReason) : null,
    changeScope: args && args.changeScope ? String(args.changeScope) : null
  });
  const successRequiredActions = [];
  if (!journalWrite.ok) {
    successRequiredActions.push({
      code: "MUTATION_JOURNAL_WRITE_FAILED",
      message: "Failed to persist mutation journal entry.",
      hint: journalWrite.error || "Check journal path permissions."
    });
  }
  writeStructuredLog("info", "mutation.success", {
    runId,
    tool: "ec2_apply_instance_profile",
    durationMs: Date.now() - startedMs,
    region: result && result.region ? result.region : null
  });
  return buildToolResult(
    attachPolicyCheckMeta({
      ok: true,
      action: "ec2_apply_instance_profile",
      startedAt,
      finishedAt,
      ...result,
      meta: {
        runId,
        tool: "ec2_apply_instance_profile",
        durationMs: Date.now() - startedMs,
        retryCount: Number(result && result.retryCount ? result.retryCount : 0)
      },
      userConfirmation: args && args.userConfirmation ? args.userConfirmation : null,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null,
      changeScope: args && args.changeScope ? args.changeScope : null,
      requiredActions: successRequiredActions,
      journal: {
        actionId,
        persisted: journalWrite.ok,
        path: journalWrite.path || runtime.mutationJournalPath || null,
        error: journalWrite.ok ? null : journalWrite.error
      }
    }, policyGate),
    { isError: false, responseType: "mutation" }
  );
}

async function executeEc2RollbackMutationTool(runtime, args) {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const runId = createRunId("mutation");
  writeStructuredLog("info", "mutation.start", {
    runId,
    tool: "ec2_rollback_last_change",
    action: "ec2_rollback_last_change",
    region: args && args.region ? String(args.region) : null
  });
  if (runtime.requireUserConfirmation) {
    const confirmation = normalizeConfirmationValue(args && args.userConfirmation);
    if (confirmation !== "yes") {
      const code = confirmation === "no" ? "CHANGE_NOT_CONFIRMED" : "CHANGE_CONFIRMATION_REQUIRED";
      const message = confirmation === "no"
        ? "User declined mutable rollback action."
        : "Explicit user confirmation is required for rollback action.";
      return buildToolResult(
        {
          ok: false,
          action: "ec2_rollback_last_change",
          startedAt,
          finishedAt: new Date().toISOString(),
          meta: {
            runId,
            tool: "ec2_rollback_last_change",
            durationMs: Date.now() - startedMs
          },
          requiredActions: [{
            code,
            message,
            hint: "Set userConfirmation='yes' to execute rollback or userConfirmation='no' to cancel."
          }]
        },
        { isError: true, responseType: "mutation" }
      );
    }
  }

  const journalPath = normalizeText(args && args.journalPath)
    ? path.resolve(expandHome(args.journalPath))
    : runtime.mutationJournalPath;
  const entries = readMutationJournalEntries(journalPath);
  let candidate = null;
  if (args && args.targetActionId) {
    const id = String(args.targetActionId);
    candidate = entries.find((item) => item && item.eventType === "mutation" && String(item.actionId || "") === id) || null;
  } else {
    candidate = findLatestRollbackCandidate(entries, {
      profile: args && args.profile ? args.profile : null,
      region: args && args.region ? args.region : null
    });
  }

  const candidateReversible = candidate && (candidate.reversible === true || (candidate.reversible == null && Boolean(candidate.inverseAction)));
  if (!candidate || !candidate.inverseAction || !candidateReversible) {
    writeStructuredLog("warn", "mutation.rollback_no_candidate", {
      runId,
      tool: "ec2_rollback_last_change",
      durationMs: Date.now() - startedMs
    });
    return buildToolResult(
      {
        ok: false,
        action: "ec2_rollback_last_change",
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: {
          runId,
          tool: "ec2_rollback_last_change",
          durationMs: Date.now() - startedMs
        },
        journalPath: journalPath || null,
        requiredActions: [{
          code: "NO_ROLLBACK_CANDIDATE",
          message: "No reversible EC2 mutation found in journal.",
          hint: "Run a reversible mutate action first (start/stop), then retry rollback."
        }]
      },
      { isError: true, responseType: "mutation" }
    );
  }

  const policyGate = mutationPolicyGate(runtime, args, {
    action: "ec2_rollback_last_change",
    profiles: [candidate.profile || "default"],
    regions: [candidate.region || ""].filter(Boolean),
    targetCount: Array.isArray(candidate.instanceIds) ? candidate.instanceIds.length : 0,
    approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
    changeReason: args && args.changeReason ? args.changeReason : null
  });
  if (!policyGate.allowed) {
    writeStructuredLog("warn", "mutation.policy_blocked", {
      runId,
      tool: "ec2_rollback_last_change",
      durationMs: Date.now() - startedMs,
      policyFile: policyGate.policyPath || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action: "ec2_rollback_last_change",
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: {
          runId,
          tool: "ec2_rollback_last_change",
          durationMs: Date.now() - startedMs
        },
        enterprisePolicyPath: policyGate.policyPath || null,
        requiredActions: policyGate.requiredActions
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const rollbackInput = {
    profile: candidate.profile || (args && args.profile ? String(args.profile) : "default"),
    region: candidate.region || (args && args.region ? String(args.region) : ""),
    instanceIds: Array.isArray(candidate.instanceIds) ? candidate.instanceIds : [],
    dryRun: args && args.dryRun === true,
    authMode: args && args.authMode ? String(args.authMode) : undefined,
    webIdentityRoleArn: args && args.webIdentityRoleArn ? String(args.webIdentityRoleArn) : undefined,
    webIdentityTokenFile: args && args.webIdentityTokenFile ? String(args.webIdentityTokenFile) : undefined,
    webIdentitySessionName: args && args.webIdentitySessionName ? String(args.webIdentitySessionName) : undefined
  };
  const rollbackResult = await runEc2InstanceAction(rollbackInput, candidate.inverseAction);
  if (!rollbackResult.ok) {
    writeStructuredLog("error", "mutation.rollback_failed", {
      runId,
      tool: "ec2_rollback_last_change",
      durationMs: Date.now() - startedMs,
      error: rollbackResult.error || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action: "ec2_rollback_last_change",
        startedAt,
        finishedAt: new Date().toISOString(),
        error: rollbackResult.error,
        rollbackCandidate: {
          actionId: candidate.actionId || null,
          action: candidate.action || null,
          inverseAction: candidate.inverseAction || null,
          profile: rollbackInput.profile,
          region: rollbackInput.region,
          instanceIds: rollbackInput.instanceIds
        },
        meta: {
          runId,
          tool: "ec2_rollback_last_change",
          durationMs: Date.now() - startedMs,
          retryCount: Number(rollbackResult && rollbackResult.retryCount ? rollbackResult.retryCount : 0)
        },
        requiredActions: rollbackResult.requiredAction ? [rollbackResult.requiredAction] : []
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const finishedAt = new Date().toISOString();
  const rollbackActionId = `rbk_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
  const journalWrite = appendMutationJournal(runtime, {
    journalPath,
    eventType: "rollback",
    actionId: rollbackActionId,
    targetActionId: candidate.actionId || null,
    recordedAt: finishedAt,
    tool: "ec2_rollback_last_change",
    action: candidate.inverseAction,
    reversible: false,
    preState: {
      candidateActionId: candidate.actionId || null,
      candidateAction: candidate.action || null,
      candidateInverseAction: candidate.inverseAction || null
    },
    postState: rollbackResult.response || null,
    profile: rollbackInput.profile,
    region: rollbackInput.region,
    instanceIds: rollbackInput.instanceIds,
    dryRun: rollbackInput.dryRun === true,
    approvalTicket: args && args.approvalTicket ? String(args.approvalTicket) : null,
    changeReason: args && args.changeReason ? String(args.changeReason) : null
  });
  const successRequiredActions = [];
  if (!journalWrite.ok) {
    successRequiredActions.push({
      code: "MUTATION_JOURNAL_WRITE_FAILED",
      message: "Rollback executed but failed to persist rollback journal entry.",
      hint: journalWrite.error || "Check journal path permissions."
    });
  }
  writeStructuredLog("info", "mutation.success", {
    runId,
    tool: "ec2_rollback_last_change",
    durationMs: Date.now() - startedMs,
    region: rollbackInput && rollbackInput.region ? rollbackInput.region : null
  });

  return buildToolResult(
    attachPolicyCheckMeta({
      ok: true,
      action: "ec2_rollback_last_change",
      startedAt,
      finishedAt,
      rolledBackActionId: candidate.actionId || null,
      rollbackAction: candidate.inverseAction,
      rollbackInput,
      rollbackResult,
      meta: {
        runId,
        tool: "ec2_rollback_last_change",
        durationMs: Date.now() - startedMs,
        retryCount: Number(rollbackResult && rollbackResult.retryCount ? rollbackResult.retryCount : 0)
      },
      requiredActions: successRequiredActions,
      journal: {
        actionId: rollbackActionId,
        persisted: journalWrite.ok,
        path: journalWrite.path || journalPath || runtime.mutationJournalPath || null,
        error: journalWrite.ok ? null : journalWrite.error
      }
    }, policyGate),
    { isError: false, responseType: "mutation" }
  );
}

function mutationControlSchema(extra = {}) {
  return {
    profile: z.string().min(1).optional().describe("AWS profile name (default: default)."),
    authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
    webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
    webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
    webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
    region: z.string().min(1).describe("AWS region, e.g. ap-southeast-1."),
    userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit user confirmation before mutable action. Use 'yes' to execute."),
    approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id for enterprise governance."),
    changeReason: z.string().min(1).optional().describe("Optional change reason for enterprise governance."),
    enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy file path override."),
    journalPath: z.string().min(1).optional().describe("Optional mutation journal path override."),
    changeScope: z.string().min(1).optional().describe("Optional change scope label for audit context."),
    ...extra
  };
}

async function executeRuntimeMutationSpec(spec, runtime, args) {
  const startedAt = new Date().toISOString();
  const startedMs = Date.now();
  const runId = createRunId("mutation");
  writeStructuredLog("info", "mutation.start", {
    runId,
    tool: spec.name,
    action: spec.name,
    region: args && args.region ? String(args.region) : null
  });
  if (runtime.requireUserConfirmation) {
    const confirmation = normalizeConfirmationValue(args && args.userConfirmation);
    if (confirmation !== "yes") {
      const code = confirmation === "no" ? "CHANGE_NOT_CONFIRMED" : "CHANGE_CONFIRMATION_REQUIRED";
      const message = confirmation === "no"
        ? "User declined mutable action."
        : "Explicit user confirmation is required for mutable action.";
      return buildToolResult(
        {
          ok: false,
          action: spec.name,
          startedAt,
          finishedAt: new Date().toISOString(),
          meta: {
            runId,
            tool: spec.name,
            durationMs: Date.now() - startedMs
          },
          requiredActions: [{
            code,
            message,
            hint: "Set userConfirmation='yes' to execute or userConfirmation='no' to cancel."
          }]
        },
        { isError: true, responseType: "mutation" }
      );
    }
  }

  const policyGate = mutationPolicyGate(runtime, args, spec.policyContext(args));
  if (!policyGate.allowed) {
    writeStructuredLog("warn", "mutation.policy_blocked", {
      runId,
      tool: spec.name,
      durationMs: Date.now() - startedMs,
      policyFile: policyGate.policyPath || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action: spec.name,
        startedAt,
        finishedAt: new Date().toISOString(),
        meta: {
          runId,
          tool: spec.name,
          durationMs: Date.now() - startedMs
        },
        enterprisePolicyPath: policyGate.policyPath || null,
        requiredActions: policyGate.requiredActions
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const result = await spec.execute(args);
  if (!result.ok) {
    writeStructuredLog("error", "mutation.failed", {
      runId,
      tool: spec.name,
      durationMs: Date.now() - startedMs,
      error: result.error || null
    });
    return buildToolResult(
      attachPolicyCheckMeta({
        ok: false,
        action: spec.name,
        startedAt,
        finishedAt: new Date().toISOString(),
        error: result.error,
        meta: {
          runId,
          tool: spec.name,
          durationMs: Date.now() - startedMs,
          retryCount: Number(result && result.retryCount ? result.retryCount : 0)
        },
        requiredActions: result.requiredAction ? [result.requiredAction] : []
      }, policyGate),
      { isError: true, responseType: "mutation" }
    );
  }

  const finishedAt = new Date().toISOString();
  const actionId = `mut_${Date.now().toString(36)}_${Math.random().toString(16).slice(2, 8)}`;
  const targetIds = Array.isArray(result.targetIds) ? result.targetIds : [];
  const journalWrite = appendMutationJournal(runtime, {
    journalPath: args && args.journalPath ? args.journalPath : null,
    eventType: "mutation",
    actionId,
    recordedAt: finishedAt,
    tool: spec.name,
    action: result.action || spec.name,
    inverseAction: result.inverseAction || null,
    inverseInput: result.inverseInput || null,
    reversible: Boolean(result.inverseAction),
    preState: result.inverseInput || null,
    postState: result.response || null,
    profile: result.profile || (args && args.profile ? String(args.profile) : "default"),
    region: result.region || (args && args.region ? String(args.region) : null),
    instanceIds: targetIds,
    dryRun: false,
    approvalTicket: args && args.approvalTicket ? String(args.approvalTicket) : null,
    changeReason: args && args.changeReason ? String(args.changeReason) : null,
    changeScope: args && args.changeScope ? String(args.changeScope) : null
  });
  const successRequiredActions = [];
  if (!journalWrite.ok) {
    successRequiredActions.push({
      code: "MUTATION_JOURNAL_WRITE_FAILED",
      message: "Failed to persist mutation journal entry.",
      hint: journalWrite.error || "Check journal path permissions."
    });
  }
  writeStructuredLog("info", "mutation.success", {
    runId,
    tool: spec.name,
    durationMs: Date.now() - startedMs,
    region: result && result.region ? result.region : null
  });

  return buildToolResult(
    attachPolicyCheckMeta({
      ok: true,
      action: spec.name,
      startedAt,
      finishedAt,
      ...result,
      meta: {
        runId,
        tool: spec.name,
        durationMs: Date.now() - startedMs,
        retryCount: Number(result && result.retryCount ? result.retryCount : 0)
      },
      userConfirmation: args && args.userConfirmation ? args.userConfirmation : null,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null,
      changeScope: args && args.changeScope ? args.changeScope : null,
      requiredActions: successRequiredActions,
      journal: {
        actionId,
        persisted: journalWrite.ok,
        path: journalWrite.path || runtime.mutationJournalPath || null,
        error: journalWrite.ok ? null : journalWrite.error
      }
    }, policyGate),
    { isError: false, responseType: "mutation" }
  );
}

function buildEcsMutationSpec() {
  return {
    name: "ecs_update_service_desired_count",
    title: "Update ECS Service Desired Count",
    description: "Updates desired count for an ECS service (optionally force new deployment).",
    inputSchema: mutationControlSchema({
      cluster: z.string().min(1).describe("ECS cluster name or ARN."),
      service: z.string().min(1).describe("ECS service name or ARN."),
      desiredCount: z.number().int().min(0).describe("Desired task count."),
      forceNewDeployment: z.boolean().optional().describe("If true, force a new deployment.")
    }),
    policyContext: (args) => ({
      action: "ecs_update_service_desired_count",
      profiles: [args && args.profile ? String(args.profile) : "default"],
      regions: args && args.region ? [String(args.region)] : [],
      targetCount: 1,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null
    }),
    execute: updateEcsServiceDesiredCount
  };
}

function buildAsgMutationSpec() {
  return {
    name: "asg_set_desired_capacity",
    title: "Set ASG Desired Capacity",
    description: "Sets desired capacity of one Auto Scaling Group.",
    inputSchema: mutationControlSchema({
      autoScalingGroupName: z.string().min(1).describe("Target Auto Scaling Group name."),
      desiredCapacity: z.number().int().min(0).describe("Desired capacity value."),
      honorCooldown: z.boolean().optional().describe("If true, honor cooldown.")
    }),
    policyContext: (args) => ({
      action: "asg_set_desired_capacity",
      profiles: [args && args.profile ? String(args.profile) : "default"],
      regions: args && args.region ? [String(args.region)] : [],
      targetCount: 1,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null
    }),
    execute: setAsgDesiredCapacity
  };
}

function buildRdsMutationSpecs() {
  const policyFor = (actionName) => (args) => {
    const ids = Array.isArray(args && args.dbInstanceIdentifiers) ? args.dbInstanceIdentifiers : [];
    return {
      action: actionName,
      profiles: [args && args.profile ? String(args.profile) : "default"],
      regions: args && args.region ? [String(args.region)] : [],
      targetCount: ids.length,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null
    };
  };
  return [
    {
      name: "rds_start_instances",
      title: "Start RDS Instances",
      description: "Starts one or more RDS DB instances.",
      inputSchema: mutationControlSchema({
        dbInstanceIdentifiers: z.array(z.string().min(1)).min(1).describe("Target RDS DB instance identifiers.")
      }),
      policyContext: policyFor("rds_start_instances"),
      execute: (args) => runRdsInstanceAction(args, "start")
    },
    {
      name: "rds_stop_instances",
      title: "Stop RDS Instances",
      description: "Stops one or more RDS DB instances (where supported).",
      inputSchema: mutationControlSchema({
        dbInstanceIdentifiers: z.array(z.string().min(1)).min(1).describe("Target RDS DB instance identifiers.")
      }),
      policyContext: policyFor("rds_stop_instances"),
      execute: (args) => runRdsInstanceAction(args, "stop")
    },
    {
      name: "rds_reboot_instances",
      title: "Reboot RDS Instances",
      description: "Reboots one or more RDS DB instances.",
      inputSchema: mutationControlSchema({
        dbInstanceIdentifiers: z.array(z.string().min(1)).min(1).describe("Target RDS DB instance identifiers."),
        forceFailover: z.boolean().optional().describe("If true, force failover when applicable.")
      }),
      policyContext: policyFor("rds_reboot_instances"),
      execute: (args) => runRdsInstanceAction(args, "reboot")
    }
  ];
}

function buildEksMutationSpec() {
  return {
    name: "eks_update_nodegroup_scaling",
    title: "Update EKS Nodegroup Scaling",
    description: "Updates scaling config (desired/min/max) for an EKS managed nodegroup.",
    inputSchema: mutationControlSchema({
      clusterName: z.string().min(1).describe("EKS cluster name."),
      nodegroupName: z.string().min(1).describe("EKS nodegroup name."),
      desiredSize: z.number().int().min(0).optional().describe("Desired node count."),
      minSize: z.number().int().min(0).optional().describe("Minimum node count."),
      maxSize: z.number().int().min(0).optional().describe("Maximum node count.")
    }),
    policyContext: (args) => ({
      action: "eks_update_nodegroup_scaling",
      profiles: [args && args.profile ? String(args.profile) : "default"],
      regions: args && args.region ? [String(args.region)] : [],
      targetCount: 1,
      approvalTicket: args && args.approvalTicket ? args.approvalTicket : null,
      changeReason: args && args.changeReason ? args.changeReason : null
    }),
    execute: updateEksNodegroupScaling
  };
}

function normalizeOperationId(value) {
  return String(value == null ? "" : value).trim().toLowerCase();
}

function extractGatewayExecuteArgs(input) {
  const payload = input && typeof input === "object" ? input : {};
  const candidates = [payload.args, payload.arguments, payload.input, payload.params];
  for (const candidate of candidates) {
    if (candidate && typeof candidate === "object" && !Array.isArray(candidate)) {
      return candidate;
    }
  }

  const clone = { ...payload };
  delete clone.operationId;
  delete clone.args;
  delete clone.arguments;
  delete clone.input;
  delete clone.params;
  return clone;
}

function gatewayInputSchemaFromShape(shape) {
  const safeShape = shape && typeof shape === "object" && !Array.isArray(shape) ? shape : {};
  return z.object(safeShape).strict();
}

function gatewayInputSchemaJson(shape) {
  const schema = gatewayInputSchemaFromShape(shape);
  try {
    return z.toJSONSchema(schema);
  } catch {
    return {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {},
      required: [],
      additionalProperties: false
    };
  }
}

function normalizeIssuePath(pathValue) {
  const parts = Array.isArray(pathValue) ? pathValue : [];
  if (!parts.length) return "$";
  return `$.${parts.map((part) => String(part)).join(".")}`;
}

function validateGatewayOperationArgs(operation, args) {
  const shape = operation && operation.inputSchemaShape ? operation.inputSchemaShape : {};
  const schema = gatewayInputSchemaFromShape(shape);
  const parsed = schema.safeParse(args && typeof args === "object" ? args : {});
  if (parsed.success) {
    return { ok: true, args: parsed.data, requiredActions: [] };
  }
  const issues = Array.isArray(parsed.error && parsed.error.issues) ? parsed.error.issues : [];
  const requiredActions = issues.map((issue, index) => ({
    code: "VALIDATION_ERROR",
    severity: "critical",
    owner: "operator",
    autoFixable: true,
    path: normalizeIssuePath(issue && issue.path),
    message: issue && issue.message ? issue.message : `Invalid input at index ${index}`,
    hint: "Call capabilities_detail for this operationId and follow inputSchemaJson/requiredFields."
  }));
  return { ok: false, args: null, requiredActions };
}

function buildGatewayOperationMetaMap() {
  const map = new Map();
  const put = (operationId, meta) => {
    map.set(operationId, {
      inputSchemaShape: {},
      requiredIAMActions: [],
      optionalIAMActions: [],
      examples: [],
      ...meta
    });
  };

  put("discover.aws_inventory_basic", {
    inputSchemaShape: toolSchemaBasic(),
    requiredIAMActions: ["sts:GetCallerIdentity"],
    optionalIAMActions: ["ec2:DescribeInstances", "lambda:ListFunctions", "elasticloadbalancing:DescribeLoadBalancers"],
    examples: [{ profiles: ["default"], regions: ["us-east-1"], includeEc2: true, includeLambda: true }]
  });
  put("discover.aws_inventory_advanced", {
    inputSchemaShape: toolSchemaAdvanced(),
    requiredIAMActions: ["sts:GetCallerIdentity"],
    optionalIAMActions: ["ssm:SendCommand", "ssm:GetCommandInvocation"],
    examples: [{ profiles: ["default"], regions: ["us-east-1"], includeEc2: true, runtimeSnapshot: true }]
  });
  put("discover.aws_inventory_summary", {
    inputSchemaShape: toolSchemaSummary(),
    requiredIAMActions: ["sts:GetCallerIdentity"],
    optionalIAMActions: ["ec2:DescribeInstances"],
    examples: [{ profiles: ["default"], regions: ["us-east-1"], sampleSize: 12 }]
  });
  put("discover.aws_inventory_detail", {
    inputSchemaShape: toolSchemaDetail(),
    requiredIAMActions: ["sts:GetCallerIdentity"],
    optionalIAMActions: ["ec2:DescribeInstances"],
    examples: [{ profiles: ["default"], regions: ["us-east-1"], resourceTypes: ["ec2"], limit: 100 }]
  });
  put("discover.list_bedrock_endpoints", {
    inputSchemaShape: aiBedrockReadSchema(),
    requiredIAMActions: ["bedrock:ListProvisionedModelThroughputs", "cloudwatch:GetMetricData"],
    optionalIAMActions: ["cloudwatch:ListMetrics"],
    examples: [{ profile: "default", region: "us-east-1", metricWindowMinutes: 60, errorRateThresholdPct: 5 }]
  });
  put("discover.list_sagemaker_endpoints", {
    inputSchemaShape: aiSagemakerReadSchema(),
    requiredIAMActions: ["sagemaker:ListEndpoints"],
    optionalIAMActions: [],
    examples: [{ profile: "default", region: "us-east-1", maxResults: 100 }]
  });
  put("system.get_server_runtime", {
    inputSchemaShape: {},
    requiredIAMActions: [],
    optionalIAMActions: []
  });
  put("system.cli_help", {
    inputSchemaShape: {},
    requiredIAMActions: [],
    optionalIAMActions: []
  });
  put("governance.verify_chain", {
    inputSchemaShape: {
      governanceLogPath: z.string().min(1).optional().describe("Optional governance JSONL path override."),
      strict: z.boolean().optional().describe("If true, invalid chain is treated as tool error.")
    },
    requiredIAMActions: [],
    optionalIAMActions: []
  });
  put("mutate.ec2_start_instances", {
    inputSchemaShape: ec2ActionSchema(),
    requiredIAMActions: ["ec2:StartInstances"],
    optionalIAMActions: ["ec2:DescribeInstances"]
  });
  put("mutate.ec2_stop_instances", {
    inputSchemaShape: ec2ActionSchema({
      force: z.boolean().optional().describe("If true, force stop is requested.")
    }),
    requiredIAMActions: ["ec2:StopInstances"],
    optionalIAMActions: ["ec2:DescribeInstances"]
  });
  put("mutate.ec2_reboot_instances", {
    inputSchemaShape: ec2ActionSchema(),
    requiredIAMActions: ["ec2:RebootInstances"],
    optionalIAMActions: ["ec2:DescribeInstances"]
  });
  put("mutate.ec2_apply_instance_profile", {
    inputSchemaShape: {
      profile: z.string().min(1).optional().describe("AWS profile name (default: default)."),
      authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
      webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
      webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
      webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
      region: z.string().min(1).describe("AWS region, e.g. ap-southeast-1."),
      instanceId: z.string().min(1).describe("Target EC2 instance id."),
      instanceProfileName: z.string().min(1).optional().describe("Target instance profile name."),
      instanceProfileArn: z.string().min(1).optional().describe("Target instance profile ARN."),
      allowReplaceProfile: z.boolean().optional().describe("If true, existing association can be replaced."),
      userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit user confirmation before mutable action. Use 'yes' to execute."),
      approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id for enterprise governance."),
      changeReason: z.string().min(1).optional().describe("Optional change reason for enterprise governance."),
      enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy file path override."),
      journalPath: z.string().min(1).optional().describe("Optional mutation journal path override."),
      changeScope: z.string().min(1).optional().describe("Optional change scope label for audit context.")
    },
    requiredIAMActions: ["ec2:AssociateIamInstanceProfile", "ec2:ReplaceIamInstanceProfileAssociation", "iam:PassRole"],
    optionalIAMActions: ["ec2:DescribeIamInstanceProfileAssociations"]
  });
  put("mutate.ec2_rollback_last_change", {
    inputSchemaShape: {
      profile: z.string().min(1).optional().describe("Optional profile filter for rollback candidate."),
      authMode: z.enum(AUTH_MODE_VALUES).optional().describe("AWS auth mode: auto, profile, or web-identity."),
      webIdentityRoleArn: z.string().min(1).optional().describe("Web identity role ARN (for OIDC/token-file auth)."),
      webIdentityTokenFile: z.string().min(1).optional().describe("Web identity token file path."),
      webIdentitySessionName: z.string().min(1).optional().describe("Optional role session name for web identity auth."),
      region: z.string().min(1).optional().describe("Optional region filter for rollback candidate."),
      targetActionId: z.string().min(1).optional().describe("Optional specific mutation actionId to roll back."),
      dryRun: z.boolean().optional().describe("If true, AWS DryRun is used where supported."),
      userConfirmation: z.enum(["yes", "no"]).optional().describe("Explicit user confirmation before mutable action. Use 'yes' to execute."),
      approvalTicket: z.string().min(1).optional().describe("Optional approval ticket id for enterprise governance."),
      changeReason: z.string().min(1).optional().describe("Optional change reason for enterprise governance."),
      enterprisePolicyPath: z.string().min(1).optional().describe("Optional enterprise policy file path override."),
      journalPath: z.string().min(1).optional().describe("Optional mutation journal path override.")
    },
    requiredIAMActions: ["ec2:StartInstances", "ec2:StopInstances"],
    optionalIAMActions: ["ec2:DescribeInstances"]
  });

  const ecsSpec = buildEcsMutationSpec();
  map.set(`mutate.${ecsSpec.name}`, {
    inputSchemaShape: ecsSpec.inputSchema,
    requiredIAMActions: ["ecs:UpdateService"],
    optionalIAMActions: ["ecs:DescribeServices"],
    examples: [{ region: "us-east-1", cluster: "example", service: "api", desiredCount: 2, userConfirmation: "yes" }]
  });

  const asgSpec = buildAsgMutationSpec();
  map.set(`mutate.${asgSpec.name}`, {
    inputSchemaShape: asgSpec.inputSchema,
    requiredIAMActions: ["autoscaling:SetDesiredCapacity"],
    optionalIAMActions: ["autoscaling:DescribeAutoScalingGroups"]
  });

  const rdsSpecs = buildRdsMutationSpecs();
  for (const spec of rdsSpecs) {
    map.set(`mutate.${spec.name}`, {
      inputSchemaShape: spec.inputSchema,
      requiredIAMActions: spec.name.includes("reboot")
        ? ["rds:RebootDBInstance"]
        : (spec.name.includes("start") ? ["rds:StartDBInstance"] : ["rds:StopDBInstance"]),
      optionalIAMActions: ["rds:DescribeDBInstances"]
    });
  }

  const eksSpec = buildEksMutationSpec();
  map.set(`mutate.${eksSpec.name}`, {
    inputSchemaShape: eksSpec.inputSchema,
    requiredIAMActions: ["eks:UpdateNodegroupConfig"],
    optionalIAMActions: ["eks:DescribeNodegroup"]
  });

  return map;
}

let gatewayOperationMetaMap = null;
function getGatewayOperationMeta(operationId) {
  if (!gatewayOperationMetaMap) {
    gatewayOperationMetaMap = buildGatewayOperationMetaMap();
  }
  return gatewayOperationMetaMap.get(operationId) || {
    inputSchemaShape: {},
    requiredIAMActions: [],
    optionalIAMActions: [],
    examples: []
  };
}

function gatewayOperationDetail(operation) {
  const schemaShape = operation && operation.inputSchemaShape ? operation.inputSchemaShape : {};
  const inputSchemaJson = gatewayInputSchemaJson(schemaShape);
  const requiredFields = Array.isArray(inputSchemaJson && inputSchemaJson.required)
    ? inputSchemaJson.required.map((name) => String(name))
    : [];
  return {
    inputSchemaJson,
    requiredFields,
    examples: Array.isArray(operation && operation.examples) ? operation.examples : [],
    requiredIAMActions: Array.isArray(operation && operation.requiredIAMActions) ? operation.requiredIAMActions : [],
    optionalIAMActions: Array.isArray(operation && operation.optionalIAMActions) ? operation.optionalIAMActions : []
  };
}

function gatewayOperationShape(operation) {
  return {
    operationId: operation.operationId,
    category: operation.category,
    summary: operation.summary,
    risk: operation.risk,
    mutable: operation.mutable,
    requiresConfirmation: operation.requiresConfirmation,
    enabled: operation.enabled !== false
  };
}

function buildGatewayOperationCatalog(runtime) {
  const includeReadonly = runtime.surface !== "mutate";
  const includeMutate = runtime.surface !== "readonly";
  const operations = [];

  const add = (op) => {
    const operationId = String(op && op.operationId ? op.operationId : "");
    const meta = getGatewayOperationMeta(operationId);
    operations.push({
      enabled: true,
      ...op,
      ...meta
    });
  };

  if (includeReadonly) {
    if (runtime.exposeBasicDiscover) {
      add({
        operationId: "discover.aws_inventory_basic",
        category: "discovery",
        summary: "Run compact multi-service inventory.",
        risk: "read",
        mutable: false,
        requiresConfirmation: false,
        inputGuide: {
          required: [],
          optional: ["profiles", "regions", "mode", "schemaTier", "includeEc2", "includeLambda", "include*"],
          schemaTier: "basic"
        },
        execute: (args) => executeDiscoverBasicOperation(args, runtime, "discover.aws_inventory_basic")
      });
    }

    if (runtime.exposeAdvancedDiscover) {
      add({
        operationId: "discover.aws_inventory_advanced",
        category: "discovery",
        summary: "Run full inventory/runtime workflow with advanced input schema.",
        risk: "read",
        mutable: false,
        requiresConfirmation: false,
        inputGuide: {
          required: [],
          optional: ["profiles", "regions", "instanceIds", "mode", "schemaTier", "runtimeSnapshot", "include*"],
          schemaTier: "advanced"
        },
        execute: (args) => executeDiscoverBasicOperation(args, runtime, "discover.aws_inventory_advanced")
      });

      add({
        operationId: "discover.aws_inventory_summary",
        category: "discovery",
        summary: "Run summary-first discovery with selector hints.",
        risk: "read",
        mutable: false,
        requiresConfirmation: false,
        inputGuide: {
          required: [],
          optional: ["profiles", "regions", "sampleSize", "include*", "mode"]
        },
        execute: (args) => executeDiscoverSummaryOperation(args, runtime, "discover.aws_inventory_summary")
      });

      add({
        operationId: "discover.aws_inventory_detail",
        category: "discovery",
        summary: "Run detailed discovery filtered by resource selectors.",
        risk: "read",
        mutable: false,
        requiresConfirmation: false,
        inputGuide: {
          required: [],
          optional: ["profiles", "regions", "resourceTypes", "resourceIds", "offset", "limit", "include*"]
        },
        execute: (args) => executeDiscoverDetailOperation(args, runtime, "discover.aws_inventory_detail")
      });
    }

    add({
      operationId: "discover.list_bedrock_endpoints",
      category: "discovery",
      summary: "List Bedrock provisioned endpoints and monitor invocation health metrics.",
      risk: "read",
      mutable: false,
      requiresConfirmation: false,
      inputGuide: {
        required: ["region"],
        optional: ["profile", "maxResults", "metricWindowMinutes", "errorRateThresholdPct"]
      },
      execute: (args) => executeListBedrockEndpointsOperation(args)
    });

    add({
      operationId: "discover.list_sagemaker_endpoints",
      category: "discovery",
      summary: "List SageMaker endpoints and flag Failed/OutOfService states.",
      risk: "read",
      mutable: false,
      requiresConfirmation: false,
      inputGuide: {
        required: ["region"],
        optional: ["profile", "maxResults", "endpointNames"]
      },
      execute: (args) => executeListSagemakerEndpointsOperation(args)
    });
  }

  add({
    operationId: "system.get_server_runtime",
    category: "system",
    summary: "Return current runtime, policy, and exposed operation metadata.",
    risk: "read",
    mutable: false,
    requiresConfirmation: false,
    inputGuide: { required: [], optional: [] },
    execute: () => executeRuntimeStateOperation(runtime)
  });

  add({
    operationId: "governance.verify_chain",
    category: "governance",
    summary: "Verify governance log hash-chain integrity.",
    risk: "read",
    mutable: false,
    requiresConfirmation: false,
    inputGuide: {
      required: [],
      optional: ["governanceLogPath", "strict"]
    },
    execute: (args) => executeGovernanceVerifyOperation(runtime, args)
  });

  add({
    operationId: "system.cli_help",
    category: "system",
    summary: "Return local CLI usage text.",
    risk: "read",
    mutable: false,
    requiresConfirmation: false,
    inputGuide: { required: [], optional: [] },
    execute: () => executeCliHelpOperation()
  });

  if (includeMutate) {
    add({
      operationId: "mutate.ec2_start_instances",
      category: "mutation",
      summary: "Start EC2 instances.",
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "instanceIds"],
        optional: ["profile", "dryRun", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeEc2MutationActionTool(runtime, "ec2_start_instances", "start", args)
    });

    add({
      operationId: "mutate.ec2_stop_instances",
      category: "mutation",
      summary: "Stop EC2 instances.",
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "instanceIds"],
        optional: ["profile", "force", "dryRun", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeEc2MutationActionTool(runtime, "ec2_stop_instances", "stop", args)
    });

    add({
      operationId: "mutate.ec2_reboot_instances",
      category: "mutation",
      summary: "Reboot EC2 instances.",
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "instanceIds"],
        optional: ["profile", "dryRun", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeEc2MutationActionTool(runtime, "ec2_reboot_instances", "reboot", args)
    });

    add({
      operationId: "mutate.ec2_apply_instance_profile",
      category: "mutation",
      summary: "Associate or replace EC2 IAM instance profile.",
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "instanceId", "instanceProfileName|instanceProfileArn"],
        optional: ["profile", "allowReplaceProfile", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeEc2ProfileMutationTool(runtime, args)
    });

    add({
      operationId: "mutate.ec2_rollback_last_change",
      category: "mutation",
      summary: "Rollback latest reversible EC2 mutation journal entry.",
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: [],
        optional: ["profile", "region", "targetActionId", "dryRun", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeEc2RollbackMutationTool(runtime, args)
    });

    const ecsSpec = buildEcsMutationSpec();
    add({
      operationId: `mutate.${ecsSpec.name}`,
      category: "mutation",
      summary: ecsSpec.description,
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "cluster", "service", "desiredCount"],
        optional: ["profile", "forceNewDeployment", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeRuntimeMutationSpec(ecsSpec, runtime, args)
    });

    const asgSpec = buildAsgMutationSpec();
    add({
      operationId: `mutate.${asgSpec.name}`,
      category: "mutation",
      summary: asgSpec.description,
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "autoScalingGroupName", "desiredCapacity"],
        optional: ["profile", "honorCooldown", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeRuntimeMutationSpec(asgSpec, runtime, args)
    });

    for (const spec of buildRdsMutationSpecs()) {
      add({
        operationId: `mutate.${spec.name}`,
        category: "mutation",
        summary: spec.description,
        risk: "change",
        mutable: true,
        requiresConfirmation: runtime.requireUserConfirmation,
        inputGuide: {
          required: ["region", "dbInstanceIdentifiers"],
          optional: ["profile", "forceFailover", "userConfirmation", "approvalTicket", "changeReason"]
        },
        execute: (args) => executeRuntimeMutationSpec(spec, runtime, args)
      });
    }

    const eksSpec = buildEksMutationSpec();
    add({
      operationId: `mutate.${eksSpec.name}`,
      category: "mutation",
      summary: eksSpec.description,
      risk: "change",
      mutable: true,
      requiresConfirmation: runtime.requireUserConfirmation,
      inputGuide: {
        required: ["region", "clusterName", "nodegroupName", "desiredSize|minSize|maxSize"],
        optional: ["profile", "userConfirmation", "approvalTicket", "changeReason"]
      },
      execute: (args) => executeRuntimeMutationSpec(eksSpec, runtime, args)
    });
  }

  return operations;
}

function registerGatewayTools(server, options = {}) {
  const runtime = normalizeRuntimeOptions(options);

  server.registerTool(
    "capabilities_summary",
    {
      title: "Gateway Capabilities Summary",
      description: "Returns operation categories and operationId list for gateway execution.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: {
        category: z.string().min(1).optional().describe("Optional category filter (discovery|mutation|governance|system)."),
        includeDetails: z.boolean().optional().describe("If true, include operation summaries in response.")
      }
    },
    async (args) => {
      const catalog = buildGatewayOperationCatalog(runtime);
      const category = normalizeText(args && args.category);
      const filtered = category
        ? catalog.filter((op) => op.category === category)
        : catalog.slice();

      const categoryCounts = {};
      for (const op of filtered) {
        categoryCounts[op.category] = (categoryCounts[op.category] || 0) + 1;
      }

      const includeDetails = args && args.includeDetails !== false;
      const payload = {
        ok: true,
        toolModel: runtime.toolModel,
        surface: runtime.surface,
        totalOperations: filtered.length,
        categories: Object.entries(categoryCounts)
          .map(([id, count]) => ({ id, operationCount: count }))
          .sort((a, b) => a.id.localeCompare(b.id)),
        operations: includeDetails ? filtered.map((op) => gatewayOperationShape(op)) : [],
        nextStep: {
          detailTool: "capabilities_detail",
          executeTool: "gateway_execute",
          hint: "Choose an operationId, inspect details, then execute via gateway_execute."
        }
      };
      return buildToolResult(payload, { isError: false, responseType: "capabilities_summary" });
    }
  );

  server.registerTool(
    "capabilities_detail",
    {
      title: "Gateway Capability Detail",
      description: "Returns detailed execution contract for one operationId.",
      annotations: {
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false
      },
      inputSchema: {
        operationId: z.string().min(1).describe("Operation identifier from capabilities_summary.")
      }
    },
    async (args) => {
      const operationId = normalizeOperationId(args && args.operationId);
      const catalog = buildGatewayOperationCatalog(runtime);
      const operation = catalog.find((op) => op.operationId === operationId);
      if (!operation) {
        return buildToolResult(
          {
            ok: false,
            operationId,
            requiredActions: [{
              code: "UNSUPPORTED_OPERATION",
              message: `Unknown operationId: ${operationId || "(empty)"}`,
              hint: "Call capabilities_summary and choose an operationId from the list."
            }]
          },
          { isError: true, responseType: "capabilities_detail" }
        );
      }

      const payload = {
        ok: true,
        toolModel: runtime.toolModel,
        surface: runtime.surface,
        operation: {
          ...gatewayOperationShape(operation),
          inputGuide: operation.inputGuide || { required: [], optional: [] },
          ...gatewayOperationDetail(operation)
        },
        executeTool: "gateway_execute"
      };
      return buildToolResult(payload, { isError: false, responseType: "capabilities_detail" });
    }
  );

  server.registerTool(
    "gateway_execute",
    {
      title: "Gateway Execute",
      description: "Executes an operationId by routing to internal AWS operation handlers.",
      annotations: {
        readOnlyHint: false,
        destructiveHint: true,
        idempotentHint: false,
        openWorldHint: true
      },
      inputSchema: {
        operationId: z.string().min(1).describe("Operation identifier from capabilities_summary."),
        args: z.record(z.string(), z.unknown()).optional().describe("Operation arguments object."),
        arguments: z.record(z.string(), z.unknown()).optional().describe("Alias for args."),
        input: z.record(z.string(), z.unknown()).optional().describe("Alias for args."),
        params: z.record(z.string(), z.unknown()).optional().describe("Alias for args.")
      }
    },
    async (input) => {
      const operationId = normalizeOperationId(input && input.operationId);
      const catalog = buildGatewayOperationCatalog(runtime);
      const operation = catalog.find((op) => op.operationId === operationId);
      if (!operation) {
        return buildToolResult(
          {
            ok: false,
            operationId,
            requiredActions: [{
              code: "UNSUPPORTED_OPERATION",
              message: `Unknown operationId: ${operationId || "(empty)"}`,
              hint: "Call capabilities_summary first and execute only listed operationIds."
            }]
          },
          { isError: true, responseType: "gateway_execute" }
        );
      }

      const opArgs = extractGatewayExecuteArgs(input);
      const validation = validateGatewayOperationArgs(operation, opArgs);
      if (!validation.ok) {
        return buildToolResult(
          {
            ok: false,
            operationId: operation.operationId,
            requiredActions: validation.requiredActions
          },
          { isError: true, responseType: "gateway_execute" }
        );
      }
      const result = await operation.execute(validation.args);
      return annotateToolResult(result, {
        gateway: {
          operationId: operation.operationId,
          category: operation.category,
          mutable: operation.mutable,
          toolModel: runtime.toolModel,
          surface: runtime.surface
        }
      });
    }
  );
}

async function registerTools(server, options = {}) {
  const runtime = normalizeRuntimeOptions(options);
  registerGatewayTools(server, runtime);
}

async function startMcpServer(options = {}) {
  const runtime = normalizeRuntimeOptions(options);
  if (shouldShowHelp(process.argv.slice(2))) {
    process.stdout.write(usageText(runtime));
    return;
  }

  const server = new McpServer({
    name: runtime.serverName,
    version: pkg.version
  });

  await registerTools(server, runtime);

  const transport = new StdioServerTransport();
  await server.connect(transport);
}

async function main() {
  await startMcpServer({
    binaryName: DEFAULT_BINARY_NAME,
    serverName: DEFAULT_SERVER_NAME,
    surface: "all",
    exposeBasicDiscover: true,
    exposeAdvancedDiscover: true,
    requireUserConfirmation: true
  });
}

if (require.main === module) {
  main().catch((error) => {
    const message = error && error.stack ? error.stack : String(error);
    process.stderr.write(`mcp-aws-manager-mcp startup error: ${message}\n`);
    process.exitCode = 1;
  });
}

module.exports = {
  startMcpServer,
  normalizeRuntimeOptions
};
