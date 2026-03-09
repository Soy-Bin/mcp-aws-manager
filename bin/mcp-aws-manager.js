#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const { spawn, spawnSync } = require("node:child_process");
const {
  OUTPUT_FORMATS,
  OUTPUT_PROFILE_NAMES,
  OUTPUT_RENDERER_TEMPLATES,
  OUTPUT_SECTIONS,
  buildOutputBundle,
  renderOutputBundle,
  detectClientProfileFromEnv
} = require("./lib/output-presentation.js");
const {
  POLICY_PACKS,
  DEFAULT_DISPATCH_TIMEOUT_MS,
  defaultIntegrationConfigPath,
  loadIntegrationState,
  saveIntegrationState,
  listConnectorCatalog,
  connectorExists,
  parseSetPairs,
  validateConnectorConfig,
  setIntegrationEnabled,
  updateIntegrationConfig,
  setPolicyPack,
  evaluatePolicyPack,
  redactSensitive,
  dispatchIntegrationEvents,
  doctorIntegrations
} = require("./lib/integrations.js");
const {
  loadEnterprisePolicy,
  evaluateMutationPolicy,
  verifyGovernanceChain
} = require("./lib/enterprise-controls.js");

const TOTAL_STEPS = 19;
const DEFAULT_SNAPSHOT_CONCURRENCY = 3;
const DEFAULT_SNAPSHOT_PROFILE = "standard";
const MAX_SSM_FILTER_IDS = 50;
const DOMAIN_MAX_PIPELINES_PER_REGION = 25;
const DOMAIN_MAX_PIPELINE_EXECUTIONS = 5;
const DOMAIN_MAX_FINDINGS = 100;
const APP_ANALYSIS_MAX_FINDINGS = 80;
const APP_ANALYSIS_DISK_HIGH_PCT = 90;
const APP_ANALYSIS_MEM_HIGH_PCT = 90;
const ACM_EXPIRING_SOON_DAYS = 30;
const DEFAULT_SERVER_NAME = "mcp-aws-manager";
const DEFAULT_MCP_COMMAND = "mcp-aws-manager-mcp";
const DEFAULT_MCP_COMMAND_ENTRY = path.resolve(__dirname, "mcp-aws-manager-mcp.js");
const PACKAGE_JSON_PATH = path.resolve(__dirname, "..", "package.json");
const DEFAULT_HTML_REPORT_NAME = "aws-inventory.html";
const DEFAULT_TOPOLOGY_REPORT_NAME = "aws-topology.json";
const DEFAULT_RELATIONSHIPS_REPORT_NAME = "aws-relationships.json";
const DEFAULT_GOVERNANCE_LOG_NAME = "mcp-aws-governance-log.jsonl";
const DEFAULT_INCIDENT_REPORT_NAME = "incident-escalation.json";
const DEFAULT_ENTERPRISE_POLICY_NAME = "enterprise-policy.json";
const SUPPORTED_CLIENTS = new Set(["codex", "claude", "cursor", "windsurf", "antigravity"]);
const EDITOR_STYLE_CLIENTS = new Set(["cursor", "windsurf", "antigravity"]);
const INTERNAL_BACKEND_ID = "internal";
const AUTH_MODES = Object.freeze(["auto", "profile", "web-identity"]);
const SNAPSHOT_PROFILES = Object.freeze({
  quick: Object.freeze({ timeoutSec: 30, concurrency: 2, maxKb: 32 }),
  standard: Object.freeze({ timeoutSec: 60, concurrency: 3, maxKb: 64 }),
  deep: Object.freeze({ timeoutSec: 120, concurrency: 5, maxKb: 256 })
});
const REQUIRED_ACTION_DEFAULTS = Object.freeze({
  SSO_LOGIN_NEEDED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SSO_REAUTH_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  AWS_CREDENTIALS_REQUIRED: Object.freeze({ severity: "high", owner: "cloud-operator", autoFixable: false }),
  WEB_IDENTITY_CONFIG_REQUIRED: Object.freeze({ severity: "high", owner: "cloud-operator", autoFixable: true }),
  WEB_IDENTITY_TOKEN_FILE_NOT_FOUND: Object.freeze({ severity: "high", owner: "cloud-operator", autoFixable: true }),
  SET_SSM_INSTANCE_PROFILE: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: true }),
  SSM_ROLE_OR_AGENT_REQUIRED: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: true }),
  INSTANCE_HAS_PROFILE: Object.freeze({ severity: "medium", owner: "platform-admin", autoFixable: true }),
  IAM_PROFILE_ASSOCIATION_FAILED: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: false }),
  IAM_PROFILE_REPLACE_FAILED: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: false }),
  SSM_RUNCOMMAND_PERMISSION_REQUIRED: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: false }),
  LAMBDA_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  ELBV2_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  ASG_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  RDS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  CICD_CODEPIPELINE_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "devops-operator", autoFixable: false }),
  CICD_CODEBUILD_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "devops-operator", autoFixable: false }),
  CICD_CODEDEPLOY_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "devops-operator", autoFixable: false }),
  ELASTICACHE_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  ROUTE53_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  VPC_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  ECS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  S3_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  IAM_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  KMS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  CLOUDWATCH_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  CLOUDTRAIL_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  CONFIG_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SECRETS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SSM_PARAMETER_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SECURITY_POSTURE_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "security-operator", autoFixable: false }),
  SECURITY_CONFIG_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "security-operator", autoFixable: false }),
  SECURITY_INSPECTOR2_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "security-operator", autoFixable: false }),
  SECURITY_ACM_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "security-operator", autoFixable: false }),
  SECURITY_ACM_CERT_EXPIRING: Object.freeze({ severity: "high", owner: "security-operator", autoFixable: false }),
  ECR_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  DYNAMODB_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SNS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  EVENTBRIDGE_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  SQS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  ACM_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  KINESIS_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  MSK_LIST_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  BUDGETS_READ_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  COST_ANOMALY_READ_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "cloud-operator", autoFixable: false }),
  FINOPS_COST_EXPLORER_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "finops-operator", autoFixable: false }),
  FINOPS_SAVINGSPLANS_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "finops-operator", autoFixable: false }),
  FINOPS_RESERVATIONS_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "finops-operator", autoFixable: false }),
  ORG_LIST_ACCOUNTS_PERMISSION_REQUIRED: Object.freeze({ severity: "medium", owner: "platform-admin", autoFixable: false }),
  ORG_ASSUME_ROLE_FAILED: Object.freeze({ severity: "medium", owner: "platform-admin", autoFixable: false }),
  CHANGE_CONFIRMATION_REQUIRED: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  CHANGE_NOT_CONFIRMED: Object.freeze({ severity: "medium", owner: "change-manager", autoFixable: false }),
  INCIDENT_ESCALATION_RECOMMENDED: Object.freeze({ severity: "high", owner: "incident-manager", autoFixable: false }),
  INCIDENT_WEBHOOK_DISPATCH_FAILED: Object.freeze({ severity: "high", owner: "incident-manager", autoFixable: false }),
  POLICY_PACK_BLOCKED_CHANGE: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_NOT_FOUND: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_INVALID: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_BLOCKED_ACTION: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_DISCOVER_REMEDIATION_BLOCKED: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_BLOCKED_PROFILE: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_BLOCKED_REGION: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  ENTERPRISE_POLICY_BATCH_TOO_LARGE: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  APPROVAL_TICKET_REQUIRED: Object.freeze({ severity: "high", owner: "change-manager", autoFixable: false }),
  APPROVAL_TICKET_INVALID: Object.freeze({ severity: "medium", owner: "change-manager", autoFixable: false }),
  CHANGE_REASON_REQUIRED: Object.freeze({ severity: "medium", owner: "change-manager", autoFixable: false }),
  INTEGRATION_CONFIG_LOAD_FAILED: Object.freeze({ severity: "high", owner: "platform-admin", autoFixable: false }),
  INTEGRATION_CONFIG_MISSING: Object.freeze({ severity: "medium", owner: "platform-admin", autoFixable: true }),
  INTEGRATION_DISPATCH_FAILED: Object.freeze({ severity: "medium", owner: "platform-admin", autoFixable: false }),
  GOVERNANCE_LOG_WRITE_FAILED: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  MANUAL_SERVER_LIST_EMPTY: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  MANUAL_SERVER_HOST_REQUIRED: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  PEM_KEY_NOT_FOUND: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  BASTION_PEM_KEY_NOT_FOUND: Object.freeze({ severity: "medium", owner: "operator", autoFixable: true }),
  PEM_MAPPING_REQUIRED: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  SSH_CLIENT_NOT_FOUND: Object.freeze({ severity: "low", owner: "operator", autoFixable: true }),
  SSH_AUTH_OR_CONNECT_FAILED: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  GOVERNANCE_LOG_NOT_FOUND: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  GOVERNANCE_LOG_READ_FAILED: Object.freeze({ severity: "medium", owner: "operator", autoFixable: false }),
  GOVERNANCE_LOG_INVALID_JSON: Object.freeze({ severity: "high", owner: "operator", autoFixable: false }),
  GOVERNANCE_CHAIN_MISSING_HASH: Object.freeze({ severity: "high", owner: "operator", autoFixable: false }),
  GOVERNANCE_CHAIN_HASH_MISMATCH: Object.freeze({ severity: "high", owner: "operator", autoFixable: false }),
  GOVERNANCE_CHAIN_PREV_HASH_MISMATCH: Object.freeze({ severity: "high", owner: "operator", autoFixable: false }),
  GOVERNANCE_CHAIN_BROKEN: Object.freeze({ severity: "high", owner: "operator", autoFixable: false })
});
const POLICY_PACK_NAMES = Object.keys(POLICY_PACKS);
const ASSUMED_PROFILE_PREFIX = "assume-role://";
const assumeRoleProviderCache = new Map();
let packageVersionCache = null;

function eprint(msg) {
  process.stderr.write(String(msg) + "\n");
}

function progress(config, step, title) {
  if (!config.noProgress) {
    eprint(`[${step}/${TOTAL_STEPS}] ${title}`);
  }
}

function envText(name) {
  const value = process.env[name];
  if (value == null) return null;
  const text = String(value).trim();
  return text || null;
}

function envBool(name) {
  const value = envText(name);
  if (!value) return false;
  return ["1", "true", "yes", "on"].includes(value.toLowerCase());
}

function parseCsv(raw) {
  if (!raw) return null;
  const list = String(raw)
    .split(",")
    .map((v) => v.trim())
    .filter(Boolean);
  return list.length ? list : null;
}

function pathCompareKey(value) {
  const resolved = path.resolve(String(value || ""));
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function uniquePaths(values) {
  const out = [];
  const seen = new Set();
  for (const raw of Array.isArray(values) ? values : []) {
    const text = String(raw || "").trim();
    if (!text) continue;
    const key = pathCompareKey(text);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(path.resolve(text));
  }
  return out;
}

function readPathEnvDirs() {
  const raw = process.env.PATH || process.env.Path || process.env.path || "";
  if (!raw) return [];
  return String(raw)
    .split(path.delimiter)
    .map((item) => String(item || "").trim())
    .filter(Boolean);
}

function fileExists(filePath) {
  try {
    return fs.statSync(filePath).isFile();
  } catch (_error) {
    return false;
  }
}

function readCurrentPackageVersion() {
  if (packageVersionCache) return packageVersionCache;
  try {
    const parsed = JSON.parse(fs.readFileSync(PACKAGE_JSON_PATH, "utf8"));
    const value = String(parsed && parsed.version ? parsed.version : "").trim();
    packageVersionCache = value || "latest";
  } catch (_error) {
    packageVersionCache = "latest";
  }
  return packageVersionCache;
}

function isLikelyNpxCachePath(filePath) {
  const normalized = String(filePath || "")
    .replace(/\\/g, "/")
    .toLowerCase();
  return normalized.includes("/_npx/");
}

function lookupCommandInPath(commandName) {
  const bin = String(commandName || "").trim();
  if (!bin) return null;
  const lookupTool = process.platform === "win32" ? "where.exe" : "which";
  try {
    const run = spawnSync(lookupTool, [bin], {
      stdio: "pipe",
      encoding: "utf8",
      shell: false,
      timeout: 2500,
      windowsHide: true
    });
    if (!run || run.status !== 0) return null;
    const lines = String(run.stdout || "")
      .split(/\r?\n/)
      .map((line) => String(line || "").trim())
      .filter(Boolean);
    for (const line of lines) {
      const resolved = path.resolve(line);
      if (fileExists(resolved)) return resolved;
    }
  } catch (_error) {
    return null;
  }
  return null;
}

function resolveNpxCommandBinary() {
  if (process.platform === "win32") {
    const nodeDir = path.dirname(path.resolve(String(process.execPath || "")));
    const bundled = path.join(nodeDir, "npx.cmd");
    if (fileExists(bundled)) return bundled;
    return lookupCommandInPath("npx.cmd") || lookupCommandInPath("npx") || "npx";
  }
  return lookupCommandInPath("npx") || "npx";
}

function resolveWindowsMcpCommand() {
  if (process.platform !== "win32") return null;

  const fromPathCmd = lookupCommandInPath(`${DEFAULT_MCP_COMMAND}.cmd`);
  if (fromPathCmd) {
    return { mcpCommand: fromPathCmd, mcpArgs: [], resolution: "windows-cmd-path" };
  }

  const packageRoot = path.resolve(__dirname, "..");
  const nodeModulesDir = path.dirname(packageRoot);
  const npmRootCandidate = path.dirname(nodeModulesDir);
  const npmPrefix = envText("npm_config_prefix");
  const appData = envText("APPDATA");
  const candidateDirs = uniquePaths([
    path.join(nodeModulesDir, ".bin"),
    npmRootCandidate,
    npmPrefix ? path.resolve(expandHome(npmPrefix)) : null,
    appData ? path.join(path.resolve(appData), "npm") : null,
    ...readPathEnvDirs()
  ]);

  for (const dirPath of candidateDirs) {
    const candidate = path.join(dirPath, `${DEFAULT_MCP_COMMAND}.cmd`);
    if (!fileExists(candidate)) continue;
    return { mcpCommand: candidate, mcpArgs: [], resolution: "windows-cmd-absolute" };
  }

  const fromPathGeneric = lookupCommandInPath(DEFAULT_MCP_COMMAND);
  if (fromPathGeneric && fromPathGeneric.toLowerCase().endsWith(".cmd")) {
    return { mcpCommand: fromPathGeneric, mcpArgs: [], resolution: "windows-cmd-generic" };
  }
  return null;
}

function resolvePosixMcpCommand() {
  if (process.platform === "win32") return null;

  const fromPath = lookupCommandInPath(DEFAULT_MCP_COMMAND);
  if (fromPath) {
    return { mcpCommand: fromPath, mcpArgs: [], resolution: "posix-path-absolute" };
  }

  const packageRoot = path.resolve(__dirname, "..");
  const localBin = path.join(path.dirname(packageRoot), ".bin", DEFAULT_MCP_COMMAND);
  if (fileExists(localBin)) {
    return { mcpCommand: localBin, mcpArgs: [], resolution: "posix-local-bin" };
  }
  return null;
}

function resolveNodeScriptMcpTarget() {
  if (!fileExists(DEFAULT_MCP_COMMAND_ENTRY)) return null;
  const nodeBin = path.resolve(String(process.execPath || ""));
  if (!fileExists(nodeBin)) return null;
  const ephemeral = isLikelyNpxCachePath(DEFAULT_MCP_COMMAND_ENTRY);
  return {
    mcpCommand: nodeBin,
    mcpArgs: [DEFAULT_MCP_COMMAND_ENTRY],
    resolution: ephemeral ? "node-script-ephemeral" : "node-script-absolute",
    ephemeral
  };
}

function resolveNpxMcpTarget() {
  const npxCommand = resolveNpxCommandBinary();
  if (!npxCommand) return null;
  const version = readCurrentPackageVersion();
  return {
    mcpCommand: npxCommand,
    mcpArgs: ["-y", "-p", `mcp-aws-manager@${version}`, DEFAULT_MCP_COMMAND],
    resolution: "npx-pinned"
  };
}

function resolveDefaultRegistrationTarget() {
  const serverName = DEFAULT_SERVER_NAME;
  const windowsCmdTarget = resolveWindowsMcpCommand();
  const posixTarget = resolvePosixMcpCommand();
  const nodeScriptTarget = resolveNodeScriptMcpTarget();
  const npxTarget = resolveNpxMcpTarget();

  if (process.platform === "win32") {
    if (windowsCmdTarget) return { serverName, ...windowsCmdTarget };
    if (nodeScriptTarget && !nodeScriptTarget.ephemeral) return { serverName, ...nodeScriptTarget };
    if (npxTarget) return { serverName, ...npxTarget };
    if (nodeScriptTarget) return { serverName, ...nodeScriptTarget };
    return { serverName, mcpCommand: DEFAULT_MCP_COMMAND, mcpArgs: [], resolution: "path-default" };
  }

  if (posixTarget) return { serverName, ...posixTarget };
  if (nodeScriptTarget && !nodeScriptTarget.ephemeral) return { serverName, ...nodeScriptTarget };
  if (npxTarget) return { serverName, ...npxTarget };
  if (nodeScriptTarget) return { serverName, ...nodeScriptTarget };
  return { serverName, mcpCommand: DEFAULT_MCP_COMMAND, mcpArgs: [], resolution: "path-default" };
}

function registrationTargetHelpArgs(target) {
  const args = Array.isArray(target && target.mcpArgs) ? target.mcpArgs.slice() : [];
  args.push("--help");
  return args;
}

function parseShardSpec(raw, label) {
  if (raw == null || String(raw).trim() === "") return null;
  const text = String(raw).trim();
  const m = /^(\d+)\s*\/\s*(\d+)$/.exec(text);
  if (!m) {
    throw new Error(`${label} must be in <index>/<total> form, e.g. 1/4`);
  }
  const index = Number(m[1]);
  const total = Number(m[2]);
  if (!Number.isInteger(index) || !Number.isInteger(total) || total < 1 || index < 1 || index > total) {
    throw new Error(`${label} must satisfy 1 <= index <= total`);
  }
  return { index, total };
}

function hashToShardIndex(value, total) {
  const normalized = String(value == null ? "" : value);
  const digest = crypto.createHash("sha256").update(normalized).digest();
  const n = digest.readUInt32BE(0);
  return (n % total) + 1;
}

function normalizeKey(value) {
  return String(value == null ? "" : value)
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]/g, "");
}

function normalizedLookup(raw) {
  const out = {};
  if (!raw || typeof raw !== "object") return out;
  for (const [key, value] of Object.entries(raw)) {
    const original = String(key || "");
    out[original] = value;
    const normalized = normalizeKey(original);
    if (normalized && !Object.prototype.hasOwnProperty.call(out, normalized)) {
      out[normalized] = value;
    }
  }
  return out;
}

function pickField(raw, keys) {
  const lookup = normalizedLookup(raw);
  for (const key of keys) {
    const normalized = normalizeKey(key);
    if (!normalized) continue;
    if (!Object.prototype.hasOwnProperty.call(lookup, normalized)) continue;
    const value = lookup[normalized];
    if (value == null) continue;
    if (typeof value === "string" && value.trim() === "") continue;
    return value;
  }
  return null;
}

function asText(value) {
  if (value == null) return null;
  const text = String(value).trim();
  return text || null;
}

function asBool(value) {
  if (value == null || value === "") return null;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  const text = String(value).trim().toLowerCase();
  if (!text) return null;
  if (["1", "true", "yes", "y", "on"].includes(text)) return true;
  if (["0", "false", "no", "n", "off"].includes(text)) return false;
  return null;
}

function asInt(value) {
  if (value == null || value === "") return null;
  const num = Number(value);
  if (!Number.isFinite(num)) return null;
  return Math.round(num);
}

function parseCsvLine(line) {
  const fields = [];
  let current = "";
  let inQuotes = false;
  const text = String(line || "");
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\"") {
      if (inQuotes && text[i + 1] === "\"") {
        current += "\"";
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
      continue;
    }
    if (ch === "," && !inQuotes) {
      fields.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  fields.push(current.trim());
  return fields;
}

function parseCsvObjects(text) {
  const lines = String(text || "")
    .replace(/^\uFEFF/, "")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"));
  if (!lines.length) return [];

  const headers = parseCsvLine(lines[0]).map((h, i) => h || `col_${i + 1}`);
  const out = [];
  for (let i = 1; i < lines.length; i += 1) {
    const values = parseCsvLine(lines[i]);
    if (!values.some((v) => String(v || "").trim())) continue;
    const row = {};
    for (let j = 0; j < headers.length; j += 1) {
      row[headers[j]] = values[j] != null ? values[j] : "";
    }
    out.push(row);
  }
  return out;
}

function loadManualServerEntries(filePath) {
  const text = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".csv") {
    return parseCsvObjects(text);
  }

  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    if (ext === ".json") {
      throw new Error(`Invalid JSON in manual server list: ${error.message || String(error)}`);
    }
    return parseCsvObjects(text);
  }

  if (Array.isArray(parsed)) return parsed;
  if (parsed && typeof parsed === "object") {
    if (Array.isArray(parsed.servers)) return parsed.servers;
    if (Array.isArray(parsed.instances)) return parsed.instances;
    if (Array.isArray(parsed.items)) return parsed.items;
    if (Array.isArray(parsed.records)) return parsed.records;
  }
  throw new Error("manual server list JSON must be an array or an object containing servers/instances/items/records array.");
}

function resolvePathList(raw) {
  const items = parseCsv(raw);
  if (!items) return null;
  return items.map((value) => path.resolve(expandHome(value)));
}

function toPosNum(raw, name, fallback) {
  const value = Number(raw == null ? fallback : raw);
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(`${name} must be a positive number`);
  }
  return value;
}

function normalizeSnapshotProfile(raw, optionName) {
  const value = String(raw == null ? DEFAULT_SNAPSHOT_PROFILE : raw).trim().toLowerCase();
  if (SNAPSHOT_PROFILES[value]) return value;
  const source = optionName || "--snapshot-profile";
  throw new Error(`${source} must be one of: ${Object.keys(SNAPSHOT_PROFILES).join(", ")}`);
}

function snapshotProfileDefaults(name) {
  const profile = normalizeSnapshotProfile(name, "--snapshot-profile");
  return SNAPSHOT_PROFILES[profile];
}

function normalizeAuthMode(value, optionName = "--auth-mode") {
  const mode = String(value == null ? "auto" : value).trim().toLowerCase();
  if (AUTH_MODES.includes(mode)) return mode;
  throw new Error(`${optionName} must be one of: ${AUTH_MODES.join(", ")}`);
}

function normalizeRoleSessionName(raw) {
  const text = String(raw == null ? "" : raw).trim();
  if (!text) return null;
  return text.replace(/[^A-Za-z0-9+=,.@_-]/g, "-").slice(0, 64) || null;
}

function buildAuthContext(config = {}) {
  const mode = normalizeAuthMode(config.authMode || "auto", "--auth-mode");
  const roleArn = asText(config.webIdentityRoleArn);
  const tokenFile = asText(config.webIdentityTokenFile)
    ? path.resolve(expandHome(config.webIdentityTokenFile))
    : null;
  const roleSessionName = normalizeRoleSessionName(config.webIdentitySessionName);
  const enabled = Boolean(roleArn && tokenFile);
  return {
    mode,
    webIdentityRoleArn: roleArn,
    webIdentityTokenFile: tokenFile,
    webIdentitySessionName: roleSessionName,
    hasWebIdentity: enabled
  };
}

function defaultRoleSessionName(prefix = "mcpaws") {
  return `${String(prefix || "mcpaws")}-${Date.now().toString(36)}`.slice(0, 64);
}

function shouldUseWebIdentity(profileName, authContext) {
  const ctx = authContext && typeof authContext === "object" ? authContext : null;
  if (!ctx || ctx.hasWebIdentity !== true) return false;
  if (ctx.mode === "profile") return false;
  if (ctx.mode === "web-identity") return true;
  return !asText(profileName);
}

let activeAwsAuthContext = buildAuthContext({});

function setActiveAwsAuthContext(config = {}) {
  activeAwsAuthContext = buildAuthContext(config);
  return activeAwsAuthContext;
}

function hashText(value) {
  return crypto.createHash("sha256").update(String(value || ""), "utf8").digest("hex");
}

function expandHome(input) {
  const value = String(input || "");
  if (!value.startsWith("~")) return value;
  const home = os.homedir();
  if (value === "~") return home;
  if (value.startsWith("~/") || value.startsWith("~\\")) {
    return path.join(home, value.slice(2));
  }
  return value;
}

function isWritableDirectory(dirPath) {
  try {
    const resolved = path.resolve(String(dirPath || ""));
    fs.mkdirSync(resolved, { recursive: true });
    fs.accessSync(resolved, fs.constants.W_OK);
    return true;
  } catch (_error) {
    return false;
  }
}

function isLikelyProtectedInstallDir(dirPath) {
  const resolved = path.resolve(String(dirPath || ""));
  if (!resolved) return false;
  const normalized = resolved.replace(/\//g, "\\").toLowerCase();
  if (process.platform === "win32") {
    if (normalized.includes("\\program files\\")) return true;
    if (/^[a-z]:\\windows(\\|$)/.test(normalized)) return true;
  } else {
    if (normalized === "\\usr" || normalized.startsWith("\\usr\\")) return true;
    if (normalized === "\\opt" || normalized.startsWith("\\opt\\")) return true;
    if (normalized === "\\system" || normalized.startsWith("\\system\\")) return true;
  }
  return false;
}

function resolveDefaultHtmlOutPath() {
  const explicit = envText("MCP_AWS_WORKSPACE_DIR");
  if (explicit) {
    const dir = path.resolve(expandHome(explicit));
    if (isWritableDirectory(dir)) {
      return path.join(dir, DEFAULT_HTML_REPORT_NAME);
    }
  }

  const candidates = [
    envText("PWD"),
    envText("INIT_CWD"),
    envText("WORKSPACE_DIR"),
    envText("PROJECT_ROOT")
  ];
  for (const raw of candidates) {
    if (!raw) continue;
    const dir = path.resolve(expandHome(raw));
    if (isLikelyProtectedInstallDir(dir)) continue;
    if (isWritableDirectory(dir)) {
      return path.join(dir, DEFAULT_HTML_REPORT_NAME);
    }
  }

  const cwd = path.resolve(process.cwd());
  if (!isLikelyProtectedInstallDir(cwd) && isWritableDirectory(cwd)) {
    return path.join(cwd, DEFAULT_HTML_REPORT_NAME);
  }

  const home = os.homedir();
  if (isWritableDirectory(home)) {
    return path.join(home, DEFAULT_HTML_REPORT_NAME);
  }

  return path.resolve(process.cwd(), DEFAULT_HTML_REPORT_NAME);
}

function resolveDefaultArtifactOutPath(fileName) {
  const htmlPath = resolveDefaultHtmlOutPath();
  const baseDir = path.dirname(htmlPath);
  return path.join(baseDir, fileName);
}

function resolveDefaultTopologyOutPath() {
  return resolveDefaultArtifactOutPath(DEFAULT_TOPOLOGY_REPORT_NAME);
}

function resolveDefaultRelationshipsOutPath() {
  return resolveDefaultArtifactOutPath(DEFAULT_RELATIONSHIPS_REPORT_NAME);
}

function resolveDefaultGovernanceLogPath() {
  return resolveDefaultArtifactOutPath(DEFAULT_GOVERNANCE_LOG_NAME);
}

function resolveDefaultEnterprisePolicyPath() {
  return resolveDefaultArtifactOutPath(DEFAULT_ENTERPRISE_POLICY_NAME);
}

function normalizeUserConfirmation(value) {
  const text = String(value == null ? "" : value).trim().toLowerCase();
  if (!text) return "missing";
  if (["yes", "y", "true", "1", "confirm", "confirmed"].includes(text)) return "yes";
  if (["no", "n", "false", "0", "deny", "denied", "cancel"].includes(text)) return "no";
  return "invalid";
}

function usageText() {
  const clientList = Array.from(SUPPORTED_CLIENTS).join(",");
  return [
    "Usage:",
    "  mcp-aws-manager",
    "  mcp-aws-manager version",
    "  mcp-aws-manager --version",
    "  mcp-aws-manager bootstrap [options]",
    "  mcp-aws-manager setup [options]",
    "  mcp-aws-manager doctor [options]",
    "  mcp-aws-manager integration [subcommand] [options]",
    "  mcp-aws-manager governance verify [options]",
    "  mcp-aws-manager discover [discover-options]",
    "  mcp-aws-manager [discover-options]",
    "",
    "SSM-first AWS inventory/runtime collector (EC2/Lambda/ALB/ASG/RDS/ElastiCache/Route53 + VPC/ECS/S3/IAM/KMS/CloudWatch/CloudTrail/Config/ECR/DynamoDB/SNS/SQS/Budgets/CostAnomaly + EBS/EFS/EKS/APIGateway/CloudFront/WAF/Shield/StepFunctions/CloudWatchLogs/X-Ray/Inspector2/Redshift/OpenSearch/Organizations/ControlTower + ACM/Kinesis/MSK) plus MCP client setup helper.",
    "",
    "Commands:",
    "  version                 Print CLI package version",
    "  bootstrap               Ensure mcp-aws-manager MCP server is registered (default command)",
    "  setup                   Register/re-register MCP server for supported clients",
    "  doctor                  Check install and registration health",
    "  integration             Manage no-code external integration connectors/policy packs",
    "  governance              Verify governance log hash-chain integrity",
    "  discover                Run multi-service inventory workflow (EC2/Lambda/ALB/ASG/RDS/ElastiCache/Route53 + VPC/ECS/S3/IAM/KMS/CloudWatch + extended platform/security/analytics services)",
    "",
    "Setup/Bootstrap/Doctor options:",
    "  (target: mcp-aws-manager => auto-resolved runtime command for mcp-aws-manager-mcp)",
    `  --clients <${clientList}>        (default: auto-detect installed clients)`,
    "  --force                         (setup/bootstrap only; always remove then add)",
    "  -h, --help",
    "",
    "Integration subcommands:",
    "  list                            Show catalog and enabled state",
    "  show                            Show full integration state (redacted)",
    "  install <connector>             Enable connector (creates state file if missing)",
    "  enable <connector>              Enable connector",
    "  disable <connector>             Disable connector",
    "  configure <connector> --set k=v [--set k=v ...] [--enable]",
    "  doctor [--check-live]           Validate connector configs (optional live probe)",
    "  policy show                     Show active policy pack",
    "  policy set <pack>               Set policy pack",
    "",
    "Integration options:",
    "  --integration-config <path>     (default: ~/.mcp-aws-manager/integrations.json)",
    "  --set <key=value>               (repeatable; configure only)",
    "  --enable                        (configure/install only)",
    "  --check-live                    (doctor only; OPTIONS probe)",
    "  --timeout-ms <n>                (doctor only; default: 5000)",
    "  -h, --help",
    "",
    "Discover options:",
    "  --profiles <a,b,c>",
    "  --regions <a,b,c>",
    "  --profile-shard <index/total>        (optional profile partitioning for parallel runs)",
    "  --region-shard <index/total>         (optional region partitioning for parallel runs)",
    "  --org-role-name <role-name>          (optional AssumeRole target for org member fan-out)",
    "  --org-account-ids <a,b,c>            (optional org account allow-list for fan-out)",
    "  --org-include-all-accounts           (include all ACTIVE org accounts for fan-out)",
    "  --org-max-accounts <n>               (default: 50; cap org fan-out size)",
    "  --instance-ids <id1,id2>",
    "  --include-lambda",
    "  --no-include-lambda",
    "  --include-ec2",
    "  --no-ec2",
    "  --include-alb",
    "  --no-include-alb",
    "  --include-asg",
    "  --no-include-asg",
    "  --include-rds",
    "  --no-include-rds",
    "  --include-elasticache",
    "  --no-include-elasticache",
    "  --include-route53",
    "  --no-include-route53",
    "  --include-vpc",
    "  --no-include-vpc",
    "  --include-ecs",
    "  --no-include-ecs",
    "  --include-s3",
    "  --no-include-s3",
    "  --include-iam",
    "  --no-include-iam",
    "  --include-kms",
    "  --no-include-kms",
    "  --include-cloudwatch",
    "  --no-include-cloudwatch",
    "  --include-cloudtrail",
    "  --no-include-cloudtrail",
    "  --include-config",
    "  --no-include-config",
    "  --include-secrets",
    "  --no-include-secrets",
    "  --include-parameter-store",
    "  --no-include-parameter-store",
    "  --include-ecr",
    "  --no-include-ecr",
    "  --include-dynamodb",
    "  --no-include-dynamodb",
    "  --include-sns",
    "  --no-include-sns",
    "  --include-eventbridge",
    "  --no-include-eventbridge",
    "  --include-sqs",
    "  --no-include-sqs",
    "  --include-acm",
    "  --no-include-acm",
    "  --include-kinesis",
    "  --no-include-kinesis",
    "  --include-msk",
    "  --no-include-msk",
    "  --include-budgets",
    "  --no-include-budgets",
    "  --include-cost-anomaly",
    "  --no-include-cost-anomaly",
    "  --include-ebs",
    "  --no-include-ebs",
    "  --include-efs",
    "  --no-include-efs",
    "  --include-eks",
    "  --no-include-eks",
    "  --include-apigateway",
    "  --no-include-apigateway",
    "  --include-apigatewayv2",
    "  --no-include-apigatewayv2",
    "  --include-cloudfront",
    "  --no-include-cloudfront",
    "  --include-waf",
    "  --no-include-waf",
    "  --include-shield",
    "  --no-include-shield",
    "  --include-step-functions",
    "  --no-include-step-functions",
    "  --include-cloudwatch-logs",
    "  --no-include-cloudwatch-logs",
    "  --include-xray",
    "  --no-include-xray",
    "  --include-inspector2",
    "  --no-include-inspector2",
    "  --include-redshift",
    "  --no-include-redshift",
    "  --include-opensearch",
    "  --no-include-opensearch",
    "  --include-organizations",
    "  --no-include-organizations",
    "  --include-controltower",
    "  --no-include-controltower",
    "  --include-iac / --no-include-iac",
    "  --include-cicd / --no-include-cicd",
    "  --include-backup-dr / --no-include-backup-dr",
    "  --include-security / --no-include-security",
    "  --include-finops / --no-include-finops",
    "  --include-application / --no-include-application",
    "  --include-incident / --no-include-incident",
    "  --incident-force-escalate          (force incident escalation path for validation)",
    "  --mode <auto|observe|change|incident> (default: auto)",
    "  --schema-tier <auto|basic|advanced>   (default: auto)",
    "  --auth-mode <auto|profile|web-identity> (default: auto)",
    "  --web-identity-role-arn <arn>",
    "  --web-identity-token-file <path>",
    "  --web-identity-session-name <name>",
    "  --user-confirmation <yes|no>          (required for mutable discover ops)",
    "  --enterprise-policy <path>            (optional policy file for mutate gating)",
    "  --approval-ticket <id>                (optional; can be required by enterprise policy)",
    "  --change-reason <text>                (optional; can be required by enterprise policy)",
    `  --policy-pack <${POLICY_PACK_NAMES.join("|")}>`,
    "  --policy-override                     (allow strict_change exception for mutable ops)",
    "  --integration-config <path>           (load integration state for dispatch/policy)",
    "  --integration-timeout-ms <n>          (default: 5000)",
    "  --public-only",
    "  --managed-only",
    "  --auto-remediate-ssm",
    "  --ssm-instance-profile-name <name>",
    "  --ssm-instance-profile-arn <arn>",
    "  --allow-replace-profile",
    "  --remediation-wait <seconds>      (default: 20)",
    "  --runtime-snapshot / --no-runtime-snapshot",
    "  --snapshot-profile <quick|standard|deep> (default: standard)",
    "  --snapshot-timeout <seconds>      (default: 60)",
    "  --snapshot-concurrency <n>        (default: 3)",
    "  --snapshot-max-kb <n>             (default: 64)",
    `  --output-profile <${OUTPUT_PROFILE_NAMES.join("|")}>`,
    `  --sections <${OUTPUT_SECTIONS.join(",")}>`,
    "  --include-fields <a,b,c>          (projection fields for view records)",
    "  --exclude-fields <a,b,c>          (drop fields from projection)",
    "  --client-profile <codex|claude|cursor|operator>",
    "  --manual-server-list <path>       (JSON/CSV server list for manual inventory mode)",
    "  --pem-paths <a,b,c>               (optional PEM keys for SSH runtime snapshot)",
    "  --ssh-user <name>                 (default: ec2-user)",
    "  --ssh-port <port>                 (default: 22)",
    "  --ssh-connect-timeout <seconds>   (default: 8)",
    "  --ssh-proxy-jump <user@host[:port][,hop2...]>",
    "  --ssh-bastion-host <host>",
    "  --ssh-bastion-user <user>",
    "  --ssh-bastion-port <port>         (default: 22)",
    "  --ssh-bastion-pem-path <path>     (optional bastion-only key path)",
    "  --html-out <path>                 (default: auto -> workspace/cwd/home aws-inventory.html)",
    "  --topology-out <path>             (default: auto -> workspace/home aws-topology.json)",
    "  --relationships-out <path>        (default: auto -> workspace/home aws-relationships.json)",
    "  --governance-log <path>           (default: auto -> workspace/home mcp-aws-governance-log.jsonl)",
    "  --verify-governance-chain / --no-verify-governance-chain",
    "  --incident-webhook-url <url>      (optional on-call webhook target)",
    "  --incident-webhook-timeout-ms <n> (default: 5000)",
    "  --incident-webhook-auth-header <name> (default: Authorization)",
    "  --incident-webhook-token <token>  (optional bearer token)",
    "  --incident-out <path>             (optional escalation payload file)",
    "  --open-html                       (open HTML report after write; default: on)",
    "  --no-open-html                    (disable HTML auto-open)",
    "  --auto-sso-login / --no-auto-sso-login",
    `  --renderer-template <${OUTPUT_RENDERER_TEMPLATES.join("|")}>`,
    `  --format <${OUTPUT_FORMATS.join("|")}>      (default: json)`,
    "  --out <path>",
    "  --progress / --no-progress",
    "  -h, --help",
    "",
    "Governance options:",
    "  governance verify [--governance-log <path>] [--strict]",
    "  --strict                         (exit non-zero when chain is invalid)",
    "",
    "Env:",
    "  MCP_AWS_PROFILES, MCP_AWS_REGIONS, MCP_AWS_INSTANCE_IDS",
    "  MCP_AWS_PROFILE_SHARD, MCP_AWS_REGION_SHARD",
    "  MCP_AWS_ORG_ROLE_NAME, MCP_AWS_ORG_ACCOUNT_IDS, MCP_AWS_ORG_INCLUDE_ALL_ACCOUNTS, MCP_AWS_ORG_MAX_ACCOUNTS",
    "  MCP_AWS_INCLUDE_LAMBDA, MCP_AWS_INCLUDE_EC2, MCP_AWS_INCLUDE_ALB, MCP_AWS_INCLUDE_ASG",
    "  MCP_AWS_INCLUDE_RDS, MCP_AWS_INCLUDE_ELASTICACHE, MCP_AWS_INCLUDE_ROUTE53",
    "  MCP_AWS_INCLUDE_VPC, MCP_AWS_INCLUDE_ECS, MCP_AWS_INCLUDE_S3, MCP_AWS_INCLUDE_IAM, MCP_AWS_INCLUDE_KMS, MCP_AWS_INCLUDE_CLOUDWATCH",
    "  MCP_AWS_INCLUDE_CLOUDTRAIL, MCP_AWS_INCLUDE_CONFIG, MCP_AWS_INCLUDE_SECRETS, MCP_AWS_INCLUDE_PARAMETER_STORE",
    "  MCP_AWS_INCLUDE_ECR, MCP_AWS_INCLUDE_DYNAMODB, MCP_AWS_INCLUDE_SNS, MCP_AWS_INCLUDE_EVENTBRIDGE, MCP_AWS_INCLUDE_SQS",
    "  MCP_AWS_INCLUDE_ACM, MCP_AWS_INCLUDE_KINESIS, MCP_AWS_INCLUDE_MSK, MCP_AWS_INCLUDE_BUDGETS, MCP_AWS_INCLUDE_COST_ANOMALY",
    "  MCP_AWS_INCLUDE_IAC, MCP_AWS_INCLUDE_CICD, MCP_AWS_INCLUDE_BACKUP_DR",
    "  MCP_AWS_INCLUDE_SECURITY, MCP_AWS_INCLUDE_FINOPS, MCP_AWS_INCLUDE_APPLICATION, MCP_AWS_INCLUDE_INCIDENT, MCP_AWS_INCIDENT_FORCE_ESCALATE",
    "  MCP_AWS_MODE, MCP_AWS_SCHEMA_TIER, MCP_AWS_AUTH_MODE, MCP_AWS_USER_CONFIRMATION",
    "  MCP_AWS_WEB_IDENTITY_ROLE_ARN, MCP_AWS_WEB_IDENTITY_TOKEN_FILE, MCP_AWS_WEB_IDENTITY_SESSION_NAME",
    "  MCP_AWS_ENTERPRISE_POLICY, MCP_AWS_APPROVAL_TICKET, MCP_AWS_CHANGE_REASON",
    "  MCP_AWS_POLICY_PACK, MCP_AWS_POLICY_OVERRIDE",
    "  MCP_AWS_PUBLIC_ONLY, MCP_AWS_MANAGED_ONLY, MCP_AWS_AUTO_REMEDIATE_SSM",
    "  MCP_AWS_SSM_INSTANCE_PROFILE_NAME, MCP_AWS_SSM_INSTANCE_PROFILE_ARN",
    "  MCP_AWS_ALLOW_REPLACE_PROFILE, MCP_AWS_REMEDIATION_WAIT",
    "  MCP_AWS_RUNTIME_SNAPSHOT, MCP_AWS_SNAPSHOT_PROFILE, MCP_AWS_SNAPSHOT_TIMEOUT, MCP_AWS_SNAPSHOT_CONCURRENCY",
    "  MCP_AWS_SNAPSHOT_MAX_KB, MCP_AWS_AUTO_SSO_LOGIN",
    "  MCP_AWS_OUTPUT_PROFILE, MCP_AWS_SECTIONS, MCP_AWS_INCLUDE_FIELDS, MCP_AWS_EXCLUDE_FIELDS, MCP_AWS_CLIENT_PROFILE",
    "  MCP_AWS_MANUAL_SERVER_LIST, MCP_AWS_PEM_PATHS, MCP_AWS_SSH_USER, MCP_AWS_SSH_PORT",
    "  MCP_AWS_SSH_CONNECT_TIMEOUT, MCP_AWS_SSH_PROXY_JUMP, MCP_AWS_SSH_BASTION_HOST",
    "  MCP_AWS_SSH_BASTION_USER, MCP_AWS_SSH_BASTION_PORT, MCP_AWS_SSH_BASTION_PEM_PATH",
    "  MCP_AWS_HTML_OUT, MCP_AWS_TOPOLOGY_OUT, MCP_AWS_RELATIONSHIPS_OUT, MCP_AWS_GOVERNANCE_LOG, MCP_AWS_OPEN_HTML, MCP_AWS_HEADLESS, MCP_AWS_WORKSPACE_DIR",
    "  MCP_AWS_INCIDENT_WEBHOOK_URL, MCP_AWS_INCIDENT_WEBHOOK_TIMEOUT_MS, MCP_AWS_INCIDENT_WEBHOOK_AUTH_HEADER, MCP_AWS_INCIDENT_WEBHOOK_TOKEN, MCP_AWS_INCIDENT_OUT",
    "  MCP_AWS_INTEGRATION_CONFIG, MCP_AWS_INTEGRATION_TIMEOUT_MS",
    "  MCP_AWS_RENDERER_TEMPLATE, MCP_AWS_FORMAT, MCP_AWS_OUT, MCP_AWS_NO_PROGRESS",
    "  MCP_AWS_VERIFY_GOVERNANCE_CHAIN",
    ""
  ].join("\n");
}

function parseClients(raw) {
  const values = parseCsv(raw) || [];
  if (!values.length) {
    throw new Error(`--clients must include at least one of: ${Array.from(SUPPORTED_CLIENTS).join(", ")}`);
  }
  const out = [];
  const seen = new Set();
  for (const value of values) {
    const name = String(value).trim().toLowerCase();
    if (!SUPPORTED_CLIENTS.has(name)) {
      throw new Error(`Unsupported client '${value}'. Supported: ${Array.from(SUPPORTED_CLIENTS).join(", ")}`);
    }
    if (!seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }
  return out;
}

function parseCommand(argv) {
  const args = Array.from(argv || []);
  if (!args.length) {
    return { command: "bootstrap", args: [] };
  }

  const first = String(args[0] || "");
  if (first === "-v" || first === "--version" || first === "version") {
    return { command: "version", args: [] };
  }
  if (first === "-h" || first === "--help") {
    return { command: "help", args: [] };
  }

  if (first === "bootstrap" || first === "init") {
    return { command: "bootstrap", args: args.slice(1) };
  }
  if (first === "setup" || first === "doctor" || first === "discover" || first === "integration" || first === "governance") {
    return { command: first, args: args.slice(1) };
  }
  if (first.startsWith("-")) {
    return { command: "discover", args };
  }

  throw new Error(`Unknown command '${first}'. Run --help for usage.`);
}

function parseRegistrationArgs(argv, opts = {}) {
  const allowForce = opts.allowForce === true;
  const options = {
    clients: null,
    force: false,
    help: false
  };

  function setKV(key, value) {
    switch (key) {
      case "clients":
        options.clients = String(value || "").trim();
        break;
      default:
        throw new Error(`Unknown option --${key}`);
    }
  }

  const args = Array.from(argv || []);
  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--force") {
      if (!allowForce) {
        throw new Error("--force is only supported by setup/bootstrap");
      }
      options.force = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      throw new Error(`Unexpected argument: ${arg}`);
    }

    const eq = arg.indexOf("=");
    if (eq >= 0) {
      const key = arg.slice(2, eq);
      const value = arg.slice(eq + 1);
      if (!value) throw new Error(`Missing value for --${key}`);
      setKV(key, value);
      continue;
    }

    const key = arg.slice(2);
    const next = args[i + 1];
    if (!next || String(next).startsWith("--")) {
      throw new Error(`Missing value for --${key}`);
    }
    setKV(key, next);
    i += 1;
  }

  if (options.help) {
    return { help: true };
  }

  const defaultTarget = resolveDefaultRegistrationTarget();
  const clientsExplicit = Boolean(options.clients && String(options.clients).trim());
  return {
    help: false,
    targets: [defaultTarget],
    clients: options.clients ? parseClients(options.clients) : Array.from(SUPPORTED_CLIENTS),
    clientsExplicit,
    force: options.force
  };
}

function resolveIntegrationConfigPath(rawPath) {
  const explicit = rawPath || envText("MCP_AWS_INTEGRATION_CONFIG");
  if (explicit) return path.resolve(expandHome(String(explicit)));
  return path.resolve(defaultIntegrationConfigPath());
}

function writeJsonStdout(payload) {
  process.stdout.write(JSON.stringify(payload, null, 2) + "\n");
}

function parseIntegrationArgs(argv) {
  const options = {
    integrationConfigPath: null,
    setPairs: [],
    enable: false,
    checkLive: false,
    timeoutMs: null,
    help: false
  };
  const positional = [];
  const args = Array.from(argv || []);

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--enable") {
      options.enable = true;
      continue;
    }
    if (arg === "--check-live") {
      options.checkLive = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }

    const eq = arg.indexOf("=");
    let key = "";
    let value = null;
    if (eq >= 0) {
      key = arg.slice(2, eq);
      value = arg.slice(eq + 1);
    } else {
      key = arg.slice(2);
      const next = args[i + 1];
      if (!next || String(next).startsWith("--")) {
        throw new Error(`Missing value for --${key}`);
      }
      value = next;
      i += 1;
    }

    if (!value) {
      throw new Error(`Missing value for --${key}`);
    }

    switch (key) {
      case "integration-config":
        options.integrationConfigPath = value;
        break;
      case "set":
        options.setPairs.push(value);
        break;
      case "timeout-ms":
        options.timeoutMs = value;
        break;
      default:
        throw new Error(`Unknown integration option --${key}`);
    }
  }

  if (options.help) {
    return { help: true };
  }

  const action = positional.length ? String(positional[0]).trim().toLowerCase() : "list";
  if (!["list", "show", "install", "enable", "disable", "configure", "doctor", "policy"].includes(action)) {
    throw new Error(`Unknown integration subcommand '${action}'.`);
  }

  const out = {
    help: false,
    action,
    integrationConfigPath: resolveIntegrationConfigPath(options.integrationConfigPath),
    connector: null,
    setPairs: options.setPairs.slice(),
    enable: options.enable,
    checkLive: options.checkLive,
    timeoutMs: Math.max(
      1000,
      Math.round(toPosNum(options.timeoutMs || "5000", "--timeout-ms", 5000))
    ),
    policyAction: "show",
    policyPack: null
  };

  if (["install", "enable", "disable", "configure"].includes(action)) {
    const connector = positional[1] ? String(positional[1]).trim().toLowerCase() : "";
    if (!connector) {
      throw new Error(`integration ${action} requires <connector>.`);
    }
    if (!connectorExists(connector)) {
      throw new Error(`Unknown connector '${connector}'.`);
    }
    out.connector = connector;
    if (action === "configure" && out.setPairs.length === 0) {
      throw new Error("integration configure requires at least one --set key=value.");
    }
  }

  if (action === "policy") {
    const sub = positional[1] ? String(positional[1]).trim().toLowerCase() : "show";
    if (sub === "show") {
      out.policyAction = "show";
    } else if (sub === "set") {
      const pack = positional[2] ? String(positional[2]).trim().toLowerCase() : "";
      if (!pack) throw new Error("integration policy set requires <pack>.");
      if (!Object.prototype.hasOwnProperty.call(POLICY_PACKS, pack)) {
        throw new Error(`Unknown policy pack '${pack}'. Use: ${POLICY_PACK_NAMES.join(", ")}`);
      }
      out.policyAction = "set";
      out.policyPack = pack;
    } else if (Object.prototype.hasOwnProperty.call(POLICY_PACKS, sub)) {
      out.policyAction = "set";
      out.policyPack = sub;
    } else {
      throw new Error("integration policy supports: show | set <pack>.");
    }
  }

  return out;
}

async function runIntegrationCommand(config) {
  const loaded = loadIntegrationState(config.integrationConfigPath);
  let state = loaded.state;

  if (config.action === "list") {
    const catalog = listConnectorCatalog().map((spec) => {
      const entry = state.integrations && state.integrations[spec.id]
        ? state.integrations[spec.id]
        : { enabled: false, config: {} };
      const validation = validateConnectorConfig(spec.id, entry.config || {});
      return {
        id: spec.id,
        channel: spec.channel,
        description: spec.description,
        enabled: entry.enabled === true,
        configured: validation.ok,
        missing: validation.missing
      };
    });
    writeJsonStdout({
      ok: true,
      action: "list",
      configPath: loaded.path,
      activePolicyPack: state && state.policy ? state.policy.activePack : "balanced",
      policyPacks: POLICY_PACK_NAMES,
      connectors: catalog
    });
    return 0;
  }

  if (config.action === "show") {
    writeJsonStdout({
      ok: true,
      action: "show",
      configPath: loaded.path,
      state: redactSensitive(state)
    });
    return 0;
  }

  if (config.action === "install" || config.action === "enable") {
    state = setIntegrationEnabled(state, config.connector, true);
    const savedPath = saveIntegrationState(loaded.path, state);
    const validation = validateConnectorConfig(config.connector, state.integrations[config.connector].config);
    writeJsonStdout({
      ok: true,
      action: config.action,
      connector: config.connector,
      configPath: savedPath,
      enabled: true,
      configured: validation.ok,
      missing: validation.missing
    });
    return 0;
  }

  if (config.action === "disable") {
    state = setIntegrationEnabled(state, config.connector, false);
    const savedPath = saveIntegrationState(loaded.path, state);
    writeJsonStdout({
      ok: true,
      action: "disable",
      connector: config.connector,
      configPath: savedPath,
      enabled: false
    });
    return 0;
  }

  if (config.action === "configure") {
    const updates = parseSetPairs(config.setPairs);
    state = updateIntegrationConfig(state, config.connector, updates);
    if (config.enable) {
      state = setIntegrationEnabled(state, config.connector, true);
    }
    const savedPath = saveIntegrationState(loaded.path, state);
    const validation = validateConnectorConfig(config.connector, state.integrations[config.connector].config);
    writeJsonStdout({
      ok: true,
      action: "configure",
      connector: config.connector,
      configPath: savedPath,
      enabled: state.integrations[config.connector].enabled === true,
      configured: validation.ok,
      missing: validation.missing,
      config: redactSensitive(state.integrations[config.connector].config)
    });
    return validation.ok ? 0 : 2;
  }

  if (config.action === "doctor") {
    const rows = await doctorIntegrations(state, { checkLive: config.checkLive, timeoutMs: config.timeoutMs });
    const enabledCount = rows.filter((row) => row.enabled).length;
    const invalidCount = rows.filter((row) => row.enabled && !row.configured).length;
    const liveFailures = rows.filter((row) => row.live === "fail").length;
    writeJsonStdout({
      ok: invalidCount === 0 && liveFailures === 0,
      action: "doctor",
      configPath: loaded.path,
      checkLive: config.checkLive,
      timeoutMs: config.timeoutMs,
      summary: {
        enabledCount,
        invalidCount,
        liveFailures
      },
      rows
    });
    return invalidCount === 0 && liveFailures === 0 ? 0 : 2;
  }

  if (config.action === "policy") {
    if (config.policyAction === "set") {
      state = setPolicyPack(state, config.policyPack);
      const savedPath = saveIntegrationState(loaded.path, state);
      writeJsonStdout({
        ok: true,
        action: "policy-set",
        configPath: savedPath,
        activePolicyPack: state.policy.activePack,
        policyPacks: POLICY_PACK_NAMES
      });
      return 0;
    }
    writeJsonStdout({
      ok: true,
      action: "policy-show",
      configPath: loaded.path,
      activePolicyPack: state && state.policy ? state.policy.activePack : "balanced",
      policyPacks: POLICY_PACK_NAMES
    });
    return 0;
  }

  throw new Error(`Unsupported integration action '${config.action}'.`);
}

function parseGovernanceArgs(argv) {
  const options = {
    action: "verify",
    governanceLogPath: null,
    strict: false,
    help: false
  };
  const positional = [];
  const args = Array.from(argv || []);

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--strict") {
      options.strict = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      positional.push(arg);
      continue;
    }

    const eq = arg.indexOf("=");
    let key = "";
    let value = null;
    if (eq >= 0) {
      key = arg.slice(2, eq);
      value = arg.slice(eq + 1);
    } else {
      key = arg.slice(2);
      const next = args[i + 1];
      if (!next || String(next).startsWith("--")) {
        throw new Error(`Missing value for --${key}`);
      }
      value = next;
      i += 1;
    }
    if (!value) {
      throw new Error(`Missing value for --${key}`);
    }
    if (key === "governance-log") {
      options.governanceLogPath = String(value);
      continue;
    }
    throw new Error(`Unknown governance option --${key}`);
  }

  if (options.help) {
    return { help: true };
  }

  const action = positional.length ? String(positional[0]).trim().toLowerCase() : "verify";
  if (action !== "verify") {
    throw new Error("governance supports only: verify");
  }
  return {
    help: false,
    action: "verify",
    governanceLogPath: options.governanceLogPath
      ? path.resolve(expandHome(options.governanceLogPath))
      : (envText("MCP_AWS_GOVERNANCE_LOG") ? path.resolve(expandHome(envText("MCP_AWS_GOVERNANCE_LOG"))) : resolveDefaultGovernanceLogPath()),
    strict: options.strict
  };
}

function runGovernanceCommand(config) {
  if (config.action !== "verify") {
    throw new Error(`Unsupported governance action '${config.action}'.`);
  }
  const verification = verifyGovernanceChain(config.governanceLogPath);
  writeJsonStdout({
    ok: verification.ok,
    valid: verification.valid,
    action: "governance-verify",
    path: verification.path || config.governanceLogPath || null,
    totalEntries: verification.totalEntries || 0,
    lastEntryHash: verification.lastEntryHash || null,
    errorCode: verification.errorCode || null,
    message: verification.message || null,
    detail: verification.detail || null
  });
  if (verification.valid) return 0;
  return config.strict ? 2 : 0;
}

function parseDiscoverArgs(argv) {
  const options = {
    profiles: null,
    regions: null,
    profileShard: null,
    regionShard: null,
    orgRoleName: null,
    orgAccountIds: null,
    orgIncludeAllAccounts: false,
    orgMaxAccounts: null,
    instanceIds: null,
    includeLambda: null,
    includeEc2: null,
    includeAlb: null,
    includeAsg: null,
    includeRds: null,
    includeElastiCache: null,
    includeRoute53: null,
    includeVpc: null,
    includeEcs: null,
    includeS3: null,
    includeIam: null,
    includeKms: null,
    includeCloudwatch: null,
    includeCloudtrail: null,
    includeConfig: null,
    includeSecrets: null,
    includeParameterStore: null,
    includeEcr: null,
    includeDynamodb: null,
    includeSns: null,
    includeEventbridge: null,
    includeSqs: null,
    includeAcm: null,
    includeKinesis: null,
    includeMsk: null,
    includeBudgets: null,
    includeCostAnomaly: null,
    includeEbs: null,
    includeEfs: null,
    includeEks: null,
    includeApiGateway: null,
    includeApiGatewayV2: null,
    includeCloudfront: null,
    includeWaf: null,
    includeShield: null,
    includeStepFunctions: null,
    includeCloudwatchLogs: null,
    includeXray: null,
    includeInspector2: null,
    includeRedshift: null,
    includeOpensearch: null,
    includeOrganizations: null,
    includeControlTower: null,
    includeIac: null,
    includeCicd: null,
    includeBackupDr: null,
    includeSecurity: null,
    includeFinops: null,
    includeApplication: null,
    includeIncident: null,
    incidentForceEscalate: false,
    mode: null,
    schemaTier: null,
    authMode: null,
    webIdentityRoleArn: null,
    webIdentityTokenFile: null,
    webIdentitySessionName: null,
    userConfirmation: null,
    enterprisePolicyPath: null,
    approvalTicket: null,
    changeReason: null,
    publicOnly: false,
    managedOnly: false,
    autoRemediateSsm: false,
    ssmInstanceProfileName: null,
    ssmInstanceProfileArn: null,
    allowReplaceProfile: false,
    remediationWaitSec: null,
    runtimeSnapshot: null,
    snapshotProfile: null,
    snapshotTimeoutSec: null,
    snapshotConcurrency: null,
    snapshotMaxKb: null,
    outputProfile: null,
    includeFields: null,
    excludeFields: null,
    sections: null,
    clientProfile: null,
    rendererTemplate: null,
    manualServerListPath: null,
    pemPaths: null,
    sshUser: null,
    sshPort: null,
    sshConnectTimeoutSec: null,
    sshProxyJump: null,
    sshBastionHost: null,
    sshBastionUser: null,
    sshBastionPort: null,
    sshBastionPemPath: null,
    htmlOutPath: null,
    topologyOutPath: null,
    relationshipsOutPath: null,
    governanceLogPath: null,
    incidentWebhookUrl: null,
    incidentWebhookTimeoutMs: null,
    incidentWebhookAuthHeader: null,
    incidentWebhookToken: null,
    incidentOutPath: null,
    integrationConfigPath: null,
    integrationTimeoutMs: null,
    policyPack: null,
    policyOverride: false,
    verifyGovernanceChain: null,
    openHtml: null,
    autoSsoLogin: null,
    format: null,
    outPath: null,
    noProgress: null,
    help: false
  };

  function setKV(key, value) {
    switch (key) {
      case "profiles": options.profiles = value; break;
      case "regions": options.regions = value; break;
      case "profile-shard": options.profileShard = value; break;
      case "region-shard": options.regionShard = value; break;
      case "org-role-name": options.orgRoleName = value; break;
      case "org-account-ids": options.orgAccountIds = value; break;
      case "org-max-accounts": options.orgMaxAccounts = value; break;
      case "instance-ids": options.instanceIds = value; break;
      case "ssm-instance-profile-name": options.ssmInstanceProfileName = value; break;
      case "ssm-instance-profile-arn": options.ssmInstanceProfileArn = value; break;
      case "remediation-wait": options.remediationWaitSec = value; break;
      case "snapshot-profile": options.snapshotProfile = value; break;
      case "snapshot-timeout": options.snapshotTimeoutSec = value; break;
      case "snapshot-concurrency": options.snapshotConcurrency = value; break;
      case "snapshot-max-kb": options.snapshotMaxKb = value; break;
      case "output-profile": options.outputProfile = value; break;
      case "include-fields": options.includeFields = value; break;
      case "exclude-fields": options.excludeFields = value; break;
      case "sections": options.sections = value; break;
      case "client-profile": options.clientProfile = value; break;
      case "renderer-template": options.rendererTemplate = value; break;
      case "mode": options.mode = value; break;
      case "schema-tier": options.schemaTier = value; break;
      case "auth-mode": options.authMode = value; break;
      case "web-identity-role-arn": options.webIdentityRoleArn = value; break;
      case "web-identity-token-file": options.webIdentityTokenFile = value; break;
      case "web-identity-session-name": options.webIdentitySessionName = value; break;
      case "user-confirmation": options.userConfirmation = value; break;
      case "enterprise-policy": options.enterprisePolicyPath = value; break;
      case "approval-ticket": options.approvalTicket = value; break;
      case "change-reason": options.changeReason = value; break;
      case "manual-server-list": options.manualServerListPath = value; break;
      case "pem-paths": options.pemPaths = value; break;
      case "ssh-user": options.sshUser = value; break;
      case "ssh-port": options.sshPort = value; break;
      case "ssh-connect-timeout": options.sshConnectTimeoutSec = value; break;
      case "ssh-proxy-jump": options.sshProxyJump = value; break;
      case "ssh-bastion-host": options.sshBastionHost = value; break;
      case "ssh-bastion-user": options.sshBastionUser = value; break;
      case "ssh-bastion-port": options.sshBastionPort = value; break;
      case "ssh-bastion-pem-path": options.sshBastionPemPath = value; break;
      case "html-out": options.htmlOutPath = value; break;
      case "topology-out": options.topologyOutPath = value; break;
      case "relationships-out": options.relationshipsOutPath = value; break;
      case "governance-log": options.governanceLogPath = value; break;
      case "incident-webhook-url": options.incidentWebhookUrl = value; break;
      case "incident-webhook-timeout-ms": options.incidentWebhookTimeoutMs = value; break;
      case "incident-webhook-auth-header": options.incidentWebhookAuthHeader = value; break;
      case "incident-webhook-token": options.incidentWebhookToken = value; break;
      case "incident-out": options.incidentOutPath = value; break;
      case "integration-config": options.integrationConfigPath = value; break;
      case "integration-timeout-ms": options.integrationTimeoutMs = value; break;
      case "policy-pack": options.policyPack = value; break;
      case "verify-governance-chain": {
        const text = String(value || "").trim().toLowerCase();
        if (["1", "true", "yes", "on"].includes(text)) {
          options.verifyGovernanceChain = true;
        } else if (["0", "false", "no", "off"].includes(text)) {
          options.verifyGovernanceChain = false;
        } else {
          throw new Error("--verify-governance-chain must be true/false");
        }
        break;
      }
      case "format": options.format = value; break;
      case "out": options.outPath = value; break;
      default: throw new Error(`Unknown discover option --${key}`);
    }
  }

  const args = Array.from(argv);
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") { options.help = true; continue; }
    if (arg === "--include-lambda") { options.includeLambda = true; continue; }
    if (arg === "--no-include-lambda") { options.includeLambda = false; continue; }
    if (arg === "--include-ec2") { options.includeEc2 = true; continue; }
    if (arg === "--no-ec2") { options.includeEc2 = false; continue; }
    if (arg === "--include-alb") { options.includeAlb = true; continue; }
    if (arg === "--no-include-alb") { options.includeAlb = false; continue; }
    if (arg === "--include-asg") { options.includeAsg = true; continue; }
    if (arg === "--no-include-asg") { options.includeAsg = false; continue; }
    if (arg === "--include-rds") { options.includeRds = true; continue; }
    if (arg === "--no-include-rds") { options.includeRds = false; continue; }
    if (arg === "--include-elasticache") { options.includeElastiCache = true; continue; }
    if (arg === "--no-include-elasticache") { options.includeElastiCache = false; continue; }
    if (arg === "--include-route53") { options.includeRoute53 = true; continue; }
    if (arg === "--no-include-route53") { options.includeRoute53 = false; continue; }
    if (arg === "--include-vpc") { options.includeVpc = true; continue; }
    if (arg === "--no-include-vpc") { options.includeVpc = false; continue; }
    if (arg === "--include-ecs") { options.includeEcs = true; continue; }
    if (arg === "--no-include-ecs") { options.includeEcs = false; continue; }
    if (arg === "--include-s3") { options.includeS3 = true; continue; }
    if (arg === "--no-include-s3") { options.includeS3 = false; continue; }
    if (arg === "--include-iam") { options.includeIam = true; continue; }
    if (arg === "--no-include-iam") { options.includeIam = false; continue; }
    if (arg === "--include-kms") { options.includeKms = true; continue; }
    if (arg === "--no-include-kms") { options.includeKms = false; continue; }
    if (arg === "--include-cloudwatch") { options.includeCloudwatch = true; continue; }
    if (arg === "--no-include-cloudwatch") { options.includeCloudwatch = false; continue; }
    if (arg === "--include-cloudtrail") { options.includeCloudtrail = true; continue; }
    if (arg === "--no-include-cloudtrail") { options.includeCloudtrail = false; continue; }
    if (arg === "--include-config") { options.includeConfig = true; continue; }
    if (arg === "--no-include-config") { options.includeConfig = false; continue; }
    if (arg === "--include-secrets") { options.includeSecrets = true; continue; }
    if (arg === "--no-include-secrets") { options.includeSecrets = false; continue; }
    if (arg === "--include-parameter-store") { options.includeParameterStore = true; continue; }
    if (arg === "--no-include-parameter-store") { options.includeParameterStore = false; continue; }
    if (arg === "--include-ecr") { options.includeEcr = true; continue; }
    if (arg === "--no-include-ecr") { options.includeEcr = false; continue; }
    if (arg === "--include-dynamodb") { options.includeDynamodb = true; continue; }
    if (arg === "--no-include-dynamodb") { options.includeDynamodb = false; continue; }
    if (arg === "--include-sns") { options.includeSns = true; continue; }
    if (arg === "--no-include-sns") { options.includeSns = false; continue; }
    if (arg === "--include-eventbridge") { options.includeEventbridge = true; continue; }
    if (arg === "--no-include-eventbridge") { options.includeEventbridge = false; continue; }
    if (arg === "--include-sqs") { options.includeSqs = true; continue; }
    if (arg === "--no-include-sqs") { options.includeSqs = false; continue; }
    if (arg === "--include-acm") { options.includeAcm = true; continue; }
    if (arg === "--no-include-acm") { options.includeAcm = false; continue; }
    if (arg === "--include-kinesis") { options.includeKinesis = true; continue; }
    if (arg === "--no-include-kinesis") { options.includeKinesis = false; continue; }
    if (arg === "--include-msk") { options.includeMsk = true; continue; }
    if (arg === "--no-include-msk") { options.includeMsk = false; continue; }
    if (arg === "--include-budgets") { options.includeBudgets = true; continue; }
    if (arg === "--no-include-budgets") { options.includeBudgets = false; continue; }
    if (arg === "--include-cost-anomaly") { options.includeCostAnomaly = true; continue; }
    if (arg === "--no-include-cost-anomaly") { options.includeCostAnomaly = false; continue; }
    if (arg === "--include-ebs") { options.includeEbs = true; continue; }
    if (arg === "--no-include-ebs") { options.includeEbs = false; continue; }
    if (arg === "--include-efs") { options.includeEfs = true; continue; }
    if (arg === "--no-include-efs") { options.includeEfs = false; continue; }
    if (arg === "--include-eks") { options.includeEks = true; continue; }
    if (arg === "--no-include-eks") { options.includeEks = false; continue; }
    if (arg === "--include-apigateway") { options.includeApiGateway = true; continue; }
    if (arg === "--no-include-apigateway") { options.includeApiGateway = false; continue; }
    if (arg === "--include-apigatewayv2") { options.includeApiGatewayV2 = true; continue; }
    if (arg === "--no-include-apigatewayv2") { options.includeApiGatewayV2 = false; continue; }
    if (arg === "--include-cloudfront") { options.includeCloudfront = true; continue; }
    if (arg === "--no-include-cloudfront") { options.includeCloudfront = false; continue; }
    if (arg === "--include-waf") { options.includeWaf = true; continue; }
    if (arg === "--no-include-waf") { options.includeWaf = false; continue; }
    if (arg === "--include-shield") { options.includeShield = true; continue; }
    if (arg === "--no-include-shield") { options.includeShield = false; continue; }
    if (arg === "--include-step-functions") { options.includeStepFunctions = true; continue; }
    if (arg === "--no-include-step-functions") { options.includeStepFunctions = false; continue; }
    if (arg === "--include-cloudwatch-logs") { options.includeCloudwatchLogs = true; continue; }
    if (arg === "--no-include-cloudwatch-logs") { options.includeCloudwatchLogs = false; continue; }
    if (arg === "--include-xray") { options.includeXray = true; continue; }
    if (arg === "--no-include-xray") { options.includeXray = false; continue; }
    if (arg === "--include-inspector2") { options.includeInspector2 = true; continue; }
    if (arg === "--no-include-inspector2") { options.includeInspector2 = false; continue; }
    if (arg === "--include-redshift") { options.includeRedshift = true; continue; }
    if (arg === "--no-include-redshift") { options.includeRedshift = false; continue; }
    if (arg === "--include-opensearch") { options.includeOpensearch = true; continue; }
    if (arg === "--no-include-opensearch") { options.includeOpensearch = false; continue; }
    if (arg === "--include-organizations") { options.includeOrganizations = true; continue; }
    if (arg === "--no-include-organizations") { options.includeOrganizations = false; continue; }
    if (arg === "--include-controltower") { options.includeControlTower = true; continue; }
    if (arg === "--no-include-controltower") { options.includeControlTower = false; continue; }
    if (arg === "--include-iac") { options.includeIac = true; continue; }
    if (arg === "--no-include-iac") { options.includeIac = false; continue; }
    if (arg === "--include-cicd") { options.includeCicd = true; continue; }
    if (arg === "--no-include-cicd") { options.includeCicd = false; continue; }
    if (arg === "--include-backup-dr") { options.includeBackupDr = true; continue; }
    if (arg === "--no-include-backup-dr") { options.includeBackupDr = false; continue; }
    if (arg === "--include-security") { options.includeSecurity = true; continue; }
    if (arg === "--no-include-security") { options.includeSecurity = false; continue; }
    if (arg === "--include-finops") { options.includeFinops = true; continue; }
    if (arg === "--no-include-finops") { options.includeFinops = false; continue; }
    if (arg === "--include-application") { options.includeApplication = true; continue; }
    if (arg === "--no-include-application") { options.includeApplication = false; continue; }
    if (arg === "--include-incident") { options.includeIncident = true; continue; }
    if (arg === "--no-include-incident") { options.includeIncident = false; continue; }
    if (arg === "--incident-force-escalate") { options.incidentForceEscalate = true; continue; }
    if (arg === "--org-include-all-accounts") { options.orgIncludeAllAccounts = true; continue; }
    if (arg === "--public-only") { options.publicOnly = true; continue; }
    if (arg === "--managed-only") { options.managedOnly = true; continue; }
    if (arg === "--auto-remediate-ssm") { options.autoRemediateSsm = true; continue; }
    if (arg === "--allow-replace-profile") { options.allowReplaceProfile = true; continue; }
    if (arg === "--runtime-snapshot") { options.runtimeSnapshot = true; continue; }
    if (arg === "--no-runtime-snapshot") { options.runtimeSnapshot = false; continue; }
    if (arg === "--auto-sso-login") { options.autoSsoLogin = true; continue; }
    if (arg === "--no-auto-sso-login") { options.autoSsoLogin = false; continue; }
    if (arg === "--policy-override") { options.policyOverride = true; continue; }
    if (arg === "--no-policy-override") { options.policyOverride = false; continue; }
    if (arg === "--verify-governance-chain") { options.verifyGovernanceChain = true; continue; }
    if (arg === "--no-verify-governance-chain") { options.verifyGovernanceChain = false; continue; }
    if (arg === "--open-html") { options.openHtml = true; continue; }
    if (arg === "--no-open-html") { options.openHtml = false; continue; }
    if (arg === "--progress") { options.noProgress = false; continue; }
    if (arg === "--no-progress") { options.noProgress = true; continue; }
    if (!arg.startsWith("--")) throw new Error(`Unexpected argument: ${arg}`);

    const eq = arg.indexOf("=");
    if (eq >= 0) {
      const key = arg.slice(2, eq);
      const value = arg.slice(eq + 1);
      if (!value) throw new Error(`Missing value for --${key}`);
      setKV(key, value);
      continue;
    }

    const key = arg.slice(2);
    const next = args[i + 1];
    if (!next || next.startsWith("--")) throw new Error(`Missing value for --${key}`);
    setKV(key, next);
    i += 1;
  }

  if (options.help) return { help: true };

  let format = (options.format || envText("MCP_AWS_FORMAT") || "json").toLowerCase();
  if (format === "md") format = "markdown";
  if (!OUTPUT_FORMATS.includes(format)) throw new Error(`--format must be one of: ${OUTPUT_FORMATS.join(", ")}`);
  const rendererTemplate = (options.rendererTemplate || envText("MCP_AWS_RENDERER_TEMPLATE") || "default").toLowerCase();
  if (!OUTPUT_RENDERER_TEMPLATES.includes(rendererTemplate)) {
    throw new Error(`--renderer-template must be one of: ${OUTPUT_RENDERER_TEMPLATES.join(", ")}`);
  }
  const mode = String(options.mode || envText("MCP_AWS_MODE") || "auto").trim().toLowerCase();
  if (!["auto", "observe", "change", "incident"].includes(mode)) {
    throw new Error("--mode must be one of: auto, observe, change, incident");
  }
  const schemaTier = String(options.schemaTier || envText("MCP_AWS_SCHEMA_TIER") || "auto").trim().toLowerCase();
  if (!["auto", "basic", "advanced"].includes(schemaTier)) {
    throw new Error("--schema-tier must be one of: auto, basic, advanced");
  }
  const authMode = normalizeAuthMode(options.authMode || envText("MCP_AWS_AUTH_MODE") || "auto", "--auth-mode");
  const webIdentityRoleArn = options.webIdentityRoleArn || envText("MCP_AWS_WEB_IDENTITY_ROLE_ARN") || envText("AWS_ROLE_ARN");
  const webIdentityTokenFileRaw = options.webIdentityTokenFile || envText("MCP_AWS_WEB_IDENTITY_TOKEN_FILE") || envText("AWS_WEB_IDENTITY_TOKEN_FILE");
  const webIdentityTokenFile = webIdentityTokenFileRaw
    ? path.resolve(expandHome(webIdentityTokenFileRaw))
    : null;
  const webIdentitySessionName = normalizeRoleSessionName(
    options.webIdentitySessionName
      || envText("MCP_AWS_WEB_IDENTITY_SESSION_NAME")
      || envText("AWS_ROLE_SESSION_NAME")
  );
  if (authMode === "web-identity" && (!webIdentityRoleArn || !webIdentityTokenFile)) {
    throw new Error("--auth-mode web-identity requires both --web-identity-role-arn and --web-identity-token-file (or equivalent env vars).");
  }
  const userConfirmation = options.userConfirmation || envText("MCP_AWS_USER_CONFIRMATION");
  const confirmationState = normalizeUserConfirmation(userConfirmation);
  if (confirmationState === "invalid") {
    throw new Error("--user-confirmation must be one of: yes, no");
  }
  const incidentWebhookTimeoutMs = Math.max(
    1000,
    Math.round(toPosNum(options.incidentWebhookTimeoutMs || envText("MCP_AWS_INCIDENT_WEBHOOK_TIMEOUT_MS") || "5000", "--incident-webhook-timeout-ms", 5000))
  );
  const integrationTimeoutMs = Math.max(
    1000,
    Math.round(toPosNum(options.integrationTimeoutMs || envText("MCP_AWS_INTEGRATION_TIMEOUT_MS") || String(DEFAULT_DISPATCH_TIMEOUT_MS), "--integration-timeout-ms", DEFAULT_DISPATCH_TIMEOUT_MS))
  );
  const rawPolicyPack = options.policyPack || envText("MCP_AWS_POLICY_PACK");
  const policyPack = rawPolicyPack ? String(rawPolicyPack).trim().toLowerCase() : null;
  if (policyPack && !Object.prototype.hasOwnProperty.call(POLICY_PACKS, policyPack)) {
    throw new Error(`--policy-pack must be one of: ${POLICY_PACK_NAMES.join(", ")}`);
  }
  const policyOverride = options.policyOverride != null
    ? Boolean(options.policyOverride)
    : envBool("MCP_AWS_POLICY_OVERRIDE");
  const verifyGovernanceChainEnabled = options.verifyGovernanceChain != null
    ? Boolean(options.verifyGovernanceChain)
    : (envText("MCP_AWS_VERIFY_GOVERNANCE_CHAIN") != null ? envBool("MCP_AWS_VERIFY_GOVERNANCE_CHAIN") : true);

  const envNoProgress = envText("MCP_AWS_NO_PROGRESS");

  const envOpenHtml = envText("MCP_AWS_OPEN_HTML");
  const snapshotProfile = normalizeSnapshotProfile(options.snapshotProfile || envText("MCP_AWS_SNAPSHOT_PROFILE"), "--snapshot-profile");
  const snapshotDefaults = snapshotProfileDefaults(snapshotProfile);

  return {
    help: false,
    profiles: parseCsv(options.profiles) || parseCsv(envText("MCP_AWS_PROFILES")),
    regions: parseCsv(options.regions) || parseCsv(envText("MCP_AWS_REGIONS")),
    profileShard: parseShardSpec(options.profileShard || envText("MCP_AWS_PROFILE_SHARD"), "--profile-shard"),
    regionShard: parseShardSpec(options.regionShard || envText("MCP_AWS_REGION_SHARD"), "--region-shard"),
    orgRoleName: options.orgRoleName || envText("MCP_AWS_ORG_ROLE_NAME"),
    orgAccountIds: parseCsv(options.orgAccountIds) || parseCsv(envText("MCP_AWS_ORG_ACCOUNT_IDS")),
    orgIncludeAllAccounts: Boolean(options.orgIncludeAllAccounts || envBool("MCP_AWS_ORG_INCLUDE_ALL_ACCOUNTS")),
    orgMaxAccounts: Math.max(1, Math.round(toPosNum(options.orgMaxAccounts || envText("MCP_AWS_ORG_MAX_ACCOUNTS") || "50", "--org-max-accounts", 50))),
    instanceIds: parseCsv(options.instanceIds) || parseCsv(envText("MCP_AWS_INSTANCE_IDS")),
    includeLambda: options.includeLambda != null ? options.includeLambda : envBool("MCP_AWS_INCLUDE_LAMBDA"),
    includeEc2: options.includeEc2 != null ? options.includeEc2 : (envText("MCP_AWS_INCLUDE_EC2") != null ? envBool("MCP_AWS_INCLUDE_EC2") : true),
    includeAlb: options.includeAlb != null ? options.includeAlb : envBool("MCP_AWS_INCLUDE_ALB"),
    includeAsg: options.includeAsg != null ? options.includeAsg : envBool("MCP_AWS_INCLUDE_ASG"),
    includeRds: options.includeRds != null ? options.includeRds : envBool("MCP_AWS_INCLUDE_RDS"),
    includeElastiCache: options.includeElastiCache != null ? options.includeElastiCache : envBool("MCP_AWS_INCLUDE_ELASTICACHE"),
    includeRoute53: options.includeRoute53 != null ? options.includeRoute53 : envBool("MCP_AWS_INCLUDE_ROUTE53"),
    includeVpc: options.includeVpc != null ? options.includeVpc : envBool("MCP_AWS_INCLUDE_VPC"),
    includeEcs: options.includeEcs != null ? options.includeEcs : envBool("MCP_AWS_INCLUDE_ECS"),
    includeS3: options.includeS3 != null ? options.includeS3 : envBool("MCP_AWS_INCLUDE_S3"),
    includeIam: options.includeIam != null ? options.includeIam : envBool("MCP_AWS_INCLUDE_IAM"),
    includeKms: options.includeKms != null ? options.includeKms : envBool("MCP_AWS_INCLUDE_KMS"),
    includeCloudwatch: options.includeCloudwatch != null ? options.includeCloudwatch : envBool("MCP_AWS_INCLUDE_CLOUDWATCH"),
    includeCloudtrail: options.includeCloudtrail != null ? options.includeCloudtrail : envBool("MCP_AWS_INCLUDE_CLOUDTRAIL"),
    includeConfig: options.includeConfig != null ? options.includeConfig : envBool("MCP_AWS_INCLUDE_CONFIG"),
    includeSecrets: options.includeSecrets != null ? options.includeSecrets : envBool("MCP_AWS_INCLUDE_SECRETS"),
    includeParameterStore: options.includeParameterStore != null ? options.includeParameterStore : envBool("MCP_AWS_INCLUDE_PARAMETER_STORE"),
    includeEcr: options.includeEcr != null ? options.includeEcr : envBool("MCP_AWS_INCLUDE_ECR"),
    includeDynamodb: options.includeDynamodb != null ? options.includeDynamodb : envBool("MCP_AWS_INCLUDE_DYNAMODB"),
    includeSns: options.includeSns != null ? options.includeSns : envBool("MCP_AWS_INCLUDE_SNS"),
    includeEventbridge: options.includeEventbridge != null ? options.includeEventbridge : envBool("MCP_AWS_INCLUDE_EVENTBRIDGE"),
    includeSqs: options.includeSqs != null ? options.includeSqs : envBool("MCP_AWS_INCLUDE_SQS"),
    includeAcm: options.includeAcm != null ? options.includeAcm : envBool("MCP_AWS_INCLUDE_ACM"),
    includeKinesis: options.includeKinesis != null ? options.includeKinesis : envBool("MCP_AWS_INCLUDE_KINESIS"),
    includeMsk: options.includeMsk != null ? options.includeMsk : envBool("MCP_AWS_INCLUDE_MSK"),
    includeBudgets: options.includeBudgets != null ? options.includeBudgets : envBool("MCP_AWS_INCLUDE_BUDGETS"),
    includeCostAnomaly: options.includeCostAnomaly != null ? options.includeCostAnomaly : envBool("MCP_AWS_INCLUDE_COST_ANOMALY"),
    includeEbs: options.includeEbs != null ? options.includeEbs : envBool("MCP_AWS_INCLUDE_EBS"),
    includeEfs: options.includeEfs != null ? options.includeEfs : envBool("MCP_AWS_INCLUDE_EFS"),
    includeEks: options.includeEks != null ? options.includeEks : envBool("MCP_AWS_INCLUDE_EKS"),
    includeApiGateway: options.includeApiGateway != null ? options.includeApiGateway : envBool("MCP_AWS_INCLUDE_APIGATEWAY"),
    includeApiGatewayV2: options.includeApiGatewayV2 != null ? options.includeApiGatewayV2 : envBool("MCP_AWS_INCLUDE_APIGATEWAYV2"),
    includeCloudfront: options.includeCloudfront != null ? options.includeCloudfront : envBool("MCP_AWS_INCLUDE_CLOUDFRONT"),
    includeWaf: options.includeWaf != null ? options.includeWaf : envBool("MCP_AWS_INCLUDE_WAF"),
    includeShield: options.includeShield != null ? options.includeShield : envBool("MCP_AWS_INCLUDE_SHIELD"),
    includeStepFunctions: options.includeStepFunctions != null ? options.includeStepFunctions : envBool("MCP_AWS_INCLUDE_STEP_FUNCTIONS"),
    includeCloudwatchLogs: options.includeCloudwatchLogs != null ? options.includeCloudwatchLogs : envBool("MCP_AWS_INCLUDE_CLOUDWATCH_LOGS"),
    includeXray: options.includeXray != null ? options.includeXray : envBool("MCP_AWS_INCLUDE_XRAY"),
    includeInspector2: options.includeInspector2 != null ? options.includeInspector2 : envBool("MCP_AWS_INCLUDE_INSPECTOR2"),
    includeRedshift: options.includeRedshift != null ? options.includeRedshift : envBool("MCP_AWS_INCLUDE_REDSHIFT"),
    includeOpensearch: options.includeOpensearch != null ? options.includeOpensearch : envBool("MCP_AWS_INCLUDE_OPENSEARCH"),
    includeOrganizations: options.includeOrganizations != null ? options.includeOrganizations : envBool("MCP_AWS_INCLUDE_ORGANIZATIONS"),
    includeControlTower: options.includeControlTower != null ? options.includeControlTower : envBool("MCP_AWS_INCLUDE_CONTROLTOWER"),
    includeIac: options.includeIac != null ? options.includeIac : (envText("MCP_AWS_INCLUDE_IAC") != null ? envBool("MCP_AWS_INCLUDE_IAC") : true),
    includeCicd: options.includeCicd != null ? options.includeCicd : (envText("MCP_AWS_INCLUDE_CICD") != null ? envBool("MCP_AWS_INCLUDE_CICD") : true),
    includeBackupDr: options.includeBackupDr != null ? options.includeBackupDr : (envText("MCP_AWS_INCLUDE_BACKUP_DR") != null ? envBool("MCP_AWS_INCLUDE_BACKUP_DR") : true),
    includeSecurity: options.includeSecurity != null ? options.includeSecurity : (envText("MCP_AWS_INCLUDE_SECURITY") != null ? envBool("MCP_AWS_INCLUDE_SECURITY") : true),
    includeFinops: options.includeFinops != null ? options.includeFinops : (envText("MCP_AWS_INCLUDE_FINOPS") != null ? envBool("MCP_AWS_INCLUDE_FINOPS") : true),
    includeApplication: options.includeApplication != null ? options.includeApplication : (envText("MCP_AWS_INCLUDE_APPLICATION") != null ? envBool("MCP_AWS_INCLUDE_APPLICATION") : true),
    includeIncident: options.includeIncident != null ? options.includeIncident : (envText("MCP_AWS_INCLUDE_INCIDENT") != null ? envBool("MCP_AWS_INCLUDE_INCIDENT") : true),
    incidentForceEscalate: Boolean(options.incidentForceEscalate || envBool("MCP_AWS_INCIDENT_FORCE_ESCALATE")),
    mode,
    schemaTier,
    authMode,
    webIdentityRoleArn,
    webIdentityTokenFile,
    webIdentitySessionName,
    userConfirmation: confirmationState === "missing" ? null : confirmationState,
    enterprisePolicyPath: options.enterprisePolicyPath
      ? path.resolve(expandHome(options.enterprisePolicyPath))
      : (envText("MCP_AWS_ENTERPRISE_POLICY")
        ? path.resolve(expandHome(envText("MCP_AWS_ENTERPRISE_POLICY")))
        : (fs.existsSync(resolveDefaultEnterprisePolicyPath()) ? resolveDefaultEnterprisePolicyPath() : null)),
    approvalTicket: options.approvalTicket || envText("MCP_AWS_APPROVAL_TICKET"),
    changeReason: options.changeReason || envText("MCP_AWS_CHANGE_REASON"),
    publicOnly: Boolean(options.publicOnly || envBool("MCP_AWS_PUBLIC_ONLY")),
    managedOnly: Boolean(options.managedOnly || envBool("MCP_AWS_MANAGED_ONLY")),
    autoRemediateSsm: Boolean(options.autoRemediateSsm || envBool("MCP_AWS_AUTO_REMEDIATE_SSM")),
    ssmInstanceProfileName: options.ssmInstanceProfileName || envText("MCP_AWS_SSM_INSTANCE_PROFILE_NAME"),
    ssmInstanceProfileArn: options.ssmInstanceProfileArn || envText("MCP_AWS_SSM_INSTANCE_PROFILE_ARN"),
    allowReplaceProfile: Boolean(options.allowReplaceProfile || envBool("MCP_AWS_ALLOW_REPLACE_PROFILE")),
    remediationWaitSec: Math.round(toPosNum(options.remediationWaitSec || envText("MCP_AWS_REMEDIATION_WAIT") || "20", "--remediation-wait", 20)),
    runtimeSnapshot: options.runtimeSnapshot != null ? options.runtimeSnapshot : (envText("MCP_AWS_RUNTIME_SNAPSHOT") != null ? envBool("MCP_AWS_RUNTIME_SNAPSHOT") : true),
    snapshotProfile,
    snapshotTimeoutSec: Math.round(toPosNum(options.snapshotTimeoutSec || envText("MCP_AWS_SNAPSHOT_TIMEOUT") || String(snapshotDefaults.timeoutSec), "--snapshot-timeout", snapshotDefaults.timeoutSec)),
    snapshotConcurrency: Math.max(1, Math.round(toPosNum(options.snapshotConcurrency || envText("MCP_AWS_SNAPSHOT_CONCURRENCY") || String(snapshotDefaults.concurrency), "--snapshot-concurrency", snapshotDefaults.concurrency))),
    snapshotMaxBytes: Math.round(toPosNum(options.snapshotMaxKb || envText("MCP_AWS_SNAPSHOT_MAX_KB") || String(snapshotDefaults.maxKb), "--snapshot-max-kb", snapshotDefaults.maxKb)) * 1024,
    outputProfile: options.outputProfile || envText("MCP_AWS_OUTPUT_PROFILE"),
    includeFields: parseCsv(options.includeFields) || parseCsv(envText("MCP_AWS_INCLUDE_FIELDS")),
    excludeFields: parseCsv(options.excludeFields) || parseCsv(envText("MCP_AWS_EXCLUDE_FIELDS")),
    sections: parseCsv(options.sections) || parseCsv(envText("MCP_AWS_SECTIONS")),
    clientProfile: options.clientProfile || envText("MCP_AWS_CLIENT_PROFILE") || detectClientProfileFromEnv(),
    rendererTemplate,
    manualServerListPath: options.manualServerListPath
      ? path.resolve(expandHome(options.manualServerListPath))
      : (envText("MCP_AWS_MANUAL_SERVER_LIST") ? path.resolve(expandHome(envText("MCP_AWS_MANUAL_SERVER_LIST"))) : null),
    pemPaths: resolvePathList(options.pemPaths) || resolvePathList(envText("MCP_AWS_PEM_PATHS")),
    sshUser: (options.sshUser || envText("MCP_AWS_SSH_USER") || "ec2-user").trim(),
    sshPort: Math.round(toPosNum(options.sshPort || envText("MCP_AWS_SSH_PORT") || "22", "--ssh-port", 22)),
    sshConnectTimeoutSec: Math.round(toPosNum(options.sshConnectTimeoutSec || envText("MCP_AWS_SSH_CONNECT_TIMEOUT") || "8", "--ssh-connect-timeout", 8)),
    sshProxyJump: options.sshProxyJump || envText("MCP_AWS_SSH_PROXY_JUMP"),
    sshBastionHost: options.sshBastionHost || envText("MCP_AWS_SSH_BASTION_HOST"),
    sshBastionUser: options.sshBastionUser || envText("MCP_AWS_SSH_BASTION_USER"),
    sshBastionPort: Math.round(toPosNum(options.sshBastionPort || envText("MCP_AWS_SSH_BASTION_PORT") || "22", "--ssh-bastion-port", 22)),
    sshBastionPemPath: options.sshBastionPemPath
      ? path.resolve(expandHome(options.sshBastionPemPath))
      : (envText("MCP_AWS_SSH_BASTION_PEM_PATH") ? path.resolve(expandHome(envText("MCP_AWS_SSH_BASTION_PEM_PATH"))) : null),
    htmlOutPath: options.htmlOutPath
      ? path.resolve(expandHome(options.htmlOutPath))
      : (envText("MCP_AWS_HTML_OUT") ? path.resolve(expandHome(envText("MCP_AWS_HTML_OUT"))) : resolveDefaultHtmlOutPath()),
    topologyOutPath: options.topologyOutPath
      ? path.resolve(expandHome(options.topologyOutPath))
      : (envText("MCP_AWS_TOPOLOGY_OUT") ? path.resolve(expandHome(envText("MCP_AWS_TOPOLOGY_OUT"))) : resolveDefaultTopologyOutPath()),
    relationshipsOutPath: options.relationshipsOutPath
      ? path.resolve(expandHome(options.relationshipsOutPath))
      : (envText("MCP_AWS_RELATIONSHIPS_OUT") ? path.resolve(expandHome(envText("MCP_AWS_RELATIONSHIPS_OUT"))) : resolveDefaultRelationshipsOutPath()),
    governanceLogPath: options.governanceLogPath
      ? path.resolve(expandHome(options.governanceLogPath))
      : (envText("MCP_AWS_GOVERNANCE_LOG") ? path.resolve(expandHome(envText("MCP_AWS_GOVERNANCE_LOG"))) : resolveDefaultGovernanceLogPath()),
    incidentWebhookUrl: options.incidentWebhookUrl || envText("MCP_AWS_INCIDENT_WEBHOOK_URL"),
    incidentWebhookTimeoutMs,
    incidentWebhookAuthHeader: options.incidentWebhookAuthHeader || envText("MCP_AWS_INCIDENT_WEBHOOK_AUTH_HEADER") || "Authorization",
    incidentWebhookToken: options.incidentWebhookToken || envText("MCP_AWS_INCIDENT_WEBHOOK_TOKEN"),
    incidentOutPath: options.incidentOutPath
      ? path.resolve(expandHome(options.incidentOutPath))
      : (envText("MCP_AWS_INCIDENT_OUT") ? path.resolve(expandHome(envText("MCP_AWS_INCIDENT_OUT"))) : null),
    integrationConfigPath: resolveIntegrationConfigPath(options.integrationConfigPath),
    integrationTimeoutMs,
    policyPack,
    policyOverride,
    verifyGovernanceChain: verifyGovernanceChainEnabled,
    openHtml: options.openHtml != null ? options.openHtml : (envOpenHtml != null ? envBool("MCP_AWS_OPEN_HTML") : true),
    autoSsoLogin: options.autoSsoLogin != null ? options.autoSsoLogin : (envText("MCP_AWS_AUTO_SSO_LOGIN") != null ? envBool("MCP_AWS_AUTO_SSO_LOGIN") : true),
    format,
    outPath: options.outPath ? path.resolve(expandHome(options.outPath)) : (envText("MCP_AWS_OUT") ? path.resolve(expandHome(envText("MCP_AWS_OUT"))) : null),
    noProgress: options.noProgress != null ? options.noProgress : (envNoProgress != null ? envBool("MCP_AWS_NO_PROGRESS") : true)
  };
}

function validateConfig(config, warnings, requiredActions) {
  if (config.outPath) {
    fs.mkdirSync(path.dirname(config.outPath), { recursive: true });
  }
  if (config.htmlOutPath) {
    fs.mkdirSync(path.dirname(config.htmlOutPath), { recursive: true });
  }
  if (config.topologyOutPath) {
    fs.mkdirSync(path.dirname(config.topologyOutPath), { recursive: true });
  }
  if (config.relationshipsOutPath) {
    fs.mkdirSync(path.dirname(config.relationshipsOutPath), { recursive: true });
  }
  if (config.governanceLogPath) {
    fs.mkdirSync(path.dirname(config.governanceLogPath), { recursive: true });
  }
  if (config.incidentOutPath) {
    fs.mkdirSync(path.dirname(config.incidentOutPath), { recursive: true });
  }

  config.enterprisePolicy = null;
  if (config.enterprisePolicyPath) {
    const loadedPolicy = loadEnterprisePolicy(config.enterprisePolicyPath);
    if (!loadedPolicy.ok) {
      const detail = loadedPolicy.detail || loadedPolicy.message || "Unknown error";
      warnings.push(String(loadedPolicy.message || "Enterprise policy load failed."));
      pushRequiredAction(requiredActions, {
        code: String(loadedPolicy.errorCode || "ENTERPRISE_POLICY_INVALID"),
        message: String(loadedPolicy.message || "Failed to load enterprise policy."),
        hint: String(detail)
      });
      if (config.autoRemediateSsm) {
        warnings.push("Enterprise policy could not be loaded; disabling mutable discover auto-remediation.");
        config.autoRemediateSsm = false;
      }
    } else {
      config.enterprisePolicy = loadedPolicy.policy;
      config.enterprisePolicyPath = loadedPolicy.path;
    }
  }
  config.approvalTicket = config.approvalTicket ? String(config.approvalTicket).trim() : null;
  config.changeReason = config.changeReason ? String(config.changeReason).trim() : null;
  config.orgRoleName = config.orgRoleName ? String(config.orgRoleName).trim() : null;
  if (Array.isArray(config.orgAccountIds)) {
    config.orgAccountIds = Array.from(new Set(config.orgAccountIds.map((v) => String(v).trim()).filter(Boolean)));
  }
  if ((config.orgIncludeAllAccounts || (Array.isArray(config.orgAccountIds) && config.orgAccountIds.length)) && !config.orgRoleName) {
    warnings.push("Organization fan-out requested without --org-role-name; disabling org fan-out.");
    config.orgIncludeAllAccounts = false;
    config.orgAccountIds = null;
  }
  config.authContext = buildAuthContext(config);
  if (config.authContext.mode === "web-identity" && !config.authContext.hasWebIdentity) {
    pushRequiredAction(requiredActions, {
      code: "WEB_IDENTITY_CONFIG_REQUIRED",
      message: "auth-mode is web-identity but required role ARN/token file is missing.",
      hint: "Set --web-identity-role-arn and --web-identity-token-file (or MCP_AWS_WEB_IDENTITY_* env vars)."
    });
  }
  if (config.authContext.webIdentityTokenFile && !fs.existsSync(config.authContext.webIdentityTokenFile)) {
    pushRequiredAction(requiredActions, {
      code: "WEB_IDENTITY_TOKEN_FILE_NOT_FOUND",
      message: `Web identity token file not found: ${config.authContext.webIdentityTokenFile}`,
      hint: "Verify OIDC token projection path and permissions."
    });
  }
  if (config.authContext.mode !== "profile" && config.authContext.hasWebIdentity && config.profiles && config.profiles.length) {
    warnings.push("web-identity credentials are configured, but explicit --profiles were also provided; explicit profiles take precedence.");
  }
  if (config.profileShard && config.profiles && config.profiles.length && config.profileShard.total > config.profiles.length) {
    warnings.push(`--profile-shard total (${config.profileShard.total}) is greater than profile count (${config.profiles.length}); some shards may be empty.`);
  }

  if (config.manualServerListPath) {
    if (!fs.existsSync(config.manualServerListPath)) {
      throw new Error(`--manual-server-list not found: ${config.manualServerListPath}`);
    }

    if (!config.includeEc2) {
      warnings.push("manual-server-list mode forces EC2 records; enabling include-ec2.");
      config.includeEc2 = true;
    }

    if (
      config.includeLambda
      || config.includeAlb
      || config.includeAsg
      || config.includeRds
      || config.includeElastiCache
      || config.includeRoute53
      || config.includeVpc
      || config.includeEcs
      || config.includeS3
      || config.includeIam
      || config.includeKms
      || config.includeCloudwatch
      || config.includeCloudtrail
      || config.includeConfig
      || config.includeSecrets
      || config.includeParameterStore
      || config.includeEcr
      || config.includeDynamodb
      || config.includeSns
      || config.includeEventbridge
      || config.includeSqs
      || config.includeAcm
      || config.includeKinesis
      || config.includeMsk
      || config.includeBudgets
      || config.includeCostAnomaly
      || config.includeEbs
      || config.includeEfs
      || config.includeEks
      || config.includeApiGateway
      || config.includeApiGatewayV2
      || config.includeCloudfront
      || config.includeWaf
      || config.includeShield
      || config.includeStepFunctions
      || config.includeCloudwatchLogs
      || config.includeXray
      || config.includeInspector2
      || config.includeRedshift
      || config.includeOpensearch
      || config.includeOrganizations
      || config.includeControlTower
    ) {
      warnings.push("manual-server-list mode supports EC2-style server records only; non-EC2 inventory flags are ignored.");
      config.includeLambda = false;
      config.includeAlb = false;
      config.includeAsg = false;
      config.includeRds = false;
      config.includeElastiCache = false;
      config.includeRoute53 = false;
      config.includeVpc = false;
      config.includeEcs = false;
      config.includeS3 = false;
      config.includeIam = false;
      config.includeKms = false;
      config.includeCloudwatch = false;
      config.includeCloudtrail = false;
      config.includeConfig = false;
      config.includeSecrets = false;
      config.includeParameterStore = false;
      config.includeEcr = false;
      config.includeDynamodb = false;
      config.includeSns = false;
      config.includeEventbridge = false;
      config.includeSqs = false;
      config.includeAcm = false;
      config.includeKinesis = false;
      config.includeMsk = false;
      config.includeBudgets = false;
      config.includeCostAnomaly = false;
      config.includeEbs = false;
      config.includeEfs = false;
      config.includeEks = false;
      config.includeApiGateway = false;
      config.includeApiGatewayV2 = false;
      config.includeCloudfront = false;
      config.includeWaf = false;
      config.includeShield = false;
      config.includeStepFunctions = false;
      config.includeCloudwatchLogs = false;
      config.includeXray = false;
      config.includeInspector2 = false;
      config.includeRedshift = false;
      config.includeOpensearch = false;
      config.includeOrganizations = false;
      config.includeControlTower = false;
    }

    if (config.managedOnly) {
      warnings.push("manual-server-list mode does not use SSM managed filters; disabling --managed-only.");
      config.managedOnly = false;
    }

    if (config.autoRemediateSsm) {
      warnings.push("manual-server-list mode does not support EC2 IAM profile remediation; disabling --auto-remediate-ssm.");
      config.autoRemediateSsm = false;
    }

    if (config.includeIac || config.includeCicd || config.includeBackupDr || config.includeSecurity || config.includeFinops) {
      warnings.push("manual-server-list mode skips AWS control-plane analyzers (IaC/CI-CD/Backup-DR/Security/FinOps).");
      config.includeIac = false;
      config.includeCicd = false;
      config.includeBackupDr = false;
      config.includeSecurity = false;
      config.includeFinops = false;
    }

    if (Array.isArray(config.pemPaths) && config.pemPaths.length) {
      for (const pemPath of config.pemPaths) {
        if (fs.existsSync(pemPath)) continue;
        pushRequiredAction(requiredActions, {
          code: "PEM_KEY_NOT_FOUND",
          message: `Configured PEM key not found: ${pemPath}`,
          hint: "Fix --pem-paths or remove missing PEM paths."
        });
      }
    }
    if (config.sshBastionPemPath && !fs.existsSync(config.sshBastionPemPath)) {
      pushRequiredAction(requiredActions, {
        code: "BASTION_PEM_KEY_NOT_FOUND",
        message: `Configured bastion PEM key not found: ${config.sshBastionPemPath}`,
        hint: "Fix --ssh-bastion-pem-path or remove the option."
      });
    }
  }

  const includeAny = config.includeEc2
    || config.includeLambda
    || config.includeAlb
    || config.includeAsg
    || config.includeRds
    || config.includeElastiCache
    || config.includeRoute53
    || config.includeVpc
    || config.includeEcs
    || config.includeS3
    || config.includeIam
    || config.includeKms
    || config.includeCloudwatch
    || config.includeCloudtrail
    || config.includeConfig
    || config.includeSecrets
    || config.includeParameterStore
    || config.includeEcr
    || config.includeDynamodb
    || config.includeSns
    || config.includeEventbridge
    || config.includeSqs
    || config.includeAcm
    || config.includeKinesis
    || config.includeMsk
    || config.includeBudgets
    || config.includeCostAnomaly
    || config.includeEbs
    || config.includeEfs
    || config.includeEks
    || config.includeApiGateway
    || config.includeApiGatewayV2
    || config.includeCloudfront
    || config.includeWaf
    || config.includeShield
    || config.includeStepFunctions
    || config.includeCloudwatchLogs
    || config.includeXray
    || config.includeInspector2
    || config.includeRedshift
    || config.includeOpensearch
    || config.includeOrganizations
    || config.includeControlTower;
  if (!includeAny) {
    throw new Error("At least one resource type must be enabled. Use --include-ec2 and/or other --include-* options.");
  }
  if (config.managedOnly && !config.includeEc2) {
    warnings.push("--managed-only applies only to EC2 SSM records.");
  }
  if (config.publicOnly && !config.includeEc2) {
    warnings.push("--public-only applies only to EC2 public IPv4 records.");
  }
  if (config.autoRemediateSsm && !config.ssmInstanceProfileArn && !config.ssmInstanceProfileName) {
    warnings.push("--auto-remediate-ssm is enabled but no instance profile target was provided; remediation is disabled.");
    pushRequiredAction(requiredActions, {
      code: "SET_SSM_INSTANCE_PROFILE",
      message: "Set --ssm-instance-profile-name or --ssm-instance-profile-arn.",
      hint: "Use an instance profile whose role includes AmazonSSMManagedInstanceCore."
    });
    config.autoRemediateSsm = false;
  }
  if (config.incidentWebhookUrl) {
    const normalized = String(config.incidentWebhookUrl).trim();
    if (!/^https?:\/\//i.test(normalized)) {
      throw new Error("--incident-webhook-url must start with http:// or https://");
    }
    config.incidentWebhookUrl = normalized;
  }
  if (config.incidentWebhookAuthHeader) {
    const header = String(config.incidentWebhookAuthHeader).trim();
    if (!header) {
      throw new Error("--incident-webhook-auth-header cannot be empty");
    }
    config.incidentWebhookAuthHeader = header;
  }
}

function parseIniSectionNames(text) {
  const names = new Set();
  if (!text) return names;
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith(";") || trimmed.startsWith("#")) continue;
    const m = /^\[([^\]]+)\]$/.exec(trimmed);
    if (m) names.add(m[1].trim());
  }
  return names;
}

function listLocalAwsProfiles() {
  const awsDir = path.join(os.homedir(), ".aws");
  const credentialsPath = path.join(awsDir, "credentials");
  const configPath = path.join(awsDir, "config");
  const found = new Set();

  if (fs.existsSync(credentialsPath)) {
    const names = parseIniSectionNames(fs.readFileSync(credentialsPath, "utf8"));
    for (const name of names) found.add(name);
  }

  if (fs.existsSync(configPath)) {
    const names = parseIniSectionNames(fs.readFileSync(configPath, "utf8"));
    for (const name of names) {
      if (name === "default") {
        found.add("default");
      } else if (name.startsWith("profile ")) {
        found.add(name.slice("profile ".length).trim());
      }
    }
  }

  return Array.from(found).filter(Boolean).sort();
}

function runCLICommand(cliBin, args, options = {}) {
  // Some editor-style CLIs no longer reliably support `<cli> mcp ...`.
  // Calling it can open editor tabs named like "mcp", "add", "get".
  const normalizedCli = String(cliBin || "").toLowerCase();
  if (EDITOR_STYLE_CLIENTS.has(normalizedCli) && Array.isArray(args) && String(args[0] || "").toLowerCase() === "mcp") {
    return {
      status: 2,
      stdout: "",
      stderr: `${normalizedCli} mcp subcommand is disabled in automation mode; use client MCP settings registration`
    };
  }

  const execOptions = {
    cwd: process.cwd(),
    env: process.env,
    stdio: options.stdio || "pipe",
    encoding: "utf8",
    shell: false,
    timeout: options.timeoutMs != null ? Math.max(1000, Math.round(options.timeoutMs)) : 4000,
    windowsHide: true
  };

  const direct = spawnSync(cliBin, args, execOptions);
  if (process.platform !== "win32") {
    return direct;
  }

  const errCode = String(direct && direct.error && direct.error.code ? direct.error.code : "");
  if (!direct.error || (errCode !== "ENOENT" && errCode !== "EINVAL")) {
    return direct;
  }

  // On Windows, global npm CLIs are often .cmd wrappers and can fail direct lookup.
  return spawnSync("cmd.exe", ["/d", "/s", "/c", cliBin, ...args], execOptions);
}

function runStatusLabel(run) {
  if (run && typeof run.status === "number") {
    return `exit ${run.status}`;
  }
  if (run && run.error) {
    return run.error.message || String(run.error);
  }
  return "unknown";
}

function commandExists(bin, checkArgs) {
  const run = runCLICommand(bin, Array.isArray(checkArgs) ? checkArgs : ["--help"], { stdio: "ignore" });
  return run && run.status === 0;
}

function clientHelpAttempts(cliBin) {
  if (EDITOR_STYLE_CLIENTS.has(String(cliBin || "").toLowerCase())) {
    return [
      ["--help"]
    ];
  }
  return [["mcp", "--help"]];
}

function normalizeComparableText(value) {
  const text = String(value == null ? "" : value).trim();
  return process.platform === "win32" ? text.toLowerCase() : text;
}

function normalizeComparableArgs(args) {
  return Array.isArray(args) ? args.map((arg) => normalizeComparableText(arg)) : [];
}

function dedupePaths(paths) {
  const seen = new Set();
  const out = [];
  for (const candidate of paths) {
    const resolved = path.resolve(String(candidate || ""));
    const key = normalizeComparableText(resolved);
    if (!key || seen.has(key)) continue;
    seen.add(key);
    out.push(resolved);
  }
  return out;
}

function cursorMcpConfigCandidates() {
  const explicitPath = envText("CURSOR_MCP_CONFIG_PATH");
  if (explicitPath) {
    return dedupePaths([path.resolve(explicitPath)]);
  }

  const home = os.homedir();
  const candidates = [
    path.join(home, ".cursor", "mcp.json")
  ];

  if (process.platform === "win32") {
    const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
    candidates.push(path.join(appData, "Cursor", "User", "mcp.json"));
  } else if (process.platform === "darwin") {
    candidates.push(path.join(home, "Library", "Application Support", "Cursor", "User", "mcp.json"));
  } else {
    candidates.push(path.join(home, ".config", "Cursor", "User", "mcp.json"));
  }

  return dedupePaths(candidates);
}

function claudeMcpConfigCandidates() {
  const explicitPath = envText("CLAUDE_MCP_CONFIG_PATH");
  if (explicitPath) {
    return dedupePaths([path.resolve(explicitPath)]);
  }

  const home = os.homedir();
  const candidates = [];

  if (process.platform === "win32") {
    const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
    candidates.push(path.join(appData, "Claude", "claude_desktop_config.json"));
  } else if (process.platform === "darwin") {
    candidates.push(path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"));
  } else {
    candidates.push(path.join(home, ".config", "Claude", "claude_desktop_config.json"));
  }

  candidates.push(path.join(home, ".claude", "claude_desktop_config.json"));
  return dedupePaths(candidates);
}

function claudeInstallFootprints() {
  const home = os.homedir();
  if (process.platform === "win32") {
    const appData = process.env.APPDATA || path.join(home, "AppData", "Roaming");
    return dedupePaths([
      path.join(appData, "Claude"),
      path.join(home, ".claude")
    ]);
  }
  if (process.platform === "darwin") {
    return dedupePaths([
      path.join(home, "Library", "Application Support", "Claude"),
      path.join(home, ".claude")
    ]);
  }
  return dedupePaths([
    path.join(home, ".config", "Claude"),
    path.join(home, ".claude")
  ]);
}

function parseClaudeMcpConfigContent(raw, filePath) {
  const normalizedRaw = String(raw || "").replace(/^\uFEFF/, "");
  if (!normalizedRaw.trim()) {
    return { ok: true, data: { mcpServers: {} } };
  }
  try {
    const parsed = JSON.parse(normalizedRaw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: `Claude MCP config must be a JSON object. (${filePath})` };
    }
    const mcpServers = parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)
      ? parsed.mcpServers
      : {};
    return { ok: true, data: { ...parsed, mcpServers } };
  } catch (error) {
    return {
      ok: false,
      error: `Failed to parse Claude MCP config: ${error && error.message ? error.message : String(error)} (${filePath})`
    };
  }
}

function readClaudeMcpConfig() {
  const candidates = claudeMcpConfigCandidates();
  const errors = [];
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const raw = fs.readFileSync(candidate, "utf8");
      const parsed = parseClaudeMcpConfigContent(raw, candidate);
      if (!parsed.ok) {
        errors.push(parsed.error);
        continue;
      }
      return {
        ok: true,
        filePath: candidate,
        exists: true,
        data: parsed.data,
        candidates
      };
    } catch (error) {
      errors.push(`Failed to read Claude MCP config: ${error && error.message ? error.message : String(error)} (${candidate})`);
    }
  }

  if (errors.length) {
    return {
      ok: false,
      filePath: candidates[0],
      error: errors.join("; ")
    };
  }

  return { ok: true, filePath: candidates[0], exists: false, data: { mcpServers: {} }, candidates };
}

function cursorMcpConfigPath() {
  const candidates = cursorMcpConfigCandidates();
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return candidates[0];
}

function parseCursorMcpConfigContent(raw, filePath) {
  const normalizedRaw = String(raw || "").replace(/^\uFEFF/, "");
  if (!normalizedRaw.trim()) {
    return { ok: true, data: { mcpServers: {} } };
  }
  try {
    const parsed = JSON.parse(normalizedRaw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, error: `Cursor MCP config must be a JSON object. (${filePath})` };
    }
    const mcpServers = parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)
      ? parsed.mcpServers
      : {};
    return { ok: true, data: { ...parsed, mcpServers } };
  } catch (error) {
    return {
      ok: false,
      error: `Failed to parse Cursor MCP config: ${error && error.message ? error.message : String(error)} (${filePath})`
    };
  }
}

function readCursorMcpConfig() {
  const candidates = cursorMcpConfigCandidates();
  const errors = [];
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const raw = fs.readFileSync(candidate, "utf8");
      const parsed = parseCursorMcpConfigContent(raw, candidate);
      if (!parsed.ok) {
        errors.push(parsed.error);
        continue;
      }
      return {
        ok: true,
        filePath: candidate,
        exists: true,
        data: parsed.data,
        candidates
      };
    } catch (error) {
      errors.push(`Failed to read Cursor MCP config: ${error && error.message ? error.message : String(error)} (${candidate})`);
    }
  }

  if (errors.length) {
    return {
      ok: false,
      filePath: candidates[0],
      error: errors.join("; ")
    };
  }

  return { ok: true, filePath: candidates[0], exists: false, data: { mcpServers: {} }, candidates };
}

function writeCursorMcpConfig(filePath, data, mirrorPaths = []) {
  const allPaths = dedupePaths([filePath, ...(Array.isArray(mirrorPaths) ? mirrorPaths : [])]);
  const written = [];
  const mirrorFailures = [];

  for (let i = 0; i < allPaths.length; i += 1) {
    const currentPath = allPaths[i];
    try {
      fs.mkdirSync(path.dirname(currentPath), { recursive: true });
      fs.writeFileSync(currentPath, JSON.stringify(data, null, 2) + "\n", "utf8");
      written.push(currentPath);
    } catch (error) {
      const message = `${currentPath}: ${error && error.message ? error.message : String(error)}`;
      if (i === 0) {
        throw new Error(message);
      }
      mirrorFailures.push(message);
    }
  }

  return { written, mirrorFailures };
}

function writeClaudeMcpConfig(filePath, data, mirrorPaths = []) {
  const allPaths = dedupePaths([filePath, ...(Array.isArray(mirrorPaths) ? mirrorPaths : [])]);
  const written = [];
  const mirrorFailures = [];

  for (let i = 0; i < allPaths.length; i += 1) {
    const currentPath = allPaths[i];
    try {
      fs.mkdirSync(path.dirname(currentPath), { recursive: true });
      fs.writeFileSync(currentPath, JSON.stringify(data, null, 2) + "\n", "utf8");
      written.push(currentPath);
    } catch (error) {
      const message = `${currentPath}: ${error && error.message ? error.message : String(error)}`;
      if (i === 0) {
        throw new Error(message);
      }
      mirrorFailures.push(message);
    }
  }

  return { written, mirrorFailures };
}

function cursorRegistrationMatches(entry, mcpCommand, mcpArgs = []) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
  const entryCommand = normalizeComparableText(entry.command);
  if (!entryCommand) return false;
  if (normalizeComparableText(mcpCommand) && entryCommand !== normalizeComparableText(mcpCommand)) {
    return false;
  }
  const expectedArgs = normalizeComparableArgs(mcpArgs);
  const actualArgs = normalizeComparableArgs(entry.args);
  if (expectedArgs.length !== actualArgs.length) return false;
  for (let i = 0; i < expectedArgs.length; i += 1) {
    if (expectedArgs[i] !== actualArgs[i]) return false;
  }
  return true;
}

function claudeRegistrationMatches(entry, mcpCommand, mcpArgs = []) {
  if (!entry || typeof entry !== "object" || Array.isArray(entry)) return false;
  const entryCommand = normalizeComparableText(entry.command);
  if (!entryCommand) return false;
  if (normalizeComparableText(mcpCommand) && entryCommand !== normalizeComparableText(mcpCommand)) {
    return false;
  }
  const expectedArgs = normalizeComparableArgs(mcpArgs);
  const actualArgs = normalizeComparableArgs(entry.args);
  if (expectedArgs.length !== actualArgs.length) return false;
  for (let i = 0; i < expectedArgs.length; i += 1) {
    if (expectedArgs[i] !== actualArgs[i]) return false;
  }
  return true;
}

function ensureCursorRegistered(serverName, mcpCommand, mcpArgs = [], force = false) {
  const loaded = readCursorMcpConfig();
  if (!loaded.ok) {
    return { ok: false, action: "cursor config invalid", detail: `${loaded.error} (${loaded.filePath})` };
  }
  const desiredEntry = {
    command: String(mcpCommand || ""),
    args: Array.isArray(mcpArgs) ? mcpArgs.map((arg) => String(arg)) : []
  };
  const config = loaded.data;
  const current = config.mcpServers[serverName];
  if (force || !cursorRegistrationMatches(current, desiredEntry.command, desiredEntry.args)) {
    config.mcpServers[serverName] = desiredEntry;
    try {
      const mirrors = (loaded.candidates || []).filter(
        (candidate) => normalizeComparableText(candidate) !== normalizeComparableText(loaded.filePath)
      );
      const writeResult = writeCursorMcpConfig(loaded.filePath, config, mirrors);
      const detailParts = [`primary=${loaded.filePath}`];
      if (writeResult.written.length > 1) {
        detailParts.push(`mirrored=${writeResult.written.slice(1).join(",")}`);
      }
      if (writeResult.mirrorFailures.length) {
        detailParts.push(`mirror_failures=${writeResult.mirrorFailures.join(" | ")}`);
      }
      return { ok: true, action: "registered", detail: detailParts.join("; ") };
    } catch (error) {
      return {
        ok: false,
        action: "cursor registration failed",
        detail: `${error && error.message ? error.message : String(error)} (${loaded.filePath})`
      };
    }
  }
  return { ok: true, action: "already registered", detail: `primary=${loaded.filePath}` };
}

function ensureClaudeRegistered(serverName, mcpCommand, mcpArgs = [], force = false) {
  const loaded = readClaudeMcpConfig();
  if (!loaded.ok) {
    return { ok: false, action: "claude config invalid", detail: `${loaded.error} (${loaded.filePath})` };
  }
  const desiredEntry = {
    command: String(mcpCommand || ""),
    args: Array.isArray(mcpArgs) ? mcpArgs.map((arg) => String(arg)) : []
  };
  const config = loaded.data;
  const current = config.mcpServers[serverName];
  if (force || !claudeRegistrationMatches(current, desiredEntry.command, desiredEntry.args)) {
    config.mcpServers[serverName] = desiredEntry;
    try {
      const mirrors = (loaded.candidates || []).filter(
        (candidate) => normalizeComparableText(candidate) !== normalizeComparableText(loaded.filePath)
      );
      const writeResult = writeClaudeMcpConfig(loaded.filePath, config, mirrors);
      const detailParts = [`primary=${loaded.filePath}`];
      if (writeResult.written.length > 1) {
        detailParts.push(`mirrored=${writeResult.written.slice(1).join(",")}`);
      }
      if (writeResult.mirrorFailures.length) {
        detailParts.push(`mirror_failures=${writeResult.mirrorFailures.join(" | ")}`);
      }
      return { ok: true, action: "registered", detail: detailParts.join("; ") };
    } catch (error) {
      return {
        ok: false,
        action: "claude registration failed",
        detail: `${error && error.message ? error.message : String(error)} (${loaded.filePath})`
      };
    }
  }
  return { ok: true, action: "already registered", detail: `primary=${loaded.filePath}` };
}

function removeCursorRegistration(serverName) {
  const loaded = readCursorMcpConfig();
  if (!loaded.ok || !loaded.exists) return;
  if (!Object.prototype.hasOwnProperty.call(loaded.data.mcpServers, serverName)) return;
  delete loaded.data.mcpServers[serverName];
  try {
    const mirrors = (loaded.candidates || []).filter(
      (candidate) => normalizeComparableText(candidate) !== normalizeComparableText(loaded.filePath)
    );
    writeCursorMcpConfig(loaded.filePath, loaded.data, mirrors);
  } catch (_) {
    // ignore best-effort cleanup
  }
}

function removeClaudeRegistration(serverName) {
  const loaded = readClaudeMcpConfig();
  if (!loaded.ok || !loaded.exists) return;
  if (!Object.prototype.hasOwnProperty.call(loaded.data.mcpServers, serverName)) return;
  delete loaded.data.mcpServers[serverName];
  try {
    const mirrors = (loaded.candidates || []).filter(
      (candidate) => normalizeComparableText(candidate) !== normalizeComparableText(loaded.filePath)
    );
    writeClaudeMcpConfig(loaded.filePath, loaded.data, mirrors);
  } catch (_) {
    // ignore best-effort cleanup
  }
}

function isCursorRegistered(serverName, mcpCommand, mcpArgs = []) {
  const candidates = cursorMcpConfigCandidates();
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const raw = fs.readFileSync(candidate, "utf8");
      const parsed = parseCursorMcpConfigContent(raw, candidate);
      if (!parsed.ok) continue;
      const entry = parsed.data && parsed.data.mcpServers ? parsed.data.mcpServers[serverName] : null;
      if (cursorRegistrationMatches(entry, mcpCommand, mcpArgs)) {
        return true;
      }
    } catch (_) {
      continue;
    }
  }
  return false;
}

function isClaudeRegistered(serverName, mcpCommand, mcpArgs = []) {
  const candidates = claudeMcpConfigCandidates();
  for (const candidate of candidates) {
    if (!fs.existsSync(candidate)) continue;
    try {
      const raw = fs.readFileSync(candidate, "utf8");
      const parsed = parseClaudeMcpConfigContent(raw, candidate);
      if (!parsed.ok) continue;
      const entry = parsed.data && parsed.data.mcpServers ? parsed.data.mcpServers[serverName] : null;
      if (claudeRegistrationMatches(entry, mcpCommand, mcpArgs)) {
        return true;
      }
    } catch (_) {
      continue;
    }
  }
  return false;
}

function clientGetAttempts(cliBin, serverName) {
  if (cliBin === "claude") {
    return [
      ["mcp", "get", serverName],
      ["mcp", "get", serverName, "-s", "user"],
      ["mcp", "get", serverName, "-s", "local"]
    ];
  }
  if (cliBin === "cursor" || cliBin === "windsurf" || cliBin === "antigravity") {
    return [
      ["mcp", "get", serverName, "--json"],
      ["mcp", "get", serverName],
      ["mcp", "show", serverName]
    ];
  }
  return [
    ["mcp", "get", serverName, "--json"],
    ["mcp", "get", serverName]
  ];
}

function clientRemoveAttempts(cliBin, serverName) {
  if (cliBin === "claude") {
    return [
      ["mcp", "remove", serverName, "-s", "user"],
      ["mcp", "remove", serverName, "-s", "local"],
      ["mcp", "remove", serverName]
    ];
  }
  if (cliBin === "cursor" || cliBin === "windsurf" || cliBin === "antigravity") {
    return [
      ["mcp", "remove", serverName],
      ["mcp", "rm", serverName],
      ["mcp", "remove", serverName, "-s", "user"],
      ["mcp", "remove", serverName, "-s", "local"]
    ];
  }
  return [["mcp", "remove", serverName]];
}

function clientAddAttempts(cliBin, serverName, mcpCommand, mcpArgs = []) {
  const commandParts = [mcpCommand, ...(Array.isArray(mcpArgs) ? mcpArgs : [])];
  if (cliBin === "claude") {
    return [
      ["mcp", "add", "--scope", "user", serverName, "--", ...commandParts],
      ["mcp", "add", "--scope", "user", serverName, ...commandParts],
      ["mcp", "add", serverName, "--", ...commandParts],
      ["mcp", "add", serverName, ...commandParts]
    ];
  }
  if (cliBin === "cursor" || cliBin === "windsurf" || cliBin === "antigravity") {
    return [
      ["mcp", "add", serverName, "--", ...commandParts],
      ["mcp", "add", serverName, ...commandParts],
      ["mcp", "add", "--scope", "user", serverName, "--", ...commandParts],
      ["mcp", "add", "--scope", "user", serverName, ...commandParts],
      ["mcp", "add", "--scope", "local", serverName, "--", ...commandParts],
      ["mcp", "add", "--scope", "local", serverName, ...commandParts]
    ];
  }
  return [
    ["mcp", "add", serverName, "--", ...commandParts],
    ["mcp", "add", serverName, ...commandParts]
  ];
}

function removeRegistration(cliBin, serverName, options = {}) {
  const mode = options && options.mode ? String(options.mode) : "cli";
  if (cliBin === "cursor") {
    removeCursorRegistration(serverName);
    return;
  }
  if (cliBin === "claude" && mode === "config") {
    removeClaudeRegistration(serverName);
    return;
  }
  const attempts = clientRemoveAttempts(cliBin, serverName);
  for (const args of attempts) {
    runCLICommand(cliBin, args, { stdio: "ignore" });
  }
}

function isRegistered(cliBin, serverName, target = null, options = {}) {
  const mode = options && options.mode ? String(options.mode) : "cli";
  if (cliBin === "cursor") {
    const mcpCommand = target && target.mcpCommand ? target.mcpCommand : "";
    const mcpArgs = target && Array.isArray(target.mcpArgs) ? target.mcpArgs : [];
    return isCursorRegistered(serverName, mcpCommand, mcpArgs);
  }
  if (cliBin === "claude" && mode === "config") {
    const mcpCommand = target && target.mcpCommand ? target.mcpCommand : "";
    const mcpArgs = target && Array.isArray(target.mcpArgs) ? target.mcpArgs : [];
    return isClaudeRegistered(serverName, mcpCommand, mcpArgs);
  }
  const attempts = clientGetAttempts(cliBin, serverName);
  for (const args of attempts) {
    const run = runCLICommand(cliBin, args, { stdio: "ignore" });
    if (run && run.status === 0) return true;
  }
  return false;
}

function registrationAttempts(cliBin, serverName, mcpCommand, mcpArgs = []) {
  return clientAddAttempts(cliBin, serverName, mcpCommand, mcpArgs);
}

function tryRegister(cliBin, serverName, mcpCommand, mcpArgs = []) {
  const attempts = registrationAttempts(cliBin, serverName, mcpCommand, mcpArgs);
  let lastRun = null;
  let lastArgs = null;
  for (const args of attempts) {
    const run = runCLICommand(cliBin, args, { stdio: "pipe" });
    if (run && run.status === 0) {
      return { ok: true, args, run };
    }
    lastRun = run;
    lastArgs = args;
  }
  return { ok: false, args: lastArgs, run: lastRun };
}

function targetCommandLabel(target) {
  const command = String(target && target.mcpCommand ? target.mcpCommand : "");
  const args = Array.isArray(target && target.mcpArgs) ? target.mcpArgs : [];
  if (!args.length) return command;
  return [command, ...args].join(" ");
}

function detectClientAvailability(clients) {
  const candidateClients = Array.isArray(clients) && clients.length
    ? clients
    : Array.from(SUPPORTED_CLIENTS);
  return candidateClients.map((cliBin) => {
    const exists = clientHelpAttempts(cliBin).some((args) => commandExists(cliBin, args));
    if (exists) return { cliBin, exists: true, mode: "cli", detail: "" };
    if (cliBin !== "claude") return { cliBin, exists: false, mode: "cli", detail: "" };

    const explicitConfigPath = envText("CLAUDE_MCP_CONFIG_PATH");
    if (explicitConfigPath) {
      return { cliBin, exists: true, mode: "config", detail: `CLAUDE_MCP_CONFIG_PATH=${path.resolve(explicitConfigPath)}` };
    }

    const config = readClaudeMcpConfig();
    if (config.ok && config.exists) {
      return { cliBin, exists: true, mode: "config", detail: `config=${config.filePath}` };
    }

    for (const footprint of claudeInstallFootprints()) {
      if (fs.existsSync(footprint)) {
        return { cliBin, exists: true, mode: "config", detail: `footprint=${footprint}` };
      }
    }

    return { cliBin, exists: false, mode: "cli", detail: "" };
  });
}

function runSetupInternal(config, options = {}) {
  const ensureOnly = options.ensureOnly === true;
  const defaultTarget = resolveDefaultRegistrationTarget();
  const targets = Array.isArray(config.targets) && config.targets.length
    ? config.targets
    : [defaultTarget];
  const clientsExplicit = config && config.clientsExplicit === true;
  const availability = detectClientAvailability(config.clients);
  const activeClients = availability.filter((row) => row.exists);
  const clients = activeClients.map((row) => row.cliBin);
  const missingClients = availability.filter((row) => !row.exists).map((row) => row.cliBin);
  const results = [];
  const commandChecks = targets.map((target) => ({
    ...target,
    ok: commandExists(target.mcpCommand, registrationTargetHelpArgs(target))
  }));

  process.stdout.write(ensureOnly ? "Bootstrap start.\n" : "Setup start.\n");
  process.stdout.write(`Targets: ${targets.map((t) => `${t.serverName}=>${targetCommandLabel(t)}`).join(", ")}\n`);
  process.stdout.write(`Clients(requested): ${availability.map((row) => row.cliBin).join(",")}\n`);
  process.stdout.write(`Clients(detected): ${clients.length ? clients.join(",") : "none"}\n`);
  if (!clientsExplicit && missingClients.length) {
    process.stdout.write(`Clients(skipped): ${missingClients.join(",")} (not installed or not available in PATH)\n`);
  }

  if (!clients.length) {
    process.stdout.write(`No supported client CLI found. Supported: ${Array.from(SUPPORTED_CLIENTS).join(", ")}\n`);
    process.stdout.write("Registration skipped.\n");
    return 2;
  }

  for (const check of commandChecks) {
    if (check.ok) continue;
    results.push({
      cliBin: "*",
      serverName: check.serverName,
      ok: false,
      action: "mcp-command missing",
      detail: check.mcpCommand
    });
  }

  const activeTargets = commandChecks.filter((check) => check.ok);
  if (!activeTargets.length) {
    for (const row of results) {
      process.stdout.write(`${row.cliBin}/${row.serverName}: ${row.action}\n`);
      if (row.detail) process.stdout.write(`  detail: ${row.detail}\n`);
    }
    process.stdout.write("Setup finished with failures.\n");
    return 2;
  }

  for (const clientInfo of activeClients) {
    const cliBin = clientInfo.cliBin;
    const mode = clientInfo.mode || "cli";
    if (EDITOR_STYLE_CLIENTS.has(String(cliBin || "").toLowerCase()) && cliBin !== "cursor") {
      for (const target of activeTargets) {
        results.push({
          cliBin,
          serverName: target.serverName,
          ok: false,
          action: "manual configuration required",
          detail: `${cliBin} CLI mcp subcommands are unavailable in automation mode; configure MCP server in ${cliBin} client settings`
        });
      }
      continue;
    }

    for (const target of activeTargets) {
      const alreadyRegistered = isRegistered(cliBin, target.serverName, target, { mode });
      if (config.force || !ensureOnly || alreadyRegistered) {
        removeRegistration(cliBin, target.serverName, { mode });
      }

      if (cliBin === "cursor") {
        const registered = ensureCursorRegistered(target.serverName, target.mcpCommand, target.mcpArgs || [], config.force);
        if (registered.ok) {
          const action = ensureOnly
            ? (alreadyRegistered ? "updated" : "registered")
            : (alreadyRegistered ? "re-registered" : "registered");
          results.push({
            cliBin,
            serverName: target.serverName,
            ok: true,
            action: `${action} (cursor mcp.json)`,
            detail: registered.detail || ""
          });
        } else {
          results.push({
            cliBin,
            serverName: target.serverName,
            ok: false,
            action: registered.action || "registration failed",
            detail: registered.detail || "unknown"
          });
        }
        continue;
      }

      if (cliBin === "claude" && mode === "config") {
        const registered = ensureClaudeRegistered(target.serverName, target.mcpCommand, target.mcpArgs || [], config.force);
        if (registered.ok) {
          const action = ensureOnly
            ? (alreadyRegistered ? "updated" : "registered")
            : (alreadyRegistered ? "re-registered" : "registered");
          results.push({
            cliBin,
            serverName: target.serverName,
            ok: true,
            action: `${action} (claude config)`,
            detail: registered.detail || ""
          });
        } else {
          results.push({
            cliBin,
            serverName: target.serverName,
            ok: false,
            action: registered.action || "registration failed",
            detail: registered.detail || "unknown"
          });
        }
        continue;
      }

      const registered = tryRegister(cliBin, target.serverName, target.mcpCommand, target.mcpArgs || []);
      if (registered.ok) {
        const action = ensureOnly
          ? (alreadyRegistered ? "updated" : "registered")
          : (alreadyRegistered ? "re-registered" : "registered");
        results.push({ cliBin, serverName: target.serverName, ok: true, action, detail: "" });
        continue;
      }

      const stderr = String(registered.run && registered.run.stderr ? registered.run.stderr : "").trim();
      const stdout = String(registered.run && registered.run.stdout ? registered.run.stdout : "").trim();
      const detail = stderr || stdout || runStatusLabel(registered.run);
      results.push({ cliBin, serverName: target.serverName, ok: false, action: "registration failed", detail });
    }
  }

  for (const row of results) {
    process.stdout.write(`${row.cliBin}/${row.serverName}: ${row.action}\n`);
    if (row.detail && (!row.ok || /\b(cursor mcp\.json|claude config)\b/i.test(String(row.action || "")))) {
      process.stdout.write(`  detail: ${row.detail}\n`);
    }
  }

  const failed = results.filter((r) => !r.ok).length;
  process.stdout.write(failed ? "Setup finished with failures.\n" : "Setup finished successfully.\n");
  return failed ? 2 : 0;
}

function runDoctor(config) {
  const defaultTarget = resolveDefaultRegistrationTarget();
  const targets = Array.isArray(config.targets) && config.targets.length
    ? config.targets
    : [defaultTarget];
  const clientsExplicit = config && config.clientsExplicit === true;
  const availability = detectClientAvailability(config.clients);
  process.stdout.write("Doctor start.\n");
  process.stdout.write(`Targets: ${targets.map((t) => `${t.serverName}=>${targetCommandLabel(t)}`).join(", ")}\n`);
  process.stdout.write(`Clients(requested): ${availability.map((row) => row.cliBin).join(",")}\n`);
  let hasIssue = false;
  let foundClient = false;

  for (const target of targets) {
    const mcpCommandRun = runCLICommand(target.mcpCommand, registrationTargetHelpArgs(target), { stdio: "pipe" });
    if (mcpCommandRun && mcpCommandRun.status === 0) {
      process.stdout.write(`mcp-command: ok (${target.serverName}=>${targetCommandLabel(target)})\n`);
    } else {
      hasIssue = true;
      const detail = String(mcpCommandRun && (mcpCommandRun.stderr || mcpCommandRun.stdout) ? (mcpCommandRun.stderr || mcpCommandRun.stdout) : "").trim();
      process.stdout.write(`mcp-command: fail (${target.serverName}=>${targetCommandLabel(target)})\n`);
      if (detail) process.stdout.write(`  detail: ${detail}\n`);
    }
  }

  for (const row of availability) {
    const cliBin = row.cliBin;
    const mode = row.mode || "cli";
    if (!row.exists) {
      if (clientsExplicit) {
        hasIssue = true;
        process.stdout.write(`${cliBin}: not installed or not available in PATH\n`);
      } else {
        process.stdout.write(`${cliBin}: skipped (not installed or not available in PATH)\n`);
      }
      continue;
    }

    foundClient = true;
    if (EDITOR_STYLE_CLIENTS.has(String(cliBin || "").toLowerCase()) && cliBin !== "cursor") {
      hasIssue = true;
      process.stdout.write(`${cliBin}: manual MCP configuration required\n`);
      process.stdout.write(`  action: register mcp-aws-manager in ${cliBin} settings (CLI mcp subcommands unavailable)\n`);
      continue;
    }

    for (const target of targets) {
      const registered = isRegistered(cliBin, target.serverName, target, { mode });
      if (registered) {
        process.stdout.write(`${cliBin}: registered (${target.serverName}${mode === "config" ? ", config mode" : ""})\n`);
      } else {
        hasIssue = true;
        process.stdout.write(`${cliBin}: missing registration (${target.serverName}${mode === "config" ? ", config mode" : ""})\n`);
        const action = `mcp-aws-manager setup --clients ${cliBin}`;
        process.stdout.write(`  action: ${action}\n`);
      }
    }
  }

  if (!foundClient) {
    hasIssue = true;
    process.stdout.write("No requested clients detected. Install at least one supported client first.\n");
  }

  process.stdout.write(hasIssue ? "Doctor result: issues found.\n" : "Doctor result: healthy.\n");
  return hasIssue ? 2 : 0;
}

let awsModulesCache = null;
function loadAwsModules() {
  if (awsModulesCache) return awsModulesCache;
  try {
    const ec2 = require("@aws-sdk/client-ec2");
    const lambda = require("@aws-sdk/client-lambda");
    const elbv2 = require("@aws-sdk/client-elastic-load-balancing-v2");
    const autoScaling = require("@aws-sdk/client-auto-scaling");
    const rds = require("@aws-sdk/client-rds");
    const elasticache = require("@aws-sdk/client-elasticache");
    const route53 = require("@aws-sdk/client-route-53");
    const sts = require("@aws-sdk/client-sts");
    const ssm = require("@aws-sdk/client-ssm");
    const cloudformation = require("@aws-sdk/client-cloudformation");
    const codepipeline = require("@aws-sdk/client-codepipeline");
    const codebuild = require("@aws-sdk/client-codebuild");
    const codedeploy = require("@aws-sdk/client-codedeploy");
    const backup = require("@aws-sdk/client-backup");
    const securityhub = require("@aws-sdk/client-securityhub");
    const guardduty = require("@aws-sdk/client-guardduty");
    const costexplorer = require("@aws-sdk/client-cost-explorer");
    const ecs = require("@aws-sdk/client-ecs");
    const s3 = require("@aws-sdk/client-s3");
    const iam = require("@aws-sdk/client-iam");
    const kms = require("@aws-sdk/client-kms");
    const cloudwatch = require("@aws-sdk/client-cloudwatch");
    const cloudtrail = require("@aws-sdk/client-cloudtrail");
    const configservice = require("@aws-sdk/client-config-service");
    const secretsmanager = require("@aws-sdk/client-secrets-manager");
    const ecr = require("@aws-sdk/client-ecr");
    const dynamodb = require("@aws-sdk/client-dynamodb");
    const sns = require("@aws-sdk/client-sns");
    const eventbridge = require("@aws-sdk/client-eventbridge");
    const sqs = require("@aws-sdk/client-sqs");
    const acm = require("@aws-sdk/client-acm");
    const kinesis = require("@aws-sdk/client-kinesis");
    const kafka = require("@aws-sdk/client-kafka");
    const budgets = require("@aws-sdk/client-budgets");
    const efs = require("@aws-sdk/client-efs");
    const eks = require("@aws-sdk/client-eks");
    const apigateway = require("@aws-sdk/client-api-gateway");
    const apigatewayv2 = require("@aws-sdk/client-apigatewayv2");
    const cloudfront = require("@aws-sdk/client-cloudfront");
    const wafv2 = require("@aws-sdk/client-wafv2");
    const shield = require("@aws-sdk/client-shield");
    const sfn = require("@aws-sdk/client-sfn");
    const cloudwatchlogs = require("@aws-sdk/client-cloudwatch-logs");
    const xray = require("@aws-sdk/client-xray");
    const inspector2 = require("@aws-sdk/client-inspector2");
    const redshift = require("@aws-sdk/client-redshift");
    const opensearch = require("@aws-sdk/client-opensearch");
    const organizations = require("@aws-sdk/client-organizations");
    const controltower = require("@aws-sdk/client-controltower");
    const credentialProviders = require("@aws-sdk/credential-providers");
    awsModulesCache = {
      ec2,
      lambda,
      elbv2,
      autoScaling,
      rds,
      elasticache,
      route53,
      sts,
      ssm,
      cloudformation,
      codepipeline,
      codebuild,
      codedeploy,
      backup,
      securityhub,
      guardduty,
      costexplorer,
      ecs,
      s3,
      iam,
      kms,
      cloudwatch,
      cloudtrail,
      configservice,
      secretsmanager,
      ecr,
      dynamodb,
      sns,
      eventbridge,
      sqs,
      acm,
      kinesis,
      kafka,
      budgets,
      efs,
      eks,
      apigateway,
      apigatewayv2,
      cloudfront,
      wafv2,
      shield,
      sfn,
      cloudwatchlogs,
      xray,
      inspector2,
      redshift,
      opensearch,
      organizations,
      controltower,
      credentialProviders
    };
    return awsModulesCache;
  } catch {
    throw new Error("Missing AWS SDK dependencies. Run: npm install");
  }
}

function baseRegion() {
  return envText("AWS_REGION") || envText("AWS_DEFAULT_REGION") || "us-east-1";
}

function assumedProfileKey(sourceProfile, accountId, roleName) {
  const src = encodeURIComponent(String(sourceProfile || "default"));
  const acct = encodeURIComponent(String(accountId || ""));
  const role = encodeURIComponent(String(roleName || ""));
  return `${ASSUMED_PROFILE_PREFIX}${src}::${acct}::${role}`;
}

function registerAssumedRoleProvider(sourceProfile, accountId, roleName) {
  const key = assumedProfileKey(sourceProfile, accountId, roleName);
  if (!assumeRoleProviderCache.has(key)) {
    const { credentialProviders } = loadAwsModules();
    const roleArn = `arn:aws:iam::${accountId}:role/${roleName}`;
    const source = resolveAwsCredentialProvider(sourceProfile, baseRegion(), activeAwsAuthContext);
    const provider = credentialProviders.fromTemporaryCredentials({
      masterCredentials: source,
      clientConfig: { region: baseRegion() },
      params: {
        RoleArn: roleArn,
        RoleSessionName: defaultRoleSessionName("mcpaws")
      }
    });
    assumeRoleProviderCache.set(key, provider);
  }
  return key;
}

function resolveAwsCredentialProvider(profileName, region, authContext = activeAwsAuthContext) {
  const { credentialProviders } = loadAwsModules();
  const profileText = asText(profileName);
  if (profileText && profileText.startsWith(ASSUMED_PROFILE_PREFIX) && assumeRoleProviderCache.has(profileText)) {
    return assumeRoleProviderCache.get(profileText);
  }

  const context = authContext && typeof authContext === "object"
    ? authContext
    : buildAuthContext({});
  if (context.mode === "web-identity" && !context.hasWebIdentity) {
    throw new Error("auth-mode web-identity requires web identity role arn and token file.");
  }

  if (shouldUseWebIdentity(profileText, context)) {
    return credentialProviders.fromTokenFile({
      roleArn: context.webIdentityRoleArn,
      webIdentityTokenFile: context.webIdentityTokenFile,
      roleSessionName: context.webIdentitySessionName || defaultRoleSessionName("mcpaws-web")
    });
  }

  if (profileText) {
    return credentialProviders.fromIni({ profile: profileText });
  }

  return undefined;
}

function awsClientConfig(profileName, region) {
  const config = { region };
  const provider = resolveAwsCredentialProvider(profileName, region, activeAwsAuthContext);
  if (provider) {
    config.credentials = provider;
  }
  return config;
}

function requestedProfiles(config) {
  if (config.profiles && config.profiles.length) return config.profiles.slice();
  const authContext = config && config.authContext ? config.authContext : buildAuthContext(config);
  if (authContext.mode === "web-identity" || (authContext.mode !== "profile" && authContext.hasWebIdentity)) {
    return [null];
  }
  const local = listLocalAwsProfiles();
  return local.length ? local : [null];
}

function runAwsCli(args, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn("aws", args, {
      cwd: process.cwd(),
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    let done = false;

    if (child.stdout) {
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk) => { stdout += chunk; });
    }
    if (child.stderr) {
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk) => { stderr += chunk; });
    }

    const timer = setTimeout(() => {
      if (done) return;
      done = true;
      try { child.kill("SIGTERM"); } catch {}
      resolve({ ok: false, code: null, stdout, stderr: stderr || "aws cli timed out" });
    }, timeoutMs);

    child.on("error", (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ ok: false, code: null, stdout, stderr: err && err.message ? err.message : String(err) });
    });

    child.on("close", (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ ok: code === 0, code, stdout, stderr });
    });
  });
}

function likelySsoError(error) {
  const text = `${error && error.name ? error.name : ""} ${error && error.message ? error.message : ""}`.toLowerCase();
  const keys = [
    "unauthorizedssotokenerror",
    "ssotoken",
    "token has expired",
    "could not load credentials",
    "credentialsprovidererror",
    "expiredtoken"
  ];
  return keys.some((k) => text.includes(k));
}

function normalizeRequiredAction(action) {
  const defaults = REQUIRED_ACTION_DEFAULTS[String(action && action.code ? action.code : "").trim()] || {};
  const severity = String(action && action.severity ? action.severity : (defaults.severity || "medium")).trim().toLowerCase() || "medium";
  const owner = String(action && action.owner ? action.owner : (defaults.owner || "operator")).trim() || "operator";
  const autoFixable = action && action.autoFixable != null
    ? Boolean(action.autoFixable)
    : Boolean(defaults.autoFixable);
  return {
    ...action,
    severity,
    owner,
    autoFixable
  };
}

function pushRequiredAction(requiredActions, action) {
  const normalized = normalizeRequiredAction(action || {});
  const key = `${normalized.code}:${normalized.message}`;
  if (!pushRequiredAction._seen) pushRequiredAction._seen = new Set();
  if (pushRequiredAction._seen.has(key)) return;
  pushRequiredAction._seen.add(key);
  requiredActions.push(normalized);
}

async function ensureCallerIdentity(profileName, profileLabel, config, warnings, requiredActions) {
  const { sts } = loadAwsModules();
  const client = new sts.STSClient(awsClientConfig(profileName, baseRegion()));
  try {
    const identity = await client.send(new sts.GetCallerIdentityCommand({}));
    return { ok: true, accountId: identity.Account || "unknown" };
  } catch (error) {
    const firstError = `${error.name || "Error"}: ${error.message || String(error)}`;
    const profileText = profileName == null ? "" : String(profileName);
    const isAssumedProfile = profileText.startsWith(ASSUMED_PROFILE_PREFIX);
    if (profileName && !isAssumedProfile && config.autoSsoLogin && likelySsoError(error)) {
      warnings.push(`[${profileLabel}] Credentials expired or missing. Trying aws sso login.`);
      const login = await runAwsCli(["sso", "login", "--profile", profileName], 180000);
      if (login.ok) {
        try {
          const identity = await client.send(new sts.GetCallerIdentityCommand({}));
          warnings.push(`[${profileLabel}] aws sso login succeeded.`);
          return { ok: true, accountId: identity.Account || "unknown" };
        } catch (retryErr) {
          pushRequiredAction(requiredActions, {
            code: "SSO_REAUTH_REQUIRED",
            message: `Profile '${profileLabel}' still cannot authenticate after auto login.`,
            hint: `Run 'aws sso login --profile ${profileName}'. If SSO/access key cannot be used, switch to manual fallback with --manual-server-list <path>. Error: ${retryErr.message || String(retryErr)}`
          });
          return { ok: false, accountId: null };
        }
      }

      pushRequiredAction(requiredActions, {
        code: "SSO_LOGIN_NEEDED",
        message: `Profile '${profileLabel}' requires interactive SSO login.`,
        hint: `Run 'aws sso login --profile ${profileName}'. If SSO/access key cannot be used, use manual fallback with --manual-server-list <path>. CLI: ${(login.stderr || "").trim() || "failed"}`
      });
      return { ok: false, accountId: null };
    }

    pushRequiredAction(requiredActions, {
      code: "AWS_CREDENTIALS_REQUIRED",
      message: `Profile '${profileLabel}' authentication failed.`,
      hint: `Configure SSO/access key, or use manual fallback with --manual-server-list <path>. Error: ${firstError}`
    });
    return { ok: false, accountId: null };
  } finally {
    client.destroy();
  }
}

async function discoverRegionsForProfile(profileName, profileLabel, warnings) {
  const { ec2 } = loadAwsModules();
  const client = new ec2.EC2Client(awsClientConfig(profileName, baseRegion()));
  try {
    const response = await client.send(new ec2.DescribeRegionsCommand({ AllRegions: false }));
    const names = (response.Regions || []).map((r) => r.RegionName).filter(Boolean);
    return names.length ? Array.from(new Set(names)).sort() : [baseRegion()];
  } catch (error) {
    warnings.push(`[${profileLabel}] DescribeRegions failed, fallback region ${baseRegion()}: ${error.message || String(error)}`);
    return [baseRegion()];
  } finally {
    client.destroy();
  }
}

function applyProfileShard(profiles, shard) {
  if (!shard || !Array.isArray(profiles) || !profiles.length) return profiles;
  return profiles.filter((profileName) => {
    const key = profileName == null ? "default" : String(profileName);
    return hashToShardIndex(key, shard.total) === shard.index;
  });
}

function applyRegionShard(regions, profileLabel, shard) {
  if (!shard || !Array.isArray(regions) || !regions.length) return regions;
  return regions.filter((region) => hashToShardIndex(`${profileLabel}|${region}`, shard.total) === shard.index);
}

async function listOrganizationsAccounts(profileName, profileLabel, maxAccounts, warnings, requiredActions) {
  const { organizations } = loadAwsModules();
  const client = new organizations.OrganizationsClient(awsClientConfig(profileName, "us-east-1"));
  const accounts = [];
  const scopeLabel = `${profileLabel}/global`;
  try {
    let nextToken = undefined;
    do {
      const response = await client.send(
        new organizations.ListAccountsCommand({ NextToken: nextToken, MaxResults: 20 })
      );
      for (const account of response.Accounts || []) {
        if (!account || !account.Id) continue;
        if (String(account.Status || "").toUpperCase() !== "ACTIVE") continue;
        accounts.push({
          id: String(account.Id),
          name: account.Name ? String(account.Name) : null
        });
        if (accounts.length >= maxAccounts) break;
      }
      nextToken = response.NextToken;
    } while (nextToken && accounts.length < maxAccounts);
  } catch (error) {
    const detail = errorDetail(error);
    warnings.push(`[${scopeLabel}] Organizations account list failed: ${detail}`);
    if (isAccessDeniedError(detail)) {
      pushRequiredAction(requiredActions, {
        code: "ORG_LIST_ACCOUNTS_PERMISSION_REQUIRED",
        message: `Missing Organizations list permission for ${scopeLabel}.`,
        hint: "Need organizations:ListAccounts."
      });
    }
    return [];
  } finally {
    client.destroy();
  }
  return accounts;
}

async function buildDiscoveryPlan(config, warnings, requiredActions) {
  const needsRegionalPlan = Boolean(
    config.includeEc2
    || config.includeLambda
    || config.includeAlb
    || config.includeAsg
    || config.includeRds
    || config.includeElastiCache
    || config.includeVpc
    || config.includeEcs
    || config.includeKms
    || config.includeCloudwatch
    || config.includeCloudtrail
    || config.includeConfig
    || config.includeSecrets
    || config.includeParameterStore
    || config.includeEcr
    || config.includeDynamodb
    || config.includeSns
    || config.includeEventbridge
    || config.includeSqs
    || config.includeEbs
    || config.includeEfs
    || config.includeEks
    || config.includeApiGateway
    || config.includeApiGatewayV2
    || config.includeWaf
    || config.includeStepFunctions
    || config.includeCloudwatchLogs
    || config.includeXray
    || config.includeInspector2
    || config.includeRedshift
    || config.includeOpensearch
    || config.runtimeSnapshot
    || config.autoRemediateSsm
  );
  const rawProfiles = requestedProfiles(config);
  const selectedProfiles = applyProfileShard(rawProfiles, config.profileShard);
  const plans = [];
  for (const profileName of selectedProfiles) {
    const profileLabel = profileName || "default";
    const auth = await ensureCallerIdentity(profileName, profileLabel, config, warnings, requiredActions);
    if (!auth.ok) continue;

    const baseRegions = config.regions && config.regions.length
      ? config.regions.slice()
      : (needsRegionalPlan ? await discoverRegionsForProfile(profileName, profileLabel, warnings) : [baseRegion()]);
    const regions = applyRegionShard(baseRegions, profileLabel, config.regionShard);

    if (!regions.length) {
      warnings.push(`[${profileLabel}] No regions resolved, profile skipped.`);
      continue;
    }

    plans.push({ profileName, profileLabel, accountId: auth.accountId, regions });

    const orgFanoutEnabled = Boolean(
      config.orgRoleName
      && (config.orgIncludeAllAccounts || (Array.isArray(config.orgAccountIds) && config.orgAccountIds.length))
    );
    if (!orgFanoutEnabled) continue;

    const orgAccounts = await listOrganizationsAccounts(
      profileName,
      profileLabel,
      config.orgMaxAccounts || 50,
      warnings,
      requiredActions
    );
    const allowSet = new Set((config.orgAccountIds || []).map((id) => String(id).trim()).filter(Boolean));
    const selectedAccounts = orgAccounts.filter((account) => {
      if (!allowSet.size) return true;
      return allowSet.has(account.id);
    });

    for (const account of selectedAccounts) {
      if (String(account.id) === String(auth.accountId)) continue;
      const assumedProfile = registerAssumedRoleProvider(profileName, account.id, config.orgRoleName);
      const assumedLabel = `${profileLabel}->${account.id}`;
      const childAuth = await ensureCallerIdentity(assumedProfile, assumedLabel, config, warnings, requiredActions);
      if (!childAuth.ok) {
        pushRequiredAction(requiredActions, {
          code: "ORG_ASSUME_ROLE_FAILED",
          message: `Failed AssumeRole fan-out to account ${account.id}.`,
          hint: `Verify role '${config.orgRoleName}' trust/policy and sts:AssumeRole permission.`
        });
        continue;
      }
      let childRegions = [];
      try {
        childRegions = config.regions && config.regions.length
          ? config.regions.slice()
          : (needsRegionalPlan ? await discoverRegionsForProfile(assumedProfile, assumedLabel, warnings) : [baseRegion()]);
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${assumedLabel}] AssumeRole fan-out skipped: ${detail}`);
        pushRequiredAction(requiredActions, {
          code: "ORG_ASSUME_ROLE_FAILED",
          message: `Failed AssumeRole fan-out to account ${account.id}.`,
          hint: `Verify role '${config.orgRoleName}' trust/policy and sts:AssumeRole permission. ${detail}`
        });
        continue;
      }
      childRegions = applyRegionShard(childRegions, assumedLabel, config.regionShard);
      if (!childRegions.length) continue;
      plans.push({
        profileName: assumedProfile,
        profileLabel: assumedLabel,
        accountId: childAuth.accountId || account.id,
        regions: childRegions,
        sourceProfile: profileLabel
      });
    }
  }
  return plans;
}

function buildOperationPlan(config) {
  const analysisOps = [];
  if (config.includeIac) analysisOps.push("analysis.iac");
  if (config.includeCicd) analysisOps.push("analysis.cicd");
  if (config.includeBackupDr) analysisOps.push("analysis.backupDr");
  if (config.includeSecurity) analysisOps.push("analysis.security");
  if (config.includeFinops) analysisOps.push("analysis.finops");
  if (config.includeApplication) analysisOps.push("analysis.application");
  if (config.includeIncident) analysisOps.push("analysis.incident");

  if (config.manualServerListPath) {
    const inventoryOps = ["inventory.manualServerList"];
    const runtimeOps = [];
    if (config.runtimeSnapshot) {
      runtimeOps.push(config.sshProxyJump || config.sshBastionHost
        ? "runtime.snapshot.sshProxyJump"
        : "runtime.snapshot.sshPem");
    }
    return { inventoryOps, runtimeOps, analysisOps };
  }

  const inventoryOps = [];
  if (config.includeEc2) {
    inventoryOps.push("inventory.ec2");
    inventoryOps.push("inventory.ssmStatus");
  }
  if (config.includeLambda) {
    inventoryOps.push("inventory.lambda");
  }
  if (config.includeAlb) {
    inventoryOps.push("inventory.alb");
    inventoryOps.push("inventory.targetGroup");
  }
  if (config.includeAsg) {
    inventoryOps.push("inventory.asg");
  }
  if (config.includeRds) {
    inventoryOps.push("inventory.rds");
  }
  if (config.includeElastiCache) {
    inventoryOps.push("inventory.elasticache");
  }
  if (config.includeRoute53) {
    inventoryOps.push("inventory.route53");
  }
  if (config.includeVpc) {
    inventoryOps.push("inventory.vpc");
    inventoryOps.push("inventory.subnet");
    inventoryOps.push("inventory.securityGroup");
  }
  if (config.includeEcs) {
    inventoryOps.push("inventory.ecsCluster");
    inventoryOps.push("inventory.ecsService");
  }
  if (config.includeS3) {
    inventoryOps.push("inventory.s3Bucket");
  }
  if (config.includeIam) {
    inventoryOps.push("inventory.iamRole");
  }
  if (config.includeKms) {
    inventoryOps.push("inventory.kmsKey");
  }
  if (config.includeCloudwatch) {
    inventoryOps.push("inventory.cloudwatchAlarm");
  }
  if (config.includeCloudtrail) {
    inventoryOps.push("inventory.cloudtrail");
  }
  if (config.includeConfig) {
    inventoryOps.push("inventory.configRecorder");
  }
  if (config.includeSecrets) {
    inventoryOps.push("inventory.secret");
  }
  if (config.includeParameterStore) {
    inventoryOps.push("inventory.ssmParameter");
  }
  if (config.includeEcr) {
    inventoryOps.push("inventory.ecrRepository");
  }
  if (config.includeDynamodb) {
    inventoryOps.push("inventory.dynamodbTable");
  }
  if (config.includeSns) {
    inventoryOps.push("inventory.snsTopic");
  }
  if (config.includeEventbridge) {
    inventoryOps.push("inventory.eventbridgeBus");
  }
  if (config.includeSqs) {
    inventoryOps.push("inventory.sqsQueue");
  }
  if (config.includeAcm) {
    inventoryOps.push("inventory.acmCertificate");
  }
  if (config.includeKinesis) {
    inventoryOps.push("inventory.kinesisStream");
  }
  if (config.includeMsk) {
    inventoryOps.push("inventory.mskCluster");
  }
  if (config.includeBudgets) {
    inventoryOps.push("inventory.budget");
  }
  if (config.includeCostAnomaly) {
    inventoryOps.push("inventory.costAnomaly");
  }
  if (config.includeEbs) {
    inventoryOps.push("inventory.ebsVolume");
  }
  if (config.includeEfs) {
    inventoryOps.push("inventory.efsFileSystem");
  }
  if (config.includeEks) {
    inventoryOps.push("inventory.eksCluster");
  }
  if (config.includeApiGateway) {
    inventoryOps.push("inventory.apigatewayRestApi");
  }
  if (config.includeApiGatewayV2) {
    inventoryOps.push("inventory.apigatewayv2Api");
  }
  if (config.includeCloudfront) {
    inventoryOps.push("inventory.cloudfrontDistribution");
  }
  if (config.includeWaf) {
    inventoryOps.push("inventory.wafWebAcl");
  }
  if (config.includeShield) {
    inventoryOps.push("inventory.shieldProtection");
  }
  if (config.includeStepFunctions) {
    inventoryOps.push("inventory.stepfunctionsStateMachine");
  }
  if (config.includeCloudwatchLogs) {
    inventoryOps.push("inventory.cloudwatchLogGroup");
  }
  if (config.includeXray) {
    inventoryOps.push("inventory.xrayGroup");
  }
  if (config.includeInspector2) {
    inventoryOps.push("inventory.inspector2Finding");
  }
  if (config.includeRedshift) {
    inventoryOps.push("inventory.redshiftCluster");
  }
  if (config.includeOpensearch) {
    inventoryOps.push("inventory.opensearchDomain");
  }
  if (config.includeOrganizations) {
    inventoryOps.push("inventory.organizationsAccount");
  }
  if (config.includeControlTower) {
    inventoryOps.push("inventory.controlTowerLandingZone");
  }

  const runtimeOps = [];
  if (config.autoRemediateSsm) {
    runtimeOps.push("remediation.attachSsmRole");
  }
  if (config.runtimeSnapshot) {
    runtimeOps.push("runtime.snapshot");
  }

  return { inventoryOps, runtimeOps, analysisOps };
}

function hasAdvancedDiscoverHints(config) {
  return Boolean(
    (Array.isArray(config.instanceIds) && config.instanceIds.length)
    || config.autoRemediateSsm
    || config.runtimeSnapshot
    || config.publicOnly
    || config.managedOnly
    || (Array.isArray(config.includeFields) && config.includeFields.length)
    || (Array.isArray(config.excludeFields) && config.excludeFields.length)
    || (Array.isArray(config.sections) && config.sections.length)
    || config.outputProfile
    || config.manualServerListPath
    || (Array.isArray(config.pemPaths) && config.pemPaths.length)
    || config.incidentWebhookUrl
    || config.orgRoleName
    || (Array.isArray(config.orgAccountIds) && config.orgAccountIds.length > 0)
    || config.orgIncludeAllAccounts
    || config.profileShard
    || config.regionShard
    || config.includeVpc
    || config.includeEcs
    || config.includeS3
    || config.includeIam
    || config.includeKms
    || config.includeCloudwatch
    || config.includeCloudtrail
    || config.includeConfig
    || config.includeSecrets
    || config.includeParameterStore
    || config.includeEcr
    || config.includeDynamodb
    || config.includeSns
    || config.includeEventbridge
    || config.includeSqs
    || config.includeBudgets
    || config.includeCostAnomaly
    || config.includeEbs
    || config.includeEfs
    || config.includeEks
    || config.includeApiGateway
    || config.includeApiGatewayV2
    || config.includeCloudfront
    || config.includeWaf
    || config.includeShield
    || config.includeStepFunctions
    || config.includeCloudwatchLogs
    || config.includeXray
    || config.includeInspector2
    || config.includeRedshift
    || config.includeOpensearch
    || config.includeOrganizations
    || config.includeControlTower
  );
}

function determineWorkflowMode(config, operationPlan) {
  const requested = String(config.mode || "auto").trim().toLowerCase();
  if (requested !== "auto") {
    return { mode: requested, source: "requested" };
  }

  const runtimeOps = Array.isArray(operationPlan && operationPlan.runtimeOps) ? operationPlan.runtimeOps : [];
  const analysisOps = Array.isArray(operationPlan && operationPlan.analysisOps) ? operationPlan.analysisOps : [];
  if (runtimeOps.some((op) => String(op).startsWith("remediation."))) {
    return { mode: "change", source: "auto-remediation" };
  }
  if (analysisOps.includes("analysis.incident")) {
    return { mode: "incident", source: "incident-analysis" };
  }
  return { mode: "observe", source: "default" };
}

function resolveToolSurfaceRouting(config, operationPlan) {
  const modeInfo = determineWorkflowMode(config, operationPlan);
  const reasons = [`mode=${modeInfo.mode}(${modeInfo.source})`];

  let selectedSurface = "readonly";
  if (config.autoRemediateSsm) {
    selectedSurface = "mutate";
    reasons.push("autoRemediateSsm=on");
  } else if (modeInfo.mode === "change" && !config.manualServerListPath) {
    selectedSurface = "mutate";
    reasons.push("change-mode");
  } else {
    reasons.push("readonly-safe-default");
  }

  let selectedSchemaTier = "advanced";
  if (config.schemaTier && config.schemaTier !== "auto") {
    selectedSchemaTier = config.schemaTier;
    reasons.push(`schemaTier=requested:${selectedSchemaTier}`);
  } else if (!hasAdvancedDiscoverHints(config) && modeInfo.mode === "observe") {
    selectedSchemaTier = "basic";
    reasons.push("schemaTier=auto:basic");
  } else {
    reasons.push("schemaTier=auto:advanced");
  }

  return { modeInfo, selectedSurface, selectedSchemaTier, reasons };
}

function errorDetail(error) {
  return `${error && error.name ? error.name : "Error"}: ${error && error.message ? error.message : String(error)}`;
}

function isAccessDeniedError(detail) {
  const text = String(detail || "").toLowerCase();
  return text.includes("accessdenied") || text.includes("not authorized") || text.includes("unauthorized");
}

function isRetryableAwsError(error) {
  const text = errorDetail(error).toLowerCase();
  return (
    text.includes("throttl")
    || text.includes("requestlimitexceeded")
    || text.includes("toomanyrequests")
    || text.includes("service unavailable")
    || text.includes("timeout")
    || text.includes("temporarily unavailable")
    || text.includes("rate exceeded")
  );
}

async function sendAwsWithRetry(client, command, opts = {}) {
  const maxAttempts = Math.max(1, Math.round(Number(opts.maxAttempts || 3)));
  const baseDelayMs = Math.max(50, Math.round(Number(opts.baseDelayMs || 200)));
  let lastError = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await client.send(command);
    } catch (error) {
      lastError = error;
      if (attempt >= maxAttempts || !isRetryableAwsError(error)) {
        throw error;
      }
      const jitter = Math.floor(Math.random() * baseDelayMs);
      const delay = baseDelayMs * (2 ** (attempt - 1)) + jitter;
      await sleep(delay);
    }
  }
  throw lastError || new Error("AWS request retry failed");
}

function round2(value) {
  const num = Number(value);
  if (!Number.isFinite(num)) return 0;
  return Math.round(num * 100) / 100;
}

function toCurrencyNumber(value) {
  const num = Number(value);
  return Number.isFinite(num) ? num : 0;
}

function uniqueProfiles(plans) {
  const seen = new Set();
  const out = [];
  for (const plan of plans || []) {
    const key = `${plan.profileLabel}::${plan.accountId}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(plan);
  }
  return out;
}

function uniqueStatefulResourceCount(records) {
  const keys = new Set();
  for (const record of records || []) {
    const type = String(record && record.resourceType ? record.resourceType : "");
    if (!["ec2", "rds", "elasticache", "s3_bucket"].includes(type)) continue;
    const key = [
      record.profile || "",
      record.accountId || "",
      record.region || "",
      record.resourceType || "",
      record.resourceId || record.instanceId || ""
    ].join("|");
    keys.add(key);
  }
  return keys.size;
}

function parseAwsDate(raw) {
  if (!raw) return null;
  const d = new Date(raw);
  return Number.isFinite(d.getTime()) ? d.toISOString() : null;
}

function dateDaysAgo(days) {
  const d = new Date();
  d.setUTCDate(d.getUTCDate() - Math.max(0, Math.round(days)));
  return d.toISOString().slice(0, 10);
}

function domainResult(name, status, extra = {}) {
  return { domain: name, status, ...extra };
}

function parseSnapshotKeyValueMap(outputText) {
  const map = {};
  const lines = String(outputText || "").split(/\r?\n/);
  for (const line of lines) {
    const m = /^\s*([A-Z0-9_]+)=(.*)$/.exec(String(line || "").trim());
    if (!m) continue;
    map[m[1]] = String(m[2] || "").trim();
  }
  return map;
}

function parseNumberFromText(value) {
  const m = /(-?\d+(?:\.\d+)?)/.exec(String(value == null ? "" : value));
  if (!m) return null;
  const num = Number(m[1]);
  return Number.isFinite(num) ? num : null;
}

function parsePercentFromText(value) {
  const m = /(\d{1,3})\s*%/.exec(String(value == null ? "" : value));
  if (!m) return null;
  const num = Number(m[1]);
  if (!Number.isFinite(num)) return null;
  return Math.max(0, Math.min(100, num));
}

function parseDiskMaxPercent(rawDisk) {
  const text = String(rawDisk || "");
  let maxPct = null;
  const matches = text.matchAll(/(\d{1,3})\s*%/g);
  for (const match of matches) {
    const pct = Number(match[1]);
    if (!Number.isFinite(pct)) continue;
    maxPct = maxPct == null ? pct : Math.max(maxPct, pct);
  }
  return maxPct == null ? null : Math.max(0, Math.min(100, maxPct));
}

function parseMemoryUsage(rawMem) {
  const text = String(rawMem || "").trim();
  const usageMatch = /(\d+)\s*\/\s*(\d+)\s*MB/i.exec(text);
  if (usageMatch) {
    const usedMb = Number(usageMatch[1]);
    const totalMb = Number(usageMatch[2]);
    const usagePct = totalMb > 0 ? round2((usedMb / totalMb) * 100) : null;
    return {
      usedMb: Number.isFinite(usedMb) ? usedMb : null,
      totalMb: Number.isFinite(totalMb) ? totalMb : null,
      usagePct: Number.isFinite(usagePct) ? usagePct : null
    };
  }
  const totalOnly = parseNumberFromText(text);
  return {
    usedMb: null,
    totalMb: totalOnly,
    usagePct: null
  };
}

function parseDelimitedList(raw, delimiters = /[;,]/) {
  return String(raw || "")
    .split(delimiters)
    .map((item) => String(item || "").trim())
    .filter(Boolean);
}

function parseTopProcessNames(rawTopProc) {
  const names = [];
  for (const row of parseDelimitedList(rawTopProc, /;/)) {
    const text = String(row || "").trim();
    if (!text) continue;
    if (/^pid\b/i.test(text)) continue;
    let name = null;
    const winLike = /^\d+\s*:\s*([a-zA-Z0-9._-]+)/.exec(text);
    if (winLike) {
      name = winLike[1];
    } else {
      const cols = text.split(/\s+/);
      if (cols.length >= 2 && /^\d+$/.test(cols[0])) {
        name = cols[1];
      } else if (cols.length >= 1) {
        name = cols[0];
      }
    }
    const normalized = String(name || "").trim().toLowerCase();
    if (!normalized) continue;
    if (!names.includes(normalized)) names.push(normalized);
  }
  return names;
}

function parseListenPorts(rawPorts) {
  const ports = new Set();
  for (const token of parseDelimitedList(rawPorts, /[;,]/)) {
    const m = /:(\d{1,5})\b/.exec(token);
    if (!m) continue;
    const port = Number(m[1]);
    if (!Number.isFinite(port) || port < 1 || port > 65535) continue;
    ports.add(port);
  }
  return Array.from(ports).sort((a, b) => a - b);
}

function inferApplicationRoles(processNames, listenPorts, dockerNames) {
  const roles = new Set();
  const names = Array.isArray(processNames) ? processNames : [];
  const ports = Array.isArray(listenPorts) ? listenPorts : [];
  const containers = Array.isArray(dockerNames) ? dockerNames : [];
  const hasName = (keywords) => names.some((name) => keywords.some((kw) => name.includes(kw)));
  const hasPort = (portList) => ports.some((port) => portList.includes(port));

  if (hasName(["nginx", "apache", "httpd", "caddy", "traefik", "haproxy", "envoy"]) || hasPort([80, 443, 8080, 8443])) {
    roles.add("web");
  }
  if (hasName(["node", "java", "python", "dotnet", "gunicorn", "uvicorn", "pm2", "tomcat", "php-fpm", "puma"])) {
    roles.add("app");
  }
  if (hasName(["mysqld", "mariadbd", "postgres", "redis-server", "mongod", "memcached", "rabbitmq"])) {
    roles.add("data");
  }
  if (containers.length > 0 || hasName(["dockerd", "containerd", "kubelet"])) {
    roles.add("container");
  }
  if (!roles.size) roles.add("unknown");
  return Array.from(roles);
}

function classifyServiceStatus(rawValue, healthyValues, transitionalValues) {
  if (rawValue == null) return "unknown";
  const value = String(rawValue).trim().toLowerCase();
  if (!value) return "unknown";
  if (healthyValues.has(value)) return "healthy";
  if (transitionalValues && transitionalValues.has(value)) return "transitional";
  return "degraded";
}

function incrementHealthBucket(entry, bucket) {
  if (!entry || !bucket) return;
  if (!Object.prototype.hasOwnProperty.call(entry, bucket)) return;
  entry[bucket] += 1;
}

function analyzeApplicationLayer(config, records, runtimeStats, warnings) {
  if (!config.includeApplication) {
    return domainResult("application", "disabled");
  }

  const list = Array.isArray(records) ? records : [];
  if (!list.length) {
    return domainResult("application", "no-data", {
      ec2Hosts: 0,
      runtimeSnapshotsAttempted: 0,
      runtimeSnapshotsSuccess: 0,
      runtimeCoveragePct: null,
      degradedHosts: 0,
      ecsServicesDegraded: 0,
      managedServicesDegraded: 0,
      lambdaNonActive: 0,
      findings: []
    });
  }

  const ec2Records = list.filter((record) => record && record.resourceType === "ec2");
  const lambdaRecords = list.filter((record) => record && record.resourceType === "lambda");
  const ecsServiceRecords = list.filter((record) => record && record.resourceType === "ecs_service");
  const albRecords = list.filter((record) => record && record.resourceType === "alb");
  const rdsRecords = list.filter((record) => record && record.resourceType === "rds");
  const elasticacheRecords = list.filter((record) => record && record.resourceType === "elasticache");
  const eksRecords = list.filter((record) => record && record.resourceType === "eks_cluster");
  const dynamodbRecords = list.filter((record) => record && record.resourceType === "dynamodb_table");
  const kinesisRecords = list.filter((record) => record && record.resourceType === "kinesis_stream");
  const mskRecords = list.filter((record) => record && record.resourceType === "msk_cluster");
  const redshiftRecords = list.filter((record) => record && record.resourceType === "redshift_cluster");
  const opensearchRecords = list.filter((record) => record && record.resourceType === "opensearch_domain");
  const apiGatewayRecords = list.filter((record) => record && (record.resourceType === "apigateway_rest_api" || record.resourceType === "apigatewayv2_api"));
  const cloudfrontRecords = list.filter((record) => record && record.resourceType === "cloudfront_distribution");

  let runtimeSnapshotsAttempted = 0;
  let runtimeSnapshotsSuccess = 0;
  let degradedHosts = 0;
  let hostsWithSystemdFailed = 0;
  const roleCounts = { web: 0, app: 0, data: 0, container: 0, unknown: 0 };
  const openPortHistogram = new Map();
  const lambdaHealth = { total: lambdaRecords.length, healthy: 0, transitional: 0, degraded: 0, unknown: 0 };
  const managedServiceHealth = {};
  const findings = [];
  const degradedHostSet = new Set();

  const pushFinding = (entry) => {
    if (findings.length >= APP_ANALYSIS_MAX_FINDINGS) return;
    findings.push(entry);
  };
  const resourceScope = (record) => `${record && record.profile ? record.profile : "unknown"}/${record && record.region ? record.region : "unknown"}/${record && (record.name || record.resourceId || record.instanceId) ? (record.name || record.resourceId || record.instanceId) : "unknown-resource"}`;
  const initHealth = (total, extras) => ({ total, healthy: 0, transitional: 0, degraded: 0, unknown: 0, ...(extras || {}) });

  for (const record of ec2Records) {
    const snapshot = record && record.runtimeSnapshot ? record.runtimeSnapshot : null;
    if (!snapshot) continue;
    runtimeSnapshotsAttempted += 1;
    if (String(snapshot.status || "") !== "Success") continue;
    runtimeSnapshotsSuccess += 1;

    const kv = parseSnapshotKeyValueMap(snapshot.output);
    const processNames = parseTopProcessNames(kv.TOP_PROC);
    const dockerNames = parseDelimitedList(kv.DOCKER, /,/);
    const listenPorts = parseListenPorts(kv.LISTEN_PORTS);
    const roles = inferApplicationRoles(processNames, listenPorts, dockerNames);
    const diskMaxPct = parseDiskMaxPercent(kv.DISK);
    const mem = parseMemoryUsage(kv.MEM);
    const systemdFailed = parseNumberFromText(kv.SYSTEMD_FAILED);
    const hostId = record.instanceId || record.resourceId || "unknown-host";
    const hostScope = `${record.profile || "unknown"}/${record.region || "unknown"}/${hostId}`;

    for (const role of roles) {
      if (Object.prototype.hasOwnProperty.call(roleCounts, role)) {
        roleCounts[role] += 1;
      }
    }
    for (const port of listenPorts) {
      openPortHistogram.set(port, (openPortHistogram.get(port) || 0) + 1);
    }

    let degraded = false;
    if (diskMaxPct != null && diskMaxPct >= APP_ANALYSIS_DISK_HIGH_PCT) {
      degraded = true;
      pushFinding({
        scope: hostScope,
        severity: "high",
        kind: "disk-usage",
        value: `${diskMaxPct}%`,
        message: `Disk usage is high (${diskMaxPct}%).`
      });
    }
    if (mem && mem.usagePct != null && mem.usagePct >= APP_ANALYSIS_MEM_HIGH_PCT) {
      degraded = true;
      pushFinding({
        scope: hostScope,
        severity: "medium",
        kind: "memory-usage",
        value: `${mem.usagePct}%`,
        message: `Memory usage is high (${mem.usagePct}%).`
      });
    }
    if (systemdFailed != null && systemdFailed > 0) {
      degraded = true;
      hostsWithSystemdFailed += 1;
      pushFinding({
        scope: hostScope,
        severity: "medium",
        kind: "systemd-failed-services",
        value: String(systemdFailed),
        message: `Failed systemd units detected (${systemdFailed}).`
      });
    }
    if (degraded && !degradedHostSet.has(hostScope)) {
      degradedHostSet.add(hostScope);
      degradedHosts += 1;
    }
  }

  const lambdaRuntimeCounts = new Map();
  const lambdaStateCounts = new Map();
  for (const row of lambdaRecords) {
    const runtime = String(row && row.lambdaRuntime ? row.lambdaRuntime : "unknown");
    lambdaRuntimeCounts.set(runtime, (lambdaRuntimeCounts.get(runtime) || 0) + 1);
    const lambdaState = String(row && row.lambdaState ? row.lambdaState : (row && row.state ? row.state : "unknown")).toLowerCase();
    lambdaStateCounts.set(lambdaState, (lambdaStateCounts.get(lambdaState) || 0) + 1);
    const bucket = classifyServiceStatus(
      lambdaState,
      new Set(["active"]),
      new Set(["pending"])
    );
    incrementHealthBucket(lambdaHealth, bucket);
    if (bucket === "degraded") {
      pushFinding({
        scope: resourceScope(row),
        severity: "medium",
        kind: "lambda-state",
        value: lambdaState,
        message: `Lambda state is not healthy (${lambdaState}).`
      });
    }
  }
  const lambdaRuntimeTop = Array.from(lambdaRuntimeCounts.entries())
    .map(([runtime, count]) => ({ runtime, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
  const lambdaStateTop = Array.from(lambdaStateCounts.entries())
    .map(([state, count]) => ({ state, count }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 10);
  const lambdaNonActive = Math.max(0, lambdaHealth.total - lambdaHealth.healthy);

  let ecsServicesDegraded = 0;
  for (const svc of ecsServiceRecords) {
    const desired = Number(svc && svc.ecsServiceDesiredCount);
    const running = Number(svc && svc.ecsServiceRunningCount);
    if (!Number.isFinite(desired) || !Number.isFinite(running)) continue;
    if (running < desired) {
      ecsServicesDegraded += 1;
      pushFinding({
        scope: resourceScope(svc),
        severity: "high",
        kind: "ecs-service-capacity",
        value: `${running}/${desired}`,
        message: `ECS running count is below desired (${running}/${desired}).`
      });
    }
  }

  const analyzeManagedStatus = (key, rows, rawStatusResolver, healthyValues, transitionalValues, kind, severity) => {
    const health = initHealth(rows.length);
    managedServiceHealth[key] = health;
    for (const row of rows) {
      const raw = rawStatusResolver(row);
      const bucket = classifyServiceStatus(raw, healthyValues, transitionalValues);
      incrementHealthBucket(health, bucket);
      if (bucket === "degraded") {
        pushFinding({
          scope: resourceScope(row),
          severity: severity || "medium",
          kind,
          value: raw == null ? "unknown" : String(raw),
          message: `${key} status is degraded (${raw == null ? "unknown" : String(raw)}).`
        });
      }
    }
  };

  analyzeManagedStatus(
    "rds",
    rdsRecords,
    (row) => (row && row.rdsStatus ? row.rdsStatus : (row ? row.state : null)),
    new Set(["available"]),
    new Set(["backing-up", "configuring-enhanced-monitoring", "maintenance", "modifying", "rebooting", "renaming", "resetting-master-credentials", "starting", "stopping", "stopped", "storage-optimization", "upgrading", "creating", "moving-to-vpc"]),
    "rds-status",
    "high"
  );
  analyzeManagedStatus(
    "elasticache",
    elasticacheRecords,
    (row) => (row && row.elasticacheStatus ? row.elasticacheStatus : (row ? row.state : null)),
    new Set(["available"]),
    new Set(["creating", "modifying", "deleting", "snapshotting", "rebooting cluster nodes", "scaling"]),
    "elasticache-status",
    "high"
  );
  analyzeManagedStatus(
    "eks",
    eksRecords,
    (row) => (row && row.eksStatus ? row.eksStatus : (row ? row.state : null)),
    new Set(["active"]),
    new Set(["creating", "updating", "deleting", "pending"]),
    "eks-status",
    "high"
  );
  analyzeManagedStatus(
    "dynamodb",
    dynamodbRecords,
    (row) => (row && row.dynamodbTableStatus ? row.dynamodbTableStatus : (row ? row.state : null)),
    new Set(["active"]),
    new Set(["creating", "updating", "deleting"]),
    "dynamodb-status",
    "medium"
  );
  analyzeManagedStatus(
    "kinesis",
    kinesisRecords,
    (row) => (row && row.kinesisStreamStatus ? row.kinesisStreamStatus : (row ? row.state : null)),
    new Set(["active"]),
    new Set(["creating", "updating", "deleting"]),
    "kinesis-status",
    "medium"
  );
  analyzeManagedStatus(
    "msk",
    mskRecords,
    (row) => (row && row.mskClusterState ? row.mskClusterState : (row ? row.state : null)),
    new Set(["active"]),
    new Set(["creating", "updating", "deleting", "maintenance", "rebooting_broker", "healing"]),
    "msk-status",
    "high"
  );
  analyzeManagedStatus(
    "redshift",
    redshiftRecords,
    (row) => (row && row.redshiftClusterStatus ? row.redshiftClusterStatus : (row ? row.state : null)),
    new Set(["available"]),
    new Set(["creating", "deleting", "modifying", "rebooting", "resizing", "pausing", "paused", "resuming", "renaming"]),
    "redshift-status",
    "high"
  );

  const opensearchHealth = initHealth(opensearchRecords.length, { processing: 0 });
  managedServiceHealth.opensearch = opensearchHealth;
  for (const row of opensearchRecords) {
    const raw = row && row.state
      ? row.state
      : (row && row.opensearchDomainProcessing === true ? "processing" : (row && row.opensearchDomainProcessing === false ? "active" : "unknown"));
    const bucket = classifyServiceStatus(raw, new Set(["active"]), new Set(["processing"]));
    incrementHealthBucket(opensearchHealth, bucket);
    if (bucket === "transitional") opensearchHealth.processing += 1;
    if (bucket === "degraded") {
      pushFinding({
        scope: resourceScope(row),
        severity: "medium",
        kind: "opensearch-status",
        value: raw == null ? "unknown" : String(raw),
        message: `OpenSearch status is degraded (${raw == null ? "unknown" : String(raw)}).`
      });
    }
  }

  const cloudfrontHealth = initHealth(cloudfrontRecords.length, { disabled: 0 });
  managedServiceHealth.cloudfront = cloudfrontHealth;
  for (const row of cloudfrontRecords) {
    if (row && row.cloudfrontEnabled === false) {
      cloudfrontHealth.disabled += 1;
      continue;
    }
    const raw = row && row.cloudfrontStatus ? row.cloudfrontStatus : (row ? row.state : null);
    const bucket = classifyServiceStatus(raw, new Set(["deployed"]), new Set(["inprogress"]));
    incrementHealthBucket(cloudfrontHealth, bucket);
    if (bucket === "degraded") {
      pushFinding({
        scope: resourceScope(row),
        severity: "medium",
        kind: "cloudfront-status",
        value: raw == null ? "unknown" : String(raw),
        message: `CloudFront status is degraded (${raw == null ? "unknown" : String(raw)}).`
      });
    }
  }

  const managedServicesDegraded = Object.values(managedServiceHealth)
    .reduce((sum, health) => sum + (health && Number.isFinite(Number(health.degraded)) ? Number(health.degraded) : 0), 0);
  const managedServicesTransitional = Object.values(managedServiceHealth)
    .reduce((sum, health) => sum + (health && Number.isFinite(Number(health.transitional)) ? Number(health.transitional) : 0), 0);

  const apiGatewayExposure = {
    total: apiGatewayRecords.length,
    public: 0,
    private: 0,
    rest: 0,
    http: 0,
    websocket: 0
  };
  for (const row of apiGatewayRecords) {
    if (!row) continue;
    if (row.resourceType === "apigateway_rest_api") {
      apiGatewayExposure.rest += 1;
      const endpointTypes = parseDelimitedList(row.apiGatewayRestApiEndpointType, /[,;]/)
        .map((v) => String(v).toUpperCase());
      const hasPrivate = endpointTypes.includes("PRIVATE");
      const hasPublic = endpointTypes.includes("EDGE") || endpointTypes.includes("REGIONAL");
      if (hasPrivate && !hasPublic) apiGatewayExposure.private += 1;
      else apiGatewayExposure.public += 1;
      continue;
    }

    const protocol = String(row.apiGatewayV2ProtocolType || "").toUpperCase();
    if (protocol === "HTTP") apiGatewayExposure.http += 1;
    if (protocol === "WEBSOCKET") apiGatewayExposure.websocket += 1;
    if (row.apiGatewayV2ApiEndpoint) apiGatewayExposure.public += 1;
    else apiGatewayExposure.private += 1;
  }

  const topOpenPorts = Array.from(openPortHistogram.entries())
    .map(([port, hosts]) => ({ port, hosts }))
    .sort((a, b) => b.hosts - a.hosts || a.port - b.port)
    .slice(0, 12);

  const publicEntryPoints = {
    publicEc2Hosts: ec2Records.filter((record) => Boolean(record && record.publicIp)).length,
    internetFacingAlb: albRecords.filter((record) => String(record && record.albScheme ? record.albScheme : "").toLowerCase() === "internet-facing").length,
    apiGatewayCount: apiGatewayExposure.total,
    apiGatewayPublic: apiGatewayExposure.public,
    apiGatewayPrivate: apiGatewayExposure.private,
    cloudfrontDistributions: cloudfrontRecords.length
  };
  const runtimeCoveragePct = ec2Records.length ? round2((runtimeSnapshotsSuccess / ec2Records.length) * 100) : null;

  let status = "ok";
  if (config.runtimeSnapshot === false && ec2Records.length > 0) {
    status = "limited-runtime-disabled";
  } else if (ec2Records.length > 0 && runtimeSnapshotsSuccess === 0) {
    status = "limited-no-runtime-data";
  } else if (degradedHosts > 0 || ecsServicesDegraded > 0 || managedServicesDegraded > 0 || lambdaHealth.degraded > 0) {
    status = "attention";
  }

  if (status === "attention") {
    warnings.push(`Application analysis detected runtime/service degradation (hosts=${degradedHosts}, ecs_degraded=${ecsServicesDegraded}, managed_degraded=${managedServicesDegraded}, lambda_degraded=${lambdaHealth.degraded}).`);
  }

  return domainResult("application", status, {
    ec2Hosts: ec2Records.length,
    runtimeSnapshotsAttempted,
    runtimeSnapshotsSuccess,
    runtimeSnapshotsFailed: Math.max(0, runtimeSnapshotsAttempted - runtimeSnapshotsSuccess),
    runtimeCoveragePct,
    degradedHosts,
    hostsWithSystemdFailed,
    roleCounts,
    ecsServicesTotal: ecsServiceRecords.length,
    ecsServicesDegraded,
    lambdaFunctions: lambdaRecords.length,
    lambdaNonActive,
    lambdaHealth,
    lambdaRuntimeTop,
    lambdaStateTop,
    managedServiceHealth,
    managedServicesDegraded,
    managedServicesTransitional,
    apiGatewayExposure,
    publicEntryPoints,
    topOpenPorts,
    runtimeStats: {
      snapshotAttempted: runtimeStats && Number.isFinite(runtimeStats.snapshotAttempted) ? runtimeStats.snapshotAttempted : 0,
      snapshotSucceeded: runtimeStats && Number.isFinite(runtimeStats.snapshotSucceeded) ? runtimeStats.snapshotSucceeded : 0
    },
    findings
  });
}

async function analyzeIacDrift(config, plans, warnings, requiredActions) {
  if (!config.includeIac) {
    return domainResult("iac", "disabled");
  }
  if (!plans.length) {
    return domainResult("iac", "skipped-no-plan");
  }

  const { cloudformation } = loadAwsModules();
  let scannedStacks = 0;
  let driftedStacks = 0;
  let inSyncStacks = 0;
  let unknownDriftStacks = 0;
  let failedStacks = 0;
  const findings = [];

  for (const plan of plans) {
    for (const region of plan.regions || []) {
      const scopeLabel = `${plan.profileLabel}/${region}`;
      const client = new cloudformation.CloudFormationClient(awsClientConfig(plan.profileName, region));
      try {
        let nextToken = undefined;
        do {
          const response = await client.send(new cloudformation.DescribeStacksCommand({ NextToken: nextToken }));
          const stacks = Array.isArray(response.Stacks) ? response.Stacks : [];
          for (const stack of stacks) {
            scannedStacks += 1;
            const stackName = stack.StackName || stack.StackId || "unknown";
            const stackStatus = String(stack.StackStatus || "unknown");
            const driftStatus = String(
              stack && stack.DriftInformation && stack.DriftInformation.StackDriftStatus
                ? stack.DriftInformation.StackDriftStatus
                : "NOT_CHECKED"
            );

            if (driftStatus === "DRIFTED") {
              driftedStacks += 1;
              if (findings.length < DOMAIN_MAX_FINDINGS) {
                findings.push({
                  scope: scopeLabel,
                  stack: stackName,
                  stackStatus,
                  driftStatus,
                  updatedAt: parseAwsDate(stack.LastUpdatedTime) || parseAwsDate(stack.CreationTime)
                });
              }
            } else if (driftStatus === "IN_SYNC") {
              inSyncStacks += 1;
            } else {
              unknownDriftStacks += 1;
            }

            if (stackStatus.endsWith("_FAILED") || stackStatus.includes("ROLLBACK")) {
              failedStacks += 1;
            }
          }
          nextToken = response.NextToken;
        } while (nextToken);
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] CloudFormation stack scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "IAC_CLOUDFORMATION_PERMISSION_REQUIRED",
            message: `Missing CloudFormation read permission for ${scopeLabel}.`,
            hint: "Need cloudformation:DescribeStacks."
          });
        }
      } finally {
        client.destroy();
      }
    }
  }

  const status = scannedStacks > 0 ? "ok" : "no-stacks";
  return domainResult("iac", status, {
    scannedStacks,
    driftedStacks,
    inSyncStacks,
    unknownDriftStacks,
    failedStacks,
    findings
  });
}

async function analyzeCicdSignals(config, plans, warnings, requiredActions) {
  if (!config.includeCicd) {
    return domainResult("cicd", "disabled");
  }
  if (!plans.length) {
    return domainResult("cicd", "skipped-no-plan");
  }

  const { codepipeline, codebuild, codedeploy } = loadAwsModules();
  let pipelinesScanned = 0;
  let executionsScanned = 0;
  let pipelinesFailing = 0;
  let pipelinesInProgress = 0;
  let buildProjectsScanned = 0;
  let buildsScanned = 0;
  let buildProjectsFailing = 0;
  let deploymentsScanned = 0;
  let deploymentsFailing = 0;
  let deploymentsInProgress = 0;
  const findings = [];

  for (const plan of plans) {
    for (const region of plan.regions || []) {
      const scopeLabel = `${plan.profileLabel}/${region}`;
      const client = new codepipeline.CodePipelineClient(awsClientConfig(plan.profileName, region));
      try {
        const pipelineNames = [];
        let nextToken = undefined;
        do {
          const response = await sendAwsWithRetry(
            client,
            new codepipeline.ListPipelinesCommand({ nextToken, maxResults: 100 })
          );
          const pipelines = Array.isArray(response.pipelines) ? response.pipelines : [];
          for (const pipe of pipelines) {
            const name = String(pipe && pipe.name ? pipe.name : "").trim();
            if (!name) continue;
            pipelineNames.push(name);
            if (pipelineNames.length >= DOMAIN_MAX_PIPELINES_PER_REGION) break;
          }
          nextToken = response.nextToken;
        } while (nextToken && pipelineNames.length < DOMAIN_MAX_PIPELINES_PER_REGION);

        pipelinesScanned += pipelineNames.length;

        for (const pipelineName of pipelineNames) {
          try {
            const execResp = await sendAwsWithRetry(
              client,
              new codepipeline.ListPipelineExecutionsCommand({
                pipelineName,
                maxResults: DOMAIN_MAX_PIPELINE_EXECUTIONS
              })
            );
            const executions = Array.isArray(execResp.pipelineExecutionSummaries)
              ? execResp.pipelineExecutionSummaries
              : [];
            executionsScanned += executions.length;
            const latest = executions[0];
            const latestStatus = String(latest && latest.status ? latest.status : "unknown");
            const latestUpdateTime = parseAwsDate(latest && latest.lastUpdateTime ? latest.lastUpdateTime : null);

            if (["Failed", "Cancelled", "Stopped", "Superseded"].includes(latestStatus)) {
              pipelinesFailing += 1;
            } else if (["InProgress", "Stopping"].includes(latestStatus)) {
              pipelinesInProgress += 1;
            }

            if (findings.length < DOMAIN_MAX_FINDINGS) {
              findings.push({
                scope: scopeLabel,
                pipelineName,
                latestStatus,
                latestUpdateTime
              });
            }
          } catch (error) {
            const detail = errorDetail(error);
            warnings.push(`[${scopeLabel}] CodePipeline execution scan failed for ${pipelineName}: ${detail}`);
            if (isAccessDeniedError(detail)) {
              pushRequiredAction(requiredActions, {
                code: "CICD_CODEPIPELINE_PERMISSION_REQUIRED",
                message: `Missing CodePipeline read permission for ${scopeLabel}.`,
                hint: "Need codepipeline:ListPipelines + codepipeline:ListPipelineExecutions."
              });
            }
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] CodePipeline list failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "CICD_CODEPIPELINE_PERMISSION_REQUIRED",
            message: `Missing CodePipeline read permission for ${scopeLabel}.`,
            hint: "Need codepipeline:ListPipelines + codepipeline:ListPipelineExecutions."
          });
        }
      } finally {
        client.destroy();
      }

      const buildClient = new codebuild.CodeBuildClient(awsClientConfig(plan.profileName, region));
      try {
        const projectNames = [];
        let nextToken = undefined;
        do {
          const listResp = await sendAwsWithRetry(
            buildClient,
            new codebuild.ListProjectsCommand({ nextToken, sortBy: "NAME", sortOrder: "ASCENDING" })
          );
          const names = Array.isArray(listResp.projects) ? listResp.projects : [];
          for (const name of names) {
            if (!name) continue;
            projectNames.push(String(name));
            if (projectNames.length >= DOMAIN_MAX_PIPELINES_PER_REGION) break;
          }
          nextToken = listResp.nextToken;
        } while (nextToken && projectNames.length < DOMAIN_MAX_PIPELINES_PER_REGION);
        buildProjectsScanned += projectNames.length;

        for (const projectName of projectNames) {
          let latestBuildIds = [];
          try {
            const listBuilds = await sendAwsWithRetry(
              buildClient,
              new codebuild.ListBuildsForProjectCommand({
                projectName,
                sortOrder: "DESCENDING",
                maxResults: 1
              })
            );
            latestBuildIds = Array.isArray(listBuilds.ids) ? listBuilds.ids.filter(Boolean) : [];
          } catch (error) {
            const detail = errorDetail(error);
            warnings.push(`[${scopeLabel}] CodeBuild build list failed for ${projectName}: ${detail}`);
            continue;
          }

          if (!latestBuildIds.length) {
            if (findings.length < DOMAIN_MAX_FINDINGS) {
              findings.push({
                scope: scopeLabel,
                source: "codebuild",
                projectName,
                latestStatus: "NO_BUILDS"
              });
            }
            continue;
          }

          const buildResp = await sendAwsWithRetry(
            buildClient,
            new codebuild.BatchGetBuildsCommand({ ids: latestBuildIds })
          );
          const build = Array.isArray(buildResp.builds) && buildResp.builds.length ? buildResp.builds[0] : null;
          buildsScanned += build ? 1 : 0;
          const latestStatus = String(build && build.buildStatus ? build.buildStatus : "UNKNOWN");
          if (["FAILED", "FAULT", "TIMED_OUT", "STOPPED"].includes(latestStatus)) {
            buildProjectsFailing += 1;
          }
          if (findings.length < DOMAIN_MAX_FINDINGS) {
            findings.push({
              scope: scopeLabel,
              source: "codebuild",
              projectName,
              latestStatus,
              latestUpdateTime: parseAwsDate(build && build.endTime ? build.endTime : (build && build.startTime ? build.startTime : null))
            });
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] CodeBuild scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "CICD_CODEBUILD_PERMISSION_REQUIRED",
            message: `Missing CodeBuild read permission for ${scopeLabel}.`,
            hint: "Need codebuild:ListProjects + codebuild:ListBuildsForProject + codebuild:BatchGetBuilds."
          });
        }
      } finally {
        buildClient.destroy();
      }

      const deployClient = new codedeploy.CodeDeployClient(awsClientConfig(plan.profileName, region));
      try {
        let appToken = undefined;
        let appScanned = 0;
        do {
          const appResp = await sendAwsWithRetry(
            deployClient,
            new codedeploy.ListApplicationsCommand({ nextToken: appToken })
          );
          const apps = Array.isArray(appResp.applications) ? appResp.applications : [];
          for (const appName of apps) {
            if (!appName) continue;
            appScanned += 1;
            if (appScanned > DOMAIN_MAX_PIPELINES_PER_REGION) break;

            const dgResp = await sendAwsWithRetry(
              deployClient,
              new codedeploy.ListDeploymentGroupsCommand({ applicationName: appName })
            );
            const groups = Array.isArray(dgResp.deploymentGroups) ? dgResp.deploymentGroups : [];
            for (const deploymentGroupName of groups.slice(0, 5)) {
              const depResp = await sendAwsWithRetry(
                deployClient,
                new codedeploy.ListDeploymentsCommand({
                  applicationName: appName,
                  deploymentGroupName,
                  maxResults: 1
                })
              );
              const depIds = Array.isArray(depResp.deployments) ? depResp.deployments.filter(Boolean) : [];
              if (!depIds.length) continue;
              const detailResp = await sendAwsWithRetry(
                deployClient,
                new codedeploy.BatchGetDeploymentsCommand({ deploymentIds: depIds.slice(0, 1) })
              );
              const dep = Array.isArray(detailResp.deploymentsInfo) && detailResp.deploymentsInfo.length
                ? detailResp.deploymentsInfo[0]
                : null;
              if (!dep) continue;
              deploymentsScanned += 1;
              const status = String(dep.status || "Unknown");
              if (["Failed", "Stopped"].includes(status)) deploymentsFailing += 1;
              if (["Created", "Queued", "InProgress", "Ready", "Baking"].includes(status)) deploymentsInProgress += 1;
              if (findings.length < DOMAIN_MAX_FINDINGS) {
                findings.push({
                  scope: scopeLabel,
                  source: "codedeploy",
                  applicationName: appName,
                  deploymentGroupName,
                  latestStatus: status,
                  latestUpdateTime: parseAwsDate(dep.completeTime || dep.createTime)
                });
              }
            }
          }
          appToken = appResp.nextToken;
          if (appScanned > DOMAIN_MAX_PIPELINES_PER_REGION) break;
        } while (appToken);
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] CodeDeploy scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "CICD_CODEDEPLOY_PERMISSION_REQUIRED",
            message: `Missing CodeDeploy read permission for ${scopeLabel}.`,
            hint: "Need codedeploy:ListApplications + codedeploy:ListDeploymentGroups + codedeploy:ListDeployments + codedeploy:BatchGetDeployments."
          });
        }
      } finally {
        deployClient.destroy();
      }
    }
  }

  const status = (pipelinesScanned > 0 || buildProjectsScanned > 0 || deploymentsScanned > 0) ? "ok" : "no-cicd-data";
  return domainResult("cicd", status, {
    pipelinesScanned,
    executionsScanned,
    pipelinesFailing,
    pipelinesInProgress,
    buildProjectsScanned,
    buildsScanned,
    buildProjectsFailing,
    deploymentsScanned,
    deploymentsFailing,
    deploymentsInProgress,
    findings
  });
}

async function analyzeBackupDr(config, plans, records, warnings, requiredActions) {
  if (!config.includeBackupDr) {
    return domainResult("backup_dr", "disabled");
  }
  if (!plans.length) {
    return domainResult("backup_dr", "skipped-no-plan");
  }

  const { backup } = loadAwsModules();
  let backupPlans = 0;
  let protectedResources = 0;
  const noPlanScopes = [];

  for (const plan of plans) {
    for (const region of plan.regions || []) {
      const scopeLabel = `${plan.profileLabel}/${region}`;
      const client = new backup.BackupClient(awsClientConfig(plan.profileName, region));
      let scopePlanCount = 0;
      try {
        let nextToken = undefined;
        do {
          const response = await client.send(
            new backup.ListBackupPlansCommand({ NextToken: nextToken, MaxResults: 100 })
          );
          const list = Array.isArray(response.BackupPlansList) ? response.BackupPlansList : [];
          backupPlans += list.length;
          scopePlanCount += list.length;
          nextToken = response.NextToken;
        } while (nextToken);

        let nextResToken = undefined;
        do {
          const response = await client.send(
            new backup.ListProtectedResourcesCommand({ NextToken: nextResToken, MaxResults: 100 })
          );
          const list = Array.isArray(response.Results) ? response.Results : [];
          protectedResources += list.length;
          nextResToken = response.NextToken;
        } while (nextResToken);
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] AWS Backup scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "BACKUP_PERMISSION_REQUIRED",
            message: `Missing AWS Backup read permission for ${scopeLabel}.`,
            hint: "Need backup:ListBackupPlans + backup:ListProtectedResources."
          });
        }
      } finally {
        client.destroy();
      }

      if (scopePlanCount === 0) {
        noPlanScopes.push(scopeLabel);
      }
    }
  }

  const statefulResources = uniqueStatefulResourceCount(records || []);
  const coveragePct = statefulResources > 0 ? round2((protectedResources / statefulResources) * 100) : null;
  if (statefulResources > 0 && protectedResources === 0) {
    pushRequiredAction(requiredActions, {
      code: "BACKUP_COVERAGE_REVIEW_REQUIRED",
      message: "No protected resources were found for discovered stateful workloads.",
      hint: "Review AWS Backup plans/selections and ensure EC2/RDS/ElastiCache are covered."
    });
  }

  const status = (backupPlans > 0 || protectedResources > 0) ? "ok" : "no-backup-data";
  return domainResult("backup_dr", status, {
    backupPlans,
    protectedResources,
    statefulResources,
    coveragePct,
    noPlanScopes: noPlanScopes.slice(0, DOMAIN_MAX_FINDINGS)
  });
}

async function analyzeSecurityPosture(config, plans, warnings, requiredActions) {
  if (!config.includeSecurity) {
    return domainResult("security", "disabled");
  }
  if (!plans.length) {
    return domainResult("security", "skipped-no-plan");
  }

  const { securityhub, guardduty, configservice, inspector2, acm } = loadAwsModules();
  let securityHubFindings = 0;
  let securityHubHigh = 0;
  let securityHubCritical = 0;
  let guardDutyDetectors = 0;
  let guardDutyFindings = 0;
  let configRulesScanned = 0;
  let configRulesNonCompliant = 0;
  let inspector2Findings = 0;
  let inspector2HighCritical = 0;
  let acmCertificatesScanned = 0;
  let acmCertificatesExpiringSoon = 0;
  const findings = [];

  for (const plan of plans) {
    for (const region of plan.regions || []) {
      const scopeLabel = `${plan.profileLabel}/${region}`;

      const shClient = new securityhub.SecurityHubClient(awsClientConfig(plan.profileName, region));
      try {
        const response = await sendAwsWithRetry(
          shClient,
          new securityhub.GetFindingsCommand({ MaxResults: 50 })
        );
        const items = Array.isArray(response.Findings) ? response.Findings : [];
        securityHubFindings += items.length;
        for (const finding of items) {
          const severity = String(
            finding && finding.Severity && finding.Severity.Label ? finding.Severity.Label : ""
          ).toUpperCase();
          if (severity === "CRITICAL") securityHubCritical += 1;
          if (severity === "HIGH") securityHubHigh += 1;
          if (findings.length < DOMAIN_MAX_FINDINGS) {
            findings.push({
              source: "securityhub",
              scope: scopeLabel,
              severity: severity || "UNKNOWN",
              title: finding && finding.Title ? String(finding.Title) : "untitled"
            });
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] SecurityHub scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "SECURITY_POSTURE_PERMISSION_REQUIRED",
            message: `Missing SecurityHub read permission for ${scopeLabel}.`,
            hint: "Need securityhub:GetFindings."
          });
        }
      } finally {
        shClient.destroy();
      }

      const gdClient = new guardduty.GuardDutyClient(awsClientConfig(plan.profileName, region));
      try {
        const response = await sendAwsWithRetry(gdClient, new guardduty.ListDetectorsCommand({}));
        const detectorIds = Array.isArray(response.DetectorIds) ? response.DetectorIds : [];
        guardDutyDetectors += detectorIds.length;
        for (const detectorId of detectorIds.slice(0, 1)) {
          const findResp = await sendAwsWithRetry(
            gdClient,
            new guardduty.ListFindingsCommand({ DetectorId: detectorId, MaxResults: 50 })
          );
          const ids = Array.isArray(findResp.FindingIds) ? findResp.FindingIds : [];
          guardDutyFindings += ids.length;
          if (findings.length < DOMAIN_MAX_FINDINGS) {
            findings.push({
              source: "guardduty",
              scope: scopeLabel,
              detectorId,
              findingCount: ids.length
            });
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] GuardDuty scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "SECURITY_POSTURE_PERMISSION_REQUIRED",
            message: `Missing GuardDuty read permission for ${scopeLabel}.`,
            hint: "Need guardduty:ListDetectors + guardduty:ListFindings."
          });
        }
      } finally {
        gdClient.destroy();
      }

      const cfgClient = new configservice.ConfigServiceClient(awsClientConfig(plan.profileName, region));
      try {
        let nextToken = undefined;
        const ruleNames = [];
        do {
          const rulesResp = await sendAwsWithRetry(
            cfgClient,
            new configservice.DescribeConfigRulesCommand({ NextToken: nextToken })
          );
          for (const rule of rulesResp.ConfigRules || []) {
            if (!rule || !rule.ConfigRuleName) continue;
            ruleNames.push(String(rule.ConfigRuleName));
            if (ruleNames.length >= DOMAIN_MAX_FINDINGS) break;
          }
          nextToken = rulesResp.NextToken;
        } while (nextToken && ruleNames.length < DOMAIN_MAX_FINDINGS);
        configRulesScanned += ruleNames.length;

        for (let i = 0; i < ruleNames.length; i += 25) {
          const chunk = ruleNames.slice(i, i + 25);
          const complianceResp = await sendAwsWithRetry(
            cfgClient,
            new configservice.DescribeComplianceByConfigRuleCommand({ ConfigRuleNames: chunk })
          );
          for (const item of complianceResp.ComplianceByConfigRules || []) {
            const type = String(item && item.Compliance && item.Compliance.ComplianceType
              ? item.Compliance.ComplianceType
              : "UNKNOWN").toUpperCase();
            if (type === "NON_COMPLIANT") {
              configRulesNonCompliant += 1;
            }
            if (findings.length < DOMAIN_MAX_FINDINGS && type === "NON_COMPLIANT") {
              findings.push({
                source: "config",
                scope: scopeLabel,
                configRuleName: item && item.ConfigRuleName ? String(item.ConfigRuleName) : "unknown",
                complianceType: type
              });
            }
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] Config compliance scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "SECURITY_CONFIG_PERMISSION_REQUIRED",
            message: `Missing AWS Config read permission for ${scopeLabel}.`,
            hint: "Need config:DescribeConfigRules + config:DescribeComplianceByConfigRule."
          });
        }
      } finally {
        cfgClient.destroy();
      }

      const inspectorClient = new inspector2.Inspector2Client(awsClientConfig(plan.profileName, region));
      try {
        const inspResp = await sendAwsWithRetry(
          inspectorClient,
          new inspector2.ListFindingsCommand({ maxResults: 100 })
        );
        const items = Array.isArray(inspResp.findings) ? inspResp.findings : [];
        inspector2Findings += items.length;
        for (const finding of items) {
          const sev = String(finding && finding.severity ? finding.severity : "").toUpperCase();
          if (sev === "CRITICAL" || sev === "HIGH") inspector2HighCritical += 1;
          if (findings.length < DOMAIN_MAX_FINDINGS && (sev === "CRITICAL" || sev === "HIGH")) {
            findings.push({
              source: "inspector2",
              scope: scopeLabel,
              severity: sev || "UNKNOWN",
              title: finding && finding.title ? String(finding.title) : "untitled"
            });
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] Inspector2 scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "SECURITY_INSPECTOR2_PERMISSION_REQUIRED",
            message: `Missing Inspector2 read permission for ${scopeLabel}.`,
            hint: "Need inspector2:ListFindings."
          });
        }
      } finally {
        inspectorClient.destroy();
      }

      if (config.includeAcm) {
        const acmClient = new acm.ACMClient(awsClientConfig(plan.profileName, region));
        try {
          let nextToken = undefined;
          do {
            const listResp = await sendAwsWithRetry(
              acmClient,
              new acm.ListCertificatesCommand({ NextToken: nextToken, MaxItems: 1000 })
            );
            for (const certSummary of listResp.CertificateSummaryList || []) {
              if (!certSummary || !certSummary.CertificateArn) continue;
              acmCertificatesScanned += 1;
              let certificate = null;
              try {
                const describeResp = await sendAwsWithRetry(
                  acmClient,
                  new acm.DescribeCertificateCommand({ CertificateArn: certSummary.CertificateArn })
                );
                certificate = describeResp && describeResp.Certificate ? describeResp.Certificate : null;
              } catch (describeError) {
                const detail = errorDetail(describeError);
                warnings.push(`[${scopeLabel}] ACM DescribeCertificate failed: ${detail}`);
              }
              const notAfterText = certificate && certificate.NotAfter ? String(certificate.NotAfter) : null;
              const notAfterTs = notAfterText ? Date.parse(notAfterText) : NaN;
              if (Number.isFinite(notAfterTs)) {
                const daysUntilExpiry = Math.ceil((notAfterTs - Date.now()) / (24 * 60 * 60 * 1000));
                if (daysUntilExpiry <= ACM_EXPIRING_SOON_DAYS) {
                  acmCertificatesExpiringSoon += 1;
                  if (findings.length < DOMAIN_MAX_FINDINGS) {
                    findings.push({
                      source: "acm",
                      scope: scopeLabel,
                      certificateArn: certSummary.CertificateArn,
                      domainName: certificate && certificate.DomainName ? certificate.DomainName : (certSummary.DomainName || null),
                      daysUntilExpiry
                    });
                  }
                }
              }
            }
            nextToken = listResp.NextToken;
          } while (nextToken);
        } catch (error) {
          const detail = errorDetail(error);
          warnings.push(`[${scopeLabel}] ACM certificate scan failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "SECURITY_ACM_PERMISSION_REQUIRED",
              message: `Missing ACM read permission for ${scopeLabel}.`,
              hint: "Need acm:ListCertificates + acm:DescribeCertificate."
            });
          }
        } finally {
          acmClient.destroy();
        }
      }
    }
  }

  if (acmCertificatesExpiringSoon > 0) {
    pushRequiredAction(requiredActions, {
      code: "SECURITY_ACM_CERT_EXPIRING",
      message: `${acmCertificatesExpiringSoon} ACM certificate(s) expire within ${ACM_EXPIRING_SOON_DAYS} days.`,
      hint: "Rotate/renew certificates and verify listener or endpoint bindings before expiration."
    });
  }

  const highOrCritical = securityHubHigh + securityHubCritical + inspector2HighCritical;
  const status = (securityHubFindings > 0 || guardDutyDetectors > 0 || configRulesScanned > 0 || inspector2Findings > 0 || acmCertificatesScanned > 0)
    ? "ok"
    : "no-security-data";
  return domainResult("security", status, {
    securityHubFindings,
    securityHubHigh,
    securityHubCritical,
    guardDutyDetectors,
    guardDutyFindings,
    configRulesScanned,
    configRulesNonCompliant,
    inspector2Findings,
    inspector2HighCritical,
    acmCertificatesScanned,
    acmCertificatesExpiringSoon,
    acmExpiringSoonDaysThreshold: ACM_EXPIRING_SOON_DAYS,
    highOrCritical,
    findings
  });
}

async function analyzeFinOps(config, plans, warnings, requiredActions) {
  if (!config.includeFinops) {
    return domainResult("finops", "disabled");
  }
  if (!plans.length) {
    return domainResult("finops", "skipped-no-plan");
  }

  const { costexplorer } = loadAwsModules();
  let totalCost7dUsd = 0;
  let peakDailyCostUsd = 0;
  let avgDailyCostUsd = 0;
  let savingsPlansUtilizationPct = null;
  let reservationCoveragePct = null;
  const serviceTotals = new Map();
  let accountsScanned = 0;

  const start = dateDaysAgo(7);
  const end = dateDaysAgo(0);

  for (const plan of uniqueProfiles(plans)) {
    const scopeLabel = `${plan.profileLabel}/global`;
    const client = new costexplorer.CostExplorerClient(awsClientConfig(plan.profileName, "us-east-1"));
    try {
      const response = await sendAwsWithRetry(
        client,
        new costexplorer.GetCostAndUsageCommand({
          TimePeriod: { Start: start, End: end },
          Granularity: "DAILY",
          Metrics: ["UnblendedCost"],
          GroupBy: [{ Type: "DIMENSION", Key: "SERVICE" }]
        })
      );

      accountsScanned += 1;
      const days = Array.isArray(response.ResultsByTime) ? response.ResultsByTime : [];
      const dailyTotals = [];
      for (const day of days) {
        const groups = Array.isArray(day.Groups) ? day.Groups : [];
        let dayTotal = 0;
        for (const g of groups) {
          const service = Array.isArray(g.Keys) && g.Keys.length ? String(g.Keys[0]) : "unknown";
          const amount = toCurrencyNumber(g && g.Metrics && g.Metrics.UnblendedCost ? g.Metrics.UnblendedCost.Amount : 0);
          dayTotal += amount;
          serviceTotals.set(service, (serviceTotals.get(service) || 0) + amount);
        }
        dailyTotals.push(dayTotal);
      }

      const scopeTotal = dailyTotals.reduce((acc, cur) => acc + cur, 0);
      totalCost7dUsd += scopeTotal;
      peakDailyCostUsd = Math.max(peakDailyCostUsd, ...dailyTotals, peakDailyCostUsd);

      try {
        const spResp = await sendAwsWithRetry(
          client,
          new costexplorer.GetSavingsPlansUtilizationCommand({
            TimePeriod: { Start: start, End: end }
          })
        );
        const rawPct = spResp
          && spResp.Total
          && (spResp.Total.UtilizationPercentage != null ? spResp.Total.UtilizationPercentage : null);
        if (rawPct != null) {
          const parsed = Number(String(rawPct).replace("%", ""));
          if (Number.isFinite(parsed)) {
            savingsPlansUtilizationPct = savingsPlansUtilizationPct == null
              ? parsed
              : ((savingsPlansUtilizationPct + parsed) / 2);
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] Savings Plans utilization scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "FINOPS_SAVINGSPLANS_PERMISSION_REQUIRED",
            message: `Missing Savings Plans utilization read permission for ${scopeLabel}.`,
            hint: "Need ce:GetSavingsPlansUtilization."
          });
        }
      }

      try {
        const riResp = await sendAwsWithRetry(
          client,
          new costexplorer.GetReservationCoverageCommand({
            TimePeriod: { Start: start, End: end },
            Granularity: "DAILY",
            Metrics: ["Cost"]
          })
        );
        const total = riResp && riResp.Total ? riResp.Total : null;
        const rawPct = total
          && total.CoverageHours
          && total.CoverageHours.CoverageHoursPercentage != null
          ? total.CoverageHours.CoverageHoursPercentage
          : null;
        if (rawPct != null) {
          const parsed = Number(String(rawPct).replace("%", ""));
          if (Number.isFinite(parsed)) {
            reservationCoveragePct = reservationCoveragePct == null
              ? parsed
              : ((reservationCoveragePct + parsed) / 2);
          }
        }
      } catch (error) {
        const detail = errorDetail(error);
        warnings.push(`[${scopeLabel}] Reservation coverage scan failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "FINOPS_RESERVATIONS_PERMISSION_REQUIRED",
            message: `Missing RI coverage read permission for ${scopeLabel}.`,
            hint: "Need ce:GetReservationCoverage."
          });
        }
      }
    } catch (error) {
      const detail = errorDetail(error);
      warnings.push(`[${scopeLabel}] Cost Explorer scan failed: ${detail}`);
      if (isAccessDeniedError(detail)) {
        pushRequiredAction(requiredActions, {
          code: "FINOPS_COST_EXPLORER_PERMISSION_REQUIRED",
          message: `Missing Cost Explorer read permission for ${scopeLabel}.`,
          hint: "Need ce:GetCostAndUsage."
        });
      }
    } finally {
      client.destroy();
    }
  }

  avgDailyCostUsd = round2(accountsScanned > 0 ? totalCost7dUsd / Math.max(1, accountsScanned * 7) : 0);
  totalCost7dUsd = round2(totalCost7dUsd);
  peakDailyCostUsd = round2(peakDailyCostUsd);

  const topServices = Array.from(serviceTotals.entries())
    .map(([service, amount]) => ({ service, amountUsd: round2(amount) }))
    .sort((a, b) => b.amountUsd - a.amountUsd)
    .slice(0, 10);

  const status = accountsScanned > 0 ? "ok" : "no-cost-data";
  return domainResult("finops", status, {
    accountsScanned,
    timeRange: { start, end },
    totalCost7dUsd,
    avgDailyCostUsd,
    peakDailyCostUsd,
    savingsPlansUtilizationPct: savingsPlansUtilizationPct == null ? null : round2(savingsPlansUtilizationPct),
    reservationCoveragePct: reservationCoveragePct == null ? null : round2(reservationCoveragePct),
    topServices
  });
}

function evaluateIncident(config, insights, warnings, requiredActions) {
  if (!config.includeIncident) {
    return domainResult("incident", "disabled", { severity: "none", triggerCount: 0, triggers: [] });
  }

  const triggers = [];
  let severityRank = 0;

  const securityHigh = Number(insights && insights.security && insights.security.highOrCritical ? insights.security.highOrCritical : 0);
  const securityCritical = Number(insights && insights.security && insights.security.securityHubCritical ? insights.security.securityHubCritical : 0);
  const cicdFailing = Number(insights && insights.cicd && insights.cicd.pipelinesFailing ? insights.cicd.pipelinesFailing : 0);
  const iacDrifted = Number(insights && insights.iac && insights.iac.driftedStacks ? insights.iac.driftedStacks : 0);
  const iacFailed = Number(insights && insights.iac && insights.iac.failedStacks ? insights.iac.failedStacks : 0);
  const backupCoverage = insights && insights.backupDr ? insights.backupDr.coveragePct : null;
  const acmExpiringSoon = Number(insights && insights.security && insights.security.acmCertificatesExpiringSoon ? insights.security.acmCertificatesExpiringSoon : 0);
  const appDegradedHosts = Number(insights && insights.application && insights.application.degradedHosts ? insights.application.degradedHosts : 0);
  const appEcsDegraded = Number(insights && insights.application && insights.application.ecsServicesDegraded ? insights.application.ecsServicesDegraded : 0);
  const appManagedDegraded = Number(insights && insights.application && insights.application.managedServicesDegraded ? insights.application.managedServicesDegraded : 0);
  const appLambdaDegraded = Number(insights && insights.application && insights.application.lambdaHealth && insights.application.lambdaHealth.degraded ? insights.application.lambdaHealth.degraded : 0);
  const appCoverage = insights && insights.application ? insights.application.runtimeCoveragePct : null;

  if (securityCritical > 0) {
    triggers.push(`SecurityHub critical findings=${securityCritical}`);
    severityRank = Math.max(severityRank, 4);
  } else if (securityHigh > 0) {
    triggers.push(`Security high/critical findings=${securityHigh}`);
    severityRank = Math.max(severityRank, 3);
  }

  if (cicdFailing > 0) {
    triggers.push(`Failing pipelines=${cicdFailing}`);
    severityRank = Math.max(severityRank, 2);
  }

  if (iacFailed > 0 || iacDrifted > 0) {
    triggers.push(`IaC drifted=${iacDrifted}, failed_stacks=${iacFailed}`);
    severityRank = Math.max(severityRank, 2);
  }

  if (backupCoverage != null && Number.isFinite(Number(backupCoverage)) && Number(backupCoverage) < 50) {
    triggers.push(`Backup coverage below threshold (${backupCoverage}%)`);
    severityRank = Math.max(severityRank, 3);
  }
  if (acmExpiringSoon > 0) {
    triggers.push(`ACM certificates expiring soon=${acmExpiringSoon}`);
    severityRank = Math.max(severityRank, 2);
  }
  if (appDegradedHosts > 0 || appEcsDegraded > 0) {
    triggers.push(`Application degraded hosts=${appDegradedHosts}, ecs_degraded=${appEcsDegraded}`);
    severityRank = Math.max(severityRank, 2);
  }
  if (appManagedDegraded > 0 || appLambdaDegraded > 0) {
    triggers.push(`Application managed-service degraded=${appManagedDegraded}, lambda_degraded=${appLambdaDegraded}`);
    severityRank = Math.max(severityRank, 2);
  }
  if (appCoverage != null && Number.isFinite(Number(appCoverage)) && Number(appCoverage) < 30) {
    triggers.push(`Application runtime coverage is low (${appCoverage}%)`);
    severityRank = Math.max(severityRank, 1);
  }
  if (config.incidentForceEscalate) {
    triggers.push("Forced escalation flag enabled");
    severityRank = Math.max(severityRank, 4);
  }

  const severityByRank = ["none", "low", "medium", "high", "critical"];
  const severity = severityByRank[Math.min(severityByRank.length - 1, Math.max(0, severityRank))];
  const escalationRecommended = severityRank >= 3;

  if (escalationRecommended) {
    pushRequiredAction(requiredActions, {
      code: "INCIDENT_ESCALATION_RECOMMENDED",
      message: `Incident severity '${severity}' reached escalation threshold.`,
      hint: "Notify on-call and run incident playbook with latest evidence/report artifacts."
    });
    warnings.push(`Incident escalation recommended (severity=${severity}).`);
  }

  return domainResult("incident", escalationRecommended ? "escalation-recommended" : "normal", {
    severity,
    triggerCount: triggers.length,
    triggers
  });
}

function getTagValue(tags, key) {
  if (!Array.isArray(tags)) return null;
  for (const tag of tags) {
    if (tag && tag.Key === key) return tag.Value || null;
  }
  return null;
}

function instancePlatform(instance) {
  if (instance && instance.Platform === "windows") return "Windows";
  const details = String(instance && instance.PlatformDetails ? instance.PlatformDetails : "").trim();
  return details || "Linux/UNIX";
}

function chunk(values, size) {
  const out = [];
  for (let i = 0; i < values.length; i += size) {
    out.push(values.slice(i, i + size));
  }
  return out;
}

async function fetchSsmInfoMap(ssmClient, instanceIds, warnings, scopeLabel) {
  const { ssm } = loadAwsModules();
  const infoMap = new Map();
  const uniqueIds = Array.from(new Set(instanceIds.filter(Boolean)));
  if (!uniqueIds.length) return infoMap;

  for (const ids of chunk(uniqueIds, MAX_SSM_FILTER_IDS)) {
    let nextToken = undefined;
    do {
      try {
        const response = await ssmClient.send(
          new ssm.DescribeInstanceInformationCommand({
            Filters: [{ Key: "InstanceIds", Values: ids }],
            MaxResults: 50,
            NextToken: nextToken
          })
        );

        for (const item of response.InstanceInformationList || []) {
          if (!item || !item.InstanceId) continue;
          infoMap.set(item.InstanceId, {
            pingStatus: item.PingStatus || null,
            lastPingDateTime: item.LastPingDateTime ? new Date(item.LastPingDateTime).toISOString() : null,
            agentVersion: item.AgentVersion || null,
            platformName: item.PlatformName || null,
            platformVersion: item.PlatformVersion || null
          });
        }

        nextToken = response.NextToken;
      } catch (error) {
        warnings.push(`[${scopeLabel}] DescribeInstanceInformation failed: ${error.message || String(error)}`);
        break;
      }
    } while (nextToken);
  }

  return infoMap;
}

function applySsmInfo(record, info) {
  if (!info) {
    record.ssmManaged = false;
    record.ssmOnline = false;
    return;
  }

  record.ssmManaged = true;
  record.ssmPingStatus = info.pingStatus;
  record.ssmLastPingDateTime = info.lastPingDateTime;
  record.ssmAgentVersion = info.agentVersion;
  record.ssmPlatformName = info.platformName;
  record.ssmPlatformVersion = info.platformVersion;
  record.ssmOnline = info.pingStatus === "Online";
}

function remediationTarget(config) {
  if (config.ssmInstanceProfileArn) return { Arn: config.ssmInstanceProfileArn };
  if (config.ssmInstanceProfileName) return { Name: config.ssmInstanceProfileName };
  return null;
}

async function remediateInstanceProfile(ec2Client, instanceId, config, warnings, requiredActions, scopeLabel) {
  const { ec2 } = loadAwsModules();
  const target = remediationTarget(config);
  if (!target) return { changed: false, status: "skipped-no-target" };

  let associations = [];
  try {
    const response = await ec2Client.send(
      new ec2.DescribeIamInstanceProfileAssociationsCommand({
        Filters: [{ Name: "instance-id", Values: [instanceId] }]
      })
    );
    associations = response.IamInstanceProfileAssociations || [];
  } catch (error) {
    warnings.push(`[${scopeLabel}] DescribeIamInstanceProfileAssociations failed for ${instanceId}: ${error.message || String(error)}`);
    return { changed: false, status: "failed-describe-association" };
  }

  const active = associations.find((item) => {
    if (!item || !item.State) return false;
    const state = String(item.State).toLowerCase();
    return state === "associated" || state === "associating";
  });

  if (!active) {
    try {
      await ec2Client.send(new ec2.AssociateIamInstanceProfileCommand({ InstanceId: instanceId, IamInstanceProfile: target }));
      return { changed: true, status: "associate-requested" };
    } catch (error) {
      const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
      warnings.push(`[${scopeLabel}] AssociateIamInstanceProfile failed for ${instanceId}: ${detail}`);
      pushRequiredAction(requiredActions, {
        code: "IAM_PROFILE_ASSOCIATION_FAILED",
        message: `Failed to attach instance profile on ${instanceId}.`,
        hint: `Need ec2:AssociateIamInstanceProfile + iam:PassRole. ${detail}`
      });
      return { changed: false, status: "failed-associate" };
    }
  }

  if (!config.allowReplaceProfile) {
    pushRequiredAction(requiredActions, {
      code: "INSTANCE_HAS_PROFILE",
      message: `Instance ${instanceId} already has an instance profile.`,
      hint: "Use --allow-replace-profile or update role policy manually."
    });
    return { changed: false, status: "skipped-existing-profile" };
  }

  try {
    await ec2Client.send(new ec2.ReplaceIamInstanceProfileAssociationCommand({ AssociationId: active.AssociationId, IamInstanceProfile: target }));
    return { changed: true, status: "replace-requested" };
  } catch (error) {
    const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
    warnings.push(`[${scopeLabel}] ReplaceIamInstanceProfileAssociation failed for ${instanceId}: ${detail}`);
    pushRequiredAction(requiredActions, {
      code: "IAM_PROFILE_REPLACE_FAILED",
      message: `Failed to replace instance profile on ${instanceId}.`,
      hint: `Need ec2:ReplaceIamInstanceProfileAssociation + iam:PassRole. ${detail}`
    });
    return { changed: false, status: "failed-replace" };
  }
}

async function sleep(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function boolFromArray(values) {
  return Array.isArray(values) && values.length > 0;
}

function lambdaVpcConfigured(fnConfig) {
  if (!fnConfig || typeof fnConfig !== "object") return false;
  return boolFromArray(fnConfig.SubnetIds) || boolFromArray(fnConfig.SecurityGroupIds);
}

function baseInventoryRecord(plan, region, resourceType, service, resourceId, name, state, platform) {
  return {
    resourceType,
    service,
    resourceId: resourceId || null,
    profile: plan.profileLabel,
    accountId: plan.accountId,
    region: region || null,
    instanceId: null,
    name: name || null,
    state: state || null,
    privateIp: null,
    publicIp: null,
    publicDns: null,
    platform: platform || null,
    iamInstanceProfileArn: null,
    ssmManaged: null,
    ssmOnline: null,
    ssmPingStatus: null,
    ssmLastPingDateTime: null,
    ssmAgentVersion: null,
    ssmPlatformName: null,
    ssmPlatformVersion: null,
    remediationStatus: null,
    manualInput: false,
    connectionMode: null,
    sshHost: null,
    sshUser: null,
    sshPort: null,
    sshPemPath: null,
    sshPemKeyName: null,
    runtimeSnapshot: null,
    lambdaFunctionName: null,
    lambdaFunctionArn: null,
    lambdaRuntime: null,
    lambdaHandler: null,
    lambdaRole: null,
    lambdaLastModified: null,
    lambdaState: null,
    lambdaPackageType: null,
    lambdaTimeoutSec: null,
    lambdaMemoryMb: null,
    lambdaVpcConfigured: null,
    albArn: null,
    albType: null,
    albScheme: null,
    albDnsName: null,
    albVpcId: null,
    albListenerPorts: null,
    targetGroupArn: null,
    targetGroupType: null,
    targetGroupPort: null,
    targetGroupProtocol: null,
    targetGroupVpcId: null,
    targetGroupLoadBalancers: null,
    asgName: null,
    asgDesiredCapacity: null,
    asgMinSize: null,
    asgMaxSize: null,
    asgInstanceCount: null,
    asgLaunchTemplate: null,
    rdsIdentifier: null,
    rdsEngine: null,
    rdsEngineVersion: null,
    rdsStatus: null,
    rdsMultiAz: null,
    rdsEndpoint: null,
    rdsStorageGb: null,
    elasticacheClusterId: null,
    elasticacheEngine: null,
    elasticacheEngineVersion: null,
    elasticacheNodeType: null,
    elasticacheStatus: null,
    elasticacheNumNodes: null,
    route53ZoneId: null,
    route53ZoneName: null,
    route53PrivateZone: null,
    route53RecordSetCount: null,
    route53CallerReference: null,
    vpcId: null,
    vpcCidr: null,
    vpcState: null,
    vpcIsDefault: null,
    subnetId: null,
    subnetCidr: null,
    subnetVpcId: null,
    subnetAz: null,
    subnetAvailableIps: null,
    securityGroupId: null,
    securityGroupVpcId: null,
    securityGroupIngressCount: null,
    securityGroupEgressCount: null,
    ecsClusterArn: null,
    ecsClusterName: null,
    ecsClusterStatus: null,
    ecsClusterRunningTasks: null,
    ecsClusterPendingTasks: null,
    ecsClusterActiveServices: null,
    ecsServiceArn: null,
    ecsServiceName: null,
    ecsServiceClusterArn: null,
    ecsServiceDesiredCount: null,
    ecsServiceRunningCount: null,
    ecsServicePendingCount: null,
    ecsServiceLaunchType: null,
    s3BucketName: null,
    s3BucketRegion: null,
    s3CreationDate: null,
    iamRoleName: null,
    iamRoleArn: null,
    iamRolePath: null,
    iamRoleCreatedAt: null,
    iamRoleLastUsedAt: null,
    kmsKeyId: null,
    kmsKeyArn: null,
    kmsKeyState: null,
    kmsKeyManager: null,
    kmsKeySpec: null,
    cloudwatchAlarmName: null,
    cloudwatchAlarmArn: null,
    cloudwatchAlarmState: null,
    cloudwatchAlarmNamespace: null,
    cloudwatchAlarmMetricName: null,
    cloudtrailTrailName: null,
    cloudtrailTrailArn: null,
    cloudtrailHomeRegion: null,
    cloudtrailMultiRegion: null,
    configRecorderName: null,
    configRecorderStatus: null,
    configDeliveryChannelName: null,
    configAllSupported: null,
    secretName: null,
    secretArn: null,
    secretRotationEnabled: null,
    secretLastRotatedDate: null,
    secretLastChangedDate: null,
    parameterName: null,
    parameterType: null,
    parameterTier: null,
    parameterVersion: null,
    parameterLastModifiedDate: null,
    ecrRepositoryName: null,
    ecrRepositoryArn: null,
    ecrImageTagMutability: null,
    ecrScanOnPush: null,
    ecrImageCount: null,
    dynamodbTableName: null,
    dynamodbTableArn: null,
    dynamodbTableStatus: null,
    dynamodbBillingMode: null,
    dynamodbItemCount: null,
    dynamodbTableSizeBytes: null,
    snsTopicArn: null,
    snsTopicName: null,
    eventbridgeBusName: null,
    eventbridgeBusArn: null,
    sqsQueueName: null,
    sqsQueueUrl: null,
    sqsQueueArn: null,
    sqsVisibilityTimeoutSec: null,
    acmCertificateArn: null,
    acmDomainName: null,
    acmCertificateStatus: null,
    acmCertificateType: null,
    acmNotBefore: null,
    acmNotAfter: null,
    acmIssuedAt: null,
    acmKeyAlgorithm: null,
    acmInUseByCount: null,
    kinesisStreamName: null,
    kinesisStreamArn: null,
    kinesisStreamStatus: null,
    kinesisOpenShardCount: null,
    kinesisRetentionHours: null,
    kinesisEncryptionType: null,
    kinesisStreamMode: null,
    mskClusterArn: null,
    mskClusterName: null,
    mskClusterState: null,
    mskKafkaVersion: null,
    mskBrokerNodeCount: null,
    mskStorageMode: null,
    budgetName: null,
    budgetType: null,
    budgetLimitAmount: null,
    budgetLimitUnit: null,
    budgetTimeUnit: null,
    costAnomalyId: null,
    costAnomalySeverity: null,
    costAnomalyImpact: null,
    costAnomalyStatus: null,
    costAnomalyService: null,
    ebsVolumeId: null,
    ebsVolumeType: null,
    ebsVolumeState: null,
    ebsAvailabilityZone: null,
    ebsSizeGb: null,
    ebsIops: null,
    ebsThroughputMbps: null,
    ebsEncrypted: null,
    ebsSnapshotId: null,
    ebsAttachmentCount: null,
    efsFileSystemId: null,
    efsFileSystemArn: null,
    efsLifeCycleState: null,
    efsPerformanceMode: null,
    efsThroughputMode: null,
    efsEncrypted: null,
    efsSizeBytes: null,
    efsProvisionedThroughputInMibps: null,
    eksClusterName: null,
    eksClusterArn: null,
    eksVersion: null,
    eksStatus: null,
    eksEndpoint: null,
    eksPlatformVersion: null,
    eksRoleArn: null,
    apiGatewayRestApiId: null,
    apiGatewayRestApiName: null,
    apiGatewayRestApiEndpointType: null,
    apiGatewayRestApiProtocol: null,
    apiGatewayRestApiCreatedDate: null,
    apiGatewayRestApiVersion: null,
    apiGatewayV2ApiId: null,
    apiGatewayV2ApiName: null,
    apiGatewayV2ProtocolType: null,
    apiGatewayV2ApiEndpoint: null,
    apiGatewayV2RouteSelectionExpression: null,
    apiGatewayV2CreatedDate: null,
    cloudfrontDistributionId: null,
    cloudfrontDistributionArn: null,
    cloudfrontDomainName: null,
    cloudfrontStatus: null,
    cloudfrontEnabled: null,
    cloudfrontPriceClass: null,
    cloudfrontHttpVersion: null,
    wafWebAclId: null,
    wafWebAclArn: null,
    wafWebAclName: null,
    wafWebAclDescription: null,
    wafWebAclScope: null,
    wafWebAclCapacity: null,
    shieldProtectionId: null,
    shieldProtectionArn: null,
    shieldProtectionName: null,
    shieldProtectedResourceArn: null,
    sfnStateMachineArn: null,
    sfnStateMachineName: null,
    sfnType: null,
    sfnCreationDate: null,
    cloudwatchLogGroupName: null,
    cloudwatchLogGroupArn: null,
    cloudwatchLogGroupStoredBytes: null,
    cloudwatchLogGroupRetentionDays: null,
    cloudwatchLogGroupMetricFilterCount: null,
    xrayGroupName: null,
    xrayGroupArn: null,
    xrayFilterExpression: null,
    xrayInsightsEnabled: null,
    inspector2FindingArn: null,
    inspector2FindingTitle: null,
    inspector2Severity: null,
    inspector2Status: null,
    inspector2ResourceType: null,
    redshiftClusterIdentifier: null,
    redshiftClusterNamespaceArn: null,
    redshiftNodeType: null,
    redshiftClusterStatus: null,
    redshiftClusterVersion: null,
    redshiftNumberOfNodes: null,
    redshiftEncrypted: null,
    redshiftEndpoint: null,
    opensearchDomainName: null,
    opensearchDomainArn: null,
    opensearchEngineVersion: null,
    opensearchEndpoint: null,
    opensearchInstanceType: null,
    opensearchInstanceCount: null,
    opensearchVpcId: null,
    opensearchDomainProcessing: null,
    organizationsAccountId: null,
    organizationsAccountName: null,
    organizationsAccountEmail: null,
    organizationsAccountStatus: null,
    organizationsAccountJoinedMethod: null,
    organizationsAccountJoinedTimestamp: null,
    controlTowerLandingZoneArn: null,
    controlTowerLandingZoneName: null,
    controlTowerLandingZoneStatus: null,
    controlTowerLatestAvailableVersion: null,
    controlTowerLandingZoneVersion: null
  };
}

function addEc2Record(regionRecords, plan, region, instance) {
  const record = baseInventoryRecord(
    plan,
    region,
    "ec2",
    "ec2",
    instance.InstanceId || null,
    getTagValue(instance.Tags, "Name"),
    instance.State && instance.State.Name ? instance.State.Name : null,
    instancePlatform(instance)
  );
  record.instanceId = instance.InstanceId || null;
  record.privateIp = instance.PrivateIpAddress || null;
  record.publicIp = instance.PublicIpAddress || null;
  record.publicDns = instance.PublicDnsName || null;
  record.iamInstanceProfileArn = instance.IamInstanceProfile && instance.IamInstanceProfile.Arn ? instance.IamInstanceProfile.Arn : null;
  record.ssmManaged = false;
  record.ssmOnline = false;
  regionRecords.push(record);
}

function addLambdaRecord(regionRecords, plan, region, fn) {
  const vpc = fn && fn.VpcConfig ? fn.VpcConfig : null;
  const record = baseInventoryRecord(
    plan,
    region,
    "lambda",
    "lambda",
    fn && fn.FunctionArn ? fn.FunctionArn : (fn && fn.FunctionName ? fn.FunctionName : null),
    fn && fn.FunctionName ? fn.FunctionName : null,
    fn && fn.State ? fn.State : null,
    "Lambda"
  );
  record.lambdaFunctionName = fn && fn.FunctionName ? fn.FunctionName : null;
  record.lambdaFunctionArn = fn && fn.FunctionArn ? fn.FunctionArn : null;
  record.lambdaRuntime = fn && fn.Runtime ? fn.Runtime : null;
  record.lambdaHandler = fn && fn.Handler ? fn.Handler : null;
  record.lambdaRole = fn && fn.Role ? fn.Role : null;
  record.lambdaLastModified = fn && fn.LastModified ? fn.LastModified : null;
  record.lambdaState = fn && fn.State ? fn.State : null;
  record.lambdaPackageType = fn && fn.PackageType ? fn.PackageType : null;
  record.lambdaTimeoutSec = fn && typeof fn.Timeout === "number" ? fn.Timeout : null;
  record.lambdaMemoryMb = fn && typeof fn.MemorySize === "number" ? fn.MemorySize : null;
  record.lambdaVpcConfigured = lambdaVpcConfigured(vpc);
  regionRecords.push(record);
}

function addAlbRecord(regionRecords, plan, region, lb) {
  const name = lb && lb.LoadBalancerName ? lb.LoadBalancerName : null;
  const arn = lb && lb.LoadBalancerArn ? lb.LoadBalancerArn : null;
  const state = lb && lb.State && lb.State.Code ? lb.State.Code : null;
  const record = baseInventoryRecord(plan, region, "alb", "elbv2", arn || name, name, state, "LoadBalancer");
  record.albArn = arn;
  record.albType = lb && lb.Type ? lb.Type : null;
  record.albScheme = lb && lb.Scheme ? lb.Scheme : null;
  record.albDnsName = lb && lb.DNSName ? lb.DNSName : null;
  record.albVpcId = lb && lb.VpcId ? lb.VpcId : null;
  record.albListenerPorts = null;
  regionRecords.push(record);
}

function addTargetGroupRecord(regionRecords, plan, region, tg) {
  const arn = tg && tg.TargetGroupArn ? tg.TargetGroupArn : null;
  const name = tg && tg.TargetGroupName ? tg.TargetGroupName : null;
  const record = baseInventoryRecord(plan, region, "target_group", "elbv2", arn || name, name, null, "TargetGroup");
  record.targetGroupArn = arn;
  record.targetGroupType = tg && tg.TargetType ? tg.TargetType : null;
  record.targetGroupPort = tg && typeof tg.Port === "number" ? tg.Port : null;
  record.targetGroupProtocol = tg && tg.Protocol ? tg.Protocol : null;
  record.targetGroupVpcId = tg && tg.VpcId ? tg.VpcId : null;
  const lbs = Array.isArray(tg && tg.LoadBalancerArns ? tg.LoadBalancerArns : null) ? tg.LoadBalancerArns : [];
  record.targetGroupLoadBalancers = lbs.length ? lbs.join(",") : null;
  regionRecords.push(record);
}

function addAsgRecord(regionRecords, plan, region, asg) {
  const name = asg && asg.AutoScalingGroupName ? asg.AutoScalingGroupName : null;
  const state = asg && asg.Status ? asg.Status : "InService";
  const record = baseInventoryRecord(plan, region, "asg", "autoscaling", name, name, state, "AutoScalingGroup");
  record.asgName = name;
  record.asgDesiredCapacity = asg && typeof asg.DesiredCapacity === "number" ? asg.DesiredCapacity : null;
  record.asgMinSize = asg && typeof asg.MinSize === "number" ? asg.MinSize : null;
  record.asgMaxSize = asg && typeof asg.MaxSize === "number" ? asg.MaxSize : null;
  record.asgInstanceCount = Array.isArray(asg && asg.Instances ? asg.Instances : null) ? asg.Instances.length : 0;
  record.asgLaunchTemplate = asg && asg.LaunchTemplate && asg.LaunchTemplate.LaunchTemplateName
    ? asg.LaunchTemplate.LaunchTemplateName
    : null;
  regionRecords.push(record);
}

function addRdsRecord(regionRecords, plan, region, db) {
  const identifier = db && db.DBInstanceIdentifier ? db.DBInstanceIdentifier : null;
  const arn = db && db.DBInstanceArn ? db.DBInstanceArn : identifier;
  const status = db && db.DBInstanceStatus ? db.DBInstanceStatus : null;
  const record = baseInventoryRecord(plan, region, "rds", "rds", arn, identifier, status, "RDS");
  record.rdsIdentifier = identifier;
  record.rdsEngine = db && db.Engine ? db.Engine : null;
  record.rdsEngineVersion = db && db.EngineVersion ? db.EngineVersion : null;
  record.rdsStatus = status;
  record.rdsMultiAz = db && typeof db.MultiAZ === "boolean" ? db.MultiAZ : null;
  record.rdsEndpoint = db && db.Endpoint && db.Endpoint.Address ? db.Endpoint.Address : null;
  record.rdsStorageGb = db && typeof db.AllocatedStorage === "number" ? db.AllocatedStorage : null;
  regionRecords.push(record);
}

function addElastiCacheRecord(regionRecords, plan, region, cluster) {
  const id = cluster && cluster.CacheClusterId ? cluster.CacheClusterId : null;
  const arn = cluster && cluster.ARN ? cluster.ARN : id;
  const status = cluster && cluster.CacheClusterStatus ? cluster.CacheClusterStatus : null;
  const record = baseInventoryRecord(plan, region, "elasticache", "elasticache", arn, id, status, "ElastiCache");
  record.elasticacheClusterId = id;
  record.elasticacheEngine = cluster && cluster.Engine ? cluster.Engine : null;
  record.elasticacheEngineVersion = cluster && cluster.EngineVersion ? cluster.EngineVersion : null;
  record.elasticacheNodeType = cluster && cluster.CacheNodeType ? cluster.CacheNodeType : null;
  record.elasticacheStatus = status;
  record.elasticacheNumNodes = cluster && typeof cluster.NumCacheNodes === "number" ? cluster.NumCacheNodes : null;
  regionRecords.push(record);
}

function addRoute53ZoneRecord(records, plan, zone, recordSetCount) {
  const zoneId = zone && zone.Id ? String(zone.Id).replace("/hostedzone/", "") : null;
  const zoneName = zone && zone.Name ? zone.Name : null;
  const privateZone = Boolean(zone && zone.Config && zone.Config.PrivateZone);
  const record = baseInventoryRecord(plan, "global", "route53_zone", "route53", zoneId || zoneName, zoneName, "active", "Route53");
  record.route53ZoneId = zoneId;
  record.route53ZoneName = zoneName;
  record.route53PrivateZone = privateZone;
  record.route53RecordSetCount = typeof recordSetCount === "number" ? recordSetCount : null;
  record.route53CallerReference = zone && zone.CallerReference ? zone.CallerReference : null;
  records.push(record);
}

function addVpcRecord(regionRecords, plan, region, vpc) {
  const vpcId = vpc && vpc.VpcId ? vpc.VpcId : null;
  const cidr = vpc && vpc.CidrBlock ? vpc.CidrBlock : null;
  const state = vpc && vpc.State ? vpc.State : null;
  const record = baseInventoryRecord(plan, region, "vpc", "ec2", vpcId, vpcId, state, "VPC");
  record.vpcId = vpcId;
  record.vpcCidr = cidr;
  record.vpcState = state;
  record.vpcIsDefault = vpc && typeof vpc.IsDefault === "boolean" ? vpc.IsDefault : null;
  regionRecords.push(record);
}

function addSubnetRecord(regionRecords, plan, region, subnet) {
  const subnetId = subnet && subnet.SubnetId ? subnet.SubnetId : null;
  const state = subnet && subnet.State ? subnet.State : null;
  const record = baseInventoryRecord(plan, region, "subnet", "ec2", subnetId, subnetId, state, "Subnet");
  record.subnetId = subnetId;
  record.subnetCidr = subnet && subnet.CidrBlock ? subnet.CidrBlock : null;
  record.subnetVpcId = subnet && subnet.VpcId ? subnet.VpcId : null;
  record.subnetAz = subnet && subnet.AvailabilityZone ? subnet.AvailabilityZone : null;
  record.subnetAvailableIps = subnet && typeof subnet.AvailableIpAddressCount === "number" ? subnet.AvailableIpAddressCount : null;
  regionRecords.push(record);
}

function addSecurityGroupRecord(regionRecords, plan, region, sg) {
  const groupId = sg && sg.GroupId ? sg.GroupId : null;
  const name = sg && sg.GroupName ? sg.GroupName : groupId;
  const record = baseInventoryRecord(plan, region, "security_group", "ec2", groupId, name, null, "SecurityGroup");
  record.securityGroupId = groupId;
  record.securityGroupVpcId = sg && sg.VpcId ? sg.VpcId : null;
  record.securityGroupIngressCount = Array.isArray(sg && sg.IpPermissions ? sg.IpPermissions : null) ? sg.IpPermissions.length : 0;
  record.securityGroupEgressCount = Array.isArray(sg && sg.IpPermissionsEgress ? sg.IpPermissionsEgress : null) ? sg.IpPermissionsEgress.length : 0;
  regionRecords.push(record);
}

function addEcsClusterRecord(regionRecords, plan, region, cluster) {
  const arn = cluster && cluster.clusterArn ? cluster.clusterArn : null;
  const name = cluster && cluster.clusterName ? cluster.clusterName : arn;
  const status = cluster && cluster.status ? cluster.status : null;
  const record = baseInventoryRecord(plan, region, "ecs_cluster", "ecs", arn || name, name, status, "ECSCluster");
  record.ecsClusterArn = arn;
  record.ecsClusterName = name;
  record.ecsClusterStatus = status;
  record.ecsClusterRunningTasks = cluster && typeof cluster.runningTasksCount === "number" ? cluster.runningTasksCount : null;
  record.ecsClusterPendingTasks = cluster && typeof cluster.pendingTasksCount === "number" ? cluster.pendingTasksCount : null;
  record.ecsClusterActiveServices = cluster && typeof cluster.activeServicesCount === "number" ? cluster.activeServicesCount : null;
  regionRecords.push(record);
}

function addEcsServiceRecord(regionRecords, plan, region, clusterArn, service) {
  const arn = service && service.serviceArn ? service.serviceArn : null;
  const name = service && service.serviceName ? service.serviceName : arn;
  const status = service && service.status ? service.status : null;
  const record = baseInventoryRecord(plan, region, "ecs_service", "ecs", arn || name, name, status, "ECSService");
  record.ecsServiceArn = arn;
  record.ecsServiceName = name;
  record.ecsServiceClusterArn = clusterArn || null;
  record.ecsServiceDesiredCount = service && typeof service.desiredCount === "number" ? service.desiredCount : null;
  record.ecsServiceRunningCount = service && typeof service.runningCount === "number" ? service.runningCount : null;
  record.ecsServicePendingCount = service && typeof service.pendingCount === "number" ? service.pendingCount : null;
  record.ecsServiceLaunchType = service && service.launchType ? service.launchType : null;
  regionRecords.push(record);
}

function addS3BucketRecord(records, plan, bucket, bucketRegion) {
  const name = bucket && bucket.Name ? bucket.Name : null;
  const record = baseInventoryRecord(plan, bucketRegion || "global", "s3_bucket", "s3", name, name, "active", "S3");
  record.s3BucketName = name;
  record.s3BucketRegion = bucketRegion || null;
  record.s3CreationDate = bucket && bucket.CreationDate ? String(bucket.CreationDate) : null;
  records.push(record);
}

function addIamRoleRecord(records, plan, role) {
  const arn = role && role.Arn ? role.Arn : null;
  const name = role && role.RoleName ? role.RoleName : arn;
  const record = baseInventoryRecord(plan, "global", "iam_role", "iam", arn || name, name, "active", "IAMRole");
  record.iamRoleName = name;
  record.iamRoleArn = arn;
  record.iamRolePath = role && role.Path ? role.Path : null;
  record.iamRoleCreatedAt = role && role.CreateDate ? String(role.CreateDate) : null;
  const lastUsed = role && role.RoleLastUsed && role.RoleLastUsed.LastUsedDate
    ? String(role.RoleLastUsed.LastUsedDate)
    : null;
  record.iamRoleLastUsedAt = lastUsed;
  records.push(record);
}

function addKmsKeyRecord(records, plan, region, keyId, metadata) {
  const arn = metadata && metadata.Arn ? metadata.Arn : null;
  const state = metadata && metadata.KeyState ? metadata.KeyState : null;
  const record = baseInventoryRecord(plan, region, "kms_key", "kms", arn || keyId, keyId, state, "KMSKey");
  record.kmsKeyId = keyId || null;
  record.kmsKeyArn = arn;
  record.kmsKeyState = state;
  record.kmsKeyManager = metadata && metadata.KeyManager ? metadata.KeyManager : null;
  record.kmsKeySpec = metadata && metadata.KeySpec ? metadata.KeySpec : null;
  records.push(record);
}

function addCloudWatchAlarmRecord(regionRecords, plan, region, alarm) {
  const name = alarm && alarm.AlarmName ? alarm.AlarmName : null;
  const arn = alarm && alarm.AlarmArn ? alarm.AlarmArn : name;
  const state = alarm && alarm.StateValue ? alarm.StateValue : null;
  const record = baseInventoryRecord(plan, region, "cloudwatch_alarm", "cloudwatch", arn, name, state, "CloudWatchAlarm");
  record.cloudwatchAlarmName = name;
  record.cloudwatchAlarmArn = arn;
  record.cloudwatchAlarmState = state;
  record.cloudwatchAlarmNamespace = alarm && alarm.Namespace ? alarm.Namespace : null;
  record.cloudwatchAlarmMetricName = alarm && alarm.MetricName ? alarm.MetricName : null;
  regionRecords.push(record);
}

function addCloudTrailRecord(records, plan, trail) {
  const name = trail && trail.Name ? trail.Name : null;
  const arn = trail && trail.TrailARN ? trail.TrailARN : name;
  const homeRegion = trail && trail.HomeRegion ? trail.HomeRegion : "global";
  const record = baseInventoryRecord(plan, homeRegion, "cloudtrail_trail", "cloudtrail", arn, name, "active", "CloudTrail");
  record.cloudtrailTrailName = name;
  record.cloudtrailTrailArn = arn;
  record.cloudtrailHomeRegion = homeRegion;
  record.cloudtrailMultiRegion = trail && typeof trail.IsMultiRegionTrail === "boolean" ? trail.IsMultiRegionTrail : null;
  records.push(record);
}

function addConfigRecorderRecord(regionRecords, plan, region, recorder, status, channel) {
  const name = recorder && recorder.name ? recorder.name : (recorder && recorder.name ? recorder.name : null);
  const record = baseInventoryRecord(plan, region, "config_recorder", "config", name, name, status || null, "ConfigRecorder");
  record.configRecorderName = name;
  record.configRecorderStatus = status || null;
  record.configDeliveryChannelName = channel && channel.name ? channel.name : null;
  record.configAllSupported = recorder && recorder.recordingGroup && typeof recorder.recordingGroup.allSupported === "boolean"
    ? recorder.recordingGroup.allSupported
    : null;
  regionRecords.push(record);
}

function addSecretRecord(regionRecords, plan, region, secret) {
  const arn = secret && secret.ARN ? secret.ARN : null;
  const name = secret && secret.Name ? secret.Name : arn;
  const record = baseInventoryRecord(plan, region, "secret", "secretsmanager", arn || name, name, "active", "Secret");
  record.secretName = name;
  record.secretArn = arn;
  record.secretRotationEnabled = secret && typeof secret.RotationEnabled === "boolean" ? secret.RotationEnabled : null;
  record.secretLastRotatedDate = secret && secret.LastRotatedDate ? String(secret.LastRotatedDate) : null;
  record.secretLastChangedDate = secret && secret.LastChangedDate ? String(secret.LastChangedDate) : null;
  regionRecords.push(record);
}

function addParameterRecord(regionRecords, plan, region, parameter) {
  const name = parameter && parameter.Name ? parameter.Name : null;
  const record = baseInventoryRecord(plan, region, "ssm_parameter", "ssm", name, name, "active", "SSMParameter");
  record.parameterName = name;
  record.parameterType = parameter && parameter.Type ? parameter.Type : null;
  record.parameterTier = parameter && parameter.Tier ? parameter.Tier : null;
  record.parameterVersion = parameter && typeof parameter.Version === "number" ? parameter.Version : null;
  record.parameterLastModifiedDate = parameter && parameter.LastModifiedDate ? String(parameter.LastModifiedDate) : null;
  regionRecords.push(record);
}

function addEcrRepositoryRecord(regionRecords, plan, region, repository, imageCount) {
  const arn = repository && repository.repositoryArn ? repository.repositoryArn : null;
  const name = repository && repository.repositoryName ? repository.repositoryName : arn;
  const record = baseInventoryRecord(plan, region, "ecr_repository", "ecr", arn || name, name, "active", "ECRRepository");
  record.ecrRepositoryName = name;
  record.ecrRepositoryArn = arn;
  record.ecrImageTagMutability = repository && repository.imageTagMutability ? repository.imageTagMutability : null;
  record.ecrScanOnPush = repository && repository.imageScanningConfiguration && typeof repository.imageScanningConfiguration.scanOnPush === "boolean"
    ? repository.imageScanningConfiguration.scanOnPush
    : null;
  record.ecrImageCount = typeof imageCount === "number" ? imageCount : null;
  regionRecords.push(record);
}

function addDynamoDbTableRecord(regionRecords, plan, region, table) {
  const arn = table && table.TableArn ? table.TableArn : null;
  const name = table && table.TableName ? table.TableName : arn;
  const status = table && table.TableStatus ? table.TableStatus : null;
  const record = baseInventoryRecord(plan, region, "dynamodb_table", "dynamodb", arn || name, name, status, "DynamoDBTable");
  record.dynamodbTableName = name;
  record.dynamodbTableArn = arn;
  record.dynamodbTableStatus = status;
  record.dynamodbBillingMode = table && table.BillingModeSummary && table.BillingModeSummary.BillingMode
    ? table.BillingModeSummary.BillingMode
    : "PROVISIONED";
  record.dynamodbItemCount = table && typeof table.ItemCount === "number" ? table.ItemCount : null;
  record.dynamodbTableSizeBytes = table && typeof table.TableSizeBytes === "number" ? table.TableSizeBytes : null;
  regionRecords.push(record);
}

function addSnsTopicRecord(regionRecords, plan, region, topicArn) {
  const arn = topicArn ? String(topicArn) : null;
  const name = arn ? arn.split(":").pop() : null;
  const record = baseInventoryRecord(plan, region, "sns_topic", "sns", arn || name, name, "active", "SNSTopic");
  record.snsTopicArn = arn;
  record.snsTopicName = name;
  regionRecords.push(record);
}

function addEventBridgeBusRecord(regionRecords, plan, region, bus) {
  const arn = bus && bus.Arn ? bus.Arn : null;
  const name = bus && bus.Name ? bus.Name : arn;
  const record = baseInventoryRecord(plan, region, "eventbridge_bus", "eventbridge", arn || name, name, "active", "EventBridgeBus");
  record.eventbridgeBusName = name;
  record.eventbridgeBusArn = arn;
  regionRecords.push(record);
}

function addSqsQueueRecord(regionRecords, plan, region, queueUrl, attrs) {
  const url = queueUrl ? String(queueUrl) : null;
  const name = url ? url.split("/").pop() : null;
  const arn = attrs && attrs.QueueArn ? attrs.QueueArn : null;
  const record = baseInventoryRecord(plan, region, "sqs_queue", "sqs", arn || url || name, name, "active", "SQSQueue");
  record.sqsQueueName = name;
  record.sqsQueueUrl = url;
  record.sqsQueueArn = arn;
  record.sqsVisibilityTimeoutSec = attrs && attrs.VisibilityTimeout != null ? Number(attrs.VisibilityTimeout) : null;
  regionRecords.push(record);
}

function addAcmCertificateRecord(regionRecords, plan, region, summary, certificate) {
  const arn = certificate && certificate.CertificateArn
    ? certificate.CertificateArn
    : (summary && summary.CertificateArn ? summary.CertificateArn : null);
  const domainName = certificate && certificate.DomainName
    ? certificate.DomainName
    : (summary && summary.DomainName ? summary.DomainName : null);
  const status = certificate && certificate.Status
    ? certificate.Status
    : (summary && summary.Status ? summary.Status : null);
  const record = baseInventoryRecord(plan, region, "acm_certificate", "acm", arn || domainName, domainName, status, "ACMCertificate");
  record.acmCertificateArn = arn;
  record.acmDomainName = domainName;
  record.acmCertificateStatus = status;
  record.acmCertificateType = certificate && certificate.Type
    ? certificate.Type
    : (summary && summary.Type ? summary.Type : null);
  record.acmNotBefore = certificate && certificate.NotBefore ? String(certificate.NotBefore) : null;
  record.acmNotAfter = certificate && certificate.NotAfter ? String(certificate.NotAfter) : null;
  record.acmIssuedAt = certificate && certificate.IssuedAt ? String(certificate.IssuedAt) : null;
  record.acmKeyAlgorithm = certificate && certificate.KeyAlgorithm
    ? certificate.KeyAlgorithm
    : (summary && summary.KeyAlgorithm ? summary.KeyAlgorithm : null);
  record.acmInUseByCount = Array.isArray(certificate && certificate.InUseBy ? certificate.InUseBy : null)
    ? certificate.InUseBy.length
    : null;
  regionRecords.push(record);
}

function addKinesisStreamRecord(regionRecords, plan, region, streamName, summary) {
  const name = streamName ? String(streamName) : (summary && summary.StreamName ? String(summary.StreamName) : null);
  const arn = summary && summary.StreamARN ? summary.StreamARN : null;
  const status = summary && summary.StreamStatus ? summary.StreamStatus : null;
  const record = baseInventoryRecord(plan, region, "kinesis_stream", "kinesis", arn || name, name, status, "KinesisStream");
  record.kinesisStreamName = name;
  record.kinesisStreamArn = arn;
  record.kinesisStreamStatus = status;
  record.kinesisOpenShardCount = summary && typeof summary.OpenShardCount === "number"
    ? summary.OpenShardCount
    : null;
  record.kinesisRetentionHours = summary && typeof summary.RetentionPeriodHours === "number"
    ? summary.RetentionPeriodHours
    : null;
  record.kinesisEncryptionType = summary && summary.EncryptionType ? summary.EncryptionType : null;
  record.kinesisStreamMode = summary && summary.StreamModeDetails && summary.StreamModeDetails.StreamMode
    ? summary.StreamModeDetails.StreamMode
    : null;
  regionRecords.push(record);
}

function addMskClusterRecord(regionRecords, plan, region, cluster) {
  const arn = cluster && cluster.ClusterArn ? cluster.ClusterArn : null;
  const name = cluster && cluster.ClusterName ? cluster.ClusterName : arn;
  const state = cluster && cluster.State ? cluster.State : null;
  const record = baseInventoryRecord(plan, region, "msk_cluster", "kafka", arn || name, name, state, "MSKCluster");
  record.mskClusterArn = arn;
  record.mskClusterName = name;
  record.mskClusterState = state;
  record.mskKafkaVersion = cluster && cluster.CurrentBrokerSoftwareInfo && cluster.CurrentBrokerSoftwareInfo.KafkaVersion
    ? cluster.CurrentBrokerSoftwareInfo.KafkaVersion
    : (cluster && cluster.KafkaVersion ? cluster.KafkaVersion : null);
  record.mskBrokerNodeCount = cluster && typeof cluster.NumberOfBrokerNodes === "number"
    ? cluster.NumberOfBrokerNodes
    : null;
  record.mskStorageMode = cluster && cluster.StorageMode ? cluster.StorageMode : null;
  regionRecords.push(record);
}

function addBudgetRecord(records, plan, budget) {
  const name = budget && budget.BudgetName ? budget.BudgetName : null;
  const record = baseInventoryRecord(plan, "global", "budget", "budgets", name, name, "active", "Budget");
  record.budgetName = name;
  record.budgetType = budget && budget.BudgetType ? budget.BudgetType : null;
  record.budgetLimitAmount = budget && budget.BudgetLimit && budget.BudgetLimit.Amount ? Number(budget.BudgetLimit.Amount) : null;
  record.budgetLimitUnit = budget && budget.BudgetLimit && budget.BudgetLimit.Unit ? budget.BudgetLimit.Unit : null;
  record.budgetTimeUnit = budget && budget.TimeUnit ? budget.TimeUnit : null;
  records.push(record);
}

function addCostAnomalyRecord(records, plan, anomaly) {
  const id = anomaly && anomaly.AnomalyId ? anomaly.AnomalyId : null;
  const severity = anomaly && anomaly.Impact && anomaly.Impact.TotalImpact
    ? Number(anomaly.Impact.TotalImpact)
    : null;
  const service = anomaly && anomaly.RootCauses && anomaly.RootCauses.length && anomaly.RootCauses[0].Service
    ? anomaly.RootCauses[0].Service
    : null;
  const status = anomaly && anomaly.MonitorArn ? "detected" : "unknown";
  const record = baseInventoryRecord(plan, "global", "cost_anomaly", "costexplorer", id, id, status, "CostAnomaly");
  record.costAnomalyId = id;
  record.costAnomalySeverity = anomaly && anomaly.Severity ? anomaly.Severity : null;
  record.costAnomalyImpact = severity;
  record.costAnomalyStatus = status;
  record.costAnomalyService = service;
  records.push(record);
}

function addEbsVolumeRecord(regionRecords, plan, region, volume) {
  const volumeId = volume && volume.VolumeId ? volume.VolumeId : null;
  const state = volume && volume.State ? volume.State : null;
  const record = baseInventoryRecord(plan, region, "ebs_volume", "ec2", volumeId, volumeId, state, "EBSVolume");
  record.ebsVolumeId = volumeId;
  record.ebsVolumeType = volume && volume.VolumeType ? volume.VolumeType : null;
  record.ebsVolumeState = state;
  record.ebsAvailabilityZone = volume && volume.AvailabilityZone ? volume.AvailabilityZone : null;
  record.ebsSizeGb = volume && typeof volume.Size === "number" ? volume.Size : null;
  record.ebsIops = volume && typeof volume.Iops === "number" ? volume.Iops : null;
  record.ebsThroughputMbps = volume && typeof volume.Throughput === "number" ? volume.Throughput : null;
  record.ebsEncrypted = volume && typeof volume.Encrypted === "boolean" ? volume.Encrypted : null;
  record.ebsSnapshotId = volume && volume.SnapshotId ? volume.SnapshotId : null;
  record.ebsAttachmentCount = Array.isArray(volume && volume.Attachments ? volume.Attachments : null) ? volume.Attachments.length : 0;
  regionRecords.push(record);
}

function addEfsFileSystemRecord(regionRecords, plan, region, fsItem) {
  const fsId = fsItem && fsItem.FileSystemId ? fsItem.FileSystemId : null;
  const arn = fsItem && fsItem.FileSystemArn ? fsItem.FileSystemArn : null;
  const state = fsItem && fsItem.LifeCycleState ? fsItem.LifeCycleState : null;
  const record = baseInventoryRecord(plan, region, "efs_filesystem", "efs", arn || fsId, fsId, state, "EFSFileSystem");
  record.efsFileSystemId = fsId;
  record.efsFileSystemArn = arn;
  record.efsLifeCycleState = state;
  record.efsPerformanceMode = fsItem && fsItem.PerformanceMode ? fsItem.PerformanceMode : null;
  record.efsThroughputMode = fsItem && fsItem.ThroughputMode ? fsItem.ThroughputMode : null;
  record.efsEncrypted = fsItem && typeof fsItem.Encrypted === "boolean" ? fsItem.Encrypted : null;
  record.efsSizeBytes = fsItem && fsItem.SizeInBytes && typeof fsItem.SizeInBytes.Value === "number" ? fsItem.SizeInBytes.Value : null;
  record.efsProvisionedThroughputInMibps = fsItem && typeof fsItem.ProvisionedThroughputInMibps === "number"
    ? fsItem.ProvisionedThroughputInMibps
    : null;
  regionRecords.push(record);
}

function addEksClusterRecord(regionRecords, plan, region, cluster) {
  const arn = cluster && cluster.arn ? cluster.arn : null;
  const name = cluster && cluster.name ? cluster.name : arn;
  const status = cluster && cluster.status ? cluster.status : null;
  const record = baseInventoryRecord(plan, region, "eks_cluster", "eks", arn || name, name, status, "EKSCluster");
  record.eksClusterName = name;
  record.eksClusterArn = arn;
  record.eksVersion = cluster && cluster.version ? cluster.version : null;
  record.eksStatus = status;
  record.eksEndpoint = cluster && cluster.endpoint ? cluster.endpoint : null;
  record.eksPlatformVersion = cluster && cluster.platformVersion ? cluster.platformVersion : null;
  record.eksRoleArn = cluster && cluster.roleArn ? cluster.roleArn : null;
  regionRecords.push(record);
}

function addApiGatewayRestApiRecord(regionRecords, plan, region, api) {
  const id = api && api.id ? api.id : null;
  const name = api && api.name ? api.name : id;
  const record = baseInventoryRecord(plan, region, "apigateway_rest_api", "apigateway", id, name, "active", "ApiGatewayRestApi");
  const endpointTypes = Array.isArray(api && api.endpointConfiguration && api.endpointConfiguration.types ? api.endpointConfiguration.types : null)
    ? api.endpointConfiguration.types
    : [];
  record.apiGatewayRestApiId = id;
  record.apiGatewayRestApiName = name;
  record.apiGatewayRestApiEndpointType = endpointTypes.length ? endpointTypes.join(",") : null;
  record.apiGatewayRestApiProtocol = "REST";
  record.apiGatewayRestApiCreatedDate = api && api.createdDate ? String(api.createdDate) : null;
  record.apiGatewayRestApiVersion = api && api.version ? api.version : null;
  regionRecords.push(record);
}

function addApiGatewayV2ApiRecord(regionRecords, plan, region, api) {
  const id = api && api.ApiId ? api.ApiId : null;
  const name = api && api.Name ? api.Name : id;
  const protocol = api && api.ProtocolType ? api.ProtocolType : null;
  const state = protocol || "active";
  const record = baseInventoryRecord(plan, region, "apigatewayv2_api", "apigatewayv2", id, name, state, "ApiGatewayV2Api");
  record.apiGatewayV2ApiId = id;
  record.apiGatewayV2ApiName = name;
  record.apiGatewayV2ProtocolType = protocol;
  record.apiGatewayV2ApiEndpoint = api && api.ApiEndpoint ? api.ApiEndpoint : null;
  record.apiGatewayV2RouteSelectionExpression = api && api.RouteSelectionExpression ? api.RouteSelectionExpression : null;
  record.apiGatewayV2CreatedDate = api && api.CreatedDate ? String(api.CreatedDate) : null;
  regionRecords.push(record);
}

function addCloudFrontDistributionRecord(records, plan, distribution) {
  const id = distribution && distribution.Id ? distribution.Id : null;
  const arn = distribution && distribution.ARN ? distribution.ARN : null;
  const domainName = distribution && distribution.DomainName ? distribution.DomainName : null;
  const status = distribution && distribution.Status ? distribution.Status : null;
  const record = baseInventoryRecord(plan, "global", "cloudfront_distribution", "cloudfront", arn || id || domainName, id || domainName, status, "CloudFrontDistribution");
  record.cloudfrontDistributionId = id;
  record.cloudfrontDistributionArn = arn;
  record.cloudfrontDomainName = domainName;
  record.cloudfrontStatus = status;
  record.cloudfrontEnabled = distribution && typeof distribution.Enabled === "boolean" ? distribution.Enabled : null;
  record.cloudfrontPriceClass = distribution && distribution.PriceClass ? distribution.PriceClass : null;
  record.cloudfrontHttpVersion = distribution && distribution.HttpVersion ? distribution.HttpVersion : null;
  records.push(record);
}

function addWafWebAclRecord(regionRecords, plan, region, webAcl, scope) {
  const id = webAcl && webAcl.Id ? webAcl.Id : null;
  const arn = webAcl && webAcl.ARN ? webAcl.ARN : null;
  const name = webAcl && webAcl.Name ? webAcl.Name : id;
  const record = baseInventoryRecord(plan, region, "waf_web_acl", "wafv2", arn || id || name, name, "active", "WAFWebACL");
  record.wafWebAclId = id;
  record.wafWebAclArn = arn;
  record.wafWebAclName = name;
  record.wafWebAclDescription = webAcl && webAcl.Description ? webAcl.Description : null;
  record.wafWebAclScope = scope || null;
  record.wafWebAclCapacity = webAcl && typeof webAcl.Capacity === "number" ? webAcl.Capacity : null;
  regionRecords.push(record);
}

function addShieldProtectionRecord(records, plan, protection) {
  const id = protection && protection.Id ? protection.Id : null;
  const arn = protection && protection.ProtectionArn ? protection.ProtectionArn : null;
  const name = protection && protection.Name ? protection.Name : id;
  const record = baseInventoryRecord(plan, "global", "shield_protection", "shield", arn || id || name, name, "active", "ShieldProtection");
  record.shieldProtectionId = id;
  record.shieldProtectionArn = arn;
  record.shieldProtectionName = name;
  record.shieldProtectedResourceArn = protection && protection.ResourceArn ? protection.ResourceArn : null;
  records.push(record);
}

function addStepFunctionsStateMachineRecord(regionRecords, plan, region, stateMachine) {
  const arn = stateMachine && stateMachine.stateMachineArn ? stateMachine.stateMachineArn : null;
  const name = stateMachine && stateMachine.name ? stateMachine.name : arn;
  const type = stateMachine && stateMachine.type ? stateMachine.type : null;
  const record = baseInventoryRecord(plan, region, "sfn_state_machine", "sfn", arn || name, name, type || "active", "StepFunctionsStateMachine");
  record.sfnStateMachineArn = arn;
  record.sfnStateMachineName = name;
  record.sfnType = type;
  record.sfnCreationDate = stateMachine && stateMachine.creationDate ? String(stateMachine.creationDate) : null;
  regionRecords.push(record);
}

function addCloudWatchLogGroupRecord(regionRecords, plan, region, logGroup) {
  const name = logGroup && logGroup.logGroupName ? logGroup.logGroupName : null;
  const arn = logGroup && logGroup.arn ? logGroup.arn : null;
  const record = baseInventoryRecord(plan, region, "cloudwatch_log_group", "cloudwatchlogs", arn || name, name, "active", "CloudWatchLogGroup");
  record.cloudwatchLogGroupName = name;
  record.cloudwatchLogGroupArn = arn;
  record.cloudwatchLogGroupStoredBytes = logGroup && typeof logGroup.storedBytes === "number" ? logGroup.storedBytes : null;
  record.cloudwatchLogGroupRetentionDays = logGroup && typeof logGroup.retentionInDays === "number" ? logGroup.retentionInDays : null;
  record.cloudwatchLogGroupMetricFilterCount = logGroup && typeof logGroup.metricFilterCount === "number" ? logGroup.metricFilterCount : null;
  regionRecords.push(record);
}

function addXrayGroupRecord(regionRecords, plan, region, group) {
  const arn = group && group.GroupARN ? group.GroupARN : null;
  const name = group && group.GroupName ? group.GroupName : arn;
  const record = baseInventoryRecord(plan, region, "xray_group", "xray", arn || name, name, "active", "XRayGroup");
  record.xrayGroupName = name;
  record.xrayGroupArn = arn;
  record.xrayFilterExpression = group && group.FilterExpression ? group.FilterExpression : null;
  record.xrayInsightsEnabled = group && group.InsightsConfiguration && typeof group.InsightsConfiguration.InsightsEnabled === "boolean"
    ? group.InsightsConfiguration.InsightsEnabled
    : null;
  regionRecords.push(record);
}

function addInspector2FindingRecord(regionRecords, plan, region, finding) {
  const arn = finding && finding.findingArn ? finding.findingArn : null;
  const title = finding && finding.title ? finding.title : arn;
  const status = finding && finding.status ? finding.status : null;
  const record = baseInventoryRecord(plan, region, "inspector2_finding", "inspector2", arn || title, title, status, "Inspector2Finding");
  record.inspector2FindingArn = arn;
  record.inspector2FindingTitle = title;
  record.inspector2Severity = finding && finding.severity ? finding.severity : null;
  record.inspector2Status = status;
  record.inspector2ResourceType = finding && Array.isArray(finding.resources) && finding.resources.length && finding.resources[0].type
    ? finding.resources[0].type
    : null;
  regionRecords.push(record);
}

function addRedshiftClusterRecord(regionRecords, plan, region, cluster) {
  const id = cluster && cluster.ClusterIdentifier ? cluster.ClusterIdentifier : null;
  const arn = cluster && cluster.ClusterNamespaceArn ? cluster.ClusterNamespaceArn : id;
  const status = cluster && cluster.ClusterStatus ? cluster.ClusterStatus : null;
  const record = baseInventoryRecord(plan, region, "redshift_cluster", "redshift", arn || id, id, status, "RedshiftCluster");
  record.redshiftClusterIdentifier = id;
  record.redshiftClusterNamespaceArn = cluster && cluster.ClusterNamespaceArn ? cluster.ClusterNamespaceArn : null;
  record.redshiftNodeType = cluster && cluster.NodeType ? cluster.NodeType : null;
  record.redshiftClusterStatus = status;
  record.redshiftClusterVersion = cluster && cluster.ClusterVersion ? cluster.ClusterVersion : null;
  record.redshiftNumberOfNodes = cluster && typeof cluster.NumberOfNodes === "number" ? cluster.NumberOfNodes : null;
  record.redshiftEncrypted = cluster && typeof cluster.Encrypted === "boolean" ? cluster.Encrypted : null;
  record.redshiftEndpoint = cluster && cluster.Endpoint && cluster.Endpoint.Address ? cluster.Endpoint.Address : null;
  regionRecords.push(record);
}

function addOpenSearchDomainRecord(regionRecords, plan, region, domainStatus) {
  const arn = domainStatus && domainStatus.ARN ? domainStatus.ARN : null;
  const name = domainStatus && domainStatus.DomainName ? domainStatus.DomainName : arn;
  const status = domainStatus && typeof domainStatus.Processing === "boolean"
    ? (domainStatus.Processing ? "processing" : "active")
    : "unknown";
  const record = baseInventoryRecord(plan, region, "opensearch_domain", "opensearch", arn || name, name, status, "OpenSearchDomain");
  record.opensearchDomainName = name;
  record.opensearchDomainArn = arn;
  record.opensearchEngineVersion = domainStatus && domainStatus.EngineVersion ? domainStatus.EngineVersion : null;
  record.opensearchEndpoint = domainStatus && domainStatus.Endpoint
    ? domainStatus.Endpoint
    : (domainStatus && domainStatus.Endpoints && domainStatus.Endpoints.vpc ? domainStatus.Endpoints.vpc : null);
  record.opensearchInstanceType = domainStatus && domainStatus.ClusterConfig && domainStatus.ClusterConfig.InstanceType
    ? domainStatus.ClusterConfig.InstanceType
    : null;
  record.opensearchInstanceCount = domainStatus && domainStatus.ClusterConfig && typeof domainStatus.ClusterConfig.InstanceCount === "number"
    ? domainStatus.ClusterConfig.InstanceCount
    : null;
  record.opensearchVpcId = domainStatus && domainStatus.VPCOptions && domainStatus.VPCOptions.VPCId ? domainStatus.VPCOptions.VPCId : null;
  record.opensearchDomainProcessing = domainStatus && typeof domainStatus.Processing === "boolean" ? domainStatus.Processing : null;
  regionRecords.push(record);
}

function addOrganizationsAccountRecord(records, plan, account) {
  const accountId = account && account.Id ? account.Id : null;
  const arn = account && account.Arn ? account.Arn : accountId;
  const name = account && account.Name ? account.Name : accountId;
  const status = account && (account.State || account.Status) ? (account.State || account.Status) : null;
  const record = baseInventoryRecord(plan, "global", "organizations_account", "organizations", arn || accountId, name, status, "OrganizationsAccount");
  record.organizationsAccountId = accountId;
  record.organizationsAccountName = name;
  record.organizationsAccountEmail = account && account.Email ? account.Email : null;
  record.organizationsAccountStatus = status;
  record.organizationsAccountJoinedMethod = account && account.JoinedMethod ? account.JoinedMethod : null;
  record.organizationsAccountJoinedTimestamp = account && account.JoinedTimestamp ? String(account.JoinedTimestamp) : null;
  records.push(record);
}

function addControlTowerLandingZoneRecord(records, plan, zone) {
  const arn = zone && zone.arn ? zone.arn : (zone && zone.Arn ? zone.Arn : null);
  const name = zone && zone.name ? zone.name : (zone && zone.Name ? zone.Name : arn);
  const status = zone && zone.status ? zone.status : (zone && zone.Status ? zone.Status : null);
  const record = baseInventoryRecord(plan, "global", "controltower_landing_zone", "controltower", arn || name, name, status, "ControlTowerLandingZone");
  record.controlTowerLandingZoneArn = arn;
  record.controlTowerLandingZoneName = name;
  record.controlTowerLandingZoneStatus = status;
  record.controlTowerLatestAvailableVersion = zone && zone.latestAvailableVersion
    ? zone.latestAvailableVersion
    : (zone && zone.LatestAvailableVersion ? zone.LatestAvailableVersion : null);
  record.controlTowerLandingZoneVersion = zone && zone.version ? zone.version : (zone && zone.Version ? zone.Version : null);
  records.push(record);
}

function normalizeManualRecord(config, entry, index) {
  const profile = asText(pickField(entry, ["profile", "awsProfile", "profileName"])) || "manual";
  const accountId = asText(pickField(entry, ["accountId", "account", "accountNumber"])) || "manual";
  const region = asText(pickField(entry, ["region", "awsRegion"])) || (config.regions && config.regions.length ? config.regions[0] : baseRegion());

  const instanceId = asText(pickField(entry, ["instanceId", "instance", "id", "serverId"]));
  const publicIp = asText(pickField(entry, ["publicIp", "publicIpv4", "ip", "ipAddress"]));
  const privateIp = asText(pickField(entry, ["privateIp", "privateIpv4", "privateAddress"]));
  const publicDns = asText(pickField(entry, ["publicDns", "dns", "publicHostname"]));
  const host = asText(pickField(entry, ["host", "hostname", "address", "target", "endpoint", "sshHost"]))
    || publicIp
    || publicDns
    || privateIp;
  const name = asText(pickField(entry, ["name", "serverName", "displayName"])) || host || instanceId || `manual-${index + 1}`;
  const state = asText(pickField(entry, ["state", "status"])) || "unknown";
  const platform = asText(pickField(entry, ["platform", "os", "osType"])) || "Linux/UNIX";
  const iamInstanceProfileArn = asText(pickField(entry, ["iamInstanceProfileArn", "instanceProfileArn"]));
  const pemPathRaw = asText(pickField(entry, ["pemPath", "pemFile", "keyPath", "privateKeyPath"]));
  const pemKeyName = asText(pickField(entry, ["pemKeyName", "keyName"]));
  const sshUser = asText(pickField(entry, ["sshUser", "user", "username"])) || config.sshUser;
  const sshPort = asInt(pickField(entry, ["sshPort", "port"])) || config.sshPort;
  const sshProxyJump = asText(pickField(entry, ["proxyJump", "sshProxyJump", "jump", "jumpHost"])) || asText(config.sshProxyJump);
  const sshBastionHost = asText(pickField(entry, ["bastionHost", "sshBastionHost"])) || asText(config.sshBastionHost);
  const sshBastionUser = asText(pickField(entry, ["bastionUser", "sshBastionUser"])) || asText(config.sshBastionUser) || config.sshUser;
  const sshBastionPort = asInt(pickField(entry, ["bastionPort", "sshBastionPort"])) || config.sshBastionPort || 22;
  const bastionPemPathRaw = asText(pickField(entry, ["bastionPemPath", "sshBastionPemPath", "bastionKeyPath", "jumpPemPath"]));
  const ssmManaged = asBool(pickField(entry, ["ssmManaged", "isSsmManaged"]));
  const ssmOnline = asBool(pickField(entry, ["ssmOnline", "isSsmOnline", "online"]));
  const resourceId = instanceId || host || name || `manual-${index + 1}`;

  const plan = { profileLabel: profile, accountId };
  const record = baseInventoryRecord(plan, region, "ec2", "ec2", resourceId, name, state, platform);
  record.instanceId = instanceId || resourceId;
  record.privateIp = privateIp;
  record.publicIp = publicIp;
  record.publicDns = publicDns;
  record.iamInstanceProfileArn = iamInstanceProfileArn;
  record.ssmManaged = ssmManaged == null ? false : ssmManaged;
  record.ssmOnline = ssmOnline == null ? false : ssmOnline;
  record.manualInput = true;
  record.connectionMode = sshProxyJump || sshBastionHost ? "ssh-proxyjump" : "ssh-pem";
  record.sshHost = host;
  record.sshUser = sshUser;
  record.sshPort = sshPort;
  record.sshProxyJump = sshProxyJump;
  record.sshBastionHost = sshBastionHost;
  record.sshBastionUser = sshBastionUser;
  record.sshBastionPort = sshBastionPort;
  record.sshBastionPemPath = bastionPemPathRaw
    ? path.resolve(expandHome(bastionPemPathRaw))
    : (config.sshBastionPemPath || null);
  record.sshPemPath = pemPathRaw ? path.resolve(expandHome(pemPathRaw)) : null;
  record.sshPemKeyName = pemKeyName;
  return record;
}

async function collectManualInventory(config, warnings, requiredActions) {
  const stats = {
    profiles: 0,
    regions: 0,
    regionErrors: 0,
    instancesScanned: 0,
    lambdaFunctionsScanned: 0,
    loadBalancersScanned: 0,
    targetGroupsScanned: 0,
    autoScalingGroupsScanned: 0,
    rdsInstancesScanned: 0,
    elasticacheClustersScanned: 0,
    route53ZonesScanned: 0,
    vpcsScanned: 0,
    subnetsScanned: 0,
    securityGroupsScanned: 0,
    ecsClustersScanned: 0,
    ecsServicesScanned: 0,
    s3BucketsScanned: 0,
    iamRolesScanned: 0,
    kmsKeysScanned: 0,
    cloudwatchAlarmsScanned: 0,
    cloudtrailTrailsScanned: 0,
    configRecordersScanned: 0,
    secretsScanned: 0,
    parametersScanned: 0,
    ecrRepositoriesScanned: 0,
    dynamodbTablesScanned: 0,
    snsTopicsScanned: 0,
    eventbridgeBusesScanned: 0,
    sqsQueuesScanned: 0,
    acmCertificatesScanned: 0,
    kinesisStreamsScanned: 0,
    mskClustersScanned: 0,
    budgetsScanned: 0,
    costAnomaliesScanned: 0,
    remediationAttempts: 0,
    remediationChanged: 0,
    manualServersScanned: 0,
    manualServersLoaded: 0
  };
  const records = [];
  const rows = loadManualServerEntries(config.manualServerListPath);
  stats.manualServersScanned = rows.length;
  const profileSet = new Set();
  const regionSet = new Set();
  const instanceFilter = config.instanceIds ? new Set(config.instanceIds) : null;

  if (!rows.length) {
    pushRequiredAction(requiredActions, {
      code: "MANUAL_SERVER_LIST_EMPTY",
      message: "manual-server-list file is empty.",
      hint: "Provide JSON/CSV rows with at least host/publicIp/privateIp and optional pemPath."
    });
    return { records, stats };
  }

  rows.forEach((entry, index) => {
    if (!entry || typeof entry !== "object") {
      warnings.push(`manual-server-list row ${index + 1} is not an object; skipped.`);
      return;
    }

    stats.instancesScanned += 1;
    const record = normalizeManualRecord(config, entry, index);

    if (instanceFilter && !instanceFilter.has(record.instanceId)) {
      return;
    }
    if (config.publicOnly && !record.publicIp) {
      return;
    }

    if (!record.sshHost) {
      pushRequiredAction(requiredActions, {
        code: "MANUAL_SERVER_HOST_REQUIRED",
        message: `No SSH host could be resolved for manual record '${record.instanceId}'.`,
        hint: "Set host/publicIp/privateIp/publicDns in manual server list."
      });
    }

    if (record.sshPemPath && !fs.existsSync(record.sshPemPath)) {
      pushRequiredAction(requiredActions, {
        code: "PEM_KEY_NOT_FOUND",
        message: `Configured PEM key not found: ${record.sshPemPath}`,
        hint: "Fix pemPath in manual server list."
      });
    }

    profileSet.add(record.profile || "manual");
    regionSet.add(record.region || "unknown");
    records.push(record);
  });

  stats.manualServersLoaded = records.length;
  stats.profiles = profileSet.size || 1;
  stats.regions = regionSet.size || 1;

  if (!records.length) {
    warnings.push("manual-server-list produced zero records after filters.");
  }
  return { records, stats };
}

async function collectInventory(config, plans, warnings, requiredActions) {
  const {
    ec2,
    ssm,
    lambda,
    elbv2,
    autoScaling,
    rds,
    elasticache,
    route53,
    ecs,
    s3,
    iam,
    kms,
    cloudwatch,
    cloudtrail,
    configservice,
    secretsmanager,
    ecr,
    dynamodb,
    sns,
    eventbridge,
    sqs,
    acm,
    kinesis,
    kafka,
    budgets,
    efs,
    eks,
    apigateway,
    apigatewayv2,
    cloudfront,
    wafv2,
    shield,
    sfn,
    cloudwatchlogs,
    xray,
    inspector2,
    redshift,
    opensearch,
    organizations,
    controltower,
    costexplorer
  } = loadAwsModules();
  const stats = {
    profiles: 0,
    regions: 0,
    regionErrors: 0,
    instancesScanned: 0,
    lambdaFunctionsScanned: 0,
    loadBalancersScanned: 0,
    targetGroupsScanned: 0,
    autoScalingGroupsScanned: 0,
    rdsInstancesScanned: 0,
    elasticacheClustersScanned: 0,
    route53ZonesScanned: 0,
    vpcsScanned: 0,
    subnetsScanned: 0,
    securityGroupsScanned: 0,
    ecsClustersScanned: 0,
    ecsServicesScanned: 0,
    s3BucketsScanned: 0,
    iamRolesScanned: 0,
    kmsKeysScanned: 0,
    cloudwatchAlarmsScanned: 0,
    cloudtrailTrailsScanned: 0,
    configRecordersScanned: 0,
    secretsScanned: 0,
    parametersScanned: 0,
    ecrRepositoriesScanned: 0,
    dynamodbTablesScanned: 0,
    snsTopicsScanned: 0,
    eventbridgeBusesScanned: 0,
    sqsQueuesScanned: 0,
    acmCertificatesScanned: 0,
    kinesisStreamsScanned: 0,
    mskClustersScanned: 0,
    budgetsScanned: 0,
    costAnomaliesScanned: 0,
    ebsVolumesScanned: 0,
    efsFileSystemsScanned: 0,
    eksClustersScanned: 0,
    apiGatewayRestApisScanned: 0,
    apiGatewayV2ApisScanned: 0,
    cloudFrontDistributionsScanned: 0,
    wafWebAclsScanned: 0,
    shieldProtectionsScanned: 0,
    stepFunctionsScanned: 0,
    cloudwatchLogGroupsScanned: 0,
    xrayGroupsScanned: 0,
    inspector2FindingsScanned: 0,
    redshiftClustersScanned: 0,
    opensearchDomainsScanned: 0,
    organizationsAccountsScanned: 0,
    controlTowerLandingZonesScanned: 0,
    remediationAttempts: 0,
    remediationChanged: 0,
    manualServersScanned: 0,
    manualServersLoaded: 0
  };
  const records = [];

  const instanceFilter = config.instanceIds ? new Set(config.instanceIds) : null;

  for (const plan of plans) {
    stats.profiles += 1;
    for (const region of plan.regions) {
      stats.regions += 1;
      const scopeLabel = `${plan.profileLabel}/${region}`;
      const ec2Client = (config.includeEc2 || config.includeVpc || config.includeEbs) ? new ec2.EC2Client(awsClientConfig(plan.profileName, region)) : null;
      const ssmClient = config.includeEc2 ? new ssm.SSMClient(awsClientConfig(plan.profileName, region)) : null;
      const ssmParameterClient = config.includeParameterStore
        ? (ssmClient || new ssm.SSMClient(awsClientConfig(plan.profileName, region)))
        : null;
      const ownsSsmParameterClient = Boolean(ssmParameterClient && ssmParameterClient !== ssmClient);
      const lambdaClient = config.includeLambda ? new lambda.LambdaClient(awsClientConfig(plan.profileName, region)) : null;
      const elbv2Client = config.includeAlb ? new elbv2.ElasticLoadBalancingV2Client(awsClientConfig(plan.profileName, region)) : null;
      const asgClient = config.includeAsg ? new autoScaling.AutoScalingClient(awsClientConfig(plan.profileName, region)) : null;
      const rdsClient = config.includeRds ? new rds.RDSClient(awsClientConfig(plan.profileName, region)) : null;
      const elasticacheClient = config.includeElastiCache ? new elasticache.ElastiCacheClient(awsClientConfig(plan.profileName, region)) : null;
      const ecsClient = config.includeEcs ? new ecs.ECSClient(awsClientConfig(plan.profileName, region)) : null;
      const kmsClient = config.includeKms ? new kms.KMSClient(awsClientConfig(plan.profileName, region)) : null;
      const cloudwatchClient = config.includeCloudwatch ? new cloudwatch.CloudWatchClient(awsClientConfig(plan.profileName, region)) : null;
      const cloudtrailClient = config.includeCloudtrail ? new cloudtrail.CloudTrailClient(awsClientConfig(plan.profileName, region)) : null;
      const configClient = config.includeConfig ? new configservice.ConfigServiceClient(awsClientConfig(plan.profileName, region)) : null;
      const secretsClient = config.includeSecrets ? new secretsmanager.SecretsManagerClient(awsClientConfig(plan.profileName, region)) : null;
      const ecrClient = config.includeEcr ? new ecr.ECRClient(awsClientConfig(plan.profileName, region)) : null;
      const dynamodbClient = config.includeDynamodb ? new dynamodb.DynamoDBClient(awsClientConfig(plan.profileName, region)) : null;
      const snsClient = config.includeSns ? new sns.SNSClient(awsClientConfig(plan.profileName, region)) : null;
      const eventbridgeClient = config.includeEventbridge ? new eventbridge.EventBridgeClient(awsClientConfig(plan.profileName, region)) : null;
      const sqsClient = config.includeSqs ? new sqs.SQSClient(awsClientConfig(plan.profileName, region)) : null;
      const acmClient = config.includeAcm ? new acm.ACMClient(awsClientConfig(plan.profileName, region)) : null;
      const kinesisClient = config.includeKinesis ? new kinesis.KinesisClient(awsClientConfig(plan.profileName, region)) : null;
      const mskClient = config.includeMsk ? new kafka.KafkaClient(awsClientConfig(plan.profileName, region)) : null;
      const efsClient = config.includeEfs ? new efs.EFSClient(awsClientConfig(plan.profileName, region)) : null;
      const eksClient = config.includeEks ? new eks.EKSClient(awsClientConfig(plan.profileName, region)) : null;
      const apiGatewayClient = config.includeApiGateway ? new apigateway.APIGatewayClient(awsClientConfig(plan.profileName, region)) : null;
      const apiGatewayV2Client = config.includeApiGatewayV2 ? new apigatewayv2.ApiGatewayV2Client(awsClientConfig(plan.profileName, region)) : null;
      const wafClient = config.includeWaf ? new wafv2.WAFV2Client(awsClientConfig(plan.profileName, region)) : null;
      const stepFunctionsClient = config.includeStepFunctions ? new sfn.SFNClient(awsClientConfig(plan.profileName, region)) : null;
      const cloudwatchLogsClient = config.includeCloudwatchLogs ? new cloudwatchlogs.CloudWatchLogsClient(awsClientConfig(plan.profileName, region)) : null;
      const xrayClient = config.includeXray ? new xray.XRayClient(awsClientConfig(plan.profileName, region)) : null;
      const inspector2Client = config.includeInspector2 ? new inspector2.Inspector2Client(awsClientConfig(plan.profileName, region)) : null;
      const redshiftClient = config.includeRedshift ? new redshift.RedshiftClient(awsClientConfig(plan.profileName, region)) : null;
      const opensearchClient = config.includeOpensearch ? new opensearch.OpenSearchClient(awsClientConfig(plan.profileName, region)) : null;

      const regionRecords = [];
      if (config.includeEc2) {
        try {
          let nextToken = undefined;
          do {
            const response = await ec2Client.send(new ec2.DescribeInstancesCommand({ NextToken: nextToken }));
            for (const reservation of response.Reservations || []) {
              for (const instance of reservation.Instances || []) {
                if (!instance || !instance.InstanceId) continue;
                stats.instancesScanned += 1;
                if (instanceFilter && !instanceFilter.has(instance.InstanceId)) continue;
                if (config.publicOnly && !instance.PublicIpAddress) continue;

                addEc2Record(regionRecords, plan, region, instance);
              }
            }
            nextToken = response.NextToken;
          } while (nextToken);

          const ec2Records = regionRecords.filter((r) => r.resourceType === "ec2");
          const ssmInfo = await fetchSsmInfoMap(
            ssmClient,
            ec2Records.map((r) => r.instanceId),
            warnings,
            scopeLabel
          );
          for (const record of ec2Records) {
            applySsmInfo(record, ssmInfo.get(record.instanceId));
          }
        } catch (error) {
          stats.regionErrors += 1;
          warnings.push(`[${scopeLabel}] EC2/SSM collection failed: ${error.message || String(error)}`);
        }
      }

      if (config.includeLambda) {
        try {
          let marker = undefined;
          do {
            const response = await lambdaClient.send(
              new lambda.ListFunctionsCommand({ Marker: marker, MaxItems: 50 })
            );
            for (const fn of response.Functions || []) {
              stats.lambdaFunctionsScanned += 1;
              addLambdaRecord(regionRecords, plan, region, fn);
            }
            marker = response.NextMarker;
          } while (marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Lambda collection failed: ${detail}`);
          const lower = detail.toLowerCase();
          if (lower.includes("accessdenied") || lower.includes("not authorized")) {
            pushRequiredAction(requiredActions, {
              code: "LAMBDA_LIST_PERMISSION_REQUIRED",
              message: `Missing Lambda list permission for ${scopeLabel}.`,
              hint: "Need lambda:ListFunctions permission."
            });
          }
        }
      }

      if (config.includeAlb) {
        try {
          let marker = undefined;
          do {
            const response = await elbv2Client.send(
              new elbv2.DescribeLoadBalancersCommand({ Marker: marker, PageSize: 100 })
            );
            for (const lb of response.LoadBalancers || []) {
              stats.loadBalancersScanned += 1;
              addAlbRecord(regionRecords, plan, region, lb);
            }
            marker = response.NextMarker;
          } while (marker);

          let tgMarker = undefined;
          do {
            const response = await elbv2Client.send(
              new elbv2.DescribeTargetGroupsCommand({ Marker: tgMarker, PageSize: 100 })
            );
            for (const tg of response.TargetGroups || []) {
              stats.targetGroupsScanned += 1;
              addTargetGroupRecord(regionRecords, plan, region, tg);
            }
            tgMarker = response.NextMarker;
          } while (tgMarker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] ELBv2 collection failed: ${detail}`);
          const lower = detail.toLowerCase();
          if (lower.includes("accessdenied") || lower.includes("not authorized")) {
            pushRequiredAction(requiredActions, {
              code: "ELBV2_LIST_PERMISSION_REQUIRED",
              message: `Missing ELBv2 list permission for ${scopeLabel}.`,
              hint: "Need elasticloadbalancing:DescribeLoadBalancers + elasticloadbalancing:DescribeTargetGroups."
            });
          }
        }
      }

      if (config.includeAsg) {
        try {
          let nextToken = undefined;
          do {
            const response = await asgClient.send(
              new autoScaling.DescribeAutoScalingGroupsCommand({ NextToken: nextToken, MaxRecords: 100 })
            );
            for (const asg of response.AutoScalingGroups || []) {
              stats.autoScalingGroupsScanned += 1;
              addAsgRecord(regionRecords, plan, region, asg);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] AutoScaling collection failed: ${detail}`);
          const lower = detail.toLowerCase();
          if (lower.includes("accessdenied") || lower.includes("not authorized")) {
            pushRequiredAction(requiredActions, {
              code: "ASG_LIST_PERMISSION_REQUIRED",
              message: `Missing Auto Scaling list permission for ${scopeLabel}.`,
              hint: "Need autoscaling:DescribeAutoScalingGroups."
            });
          }
        }
      }

      if (config.includeRds) {
        try {
          let marker = undefined;
          do {
            const response = await rdsClient.send(
              new rds.DescribeDBInstancesCommand({ Marker: marker, MaxRecords: 100 })
            );
            for (const db of response.DBInstances || []) {
              stats.rdsInstancesScanned += 1;
              addRdsRecord(regionRecords, plan, region, db);
            }
            marker = response.Marker;
          } while (marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] RDS collection failed: ${detail}`);
          const lower = detail.toLowerCase();
          if (lower.includes("accessdenied") || lower.includes("not authorized")) {
            pushRequiredAction(requiredActions, {
              code: "RDS_LIST_PERMISSION_REQUIRED",
              message: `Missing RDS list permission for ${scopeLabel}.`,
              hint: "Need rds:DescribeDBInstances."
            });
          }
        }
      }

      if (config.includeElastiCache) {
        try {
          let marker = undefined;
          do {
            const response = await elasticacheClient.send(
              new elasticache.DescribeCacheClustersCommand({
                Marker: marker,
                MaxRecords: 100,
                ShowCacheNodeInfo: false
              })
            );
            for (const cluster of response.CacheClusters || []) {
              stats.elasticacheClustersScanned += 1;
              addElastiCacheRecord(regionRecords, plan, region, cluster);
            }
            marker = response.Marker;
          } while (marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] ElastiCache collection failed: ${detail}`);
          const lower = detail.toLowerCase();
          if (lower.includes("accessdenied") || lower.includes("not authorized")) {
            pushRequiredAction(requiredActions, {
              code: "ELASTICACHE_LIST_PERMISSION_REQUIRED",
              message: `Missing ElastiCache list permission for ${scopeLabel}.`,
              hint: "Need elasticache:DescribeCacheClusters."
            });
          }
        }
      }

      if (config.includeVpc) {
        try {
          let nextToken = undefined;
          do {
            const response = await ec2Client.send(
              new ec2.DescribeVpcsCommand({ NextToken: nextToken })
            );
            for (const vpcItem of response.Vpcs || []) {
              stats.vpcsScanned += 1;
              addVpcRecord(regionRecords, plan, region, vpcItem);
            }
            nextToken = response.NextToken;
          } while (nextToken);

          nextToken = undefined;
          do {
            const response = await ec2Client.send(
              new ec2.DescribeSubnetsCommand({ NextToken: nextToken })
            );
            for (const subnet of response.Subnets || []) {
              stats.subnetsScanned += 1;
              addSubnetRecord(regionRecords, plan, region, subnet);
            }
            nextToken = response.NextToken;
          } while (nextToken);

          nextToken = undefined;
          do {
            const response = await ec2Client.send(
              new ec2.DescribeSecurityGroupsCommand({ NextToken: nextToken })
            );
            for (const sg of response.SecurityGroups || []) {
              stats.securityGroupsScanned += 1;
              addSecurityGroupRecord(regionRecords, plan, region, sg);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] VPC/Subnet/SG collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "VPC_LIST_PERMISSION_REQUIRED",
              message: `Missing VPC list permission for ${scopeLabel}.`,
              hint: "Need ec2:DescribeVpcs + ec2:DescribeSubnets + ec2:DescribeSecurityGroups."
            });
          }
        }
      }

      if (config.includeEcs) {
        try {
          const clusterArns = [];
          let nextToken = undefined;
          do {
            const response = await ecsClient.send(
              new ecs.ListClustersCommand({ nextToken, maxResults: 100 })
            );
            if (Array.isArray(response.clusterArns)) {
              clusterArns.push(...response.clusterArns.filter(Boolean));
            }
            nextToken = response.nextToken;
          } while (nextToken);

          for (let i = 0; i < clusterArns.length; i += 100) {
            const chunk = clusterArns.slice(i, i + 100);
            const describeResp = await ecsClient.send(
              new ecs.DescribeClustersCommand({ clusters: chunk })
            );
            for (const cluster of describeResp.clusters || []) {
              stats.ecsClustersScanned += 1;
              addEcsClusterRecord(regionRecords, plan, region, cluster);

              const clusterArn = cluster && cluster.clusterArn ? cluster.clusterArn : null;
              if (!clusterArn) continue;
              const serviceArns = [];
              let serviceNextToken = undefined;
              do {
                const serviceResp = await ecsClient.send(
                  new ecs.ListServicesCommand({
                    cluster: clusterArn,
                    nextToken: serviceNextToken,
                    maxResults: 100
                  })
                );
                if (Array.isArray(serviceResp.serviceArns)) {
                  serviceArns.push(...serviceResp.serviceArns.filter(Boolean));
                }
                serviceNextToken = serviceResp.nextToken;
              } while (serviceNextToken);

              for (let s = 0; s < serviceArns.length; s += 10) {
                const svcChunk = serviceArns.slice(s, s + 10);
                const describeSvc = await ecsClient.send(
                  new ecs.DescribeServicesCommand({
                    cluster: clusterArn,
                    services: svcChunk
                  })
                );
                for (const serviceItem of describeSvc.services || []) {
                  stats.ecsServicesScanned += 1;
                  addEcsServiceRecord(regionRecords, plan, region, clusterArn, serviceItem);
                }
              }
            }
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] ECS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "ECS_LIST_PERMISSION_REQUIRED",
              message: `Missing ECS list permission for ${scopeLabel}.`,
              hint: "Need ecs:ListClusters + ecs:DescribeClusters + ecs:ListServices + ecs:DescribeServices."
            });
          }
        }
      }

      if (config.includeKms) {
        try {
          let marker = undefined;
          let truncated = false;
          do {
            const response = await kmsClient.send(
              new kms.ListKeysCommand({
                Marker: marker,
                Limit: 1000
              })
            );
            for (const key of response.Keys || []) {
              const keyId = key && key.KeyId ? key.KeyId : null;
              if (!keyId) continue;
              try {
                const metaResp = await kmsClient.send(new kms.DescribeKeyCommand({ KeyId: keyId }));
                const metadata = metaResp && metaResp.KeyMetadata ? metaResp.KeyMetadata : null;
                stats.kmsKeysScanned += 1;
                addKmsKeyRecord(regionRecords, plan, region, keyId, metadata);
              } catch (describeError) {
                const detail = `${describeError.name || "Error"}: ${describeError.message || String(describeError)}`;
                warnings.push(`[${scopeLabel}] KMS DescribeKey failed for ${keyId}: ${detail}`);
                if (isAccessDeniedError(detail)) {
                  pushRequiredAction(requiredActions, {
                    code: "KMS_LIST_PERMISSION_REQUIRED",
                    message: `Missing KMS describe permission for ${scopeLabel}.`,
                    hint: "Need kms:DescribeKey (+ kms:ListKeys)."
                  });
                }
              }
            }
            marker = response.NextMarker;
            truncated = Boolean(response.Truncated);
          } while (truncated && marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] KMS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "KMS_LIST_PERMISSION_REQUIRED",
              message: `Missing KMS list permission for ${scopeLabel}.`,
              hint: "Need kms:ListKeys + kms:DescribeKey."
            });
          }
        }
      }

      if (config.includeCloudwatch) {
        try {
          let nextToken = undefined;
          do {
            const response = await cloudwatchClient.send(
              new cloudwatch.DescribeAlarmsCommand({ NextToken: nextToken, MaxRecords: 100 })
            );
            for (const alarm of response.MetricAlarms || []) {
              stats.cloudwatchAlarmsScanned += 1;
              addCloudWatchAlarmRecord(regionRecords, plan, region, alarm);
            }
            for (const alarm of response.CompositeAlarms || []) {
              stats.cloudwatchAlarmsScanned += 1;
              addCloudWatchAlarmRecord(regionRecords, plan, region, alarm);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] CloudWatch alarm collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "CLOUDWATCH_LIST_PERMISSION_REQUIRED",
              message: `Missing CloudWatch alarm list permission for ${scopeLabel}.`,
              hint: "Need cloudwatch:DescribeAlarms."
            });
          }
        }
      }

      if (config.includeCloudtrail && region === plan.regions[0]) {
        try {
          const response = await cloudtrailClient.send(
            new cloudtrail.DescribeTrailsCommand({ includeShadowTrails: true })
          );
          const seen = new Set();
          for (const trail of response.trailList || []) {
            const key = trail && trail.TrailARN
              ? String(trail.TrailARN)
              : (trail && trail.Name ? `${trail.Name}:${trail.HomeRegion || "global"}` : null);
            if (!key || seen.has(key)) continue;
            seen.add(key);
            stats.cloudtrailTrailsScanned += 1;
            addCloudTrailRecord(regionRecords, plan, trail);
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] CloudTrail collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "CLOUDTRAIL_LIST_PERMISSION_REQUIRED",
              message: `Missing CloudTrail list permission for ${scopeLabel}.`,
              hint: "Need cloudtrail:DescribeTrails."
            });
          }
        }
      }

      if (config.includeConfig) {
        try {
          const [recorderResp, statusResp, channelResp] = await Promise.all([
            configClient.send(new configservice.DescribeConfigurationRecordersCommand({})),
            configClient.send(new configservice.DescribeConfigurationRecorderStatusCommand({})),
            configClient.send(new configservice.DescribeDeliveryChannelsCommand({}))
          ]);
          const statusByName = new Map();
          for (const statusItem of statusResp.ConfigurationRecordersStatus || []) {
            const name = statusItem && statusItem.name ? String(statusItem.name) : null;
            if (!name) continue;
            const statusText = statusItem.lastStatus
              || (typeof statusItem.recording === "boolean" ? (statusItem.recording ? "recording" : "stopped") : null);
            statusByName.set(name, statusText);
          }
          const firstChannel = Array.isArray(channelResp.DeliveryChannels) && channelResp.DeliveryChannels.length
            ? channelResp.DeliveryChannels[0]
            : null;
          for (const recorder of recorderResp.ConfigurationRecorders || []) {
            const recorderName = recorder && recorder.name ? String(recorder.name) : null;
            if (!recorderName) continue;
            stats.configRecordersScanned += 1;
            addConfigRecorderRecord(
              regionRecords,
              plan,
              region,
              recorder,
              statusByName.get(recorderName) || null,
              firstChannel
            );
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] AWS Config collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "CONFIG_LIST_PERMISSION_REQUIRED",
              message: `Missing AWS Config list permission for ${scopeLabel}.`,
              hint: "Need config:DescribeConfigurationRecorders + config:DescribeConfigurationRecorderStatus + config:DescribeDeliveryChannels."
            });
          }
        }
      }

      if (config.includeSecrets) {
        try {
          let nextToken = undefined;
          do {
            const response = await secretsClient.send(
              new secretsmanager.ListSecretsCommand({
                NextToken: nextToken,
                MaxResults: 100
              })
            );
            for (const secret of response.SecretList || []) {
              stats.secretsScanned += 1;
              addSecretRecord(regionRecords, plan, region, secret);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Secrets Manager collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "SECRETS_LIST_PERMISSION_REQUIRED",
              message: `Missing Secrets Manager list permission for ${scopeLabel}.`,
              hint: "Need secretsmanager:ListSecrets."
            });
          }
        }
      }

      if (config.includeParameterStore) {
        try {
          let nextToken = undefined;
          do {
            const response = await ssmParameterClient.send(
              new ssm.DescribeParametersCommand({
                NextToken: nextToken,
                MaxResults: 50
              })
            );
            for (const parameter of response.Parameters || []) {
              stats.parametersScanned += 1;
              addParameterRecord(regionRecords, plan, region, parameter);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] SSM Parameter Store collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "SSM_PARAMETER_LIST_PERMISSION_REQUIRED",
              message: `Missing SSM Parameter Store list permission for ${scopeLabel}.`,
              hint: "Need ssm:DescribeParameters."
            });
          }
        }
      }

      if (config.includeEcr) {
        try {
          let nextToken = undefined;
          do {
            const response = await ecrClient.send(
              new ecr.DescribeRepositoriesCommand({
                nextToken,
                maxResults: 1000
              })
            );
            for (const repository of response.repositories || []) {
              stats.ecrRepositoriesScanned += 1;
              addEcrRepositoryRecord(regionRecords, plan, region, repository, null);
            }
            nextToken = response.nextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] ECR collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "ECR_LIST_PERMISSION_REQUIRED",
              message: `Missing ECR list permission for ${scopeLabel}.`,
              hint: "Need ecr:DescribeRepositories."
            });
          }
        }
      }

      if (config.includeDynamodb) {
        try {
          let lastEvaluatedTableName = undefined;
          do {
            const response = await dynamodbClient.send(
              new dynamodb.ListTablesCommand({
                ExclusiveStartTableName: lastEvaluatedTableName,
                Limit: 100
              })
            );
            for (const tableName of response.TableNames || []) {
              if (!tableName) continue;
              try {
                const describeResp = await dynamodbClient.send(
                  new dynamodb.DescribeTableCommand({ TableName: tableName })
                );
                if (!describeResp || !describeResp.Table) continue;
                stats.dynamodbTablesScanned += 1;
                addDynamoDbTableRecord(regionRecords, plan, region, describeResp.Table);
              } catch (describeError) {
                const detail = `${describeError.name || "Error"}: ${describeError.message || String(describeError)}`;
                warnings.push(`[${scopeLabel}] DynamoDB DescribeTable failed for ${tableName}: ${detail}`);
              }
            }
            lastEvaluatedTableName = response.LastEvaluatedTableName;
          } while (lastEvaluatedTableName);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] DynamoDB collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "DYNAMODB_LIST_PERMISSION_REQUIRED",
              message: `Missing DynamoDB list permission for ${scopeLabel}.`,
              hint: "Need dynamodb:ListTables + dynamodb:DescribeTable."
            });
          }
        }
      }

      if (config.includeSns) {
        try {
          let nextToken = undefined;
          do {
            const response = await snsClient.send(
              new sns.ListTopicsCommand({ NextToken: nextToken })
            );
            for (const topic of response.Topics || []) {
              if (!topic || !topic.TopicArn) continue;
              stats.snsTopicsScanned += 1;
              addSnsTopicRecord(regionRecords, plan, region, topic.TopicArn);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] SNS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "SNS_LIST_PERMISSION_REQUIRED",
              message: `Missing SNS list permission for ${scopeLabel}.`,
              hint: "Need sns:ListTopics."
            });
          }
        }
      }

      if (config.includeEventbridge) {
        try {
          let nextToken = undefined;
          do {
            const response = await eventbridgeClient.send(
              new eventbridge.ListEventBusesCommand({
                NextToken: nextToken,
                Limit: 100
              })
            );
            for (const bus of response.EventBuses || []) {
              stats.eventbridgeBusesScanned += 1;
              addEventBridgeBusRecord(regionRecords, plan, region, bus);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] EventBridge collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "EVENTBRIDGE_LIST_PERMISSION_REQUIRED",
              message: `Missing EventBridge list permission for ${scopeLabel}.`,
              hint: "Need events:ListEventBuses."
            });
          }
        }
      }

      if (config.includeSqs) {
        try {
          let nextToken = undefined;
          do {
            const response = await sqsClient.send(
              new sqs.ListQueuesCommand({
                NextToken: nextToken,
                MaxResults: 1000
              })
            );
            for (const queueUrl of response.QueueUrls || []) {
              let attrs = null;
              try {
                const attrsResp = await sqsClient.send(
                  new sqs.GetQueueAttributesCommand({
                    QueueUrl: queueUrl,
                    AttributeNames: ["QueueArn", "VisibilityTimeout"]
                  })
                );
                attrs = attrsResp && attrsResp.Attributes ? attrsResp.Attributes : null;
              } catch (attrError) {
                const detail = `${attrError.name || "Error"}: ${attrError.message || String(attrError)}`;
                warnings.push(`[${scopeLabel}] SQS GetQueueAttributes failed for ${queueUrl}: ${detail}`);
              }
              stats.sqsQueuesScanned += 1;
              addSqsQueueRecord(regionRecords, plan, region, queueUrl, attrs);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] SQS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "SQS_LIST_PERMISSION_REQUIRED",
              message: `Missing SQS list permission for ${scopeLabel}.`,
              hint: "Need sqs:ListQueues (+ sqs:GetQueueAttributes recommended)."
            });
          }
        }
      }

      if (config.includeAcm) {
        try {
          let nextToken = undefined;
          do {
            const response = await acmClient.send(
              new acm.ListCertificatesCommand({
                NextToken: nextToken,
                MaxItems: 1000
              })
            );
            for (const cert of response.CertificateSummaryList || []) {
              if (!cert || !cert.CertificateArn) continue;
              let detailed = null;
              try {
                const describe = await acmClient.send(
                  new acm.DescribeCertificateCommand({ CertificateArn: cert.CertificateArn })
                );
                detailed = describe && describe.Certificate ? describe.Certificate : null;
              } catch (describeError) {
                const detail = `${describeError.name || "Error"}: ${describeError.message || String(describeError)}`;
                warnings.push(`[${scopeLabel}] ACM DescribeCertificate failed for ${cert.CertificateArn}: ${detail}`);
              }
              stats.acmCertificatesScanned += 1;
              addAcmCertificateRecord(regionRecords, plan, region, cert, detailed);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] ACM collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "ACM_LIST_PERMISSION_REQUIRED",
              message: `Missing ACM list permission for ${scopeLabel}.`,
              hint: "Need acm:ListCertificates (+ acm:DescribeCertificate recommended)."
            });
          }
        }
      }

      if (config.includeKinesis) {
        try {
          let startStreamName = undefined;
          let hasMore = true;
          while (hasMore) {
            const response = await kinesisClient.send(
              new kinesis.ListStreamsCommand({
                ExclusiveStartStreamName: startStreamName,
                Limit: 100
              })
            );
            const streamNames = Array.isArray(response.StreamNames) ? response.StreamNames : [];
            for (const streamName of streamNames) {
              let summary = null;
              try {
                const describe = await kinesisClient.send(
                  new kinesis.DescribeStreamSummaryCommand({ StreamName: streamName })
                );
                summary = describe && describe.StreamDescriptionSummary ? describe.StreamDescriptionSummary : null;
              } catch (describeError) {
                const detail = `${describeError.name || "Error"}: ${describeError.message || String(describeError)}`;
                warnings.push(`[${scopeLabel}] Kinesis DescribeStreamSummary failed for ${streamName}: ${detail}`);
              }
              stats.kinesisStreamsScanned += 1;
              addKinesisStreamRecord(regionRecords, plan, region, streamName, summary);
            }
            hasMore = Boolean(response.HasMoreStreams);
            startStreamName = streamNames.length ? streamNames[streamNames.length - 1] : undefined;
            if (hasMore && !startStreamName) break;
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Kinesis collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "KINESIS_LIST_PERMISSION_REQUIRED",
              message: `Missing Kinesis list permission for ${scopeLabel}.`,
              hint: "Need kinesis:ListStreams (+ kinesis:DescribeStreamSummary recommended)."
            });
          }
        }
      }

      if (config.includeMsk) {
        try {
          let nextToken = undefined;
          do {
            const response = await mskClient.send(
              new kafka.ListClustersV2Command({
                NextToken: nextToken,
                MaxResults: 100
              })
            );
            for (const cluster of response.ClusterInfoList || []) {
              stats.mskClustersScanned += 1;
              addMskClusterRecord(regionRecords, plan, region, cluster);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] MSK collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "MSK_LIST_PERMISSION_REQUIRED",
              message: `Missing MSK list permission for ${scopeLabel}.`,
              hint: "Need kafka:ListClustersV2."
            });
          }
        }
      }

      if (config.includeEbs) {
        try {
          let nextToken = undefined;
          do {
            const response = await ec2Client.send(
              new ec2.DescribeVolumesCommand({ NextToken: nextToken })
            );
            for (const volume of response.Volumes || []) {
              stats.ebsVolumesScanned += 1;
              addEbsVolumeRecord(regionRecords, plan, region, volume);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] EBS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "EBS_LIST_PERMISSION_REQUIRED",
              message: `Missing EBS list permission for ${scopeLabel}.`,
              hint: "Need ec2:DescribeVolumes."
            });
          }
        }
      }

      if (config.includeEfs) {
        try {
          let marker = undefined;
          do {
            const response = await efsClient.send(
              new efs.DescribeFileSystemsCommand({
                Marker: marker,
                MaxItems: 100
              })
            );
            for (const fileSystem of response.FileSystems || []) {
              stats.efsFileSystemsScanned += 1;
              addEfsFileSystemRecord(regionRecords, plan, region, fileSystem);
            }
            marker = response.NextMarker;
          } while (marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] EFS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "EFS_LIST_PERMISSION_REQUIRED",
              message: `Missing EFS list permission for ${scopeLabel}.`,
              hint: "Need elasticfilesystem:DescribeFileSystems."
            });
          }
        }
      }

      if (config.includeEks) {
        try {
          const clusterNames = [];
          let nextToken = undefined;
          do {
            const response = await eksClient.send(
              new eks.ListClustersCommand({ nextToken, maxResults: 100 })
            );
            if (Array.isArray(response.clusters)) {
              clusterNames.push(...response.clusters.filter(Boolean));
            }
            nextToken = response.nextToken;
          } while (nextToken);

          for (const clusterName of clusterNames) {
            const describe = await eksClient.send(
              new eks.DescribeClusterCommand({ name: clusterName })
            );
            if (!describe || !describe.cluster) continue;
            stats.eksClustersScanned += 1;
            addEksClusterRecord(regionRecords, plan, region, describe.cluster);
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] EKS collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "EKS_LIST_PERMISSION_REQUIRED",
              message: `Missing EKS list permission for ${scopeLabel}.`,
              hint: "Need eks:ListClusters + eks:DescribeCluster."
            });
          }
        }
      }

      if (config.includeApiGateway) {
        try {
          let position = undefined;
          do {
            const response = await apiGatewayClient.send(
              new apigateway.GetRestApisCommand({
                position,
                limit: 500
              })
            );
            for (const api of response.items || []) {
              stats.apiGatewayRestApisScanned += 1;
              addApiGatewayRestApiRecord(regionRecords, plan, region, api);
            }
            position = response.position;
          } while (position);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] API Gateway (REST) collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "APIGATEWAY_LIST_PERMISSION_REQUIRED",
              message: `Missing API Gateway list permission for ${scopeLabel}.`,
              hint: "Need apigateway:GET on /restapis."
            });
          }
        }
      }

      if (config.includeApiGatewayV2) {
        try {
          let nextToken = undefined;
          do {
            const response = await apiGatewayV2Client.send(
              new apigatewayv2.GetApisCommand({
                NextToken: nextToken,
                MaxResults: "500"
              })
            );
            for (const api of response.Items || []) {
              stats.apiGatewayV2ApisScanned += 1;
              addApiGatewayV2ApiRecord(regionRecords, plan, region, api);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] API Gateway v2 collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "APIGATEWAYV2_LIST_PERMISSION_REQUIRED",
              message: `Missing API Gateway v2 list permission for ${scopeLabel}.`,
              hint: "Need apigateway:GET on /v2/apis."
            });
          }
        }
      }

      if (config.includeWaf) {
        try {
          let nextMarker = undefined;
          do {
            const response = await wafClient.send(
              new wafv2.ListWebACLsCommand({
                Scope: "REGIONAL",
                NextMarker: nextMarker,
                Limit: 100
              })
            );
            for (const webAcl of response.WebACLs || []) {
              stats.wafWebAclsScanned += 1;
              addWafWebAclRecord(regionRecords, plan, region, webAcl, "REGIONAL");
            }
            nextMarker = response.NextMarker;
          } while (nextMarker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] WAFv2 collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "WAF_LIST_PERMISSION_REQUIRED",
              message: `Missing WAFv2 list permission for ${scopeLabel}.`,
              hint: "Need wafv2:ListWebACLs."
            });
          }
        }
      }

      if (config.includeStepFunctions) {
        try {
          let nextToken = undefined;
          do {
            const response = await stepFunctionsClient.send(
              new sfn.ListStateMachinesCommand({
                nextToken,
                maxResults: 100
              })
            );
            for (const machine of response.stateMachines || []) {
              stats.stepFunctionsScanned += 1;
              addStepFunctionsStateMachineRecord(regionRecords, plan, region, machine);
            }
            nextToken = response.nextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Step Functions collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "STEPFUNCTIONS_LIST_PERMISSION_REQUIRED",
              message: `Missing Step Functions list permission for ${scopeLabel}.`,
              hint: "Need states:ListStateMachines."
            });
          }
        }
      }

      if (config.includeCloudwatchLogs) {
        try {
          let nextToken = undefined;
          do {
            const response = await cloudwatchLogsClient.send(
              new cloudwatchlogs.DescribeLogGroupsCommand({
                nextToken,
                limit: 50
              })
            );
            for (const group of response.logGroups || []) {
              stats.cloudwatchLogGroupsScanned += 1;
              addCloudWatchLogGroupRecord(regionRecords, plan, region, group);
            }
            nextToken = response.nextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] CloudWatch Logs collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "CLOUDWATCH_LOGS_LIST_PERMISSION_REQUIRED",
              message: `Missing CloudWatch Logs list permission for ${scopeLabel}.`,
              hint: "Need logs:DescribeLogGroups."
            });
          }
        }
      }

      if (config.includeXray) {
        try {
          let nextToken = undefined;
          do {
            const response = await xrayClient.send(
              new xray.GetGroupsCommand({ NextToken: nextToken })
            );
            for (const group of response.Groups || []) {
              stats.xrayGroupsScanned += 1;
              addXrayGroupRecord(regionRecords, plan, region, group);
            }
            nextToken = response.NextToken;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] X-Ray collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "XRAY_LIST_PERMISSION_REQUIRED",
              message: `Missing X-Ray list permission for ${scopeLabel}.`,
              hint: "Need xray:GetGroups."
            });
          }
        }
      }

      if (config.includeInspector2) {
        try {
          let nextToken = undefined;
          let pageCount = 0;
          do {
            const response = await inspector2Client.send(
              new inspector2.ListFindingsCommand({
                nextToken,
                maxResults: 100
              })
            );
            for (const finding of response.findings || []) {
              stats.inspector2FindingsScanned += 1;
              addInspector2FindingRecord(regionRecords, plan, region, finding);
            }
            nextToken = response.nextToken;
            pageCount += 1;
            if (pageCount >= 100) break;
          } while (nextToken);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Inspector2 collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "INSPECTOR2_LIST_PERMISSION_REQUIRED",
              message: `Missing Inspector2 list permission for ${scopeLabel}.`,
              hint: "Need inspector2:ListFindings."
            });
          }
        }
      }

      if (config.includeRedshift) {
        try {
          let marker = undefined;
          do {
            const response = await redshiftClient.send(
              new redshift.DescribeClustersCommand({
                Marker: marker,
                MaxRecords: 100
              })
            );
            for (const cluster of response.Clusters || []) {
              stats.redshiftClustersScanned += 1;
              addRedshiftClusterRecord(regionRecords, plan, region, cluster);
            }
            marker = response.Marker;
          } while (marker);
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] Redshift collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "REDSHIFT_LIST_PERMISSION_REQUIRED",
              message: `Missing Redshift list permission for ${scopeLabel}.`,
              hint: "Need redshift:DescribeClusters."
            });
          }
        }
      }

      if (config.includeOpensearch) {
        try {
          const namesResp = await opensearchClient.send(
            new opensearch.ListDomainNamesCommand({})
          );
          const domainNames = (namesResp.DomainNames || [])
            .map((item) => (item && item.DomainName ? item.DomainName : null))
            .filter(Boolean);
          for (const domainName of domainNames) {
            const describe = await opensearchClient.send(
              new opensearch.DescribeDomainCommand({ DomainName: domainName })
            );
            if (!describe || !describe.DomainStatus) continue;
            stats.opensearchDomainsScanned += 1;
            addOpenSearchDomainRecord(regionRecords, plan, region, describe.DomainStatus);
          }
        } catch (error) {
          stats.regionErrors += 1;
          const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
          warnings.push(`[${scopeLabel}] OpenSearch collection failed: ${detail}`);
          if (isAccessDeniedError(detail)) {
            pushRequiredAction(requiredActions, {
              code: "OPENSEARCH_LIST_PERMISSION_REQUIRED",
              message: `Missing OpenSearch list permission for ${scopeLabel}.`,
              hint: "Need es:ListDomainNames + es:DescribeDomain."
            });
          }
        }
      }

      if (regionRecords.length) {
        records.push(...regionRecords);
      }

      if (ec2Client) ec2Client.destroy();
      if (ssmClient) ssmClient.destroy();
      if (lambdaClient) lambdaClient.destroy();
      if (elbv2Client) elbv2Client.destroy();
      if (asgClient) asgClient.destroy();
      if (rdsClient) rdsClient.destroy();
      if (elasticacheClient) elasticacheClient.destroy();
      if (ecsClient) ecsClient.destroy();
      if (kmsClient) kmsClient.destroy();
      if (cloudwatchClient) cloudwatchClient.destroy();
      if (cloudtrailClient) cloudtrailClient.destroy();
      if (configClient) configClient.destroy();
      if (secretsClient) secretsClient.destroy();
      if (ownsSsmParameterClient && ssmParameterClient) ssmParameterClient.destroy();
      if (ecrClient) ecrClient.destroy();
      if (dynamodbClient) dynamodbClient.destroy();
      if (snsClient) snsClient.destroy();
      if (eventbridgeClient) eventbridgeClient.destroy();
      if (sqsClient) sqsClient.destroy();
      if (acmClient) acmClient.destroy();
      if (kinesisClient) kinesisClient.destroy();
      if (mskClient) mskClient.destroy();
      if (efsClient) efsClient.destroy();
      if (eksClient) eksClient.destroy();
      if (apiGatewayClient) apiGatewayClient.destroy();
      if (apiGatewayV2Client) apiGatewayV2Client.destroy();
      if (wafClient) wafClient.destroy();
      if (stepFunctionsClient) stepFunctionsClient.destroy();
      if (cloudwatchLogsClient) cloudwatchLogsClient.destroy();
      if (xrayClient) xrayClient.destroy();
      if (inspector2Client) inspector2Client.destroy();
      if (redshiftClient) redshiftClient.destroy();
      if (opensearchClient) opensearchClient.destroy();
    }

    if (config.includeRoute53) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const route53Client = new route53.Route53Client(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let marker = undefined;
        let isTruncated = false;
        do {
          const response = await route53Client.send(
            new route53.ListHostedZonesCommand({ Marker: marker, MaxItems: "100" })
          );
          for (const zone of response.HostedZones || []) {
            stats.route53ZonesScanned += 1;
            let recordSetCount = null;
            if (zone && zone.Id) {
              try {
                let rsCount = 0;
                let nextName = undefined;
                let nextType = undefined;
                let nextId = undefined;
                let truncated = false;
                do {
                  const rsResp = await route53Client.send(
                    new route53.ListResourceRecordSetsCommand({
                      HostedZoneId: String(zone.Id).replace("/hostedzone/", ""),
                      StartRecordName: nextName,
                      StartRecordType: nextType,
                      StartRecordIdentifier: nextId,
                      MaxItems: "100"
                    })
                  );
                  rsCount += Array.isArray(rsResp.ResourceRecordSets) ? rsResp.ResourceRecordSets.length : 0;
                  truncated = Boolean(rsResp.IsTruncated);
                  nextName = rsResp.NextRecordName;
                  nextType = rsResp.NextRecordType;
                  nextId = rsResp.NextRecordIdentifier;
                } while (truncated);
                recordSetCount = rsCount;
              } catch (err) {
                warnings.push(`[${scopeLabel}] ListResourceRecordSets failed for zone ${zone.Name || zone.Id}: ${err.message || String(err)}`);
              }
            }
            addRoute53ZoneRecord(records, plan, zone, recordSetCount);
          }
          marker = response.NextMarker;
          isTruncated = Boolean(response.IsTruncated);
        } while (isTruncated && marker);
      } catch (error) {
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] Route53 collection failed: ${detail}`);
        stats.regionErrors += 1;
        const lower = detail.toLowerCase();
        if (lower.includes("accessdenied") || lower.includes("not authorized")) {
          pushRequiredAction(requiredActions, {
            code: "ROUTE53_LIST_PERMISSION_REQUIRED",
            message: `Missing Route53 list permission for ${scopeLabel}.`,
            hint: "Need route53:ListHostedZones (+ route53:ListResourceRecordSets for record counts)."
          });
        }
      } finally {
        route53Client.destroy();
      }
    }

    if (config.includeS3) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const s3Client = new s3.S3Client(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        const response = await s3Client.send(new s3.ListBucketsCommand({}));
        for (const bucket of response.Buckets || []) {
          const bucketName = bucket && bucket.Name ? bucket.Name : null;
          let bucketRegion = "us-east-1";
          if (bucketName) {
            try {
              const regionResponse = await s3Client.send(
                new s3.GetBucketLocationCommand({ Bucket: bucketName })
              );
              const location = regionResponse ? regionResponse.LocationConstraint : null;
              if (!location) {
                bucketRegion = "us-east-1";
              } else if (String(location).toUpperCase() === "EU") {
                bucketRegion = "eu-west-1";
              } else {
                bucketRegion = String(location);
              }
            } catch (regionError) {
              const detail = `${regionError.name || "Error"}: ${regionError.message || String(regionError)}`;
              warnings.push(`[${scopeLabel}] S3 GetBucketLocation failed for ${bucketName}: ${detail}`);
              bucketRegion = "unknown";
            }
          }
          stats.s3BucketsScanned += 1;
          addS3BucketRecord(records, plan, bucket, bucketRegion);
        }
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] S3 collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "S3_LIST_PERMISSION_REQUIRED",
            message: `Missing S3 list permission for ${scopeLabel}.`,
            hint: "Need s3:ListAllMyBuckets + s3:GetBucketLocation."
          });
        }
      } finally {
        s3Client.destroy();
      }
    }

    if (config.includeIam) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const iamClient = new iam.IAMClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let marker = undefined;
        let truncated = false;
        do {
          const response = await iamClient.send(
            new iam.ListRolesCommand({ Marker: marker, MaxItems: 1000 })
          );
          for (const role of response.Roles || []) {
            stats.iamRolesScanned += 1;
            addIamRoleRecord(records, plan, role);
          }
          marker = response.Marker;
          truncated = Boolean(response.IsTruncated);
        } while (truncated);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] IAM role collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "IAM_LIST_PERMISSION_REQUIRED",
            message: `Missing IAM list permission for ${scopeLabel}.`,
            hint: "Need iam:ListRoles."
          });
        }
      } finally {
        iamClient.destroy();
      }
    }

    if (config.includeBudgets) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const budgetsClient = new budgets.BudgetsClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let nextToken = undefined;
        do {
          const response = await budgetsClient.send(
            new budgets.DescribeBudgetsCommand({
              AccountId: plan.accountId,
              NextToken: nextToken,
              MaxResults: 100
            })
          );
          for (const budget of response.Budgets || []) {
            stats.budgetsScanned += 1;
            addBudgetRecord(records, plan, budget);
          }
          nextToken = response.NextToken;
        } while (nextToken);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] Budgets collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "BUDGETS_READ_PERMISSION_REQUIRED",
            message: `Missing AWS Budgets read permission for ${scopeLabel}.`,
            hint: "Need budgets:ViewBudget (or equivalent budgets read permissions)."
          });
        }
      } finally {
        budgetsClient.destroy();
      }
    }

    if (config.includeCostAnomaly) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const costExplorerClient = new costexplorer.CostExplorerClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        const endDate = new Date();
        const startDate = new Date(endDate.getTime() - (30 * 24 * 60 * 60 * 1000));
        let nextPageToken = undefined;
        do {
          const response = await costExplorerClient.send(
            new costexplorer.GetAnomaliesCommand({
              DateInterval: {
                StartDate: startDate.toISOString().slice(0, 10),
                EndDate: endDate.toISOString().slice(0, 10)
              },
              NextPageToken: nextPageToken,
              MaxResults: 100
            })
          );
          for (const anomaly of response.Anomalies || []) {
            stats.costAnomaliesScanned += 1;
            addCostAnomalyRecord(records, plan, anomaly);
          }
          nextPageToken = response.NextPageToken;
        } while (nextPageToken);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] Cost Anomaly collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "COST_ANOMALY_READ_PERMISSION_REQUIRED",
            message: `Missing Cost Explorer anomaly read permission for ${scopeLabel}.`,
            hint: "Need ce:GetAnomalies permission."
          });
        }
      } finally {
        costExplorerClient.destroy();
      }
    }

    if (config.includeCloudfront) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const cloudfrontClient = new cloudfront.CloudFrontClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let marker = undefined;
        let more = true;
        while (more) {
          const response = await cloudfrontClient.send(
            new cloudfront.ListDistributionsCommand({
              Marker: marker,
              MaxItems: "100"
            })
          );
          const list = response && response.DistributionList ? response.DistributionList : {};
          for (const distribution of list.Items || []) {
            stats.cloudFrontDistributionsScanned += 1;
            addCloudFrontDistributionRecord(records, plan, distribution);
          }
          more = Boolean(list.IsTruncated);
          marker = list.NextMarker || undefined;
          if (!more) break;
        }
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] CloudFront collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "CLOUDFRONT_LIST_PERMISSION_REQUIRED",
            message: `Missing CloudFront list permission for ${scopeLabel}.`,
            hint: "Need cloudfront:ListDistributions."
          });
        }
      } finally {
        cloudfrontClient.destroy();
      }
    }

    if (config.includeShield) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const shieldClient = new shield.ShieldClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let nextToken = undefined;
        do {
          const response = await shieldClient.send(
            new shield.ListProtectionsCommand({ NextToken: nextToken })
          );
          for (const protection of response.Protections || []) {
            stats.shieldProtectionsScanned += 1;
            addShieldProtectionRecord(records, plan, protection);
          }
          nextToken = response.NextToken;
        } while (nextToken);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] Shield collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "SHIELD_LIST_PERMISSION_REQUIRED",
            message: `Missing Shield list permission for ${scopeLabel}.`,
            hint: "Need shield:ListProtections."
          });
        }
      } finally {
        shieldClient.destroy();
      }
    }

    if (config.includeOrganizations) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const organizationsClient = new organizations.OrganizationsClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let nextToken = undefined;
        do {
          const response = await organizationsClient.send(
            new organizations.ListAccountsCommand({ NextToken: nextToken, MaxResults: 20 })
          );
          for (const account of response.Accounts || []) {
            stats.organizationsAccountsScanned += 1;
            addOrganizationsAccountRecord(records, plan, account);
          }
          nextToken = response.NextToken;
        } while (nextToken);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] Organizations collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "ORGANIZATIONS_LIST_PERMISSION_REQUIRED",
            message: `Missing Organizations list permission for ${scopeLabel}.`,
            hint: "Need organizations:ListAccounts."
          });
        }
      } finally {
        organizationsClient.destroy();
      }
    }

    if (config.includeControlTower) {
      const scopeLabel = `${plan.profileLabel}/global`;
      const controlTowerClient = new controltower.ControlTowerClient(awsClientConfig(plan.profileName, "us-east-1"));
      try {
        let nextToken = undefined;
        do {
          const response = await controlTowerClient.send(
            new controltower.ListLandingZonesCommand({
              nextToken,
              maxResults: 100
            })
          );
          for (const item of response.landingZones || []) {
            stats.controlTowerLandingZonesScanned += 1;
            addControlTowerLandingZoneRecord(records, plan, item);
          }
          nextToken = response.nextToken;
        } while (nextToken);
      } catch (error) {
        stats.regionErrors += 1;
        const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
        warnings.push(`[${scopeLabel}] ControlTower collection failed: ${detail}`);
        if (isAccessDeniedError(detail)) {
          pushRequiredAction(requiredActions, {
            code: "CONTROLTOWER_LIST_PERMISSION_REQUIRED",
            message: `Missing ControlTower list permission for ${scopeLabel}.`,
            hint: "Need controltower:ListLandingZones."
          });
        }
      } finally {
        controlTowerClient.destroy();
      }
    }
  }

  return { records, stats };
}

function truncateText(textValue, maxBytes) {
  const text = String(textValue || "");
  if (!text) return "";
  const bytes = Buffer.byteLength(text, "utf8");
  if (bytes <= maxBytes) return text;

  let end = text.length;
  while (end > 0 && Buffer.byteLength(text.slice(0, end), "utf8") > maxBytes) {
    end -= 1;
  }
  const kept = text.slice(0, end);
  const dropped = bytes - Buffer.byteLength(kept, "utf8");
  return `${kept}\n... [truncated ${dropped} bytes]`;
}

function linuxSnapshotCommands() {
  return [
    "set +e",
    "echo SNAPSHOT_TS=$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)",
    "echo HOSTNAME=$(hostname 2>/dev/null || true)",
    "echo KERNEL=$(uname -sr 2>/dev/null || true)",
    "echo UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null || true)",
    "echo LOAD=$(cat /proc/loadavg 2>/dev/null || true)",
    "echo MEM=$(free -m 2>/dev/null | awk 'NR==2{print $3\"/\"$2\"MB\"}' || true)",
    "echo DISK=$(df -h --output=source,pcent,target 2>/dev/null | tail -n +2 | tr '\\n' ';' || true)",
    "echo TOP_PROC=$(ps -eo pid,comm,%cpu,%mem --sort=-%cpu 2>/dev/null | head -n 6 | tr '\\n' ';' || true)",
    "echo LISTEN_PORTS=$(ss -lntu 2>/dev/null | awk 'NR>1{print $1\":\"$5}' | head -n 30 | tr '\\n' ';' || true)",
    "echo DOCKER=$(docker ps --format '{{.Names}}' 2>/dev/null | tr '\\n' ',' || true)",
    "echo SYSTEMD_FAILED=$(systemctl --failed --no-legend 2>/dev/null | wc -l || true)"
  ];
}

function windowsSnapshotCommands() {
  return [
    "$ErrorActionPreference='SilentlyContinue'",
    "Write-Output ('SNAPSHOT_TS=' + (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "Write-Output ('HOSTNAME=' + $env:COMPUTERNAME)",
    "Write-Output ('OS=' + (Get-CimInstance Win32_OperatingSystem).Caption)",
    "Write-Output ('UPTIME_SEC=' + [int]((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalSeconds)",
    "Write-Output ('MEM=' + ((Get-CimInstance Win32_OperatingSystem).TotalVisibleMemorySize/1024).ToString('F0') + 'MB')",
    "Write-Output ('DISK=' + ((Get-PSDrive -PSProvider FileSystem | Select-Object -First 6 | ForEach-Object { $_.Name + ':' + [math]::Round($_.Used/1GB,2) + 'GB/' + [math]::Round(($_.Used + $_.Free)/1GB,2) + 'GB' }) -join ';'))",
    "Write-Output ('TOP_PROC=' + ((Get-Process | Sort-Object CPU -Descending | Select-Object -First 6 | ForEach-Object { $_.Id.ToString() + ':' + $_.ProcessName }) -join ';'))",
    "Write-Output ('LISTEN_PORTS=' + ((Get-NetTCPConnection -State Listen | Select-Object -First 30 | ForEach-Object { $_.LocalAddress + ':' + $_.LocalPort }) -join ';'))",
    "Write-Output ('SERVICES_STOPPED=' + (Get-Service | Where-Object {$_.Status -ne 'Running'} | Measure-Object).Count)"
  ];
}

function isWindowsRecord(record) {
  return String(record && record.platform ? record.platform : "").toLowerCase().includes("windows");
}

function isTerminalStatus(status) {
  return new Set([
    "Success",
    "Cancelled",
    "TimedOut",
    "Failed",
    "Cancelling",
    "Delivery Timed Out",
    "Execution Timed Out",
    "Undeliverable",
    "Terminated"
  ]).has(status);
}

async function waitInvocation(ssmClient, commandId, instanceId, timeoutMs) {
  const { ssm } = loadAwsModules();
  const started = Date.now();

  while (Date.now() - started < timeoutMs) {
    try {
      const invocation = await ssmClient.send(
        new ssm.GetCommandInvocationCommand({ CommandId: commandId, InstanceId: instanceId })
      );
      if (isTerminalStatus(invocation.Status)) {
        return { ok: true, invocation };
      }
    } catch (error) {
      const msg = String(error && error.message ? error.message : "").toLowerCase();
      if (!msg.includes("invocationdoesnotexist")) {
        return { ok: false, error };
      }
    }
    await sleep(2000);
  }

  return { ok: false, error: new Error("Timed out waiting for command invocation") };
}

function normalizePemName(value) {
  const base = path.basename(String(value || ""));
  return base.replace(/\.pem$/i, "").toLowerCase();
}

function resolvePemForRecord(record, config) {
  if (record.sshPemPath) {
    const explicit = path.resolve(expandHome(record.sshPemPath));
    if (fs.existsSync(explicit)) {
      return explicit;
    }
    return null;
  }

  const configured = Array.isArray(config.pemPaths) ? config.pemPaths : [];
  const existing = configured.filter((pemPath) => fs.existsSync(pemPath));
  if (!existing.length) return null;
  if (existing.length === 1) return existing[0];

  if (record.sshPemKeyName) {
    const hint = normalizePemName(record.sshPemKeyName);
    const exact = existing.find((pemPath) => normalizePemName(pemPath) === hint);
    if (exact) return exact;

    const partial = existing.find((pemPath) => {
      const base = normalizePemName(pemPath);
      return base.includes(hint) || hint.includes(base);
    });
    if (partial) return partial;
  }

  return null;
}

function escapeSshOptionValue(value) {
  return String(value == null ? "" : value)
    .replace(/\\/g, "\\\\")
    .replace(/"/g, "\\\"");
}

function buildSshProxyConfig(record, config, warnings, requiredActions) {
  const proxyJump = asText(record.sshProxyJump) || asText(config.sshProxyJump);
  const bastionHost = asText(record.sshBastionHost) || asText(config.sshBastionHost);
  const bastionUser = asText(record.sshBastionUser) || asText(config.sshBastionUser) || config.sshUser || "ec2-user";
  const bastionPort = asInt(record.sshBastionPort) || config.sshBastionPort || 22;
  const bastionPemPathRaw = asText(record.sshBastionPemPath) || asText(config.sshBastionPemPath);
  const bastionPemPath = bastionPemPathRaw ? path.resolve(expandHome(bastionPemPathRaw)) : null;

  if (bastionPemPath && !fs.existsSync(bastionPemPath)) {
    pushRequiredAction(requiredActions, {
      code: "BASTION_PEM_KEY_NOT_FOUND",
      message: `Configured bastion PEM key not found: ${bastionPemPath}`,
      hint: "Fix bastionPemPath/--ssh-bastion-pem-path and retry."
    });
    return {
      ok: false,
      transport: "ssh-bastion",
      args: [],
      proxyJump: null,
      bastion: { host: bastionHost, user: bastionUser, port: bastionPort, pemPath: bastionPemPath }
    };
  }

  if (bastionHost) {
    if (proxyJump) {
      warnings.push("Both sshProxyJump and bastionHost are configured; bastionHost route takes precedence.");
    }
    let proxyCommand = `ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=${config.sshConnectTimeoutSec} -p ${bastionPort}`;
    if (bastionPemPath) {
      proxyCommand += ` -i "${escapeSshOptionValue(bastionPemPath)}"`;
    }
    proxyCommand += ` ${bastionUser}@${bastionHost} -W %h:%p`;
    return {
      ok: true,
      transport: "ssh-bastion",
      args: ["-o", `ProxyCommand=${proxyCommand}`],
      proxyJump: null,
      bastion: { host: bastionHost, user: bastionUser, port: bastionPort, pemPath: bastionPemPath }
    };
  }

  if (proxyJump) {
    return {
      ok: true,
      transport: "ssh-proxyjump",
      args: ["-J", proxyJump],
      proxyJump,
      bastion: null
    };
  }

  return {
    ok: true,
    transport: "ssh-pem",
    args: [],
    proxyJump: null,
    bastion: null
  };
}

function runSshCommand(args, timeoutMs) {
  return new Promise((resolve) => {
    const child = spawn("ssh", args, {
      cwd: process.cwd(),
      env: process.env,
      stdio: ["ignore", "pipe", "pipe"]
    });

    let stdout = "";
    let stderr = "";
    let done = false;
    let timedOut = false;

    if (child.stdout) {
      child.stdout.setEncoding("utf8");
      child.stdout.on("data", (chunk) => { stdout += chunk; });
    }
    if (child.stderr) {
      child.stderr.setEncoding("utf8");
      child.stderr.on("data", (chunk) => { stderr += chunk; });
    }

    const timer = setTimeout(() => {
      if (done) return;
      timedOut = true;
      done = true;
      try { child.kill("SIGTERM"); } catch {}
      resolve({ ok: false, code: null, stdout, stderr: stderr || "ssh timed out", timedOut, spawnError: null });
    }, timeoutMs);
    timer.unref();

    child.on("error", (error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({
        ok: false,
        code: null,
        stdout,
        stderr,
        timedOut,
        spawnError: error && error.message ? error.message : String(error)
      });
    });

    child.on("close", (code) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve({ ok: code === 0, code, stdout, stderr, timedOut, spawnError: null });
    });
  });
}

function sshSnapshotCommand(record) {
  if (!isWindowsRecord(record)) {
    return linuxSnapshotCommands().join(" ; ");
  }

  const script = windowsSnapshotCommands().join("; ").replace(/"/g, "\\\"");
  return `powershell -NoProfile -NonInteractive -Command "${script}"`;
}

async function snapshotRecordViaSsh(record, config, warnings, requiredActions, sshAvailable) {
  const host = asText(record.sshHost) || asText(record.publicIp) || asText(record.publicDns) || asText(record.privateIp);
  const user = asText(record.sshUser) || config.sshUser || "ec2-user";
  const port = asInt(record.sshPort) || config.sshPort || 22;
  const collectedAt = new Date().toISOString();

  if (!host) {
    record.runtimeSnapshot = {
      status: "skipped-no-host",
      collectedAt,
      output: "",
      errorOutput: "No host/publicIp/privateIp/publicDns"
    };
    pushRequiredAction(requiredActions, {
      code: "MANUAL_SERVER_HOST_REQUIRED",
      message: `No SSH host could be resolved for manual record '${record.instanceId}'.`,
      hint: "Set host/publicIp/privateIp/publicDns in manual server list."
    });
    return;
  }

  if (!sshAvailable) {
    record.runtimeSnapshot = {
      status: "failed-no-ssh-client",
      collectedAt,
      output: "",
      errorOutput: "ssh command not found in PATH"
    };
    pushRequiredAction(requiredActions, {
      code: "SSH_CLIENT_NOT_FOUND",
      message: "OpenSSH client is not available in PATH.",
      hint: "Install OpenSSH client and verify 'ssh -V' works."
    });
    return;
  }

  let pemPath = resolvePemForRecord(record, config);
  let explicitPemMissing = false;
  if (!pemPath && record.sshPemPath) {
    const explicit = path.resolve(expandHome(record.sshPemPath));
    if (!fs.existsSync(explicit)) {
      explicitPemMissing = true;
      pushRequiredAction(requiredActions, {
        code: "PEM_KEY_NOT_FOUND",
        message: `Configured PEM key not found: ${explicit}`,
        hint: "Fix pemPath in manual server list or --pem-paths."
      });
    }
  }

  if (!pemPath) {
    record.runtimeSnapshot = {
      status: "skipped-no-pem",
      collectedAt,
      output: "",
      errorOutput: "No PEM mapping was resolved for this server."
    };
    if (!explicitPemMissing) {
      pushRequiredAction(requiredActions, {
        code: "PEM_MAPPING_REQUIRED",
        message: `No PEM key mapping for manual server '${record.instanceId}' (${host}).`,
        hint: "Set pemPath per server or pass --pem-paths (single key or keyName-matchable list)."
      });
    }
    return;
  }

  record.sshPemPath = pemPath;
  const target = `${user}@${host}`;
  const proxyConfig = buildSshProxyConfig(record, config, warnings, requiredActions);
  if (!proxyConfig.ok) {
    record.runtimeSnapshot = {
      status: "failed-no-bastion-pem",
      collectedAt,
      transport: proxyConfig.transport,
      host,
      user,
      port,
      proxyJump: proxyConfig.proxyJump,
      bastion: proxyConfig.bastion,
      output: "",
      errorOutput: "Configured bastion PEM key not found."
    };
    return;
  }

  const args = [
    "-i", pemPath,
    "-o", "BatchMode=yes",
    "-o", "StrictHostKeyChecking=accept-new",
    "-o", `ConnectTimeout=${config.sshConnectTimeoutSec}`,
    ...proxyConfig.args,
    "-p", String(port),
    target,
    sshSnapshotCommand(record)
  ];

  const run = await runSshCommand(args, config.snapshotTimeoutSec * 1000 + 15000);
  if (run.spawnError) {
    record.runtimeSnapshot = {
      status: "failed-spawn",
      collectedAt,
      output: "",
      errorOutput: run.spawnError
    };
    pushRequiredAction(requiredActions, {
      code: "SSH_CLIENT_NOT_FOUND",
      message: "Failed to start ssh client.",
      hint: run.spawnError
    });
    return;
  }

  if (run.ok) {
    record.runtimeSnapshot = {
      status: "Success",
      collectedAt,
      transport: proxyConfig.transport,
      host,
      user,
      port,
      proxyJump: proxyConfig.proxyJump,
      bastion: proxyConfig.bastion,
      output: truncateText(run.stdout || "", config.snapshotMaxBytes),
      errorOutput: truncateText(run.stderr || "", config.snapshotMaxBytes)
    };
    return;
  }

  const status = run.timedOut ? "failed-timeout" : "failed-ssh";
  const detail = truncateText((run.stderr || run.stdout || "ssh command failed").trim(), config.snapshotMaxBytes);
  record.runtimeSnapshot = {
    status,
    collectedAt,
    transport: proxyConfig.transport,
    host,
    user,
    port,
    proxyJump: proxyConfig.proxyJump,
    bastion: proxyConfig.bastion,
    output: truncateText(run.stdout || "", config.snapshotMaxBytes),
    errorOutput: detail
  };
  warnings.push(`[manual/${record.region || "unknown"}/${record.instanceId}] SSH snapshot failed: ${detail}`);
  const routeHint = proxyConfig.transport === "ssh-bastion"
    ? "Check bastion host/user/port/key and target security group routing."
    : (proxyConfig.transport === "ssh-proxyjump"
      ? "Check ProxyJump chain/user/key mapping and target reachability."
      : "Check network/security group/user/pem permissions.");
  pushRequiredAction(requiredActions, {
    code: "SSH_AUTH_OR_CONNECT_FAILED",
    message: `SSH snapshot failed for ${record.instanceId} (${target}).`,
    hint: detail || routeHint
  });
}

async function snapshotRecord(record, planLookup, config, warnings, requiredActions) {
  const { ssm } = loadAwsModules();
  const plan = planLookup.get(`${record.profile}::${record.accountId}`);
  if (!plan) {
    record.runtimeSnapshot = {
      status: "skipped-no-plan",
      collectedAt: new Date().toISOString(),
      output: "",
      errorOutput: "plan lookup failed"
    };
    return;
  }

  const ssmClient = new ssm.SSMClient(awsClientConfig(plan.profileName, record.region));
  const commands = isWindowsRecord(record) ? windowsSnapshotCommands() : linuxSnapshotCommands();
  const documentName = isWindowsRecord(record) ? "AWS-RunPowerShellScript" : "AWS-RunShellScript";

  try {
    const sent = await ssmClient.send(
      new ssm.SendCommandCommand({
        DocumentName: documentName,
        InstanceIds: [record.instanceId],
        TimeoutSeconds: config.snapshotTimeoutSec,
        Parameters: { commands },
        Comment: "mcp-aws-manager runtime snapshot"
      })
    );

    const commandId = sent && sent.Command && sent.Command.CommandId ? sent.Command.CommandId : null;
    if (!commandId) {
      record.runtimeSnapshot = {
        status: "failed-no-command-id",
        collectedAt: new Date().toISOString(),
        output: "",
        errorOutput: "no command id"
      };
      return;
    }

    const waited = await waitInvocation(ssmClient, commandId, record.instanceId, config.snapshotTimeoutSec * 1000 + 15000);
    if (!waited.ok) {
      record.runtimeSnapshot = {
        status: "failed-wait",
        collectedAt: new Date().toISOString(),
        output: "",
        errorOutput: waited.error && waited.error.message ? waited.error.message : String(waited.error)
      };
      return;
    }

    const invocation = waited.invocation;
    record.runtimeSnapshot = {
      status: invocation.Status || "unknown",
      statusDetails: invocation.StatusDetails || null,
      collectedAt: new Date().toISOString(),
      commandId,
      documentName,
      output: truncateText(invocation.StandardOutputContent || "", config.snapshotMaxBytes),
      errorOutput: truncateText(invocation.StandardErrorContent || "", config.snapshotMaxBytes)
    };

    if (invocation.Status !== "Success") {
      warnings.push(`[${record.profile}/${record.region}/${record.instanceId}] snapshot status=${invocation.Status || "unknown"}`);
    }
  } catch (error) {
    const detail = `${error.name || "Error"}: ${error.message || String(error)}`;
    record.runtimeSnapshot = {
      status: "failed-send",
      collectedAt: new Date().toISOString(),
      output: "",
      errorOutput: detail
    };

    const lower = detail.toLowerCase();
    if (lower.includes("accessdenied") || lower.includes("not authorized")) {
      pushRequiredAction(requiredActions, {
        code: "SSM_RUNCOMMAND_PERMISSION_REQUIRED",
        message: `Missing SSM RunCommand permission for ${record.profile}/${record.region}.`,
        hint: "Need ssm:SendCommand + ssm:GetCommandInvocation access."
      });
    }
    warnings.push(`[${record.profile}/${record.region}/${record.instanceId}] snapshot failed: ${detail}`);
  } finally {
    ssmClient.destroy();
  }
}

async function mapWithConcurrency(items, concurrency, fn) {
  const queue = Array.from(items);
  const workers = [];
  const max = Math.max(1, Math.round(concurrency || 1));

  async function worker() {
    while (queue.length) {
      const item = queue.shift();
      if (item == null) return;
      await fn(item);
    }
  }

  for (let i = 0; i < max; i += 1) {
    workers.push(worker());
  }
  await Promise.all(workers);
}

function groupEc2RecordsByScope(records) {
  const map = new Map();
  for (const record of records) {
    if (!record || record.resourceType !== "ec2" || !record.instanceId) continue;
    const key = [record.profile || "", record.accountId || "", record.region || ""].join("|");
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(record);
  }
  return map;
}

async function collectRemediation(config, records, plans, warnings, requiredActions) {
  if (!config.autoRemediateSsm) {
    return { attempted: 0, changed: 0 };
  }

  const { ec2, ssm } = loadAwsModules();
  const planLookup = new Map(plans.map((p) => [`${p.profileLabel}::${p.accountId}`, p]));
  const scoped = groupEc2RecordsByScope(records);
  let attempted = 0;
  let changed = 0;

  for (const [scopeKey, scopeRecords] of scoped.entries()) {
    const [profile, accountId, region] = scopeKey.split("|");
    const plan = planLookup.get(`${profile}::${accountId}`);
    if (!plan) {
      for (const record of scopeRecords) {
        if (!record.ssmManaged) {
          record.remediationStatus = "skipped-no-plan";
        }
      }
      continue;
    }

    const scopeLabel = `${profile}/${region}`;
    const ec2Client = new ec2.EC2Client(awsClientConfig(plan.profileName, region));
    const ssmClient = new ssm.SSMClient(awsClientConfig(plan.profileName, region));
    const unmanaged = scopeRecords.filter((r) => !r.ssmManaged);
    let changedInScope = 0;

    try {
      for (const record of unmanaged) {
        attempted += 1;
        const remediation = await remediateInstanceProfile(
          ec2Client,
          record.instanceId,
          config,
          warnings,
          requiredActions,
          scopeLabel
        );
        record.remediationStatus = remediation.status;
        if (remediation.changed) {
          changed += 1;
          changedInScope += 1;
        }
      }

      if (changedInScope > 0 && config.remediationWaitSec > 0) {
        warnings.push(`[${scopeLabel}] Waiting ${config.remediationWaitSec}s for SSM registration after remediation.`);
        await sleep(config.remediationWaitSec * 1000);

        const recheck = await fetchSsmInfoMap(
          ssmClient,
          scopeRecords.map((r) => r.instanceId),
          warnings,
          scopeLabel
        );
        for (const record of scopeRecords) {
          const wasOnline = record.ssmOnline;
          applySsmInfo(record, recheck.get(record.instanceId));
          if (record.remediationStatus && record.ssmOnline && !wasOnline) {
            record.remediationStatus = `${record.remediationStatus};ssm-online`;
          }
        }
      }
    } finally {
      ec2Client.destroy();
      ssmClient.destroy();
    }
  }

  return { attempted, changed };
}

async function collectSnapshots(config, records, plans, warnings, requiredActions) {
  if (!config.runtimeSnapshot) {
    return {
      attempted: 0,
      succeeded: 0,
      ssmAttempted: 0,
      ssmSucceeded: 0,
      sshAttempted: 0,
      sshSucceeded: 0
    };
  }

  const ssmTargets = records.filter((r) => r.ssmOnline === true && r.manualInput !== true);
  const sshTargets = records.filter((r) => r.resourceType === "ec2" && r.manualInput === true);
  const planLookup = new Map(plans.map((p) => [`${p.profileLabel}::${p.accountId}`, p]));
  let attempted = 0;
  let succeeded = 0;
  let ssmAttempted = 0;
  let ssmSucceeded = 0;
  let sshAttempted = 0;
  let sshSucceeded = 0;

  await mapWithConcurrency(ssmTargets, config.snapshotConcurrency || DEFAULT_SNAPSHOT_CONCURRENCY, async (record) => {
    attempted += 1;
    ssmAttempted += 1;
    await snapshotRecord(record, planLookup, config, warnings, requiredActions);
    if (record.runtimeSnapshot && record.runtimeSnapshot.status === "Success") {
      succeeded += 1;
      ssmSucceeded += 1;
    }
  });

  const sshAvailable = sshTargets.length ? commandExists("ssh", ["-V"]) : true;
  await mapWithConcurrency(sshTargets, config.snapshotConcurrency || DEFAULT_SNAPSHOT_CONCURRENCY, async (record) => {
    attempted += 1;
    sshAttempted += 1;
    await snapshotRecordViaSsh(record, config, warnings, requiredActions, sshAvailable);
    if (record.runtimeSnapshot && record.runtimeSnapshot.status === "Success") {
      succeeded += 1;
      sshSucceeded += 1;
    }
  });

  return { attempted, succeeded, ssmAttempted, ssmSucceeded, sshAttempted, sshSucceeded };
}

async function executeRuntimeOperations(config, records, plans, warnings, requiredActions) {
  const remediation = config.manualServerListPath
    ? { attempted: 0, changed: 0 }
    : await collectRemediation(config, records, plans, warnings, requiredActions);
  const snapshots = await collectSnapshots(config, records, plans, warnings, requiredActions);
  return {
    remediationAttempts: remediation.attempted,
    remediationChanged: remediation.changed,
    snapshotAttempted: snapshots.attempted,
    snapshotSucceeded: snapshots.succeeded,
    snapshotSsmAttempted: snapshots.ssmAttempted,
    snapshotSsmSucceeded: snapshots.ssmSucceeded,
    snapshotSshAttempted: snapshots.sshAttempted,
    snapshotSshSucceeded: snapshots.sshSucceeded
  };
}

function buildTopologyArtifacts(records) {
  const list = Array.isArray(records) ? records : [];
  const nodeMap = new Map();
  const edgeMap = new Map();
  const arnToNodeId = new Map();
  const typeCounts = {};
  const profileCounts = {};
  const regionCounts = {};

  function upsertNode(node) {
    if (!node || !node.id) return;
    if (!nodeMap.has(node.id)) nodeMap.set(node.id, node);
  }

  function upsertEdge(from, to, relationType, detail = null) {
    if (!from || !to) return;
    const key = `${from}|${to}|${relationType}`;
    if (edgeMap.has(key)) return;
    edgeMap.set(key, { from, to, relationType, detail });
  }

  let seq = 0;
  for (const record of list) {
    const profile = String(record && record.profile ? record.profile : "unknown");
    const region = String(record && record.region ? record.region : "global");
    const resourceType = String(record && record.resourceType ? record.resourceType : "unknown");
    const resourceId = String(record && (record.resourceId || record.instanceId || record.name) ? (record.resourceId || record.instanceId || record.name) : `record-${seq}`);
    const service = String(record && record.service ? record.service : "unknown");
    seq += 1;

    typeCounts[resourceType] = (typeCounts[resourceType] || 0) + 1;
    profileCounts[profile] = (profileCounts[profile] || 0) + 1;
    const regionKey = `${profile}/${region}`;
    regionCounts[regionKey] = (regionCounts[regionKey] || 0) + 1;

    const profileNodeId = `profile:${profile}`;
    const regionNodeId = `region:${profile}:${region}`;
    const resourceNodeId = `resource:${resourceType}:${profile}:${region}:${resourceId}`;

    upsertNode({ id: profileNodeId, kind: "profile", label: profile, profile });
    upsertNode({ id: regionNodeId, kind: "region", label: `${profile}/${region}`, profile, region });
    upsertNode({
      id: resourceNodeId,
      kind: "resource",
      label: resourceId,
      profile,
      region,
      resourceType,
      service,
      resourceId
    });
    upsertEdge(profileNodeId, regionNodeId, "contains_region");
    upsertEdge(regionNodeId, resourceNodeId, "contains_resource");

    if (record && record.albArn) arnToNodeId.set(String(record.albArn), resourceNodeId);
    if (record && record.targetGroupArn) arnToNodeId.set(String(record.targetGroupArn), resourceNodeId);
    if (record && record.lambdaFunctionArn) arnToNodeId.set(String(record.lambdaFunctionArn), resourceNodeId);
    if (record && record.route53ZoneId) arnToNodeId.set(String(record.route53ZoneId), resourceNodeId);
  }

  for (const record of list) {
    const profile = String(record && record.profile ? record.profile : "unknown");
    const region = String(record && record.region ? record.region : "global");
    const resourceType = String(record && record.resourceType ? record.resourceType : "unknown");
    const resourceId = String(record && (record.resourceId || record.instanceId || record.name) ? (record.resourceId || record.instanceId || record.name) : "unknown");
    const sourceNodeId = `resource:${resourceType}:${profile}:${region}:${resourceId}`;

    if (resourceType === "target_group" && Array.isArray(record.targetGroupLoadBalancers)) {
      for (const albArn of record.targetGroupLoadBalancers) {
        const targetNodeId = arnToNodeId.get(String(albArn));
        if (targetNodeId) {
          upsertEdge(sourceNodeId, targetNodeId, "target_group_attached_to_alb", { albArn });
        }
      }
    }
  }

  const nodes = Array.from(nodeMap.values());
  const edges = Array.from(edgeMap.values());
  return {
    generatedAt: new Date().toISOString(),
    totals: {
      records: list.length,
      nodes: nodes.length,
      edges: edges.length
    },
    byType: typeCounts,
    byProfile: profileCounts,
    byProfileRegion: regionCounts,
    nodes,
    edges
  };
}

function writeJsonArtifact(targetPath, payload, label, warnings, requiredActions, actionCodeOnFail = null) {
  if (!targetPath) return { ok: false, path: null, hash: null };
  try {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    const body = JSON.stringify(payload, null, 2);
    fs.writeFileSync(targetPath, body, "utf8");
    const hash = hashText(body);
    eprint(`Wrote ${label} artifact to ${targetPath}`);
    return { ok: true, path: targetPath, hash };
  } catch (error) {
    const detail = error && error.message ? error.message : String(error);
    warnings.push(`${label} artifact write failed: ${detail}`);
    if (actionCodeOnFail) {
      pushRequiredAction(requiredActions, {
        code: actionCodeOnFail,
        message: `${label} artifact write failed: ${targetPath}`,
        hint: detail
      });
    }
    return { ok: false, path: null, hash: null, error: detail };
  }
}

function buildGeneratedArtifacts(config, state = {}) {
  return {
    outputPath: config && config.outPath ? config.outPath : null,
    outputChannel: config && config.outPath ? "file" : "stdout",
    htmlReportPath: state.htmlReportPath || null,
    topologyPath: state.topologyPath || null,
    relationshipsPath: state.relationshipsPath || null,
    governanceLogPath: state.governanceLogPath || null,
    incidentPayloadPath: state.incidentPayloadPath || null
  };
}

function generatedArtifactsSummary(artifacts) {
  const item = artifacts && typeof artifacts === "object" ? artifacts : {};
  return [
    `output=${item.outputPath || (item.outputChannel || "stdout")}`,
    `html=${item.htmlReportPath || "off"}`,
    `topology=${item.topologyPath || "off"}`,
    `relationships=${item.relationshipsPath || "off"}`,
    `governance=${item.governanceLogPath || "off"}`,
    `incident=${item.incidentPayloadPath || "off"}`
  ].join(", ");
}

function syncRunMetaToPresentationBundle(presentationBundle, runMeta) {
  if (!presentationBundle || typeof presentationBundle !== "object") return;
  const meta = runMeta && typeof runMeta === "object" ? { ...runMeta } : {};
  presentationBundle.runMeta = meta;

  const sections = presentationBundle.sections;
  const payload = sections && typeof sections === "object" ? sections.payload : null;
  const governance = payload && typeof payload === "object" ? payload.governance : null;
  if (!governance || typeof governance !== "object") return;

  payload.governance = {
    ...governance,
    runId: meta.runId || null,
    runStartedAt: meta.runStartedAt || null,
    runFinishedAt: meta.runFinishedAt || null,
    outputHash: meta.outputHash || null,
    recordsHash: meta.recordsHash || null,
    htmlHash: meta.htmlHash || null,
    generatedArtifacts: meta.generatedArtifacts || null
  };
}

function readLastGovernanceEntryHash(logPath) {
  if (!logPath || !fs.existsSync(logPath)) return null;
  try {
    const text = fs.readFileSync(logPath, "utf8");
    const lines = text.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
    if (!lines.length) return null;
    const parsed = JSON.parse(lines[lines.length - 1]);
    if (parsed && parsed.entryHash) return String(parsed.entryHash);
    return null;
  } catch {
    return null;
  }
}

function appendGovernanceLog(config, entry, warnings, requiredActions) {
  if (!config.governanceLogPath) {
    return { persisted: false, path: null, entryHash: null, previousEntryHash: null };
  }
  try {
    fs.mkdirSync(path.dirname(config.governanceLogPath), { recursive: true });
    const previousEntryHash = readLastGovernanceEntryHash(config.governanceLogPath);
    const base = {
      ...entry,
      previousEntryHash: previousEntryHash || null,
      recordedAt: new Date().toISOString()
    };
    const entryHash = hashText(JSON.stringify(base));
    const finalEntry = { ...base, entryHash };
    fs.appendFileSync(config.governanceLogPath, JSON.stringify(finalEntry) + "\n", "utf8");
    return {
      persisted: true,
      path: config.governanceLogPath,
      entryHash,
      previousEntryHash: previousEntryHash || null
    };
  } catch (error) {
    const detail = error && error.message ? error.message : String(error);
    warnings.push(`Governance log write failed: ${detail}`);
    pushRequiredAction(requiredActions, {
      code: "GOVERNANCE_LOG_WRITE_FAILED",
      message: `Failed to persist governance log to ${config.governanceLogPath}`,
      hint: detail
    });
    return { persisted: false, path: config.governanceLogPath, entryHash: null, previousEntryHash: null, error: detail };
  }
}

async function dispatchIncidentEscalation(config, incidentPayload, warnings, requiredActions) {
  const result = {
    escalated: false,
    webhookDispatched: false,
    webhookStatus: null,
    webhookResponseSnippet: null,
    artifactPath: null,
    artifactHash: null
  };

  if (config.incidentOutPath) {
    const artifact = writeJsonArtifact(
      config.incidentOutPath,
      incidentPayload,
      "incident escalation payload",
      warnings,
      requiredActions,
      null
    );
    result.artifactPath = artifact.path;
    result.artifactHash = artifact.hash || null;
  }

  if (!config.incidentWebhookUrl) {
    return result;
  }

  const headers = { "content-type": "application/json" };
  if (config.incidentWebhookToken) {
    const headerName = String(config.incidentWebhookAuthHeader || "Authorization").trim();
    const token = String(config.incidentWebhookToken);
    headers[headerName] = /^bearer\s+/i.test(token) ? token : `Bearer ${token}`;
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.incidentWebhookTimeoutMs || 5000);
  try {
    const response = await fetch(String(config.incidentWebhookUrl), {
      method: "POST",
      headers,
      body: JSON.stringify(incidentPayload),
      signal: controller.signal
    });
    clearTimeout(timer);
    result.webhookStatus = response.status;
    const body = await response.text();
    result.webhookResponseSnippet = truncateText(body, 400);
    if (response.ok) {
      result.escalated = true;
      result.webhookDispatched = true;
      return result;
    }
    pushRequiredAction(requiredActions, {
      code: "INCIDENT_WEBHOOK_DISPATCH_FAILED",
      message: `Incident webhook responded with status ${response.status}.`,
      hint: `url=${config.incidentWebhookUrl}; body=${truncateText(body, 200)}`
    });
    warnings.push(`Incident webhook dispatch failed with HTTP ${response.status}.`);
    return result;
  } catch (error) {
    clearTimeout(timer);
    const detail = error && error.message ? error.message : String(error);
    pushRequiredAction(requiredActions, {
      code: "INCIDENT_WEBHOOK_DISPATCH_FAILED",
      message: "Incident webhook dispatch failed.",
      hint: detail
    });
    warnings.push(`Incident webhook dispatch failed: ${detail}`);
    return result;
  }
}

function enforceDiscoverMutationConfirmation(config, requiredActions, warnings, mutationContext = {}) {
  if (!config.autoRemediateSsm) {
    return { approved: true, requestedMutation: false, policyAllowed: true };
  }

  if (config.enterprisePolicy) {
    const profiles = Array.isArray(config.profiles) && config.profiles.length
      ? config.profiles
      : (Array.isArray(mutationContext.profiles) ? mutationContext.profiles : []);
    const regions = Array.isArray(config.regions) && config.regions.length
      ? config.regions
      : (Array.isArray(mutationContext.regions) ? mutationContext.regions : []);
    const targetCount = Number.isFinite(mutationContext.targetCount)
      ? Math.max(0, Math.round(mutationContext.targetCount))
      : null;

    const policyGate = evaluateMutationPolicy(config.enterprisePolicy, {
      action: "discover_auto_remediate_ssm",
      profiles,
      regions,
      targetCount,
      approvalTicket: config.approvalTicket,
      changeReason: config.changeReason,
      isDiscoverAutoRemediation: true
    });

    if (!policyGate.allowed) {
      for (const violation of policyGate.violations) {
        pushRequiredAction(requiredActions, violation);
      }
      warnings.push("Discover auto-remediation blocked by enterprise policy.");
      config.autoRemediateSsm = false;
      return { approved: false, requestedMutation: true, policyAllowed: false };
    }
  }

  const decision = normalizeUserConfirmation(config.userConfirmation);
  if (decision === "yes") {
    return { approved: true, requestedMutation: true, policyAllowed: true };
  }

  const code = decision === "no" ? "CHANGE_NOT_CONFIRMED" : "CHANGE_CONFIRMATION_REQUIRED";
  pushRequiredAction(requiredActions, {
    code,
    message: "Mutable discover operation requires explicit user confirmation.",
    hint: "Set --user-confirmation yes to execute remediation, or --user-confirmation no to explicitly skip."
  });
  warnings.push("Auto remediation was requested but not confirmed; remediation is skipped.");
  config.autoRemediateSsm = false;
  return { approved: false, requestedMutation: true, policyAllowed: true };
}

function enabledIntegrationCount(state) {
  if (!state || typeof state !== "object" || !state.integrations || typeof state.integrations !== "object") {
    return 0;
  }
  return Object.values(state.integrations).filter((entry) => entry && entry.enabled === true).length;
}

function mergeIntegrationDispatchResult(result, warnings, requiredActions) {
  if (!result || typeof result !== "object") return;
  for (const warning of Array.isArray(result.warnings) ? result.warnings : []) {
    warnings.push(String(warning));
  }
  for (const action of Array.isArray(result.requiredActions) ? result.requiredActions : []) {
    pushRequiredAction(requiredActions, action);
  }
}

function aggregate(config, records) {
  let out = records.slice();
  if (config.managedOnly) {
    out = out.filter((r) => r.resourceType !== "ec2" || r.ssmManaged === true);
  }
  out.sort((a, b) => [a.profile || "", a.accountId || "", a.region || "", a.resourceType || "", a.resourceId || a.instanceId || ""].join("|").localeCompare([b.profile || "", b.accountId || "", b.region || "", b.resourceType || "", b.resourceId || b.instanceId || ""].join("|")));
  return out;
}

function summarizeOutputRecords(records) {
  const byType = {};
  const byService = {};
  const profileSet = new Set();
  const regionSet = new Set();
  let ssmManagedCount = 0;
  let ssmOnlineCount = 0;
  let runtimeSnapshotCount = 0;
  let runtimeSnapshotSuccessCount = 0;
  for (const record of Array.isArray(records) ? records : []) {
    const type = record && record.resourceType ? String(record.resourceType) : "unknown";
    const service = record && record.service ? String(record.service) : "unknown";
    byType[type] = (byType[type] || 0) + 1;
    byService[service] = (byService[service] || 0) + 1;
    if (record && record.profile) profileSet.add(String(record.profile));
    if (record && record.region) regionSet.add(String(record.region));
    if (record && record.ssmManaged === true) ssmManagedCount += 1;
    if (record && record.ssmOnline === true) ssmOnlineCount += 1;
    if (record && record.runtimeSnapshot) {
      runtimeSnapshotCount += 1;
      if (record.runtimeSnapshot.status === "Success") runtimeSnapshotSuccessCount += 1;
    }
  }

  return {
    totalRecords: Array.isArray(records) ? records.length : 0,
    byType,
    byService,
    profiles: Array.from(profileSet).sort(),
    regions: Array.from(regionSet).sort(),
    ssmManagedCount,
    ssmOnlineCount,
    runtimeSnapshotCount,
    runtimeSnapshotSuccessCount
  };
}

function csvEscape(value) {
  if (value == null) return "";
  const text = String(value);
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function toCsvRow(record) {
  return {
    resourceType: record.resourceType,
    service: record.service,
    resourceId: record.resourceId,
    profile: record.profile,
    accountId: record.accountId,
    region: record.region,
    instanceId: record.instanceId,
    name: record.name,
    state: record.state,
    privateIp: record.privateIp,
    publicIp: record.publicIp,
    publicDns: record.publicDns,
    platform: record.platform,
    iamInstanceProfileArn: record.iamInstanceProfileArn,
    ssmManaged: record.ssmManaged,
    ssmOnline: record.ssmOnline,
    ssmPingStatus: record.ssmPingStatus,
    ssmLastPingDateTime: record.ssmLastPingDateTime,
    ssmAgentVersion: record.ssmAgentVersion,
    ssmPlatformName: record.ssmPlatformName,
    ssmPlatformVersion: record.ssmPlatformVersion,
    remediationStatus: record.remediationStatus,
    manualInput: record.manualInput,
    connectionMode: record.connectionMode,
    sshHost: record.sshHost,
    sshUser: record.sshUser,
    sshPort: record.sshPort,
    sshPemPath: record.sshPemPath,
    sshPemKeyName: record.sshPemKeyName,
    sshProxyJump: record.sshProxyJump,
    sshBastionHost: record.sshBastionHost,
    sshBastionUser: record.sshBastionUser,
    sshBastionPort: record.sshBastionPort,
    sshBastionPemPath: record.sshBastionPemPath,
    lambdaFunctionName: record.lambdaFunctionName,
    lambdaFunctionArn: record.lambdaFunctionArn,
    lambdaRuntime: record.lambdaRuntime,
    lambdaHandler: record.lambdaHandler,
    lambdaRole: record.lambdaRole,
    lambdaLastModified: record.lambdaLastModified,
    lambdaState: record.lambdaState,
    lambdaPackageType: record.lambdaPackageType,
    lambdaTimeoutSec: record.lambdaTimeoutSec,
    lambdaMemoryMb: record.lambdaMemoryMb,
    lambdaVpcConfigured: record.lambdaVpcConfigured,
    albArn: record.albArn,
    albType: record.albType,
    albScheme: record.albScheme,
    albDnsName: record.albDnsName,
    albVpcId: record.albVpcId,
    albListenerPorts: record.albListenerPorts,
    targetGroupArn: record.targetGroupArn,
    targetGroupType: record.targetGroupType,
    targetGroupPort: record.targetGroupPort,
    targetGroupProtocol: record.targetGroupProtocol,
    targetGroupVpcId: record.targetGroupVpcId,
    targetGroupLoadBalancers: record.targetGroupLoadBalancers,
    asgName: record.asgName,
    asgDesiredCapacity: record.asgDesiredCapacity,
    asgMinSize: record.asgMinSize,
    asgMaxSize: record.asgMaxSize,
    asgInstanceCount: record.asgInstanceCount,
    asgLaunchTemplate: record.asgLaunchTemplate,
    rdsIdentifier: record.rdsIdentifier,
    rdsEngine: record.rdsEngine,
    rdsEngineVersion: record.rdsEngineVersion,
    rdsStatus: record.rdsStatus,
    rdsMultiAz: record.rdsMultiAz,
    rdsEndpoint: record.rdsEndpoint,
    rdsStorageGb: record.rdsStorageGb,
    elasticacheClusterId: record.elasticacheClusterId,
    elasticacheEngine: record.elasticacheEngine,
    elasticacheEngineVersion: record.elasticacheEngineVersion,
    elasticacheNodeType: record.elasticacheNodeType,
    elasticacheStatus: record.elasticacheStatus,
    elasticacheNumNodes: record.elasticacheNumNodes,
    route53ZoneId: record.route53ZoneId,
    route53ZoneName: record.route53ZoneName,
    route53PrivateZone: record.route53PrivateZone,
    route53RecordSetCount: record.route53RecordSetCount,
    route53CallerReference: record.route53CallerReference,
    vpcId: record.vpcId,
    vpcCidr: record.vpcCidr,
    vpcState: record.vpcState,
    vpcIsDefault: record.vpcIsDefault,
    subnetId: record.subnetId,
    subnetCidr: record.subnetCidr,
    subnetVpcId: record.subnetVpcId,
    subnetAz: record.subnetAz,
    subnetAvailableIps: record.subnetAvailableIps,
    securityGroupId: record.securityGroupId,
    securityGroupVpcId: record.securityGroupVpcId,
    securityGroupIngressCount: record.securityGroupIngressCount,
    securityGroupEgressCount: record.securityGroupEgressCount,
    ecsClusterArn: record.ecsClusterArn,
    ecsClusterName: record.ecsClusterName,
    ecsClusterStatus: record.ecsClusterStatus,
    ecsClusterRunningTasks: record.ecsClusterRunningTasks,
    ecsClusterPendingTasks: record.ecsClusterPendingTasks,
    ecsClusterActiveServices: record.ecsClusterActiveServices,
    ecsServiceArn: record.ecsServiceArn,
    ecsServiceName: record.ecsServiceName,
    ecsServiceClusterArn: record.ecsServiceClusterArn,
    ecsServiceDesiredCount: record.ecsServiceDesiredCount,
    ecsServiceRunningCount: record.ecsServiceRunningCount,
    ecsServicePendingCount: record.ecsServicePendingCount,
    ecsServiceLaunchType: record.ecsServiceLaunchType,
    s3BucketName: record.s3BucketName,
    s3BucketRegion: record.s3BucketRegion,
    s3CreationDate: record.s3CreationDate,
    iamRoleName: record.iamRoleName,
    iamRoleArn: record.iamRoleArn,
    iamRolePath: record.iamRolePath,
    iamRoleCreatedAt: record.iamRoleCreatedAt,
    iamRoleLastUsedAt: record.iamRoleLastUsedAt,
    kmsKeyId: record.kmsKeyId,
    kmsKeyArn: record.kmsKeyArn,
    kmsKeyState: record.kmsKeyState,
    kmsKeyManager: record.kmsKeyManager,
    kmsKeySpec: record.kmsKeySpec,
    cloudwatchAlarmName: record.cloudwatchAlarmName,
    cloudwatchAlarmArn: record.cloudwatchAlarmArn,
    cloudwatchAlarmState: record.cloudwatchAlarmState,
    cloudwatchAlarmNamespace: record.cloudwatchAlarmNamespace,
    cloudwatchAlarmMetricName: record.cloudwatchAlarmMetricName,
    cloudtrailTrailName: record.cloudtrailTrailName,
    cloudtrailTrailArn: record.cloudtrailTrailArn,
    cloudtrailHomeRegion: record.cloudtrailHomeRegion,
    cloudtrailMultiRegion: record.cloudtrailMultiRegion,
    configRecorderName: record.configRecorderName,
    configRecorderStatus: record.configRecorderStatus,
    configDeliveryChannelName: record.configDeliveryChannelName,
    configAllSupported: record.configAllSupported,
    secretName: record.secretName,
    secretArn: record.secretArn,
    secretRotationEnabled: record.secretRotationEnabled,
    secretLastRotatedDate: record.secretLastRotatedDate,
    secretLastChangedDate: record.secretLastChangedDate,
    parameterName: record.parameterName,
    parameterType: record.parameterType,
    parameterTier: record.parameterTier,
    parameterVersion: record.parameterVersion,
    parameterLastModifiedDate: record.parameterLastModifiedDate,
    ecrRepositoryName: record.ecrRepositoryName,
    ecrRepositoryArn: record.ecrRepositoryArn,
    ecrImageTagMutability: record.ecrImageTagMutability,
    ecrScanOnPush: record.ecrScanOnPush,
    ecrImageCount: record.ecrImageCount,
    dynamodbTableName: record.dynamodbTableName,
    dynamodbTableArn: record.dynamodbTableArn,
    dynamodbTableStatus: record.dynamodbTableStatus,
    dynamodbBillingMode: record.dynamodbBillingMode,
    dynamodbItemCount: record.dynamodbItemCount,
    dynamodbTableSizeBytes: record.dynamodbTableSizeBytes,
    snsTopicArn: record.snsTopicArn,
    snsTopicName: record.snsTopicName,
    eventbridgeBusName: record.eventbridgeBusName,
    eventbridgeBusArn: record.eventbridgeBusArn,
    sqsQueueName: record.sqsQueueName,
    sqsQueueUrl: record.sqsQueueUrl,
    sqsQueueArn: record.sqsQueueArn,
    sqsVisibilityTimeoutSec: record.sqsVisibilityTimeoutSec,
    acmCertificateArn: record.acmCertificateArn,
    acmDomainName: record.acmDomainName,
    acmCertificateStatus: record.acmCertificateStatus,
    acmCertificateType: record.acmCertificateType,
    acmNotBefore: record.acmNotBefore,
    acmNotAfter: record.acmNotAfter,
    acmIssuedAt: record.acmIssuedAt,
    acmKeyAlgorithm: record.acmKeyAlgorithm,
    acmInUseByCount: record.acmInUseByCount,
    kinesisStreamName: record.kinesisStreamName,
    kinesisStreamArn: record.kinesisStreamArn,
    kinesisStreamStatus: record.kinesisStreamStatus,
    kinesisOpenShardCount: record.kinesisOpenShardCount,
    kinesisRetentionHours: record.kinesisRetentionHours,
    kinesisEncryptionType: record.kinesisEncryptionType,
    kinesisStreamMode: record.kinesisStreamMode,
    mskClusterArn: record.mskClusterArn,
    mskClusterName: record.mskClusterName,
    mskClusterState: record.mskClusterState,
    mskKafkaVersion: record.mskKafkaVersion,
    mskBrokerNodeCount: record.mskBrokerNodeCount,
    mskStorageMode: record.mskStorageMode,
    budgetName: record.budgetName,
    budgetType: record.budgetType,
    budgetLimitAmount: record.budgetLimitAmount,
    budgetLimitUnit: record.budgetLimitUnit,
    budgetTimeUnit: record.budgetTimeUnit,
    costAnomalyId: record.costAnomalyId,
    costAnomalySeverity: record.costAnomalySeverity,
    costAnomalyImpact: record.costAnomalyImpact,
    costAnomalyStatus: record.costAnomalyStatus,
    costAnomalyService: record.costAnomalyService,
    ebsVolumeId: record.ebsVolumeId,
    ebsVolumeType: record.ebsVolumeType,
    ebsVolumeState: record.ebsVolumeState,
    ebsAvailabilityZone: record.ebsAvailabilityZone,
    ebsSizeGb: record.ebsSizeGb,
    ebsIops: record.ebsIops,
    ebsThroughputMbps: record.ebsThroughputMbps,
    ebsEncrypted: record.ebsEncrypted,
    ebsSnapshotId: record.ebsSnapshotId,
    ebsAttachmentCount: record.ebsAttachmentCount,
    efsFileSystemId: record.efsFileSystemId,
    efsFileSystemArn: record.efsFileSystemArn,
    efsLifeCycleState: record.efsLifeCycleState,
    efsPerformanceMode: record.efsPerformanceMode,
    efsThroughputMode: record.efsThroughputMode,
    efsEncrypted: record.efsEncrypted,
    efsSizeBytes: record.efsSizeBytes,
    efsProvisionedThroughputInMibps: record.efsProvisionedThroughputInMibps,
    eksClusterName: record.eksClusterName,
    eksClusterArn: record.eksClusterArn,
    eksVersion: record.eksVersion,
    eksStatus: record.eksStatus,
    eksEndpoint: record.eksEndpoint,
    eksPlatformVersion: record.eksPlatformVersion,
    eksRoleArn: record.eksRoleArn,
    apiGatewayRestApiId: record.apiGatewayRestApiId,
    apiGatewayRestApiName: record.apiGatewayRestApiName,
    apiGatewayRestApiEndpointType: record.apiGatewayRestApiEndpointType,
    apiGatewayRestApiProtocol: record.apiGatewayRestApiProtocol,
    apiGatewayRestApiCreatedDate: record.apiGatewayRestApiCreatedDate,
    apiGatewayRestApiVersion: record.apiGatewayRestApiVersion,
    apiGatewayV2ApiId: record.apiGatewayV2ApiId,
    apiGatewayV2ApiName: record.apiGatewayV2ApiName,
    apiGatewayV2ProtocolType: record.apiGatewayV2ProtocolType,
    apiGatewayV2ApiEndpoint: record.apiGatewayV2ApiEndpoint,
    apiGatewayV2RouteSelectionExpression: record.apiGatewayV2RouteSelectionExpression,
    apiGatewayV2CreatedDate: record.apiGatewayV2CreatedDate,
    cloudfrontDistributionId: record.cloudfrontDistributionId,
    cloudfrontDistributionArn: record.cloudfrontDistributionArn,
    cloudfrontDomainName: record.cloudfrontDomainName,
    cloudfrontStatus: record.cloudfrontStatus,
    cloudfrontEnabled: record.cloudfrontEnabled,
    cloudfrontPriceClass: record.cloudfrontPriceClass,
    cloudfrontHttpVersion: record.cloudfrontHttpVersion,
    wafWebAclId: record.wafWebAclId,
    wafWebAclArn: record.wafWebAclArn,
    wafWebAclName: record.wafWebAclName,
    wafWebAclDescription: record.wafWebAclDescription,
    wafWebAclScope: record.wafWebAclScope,
    wafWebAclCapacity: record.wafWebAclCapacity,
    shieldProtectionId: record.shieldProtectionId,
    shieldProtectionArn: record.shieldProtectionArn,
    shieldProtectionName: record.shieldProtectionName,
    shieldProtectedResourceArn: record.shieldProtectedResourceArn,
    sfnStateMachineArn: record.sfnStateMachineArn,
    sfnStateMachineName: record.sfnStateMachineName,
    sfnType: record.sfnType,
    sfnCreationDate: record.sfnCreationDate,
    cloudwatchLogGroupName: record.cloudwatchLogGroupName,
    cloudwatchLogGroupArn: record.cloudwatchLogGroupArn,
    cloudwatchLogGroupStoredBytes: record.cloudwatchLogGroupStoredBytes,
    cloudwatchLogGroupRetentionDays: record.cloudwatchLogGroupRetentionDays,
    cloudwatchLogGroupMetricFilterCount: record.cloudwatchLogGroupMetricFilterCount,
    xrayGroupName: record.xrayGroupName,
    xrayGroupArn: record.xrayGroupArn,
    xrayFilterExpression: record.xrayFilterExpression,
    xrayInsightsEnabled: record.xrayInsightsEnabled,
    inspector2FindingArn: record.inspector2FindingArn,
    inspector2FindingTitle: record.inspector2FindingTitle,
    inspector2Severity: record.inspector2Severity,
    inspector2Status: record.inspector2Status,
    inspector2ResourceType: record.inspector2ResourceType,
    redshiftClusterIdentifier: record.redshiftClusterIdentifier,
    redshiftClusterNamespaceArn: record.redshiftClusterNamespaceArn,
    redshiftNodeType: record.redshiftNodeType,
    redshiftClusterStatus: record.redshiftClusterStatus,
    redshiftClusterVersion: record.redshiftClusterVersion,
    redshiftNumberOfNodes: record.redshiftNumberOfNodes,
    redshiftEncrypted: record.redshiftEncrypted,
    redshiftEndpoint: record.redshiftEndpoint,
    opensearchDomainName: record.opensearchDomainName,
    opensearchDomainArn: record.opensearchDomainArn,
    opensearchEngineVersion: record.opensearchEngineVersion,
    opensearchEndpoint: record.opensearchEndpoint,
    opensearchInstanceType: record.opensearchInstanceType,
    opensearchInstanceCount: record.opensearchInstanceCount,
    opensearchVpcId: record.opensearchVpcId,
    opensearchDomainProcessing: record.opensearchDomainProcessing,
    organizationsAccountId: record.organizationsAccountId,
    organizationsAccountName: record.organizationsAccountName,
    organizationsAccountEmail: record.organizationsAccountEmail,
    organizationsAccountStatus: record.organizationsAccountStatus,
    organizationsAccountJoinedMethod: record.organizationsAccountJoinedMethod,
    organizationsAccountJoinedTimestamp: record.organizationsAccountJoinedTimestamp,
    controlTowerLandingZoneArn: record.controlTowerLandingZoneArn,
    controlTowerLandingZoneName: record.controlTowerLandingZoneName,
    controlTowerLandingZoneStatus: record.controlTowerLandingZoneStatus,
    controlTowerLatestAvailableVersion: record.controlTowerLatestAvailableVersion,
    controlTowerLandingZoneVersion: record.controlTowerLandingZoneVersion,
    runtimeSnapshotStatus: record.runtimeSnapshot ? record.runtimeSnapshot.status : null,
    runtimeSnapshotCollectedAt: record.runtimeSnapshot ? record.runtimeSnapshot.collectedAt : null,
    runtimeSnapshotOutput: record.runtimeSnapshot ? record.runtimeSnapshot.output : null,
    runtimeSnapshotError: record.runtimeSnapshot ? record.runtimeSnapshot.errorOutput : null
  };
}

function renderOutput(config, presentationBundle) {
  return renderOutputBundle(config.format, presentationBundle, {
    template: config.rendererTemplate
  });
}

function htmlSafeJson(value) {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026");
}

function renderHtmlReport(records, insights, runMeta, presentation) {
  const payload = htmlSafeJson(Array.isArray(records) ? records : []);
  const insightsPayload = htmlSafeJson(insights && typeof insights === "object" ? insights : {});
  const runMetaPayload = htmlSafeJson(runMeta && typeof runMeta === "object" ? runMeta : {});
  const presentationPayload = htmlSafeJson(presentation && typeof presentation === "object" ? presentation : {});
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>AWS Inventory Report</title>
  <style>
    :root {
      --bg: #0b1220;
      --panel: #121a2b;
      --panel-2: #16233a;
      --text: #eef4ff;
      --muted: #a9bad8;
      --line: #27406b;
      --accent: #2dd4bf;
      --accent-2: #38bdf8;
      --warn: #f59e0b;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      color: var(--text);
      font-family: "Segoe UI", "Noto Sans KR", system-ui, sans-serif;
      background: radial-gradient(1200px 600px at 10% -20%, #1e3a8a 0%, transparent 70%), linear-gradient(160deg, #0b1220 0%, #07101d 100%);
      min-height: 100vh;
    }
    .wrap { max-width: 1280px; margin: 0 auto; padding: 24px; }
    .hero {
      background: linear-gradient(135deg, rgba(45, 212, 191, 0.15), rgba(56, 189, 248, 0.12));
      border: 1px solid var(--line);
      border-radius: 16px;
      padding: 20px;
      backdrop-filter: blur(6px);
    }
    .title { font-size: 28px; font-weight: 700; margin: 0; letter-spacing: 0.3px; }
    .sub { margin: 8px 0 0; color: var(--muted); font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-top: 14px; }
    .card { background: var(--panel); border: 1px solid var(--line); border-radius: 12px; padding: 10px 12px; }
    .card .k { color: var(--muted); font-size: 12px; }
    .card .v { margin-top: 4px; font-size: 18px; font-weight: 700; }
    .tools {
      margin-top: 16px;
      display: grid;
      grid-template-columns: 1.2fr 0.8fr 0.8fr 0.8fr 120px 140px;
      gap: 10px;
    }
    input, select, button {
      width: 100%;
      border-radius: 10px;
      border: 1px solid var(--line);
      background: var(--panel-2);
      color: var(--text);
      padding: 10px 12px;
      font-size: 14px;
    }
    button {
      cursor: pointer;
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      color: #042b33;
      font-weight: 700;
      border: none;
    }
    .table-wrap {
      margin-top: 14px;
      background: rgba(11, 18, 32, 0.65);
      border: 1px solid var(--line);
      border-radius: 14px;
      overflow: auto;
      max-height: calc(100vh - 320px);
    }
    table { width: 100%; border-collapse: collapse; min-width: 980px; }
    th, td { padding: 9px 10px; border-bottom: 1px solid rgba(39, 64, 107, 0.45); text-align: left; font-size: 13px; }
    th { position: sticky; top: 0; background: #0d1729; color: #d9e8ff; z-index: 1; }
    .table-wrap tbody tr { cursor: pointer; transition: background-color 120ms ease; }
    .table-wrap tbody tr:hover { background: rgba(56, 189, 248, 0.09); }
    .table-wrap tbody tr.selected { background: rgba(45, 212, 191, 0.16); }
    td.muted { color: var(--muted); }
    .tag {
      display: inline-block;
      border-radius: 99px;
      padding: 2px 8px;
      font-size: 12px;
      background: #1f2f4f;
      border: 1px solid var(--line);
    }
    .ok { color: #86efac; }
    .warn { color: var(--warn); }
    .bad { color: #fca5a5; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .section {
      margin-top: 14px;
      background: rgba(11, 18, 32, 0.65);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 12px;
    }
    .sec-head {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 10px;
    }
    .sec-title {
      margin: 0;
      font-size: 15px;
      color: #dbeafe;
    }
    .actions {
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .actions button {
      width: auto;
      min-width: 110px;
      background: var(--panel-2);
      color: #dbeafe;
      border: 1px solid var(--line);
      font-size: 12px;
      padding: 8px 10px;
    }
    .box {
      border: 1px solid rgba(39, 64, 107, 0.55);
      border-radius: 10px;
      background: #0d1628;
      padding: 10px;
      overflow: auto;
    }
    .split {
      display: grid;
      grid-template-columns: 1fr;
      gap: 10px;
    }
    .md-view {
      color: #dbeafe;
      font-size: 13px;
      line-height: 1.55;
    }
    .md-view h1, .md-view h2, .md-view h3 {
      margin: 14px 0 8px;
      color: #eef4ff;
    }
    .md-view h1 { font-size: 21px; }
    .md-view h2 { font-size: 17px; }
    .md-view h3 { font-size: 15px; }
    .md-view p, .md-view ul { margin: 8px 0; }
    .md-view ul { padding-left: 18px; }
    .md-view code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      color: #dbeafe;
      background: rgba(148, 163, 184, 0.2);
      border-radius: 6px;
      padding: 1px 6px;
    }
    .md-view table {
      width: 100%;
      min-width: 620px;
      border-collapse: collapse;
      margin: 10px 0;
      border: 1px solid rgba(39, 64, 107, 0.5);
      border-radius: 10px;
      overflow: hidden;
    }
    .md-view th, .md-view td {
      border-bottom: 1px solid rgba(39, 64, 107, 0.35);
      font-size: 12px;
      padding: 7px 8px;
      text-align: left;
    }
    .md-view th {
      background: #122039;
      color: #dbeafe;
      position: static;
    }
    .md-view .none {
      color: var(--muted);
      font-style: italic;
    }
    .md-view pre {
      margin: 8px 0;
      padding: 10px;
      border-radius: 8px;
      border: 1px solid rgba(39, 64, 107, 0.55);
      background: #0a1324;
      max-height: 360px;
      overflow: auto;
      white-space: pre;
      color: #dbeafe;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      line-height: 1.45;
    }
    .md-view pre code {
      background: transparent;
      padding: 0;
    }
    .inventory-help {
      margin-top: 8px;
      color: var(--muted);
      font-size: 12px;
    }
    pre {
      margin: 0;
      white-space: pre-wrap;
      line-height: 1.48;
      font-size: 12px;
      color: #dbeafe;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      max-height: 540px;
      overflow: auto;
    }
    .hint {
      margin-bottom: 8px;
      color: var(--muted);
      font-size: 12px;
    }
    .tabs {
      margin-top: 14px;
      display: flex;
      gap: 8px;
      flex-wrap: wrap;
    }
    .tab-btn {
      width: auto;
      min-width: 120px;
      background: var(--panel-2);
      color: #dbeafe;
      border: 1px solid var(--line);
      font-size: 13px;
      padding: 8px 12px;
    }
    .tab-btn.active {
      background: linear-gradient(135deg, var(--accent), var(--accent-2));
      color: #042b33;
      border: none;
      font-weight: 700;
    }
    .tab-panel { display: none; }
    .tab-panel.active { display: block; }
    .focus-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 10px;
      margin-top: 10px;
    }
    @media (max-width: 900px) {
      .tools { grid-template-columns: 1fr; }
      .focus-grid { grid-template-columns: 1fr; }
      .wrap { padding: 12px; }
      .title { font-size: 22px; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <section class="hero">
      <h1 class="title">AWS Inventory GUI</h1>
      <p class="sub">Interactive local report generated by mcp-aws-manager</p>
      <div class="grid" id="summary"></div>
      <div class="tools">
        <input id="q" type="text" placeholder="Search instance/resource id, name, IP, profile, region..." />
        <select id="serviceFilter"><option value="">All services</option></select>
        <select id="profileFilter"><option value="">All profiles</option></select>
        <select id="regionFilter"><option value="">All regions</option></select>
        <button id="btnReset" type="button">Reset</button>
        <button id="btnCsv" type="button">inventory.csv</button>
      </div>
    </section>
    <div class="tabs" id="tabs">
      <button class="tab-btn active" data-tab="report" type="button">Report</button>
      <button class="tab-btn" data-tab="diagram" type="button">Server Topology</button>
      <button class="tab-btn" data-tab="evidence" type="button">Evidence</button>
      <button class="tab-btn" data-tab="inventory" type="button">Inventory</button>
    </div>
    <section class="section tab-panel active" data-tab-panel="report">
      <div class="sec-head">
        <h2 class="sec-title">Detailed Markdown Report</h2>
        <div class="actions">
          <button id="btnReportMd" type="button">report.md</button>
          <button id="btnEvidenceA" type="button">evidence.json</button>
        </div>
      </div>
      <div class="box"><div id="reportView" class="md-view"></div></div>
    </section>
    <section class="section tab-panel" data-tab-panel="diagram">
      <div class="sec-head">
        <h2 class="sec-title">Server Topology and Relationships</h2>
        <div class="actions">
          <button id="btnDrawio" type="button">diagram.drawio</button>
          <button id="btnTopologySvg" type="button">topology.svg</button>
          <button id="btnRelationSvg" type="button">relationship.svg</button>
        </div>
      </div>
      <div class="split">
        <div class="box">
          <div class="hint">Topology: Profile -> Region -> Type -> Resource</div>
          <div id="topologySvg"></div>
        </div>
        <div class="box">
          <div class="hint">Relationship: DNS / TargetGroup-ALB / ASG heuristic links</div>
          <div id="relationSvg"></div>
          <div id="relationHint" class="hint"></div>
        </div>
      </div>
    </section>
    <section class="section tab-panel" data-tab-panel="evidence">
      <div class="sec-head">
        <h2 class="sec-title">Evidence JSON</h2>
        <div class="actions"><button id="btnEvidenceB" type="button">evidence.json</button></div>
      </div>
      <div class="box"><pre id="evidenceText"></pre></div>
    </section>
    <section class="section tab-panel" data-tab-panel="inventory">
      <div class="sec-head">
        <h2 class="sec-title">Inventory Table</h2>
        <div class="actions"><button id="btnFocusSvg" type="button">focus.svg</button></div>
      </div>
    <div class="inventory-help">Tip: Click a row to open the selected server/resource detail and relationship diagram.</div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>service</th>
            <th>category</th>
            <th>resourceType</th>
            <th>resourceId</th>
            <th>name</th>
            <th>serviceSummary</th>
            <th>profile</th>
            <th>region</th>
            <th>state</th>
            <th>privateIp</th>
            <th>publicIp</th>
            <th>publicDns</th>
            <th>ssm</th>
            <th>snapshot</th>
          </tr>
        </thead>
        <tbody id="rows"></tbody>
      </table>
    </div>
    <div class="focus-grid">
      <div class="box">
        <div class="hint">Selected resource detail</div>
        <div id="invFocusDetail" class="md-view"></div>
      </div>
      <div class="box">
        <div class="hint">Selected resource relationship diagram</div>
        <div id="invFocusSvg"></div>
        <div id="invFocusHint" class="hint"></div>
      </div>
    </div>
    </section>
  </div>
  <script>
    const records = ${payload};
    const domainInsights = ${insightsPayload};
    const runMeta = ${runMetaPayload};
    const presentation = ${presentationPayload};
    const qEl = document.getElementById("q");
    const serviceEl = document.getElementById("serviceFilter");
    const profileEl = document.getElementById("profileFilter");
    const regionEl = document.getElementById("regionFilter");
    const rowsEl = document.getElementById("rows");
    const summaryEl = document.getElementById("summary");
    const reportViewEl = document.getElementById("reportView");
    const evidenceTextEl = document.getElementById("evidenceText");
    const topologyEl = document.getElementById("topologySvg");
    const relationEl = document.getElementById("relationSvg");
    const relationHintEl = document.getElementById("relationHint");
    const invFocusSvgEl = document.getElementById("invFocusSvg");
    const invFocusHintEl = document.getElementById("invFocusHint");
    const invFocusDetailEl = document.getElementById("invFocusDetail");
    const tabButtons = Array.from(document.querySelectorAll(".tab-btn"));
    const tabPanels = Array.from(document.querySelectorAll(".tab-panel"));
    const btnReset = document.getElementById("btnReset");
    const btnCsv = document.getElementById("btnCsv");
    const btnReportMd = document.getElementById("btnReportMd");
    const btnEvidenceA = document.getElementById("btnEvidenceA");
    const btnEvidenceB = document.getElementById("btnEvidenceB");
    const btnDrawio = document.getElementById("btnDrawio");
    const btnTopologySvg = document.getElementById("btnTopologySvg");
    const btnRelationSvg = document.getElementById("btnRelationSvg");
    const btnFocusSvg = document.getElementById("btnFocusSvg");
    const TYPE_ORDER = [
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
    const TYPE_LABEL = {
      ec2: "EC2",
      lambda: "Lambda",
      alb: "ALB/NLB",
      target_group: "Target Group",
      asg: "ASG",
      rds: "RDS",
      elasticache: "ElastiCache",
      route53_zone: "Route53 Zone",
      vpc: "VPC",
      subnet: "Subnet",
      security_group: "Security Group",
      ecs_cluster: "ECS Cluster",
      ecs_service: "ECS Service",
      s3_bucket: "S3 Bucket",
      iam_role: "IAM Role",
      kms_key: "KMS Key",
      cloudwatch_alarm: "CloudWatch Alarm",
      cloudtrail_trail: "CloudTrail Trail",
      config_recorder: "Config Recorder",
      secret: "Secret",
      ssm_parameter: "SSM Parameter",
      ecr_repository: "ECR Repository",
      dynamodb_table: "DynamoDB Table",
      sns_topic: "SNS Topic",
      eventbridge_bus: "EventBridge Bus",
      sqs_queue: "SQS Queue",
      acm_certificate: "ACM Certificate",
      kinesis_stream: "Kinesis Stream",
      msk_cluster: "MSK Cluster",
      budget: "Budget",
      cost_anomaly: "Cost Anomaly",
      ebs_volume: "EBS Volume",
      efs_filesystem: "EFS FileSystem",
      eks_cluster: "EKS Cluster",
      apigateway_rest_api: "API Gateway REST",
      apigatewayv2_api: "API Gateway v2",
      cloudfront_distribution: "CloudFront Distribution",
      waf_web_acl: "WAF Web ACL",
      shield_protection: "Shield Protection",
      sfn_state_machine: "Step Functions",
      cloudwatch_log_group: "CloudWatch Log Group",
      xray_group: "X-Ray Group",
      inspector2_finding: "Inspector2 Finding",
      redshift_cluster: "Redshift Cluster",
      opensearch_domain: "OpenSearch Domain",
      organizations_account: "Organizations Account",
      controltower_landing_zone: "ControlTower Landing Zone"
    };
    const CATEGORY_BY_TYPE = {
      ec2: "Compute",
      lambda: "Compute",
      alb: "Network",
      target_group: "Network",
      asg: "Scaling",
      rds: "Database",
      elasticache: "Cache",
      route53_zone: "DNS",
      vpc: "Network",
      subnet: "Network",
      security_group: "Security",
      ecs_cluster: "Compute",
      ecs_service: "Compute",
      s3_bucket: "Storage",
      iam_role: "Security",
      kms_key: "Security",
      cloudwatch_alarm: "Observability",
      cloudtrail_trail: "Audit",
      config_recorder: "Governance",
      secret: "Security",
      ssm_parameter: "Configuration",
      ecr_repository: "Registry",
      dynamodb_table: "Database",
      sns_topic: "Messaging",
      eventbridge_bus: "Integration",
      sqs_queue: "Messaging",
      acm_certificate: "Security",
      kinesis_stream: "Streaming",
      msk_cluster: "Streaming",
      budget: "FinOps",
      cost_anomaly: "FinOps",
      ebs_volume: "Storage",
      efs_filesystem: "Storage",
      eks_cluster: "Compute",
      apigateway_rest_api: "Integration",
      apigatewayv2_api: "Integration",
      cloudfront_distribution: "Network",
      waf_web_acl: "Security",
      shield_protection: "Security",
      sfn_state_machine: "Integration",
      cloudwatch_log_group: "Observability",
      xray_group: "Observability",
      inspector2_finding: "Security",
      redshift_cluster: "Database",
      opensearch_domain: "Database",
      organizations_account: "Governance",
      controltower_landing_zone: "Governance"
    };
    const state = {
      filtered: [],
      reportMd: "",
      evidenceJson: "",
      drawioXml: "",
      topologySvg: "",
      relationSvg: "",
      focusSvg: "",
      focusNodeId: ""
    };

    const services = Array.from(new Set(records.map(r => r.service || ""))).filter(Boolean).sort();
    const profiles = Array.from(new Set(records.map(r => r.profile || ""))).filter(Boolean).sort();
    const regions = Array.from(new Set(records.map(r => r.region || ""))).filter(Boolean).sort();
    for (const s of services) {
      const op = document.createElement("option");
      op.value = s;
      op.textContent = s;
      serviceEl.appendChild(op);
    }
    for (const p of profiles) {
      const op = document.createElement("option");
      op.value = p;
      op.textContent = p;
      profileEl.appendChild(op);
    }
    for (const r of regions) {
      const op = document.createElement("option");
      op.value = r;
      op.textContent = r;
      regionEl.appendChild(op);
    }

    function esc(v) {
      const span = document.createElement("span");
      span.textContent = v == null ? "" : String(v);
      return span.innerHTML;
    }

    function txt(v) {
      return v == null ? "" : String(v).trim();
    }

    function lower(v) {
      return txt(v).toLowerCase();
    }

    function short(v, len) {
      const text = txt(v);
      if (text.length <= len) return text;
      return text.slice(0, Math.max(0, len - 3)) + "...";
    }

    function mdEsc(v) {
      return txt(v).split("|").join("\\\\|").split("\\r").join(" ").split("\\n").join(" ");
    }

    function displayName(r) {
      return txt(r.name) || txt(r.instanceId) || txt(r.resourceId) || "(unknown)";
    }

    function recordNodeId(r, idx) {
      const type = txt(r.resourceType) || "unknown";
      const profile = txt(r.profile) || "no-profile";
      const region = txt(r.region) || "no-region";
      const key = txt(r.resourceId) || txt(r.instanceId) || txt(r.name) || ("idx-" + idx);
      return [type, profile, region, key].join(":");
    }

    function inferCategory(r) {
      return CATEGORY_BY_TYPE[txt(r.resourceType)] || "Other";
    }

    function inferWorkloadFromName(nameText) {
      const t = lower(nameText);
      if (!t) return "general";
      if (t.includes("bastion")) return "bastion";
      if (t.includes("gateway")) return "gateway";
      if (t.includes("proxy")) return "proxy";
      if (t.includes("front")) return "frontend";
      if (t.includes("dashboard")) return "dashboard";
      if (t.includes("admin")) return "admin";
      if (t.includes("api")) return "api";
      if (t.includes("worker")) return "worker";
      if (t.includes("batch")) return "batch";
      if (t.includes("db")) return "database";
      if (t.includes("cache")) return "cache";
      if (t.includes("auth")) return "auth";
      return "general";
    }

    function joinSummary(parts) {
      return parts.map((v) => txt(v)).filter(Boolean).join(" | ");
    }

    function inferServiceSummary(r) {
      const type = txt(r.resourceType);
      if (type === "ec2") {
        const ssm = r.ssmOnline === true ? "SSM online" : (r.ssmOnline === false ? "SSM offline" : "SSM n/a");
        return joinSummary([
          inferWorkloadFromName(displayName(r)),
          txt(r.state) || "unknown",
          txt(r.publicIp) || txt(r.privateIp) || "-",
          ssm
        ]);
      }
      if (type === "lambda") {
        return joinSummary([
          txt(r.lambdaFunctionName) || displayName(r),
          txt(r.lambdaRuntime) || "-",
          txt(r.lambdaState) || "-"
        ]);
      }
      if (type === "alb") {
        return joinSummary([
          txt(r.albType) || "lb",
          txt(r.albScheme) || "-",
          "listeners " + (txt(r.albListenerPorts) || "-")
        ]);
      }
      if (type === "target_group") {
        return joinSummary([
          (txt(r.targetGroupProtocol) || "-") + ":" + (txt(r.targetGroupPort) || "-"),
          txt(r.targetGroupType) || "-",
          txt(r.targetGroupLoadBalancers) || "-"
        ]);
      }
      if (type === "asg") {
        return joinSummary([
          "desired " + (txt(r.asgDesiredCapacity) || "-"),
          "min " + (txt(r.asgMinSize) || "-"),
          "max " + (txt(r.asgMaxSize) || "-")
        ]);
      }
      if (type === "rds") {
        return joinSummary([
          txt(r.rdsEngine) || "-",
          txt(r.rdsEngineVersion) || "-",
          txt(r.rdsStatus) || "-"
        ]);
      }
      if (type === "elasticache") {
        return joinSummary([
          txt(r.elasticacheEngine) || "-",
          txt(r.elasticacheNodeType) || "-",
          "nodes " + (txt(r.elasticacheNumNodes) || "-")
        ]);
      }
      if (type === "route53_zone") {
        return joinSummary([
          "records " + (txt(r.route53RecordSetCount) || "-"),
          "private " + (txt(r.route53PrivateZone) || "-")
        ]);
      }
      if (type === "vpc") {
        return joinSummary([
          txt(r.vpcCidr) || "-",
          txt(r.vpcState) || "-",
          "default " + (txt(r.vpcIsDefault) || "-")
        ]);
      }
      if (type === "subnet") {
        return joinSummary([
          txt(r.subnetCidr) || "-",
          txt(r.subnetAz) || "-",
          "free-ip " + (txt(r.subnetAvailableIps) || "-")
        ]);
      }
      if (type === "security_group") {
        return joinSummary([
          txt(r.securityGroupId) || "-",
          "in " + (txt(r.securityGroupIngressCount) || "0"),
          "out " + (txt(r.securityGroupEgressCount) || "0")
        ]);
      }
      if (type === "ecs_cluster") {
        return joinSummary([
          txt(r.ecsClusterStatus) || "-",
          "services " + (txt(r.ecsClusterActiveServices) || "0"),
          "running " + (txt(r.ecsClusterRunningTasks) || "0")
        ]);
      }
      if (type === "ecs_service") {
        return joinSummary([
          txt(r.ecsServiceLaunchType) || "-",
          "desired " + (txt(r.ecsServiceDesiredCount) || "0"),
          "running " + (txt(r.ecsServiceRunningCount) || "0")
        ]);
      }
      if (type === "s3_bucket") {
        return joinSummary([
          txt(r.s3BucketRegion) || "-",
          txt(r.s3CreationDate) || "-"
        ]);
      }
      if (type === "iam_role") {
        return joinSummary([
          txt(r.iamRolePath) || "/",
          "lastUsed " + (txt(r.iamRoleLastUsedAt) || "-")
        ]);
      }
      if (type === "kms_key") {
        return joinSummary([
          txt(r.kmsKeyState) || "-",
          txt(r.kmsKeyManager) || "-",
          txt(r.kmsKeySpec) || "-"
        ]);
      }
      if (type === "cloudwatch_alarm") {
        return joinSummary([
          txt(r.cloudwatchAlarmState) || "-",
          txt(r.cloudwatchAlarmNamespace) || "-",
          txt(r.cloudwatchAlarmMetricName) || "-"
        ]);
      }
      if (type === "cloudtrail_trail") {
        return joinSummary([
          txt(r.cloudtrailTrailName) || displayName(r),
          txt(r.cloudtrailHomeRegion) || "-",
          "multi-region " + (txt(r.cloudtrailMultiRegion) || "-")
        ]);
      }
      if (type === "config_recorder") {
        return joinSummary([
          txt(r.configRecorderName) || displayName(r),
          txt(r.configRecorderStatus) || "-",
          txt(r.configDeliveryChannelName) || "-"
        ]);
      }
      if (type === "secret") {
        return joinSummary([
          txt(r.secretName) || displayName(r),
          "rotation " + (txt(r.secretRotationEnabled) || "-"),
          txt(r.secretLastRotatedDate) || txt(r.secretLastChangedDate) || "-"
        ]);
      }
      if (type === "ssm_parameter") {
        return joinSummary([
          txt(r.parameterName) || displayName(r),
          txt(r.parameterType) || "-",
          txt(r.parameterTier) || "-"
        ]);
      }
      if (type === "ecr_repository") {
        return joinSummary([
          txt(r.ecrRepositoryName) || displayName(r),
          txt(r.ecrImageTagMutability) || "-",
          "scan-on-push " + (txt(r.ecrScanOnPush) || "-")
        ]);
      }
      if (type === "dynamodb_table") {
        return joinSummary([
          txt(r.dynamodbTableName) || displayName(r),
          txt(r.dynamodbTableStatus) || "-",
          txt(r.dynamodbBillingMode) || "-"
        ]);
      }
      if (type === "sns_topic") {
        return joinSummary([
          txt(r.snsTopicName) || displayName(r),
          txt(r.snsTopicArn) || "-"
        ]);
      }
      if (type === "eventbridge_bus") {
        return joinSummary([
          txt(r.eventbridgeBusName) || displayName(r),
          txt(r.eventbridgeBusArn) || "-"
        ]);
      }
      if (type === "sqs_queue") {
        return joinSummary([
          txt(r.sqsQueueName) || displayName(r),
          "visibility " + (txt(r.sqsVisibilityTimeoutSec) || "-"),
          txt(r.sqsQueueArn) || "-"
        ]);
      }
      if (type === "acm_certificate") {
        return joinSummary([
          txt(r.acmDomainName) || displayName(r),
          txt(r.acmCertificateStatus) || "-",
          txt(r.acmNotAfter) || "-"
        ]);
      }
      if (type === "kinesis_stream") {
        return joinSummary([
          txt(r.kinesisStreamStatus) || "-",
          "shards " + (txt(r.kinesisOpenShardCount) || "-"),
          txt(r.kinesisEncryptionType) || "-"
        ]);
      }
      if (type === "msk_cluster") {
        return joinSummary([
          txt(r.mskClusterState) || "-",
          "brokers " + (txt(r.mskBrokerNodeCount) || "-"),
          txt(r.mskKafkaVersion) || "-"
        ]);
      }
      if (type === "budget") {
        return joinSummary([
          txt(r.budgetName) || displayName(r),
          txt(r.budgetType) || "-",
          (txt(r.budgetLimitAmount) || "-") + " " + (txt(r.budgetLimitUnit) || "")
        ]);
      }
      if (type === "cost_anomaly") {
        return joinSummary([
          txt(r.costAnomalyId) || displayName(r),
          "severity " + (txt(r.costAnomalySeverity) || "-"),
          "impact " + (txt(r.costAnomalyImpact) || "-")
        ]);
      }
      if (type === "ebs_volume") {
        return joinSummary([
          txt(r.ebsVolumeType) || "-",
          "size " + (txt(r.ebsSizeGb) || "-") + "GB",
          txt(r.ebsVolumeState) || "-"
        ]);
      }
      if (type === "efs_filesystem") {
        return joinSummary([
          txt(r.efsPerformanceMode) || "-",
          txt(r.efsThroughputMode) || "-",
          txt(r.efsLifeCycleState) || "-"
        ]);
      }
      if (type === "eks_cluster") {
        return joinSummary([
          txt(r.eksVersion) || "-",
          txt(r.eksStatus) || "-",
          txt(r.eksEndpoint) || "-"
        ]);
      }
      if (type === "apigateway_rest_api") {
        return joinSummary([
          txt(r.apiGatewayRestApiEndpointType) || "-",
          txt(r.apiGatewayRestApiProtocol) || "REST",
          txt(r.apiGatewayRestApiVersion) || "-"
        ]);
      }
      if (type === "apigatewayv2_api") {
        return joinSummary([
          txt(r.apiGatewayV2ProtocolType) || "-",
          txt(r.apiGatewayV2ApiEndpoint) || "-",
          txt(r.apiGatewayV2RouteSelectionExpression) || "-"
        ]);
      }
      if (type === "cloudfront_distribution") {
        return joinSummary([
          txt(r.cloudfrontStatus) || "-",
          txt(r.cloudfrontDomainName) || "-",
          "enabled " + (txt(r.cloudfrontEnabled) || "-")
        ]);
      }
      if (type === "waf_web_acl") {
        return joinSummary([
          txt(r.wafWebAclScope) || "-",
          "capacity " + (txt(r.wafWebAclCapacity) || "-"),
          txt(r.wafWebAclName) || displayName(r)
        ]);
      }
      if (type === "shield_protection") {
        return joinSummary([
          txt(r.shieldProtectionName) || displayName(r),
          txt(r.shieldProtectedResourceArn) || "-"
        ]);
      }
      if (type === "sfn_state_machine") {
        return joinSummary([
          txt(r.sfnType) || "-",
          txt(r.sfnStateMachineName) || displayName(r)
        ]);
      }
      if (type === "cloudwatch_log_group") {
        return joinSummary([
          txt(r.cloudwatchLogGroupName) || displayName(r),
          "retention " + (txt(r.cloudwatchLogGroupRetentionDays) || "-"),
          "bytes " + (txt(r.cloudwatchLogGroupStoredBytes) || "-")
        ]);
      }
      if (type === "xray_group") {
        return joinSummary([
          txt(r.xrayGroupName) || displayName(r),
          "insights " + (txt(r.xrayInsightsEnabled) || "-")
        ]);
      }
      if (type === "inspector2_finding") {
        return joinSummary([
          txt(r.inspector2Severity) || "-",
          txt(r.inspector2Status) || "-",
          txt(r.inspector2ResourceType) || "-"
        ]);
      }
      if (type === "redshift_cluster") {
        return joinSummary([
          txt(r.redshiftNodeType) || "-",
          "nodes " + (txt(r.redshiftNumberOfNodes) || "-"),
          txt(r.redshiftClusterStatus) || "-"
        ]);
      }
      if (type === "opensearch_domain") {
        return joinSummary([
          txt(r.opensearchEngineVersion) || "-",
          txt(r.opensearchInstanceType) || "-",
          txt(r.opensearchEndpoint) || "-"
        ]);
      }
      if (type === "organizations_account") {
        return joinSummary([
          txt(r.organizationsAccountName) || displayName(r),
          txt(r.organizationsAccountStatus) || "-",
          txt(r.organizationsAccountEmail) || "-"
        ]);
      }
      if (type === "controltower_landing_zone") {
        return joinSummary([
          txt(r.controlTowerLandingZoneName) || displayName(r),
          txt(r.controlTowerLandingZoneStatus) || "-",
          txt(r.controlTowerLandingZoneVersion) || "-"
        ]);
      }
      return joinSummary([txt(r.state) || "-", txt(r.region) || "-"]);
    }

    function yesNo(v) {
      if (v === true) return '<span class="tag ok">yes</span>';
      if (v === false) return '<span class="tag bad">no</span>';
      return '<span class="tag">n/a</span>';
    }

    function summarize(list) {
      const byService = {};
      const byType = {};
      for (const r of list) {
        const key = r.service || "unknown";
        const type = r.resourceType || "unknown";
        byService[key] = (byService[key] || 0) + 1;
        byType[type] = (byType[type] || 0) + 1;
      }
      const ec2 = list.filter((r) => r.resourceType === "ec2");
      const issues = ec2.filter((r) => r.ssmManaged === false || r.ssmOnline === false || lower(r.state) !== "running").length;
      return {
        total: list.length,
        byService,
        byType,
        services: Object.keys(byService).length,
        profiles: Array.from(new Set(list.map((r) => txt(r.profile)).filter(Boolean))).length,
        regions: Array.from(new Set(list.map((r) => txt(r.region)).filter(Boolean))).length,
        ec2: ec2.length,
        lambda: list.filter((r) => r.resourceType === "lambda").length,
        ssmOnline: ec2.filter((r) => r.ssmOnline === true).length,
        publicIp: ec2.filter((r) => Boolean(txt(r.publicIp))).length,
        issues
      };
    }

    function renderSummaryCards(summary) {
      const cards = [
        { k: "Records", v: summary.total },
        { k: "Services", v: summary.services },
        { k: "Profiles", v: summary.profiles },
        { k: "Regions", v: summary.regions },
        { k: "EC2", v: summary.ec2 },
        { k: "Lambda", v: summary.lambda },
        { k: "EC2 SSM Online", v: summary.ssmOnline },
        { k: "EC2 Public IP", v: summary.publicIp },
        { k: "Potential Issues", v: summary.issues }
      ];
      summaryEl.innerHTML = cards
        .map((c) => '<div class="card"><div class="k">' + esc(c.k) + '</div><div class="v">' + esc(c.v) + "</div></div>")
        .join("");
    }

    function setActiveTab(tabName) {
      tabButtons.forEach((btn) => {
        const active = txt(btn.dataset.tab) === tabName;
        btn.classList.toggle("active", active);
      });
      tabPanels.forEach((panel) => {
        const active = txt(panel.dataset.tabPanel) === tabName;
        panel.classList.toggle("active", active);
      });
    }

    function dateStamp() {
      const d = new Date();
      const pad = (n) => String(n).padStart(2, "0");
      return String(d.getFullYear()) + pad(d.getMonth() + 1) + pad(d.getDate()) + "-" + pad(d.getHours()) + pad(d.getMinutes()) + pad(d.getSeconds());
    }

    function datedFileName(base, ext) {
      return base + "-" + dateStamp() + "." + ext;
    }

    function filterRows() {
      const q = qEl.value.trim().toLowerCase();
      const service = serviceEl.value;
      const profile = profileEl.value;
      const region = regionEl.value;
      return records.filter((r) => {
        if (service && (r.service || "") !== service) return false;
        if (profile && (r.profile || "") !== profile) return false;
        if (region && (r.region || "") !== region) return false;
        if (!q) return true;
        const bucket = [
          r.resourceId, r.instanceId, r.name, r.profile, r.region, r.state,
          r.privateIp, r.publicIp, r.publicDns, r.service, r.resourceType,
          r.albDnsName, r.rdsEndpoint, r.route53ZoneName, r.targetGroupLoadBalancers,
          r.acmDomainName, r.kinesisStreamName, r.mskClusterName,
          inferCategory(r), inferServiceSummary(r)
        ].map(v => (v == null ? "" : String(v).toLowerCase())).join("|");
        return bucket.includes(q);
      });
    }

    function markdownTable(headers, rows) {
      if (!rows.length) return "(none)";
      const head = "| " + headers.map(mdEsc).join(" | ") + " |";
      const divider = "| " + headers.map(() => "---").join(" | ") + " |";
      const body = rows.map((row) => "| " + row.map(mdEsc).join(" | ") + " |").join("\\n");
      return head + "\\n" + divider + "\\n" + body;
    }

    function cleanZoneName(v) {
      const t = lower(v);
      return t.endsWith(".") ? t.slice(0, -1) : t;
    }

    function hostBelongsToZone(host, zone) {
      const h = cleanZoneName(host);
      const z = cleanZoneName(zone);
      if (!h || !z) return false;
      return h === z || h.endsWith("." + z);
    }

    function inferRelation(list) {
      const nodes = [];
      const nodeById = new Map();
      const edges = [];
      const edgeSeen = new Set();
      const albByArn = new Map();

      list.forEach((r, idx) => {
        const id = recordNodeId(r, idx);
        if (nodeById.has(id)) return;
        const node = { id, type: txt(r.resourceType) || "unknown", label: short(displayName(r), 42), full: displayName(r), record: r };
        nodeById.set(id, node);
        nodes.push(node);
        if (node.type === "alb" && txt(r.albArn)) albByArn.set(txt(r.albArn), node);
      });

      function addEdge(sourceNode, targetNode, kind) {
        if (!sourceNode || !targetNode) return;
        const key = sourceNode.id + "|" + targetNode.id + "|" + kind;
        if (edgeSeen.has(key)) return;
        edgeSeen.add(key);
        edges.push({ source: sourceNode.id, target: targetNode.id, kind });
      }

      nodes.filter((n) => n.type === "target_group").forEach((tg) => {
        txt(tg.record.targetGroupLoadBalancers)
          .split(",")
          .map((v) => txt(v))
          .filter(Boolean)
          .forEach((arn) => addEdge(tg, albByArn.get(arn), "attached-to"));
      });

      const zones = nodes.filter((n) => n.type === "route53_zone");
      const others = nodes.filter((n) => n.type !== "route53_zone");
      zones.forEach((z) => {
        const zoneName = txt(z.record.route53ZoneName);
        if (!zoneName) return;
        others.forEach((n) => {
          const hosts = [n.record.publicDns, n.record.albDnsName, n.record.rdsEndpoint];
          if (hosts.some((h) => hostBelongsToZone(h, zoneName))) addEdge(z, n, "dns");
        });
      });

      nodes.filter((n) => n.type === "asg").forEach((asg) => {
        const asgName = lower(asg.record.asgName);
        if (!asgName) return;
        nodes.filter((n) => n.type === "ec2").forEach((ec2) => {
          const nm = lower(ec2.record.name);
          if (nm && (nm.includes(asgName) || asgName.includes(nm))) addEdge(asg, ec2, "scales");
        });
      });

      return { nodes, edges };
    }

    function buildReport(list, summary, relation, insights) {
      const lines = [];
      lines.push("# AWS Inventory Detailed Report");
      lines.push("");
      lines.push("- Generated at: " + new Date().toISOString());
      lines.push("- Records: " + summary.total + ", Services: " + summary.services + ", Profiles: " + summary.profiles + ", Regions: " + summary.regions);
      lines.push("- EC2: " + summary.ec2 + " (SSM Online: " + summary.ssmOnline + ", Public IP: " + summary.publicIp + ")");
      lines.push("- Potential Issues: " + summary.issues);
      lines.push("");

      const typeRows = TYPE_ORDER.map((t) => [TYPE_LABEL[t] || t, String(summary.byType[t] || 0)]).filter((r) => Number(r[1]) > 0);
      lines.push("## Resource Counts by Type");
      lines.push("");
      lines.push(markdownTable(["Type", "Count"], typeRows.length ? typeRows : [["(none)", "0"]]));
      lines.push("");

      const serviceRows = Object.entries(summary.byService).sort((a, b) => a[0].localeCompare(b[0])).map(([k, v]) => [k, String(v)]);
      lines.push("## Service Counts");
      lines.push("");
      lines.push(markdownTable(["Service", "Count"], serviceRows.length ? serviceRows : [["(none)", "0"]]));
      lines.push("");

      const ec2 = list.filter((r) => r.resourceType === "ec2");
      lines.push("## EC2 Detail");
      lines.push("");
      if (!ec2.length) {
        lines.push("(none)");
      } else {
        lines.push(markdownTable(
          ["Name", "InstanceId", "Profile", "Region", "State", "PublicIP", "PrivateIP", "SSM Online"],
          ec2.map((r) => [displayName(r), txt(r.instanceId) || txt(r.resourceId), txt(r.profile), txt(r.region), txt(r.state), txt(r.publicIp) || "-", txt(r.privateIp) || "-", r.ssmOnline === true ? "yes" : (r.ssmOnline === false ? "no" : "n/a")])
        ));
      }
      lines.push("");

      const ec2Issues = ec2
        .filter((r) => r.ssmManaged === false || r.ssmOnline === false || lower(r.state) !== "running")
        .map((r) => [
          displayName(r),
          txt(r.instanceId) || txt(r.resourceId),
          txt(r.profile),
          txt(r.region),
          txt(r.state) || "-",
          r.ssmManaged === false ? "no" : (r.ssmManaged === true ? "yes" : "n/a"),
          r.ssmOnline === false ? "no" : (r.ssmOnline === true ? "yes" : "n/a"),
          txt(r.publicIp) || txt(r.privateIp) || "-"
        ]);
      lines.push("## EC2 Action Candidates");
      lines.push("");
      lines.push(markdownTable(
        ["Name", "InstanceId", "Profile", "Region", "State", "SSM Managed", "SSM Online", "Reachable IP"],
        ec2Issues.length ? ec2Issues : [["(none)", "-", "-", "-", "-", "-", "-", "-"]]
      ));
      lines.push("");

      function pushDetail(title, headers, rows) {
        lines.push("## " + title);
        lines.push("");
        lines.push(markdownTable(headers, rows.length ? rows : [["(none)"]]));
        lines.push("");
      }

      const lambdaRows = list
        .filter((r) => r.resourceType === "lambda")
        .map((r) => [
          txt(r.lambdaFunctionName) || displayName(r),
          txt(r.lambdaRuntime) || "-",
          txt(r.lambdaState) || "-",
          txt(r.lambdaRole) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (lambdaRows.length) {
        pushDetail("Lambda Detail", ["Function", "Runtime", "State", "Role", "Region", "Profile"], lambdaRows);
      }

      const albRows = list
        .filter((r) => r.resourceType === "alb")
        .map((r) => [
          displayName(r),
          txt(r.albType) || "-",
          txt(r.albScheme) || "-",
          txt(r.albDnsName) || "-",
          txt(r.albVpcId) || "-",
          txt(r.albListenerPorts) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (albRows.length) {
        pushDetail("ALB/NLB Detail", ["Name", "Type", "Scheme", "DNS", "VPC", "Listeners", "Region", "Profile"], albRows);
      }

      const tgRows = list
        .filter((r) => r.resourceType === "target_group")
        .map((r) => [
          displayName(r),
          txt(r.targetGroupType) || "-",
          txt(r.targetGroupProtocol) || "-",
          txt(r.targetGroupPort) || "-",
          txt(r.targetGroupLoadBalancers) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (tgRows.length) {
        pushDetail("Target Group Detail", ["Name", "TargetType", "Protocol", "Port", "LoadBalancers", "Region", "Profile"], tgRows);
      }

      const asgRows = list
        .filter((r) => r.resourceType === "asg")
        .map((r) => [
          txt(r.asgName) || displayName(r),
          txt(r.asgDesiredCapacity) || "-",
          txt(r.asgMinSize) || "-",
          txt(r.asgMaxSize) || "-",
          txt(r.asgInstanceCount) || "-",
          txt(r.asgLaunchTemplate) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (asgRows.length) {
        pushDetail("ASG Detail", ["Name", "Desired", "Min", "Max", "Instances", "LaunchTemplate", "Region", "Profile"], asgRows);
      }

      const rdsRows = list
        .filter((r) => r.resourceType === "rds")
        .map((r) => [
          txt(r.rdsIdentifier) || displayName(r),
          txt(r.rdsEngine) || "-",
          txt(r.rdsEngineVersion) || "-",
          txt(r.rdsStatus) || "-",
          txt(r.rdsEndpoint) || "-",
          txt(r.rdsStorageGb) || "-",
          txt(r.rdsMultiAz),
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (rdsRows.length) {
        pushDetail("RDS Detail", ["Identifier", "Engine", "Version", "Status", "Endpoint", "Storage(GB)", "MultiAZ", "Region", "Profile"], rdsRows);
      }

      const ecRows = list
        .filter((r) => r.resourceType === "elasticache")
        .map((r) => [
          txt(r.elasticacheClusterId) || displayName(r),
          txt(r.elasticacheEngine) || "-",
          txt(r.elasticacheEngineVersion) || "-",
          txt(r.elasticacheNodeType) || "-",
          txt(r.elasticacheStatus) || "-",
          txt(r.elasticacheNumNodes) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (ecRows.length) {
        pushDetail("ElastiCache Detail", ["Cluster", "Engine", "Version", "NodeType", "Status", "Nodes", "Region", "Profile"], ecRows);
      }

      const zoneRows = list
        .filter((r) => r.resourceType === "route53_zone")
        .map((r) => [
          txt(r.route53ZoneName) || displayName(r),
          txt(r.route53ZoneId) || "-",
          txt(r.route53PrivateZone),
          txt(r.route53RecordSetCount) || "-",
          txt(r.route53CallerReference) || "-",
          txt(r.profile) || "-"
        ]);
      if (zoneRows.length) {
        pushDetail("Route53 Hosted Zone Detail", ["ZoneName", "ZoneId", "Private", "RecordSets", "CallerReference", "Profile"], zoneRows);
      }

      const vpcRows = list
        .filter((r) => r.resourceType === "vpc")
        .map((r) => [
          txt(r.vpcId) || displayName(r),
          txt(r.vpcCidr) || "-",
          txt(r.vpcState) || "-",
          txt(r.vpcIsDefault),
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (vpcRows.length) {
        pushDetail("VPC Detail", ["VpcId", "CIDR", "State", "Default", "Region", "Profile"], vpcRows);
      }

      const subnetRows = list
        .filter((r) => r.resourceType === "subnet")
        .map((r) => [
          txt(r.subnetId) || displayName(r),
          txt(r.subnetVpcId) || "-",
          txt(r.subnetCidr) || "-",
          txt(r.subnetAz) || "-",
          txt(r.subnetAvailableIps) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (subnetRows.length) {
        pushDetail("Subnet Detail", ["SubnetId", "VpcId", "CIDR", "AZ", "AvailableIPs", "Region", "Profile"], subnetRows);
      }

      const sgRows = list
        .filter((r) => r.resourceType === "security_group")
        .map((r) => [
          txt(r.securityGroupId) || displayName(r),
          txt(r.securityGroupVpcId) || "-",
          txt(r.securityGroupIngressCount) || "0",
          txt(r.securityGroupEgressCount) || "0",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (sgRows.length) {
        pushDetail("Security Group Detail", ["GroupId", "VpcId", "IngressRules", "EgressRules", "Region", "Profile"], sgRows);
      }

      const ecsClusterRows = list
        .filter((r) => r.resourceType === "ecs_cluster")
        .map((r) => [
          txt(r.ecsClusterName) || displayName(r),
          txt(r.ecsClusterStatus) || "-",
          txt(r.ecsClusterActiveServices) || "0",
          txt(r.ecsClusterRunningTasks) || "0",
          txt(r.ecsClusterPendingTasks) || "0",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (ecsClusterRows.length) {
        pushDetail("ECS Cluster Detail", ["Cluster", "Status", "ActiveServices", "RunningTasks", "PendingTasks", "Region", "Profile"], ecsClusterRows);
      }

      const ecsServiceRows = list
        .filter((r) => r.resourceType === "ecs_service")
        .map((r) => [
          txt(r.ecsServiceName) || displayName(r),
          txt(r.ecsServiceLaunchType) || "-",
          txt(r.ecsServiceDesiredCount) || "0",
          txt(r.ecsServiceRunningCount) || "0",
          txt(r.ecsServicePendingCount) || "0",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (ecsServiceRows.length) {
        pushDetail("ECS Service Detail", ["Service", "LaunchType", "Desired", "Running", "Pending", "Region", "Profile"], ecsServiceRows);
      }

      const s3Rows = list
        .filter((r) => r.resourceType === "s3_bucket")
        .map((r) => [
          txt(r.s3BucketName) || displayName(r),
          txt(r.s3BucketRegion) || "-",
          txt(r.s3CreationDate) || "-",
          txt(r.profile) || "-"
        ]);
      if (s3Rows.length) {
        pushDetail("S3 Bucket Detail", ["Bucket", "Region", "CreatedAt", "Profile"], s3Rows);
      }

      const iamRows = list
        .filter((r) => r.resourceType === "iam_role")
        .map((r) => [
          txt(r.iamRoleName) || displayName(r),
          txt(r.iamRolePath) || "-",
          txt(r.iamRoleCreatedAt) || "-",
          txt(r.iamRoleLastUsedAt) || "-",
          txt(r.profile) || "-"
        ]);
      if (iamRows.length) {
        pushDetail("IAM Role Detail", ["Role", "Path", "CreatedAt", "LastUsedAt", "Profile"], iamRows);
      }

      const kmsRows = list
        .filter((r) => r.resourceType === "kms_key")
        .map((r) => [
          txt(r.kmsKeyId) || displayName(r),
          txt(r.kmsKeyState) || "-",
          txt(r.kmsKeyManager) || "-",
          txt(r.kmsKeySpec) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (kmsRows.length) {
        pushDetail("KMS Key Detail", ["KeyId", "State", "Manager", "Spec", "Region", "Profile"], kmsRows);
      }

      const alarmRows = list
        .filter((r) => r.resourceType === "cloudwatch_alarm")
        .map((r) => [
          txt(r.cloudwatchAlarmName) || displayName(r),
          txt(r.cloudwatchAlarmState) || "-",
          txt(r.cloudwatchAlarmNamespace) || "-",
          txt(r.cloudwatchAlarmMetricName) || "-",
          txt(r.region) || "-",
          txt(r.profile) || "-"
        ]);
      if (alarmRows.length) {
        pushDetail("CloudWatch Alarm Detail", ["Alarm", "State", "Namespace", "Metric", "Region", "Profile"], alarmRows);
      }

      lines.push("## Relationship Inference");
      lines.push("");
      if (!relation.edges.length) {
        lines.push("(none)");
      } else {
        const byId = new Map(relation.nodes.map((n) => [n.id, n]));
        lines.push(markdownTable(
          ["Source", "Relation", "Target"],
          relation.edges.slice(0, 400).map((e) => [byId.get(e.source) ? byId.get(e.source).label : e.source, e.kind, byId.get(e.target) ? byId.get(e.target).label : e.target])
        ));
      }
      lines.push("");

      const iac = insights && insights.iac ? insights.iac : {};
      const cicd = insights && insights.cicd ? insights.cicd : {};
      const backupDr = insights && insights.backupDr ? insights.backupDr : {};
      const security = insights && insights.security ? insights.security : {};
      const finops = insights && insights.finops ? insights.finops : {};
      const application = insights && insights.application ? insights.application : {};
      const incident = insights && insights.incident ? insights.incident : {};
      lines.push("## Domain Analysis Summary");
      lines.push("");
      lines.push(markdownTable(
        ["Domain", "Status", "Key Metrics"],
        [
          ["IaC Drift", txt(iac.status) || "n/a", "stacks " + (txt(iac.scannedStacks) || "0") + ", drifted " + (txt(iac.driftedStacks) || "0") + ", failed " + (txt(iac.failedStacks) || "0")],
          ["CI/CD", txt(cicd.status) || "n/a", "pipelines " + (txt(cicd.pipelinesScanned) || "0") + ", failing " + (txt(cicd.pipelinesFailing) || "0") + ", in-progress " + (txt(cicd.pipelinesInProgress) || "0")],
          ["Backup/DR", txt(backupDr.status) || "n/a", "plans " + (txt(backupDr.backupPlans) || "0") + ", protected " + (txt(backupDr.protectedResources) || "0") + ", coverage " + (backupDr.coveragePct == null ? "n/a" : (txt(backupDr.coveragePct) + "%"))],
          ["Security", txt(security.status) || "n/a", "high/critical " + (txt(security.highOrCritical) || "0") + ", securityhub " + (txt(security.securityHubFindings) || "0") + ", guardduty-detectors " + (txt(security.guardDutyDetectors) || "0") + ", acm-expiring " + (txt(security.acmCertificatesExpiringSoon) || "0")],
          ["FinOps", txt(finops.status) || "n/a", "cost-7d $" + (txt(finops.totalCost7dUsd) || "0") + ", avg-daily $" + (txt(finops.avgDailyCostUsd) || "0") + ", peak-daily $" + (txt(finops.peakDailyCostUsd) || "0")],
          ["Application", txt(application.status) || "n/a", "runtime-coverage " + (application.runtimeCoveragePct == null ? "n/a" : (txt(application.runtimeCoveragePct) + "%")) + ", degraded-hosts " + (txt(application.degradedHosts) || "0") + ", ecs-degraded " + (txt(application.ecsServicesDegraded) || "0") + ", managed-degraded " + (txt(application.managedServicesDegraded) || "0")],
          ["Incident", txt(incident.status) || "n/a", "severity " + (txt(incident.severity) || "none") + ", triggers " + (txt(incident.triggerCount) || "0")]
        ]
      ));
      lines.push("");
      lines.push("## Application Layer Analysis");
      lines.push("");
      lines.push(markdownTable(
        ["Metric", "Value"],
        [
          ["status", txt(application.status) || "n/a"],
          ["ec2Hosts", txt(application.ec2Hosts) || "0"],
          ["runtimeCoveragePct", application.runtimeCoveragePct == null ? "n/a" : (txt(application.runtimeCoveragePct) + "%")],
          ["runtimeSnapshotsSuccess", txt(application.runtimeSnapshotsSuccess) || "0"],
          ["degradedHosts", txt(application.degradedHosts) || "0"],
          ["ecsServicesDegraded", txt(application.ecsServicesDegraded) || "0"],
          ["managedServicesDegraded", txt(application.managedServicesDegraded) || "0"],
          ["managedServicesTransitional", txt(application.managedServicesTransitional) || "0"],
          ["lambdaNonActive", txt(application.lambdaNonActive) || "0"],
          ["publicEc2Hosts", application.publicEntryPoints && application.publicEntryPoints.publicEc2Hosts != null ? txt(application.publicEntryPoints.publicEc2Hosts) : "0"],
          ["internetFacingAlb", application.publicEntryPoints && application.publicEntryPoints.internetFacingAlb != null ? txt(application.publicEntryPoints.internetFacingAlb) : "0"],
          ["apiGatewayCount", application.publicEntryPoints && application.publicEntryPoints.apiGatewayCount != null ? txt(application.publicEntryPoints.apiGatewayCount) : "0"],
          ["apiGatewayPublic", application.publicEntryPoints && application.publicEntryPoints.apiGatewayPublic != null ? txt(application.publicEntryPoints.apiGatewayPublic) : "0"],
          ["apiGatewayPrivate", application.publicEntryPoints && application.publicEntryPoints.apiGatewayPrivate != null ? txt(application.publicEntryPoints.apiGatewayPrivate) : "0"],
          ["cloudfrontDistributions", application.publicEntryPoints && application.publicEntryPoints.cloudfrontDistributions != null ? txt(application.publicEntryPoints.cloudfrontDistributions) : "0"]
        ]
      ));
      lines.push("");
      const managedHealth = application && application.managedServiceHealth && typeof application.managedServiceHealth === "object"
        ? application.managedServiceHealth
        : {};
      const managedRows = Object.keys(managedHealth)
        .sort()
        .map((serviceName) => {
          const row = managedHealth[serviceName] || {};
          const extras = [];
          if (row.disabled != null) extras.push("disabled " + txt(row.disabled));
          if (row.processing != null) extras.push("processing " + txt(row.processing));
          return [
            serviceName,
            txt(row.total) || "0",
            txt(row.healthy) || "0",
            txt(row.transitional) || "0",
            txt(row.degraded) || "0",
            txt(row.unknown) || "0",
            extras.length ? extras.join(", ") : "-"
          ];
        });
      lines.push(markdownTable(
        ["Managed Service", "Total", "Healthy", "Transitional", "Degraded", "Unknown", "Extra"],
        managedRows.length ? managedRows : [["(none)", "0", "0", "0", "0", "0", "-"]]
      ));
      lines.push("");
      const appFindings = Array.isArray(application.findings) ? application.findings : [];
      lines.push(markdownTable(
        ["Scope", "Severity", "Kind", "Value", "Message"],
        appFindings.length
          ? appFindings.slice(0, 50).map((f) => [txt(f.scope) || "-", txt(f.severity) || "-", txt(f.kind) || "-", txt(f.value) || "-", txt(f.message) || "-"])
          : [["(none)", "-", "-", "-", "-"]]
      ));
      lines.push("");
      lines.push("## Notes");
      lines.push("");
      lines.push("- Relationship inference is heuristic and can include false positives.");
      return lines.join("\\n");
    }

    function mdInline(v) {
      return esc(v).replace(/\x60([^\x60]+)\x60/g, "<code>$1</code>");
    }

    function mdTableCells(line) {
      return txt(line)
        .replace(/^\\|/, "")
        .replace(/\\|$/, "")
        .split("|")
        .map((cell) => txt(cell).replace(/\\\\\\|/g, "|"));
    }

    function renderMarkdown(mdText) {
      const lines = String(mdText || "").replace(/\\r/g, "").split("\\n");
      const html = [];
      const fence = "\\x60\\x60\\x60";
      let i = 0;
      while (i < lines.length) {
        const line = lines[i];
        const trimmed = txt(line);
        if (!trimmed) {
          i += 1;
          continue;
        }

        const heading = line.match(/^(#{1,3})\\s+(.+)$/);
        if (heading) {
          const level = heading[1].length;
          html.push("<h" + level + ">" + mdInline(heading[2]) + "</h" + level + ">");
          i += 1;
          continue;
        }

        if (trimmed.startsWith("|") && i + 1 < lines.length && /^\\s*\\|[-:\\s|]+\\|\\s*$/.test(lines[i + 1])) {
          const headers = mdTableCells(lines[i]);
          i += 2;
          const rows = [];
          while (i < lines.length && txt(lines[i]).startsWith("|")) {
            rows.push(mdTableCells(lines[i]));
            i += 1;
          }
          const headHtml = headers.map((cell) => "<th>" + mdInline(cell) + "</th>").join("");
          const bodyHtml = rows.map((row) => "<tr>" + headers.map((_, idx) => "<td>" + mdInline(row[idx] == null ? "" : row[idx]) + "</td>").join("") + "</tr>").join("");
          html.push("<table><thead><tr>" + headHtml + "</tr></thead><tbody>" + bodyHtml + "</tbody></table>");
          continue;
        }

        if (trimmed.startsWith(fence)) {
          const codeLines = [];
          i += 1;
          while (i < lines.length && !txt(lines[i]).startsWith(fence)) {
            codeLines.push(lines[i]);
            i += 1;
          }
          if (i < lines.length && txt(lines[i]).startsWith(fence)) i += 1;
          html.push("<pre><code>" + esc(codeLines.join("\\n")) + "</code></pre>");
          continue;
        }

        if (trimmed.startsWith("- ")) {
          const items = [];
          while (i < lines.length && txt(lines[i]).startsWith("- ")) {
            items.push(txt(lines[i]).slice(2));
            i += 1;
          }
          html.push("<ul>" + items.map((item) => "<li>" + mdInline(item) + "</li>").join("") + "</ul>");
          continue;
        }

        if (trimmed === "(none)") {
          html.push('<p class="none">(none)</p>');
          i += 1;
          continue;
        }

        html.push("<p>" + mdInline(trimmed) + "</p>");
        i += 1;
      }
      return html.join("");
    }

    function laneX(type) {
      const order = [
        "profile",
        "region",
        "type",
        "resource",
        "route53_zone",
        "vpc",
        "subnet",
        "security_group",
        "alb",
        "target_group",
        "asg",
        "ecs_cluster",
        "ecs_service",
        "ec2",
        "lambda",
        "rds",
        "elasticache",
        "s3_bucket",
        "acm_certificate",
        "iam_role",
        "kms_key",
        "kinesis_stream",
        "msk_cluster",
        "cloudwatch_alarm",
        "unknown"
      ];
      const idx = Math.max(0, order.indexOf(type));
      return 24 + (idx * 155);
    }

    function nodeFill(type) {
      if (type === "ec2") return "#dbeafe";
      if (type === "lambda") return "#fef3c7";
      if (type === "alb") return "#dcfce7";
      if (type === "target_group") return "#fde68a";
      if (type === "asg") return "#ede9fe";
      if (type === "rds") return "#fee2e2";
      if (type === "elasticache") return "#ffedd5";
      if (type === "route53_zone") return "#cffafe";
      if (type === "vpc") return "#c7d2fe";
      if (type === "subnet") return "#dbeafe";
      if (type === "security_group") return "#fee2e2";
      if (type === "ecs_cluster") return "#fde68a";
      if (type === "ecs_service") return "#fef3c7";
      if (type === "s3_bucket") return "#d1fae5";
      if (type === "acm_certificate") return "#fce7f3";
      if (type === "iam_role") return "#e2e8f0";
      if (type === "kms_key") return "#fce7f3";
      if (type === "kinesis_stream") return "#d1fae5";
      if (type === "msk_cluster") return "#dcfce7";
      if (type === "cloudwatch_alarm") return "#ffedd5";
      return "#e2e8f0";
    }

    function renderSvg(layout, title) {
      const nodeMap = new Map(layout.nodes.map((n) => [n.id, n]));
      let out = '<svg xmlns="http://www.w3.org/2000/svg" width="' + layout.width + '" height="' + layout.height + '" viewBox="0 0 ' + layout.width + " " + layout.height + '">';
      out += '<rect x="0" y="0" width="' + layout.width + '" height="' + layout.height + '" fill="#0b1424"/>';
      out += '<text x="12" y="20" fill="#a8bcdd" font-size="12" font-family="Segoe UI, sans-serif">' + esc(title) + "</text>";
      for (const e of layout.edges) {
        const s = nodeMap.get(e.source);
        const t = nodeMap.get(e.target);
        if (!s || !t) continue;
        const sx = s.x + s.w;
        const sy = s.y + (s.h / 2);
        const tx = t.x;
        const ty = t.y + (t.h / 2);
        const mx = Math.round((sx + tx) / 2);
        const color = e.kind === "dns" ? "#7dd3fc" : (e.kind === "attached-to" ? "#34d399" : "#a5b4fc");
        out += '<path d="M ' + sx + " " + sy + " C " + mx + " " + sy + ", " + mx + " " + ty + ", " + tx + " " + ty + '" stroke="' + color + '" stroke-width="1.35" fill="none" opacity="0.9"/>';
      }
      for (const n of layout.nodes) {
        out += "<g>";
        out += '<rect x="' + n.x + '" y="' + n.y + '" width="' + n.w + '" height="' + n.h + '" rx="7" ry="7" fill="' + n.fill + '" stroke="#1f3253" stroke-width="1"/>';
        out += "<title>" + esc(n.full || n.label) + "</title>";
        out += '<text x="' + (n.x + 7) + '" y="' + (n.y + 16) + '" fill="#0f172a" font-size="11" font-family="Segoe UI, sans-serif">' + esc(short(n.label, 30)) + "</text>";
        if (n.sub) out += '<text x="' + (n.x + 7) + '" y="' + (n.y + 29) + '" fill="#334155" font-size="10" font-family="Segoe UI, sans-serif">' + esc(short(n.sub, 32)) + "</text>";
        out += "</g>";
      }
      out += "</svg>";
      return out;
    }

    function layoutTopology(list) {
      const byProfile = new Map();
      for (const r of list) {
        const profile = txt(r.profile) || "default";
        const region = txt(r.region) || "unknown";
        const type = txt(r.resourceType) || "unknown";
        if (!byProfile.has(profile)) byProfile.set(profile, new Map());
        const byRegion = byProfile.get(profile);
        if (!byRegion.has(region)) byRegion.set(region, new Map());
        const byType = byRegion.get(region);
        if (!byType.has(type)) byType.set(type, []);
        byType.get(type).push(r);
      }

      const nodes = [];
      const edges = [];
      let y = 26;
      let seq = 1;
      function addNode(x, yy, w, h, label, type, sub) {
        const node = { id: "n" + seq++, x, y: yy, w, h, label, full: label, type, sub: sub || "", fill: nodeFill(type) };
        nodes.push(node);
        return node.id;
      }

      const profiles = Array.from(byProfile.keys()).sort((a, b) => a.localeCompare(b));
      for (const profile of profiles) {
        const byRegion = byProfile.get(profile);
        const startY = y;
        const regionIds = [];
        for (const region of Array.from(byRegion.keys()).sort((a, b) => a.localeCompare(b))) {
          const byType = byRegion.get(region);
          const regionStart = y;
          const typeIds = [];
          for (const type of Array.from(byType.keys()).sort((a, b) => a.localeCompare(b))) {
            const rows = byType.get(type);
            const typeId = addNode(500, y + (Math.max(rows.length, 1) * 20), 150, 36, TYPE_LABEL[type] || type, "type", region);
            typeIds.push(typeId);
            for (const r of rows) {
              const sub = [txt(r.state), txt(r.publicIp) || txt(r.privateIp)].filter(Boolean).join(" | ");
              const resId = addNode(680, y, 360, 36, displayName(r), "resource", sub);
              edges.push({ source: typeId, target: resId, kind: "contains" });
              y += 43;
            }
            if (!rows.length) y += 43;
          }
          const regionCenter = Math.round((regionStart + Math.max(regionStart + 40, y - 8)) / 2);
          const regionId = addNode(260, regionCenter, 220, 38, region, "region", profile);
          regionIds.push(regionId);
          typeIds.forEach((tid) => edges.push({ source: regionId, target: tid, kind: "contains" }));
        }
        const profileCenter = Math.round((startY + Math.max(startY + 40, y - 8)) / 2);
        const profileId = addNode(20, profileCenter, 220, 40, profile, "profile", "AWS profile");
        regionIds.forEach((rid) => edges.push({ source: profileId, target: rid, kind: "contains" }));
        y += 20;
      }
      return { width: 1080, height: Math.max(200, y + 30), nodes, edges };
    }

    function layoutRelation(relation) {
      const groups = new Map();
      relation.nodes.forEach((n) => {
        if (!groups.has(n.type)) groups.set(n.type, []);
        groups.get(n.type).push(n);
      });
      const nodes = [];
      let maxY = 200;
      function addNode(src, yy, sub) {
        const node = {
          id: src.id,
          x: laneX(src.type || "unknown"),
          y: yy,
          w: 145,
          h: 40,
          label: short(src.label, 25),
          full: src.full,
          type: src.type || "unknown",
          sub: sub || "",
          fill: nodeFill(src.type || "unknown")
        };
        nodes.push(node);
        maxY = Math.max(maxY, yy + 55);
      }
      [
        "route53_zone",
        "vpc",
        "subnet",
        "security_group",
        "alb",
        "target_group",
        "asg",
        "ecs_cluster",
        "ecs_service",
        "ec2",
        "lambda",
        "rds",
        "elasticache",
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
        "budget",
        "cost_anomaly",
        "unknown"
      ].forEach((type) => {
        const arr = (groups.get(type) || []).sort((a, b) => a.label.localeCompare(b.label));
        arr.forEach((n, i) => {
          let sub = "";
          if (type === "ec2") sub = txt(n.record.publicIp) || txt(n.record.privateIp);
          if (type === "alb") sub = txt(n.record.albDnsName);
          if (type === "route53_zone") sub = txt(n.record.route53ZoneName);
          if (type === "rds") sub = txt(n.record.rdsEndpoint);
          if (type === "vpc") sub = txt(n.record.vpcCidr);
          if (type === "subnet") sub = txt(n.record.subnetCidr);
          if (type === "security_group") sub = txt(n.record.securityGroupId);
          if (type === "ecs_cluster") sub = txt(n.record.ecsClusterStatus);
          if (type === "ecs_service") sub = txt(n.record.ecsServiceLaunchType);
          if (type === "s3_bucket") sub = txt(n.record.s3BucketRegion);
          if (type === "iam_role") sub = txt(n.record.iamRolePath);
          if (type === "kms_key") sub = txt(n.record.kmsKeyState);
          if (type === "cloudwatch_alarm") sub = txt(n.record.cloudwatchAlarmState);
          if (type === "cloudtrail_trail") sub = txt(n.record.cloudtrailHomeRegion);
          if (type === "config_recorder") sub = txt(n.record.configRecorderStatus);
          if (type === "secret") sub = txt(n.record.secretRotationEnabled);
          if (type === "ssm_parameter") sub = txt(n.record.parameterType);
          if (type === "ecr_repository") sub = txt(n.record.ecrImageTagMutability);
          if (type === "dynamodb_table") sub = txt(n.record.dynamodbTableStatus);
          if (type === "sns_topic") sub = txt(n.record.snsTopicName);
          if (type === "eventbridge_bus") sub = txt(n.record.eventbridgeBusName);
          if (type === "sqs_queue") sub = txt(n.record.sqsQueueName);
          if (type === "budget") sub = txt(n.record.budgetType);
          if (type === "cost_anomaly") sub = txt(n.record.costAnomalySeverity);
          addNode(n, 76 + (i * 55), sub);
        });
      });
      const ids = new Set(nodes.map((n) => n.id));
      const edges = relation.edges.filter((e) => ids.has(e.source) && ids.has(e.target));
      return { width: 3800, height: Math.max(240, maxY + 20), nodes, edges };
    }

    function focusNodeSub(node) {
      if (!node || !node.record) return "";
      const r = node.record;
      if (node.type === "ec2") return txt(r.publicIp) || txt(r.privateIp) || txt(r.state);
      if (node.type === "alb") return txt(r.albDnsName) || txt(r.albScheme);
      if (node.type === "rds") return txt(r.rdsEndpoint) || txt(r.rdsStatus);
      if (node.type === "route53_zone") return txt(r.route53ZoneName);
      if (node.type === "vpc") return txt(r.vpcCidr) || txt(r.vpcState);
      if (node.type === "subnet") return txt(r.subnetCidr) || txt(r.subnetAz);
      if (node.type === "security_group") return txt(r.securityGroupId);
      if (node.type === "ecs_cluster") return txt(r.ecsClusterStatus);
      if (node.type === "ecs_service") return txt(r.ecsServiceLaunchType);
      if (node.type === "s3_bucket") return txt(r.s3BucketRegion);
      if (node.type === "iam_role") return txt(r.iamRolePath);
      if (node.type === "kms_key") return txt(r.kmsKeyState);
      if (node.type === "cloudwatch_alarm") return txt(r.cloudwatchAlarmState);
      if (node.type === "cloudtrail_trail") return txt(r.cloudtrailHomeRegion);
      if (node.type === "config_recorder") return txt(r.configRecorderStatus);
      if (node.type === "secret") return txt(r.secretRotationEnabled);
      if (node.type === "ssm_parameter") return txt(r.parameterType);
      if (node.type === "ecr_repository") return txt(r.ecrImageTagMutability);
      if (node.type === "dynamodb_table") return txt(r.dynamodbTableStatus);
      if (node.type === "sns_topic") return txt(r.snsTopicName);
      if (node.type === "eventbridge_bus") return txt(r.eventbridgeBusName);
      if (node.type === "sqs_queue") return txt(r.sqsQueueName);
      if (node.type === "budget") return txt(r.budgetType);
      if (node.type === "cost_anomaly") return txt(r.costAnomalySeverity);
      if (node.type === "lambda") return txt(r.lambdaRuntime) || txt(r.lambdaState);
      return txt(r.state) || txt(r.region);
    }

    function focusCandidates(relation) {
      const preferred = new Set([
        "ec2",
        "lambda",
        "alb",
        "rds",
        "elasticache",
        "asg",
        "target_group",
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
        "budget",
        "cost_anomaly"
      ]);
      return relation.nodes
        .filter((n) => preferred.has(n.type) || n.type === "unknown")
        .sort((a, b) => {
          const ta = TYPE_LABEL[a.type] || a.type;
          const tb = TYPE_LABEL[b.type] || b.type;
          const tcmp = ta.localeCompare(tb);
          if (tcmp !== 0) return tcmp;
          return a.label.localeCompare(b.label);
        });
    }

    function pickFocusNodeId(relation) {
      const candidates = focusCandidates(relation);
      const previous = state.focusNodeId;
      if (!candidates.length) {
        state.focusNodeId = "";
        return "";
      }
      let next = previous;
      if (!candidates.some((n) => n.id === next)) {
        const ec2 = candidates.find((n) => n.type === "ec2");
        next = ec2 ? ec2.id : candidates[0].id;
      }
      state.focusNodeId = next;
      return next;
    }

    function layoutFocusedRelation(relation, focusId) {
      const byId = new Map(relation.nodes.map((n) => [n.id, n]));
      const focus = byId.get(focusId);
      if (!focus) return { focus: null, layout: { width: 760, height: 220, nodes: [], edges: [] } };

      const incomingEdges = relation.edges.filter((e) => e.target === focusId);
      const outgoingEdges = relation.edges.filter((e) => e.source === focusId);
      const incomingNodes = Array.from(new Set(incomingEdges.map((e) => e.source))).map((id) => byId.get(id)).filter(Boolean);
      const outgoingNodes = Array.from(new Set(outgoingEdges.map((e) => e.target))).map((id) => byId.get(id)).filter(Boolean);

      const nodeH = 44;
      const gap = 58;
      const leftCount = Math.max(1, incomingNodes.length);
      const rightCount = Math.max(1, outgoingNodes.length);
      const height = Math.max(220, Math.max(leftCount, rightCount) * gap + 100);
      const focusY = Math.round((height - nodeH) / 2);
      const nodes = [];
      const edges = [];
      const seenNode = new Set();

      function pushNode(relNode, x, y) {
        if (!relNode || seenNode.has(relNode.id)) return;
        seenNode.add(relNode.id);
        nodes.push({
          id: relNode.id,
          x,
          y,
          w: 220,
          h: nodeH,
          label: short(relNode.label, 30),
          full: relNode.full,
          type: relNode.type,
          sub: focusNodeSub(relNode),
          fill: nodeFill(relNode.type)
        });
      }

      pushNode(focus, 270, focusY);
      incomingNodes.forEach((n, i) => pushNode(n, 20, 60 + (i * gap)));
      outgoingNodes.forEach((n, i) => pushNode(n, 520, 60 + (i * gap)));
      incomingEdges.forEach((e) => edges.push(e));
      outgoingEdges.forEach((e) => edges.push(e));

      return { focus, layout: { width: 760, height, nodes, edges } };
    }

    function buildFocusDetail(focusNode, relation) {
      if (!focusNode || !focusNode.record) return "No focused server/resource selected.";
      const r = focusNode.record;
      const byId = new Map(relation.nodes.map((n) => [n.id, n]));
      const incoming = relation.edges.filter((e) => e.target === focusNode.id);
      const outgoing = relation.edges.filter((e) => e.source === focusNode.id);
      const lines = [];
      lines.push("# Focused Resource");
      lines.push("");
      lines.push("- Name: " + displayName(r));
      lines.push("- Type: " + (TYPE_LABEL[txt(r.resourceType)] || txt(r.resourceType) || focusNode.type));
      lines.push("- Category: " + inferCategory(r));
      lines.push("- Service: " + (txt(r.service) || "-"));
      lines.push("- Service Summary: " + inferServiceSummary(r));
      lines.push("- Resource ID: " + (txt(r.resourceId) || txt(r.instanceId) || "-"));
      lines.push("- Profile: " + (txt(r.profile) || "-"));
      lines.push("- Region: " + (txt(r.region) || "-"));
      lines.push("- State: " + (txt(r.state) || "-"));
      lines.push("- Private IP: " + (txt(r.privateIp) || "-"));
      lines.push("- Public IP: " + (txt(r.publicIp) || "-"));
      lines.push("- DNS/Endpoint: " + (txt(r.publicDns) || txt(r.albDnsName) || txt(r.rdsEndpoint) || "-"));
      lines.push("- SSM Managed: " + (r.ssmManaged === true ? "yes" : (r.ssmManaged === false ? "no" : "n/a")));
      lines.push("- SSM Online: " + (r.ssmOnline === true ? "yes" : (r.ssmOnline === false ? "no" : "n/a")));
      lines.push("");
      lines.push("## Connections");
      if (!incoming.length && !outgoing.length) {
        lines.push("- (none)");
      } else {
        incoming.forEach((e) => {
          const src = byId.get(e.source);
          lines.push("- <- " + e.kind + " - " + (src ? src.label : e.source));
        });
        outgoing.forEach((e) => {
          const dst = byId.get(e.target);
          lines.push("- -> " + e.kind + " -> " + (dst ? dst.label : e.target));
        });
      }
      lines.push("");
      lines.push("## Raw Record");
      lines.push("");
      lines.push("\\x60\\x60\\x60json");
      lines.push(JSON.stringify(r, null, 2));
      lines.push("\\x60\\x60\\x60");
      return lines.join("\\n");
    }

    function xmlEsc(v) {
      return txt(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
    }

    function makeDrawio(layout) {
      let seq = 2;
      const idMap = new Map();
      const nodeCells = [];
      const edgeCells = [];
      layout.nodes.forEach((n) => {
        const cid = String(seq++);
        idMap.set(n.id, cid);
        nodeCells.push('<mxCell id="' + cid + '" value="' + xmlEsc(n.label) + '" style="rounded=1;whiteSpace=wrap;html=1;strokeColor=#1f3253;fillColor=#dae8fc;" vertex="1" parent="1"><mxGeometry x="' + Math.round(n.x) + '" y="' + Math.round(n.y) + '" width="' + Math.round(n.w) + '" height="' + Math.round(n.h) + '" as="geometry"/></mxCell>');
      });
      layout.edges.forEach((e) => {
        const source = idMap.get(e.source);
        const target = idMap.get(e.target);
        if (!source || !target) return;
        const cid = String(seq++);
        edgeCells.push('<mxCell id="' + cid + '" value="' + xmlEsc(e.kind) + '" style="edgeStyle=orthogonalEdgeStyle;rounded=0;orthogonalLoop=1;jettySize=auto;html=1;endArrow=classic;" edge="1" parent="1" source="' + source + '" target="' + target + '"><mxGeometry relative="1" as="geometry"/></mxCell>');
      });
      return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<mxfile host="app.diagrams.net" modified="' + xmlEsc(new Date().toISOString()) + '" agent="mcp-aws-manager" version="24.7.5">',
        '<diagram name="AWS-Relations">',
        '<mxGraphModel dx="1200" dy="800" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="1800" pageHeight="1200" math="0" shadow="0">',
        "<root>",
        '<mxCell id="0"/>',
        '<mxCell id="1" parent="0"/>',
        ...nodeCells,
        ...edgeCells,
        "</root>",
        "</mxGraphModel>",
        "</diagram>",
        "</mxfile>"
      ].join("\\n");
    }

    function render() {
      const list = filterRows();
      const summary = summarize(list);
      renderSummaryCards(summary);

      const relation = inferRelation(list);
      const focusId = pickFocusNodeId(relation);

      rowsEl.innerHTML = list.map((r, idx) => \`
        <tr data-focus-id="\${esc(recordNodeId(r, idx))}"\${recordNodeId(r, idx) === focusId ? ' class="selected"' : ""}>
          <td><span class="tag">\${esc(r.service || "")}</span></td>
          <td><span class="tag">\${esc(inferCategory(r))}</span></td>
          <td>\${esc(r.resourceType || "")}</td>
          <td class="mono">\${esc(r.resourceId || "")}</td>
          <td>\${esc(displayName(r))}</td>
          <td>\${esc(inferServiceSummary(r))}</td>
          <td>\${esc(r.profile || "")}</td>
          <td>\${esc(r.region || "")}</td>
          <td>\${esc(r.state || "")}</td>
          <td class="mono muted">\${esc(r.privateIp || "")}</td>
          <td class="mono">\${esc(r.publicIp || "")}</td>
          <td class="mono">\${esc(r.publicDns || r.albDnsName || r.rdsEndpoint || "")}</td>
          <td>\${yesNo(r.ssmOnline)}</td>
          <td>\${esc(r.runtimeSnapshot && r.runtimeSnapshot.status ? r.runtimeSnapshot.status : "")}</td>
        </tr>
      \`).join("");
      const topologyLayout = layoutTopology(list);
      const relationLayout = layoutRelation(relation);
      state.topologySvg = renderSvg(topologyLayout, "AWS Topology");
      state.relationSvg = renderSvg(relationLayout, "AWS Relationships");
      topologyEl.innerHTML = state.topologySvg;
      relationEl.innerHTML = state.relationSvg;
      relationHintEl.textContent = \`Nodes: \${relation.nodes.length}, Edges: \${relation.edges.length}\`;

      const focused = layoutFocusedRelation(relation, focusId);
      state.focusNodeId = focusId;
      state.focusSvg = focused.layout.nodes.length ? renderSvg(focused.layout, "Focused Resource Relationships") : "";
      invFocusSvgEl.innerHTML = state.focusSvg || '<div class="hint">No focused server/resource available.</div>';
      invFocusDetailEl.innerHTML = renderMarkdown(buildFocusDetail(focused.focus, relation));
      const focusEdgeCount = relation.edges.filter((e) => e.source === focusId || e.target === focusId).length;
      invFocusHintEl.textContent = focused.focus ? ("Focused: " + focused.focus.label + " | Connected edges: " + focusEdgeCount) : "No focus";

      state.reportMd = buildReport(list, summary, relation, domainInsights);
      reportViewEl.innerHTML = renderMarkdown(state.reportMd);
      state.drawioXml = makeDrawio(relationLayout);
      state.filtered = list;
      state.evidenceJson = JSON.stringify({
        generatedAt: new Date().toISOString(),
        runMeta,
        presentation,
        filters: {
          q: qEl.value || null,
          service: serviceEl.value || null,
          profile: profileEl.value || null,
          region: regionEl.value || null
        },
        summary,
        domainInsights,
        focusedResourceId: state.focusNodeId || null,
        relation,
        records: list
      }, null, 2);
      evidenceTextEl.textContent = state.evidenceJson;
    }

    function toCsv(list) {
      const fields = [
        "resourceType","service","category","serviceSummary","resourceId","instanceId","name","profile","region","state",
        "privateIp","publicIp","publicDns","ssmManaged","ssmOnline","runtimeSnapshot"
      ];
      const escCsv = (v) => {
        if (v == null) return "";
        const text = typeof v === "object" ? JSON.stringify(v) : String(v);
        return /[",\\r\\n]/.test(text) ? '"' + text.replace(/"/g, '""') + '"' : text;
      };
      const lines = [fields.join(",")];
      for (const row of list) {
        lines.push(fields.map((f) => {
          if (f === "category") return escCsv(inferCategory(row));
          if (f === "serviceSummary") return escCsv(inferServiceSummary(row));
          return escCsv(row[f]);
        }).join(","));
      }
      return lines.join("\\n");
    }

    function triggerDownload(content, mimeType, fileName) {
      const blob = new Blob([content], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = fileName;
      a.click();
      URL.revokeObjectURL(url);
    }

    tabButtons.forEach((btn) => {
      btn.addEventListener("click", () => setActiveTab(txt(btn.dataset.tab)));
    });
    qEl.addEventListener("input", render);
    serviceEl.addEventListener("change", render);
    profileEl.addEventListener("change", render);
    regionEl.addEventListener("change", render);
    rowsEl.addEventListener("click", (event) => {
      const row = event.target.closest("tr[data-focus-id]");
      if (!row) return;
      const picked = txt(row.dataset.focusId);
      if (!picked) return;
      state.focusNodeId = picked;
      render();
    });
    btnReset.addEventListener("click", () => {
      qEl.value = "";
      serviceEl.value = "";
      profileEl.value = "";
      regionEl.value = "";
      render();
    });
    btnCsv.addEventListener("click", () => {
      const csv = toCsv(state.filtered || []);
      triggerDownload(csv, "text/csv;charset=utf-8;", datedFileName("inventory", "csv"));
    });
    btnReportMd.addEventListener("click", () => {
      triggerDownload(state.reportMd || "", "text/markdown;charset=utf-8;", datedFileName("report", "md"));
    });
    function downloadEvidence() {
      triggerDownload(state.evidenceJson || "{}", "application/json;charset=utf-8;", datedFileName("evidence", "json"));
    }
    btnEvidenceA.addEventListener("click", downloadEvidence);
    btnEvidenceB.addEventListener("click", downloadEvidence);
    btnDrawio.addEventListener("click", () => {
      triggerDownload(state.drawioXml || "", "application/xml;charset=utf-8;", datedFileName("diagram", "drawio"));
    });
    btnTopologySvg.addEventListener("click", () => {
      triggerDownload(state.topologySvg || "", "image/svg+xml;charset=utf-8;", datedFileName("topology", "svg"));
    });
    btnRelationSvg.addEventListener("click", () => {
      triggerDownload(state.relationSvg || "", "image/svg+xml;charset=utf-8;", datedFileName("relationship", "svg"));
    });
    btnFocusSvg.addEventListener("click", () => {
      triggerDownload(state.focusSvg || "", "image/svg+xml;charset=utf-8;", datedFileName("focus", "svg"));
    });
    setActiveTab("report");
    render();
  </script>
</body>
</html>`;
}

function writeHtmlReport(config, records, insights, runMeta, presentation) {
  if (!config.htmlOutPath) return null;
  const html = renderHtmlReport(records, insights, runMeta, presentation);
  try {
    fs.writeFileSync(config.htmlOutPath, html, "utf8");
    eprint(`Wrote HTML report to ${config.htmlOutPath}`);
    return config.htmlOutPath;
  } catch (error) {
    const code = String(error && error.code ? error.code : "");
    if (!["EACCES", "EPERM", "EROFS"].includes(code)) {
      throw error;
    }

    const fallbackPath = path.join(os.homedir(), path.basename(config.htmlOutPath) || DEFAULT_HTML_REPORT_NAME);
    if (path.resolve(fallbackPath) === path.resolve(config.htmlOutPath)) {
      throw error;
    }
    fs.mkdirSync(path.dirname(fallbackPath), { recursive: true });
    fs.writeFileSync(fallbackPath, html, "utf8");
    eprint(`WARNING: failed to write HTML report to ${config.htmlOutPath} (${code}); wrote fallback to ${fallbackPath}`);
    return fallbackPath;
  }
}

function tryOpenFile(targetPath) {
  if (!targetPath) return { ok: false, detail: "empty path" };
  const fullPath = path.resolve(targetPath);
  try {
    if (process.platform === "win32") {
      const cmdPath = fullPath.replace(/"/g, "\"\"");
      const child = spawn("cmd.exe", ["/d", "/s", "/c", `start "" "${cmdPath}"`], {
        stdio: "ignore",
        detached: true,
        windowsHide: true
      });
      child.unref();
      return { ok: true, detail: "cmd-start" };
    }
    if (process.platform === "darwin") {
      const child = spawn("open", [fullPath], { stdio: "ignore", detached: true });
      child.unref();
      return { ok: true, detail: "open" };
    }
    const child = spawn("xdg-open", [fullPath], { stdio: "ignore", detached: true });
    child.unref();
    return { ok: true, detail: "xdg-open" };
  } catch (error) {
    return { ok: false, detail: error && error.message ? error.message : String(error) };
  }
}

function shouldAutoOpenHtml(config) {
  if (config.openHtml === true) return true;
  if (config.openHtml === false) return false;

  // Auto mode: only try in likely local desktop sessions.
  if (envBool("MCP_AWS_HEADLESS")) return false;
  if (envBool("CI")) return false;
  if (envText("SSH_CONNECTION") || envText("SSH_CLIENT") || envText("SSH_TTY")) return false;
  if (!(process.stdout && process.stdout.isTTY)) return false;
  if (process.platform === "linux" && !envText("DISPLAY") && !envText("WAYLAND_DISPLAY")) return false;
  return true;
}

function writeOutput(config, content) {
  if (config.outPath) {
    fs.writeFileSync(config.outPath, content, "utf8");
    eprint(`Wrote ${config.format.toUpperCase()} output to ${config.outPath}`);
    return;
  }
  process.stdout.write(content);
  if (!content.endsWith("\n")) process.stdout.write("\n");
}

async function runWorkflow(config) {
  const warnings = [];
  const requiredActions = [];
  const runStartedAt = new Date().toISOString();
  const runId = `run_${Date.now().toString(36)}_${crypto.randomBytes(4).toString("hex")}`;
  let integrationStateLoaded = null;
  let integrationState = null;
  const integrationDispatch = {
    configPath: config.integrationConfigPath || null,
    activePolicyPack: config.policyPack || null,
    enabledConnectors: 0,
    incident: null,
    actionRequired: null
  };

  progress(config, 1, "orchestrator: parse user request and operation scope");
  eprint(`Run: id=${runId}, started_at=${runStartedAt}`);
  eprint(`Inputs: execution_mode=${INTERNAL_BACKEND_ID}, mode=${config.mode}, schema_tier=${config.schemaTier}, user_confirmation=${config.userConfirmation || "missing"}, profiles=${config.profiles ? config.profiles.join(",") : "auto"}, regions=${config.regions ? config.regions.join(",") : "auto"}, include_ec2=${config.includeEc2 ? "on" : "off"}, include_lambda=${config.includeLambda ? "on" : "off"}, include_alb=${config.includeAlb ? "on" : "off"}, include_asg=${config.includeAsg ? "on" : "off"}, include_rds=${config.includeRds ? "on" : "off"}, include_elasticache=${config.includeElastiCache ? "on" : "off"}, include_route53=${config.includeRoute53 ? "on" : "off"}, include_vpc=${config.includeVpc ? "on" : "off"}, include_ecs=${config.includeEcs ? "on" : "off"}, include_s3=${config.includeS3 ? "on" : "off"}, include_iam=${config.includeIam ? "on" : "off"}, include_kms=${config.includeKms ? "on" : "off"}, include_cloudwatch=${config.includeCloudwatch ? "on" : "off"}, include_cloudtrail=${config.includeCloudtrail ? "on" : "off"}, include_config=${config.includeConfig ? "on" : "off"}, include_secrets=${config.includeSecrets ? "on" : "off"}, include_parameter_store=${config.includeParameterStore ? "on" : "off"}, include_ecr=${config.includeEcr ? "on" : "off"}, include_dynamodb=${config.includeDynamodb ? "on" : "off"}, include_sns=${config.includeSns ? "on" : "off"}, include_eventbridge=${config.includeEventbridge ? "on" : "off"}, include_sqs=${config.includeSqs ? "on" : "off"}, include_acm=${config.includeAcm ? "on" : "off"}, include_kinesis=${config.includeKinesis ? "on" : "off"}, include_msk=${config.includeMsk ? "on" : "off"}, include_budgets=${config.includeBudgets ? "on" : "off"}, include_cost_anomaly=${config.includeCostAnomaly ? "on" : "off"}, include_ebs=${config.includeEbs ? "on" : "off"}, include_efs=${config.includeEfs ? "on" : "off"}, include_eks=${config.includeEks ? "on" : "off"}, include_apigateway=${config.includeApiGateway ? "on" : "off"}, include_apigatewayv2=${config.includeApiGatewayV2 ? "on" : "off"}, include_cloudfront=${config.includeCloudfront ? "on" : "off"}, include_waf=${config.includeWaf ? "on" : "off"}, include_shield=${config.includeShield ? "on" : "off"}, include_step_functions=${config.includeStepFunctions ? "on" : "off"}, include_cloudwatch_logs=${config.includeCloudwatchLogs ? "on" : "off"}, include_xray=${config.includeXray ? "on" : "off"}, include_inspector2=${config.includeInspector2 ? "on" : "off"}, include_redshift=${config.includeRedshift ? "on" : "off"}, include_opensearch=${config.includeOpensearch ? "on" : "off"}, include_organizations=${config.includeOrganizations ? "on" : "off"}, include_controltower=${config.includeControlTower ? "on" : "off"}, include_iac=${config.includeIac ? "on" : "off"}, include_cicd=${config.includeCicd ? "on" : "off"}, include_backup_dr=${config.includeBackupDr ? "on" : "off"}, include_security=${config.includeSecurity ? "on" : "off"}, include_finops=${config.includeFinops ? "on" : "off"}, include_application=${config.includeApplication ? "on" : "off"}, include_incident=${config.includeIncident ? "on" : "off"}, incident_force_escalate=${config.incidentForceEscalate ? "on" : "off"}, public_only=${config.publicOnly ? "on" : "off"}, managed_only=${config.managedOnly ? "on" : "off"}, auto_remediate_ssm=${config.autoRemediateSsm ? "on" : "off"}, runtime_snapshot=${config.runtimeSnapshot ? "on" : "off"}, snapshot_profile=${config.snapshotProfile}, snapshot_timeout_sec=${config.snapshotTimeoutSec}, snapshot_concurrency=${config.snapshotConcurrency}, snapshot_max_kb=${Math.round(config.snapshotMaxBytes / 1024)}, output_profile=${config.outputProfile || "auto"}, sections=${config.sections && config.sections.length ? config.sections.join(",") : "auto"}, include_fields=${config.includeFields && config.includeFields.length ? config.includeFields.join(",") : "auto"}, exclude_fields=${config.excludeFields && config.excludeFields.length ? config.excludeFields.join(",") : "none"}, client_profile=${config.clientProfile || "auto"}, renderer_template=${config.rendererTemplate || "default"}, manual_server_list=${config.manualServerListPath || "off"}, pem_paths=${config.pemPaths && config.pemPaths.length ? config.pemPaths.length : 0}, ssh_user=${config.sshUser}, ssh_port=${config.sshPort}, html_out=${config.htmlOutPath || "off"}, topology_out=${config.topologyOutPath || "off"}, relationships_out=${config.relationshipsOutPath || "off"}, governance_log=${config.governanceLogPath || "off"}, verify_governance_chain=${config.verifyGovernanceChain ? "on" : "off"}, enterprise_policy=${config.enterprisePolicyPath || "off"}, approval_ticket=${config.approvalTicket ? "set" : "none"}, change_reason=${config.changeReason ? "set" : "none"}, incident_webhook=${config.incidentWebhookUrl ? "on" : "off"}, incident_out=${config.incidentOutPath || "off"}, policy_pack=${config.policyPack || "auto"}, policy_override=${config.policyOverride ? "on" : "off"}, integration_config=${config.integrationConfigPath || "off"}, integration_timeout_ms=${config.integrationTimeoutMs}, open_html=${config.openHtml == null ? "auto" : (config.openHtml ? "on" : "off")}, auto_sso_login=${config.autoSsoLogin ? "on" : "off"}`);

  progress(config, 2, "config_validator: validate settings and output path");
  validateConfig(config, warnings, requiredActions);
  setActiveAwsAuthContext(config);
  try {
    integrationStateLoaded = loadIntegrationState(config.integrationConfigPath);
    integrationState = integrationStateLoaded.state;
    integrationDispatch.configPath = integrationStateLoaded.path;
    integrationDispatch.enabledConnectors = enabledIntegrationCount(integrationState);
    integrationDispatch.activePolicyPack = config.policyPack
      || (integrationState && integrationState.policy ? integrationState.policy.activePack : null)
      || "balanced";
    eprint(`Integration state: path=${integrationStateLoaded.path}, existed=${integrationStateLoaded.existed ? "yes" : "no"}, enabled_connectors=${integrationDispatch.enabledConnectors}, policy_pack=${integrationDispatch.activePolicyPack}`);
  } catch (error) {
    const integrationStateError = error && error.message ? error.message : String(error);
    warnings.push(`Integration state load failed: ${integrationStateError}`);
    pushRequiredAction(requiredActions, {
      code: "INTEGRATION_CONFIG_LOAD_FAILED",
      message: `Failed to load integration config from ${config.integrationConfigPath}.`,
      hint: integrationStateError
    });
    integrationDispatch.activePolicyPack = config.policyPack || "balanced";
  }

  const operationPlan = buildOperationPlan(config);

  progress(config, 3, "tool_surface_router: select MCP surface profile and schema tier");
  const routing = resolveToolSurfaceRouting(config, operationPlan);
  let selectedSurface = routing.selectedSurface;
  const selectedSchemaTier = routing.selectedSchemaTier;
  let policyDecision = {
    allowed: true,
    packId: integrationDispatch.activePolicyPack || "balanced",
    reason: "not-evaluated"
  };
  if (integrationDispatch.activePolicyPack) {
    policyDecision = evaluatePolicyPack(integrationDispatch.activePolicyPack, {
      surface: selectedSurface,
      policyOverride: config.policyOverride
    });
    if (!policyDecision.allowed) {
      pushRequiredAction(requiredActions, {
        code: String(policyDecision.code || "POLICY_PACK_BLOCKED_CHANGE"),
        message: String(policyDecision.message || "Policy pack blocked mutable operation."),
        hint: policyDecision.hint || "Use readonly workflow or approved override policy."
      });
      warnings.push(policyDecision.message || "Policy pack blocked mutable operation.");
      config.autoRemediateSsm = false;
      selectedSurface = "readonly";
      const runtimeOps = Array.isArray(operationPlan.runtimeOps) ? operationPlan.runtimeOps : [];
      operationPlan.runtimeOps = runtimeOps.filter((op) => op !== "remediation.attachSsmRole");
      routing.reasons.push(`policyPack=${policyDecision.packId}:blocked`);
    } else {
      routing.reasons.push(`policyPack=${policyDecision.packId}:allow`);
    }
  }
  eprint(`Tool surface: ${selectedSurface}; schema_tier=${selectedSchemaTier}; routing=${routing.reasons.join("|")}`);

  progress(config, 4, "account_context_loader: resolve account/profile/region context");
  eprint(`Execution mode: ${INTERNAL_BACKEND_ID}`);
  eprint(`Operation plan: inventory=${operationPlan.inventoryOps.length ? operationPlan.inventoryOps.join(",") : "none"}; runtime=${operationPlan.runtimeOps.length ? operationPlan.runtimeOps.join(",") : "none"}; analysis=${operationPlan.analysisOps.length ? operationPlan.analysisOps.join(",") : "none"}`);

  let plans = [];
  if (config.manualServerListPath) {
    eprint(`Discovery plan: manual server list mode (${config.manualServerListPath})`);
  } else {
    plans = await buildDiscoveryPlan(config, warnings, requiredActions);
    if (plans.length) {
      eprint("Discovery plan: " + plans.map((p) => `${p.profileLabel}(${p.regions.length} regions)`).join(", "));
    } else {
      warnings.push("No usable AWS profiles were found after validation.");
    }
  }

  if (config.autoRemediateSsm) {
    eprint(`Remediation target: ${config.ssmInstanceProfileArn || config.ssmInstanceProfileName} (replace=${config.allowReplaceProfile ? "on" : "off"})`);
  }

  progress(config, 5, "resource_inventory_collector: collect multi-service inventory");
  const inventoryResult = config.manualServerListPath
    ? await collectManualInventory(config, warnings, requiredActions)
    : await collectInventory(config, plans, warnings, requiredActions);
  const records = inventoryResult.records;
  const stats = inventoryResult.stats;
  eprint(`Collected inventory records: ${records.length}`);

  progress(config, 6, "topology_mapper: map service/resource relationships");
  const topology = buildTopologyArtifacts(records);
  const topologyWrite = writeJsonArtifact(
    config.topologyOutPath,
    topology,
    "topology",
    warnings,
    requiredActions,
    null
  );
  const relationshipPayload = {
    generatedAt: topology.generatedAt,
    totals: topology.totals,
    edges: Array.isArray(topology.edges)
      ? topology.edges.filter((edge) => edge.relationType !== "contains_region" && edge.relationType !== "contains_resource")
      : []
  };
  const relationshipsWrite = writeJsonArtifact(
    config.relationshipsOutPath,
    relationshipPayload,
    "relationships",
    warnings,
    requiredActions,
    null
  );
  eprint(`Topology artifacts: topology=${topologyWrite.path || "off"}, relationships=${relationshipsWrite.path || "off"}`);

  const domainInsights = {
    iac: domainResult("iac", "not-run"),
    cicd: domainResult("cicd", "not-run"),
    backupDr: domainResult("backup_dr", "not-run"),
    security: domainResult("security", "not-run"),
    finops: domainResult("finops", "not-run"),
    application: domainResult("application", "not-run"),
    incident: domainResult("incident", "not-run")
  };

  progress(config, 7, "iac_drift_analyzer: evaluate desired-vs-observed state drift");
  domainInsights.iac = await analyzeIacDrift(config, plans, warnings, requiredActions);
  eprint(`IaC drift: status=${domainInsights.iac.status}, scanned_stacks=${domainInsights.iac.scannedStacks || 0}, drifted=${domainInsights.iac.driftedStacks || 0}, failed=${domainInsights.iac.failedStacks || 0}`);

  progress(config, 8, "cicd_signal_collector: gather deployment/release signals");
  domainInsights.cicd = await analyzeCicdSignals(config, plans, warnings, requiredActions);
  eprint(`CI/CD signals: status=${domainInsights.cicd.status}, pipelines=${domainInsights.cicd.pipelinesScanned || 0}, failing=${domainInsights.cicd.pipelinesFailing || 0}, in_progress=${domainInsights.cicd.pipelinesInProgress || 0}, codebuild_projects=${domainInsights.cicd.buildProjectsScanned || 0}, codebuild_failing=${domainInsights.cicd.buildProjectsFailing || 0}, codedeploy_deployments=${domainInsights.cicd.deploymentsScanned || 0}, codedeploy_failing=${domainInsights.cicd.deploymentsFailing || 0}`);

  progress(config, 9, "backup_dr_auditor: evaluate backup and recovery posture");
  domainInsights.backupDr = await analyzeBackupDr(config, plans, records, warnings, requiredActions);
  eprint(`Backup/DR: status=${domainInsights.backupDr.status}, plans=${domainInsights.backupDr.backupPlans || 0}, protected_resources=${domainInsights.backupDr.protectedResources || 0}, coverage_pct=${domainInsights.backupDr.coveragePct == null ? "n/a" : domainInsights.backupDr.coveragePct}`);

  progress(config, 10, "security_posture_analyzer: aggregate security findings");
  domainInsights.security = await analyzeSecurityPosture(config, plans, warnings, requiredActions);
  eprint(`Security posture: status=${domainInsights.security.status}, high_or_critical=${domainInsights.security.highOrCritical || 0}, securityhub_findings=${domainInsights.security.securityHubFindings || 0}, guardduty_detectors=${domainInsights.security.guardDutyDetectors || 0}, config_rules=${domainInsights.security.configRulesScanned || 0}, config_non_compliant=${domainInsights.security.configRulesNonCompliant || 0}, inspector2_findings=${domainInsights.security.inspector2Findings || 0}, acm_certs_scanned=${domainInsights.security.acmCertificatesScanned || 0}, acm_certs_expiring_soon=${domainInsights.security.acmCertificatesExpiringSoon || 0}`);

  progress(config, 11, "cost_finops_analyzer: analyze cost anomalies and optimization");
  domainInsights.finops = await analyzeFinOps(config, plans, warnings, requiredActions);
  eprint(`FinOps: status=${domainInsights.finops.status}, total_cost_7d_usd=${domainInsights.finops.totalCost7dUsd || 0}, avg_daily_usd=${domainInsights.finops.avgDailyCostUsd || 0}, peak_daily_usd=${domainInsights.finops.peakDailyCostUsd || 0}, sp_util_pct=${domainInsights.finops.savingsPlansUtilizationPct == null ? "n/a" : domainInsights.finops.savingsPlansUtilizationPct}, ri_cov_pct=${domainInsights.finops.reservationCoveragePct == null ? "n/a" : domainInsights.finops.reservationCoveragePct}`);

  const ec2Records = records.filter((r) => r.resourceType === "ec2");
  const unmanaged = ec2Records.filter((r) => !r.ssmManaged).length;
  const offline = ec2Records.filter((r) => r.ssmManaged && !r.ssmOnline).length;
  const manualTargets = ec2Records.filter((r) => r.manualInput === true).length;

  progress(config, 12, "change_planner: propose risk-aware change options");
  eprint(`Change plan: auto_remediate_ssm=${config.autoRemediateSsm ? "on" : "off"}, unmanaged_ec2=${unmanaged}, managed_offline_ec2=${offline}, manual_targets=${manualTargets}`);

  progress(config, 13, "change_executor: execute approved mutable actions (DryRun-first)");
  const discoverMutationGate = enforceDiscoverMutationConfirmation(config, requiredActions, warnings, {
    targetCount: unmanaged,
    profiles: plans.map((plan) => plan.profile),
    regions: plans.map((plan) => plan.region)
  });
  if (config.manualServerListPath) {
    eprint(`Pre-runtime manual SSH state: targets=${manualTargets}`);
  } else {
    eprint(`Pre-runtime SSM state: unmanaged=${unmanaged}, managed_offline=${offline}`);

    if (unmanaged > 0 && !config.autoRemediateSsm) {
      pushRequiredAction(requiredActions, {
        code: "SSM_ROLE_OR_AGENT_REQUIRED",
        message: `${unmanaged} instances are not SSM managed.`,
        hint: "Attach instance profile with AmazonSSMManagedInstanceCore and verify SSM agent/network."
      });
    }
  }

  const runtimeStats = await executeRuntimeOperations(config, records, plans, warnings, requiredActions);
  progress(config, 14, "post_change_verifier: validate post-change/runtime outcomes");
  domainInsights.application = analyzeApplicationLayer(config, records, runtimeStats, warnings);
  eprint(`Post-change/runtime check: remediation_changed=${runtimeStats.remediationChanged}, runtime_snapshot_succeeded=${runtimeStats.snapshotSucceeded}`);
  eprint(`Application analysis: status=${domainInsights.application.status}, runtime_coverage_pct=${domainInsights.application.runtimeCoveragePct == null ? "n/a" : domainInsights.application.runtimeCoveragePct}, degraded_hosts=${domainInsights.application.degradedHosts || 0}, ecs_degraded_services=${domainInsights.application.ecsServicesDegraded || 0}, managed_degraded_services=${domainInsights.application.managedServicesDegraded || 0}, lambda_degraded=${domainInsights.application.lambdaHealth && domainInsights.application.lambdaHealth.degraded ? domainInsights.application.lambdaHealth.degraded : 0}`);

  progress(config, 15, "incident_orchestrator: evaluate escalation thresholds");
  domainInsights.incident = evaluateIncident(config, domainInsights, warnings, requiredActions);
  let incidentDispatch = {
    escalated: false,
    webhookDispatched: false,
    webhookStatus: null,
    webhookResponseSnippet: null,
    artifactPath: null,
    artifactHash: null
  };
  if (domainInsights.incident.status === "escalation-recommended") {
    incidentDispatch = await dispatchIncidentEscalation(
      config,
      {
        runId,
        workflowId: "b60f0f18-cc45-4af9-a7c7-217284457759",
        generatedAt: new Date().toISOString(),
        severity: domainInsights.incident.severity || "none",
        triggers: Array.isArray(domainInsights.incident.triggers) ? domainInsights.incident.triggers : [],
        triggerCount: Number(domainInsights.incident.triggerCount || 0),
        domainInsights,
        surface: selectedSurface,
        schemaTier: selectedSchemaTier
      },
      warnings,
      requiredActions
    );
  }
  if (integrationState && integrationDispatch.enabledConnectors > 0 && domainInsights.incident.status === "escalation-recommended") {
    integrationDispatch.incident = await dispatchIntegrationEvents(
      integrationState,
      "incident",
      {
        runId,
        workflowId: "b60f0f18-cc45-4af9-a7c7-217284457759",
        generatedAt: new Date().toISOString(),
        severity: domainInsights.incident.severity || "none",
        triggers: Array.isArray(domainInsights.incident.triggers) ? domainInsights.incident.triggers : [],
        triggerCount: Number(domainInsights.incident.triggerCount || 0),
        domainInsights,
        surface: selectedSurface,
        schemaTier: selectedSchemaTier,
        policyPack: integrationDispatch.activePolicyPack
      },
      {
        timeoutMs: config.integrationTimeoutMs
      }
    );
    mergeIntegrationDispatchResult(integrationDispatch.incident, warnings, requiredActions);
  }
  domainInsights.incident = {
    ...domainInsights.incident,
    escalation: incidentDispatch
  };
  eprint(`Incident orchestration: status=${domainInsights.incident.status}, severity=${domainInsights.incident.severity || "none"}, triggers=${domainInsights.incident.triggerCount || 0}, webhook_dispatched=${incidentDispatch.webhookDispatched ? "on" : "off"}, integration_dispatched=${integrationDispatch.incident && Array.isArray(integrationDispatch.incident.results) && integrationDispatch.incident.results.length ? "on" : "off"}`);

  progress(config, 16, "result_aggregator: normalize records/warnings/actions");
  const outputRecords = aggregate(config, records);
  if (integrationState && integrationDispatch.enabledConnectors > 0 && requiredActions.length > 0) {
    integrationDispatch.actionRequired = await dispatchIntegrationEvents(
      integrationState,
      "action_required",
      {
        runId,
        workflowId: "b60f0f18-cc45-4af9-a7c7-217284457759",
        generatedAt: new Date().toISOString(),
        severity: domainInsights.incident && domainInsights.incident.severity ? domainInsights.incident.severity : "none",
        requiredActions,
        warningCount: warnings.length,
        warningSample: warnings.slice(0, 20),
        surface: selectedSurface,
        schemaTier: selectedSchemaTier,
        policyPack: integrationDispatch.activePolicyPack
      },
      {
        timeoutMs: config.integrationTimeoutMs
      }
    );
    mergeIntegrationDispatchResult(integrationDispatch.actionRequired, warnings, requiredActions);
  }

  progress(config, 17, "governance_recorder: attach decision/evidence metadata");
  const governancePersist = appendGovernanceLog(
    config,
    {
      workflowId: "b60f0f18-cc45-4af9-a7c7-217284457759",
      runId,
      selectedSurface,
      selectedSchemaTier,
      mode: routing.modeInfo.mode,
      modeSource: routing.modeInfo.source,
      routingReasons: routing.reasons,
      userConfirmation: config.userConfirmation || "missing",
      approvalTicket: config.approvalTicket || null,
      changeReason: config.changeReason || null,
      enterprisePolicyPath: config.enterprisePolicyPath || null,
      mutationApproved: discoverMutationGate.approved,
      mutationPolicyAllowed: discoverMutationGate.policyAllowed !== false,
      policyPack: integrationDispatch.activePolicyPack || null,
      policyOverride: Boolean(config.policyOverride),
      policyGateAllowed: policyDecision.allowed !== false,
      policyGateReason: policyDecision.reason || null,
      integrationConfigPath: integrationDispatch.configPath || null,
      integrationEnabledConnectors: integrationDispatch.enabledConnectors,
      inventoryOps: operationPlan.inventoryOps,
      runtimeOps: operationPlan.runtimeOps,
      analysisOps: operationPlan.analysisOps,
      warningCount: warnings.length,
      requiredActionCount: requiredActions.length
    },
    warnings,
    requiredActions
  );
  eprint(`Governance trace: workflow_id=b60f0f18-cc45-4af9-a7c7-217284457759, step_count=${TOTAL_STEPS}, persisted=${governancePersist.persisted ? "on" : "off"}, log=${governancePersist.path || "off"}`);

  let governanceVerify = {
    checked: false,
    valid: null,
    totalEntries: 0,
    errorCode: null,
    message: null
  };
  if (config.verifyGovernanceChain && governancePersist.path) {
    const chain = verifyGovernanceChain(governancePersist.path);
    governanceVerify = {
      checked: true,
      valid: chain.valid === true,
      totalEntries: chain.totalEntries || 0,
      errorCode: chain.errorCode || null,
      message: chain.message || null
    };
    if (chain.valid !== true) {
      warnings.push(`Governance chain verification failed: ${chain.message || chain.errorCode || "unknown error"}`);
      pushRequiredAction(requiredActions, {
        code: "GOVERNANCE_CHAIN_BROKEN",
        message: "Governance hash-chain verification failed.",
        hint: `${chain.errorCode || "UNKNOWN"}: ${chain.message || chain.detail || "inspect governance log"}`
      });
    }
  }

  progress(config, 18, "cli_output_formatter: render JSON/CSV/Markdown/HTML and guidance payload");
  const baseRunMeta = {
    runId,
    runStartedAt,
    runFinishedAt: new Date().toISOString(),
    snapshotProfile: config.snapshotProfile,
    outputFormat: config.format,
    rendererTemplate: config.rendererTemplate,
    selectedSurface,
    selectedSchemaTier,
    mode: routing.modeInfo.mode,
    modeSource: routing.modeInfo.source,
    userConfirmation: config.userConfirmation || "missing",
    approvalTicket: config.approvalTicket || null,
    changeReason: config.changeReason || null,
    enterprisePolicyPath: config.enterprisePolicyPath || null,
    policyPack: integrationDispatch.activePolicyPack || null,
    policyOverride: Boolean(config.policyOverride),
    policyGateAllowed: policyDecision.allowed !== false,
    policyGateReason: policyDecision.reason || null,
    integrationConfigPath: integrationDispatch.configPath || null,
    integrationEnabledConnectors: integrationDispatch.enabledConnectors,
    integrationDispatchIncidentSuccessCount: integrationDispatch.incident ? integrationDispatch.incident.successCount : 0,
    integrationDispatchIncidentFailureCount: integrationDispatch.incident ? integrationDispatch.incident.failureCount : 0,
    integrationDispatchActionSuccessCount: integrationDispatch.actionRequired ? integrationDispatch.actionRequired.successCount : 0,
    integrationDispatchActionFailureCount: integrationDispatch.actionRequired ? integrationDispatch.actionRequired.failureCount : 0,
    topologyOutPath: topologyWrite.path || null,
    topologyHash: topologyWrite.hash || null,
    relationshipsOutPath: relationshipsWrite.path || null,
    relationshipsHash: relationshipsWrite.hash || null,
    governanceLogPath: governancePersist.path || null,
    governanceEntryHash: governancePersist.entryHash || null,
    governancePrevHash: governancePersist.previousEntryHash || null,
    governanceChainChecked: governanceVerify.checked,
    governanceChainValid: governanceVerify.valid,
    governanceChainEntries: governanceVerify.totalEntries,
    governanceChainErrorCode: governanceVerify.errorCode,
    incidentWebhookDispatched: incidentDispatch.webhookDispatched,
    incidentWebhookStatus: incidentDispatch.webhookStatus,
    incidentArtifactPath: incidentDispatch.artifactPath || null,
    incidentArtifactHash: incidentDispatch.artifactHash || null
  };
  const outputSummary = summarizeOutputRecords(outputRecords);
  const recordsHash = hashText(JSON.stringify(outputRecords));
  const runMeta = {
    ...baseRunMeta,
    recordsHash,
    htmlOutPath: null,
    htmlHash: null,
    generatedArtifacts: null
  };
  const presentationBundle = buildOutputBundle({
    rawRecords: outputRecords,
    summary: outputSummary,
    domainInsights,
    warnings,
    requiredActions,
    runtimeStats,
    outputProfile: config.outputProfile,
    includeFields: config.includeFields,
    excludeFields: config.excludeFields,
    sections: config.sections,
    clientProfile: config.clientProfile,
    runMeta
  });
  syncRunMetaToPresentationBundle(presentationBundle, runMeta);
  const htmlPath = writeHtmlReport(config, outputRecords, domainInsights, runMeta, presentationBundle);
  if (htmlPath) {
    runMeta.htmlOutPath = htmlPath;
    runMeta.htmlHash = hashText(fs.readFileSync(htmlPath, "utf8"));
  }
  if (htmlPath && shouldAutoOpenHtml(config)) {
    const opened = tryOpenFile(htmlPath);
    if (!opened.ok) {
      eprint(`NOTE: Failed to auto-open HTML report: ${opened.detail}`);
    } else {
      eprint(`Opened HTML report via ${opened.detail}`);
    }
  }

  runMeta.generatedArtifacts = buildGeneratedArtifacts(config, {
    htmlReportPath: runMeta.htmlOutPath,
    topologyPath: topologyWrite.path || null,
    relationshipsPath: relationshipsWrite.path || null,
    governanceLogPath: governancePersist.path || null,
    incidentPayloadPath: incidentDispatch.artifactPath || null
  });
  syncRunMetaToPresentationBundle(presentationBundle, runMeta);

  const outputBody = renderOutput(config, presentationBundle);
  runMeta.outputHash = hashText(outputBody);
  writeOutput(config, outputBody);

  progress(config, 19, "END: emit execution summary and evidence metadata");
  const outputEc2 = outputRecords.filter((r) => r.resourceType === "ec2");
  const outputLambda = outputRecords.filter((r) => r.resourceType === "lambda");
  const outputAlb = outputRecords.filter((r) => r.resourceType === "alb");
  const outputTargetGroups = outputRecords.filter((r) => r.resourceType === "target_group");
  const outputAsg = outputRecords.filter((r) => r.resourceType === "asg");
  const outputRds = outputRecords.filter((r) => r.resourceType === "rds");
  const outputElastiCache = outputRecords.filter((r) => r.resourceType === "elasticache");
  const outputRoute53 = outputRecords.filter((r) => r.resourceType === "route53_zone");
  const outputVpc = outputRecords.filter((r) => r.resourceType === "vpc");
  const outputSubnet = outputRecords.filter((r) => r.resourceType === "subnet");
  const outputSecurityGroup = outputRecords.filter((r) => r.resourceType === "security_group");
  const outputEcsCluster = outputRecords.filter((r) => r.resourceType === "ecs_cluster");
  const outputEcsService = outputRecords.filter((r) => r.resourceType === "ecs_service");
  const outputS3 = outputRecords.filter((r) => r.resourceType === "s3_bucket");
  const outputIam = outputRecords.filter((r) => r.resourceType === "iam_role");
  const outputKms = outputRecords.filter((r) => r.resourceType === "kms_key");
  const outputCloudwatch = outputRecords.filter((r) => r.resourceType === "cloudwatch_alarm");
  const outputCloudtrail = outputRecords.filter((r) => r.resourceType === "cloudtrail_trail");
  const outputConfig = outputRecords.filter((r) => r.resourceType === "config_recorder");
  const outputSecret = outputRecords.filter((r) => r.resourceType === "secret");
  const outputParameter = outputRecords.filter((r) => r.resourceType === "ssm_parameter");
  const outputEcr = outputRecords.filter((r) => r.resourceType === "ecr_repository");
  const outputDynamodb = outputRecords.filter((r) => r.resourceType === "dynamodb_table");
  const outputSns = outputRecords.filter((r) => r.resourceType === "sns_topic");
  const outputEventbridge = outputRecords.filter((r) => r.resourceType === "eventbridge_bus");
  const outputSqs = outputRecords.filter((r) => r.resourceType === "sqs_queue");
  const outputAcm = outputRecords.filter((r) => r.resourceType === "acm_certificate");
  const outputKinesis = outputRecords.filter((r) => r.resourceType === "kinesis_stream");
  const outputMsk = outputRecords.filter((r) => r.resourceType === "msk_cluster");
  const outputBudget = outputRecords.filter((r) => r.resourceType === "budget");
  const outputCostAnomaly = outputRecords.filter((r) => r.resourceType === "cost_anomaly");
  const outputEbs = outputRecords.filter((r) => r.resourceType === "ebs_volume");
  const outputEfs = outputRecords.filter((r) => r.resourceType === "efs_filesystem");
  const outputEks = outputRecords.filter((r) => r.resourceType === "eks_cluster");
  const outputApiGateway = outputRecords.filter((r) => r.resourceType === "apigateway_rest_api");
  const outputApiGatewayV2 = outputRecords.filter((r) => r.resourceType === "apigatewayv2_api");
  const outputCloudfront = outputRecords.filter((r) => r.resourceType === "cloudfront_distribution");
  const outputWaf = outputRecords.filter((r) => r.resourceType === "waf_web_acl");
  const outputShield = outputRecords.filter((r) => r.resourceType === "shield_protection");
  const outputStepFunctions = outputRecords.filter((r) => r.resourceType === "sfn_state_machine");
  const outputCloudwatchLogs = outputRecords.filter((r) => r.resourceType === "cloudwatch_log_group");
  const outputXray = outputRecords.filter((r) => r.resourceType === "xray_group");
  const outputInspector2 = outputRecords.filter((r) => r.resourceType === "inspector2_finding");
  const outputRedshift = outputRecords.filter((r) => r.resourceType === "redshift_cluster");
  const outputOpensearch = outputRecords.filter((r) => r.resourceType === "opensearch_domain");
  const outputOrganizations = outputRecords.filter((r) => r.resourceType === "organizations_account");
  const outputControlTower = outputRecords.filter((r) => r.resourceType === "controltower_landing_zone");
  const ssmManaged = outputEc2.filter((r) => r.ssmManaged).length;
  const ssmOnline = outputEc2.filter((r) => r.ssmOnline).length;
  const publicCount = outputEc2.filter((r) => Boolean(r.publicIp)).length;
  eprint(`Artifacts: ${generatedArtifactsSummary(runMeta.generatedArtifacts)}`);
  eprint(`Summary: execution_mode=${INTERNAL_BACKEND_ID}, manual_mode=${config.manualServerListPath ? "on" : "off"}, selected_surface=${selectedSurface}, selected_schema_tier=${selectedSchemaTier}, mode=${routing.modeInfo.mode}, mode_source=${routing.modeInfo.source}, profiles=${stats.profiles}, regions_scanned=${stats.regions}, region_errors=${stats.regionErrors}, ec2_scanned=${stats.instancesScanned}, lambda_scanned=${stats.lambdaFunctionsScanned}, alb_scanned=${stats.loadBalancersScanned}, targetgroup_scanned=${stats.targetGroupsScanned}, asg_scanned=${stats.autoScalingGroupsScanned}, rds_scanned=${stats.rdsInstancesScanned}, elasticache_scanned=${stats.elasticacheClustersScanned}, route53_zone_scanned=${stats.route53ZonesScanned}, vpc_scanned=${stats.vpcsScanned || 0}, subnet_scanned=${stats.subnetsScanned || 0}, security_group_scanned=${stats.securityGroupsScanned || 0}, ecs_cluster_scanned=${stats.ecsClustersScanned || 0}, ecs_service_scanned=${stats.ecsServicesScanned || 0}, s3_bucket_scanned=${stats.s3BucketsScanned || 0}, iam_role_scanned=${stats.iamRolesScanned || 0}, kms_key_scanned=${stats.kmsKeysScanned || 0}, cloudwatch_alarm_scanned=${stats.cloudwatchAlarmsScanned || 0}, cloudtrail_trail_scanned=${stats.cloudtrailTrailsScanned || 0}, config_recorder_scanned=${stats.configRecordersScanned || 0}, secret_scanned=${stats.secretsScanned || 0}, ssm_parameter_scanned=${stats.parametersScanned || 0}, ecr_repository_scanned=${stats.ecrRepositoriesScanned || 0}, dynamodb_table_scanned=${stats.dynamodbTablesScanned || 0}, sns_topic_scanned=${stats.snsTopicsScanned || 0}, eventbridge_bus_scanned=${stats.eventbridgeBusesScanned || 0}, sqs_queue_scanned=${stats.sqsQueuesScanned || 0}, acm_certificate_scanned=${stats.acmCertificatesScanned || 0}, kinesis_stream_scanned=${stats.kinesisStreamsScanned || 0}, msk_cluster_scanned=${stats.mskClustersScanned || 0}, budget_scanned=${stats.budgetsScanned || 0}, cost_anomaly_scanned=${stats.costAnomaliesScanned || 0}, ebs_volume_scanned=${stats.ebsVolumesScanned || 0}, efs_filesystem_scanned=${stats.efsFileSystemsScanned || 0}, eks_cluster_scanned=${stats.eksClustersScanned || 0}, apigateway_rest_api_scanned=${stats.apiGatewayRestApisScanned || 0}, apigatewayv2_api_scanned=${stats.apiGatewayV2ApisScanned || 0}, cloudfront_distribution_scanned=${stats.cloudFrontDistributionsScanned || 0}, waf_web_acl_scanned=${stats.wafWebAclsScanned || 0}, shield_protection_scanned=${stats.shieldProtectionsScanned || 0}, stepfunctions_scanned=${stats.stepFunctionsScanned || 0}, cloudwatch_log_group_scanned=${stats.cloudwatchLogGroupsScanned || 0}, xray_group_scanned=${stats.xrayGroupsScanned || 0}, inspector2_finding_scanned=${stats.inspector2FindingsScanned || 0}, redshift_cluster_scanned=${stats.redshiftClustersScanned || 0}, opensearch_domain_scanned=${stats.opensearchDomainsScanned || 0}, organizations_account_scanned=${stats.organizationsAccountsScanned || 0}, controltower_landing_zone_scanned=${stats.controlTowerLandingZonesScanned || 0}, manual_servers_scanned=${stats.manualServersScanned || 0}, manual_servers_loaded=${stats.manualServersLoaded || 0}, output_records=${outputRecords.length}, output_ec2=${outputEc2.length}, output_lambda=${outputLambda.length}, output_alb=${outputAlb.length}, output_target_group=${outputTargetGroups.length}, output_asg=${outputAsg.length}, output_rds=${outputRds.length}, output_elasticache=${outputElastiCache.length}, output_route53_zone=${outputRoute53.length}, output_vpc=${outputVpc.length}, output_subnet=${outputSubnet.length}, output_security_group=${outputSecurityGroup.length}, output_ecs_cluster=${outputEcsCluster.length}, output_ecs_service=${outputEcsService.length}, output_s3_bucket=${outputS3.length}, output_iam_role=${outputIam.length}, output_kms_key=${outputKms.length}, output_cloudwatch_alarm=${outputCloudwatch.length}, output_cloudtrail_trail=${outputCloudtrail.length}, output_config_recorder=${outputConfig.length}, output_secret=${outputSecret.length}, output_ssm_parameter=${outputParameter.length}, output_ecr_repository=${outputEcr.length}, output_dynamodb_table=${outputDynamodb.length}, output_sns_topic=${outputSns.length}, output_eventbridge_bus=${outputEventbridge.length}, output_sqs_queue=${outputSqs.length}, output_acm_certificate=${outputAcm.length}, output_kinesis_stream=${outputKinesis.length}, output_msk_cluster=${outputMsk.length}, output_budget=${outputBudget.length}, output_cost_anomaly=${outputCostAnomaly.length}, output_ebs_volume=${outputEbs.length}, output_efs_filesystem=${outputEfs.length}, output_eks_cluster=${outputEks.length}, output_apigateway_rest_api=${outputApiGateway.length}, output_apigatewayv2_api=${outputApiGatewayV2.length}, output_cloudfront_distribution=${outputCloudfront.length}, output_waf_web_acl=${outputWaf.length}, output_shield_protection=${outputShield.length}, output_stepfunctions=${outputStepFunctions.length}, output_cloudwatch_log_group=${outputCloudwatchLogs.length}, output_xray_group=${outputXray.length}, output_inspector2_finding=${outputInspector2.length}, output_redshift_cluster=${outputRedshift.length}, output_opensearch_domain=${outputOpensearch.length}, output_organizations_account=${outputOrganizations.length}, output_controltower_landing_zone=${outputControlTower.length}, ec2_public_ip_records=${publicCount}, ec2_ssm_managed=${ssmManaged}, ec2_ssm_online=${ssmOnline}, remediation_attempts=${runtimeStats.remediationAttempts}, remediation_changed=${runtimeStats.remediationChanged}, runtime_snapshot_attempted=${runtimeStats.snapshotAttempted}, runtime_snapshot_succeeded=${runtimeStats.snapshotSucceeded}, runtime_snapshot_ssm_attempted=${runtimeStats.snapshotSsmAttempted}, runtime_snapshot_ssm_succeeded=${runtimeStats.snapshotSsmSucceeded}, runtime_snapshot_ssh_attempted=${runtimeStats.snapshotSshAttempted}, runtime_snapshot_ssh_succeeded=${runtimeStats.snapshotSshSucceeded}, snapshot_profile=${config.snapshotProfile}, output_profile=${presentationBundle.outputProfile || "operator"}, output_profile_source=${presentationBundle.outputProfileSource || "default"}, client_profile=${presentationBundle.clientProfile || "none"}, renderer_template=${config.rendererTemplate || "default"}, topology_path=${topologyWrite.path || "off"}, relationships_path=${relationshipsWrite.path || "off"}, governance_persisted=${governancePersist.persisted ? "on" : "off"}, governance_chain_checked=${governanceVerify.checked ? "on" : "off"}, governance_chain_valid=${governanceVerify.valid == null ? "unknown" : (governanceVerify.valid ? "yes" : "no")}, incident_webhook_dispatched=${incidentDispatch.webhookDispatched ? "on" : "off"}, policy_pack=${integrationDispatch.activePolicyPack || "balanced"}, policy_gate=${policyDecision.allowed !== false ? "allow" : "blocked"}, integration_connectors_enabled=${integrationDispatch.enabledConnectors}, integration_incident_success=${integrationDispatch.incident ? integrationDispatch.incident.successCount : 0}, integration_incident_failure=${integrationDispatch.incident ? integrationDispatch.incident.failureCount : 0}, integration_action_success=${integrationDispatch.actionRequired ? integrationDispatch.actionRequired.successCount : 0}, integration_action_failure=${integrationDispatch.actionRequired ? integrationDispatch.actionRequired.failureCount : 0}, view_sections=${presentationBundle.sections && Array.isArray(presentationBundle.sections.effective) ? presentationBundle.sections.effective.join(",") : "none"}, view_fields=${presentationBundle.fields && Array.isArray(presentationBundle.fields.effectiveFields) ? presentationBundle.fields.effectiveFields.length : 0}, iac_stacks=${domainInsights.iac.scannedStacks || 0}, iac_drifted=${domainInsights.iac.driftedStacks || 0}, cicd_pipelines=${domainInsights.cicd.pipelinesScanned || 0}, cicd_failing=${domainInsights.cicd.pipelinesFailing || 0}, backup_plans=${domainInsights.backupDr.backupPlans || 0}, backup_protected=${domainInsights.backupDr.protectedResources || 0}, security_high_critical=${domainInsights.security.highOrCritical || 0}, finops_cost_7d_usd=${domainInsights.finops.totalCost7dUsd || 0}, app_runtime_coverage_pct=${domainInsights.application.runtimeCoveragePct == null ? "n/a" : domainInsights.application.runtimeCoveragePct}, app_degraded_hosts=${domainInsights.application.degradedHosts || 0}, app_ecs_degraded=${domainInsights.application.ecsServicesDegraded || 0}, app_managed_degraded=${domainInsights.application.managedServicesDegraded || 0}, app_lambda_degraded=${domainInsights.application.lambdaHealth && domainInsights.application.lambdaHealth.degraded ? domainInsights.application.lambdaHealth.degraded : 0}, incident_severity=${domainInsights.incident.severity || "none"}, warnings=${warnings.length}, required_actions=${requiredActions.length}`);
  eprint(`EvidenceMeta: workflow_id=b60f0f18-cc45-4af9-a7c7-217284457759; schema=gesia.orflow.contract.v2; step_count=${TOTAL_STEPS}; execution_mode=${INTERNAL_BACKEND_ID}; run_id=${runId}; output_hash=${runMeta.outputHash}; records_hash=${runMeta.recordsHash}; html_hash=${runMeta.htmlHash || "n/a"}; topology_hash=${runMeta.topologyHash || "n/a"}; relationships_hash=${runMeta.relationshipsHash || "n/a"}; governance_entry_hash=${runMeta.governanceEntryHash || "n/a"}; governance_chain_valid=${runMeta.governanceChainValid == null ? "unknown" : (runMeta.governanceChainValid ? "yes" : "no")}; incident_artifact_hash=${runMeta.incidentArtifactHash || "n/a"}; policy_pack=${integrationDispatch.activePolicyPack || "balanced"}; policy_gate=${policyDecision.allowed !== false ? "allow" : "blocked"}; integration_connectors_enabled=${integrationDispatch.enabledConnectors}; inventory_ops=${operationPlan.inventoryOps.length}; runtime_ops=${operationPlan.runtimeOps.length}; analysis_ops=${operationPlan.analysisOps.length}`);

  for (const warning of warnings) eprint(`WARNING: ${warning}`);
  for (const action of requiredActions) {
    eprint(`ACTION_REQUIRED: [${action.code}] ${action.message}`);
    if (action.hint) eprint(`ACTION_HINT: ${action.hint}`);
    eprint(`ACTION_META: ${JSON.stringify({ code: action.code, severity: action.severity, owner: action.owner, autoFixable: action.autoFixable })}`);
  }

  if (requiredActions.length > 0) return 3;
  if (warnings.length > 0 || stats.regionErrors > 0) return 2;
  return 0;
}

async function main() {
  try {
    const parsed = parseCommand(process.argv.slice(2));
    if (parsed.command === "version") {
      process.stdout.write(`${readCurrentPackageVersion()}\n`);
      process.exitCode = 0;
      return;
    }
    if (parsed.command === "help") {
      process.stdout.write(usageText());
      process.exitCode = 0;
      return;
    }

    if (parsed.command === "setup") {
      const config = parseRegistrationArgs(parsed.args, { allowForce: true });
      if (config.help) {
        process.stdout.write(usageText());
        process.exitCode = 0;
        return;
      }
      process.exitCode = runSetupInternal(config, { ensureOnly: false });
      return;
    }

    if (parsed.command === "bootstrap") {
      const config = parseRegistrationArgs(parsed.args, { allowForce: true });
      if (config.help) {
        process.stdout.write(usageText());
        process.exitCode = 0;
        return;
      }
      process.exitCode = runSetupInternal(config, { ensureOnly: true });
      return;
    }

    if (parsed.command === "doctor") {
      const config = parseRegistrationArgs(parsed.args, { allowForce: false });
      if (config.help) {
        process.stdout.write(usageText());
        process.exitCode = 0;
        return;
      }
      process.exitCode = runDoctor(config);
      return;
    }

    if (parsed.command === "integration") {
      const config = parseIntegrationArgs(parsed.args);
      if (config.help) {
        process.stdout.write(usageText());
        process.exitCode = 0;
        return;
      }
      process.exitCode = await runIntegrationCommand(config);
      return;
    }

    if (parsed.command === "governance") {
      const config = parseGovernanceArgs(parsed.args);
      if (config.help) {
        process.stdout.write(usageText());
        process.exitCode = 0;
        return;
      }
      process.exitCode = runGovernanceCommand(config);
      return;
    }

    const config = parseDiscoverArgs(parsed.args);
    if (config.help) {
      process.stdout.write(usageText());
      process.exitCode = 0;
      return;
    }
    process.exitCode = await runWorkflow(config);
  } catch (error) {
    eprint(`ERROR: ${error && error.message ? error.message : String(error)}`);
    process.exitCode = 1;
  }
}

if (require.main === module) {
  void main();
}
