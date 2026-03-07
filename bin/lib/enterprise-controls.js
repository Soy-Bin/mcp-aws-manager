"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const POLICY_SCHEMA = "mcp.aws.enterprise_policy.v1";

function hashText(value) {
  return crypto.createHash("sha256").update(String(value || ""), "utf8").digest("hex");
}

function expandHome(rawPath) {
  const input = String(rawPath || "").trim();
  if (!input) return null;
  if (input === "~") return require("node:os").homedir();
  if (input.startsWith("~/") || input.startsWith("~\\")) {
    return path.join(require("node:os").homedir(), input.slice(2));
  }
  return input;
}

function resolveFilePath(rawPath) {
  const expanded = expandHome(rawPath);
  if (!expanded) return null;
  return path.resolve(expanded);
}

function toLowerList(values) {
  const out = [];
  const seen = new Set();
  for (const value of Array.isArray(values) ? values : []) {
    const text = String(value == null ? "" : value).trim().toLowerCase();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    out.push(text);
  }
  return out;
}

function asBool(value, fallback = false) {
  if (value == null) return fallback;
  if (typeof value === "boolean") return value;
  if (typeof value === "number") return value !== 0;
  const text = String(value).trim().toLowerCase();
  if (!text) return fallback;
  if (["1", "true", "yes", "y", "on"].includes(text)) return true;
  if (["0", "false", "no", "n", "off"].includes(text)) return false;
  return fallback;
}

function asPositiveInt(value, fallback = null) {
  if (value == null || value === "") return fallback;
  const num = Number(value);
  if (!Number.isFinite(num)) return fallback;
  const int = Math.round(num);
  if (int <= 0) return fallback;
  return int;
}

function toText(value) {
  if (value == null) return null;
  const text = String(value).trim();
  return text || null;
}

function normalizePolicy(rawPolicy) {
  const policy = rawPolicy && typeof rawPolicy === "object" ? rawPolicy : {};
  const approvalTicketPatternRaw = toText(policy.approvalTicketPattern);
  let approvalTicketPattern = null;
  if (approvalTicketPatternRaw) {
    try {
      approvalTicketPattern = new RegExp(approvalTicketPatternRaw);
    } catch (error) {
      return {
        ok: false,
        errorCode: "ENTERPRISE_POLICY_INVALID",
        message: "approvalTicketPattern is not a valid regular expression.",
        detail: error && error.message ? error.message : String(error)
      };
    }
  }

  const requireApprovalTicket = asBool(policy.requireApprovalTicket, false);
  const requireReason = asBool(policy.requireReason, false);
  const allowDiscoverAutoRemediation = asBool(policy.allowDiscoverAutoRemediation, true);
  const maxMutationBatch = asPositiveInt(policy.maxMutationBatch, null);
  const allowedProfiles = toLowerList(policy.allowedProfiles);
  const allowedRegions = toLowerList(policy.allowedRegions);
  const allowedActions = toLowerList(policy.allowedActions);

  return {
    ok: true,
    policy: {
      schema: POLICY_SCHEMA,
      sourceSchema: toText(policy.schema),
      requireApprovalTicket,
      approvalTicketPatternRaw,
      approvalTicketPattern,
      requireReason,
      allowDiscoverAutoRemediation,
      maxMutationBatch,
      allowedProfiles,
      allowedRegions,
      allowedActions
    }
  };
}

function loadEnterprisePolicy(rawPath) {
  const resolvedPath = resolveFilePath(rawPath);
  if (!resolvedPath) {
    return { ok: true, path: null, policy: null };
  }
  if (!fs.existsSync(resolvedPath)) {
    return {
      ok: false,
      path: resolvedPath,
      errorCode: "ENTERPRISE_POLICY_NOT_FOUND",
      message: `Enterprise policy file not found: ${resolvedPath}`,
      detail: "Create the policy file or remove --enterprise-policy."
    };
  }
  try {
    const text = fs.readFileSync(resolvedPath, "utf8");
    const parsed = JSON.parse(text);
    const normalized = normalizePolicy(parsed);
    if (!normalized.ok) {
      return {
        ok: false,
        path: resolvedPath,
        errorCode: normalized.errorCode,
        message: normalized.message,
        detail: normalized.detail
      };
    }
    return { ok: true, path: resolvedPath, policy: normalized.policy };
  } catch (error) {
    return {
      ok: false,
      path: resolvedPath,
      errorCode: "ENTERPRISE_POLICY_INVALID",
      message: `Failed to parse enterprise policy: ${resolvedPath}`,
      detail: error && error.message ? error.message : String(error)
    };
  }
}

function evaluateMutationPolicy(policy, context = {}) {
  const policyObj = policy && typeof policy === "object" ? policy : null;
  if (!policyObj) {
    return { allowed: true, violations: [] };
  }

  const violations = [];
  const action = String(context.action || "").trim().toLowerCase();
  const targetCount = Number.isFinite(context.targetCount) ? Math.max(0, Math.round(context.targetCount)) : null;
  const profiles = toLowerList(context.profiles || []);
  const regions = toLowerList(context.regions || []);
  const approvalTicket = toText(context.approvalTicket);
  const changeReason = toText(context.changeReason);
  const isDiscoverAutoRemediation = context.isDiscoverAutoRemediation === true;

  if (policyObj.allowedActions.length > 0 && action && !policyObj.allowedActions.includes(action)) {
    violations.push({
      code: "ENTERPRISE_POLICY_BLOCKED_ACTION",
      message: `Enterprise policy blocks action '${action}'.`,
      hint: `Allowed actions: ${policyObj.allowedActions.join(", ")}`
    });
  }

  if (isDiscoverAutoRemediation && policyObj.allowDiscoverAutoRemediation === false) {
    violations.push({
      code: "ENTERPRISE_POLICY_DISCOVER_REMEDIATION_BLOCKED",
      message: "Enterprise policy blocks discover auto-remediation.",
      hint: "Run in readonly mode or execute approved mutate tools explicitly."
    });
  }

  if (policyObj.allowedProfiles.length > 0 && profiles.length > 0) {
    const blocked = profiles.filter((name) => !policyObj.allowedProfiles.includes(name));
    if (blocked.length > 0) {
      violations.push({
        code: "ENTERPRISE_POLICY_BLOCKED_PROFILE",
        message: `Enterprise policy blocks profile(s): ${blocked.join(", ")}.`,
        hint: `Allowed profiles: ${policyObj.allowedProfiles.join(", ")}`
      });
    }
  }

  if (policyObj.allowedRegions.length > 0 && regions.length > 0) {
    const blocked = regions.filter((name) => !policyObj.allowedRegions.includes(name));
    if (blocked.length > 0) {
      violations.push({
        code: "ENTERPRISE_POLICY_BLOCKED_REGION",
        message: `Enterprise policy blocks region(s): ${blocked.join(", ")}.`,
        hint: `Allowed regions: ${policyObj.allowedRegions.join(", ")}`
      });
    }
  }

  if (policyObj.maxMutationBatch != null && targetCount != null && targetCount > policyObj.maxMutationBatch) {
    violations.push({
      code: "ENTERPRISE_POLICY_BATCH_TOO_LARGE",
      message: `Mutation target count ${targetCount} exceeds policy max ${policyObj.maxMutationBatch}.`,
      hint: "Split the request into smaller batches or update policy."
    });
  }

  if (policyObj.requireApprovalTicket && !approvalTicket) {
    violations.push({
      code: "APPROVAL_TICKET_REQUIRED",
      message: "Enterprise policy requires an approval ticket for mutable operations.",
      hint: "Provide --approval-ticket (or approvalTicket in MCP tool input)."
    });
  }

  if (policyObj.approvalTicketPattern && approvalTicket && !policyObj.approvalTicketPattern.test(approvalTicket)) {
    violations.push({
      code: "APPROVAL_TICKET_INVALID",
      message: `Approval ticket '${approvalTicket}' does not match enterprise policy pattern.`,
      hint: `Expected pattern: ${policyObj.approvalTicketPatternRaw}`
    });
  }

  if (policyObj.requireReason && !changeReason) {
    violations.push({
      code: "CHANGE_REASON_REQUIRED",
      message: "Enterprise policy requires a non-empty change reason for mutable operations.",
      hint: "Provide --change-reason (or changeReason in MCP tool input)."
    });
  }

  return { allowed: violations.length === 0, violations };
}

function verifyGovernanceChain(rawPath) {
  const resolvedPath = resolveFilePath(rawPath);
  if (!resolvedPath) {
    return {
      ok: false,
      valid: false,
      path: null,
      totalEntries: 0,
      errorCode: "GOVERNANCE_LOG_NOT_FOUND",
      message: "Governance log path is empty."
    };
  }
  if (!fs.existsSync(resolvedPath)) {
    return {
      ok: false,
      valid: false,
      path: resolvedPath,
      totalEntries: 0,
      errorCode: "GOVERNANCE_LOG_NOT_FOUND",
      message: `Governance log file not found: ${resolvedPath}`
    };
  }

  try {
    const lines = fs.readFileSync(resolvedPath, "utf8")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);

    let expectedPrevHash = null;
    let lastHash = null;
    for (let i = 0; i < lines.length; i += 1) {
      let entry = null;
      try {
        entry = JSON.parse(lines[i]);
      } catch (error) {
        return {
          ok: false,
          valid: false,
          path: resolvedPath,
          totalEntries: i,
          errorCode: "GOVERNANCE_LOG_INVALID_JSON",
          message: `Invalid JSON at line ${i + 1}.`,
          detail: error && error.message ? error.message : String(error)
        };
      }

      const entryHash = toText(entry && entry.entryHash);
      const previousEntryHash = toText(entry && entry.previousEntryHash);
      if (!entryHash) {
        return {
          ok: false,
          valid: false,
          path: resolvedPath,
          totalEntries: i,
          errorCode: "GOVERNANCE_CHAIN_MISSING_HASH",
          message: `Missing entryHash at line ${i + 1}.`
        };
      }

      const base = { ...(entry && typeof entry === "object" ? entry : {}) };
      delete base.entryHash;
      const recomputed = hashText(JSON.stringify(base));
      if (entryHash !== recomputed) {
        return {
          ok: false,
          valid: false,
          path: resolvedPath,
          totalEntries: i,
          errorCode: "GOVERNANCE_CHAIN_HASH_MISMATCH",
          message: `entryHash mismatch at line ${i + 1}.`
        };
      }

      const normalizedExpected = expectedPrevHash || null;
      const normalizedActual = previousEntryHash || null;
      if (normalizedActual !== normalizedExpected) {
        return {
          ok: false,
          valid: false,
          path: resolvedPath,
          totalEntries: i,
          errorCode: "GOVERNANCE_CHAIN_PREV_HASH_MISMATCH",
          message: `previousEntryHash mismatch at line ${i + 1}.`
        };
      }

      expectedPrevHash = entryHash;
      lastHash = entryHash;
    }

    return {
      ok: true,
      valid: true,
      path: resolvedPath,
      totalEntries: lines.length,
      lastEntryHash: lastHash
    };
  } catch (error) {
    return {
      ok: false,
      valid: false,
      path: resolvedPath,
      totalEntries: 0,
      errorCode: "GOVERNANCE_LOG_READ_FAILED",
      message: `Failed to read governance log: ${resolvedPath}`,
      detail: error && error.message ? error.message : String(error)
    };
  }
}

module.exports = {
  POLICY_SCHEMA,
  loadEnterprisePolicy,
  evaluateMutationPolicy,
  verifyGovernanceChain
};
