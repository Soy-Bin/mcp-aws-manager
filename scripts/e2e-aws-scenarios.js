#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

function parseArgs(argv) {
  const out = {
    profile: process.env.AWS_PROFILE || "default",
    region: process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "us-east-1",
    outDir: path.resolve(".e2e-aws"),
    timeoutMs: 180000,
    strict: false,
    jsonOut: null
  };

  const args = Array.from(argv || []);
  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "--strict") {
      out.strict = true;
      continue;
    }
    if (!arg.startsWith("--")) {
      throw new Error(`Unexpected argument: ${arg}`);
    }
    const key = arg.slice(2);
    const next = args[i + 1];
    if (!next || String(next).startsWith("--")) {
      throw new Error(`Missing value for --${key}`);
    }
    if (key === "profile") out.profile = String(next).trim();
    else if (key === "region") out.region = String(next).trim();
    else if (key === "out-dir") out.outDir = path.resolve(String(next));
    else if (key === "json-out") out.jsonOut = path.resolve(String(next));
    else if (key === "timeout-ms") {
      const num = Number(next);
      if (!Number.isFinite(num) || num < 1000) {
        throw new Error("--timeout-ms must be >= 1000");
      }
      out.timeoutMs = Math.round(num);
    } else {
      throw new Error(`Unknown option: --${key}`);
    }
    i += 1;
  }
  return out;
}

function parseActionCodes(stderrText) {
  const codes = [];
  const lines = String(stderrText || "").split(/\r?\n/);
  for (const line of lines) {
    const m = /^ACTION_REQUIRED:\s+\[([^\]]+)\]/.exec(line.trim());
    if (m) codes.push(m[1]);
  }
  return codes;
}

function parseSummaryValue(stderrText, key) {
  const lines = String(stderrText || "").split(/\r?\n/).filter((line) => line.startsWith("Summary: "));
  const last = lines.length ? lines[lines.length - 1] : "";
  const needle = `${key}=`;
  const idx = last.indexOf(needle);
  if (idx < 0) return null;
  const sliced = last.slice(idx + needle.length);
  const until = sliced.indexOf(",");
  const value = until >= 0 ? sliced.slice(0, until) : sliced;
  return String(value).trim();
}

function runCli(repoRoot, args, timeoutMs) {
  const cliPath = path.join(repoRoot, "bin", "mcp-aws-manager.js");
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: repoRoot,
    encoding: "utf8",
    windowsHide: true,
    timeout: timeoutMs
  });
}

function ensureDir(target) {
  fs.mkdirSync(target, { recursive: true });
}

function readJsonIfExists(filePath) {
  if (!fs.existsSync(filePath)) return null;
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function scenarioBaseArgs(opts, jsonOut) {
  const governanceLog = path.join(path.dirname(jsonOut), "e2e.governance.jsonl");
  return [
    "discover",
    "--profiles", opts.profile,
    "--regions", opts.region,
    "--include-ec2",
    "--no-include-lambda",
    "--no-include-alb",
    "--no-include-asg",
    "--no-include-rds",
    "--no-include-elasticache",
    "--no-include-route53",
    "--no-include-iac",
    "--no-include-cicd",
    "--no-include-backup-dr",
    "--no-include-security",
    "--no-include-finops",
    "--include-incident",
    "--no-runtime-snapshot",
    "--no-open-html",
    "--no-progress",
    "--format", "json",
    "--governance-log", governanceLog,
    "--verify-governance-chain",
    "--out", jsonOut
  ];
}

function evaluateScenario(name, run, extra = {}) {
  const exitCode = typeof run.status === "number" ? run.status : null;
  const stdout = String(run.stdout || "");
  const stderr = String(run.stderr || "");
  const actionCodes = parseActionCodes(stderr);
  return {
    name,
    exitCode,
    timedOut: Boolean(run.error && run.error.code === "ETIMEDOUT"),
    actionCodes,
    stdoutFirstLine: stdout.split(/\r?\n/).find((line) => line.trim()) || "",
    stderrFirstLine: stderr.split(/\r?\n/).find((line) => line.trim()) || "",
    ...extra
  };
}

function parseJsonStdout(stdoutText) {
  try {
    const parsed = JSON.parse(String(stdoutText || "").trim());
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const repoRoot = path.resolve(__dirname, "..");
  ensureDir(opts.outDir);

  const results = [];

  const baselineOut = path.join(opts.outDir, "baseline.observe.json");
  const governanceLog = path.join(opts.outDir, "e2e.governance.jsonl");
  const baselineRun = runCli(repoRoot, scenarioBaseArgs(opts, baselineOut), opts.timeoutMs);
  const baselinePayload = readJsonIfExists(baselineOut);
  const baseline = evaluateScenario("baseline_observe", baselineRun, {
    passed: Boolean(
      baselinePayload
      && baselinePayload.schema === "mcp.aws.output.v1"
      && Array.isArray(baselinePayload.rawNormalized)
    ),
    detail: baselinePayload ? "schema+rawNormalized ok" : "missing/invalid JSON output"
  });
  results.push(baseline);

  const invalidRegionOut = path.join(opts.outDir, "invalid.region.json");
  const invalidRegionRun = runCli(
    repoRoot,
    scenarioBaseArgs({ ...opts, region: "invalid-region-1" }, invalidRegionOut),
    opts.timeoutMs
  );
  const invalidRegionSummary = parseSummaryValue(invalidRegionRun.stderr, "region_errors");
  const invalidRegion = evaluateScenario("invalid_region_handling", invalidRegionRun, {
    passed: (typeof invalidRegionRun.status === "number" && invalidRegionRun.status !== 0)
      || (invalidRegionSummary != null && Number(invalidRegionSummary) > 0),
    detail: `region_errors=${invalidRegionSummary == null ? "n/a" : invalidRegionSummary}`
  });
  results.push(invalidRegion);

  const gateOut = path.join(opts.outDir, "change.gate.missing.json");
  const gateRun = runCli(
    repoRoot,
    [
      ...scenarioBaseArgs(opts, gateOut),
      "--auto-remediate-ssm",
      "--ssm-instance-profile-name", "mcp-aws-remediation-profile"
    ],
    opts.timeoutMs
  );
  const gate = evaluateScenario("change_confirmation_gate_missing", gateRun, {
    passed: parseActionCodes(gateRun.stderr).includes("CHANGE_CONFIRMATION_REQUIRED"),
    detail: "expects CHANGE_CONFIRMATION_REQUIRED when auto remediation is requested without explicit yes"
  });
  results.push(gate);

  const gateYesOut = path.join(opts.outDir, "change.gate.yes.json");
  const gateYesRun = runCli(
    repoRoot,
    [
      ...scenarioBaseArgs(opts, gateYesOut),
      "--auto-remediate-ssm",
      "--ssm-instance-profile-name", "mcp-aws-remediation-profile",
      "--user-confirmation", "yes"
    ],
    opts.timeoutMs
  );
  const gateYesCodes = parseActionCodes(gateYesRun.stderr);
  const gateYes = evaluateScenario("change_confirmation_gate_yes", gateYesRun, {
    passed: !gateYesCodes.includes("CHANGE_CONFIRMATION_REQUIRED"),
    detail: "confirmation gate must not block when explicit yes is provided"
  });
  results.push(gateYes);

  const incidentOutJson = path.join(opts.outDir, "incident.force.json");
  const incidentArtifact = path.join(opts.outDir, "incident.escalation.payload.json");
  const incidentRun = runCli(
    repoRoot,
    [
      ...scenarioBaseArgs(opts, incidentOutJson),
      "--incident-force-escalate",
      "--incident-out", incidentArtifact
    ],
    opts.timeoutMs
  );
  const incidentCodes = parseActionCodes(incidentRun.stderr);
  const incident = evaluateScenario("incident_force_escalation_artifact", incidentRun, {
    passed: incidentCodes.includes("INCIDENT_ESCALATION_RECOMMENDED") && fs.existsSync(incidentArtifact),
    detail: `artifact=${fs.existsSync(incidentArtifact) ? "written" : "missing"}`
  });
  results.push(incident);

  const enterprisePolicyPath = path.join(opts.outDir, "enterprise.policy.json");
  fs.writeFileSync(
    enterprisePolicyPath,
    JSON.stringify({
      schema: "mcp.aws.enterprise_policy.v1",
      requireApprovalTicket: true,
      approvalTicketPattern: "^CHG-[0-9]+$",
      allowDiscoverAutoRemediation: true
    }, null, 2),
    "utf8"
  );
  const policyGateOut = path.join(opts.outDir, "policy.gate.ticket.required.json");
  const policyGateRun = runCli(
    repoRoot,
    [
      ...scenarioBaseArgs(opts, policyGateOut),
      "--enterprise-policy", enterprisePolicyPath,
      "--auto-remediate-ssm",
      "--ssm-instance-profile-name", "mcp-aws-remediation-profile",
      "--user-confirmation", "yes"
    ],
    opts.timeoutMs
  );
  const policyGateCodes = parseActionCodes(policyGateRun.stderr);
  results.push(evaluateScenario("enterprise_policy_ticket_required", policyGateRun, {
    passed: policyGateCodes.includes("APPROVAL_TICKET_REQUIRED"),
    detail: "expects APPROVAL_TICKET_REQUIRED when enterprise policy requires ticket",
    actionCodes: policyGateCodes
  }));

  const policyTicketOut = path.join(opts.outDir, "policy.gate.ticket.valid.json");
  const policyTicketRun = runCli(
    repoRoot,
    [
      ...scenarioBaseArgs(opts, policyTicketOut),
      "--enterprise-policy", enterprisePolicyPath,
      "--approval-ticket", "CHG-12345",
      "--change-reason", "e2e validation",
      "--auto-remediate-ssm",
      "--ssm-instance-profile-name", "mcp-aws-remediation-profile",
      "--user-confirmation", "yes"
    ],
    opts.timeoutMs
  );
  const policyTicketCodes = parseActionCodes(policyTicketRun.stderr);
  results.push(evaluateScenario("enterprise_policy_ticket_valid", policyTicketRun, {
    passed: !policyTicketCodes.includes("APPROVAL_TICKET_REQUIRED") && !policyTicketCodes.includes("APPROVAL_TICKET_INVALID"),
    detail: "approval ticket gate should pass when ticket format is valid",
    actionCodes: policyTicketCodes
  }));

  const governanceVerifyRun = runCli(
    repoRoot,
    [
      "governance",
      "verify",
      "--governance-log", governanceLog,
      "--strict"
    ],
    opts.timeoutMs
  );
  const governanceVerifyPayload = parseJsonStdout(governanceVerifyRun.stdout);
  results.push(evaluateScenario("governance_chain_verify_strict", governanceVerifyRun, {
    passed: Boolean(governanceVerifyPayload && governanceVerifyPayload.valid === true),
    detail: governanceVerifyPayload
      ? `valid=${governanceVerifyPayload.valid}, entries=${governanceVerifyPayload.totalEntries}`
      : "failed to parse governance verify output"
  }));

  const summary = {
    total: results.length,
    passed: results.filter((r) => r.passed).length,
    failed: results.filter((r) => !r.passed).length
  };

  const report = {
    generatedAt: new Date().toISOString(),
    profile: opts.profile,
    region: opts.region,
    outDir: opts.outDir,
    strict: opts.strict,
    summary,
    results
  };

  if (opts.jsonOut) {
    ensureDir(path.dirname(opts.jsonOut));
    fs.writeFileSync(opts.jsonOut, JSON.stringify(report, null, 2), "utf8");
  }

  process.stdout.write("AWS E2E scenario report\n");
  process.stdout.write(`GeneratedAt: ${report.generatedAt}\n`);
  process.stdout.write(`Profile: ${report.profile}\n`);
  process.stdout.write(`Region: ${report.region}\n`);
  process.stdout.write(`OutDir: ${report.outDir}\n`);
  process.stdout.write(`Strict: ${opts.strict ? "on" : "off"}\n\n`);
  for (const item of results) {
    process.stdout.write(`${item.name}: ${item.passed ? "pass" : "fail"} (exit=${item.exitCode})\n`);
    process.stdout.write(`  detail: ${item.detail}\n`);
    if (item.actionCodes && item.actionCodes.length) {
      process.stdout.write(`  actionCodes: ${item.actionCodes.join(",")}\n`);
    }
  }
  process.stdout.write(`\nSummary: total=${summary.total}, passed=${summary.passed}, failed=${summary.failed}\n`);

  process.exitCode = opts.strict && summary.failed > 0 ? 2 : 0;
}

try {
  main();
} catch (error) {
  process.stderr.write(`e2e-aws-scenarios error: ${error && error.message ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
