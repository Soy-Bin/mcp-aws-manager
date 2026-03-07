#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const SUPPORTED_CLIENTS = ["codex", "claude", "cursor", "windsurf", "antigravity"];

function parseCsv(raw) {
  if (!raw) return [];
  return String(raw)
    .split(",")
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

function parseArgs(argv) {
  const args = Array.from(argv || []);
  const options = {
    clients: SUPPORTED_CLIENTS.slice(),
    strict: false,
    jsonOut: null,
    timeoutMs: 15000
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "--strict") {
      options.strict = true;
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

    if (key === "clients") {
      const requested = parseCsv(next);
      if (!requested.length) throw new Error("--clients cannot be empty");
      for (const client of requested) {
        if (!SUPPORTED_CLIENTS.includes(client)) {
          throw new Error(`Unsupported client '${client}'. Supported: ${SUPPORTED_CLIENTS.join(", ")}`);
        }
      }
      options.clients = requested;
      i += 1;
      continue;
    }

    if (key === "json-out") {
      options.jsonOut = path.resolve(String(next));
      i += 1;
      continue;
    }

    if (key === "timeout-ms") {
      const num = Number(next);
      if (!Number.isFinite(num) || num < 1000) throw new Error("--timeout-ms must be >= 1000");
      options.timeoutMs = Math.round(num);
      i += 1;
      continue;
    }

    throw new Error(`Unknown option: --${key}`);
  }

  return options;
}

function runDoctorForClient(repoRoot, client, timeoutMs) {
  const cliPath = path.join(repoRoot, "bin", "mcp-aws-manager.js");
  const run = spawnSync(process.execPath, [cliPath, "doctor", "--clients", client], {
    cwd: repoRoot,
    encoding: "utf8",
    windowsHide: true,
    timeout: timeoutMs
  });

  const stdout = String(run.stdout || "");
  const stderr = String(run.stderr || "");
  const output = [stdout, stderr].join("\n");
  let status = "issue";

  if (/not installed or not available in PATH/i.test(output)) {
    status = "client_not_installed";
  } else if (/missing registration/i.test(output)) {
    status = "missing_registration";
  } else if (/mcp-command:\s*fail/i.test(output)) {
    status = "mcp_command_missing";
  } else if (/Doctor result:\s*healthy/i.test(output) || run.status === 0) {
    status = "healthy";
  }

  return {
    client,
    status,
    exitCode: typeof run.status === "number" ? run.status : null,
    timedOut: Boolean(run.error && run.error.code === "ETIMEDOUT"),
    commandFound: !/not installed or not available in PATH/i.test(output),
    registered: /registered \(/i.test(output),
    output: output.trim()
  };
}

function summarize(results) {
  const summary = {
    total: results.length,
    healthy: 0,
    missingRegistration: 0,
    clientNotInstalled: 0,
    mcpCommandMissing: 0,
    issue: 0
  };

  for (const row of results) {
    if (row.status === "healthy") summary.healthy += 1;
    else if (row.status === "missing_registration") summary.missingRegistration += 1;
    else if (row.status === "client_not_installed") summary.clientNotInstalled += 1;
    else if (row.status === "mcp_command_missing") summary.mcpCommandMissing += 1;
    else summary.issue += 1;
  }
  return summary;
}

function printReport(report) {
  process.stdout.write("Client smoke test report\n");
  process.stdout.write(`GeneratedAt: ${report.generatedAt}\n`);
  process.stdout.write(`Strict: ${report.strict ? "on" : "off"}\n`);
  process.stdout.write(`Clients: ${report.clients.join(",")}\n`);
  process.stdout.write("\n");
  for (const row of report.results) {
    process.stdout.write(`${row.client}: ${row.status}\n`);
    if (row.status !== "healthy" && row.output) {
      const firstLine = row.output.split(/\r?\n/).find((line) => line.trim()) || "";
      process.stdout.write(`  note: ${firstLine}\n`);
    }
  }
  process.stdout.write("\n");
  process.stdout.write(
    `Summary: total=${report.summary.total}, healthy=${report.summary.healthy}, missing_registration=${report.summary.missingRegistration}, client_not_installed=${report.summary.clientNotInstalled}, mcp_command_missing=${report.summary.mcpCommandMissing}, issue=${report.summary.issue}\n`
  );
}

function main() {
  const repoRoot = path.resolve(__dirname, "..");
  const options = parseArgs(process.argv.slice(2));
  const results = options.clients.map((client) => runDoctorForClient(repoRoot, client, options.timeoutMs));
  const report = {
    generatedAt: new Date().toISOString(),
    strict: options.strict,
    clients: options.clients,
    results,
    summary: summarize(results)
  };

  if (options.jsonOut) {
    fs.mkdirSync(path.dirname(options.jsonOut), { recursive: true });
    fs.writeFileSync(options.jsonOut, JSON.stringify(report, null, 2), "utf8");
  }

  printReport(report);

  const hasFailure = results.some((row) => row.status !== "healthy");
  process.exitCode = options.strict && hasFailure ? 2 : 0;
}

try {
  main();
} catch (error) {
  process.stderr.write(`smoke-clients error: ${error && error.message ? error.message : String(error)}\n`);
  process.exitCode = 1;
}
