#!/usr/bin/env node
"use strict";

const { startMcpServer } = require("./lib/mcp-server-core.js");

const SURFACES = new Set(["all", "readonly", "mutate"]);

function usageText() {
  return [
    "mcp-aws-manager-mcp",
    "",
    "Single-entry MCP server with optional surface switch.",
    "",
    "Usage:",
    "  mcp-aws-manager-mcp",
    "  mcp-aws-manager-mcp --surface all|readonly|mutate",
    "  mcp-aws-manager-mcp --surface readonly --server-name my-readonly-server",
    "",
    "Options:",
    "  --surface <all|readonly|mutate>       (default: all)",
    "  --tool-model is removed (gateway-only)",
    "  --server-name <name>                  (optional)",
    "  --require-user-confirmation / --no-require-user-confirmation",
    "  -h, --help",
    ""
  ].join("\n");
}

function defaultServerName(surface) {
  if (surface === "all" || surface === "readonly" || surface === "mutate") return "mcp-aws-manager";
  return "mcp-aws-manager";
}

function parseArgs(argv) {
  const args = Array.from(argv || []);
  const options = {
    surface: "all",
    serverName: null,
    requireUserConfirmation: null,
    help: false
  };

  for (let i = 0; i < args.length; i += 1) {
    const arg = String(args[i] || "");
    if (arg === "-h" || arg === "--help") {
      options.help = true;
      continue;
    }
    if (arg === "--require-user-confirmation") {
      options.requireUserConfirmation = true;
      continue;
    }
    if (arg === "--no-require-user-confirmation") {
      options.requireUserConfirmation = false;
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

    if (key === "surface") {
      const value = String(next).trim().toLowerCase();
      if (!SURFACES.has(value)) {
        throw new Error("--surface must be one of: all, readonly, mutate");
      }
      options.surface = value;
      i += 1;
      continue;
    }

    if (key === "tool-model") {
      const value = String(next).trim().toLowerCase();
      if (value !== "gateway") {
        throw new Error("--tool-model is no longer configurable; gateway-only mode is enforced");
      }
      i += 1;
      continue;
    }

    if (key === "server-name") {
      const value = String(next).trim();
      if (!value) throw new Error("--server-name cannot be empty");
      options.serverName = value;
      i += 1;
      continue;
    }

    throw new Error(`Unknown option: --${key}`);
  }

  return options;
}

function resolveRuntimeOptions(parsed) {
  const surface = parsed.surface || "all";
  const base = {
    binaryName: "mcp-aws-manager-mcp",
    serverName: parsed.serverName || defaultServerName(surface),
    surface,
    exposeBasicDiscover: surface !== "mutate",
    exposeAdvancedDiscover: surface !== "mutate",
    requireUserConfirmation: surface !== "readonly"
  };

  if (parsed.requireUserConfirmation != null) {
    base.requireUserConfirmation = parsed.requireUserConfirmation;
  }
  return base;
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  if (parsed.help) {
    process.stdout.write(usageText());
    return;
  }
  const runtime = resolveRuntimeOptions(parsed);
  await startMcpServer(runtime);
}

main().catch((error) => {
  const message = error && error.stack ? error.stack : String(error);
  process.stderr.write(`mcp-aws-manager-mcp startup error: ${message}\n`);
  process.exitCode = 1;
});
