#!/usr/bin/env node
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const { execSync } = require("node:child_process");

const decoder = new TextDecoder("utf-8", { fatal: true });

const includeExtensions = new Set([
  ".md",
  ".txt",
  ".json",
  ".jsonl",
  ".yml",
  ".yaml",
  ".js",
  ".cjs",
  ".mjs",
  ".ts",
  ".tsx",
  ".ps1",
  ".cmd",
  ".bat"
]);

const includeExactNames = new Set([
  ".editorconfig",
  ".gitattributes",
  ".gitignore"
]);

function listTrackedFiles() {
  const out = execSync("git ls-files --cached --others --exclude-standard", { encoding: "utf8" });
  return out.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
}

function shouldCheck(filePath) {
  const base = path.basename(filePath).toLowerCase();
  if (includeExactNames.has(base)) return true;
  const ext = path.extname(filePath).toLowerCase();
  return includeExtensions.has(ext);
}

function main() {
  const files = listTrackedFiles().filter(shouldCheck);
  const failures = [];

  for (const file of files) {
    try {
      const buf = fs.readFileSync(file);
      decoder.decode(buf);
    } catch (err) {
      failures.push({
        file,
        error: err && err.message ? err.message : String(err)
      });
    }
  }

  if (!failures.length) {
    process.stdout.write(`UTF-8 check passed (${files.length} files)\n`);
    return;
  }

  process.stderr.write("UTF-8 check failed for:\n");
  for (const item of failures) {
    process.stderr.write(`- ${item.file}: ${item.error}\n`);
  }
  process.exitCode = 1;
}

main();
