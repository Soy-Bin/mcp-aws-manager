# MCP Response Compatibility Policy

This document defines the compatibility contract for MCP tool responses in `mcp-aws-manager`.

## Canonical Contract

- Schema file: `schemas/mcp-tool-response.schema.json`
- Runtime fields:
  - `meta.schemaVersion`
  - `meta.compatibility`
  - `meta.responseType`
- Delivery channels:
  - `structuredContent` (primary machine-readable contract)
  - `content[].text` (JSON mirror for fallback clients)

## Versioning Rules

1. `schemaVersion` changes only when contract semantics change.
2. Additive fields are backward-compatible and do not require clients to break.
3. Removing fields, changing field types, or changing required fields is breaking.
4. Breaking changes require:
   - new `schemaVersion`
   - explicit migration notes in release docs
   - at least one release cycle of compatibility notice

## Compatibility String

- Current: `text+structuredContent`
- Meaning: tools return both text JSON mirror and `structuredContent`.
- Policy:
  - If one channel is removed or changed, `compatibility` value must change.
  - Client adapters should prefer `structuredContent` first.

## Required Action Metadata Policy

`requiredActions[]` may include:

- `code`
- `message`
- `hint`
- `severity` (`low`/`medium`/`high`/`critical`)
- `owner`
- `autoFixable`

Adding new `code` values is non-breaking. Existing code semantics should remain stable.

## Client Guidance

- Parse `structuredContent` first.
- Fall back to parsing `content[].text` JSON only when needed.
- Treat unknown fields as extensible.
- Gate automation decisions on `ok`, `requiredActions`, and `meta.schemaVersion`.
