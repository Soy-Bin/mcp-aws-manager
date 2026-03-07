# JSON Artifacts Guide

This file is the quick reference for workflow JSON artifacts used by `MCP_AWS`.

## Read Order

1. `workflow.orflow.json`
2. `execution.contract.json`
3. `prompt.context.json`
4. `execution.test_cases.json`
5. `export.quality_report.json`
6. `EVIDENCE_INDEX.json`
7. `manifest.json`

## Semantics

- `workflow.orflow.json`: canonical workflow/ontology contract (`workflow.steps`, `workflow.agents`, `execution.constraints`)
- `execution.contract.json`: runtime policy per step (`inputs`, `outputs`, retries, timeout, failure policy)
- `prompt.context.json`: structured prompt intent and constraints used for orchestration
- `execution.test_cases.json`: acceptance scenarios for contract-level behavior
- `export.quality_report.json`: export quality score and issue list
- `EVIDENCE_INDEX.json`: evidence mapping and expected traceability anchors
- `manifest.json`: integrity metadata (hash and file size) for exported artifacts
