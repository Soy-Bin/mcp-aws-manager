# Codex Workflow Contract

- Contract file: `workflow.orflow.json`
- JSON artifacts guide: `JSON_ARTIFACTS_GUIDE.md`
- Execution contract: `execution.contract.json`
- Prompt context: `prompt.context.json`
- Test cases: `execution.test_cases.json`
- Quality report: `export.quality_report.json`
- Schema: `gesia.orflow.contract.v2`
- Workflow: `MCP_AWS` (`b60f0f18-cc45-4af9-a7c7-217284457759`)
- Steps: `19`
- Agenda seed file: `AGENDA_INITIAL.md`
- Decision log: `DECISION_LOG.md`
- Evidence index: `EVIDENCE_INDEX.json`
- Agent working context: `AGENT_WORKING_CONTEXT_KO.md`
- records[] field reference: `RECORDS_FIELD_REFERENCE_KO.md`

Rules:
1. Read `workflow.orflow.json` first.
2. Read `JSON_ARTIFACTS_GUIDE.md` for artifact semantics.
3. Read `execution.contract.json` for step-level runtime policy.
4. Execute only within `workflow.steps` scope.
5. Follow `workflow.steps[].order` exactly.
6. Out-of-scope response: This question is outside the current workflow scope. Please ask workflow-related questions only.
7. Use `AGENDA_INITIAL.md` when initializing project agenda.
8. Track decisions/evidence using `DECISION_LOG.md` and `EVIDENCE_INDEX.json`.
9. Treat text artifacts as UTF-8; on PowerShell, prefer explicit `-Encoding utf8` for reads/writes.
10. For implementation/doc changes, review `AGENT_WORKING_CONTEXT_KO.md` and use `RECORDS_FIELD_REFERENCE_KO.md` for `records[]` field interpretation.
