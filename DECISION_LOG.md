# Decision Log

- Workflow: `MCP_AWS` (`b60f0f18-cc45-4af9-a7c7-217284457759`)
- Updated At: `2026-03-07T00:00:00+00:00`

Use this log to track formal decisions during workflow execution.

| Decision ID | Step | Status | Owner | Rationale | Evidence |
|---|---:|---|---|---|---|
| D-001 | 1 | approved | orchestrator | Request parsing must classify observe/change/incident intent before any policy decision. | EV-001 |
| D-002 | 2 | approved | config_validator | Credentials, parameter completeness, and policy guardrails must pass before execution planning. | EV-002 |
| D-003 | 3 | approved | tool_surface_router | Surface/schema routing is policy-driven (`readonly/mutate/gateway`, `basic/advanced`) for deterministic agent behavior. | EV-003 |
| D-004 | 4 | approved | account_context_loader | Account/profile/region ownership context is loaded early to scope all downstream collection and action hints. | EV-004 |
| D-005 | 5 | approved | resource_inventory_collector | Multi-service inventory is the canonical observed state for all later analysis domains. | EV-005 |
| D-006 | 6 | approved | topology_mapper | Topology and relationship artifacts must be generated as independent outputs, not only UI-rendered visuals. | EV-006 |
| D-007 | 7 | approved | iac_drift_analyzer | IaC drift analysis is executed as a first-class domain step to expose desired-vs-observed divergence. | EV-007 |
| D-008 | 8 | approved | cicd_signal_collector | CI/CD execution signals are collected to correlate operational state with recent deployment activity. | EV-008 |
| D-009 | 9 | approved | backup_dr_auditor | Backup/DR readiness is audited with explicit coverage signal and remediation guidance. | EV-009 |
| D-010 | 10 | approved | security_posture_analyzer | Security posture must aggregate high/critical findings and permission gaps into structured actions. | EV-010 |
| D-011 | 11 | approved | cost_finops_analyzer | FinOps visibility is part of baseline operations output to surface cost anomalies and optimization priorities. | EV-011 |
| D-012 | 12 | approved | change_planner | Change plans include risk/impact/confidence to separate recommendation synthesis from execution. | EV-012 |
| D-013 | 13 | approved | change_executor | Mutable paths require explicit `yes/no` confirmation and default to DryRun-first execution policy. | EV-013 |
| D-014 | 14 | approved | post_change_verifier | Post-change verification and rollback readiness must run before workflow close-out. | EV-014 |
| D-015 | 15 | approved | incident_orchestrator | Incident escalation is threshold-based, supports webhook dispatch, and emits escalation artifacts. | EV-015 |
| D-016 | 16 | approved | result_aggregator | All outputs are normalized into a stable contract with ACTION_REQUIRED payloads for operator loops. | EV-016 |
| D-017 | 17 | approved | governance_recorder | Governance metadata is persisted with hash-linked JSONL entries for traceable audit history. | EV-017 |
| D-018 | 18 | approved | cli_output_formatter | Rendering is decoupled from collection/normalization, with profile/field/section projection controls. | EV-018 |
| D-019 | 19 | approved | END | Final report must include evidence pointers and run-linked integrity metadata for handoff. | EV-019 |
| D-ADAPTER-2026-03-02 | N/A | superseded | orchestrator | Initial adapter-reuse direction was replaced by internal-only runtime execution. | EV-ADAPTER-2026-03-02 |
| D-INTERNAL-ONLY-2026-03-02 | 3-5 | approved | orchestrator | Exclude external AWS MCP backend dependency and keep one internal execution path. | EV-INTERNAL-ONLY-2026-03-02 |
| D-IMPL-2026-03-02 | 1-9 | approved | orchestrator | Rewire runtime to strict workflow order with separated inventory and runtime executor stages. | EV-IMPL-2026-03-02 |
| D-MULTISVC-2026-03-02 | 4-5 | approved | orchestrator | Expand inventory scope to multi-service operations (ALB/ASG/RDS/ElastiCache/Route53) for practical server operations visibility. | EV-MULTISVC-2026-03-02 |
| D-GUI-DETAIL-2026-03-04 | 8 | approved | cli_output_formatter | Upgrade HTML output to include detailed markdown report, evidence export, topology diagram, and relation diagram for operator-facing insight depth. | EV-GUI-DETAIL-2026-03-04 |
| D-GUI-TAB-FOCUS-2026-03-04 | 8 | approved | cli_output_formatter | Switch GUI to tab layout and add focused resource detail/relationship panel so operators can inspect one server/resource context directly. Include timestamped download filenames for artifact traceability. | EV-GUI-TAB-FOCUS-2026-03-04 |
| D-DOC-AWS-2026-03-04 | 8-9 | approved | orchestrator | Produce workflow-scoped Korean analysis document covering AWS API/CLI/existing MCP landscape and current internal execution path rationale. | EV-DOC-AWS-2026-03-04 |
| D-ROADMAP-COVERAGE-2026-03-04 | 4-9 | approved | orchestrator | Define phased coverage roadmap to expand AWS capabilities while preserving MCP tool-contract stability and workflow determinism. | EV-ROADMAP-COVERAGE-2026-03-04 |
| D-DOC-POSITIONING-2026-03-05 | 8-9 | approved | orchestrator | Clarify product positioning versus AWS managed/awslabs MCP options and define concrete completion criteria for operations-focused roadmap closure. | EV-DOC-POSITIONING-2026-03-05 |
| D-DOC-DIFF-KO-2026-03-05 | 8-9 | approved | orchestrator | Add Korean version of MCP differentiation guide so Korean-speaking operators can evaluate project fit and alternatives consistently. | EV-DOC-DIFF-KO-2026-03-05 |
| D-IMPL-CONTRACT-RUNTIME-2026-03-05 | 16-19 | approved | orchestrator | Harden runtime contract with structured MCP responses, enriched ACTION_REQUIRED metadata, snapshot profile tiering, and run-linked evidence hashes for auditability. | EV-IMPL-CONTRACT-RUNTIME-2026-03-05 |
| D-IMPL-P0-COMPLETE-2026-03-05 | 3,16-19 | approved | orchestrator | Complete remaining P0 improvements: runtime introspection tool, summary/detail discovery split, single-entry surface switch, client smoke automation, and fixed JSON schema + compatibility policy documentation. | EV-IMPL-P0-COMPLETE-2026-03-05 |
| D-IMPL-OUTPUT-RENDERER-2026-03-05 | 16-19 | approved | orchestrator | Finalize output control layer with profile/field/section projection, renderer templates, and markdown/html/json/csv split while preserving raw normalized payload for automation stability. | EV-IMPL-OUTPUT-RENDERER-2026-03-05 |
| D-IMPL-OPS-HARDENING-2026-03-05 | 3,6,13,15,17-19 | approved | orchestrator | Close operational hardening gaps with policy-based routing, discover mutation confirmation gate, independent topology artifacts, incident webhook dispatch, governance log persistence, and executable AWS E2E scenario automation. | EV-IMPL-OPS-HARDENING-2026-03-05 |
| D-IMPL-INTEGRATION-NOCODE-2026-03-05 | 2,3,15,16,17,18 | approved | orchestrator | Add no-code external integration lifecycle (`integration` subcommands), policy-pack mutation gating, and runtime incident/action_required connector dispatch with normalized failure actions. | EV-IMPL-INTEGRATION-NOCODE-2026-03-05 |
| D-IMPL-EXTENDED-INVENTORY-2026-03-06 | 5,16,18,19 | approved | orchestrator | Expand inventory/resource model to VPC/ECS/S3/IAM/KMS/CloudWatch with consistent schema, summary/detail surfaces, and operator reports while preserving existing governance and confirmation contracts. | EV-IMPL-EXTENDED-INVENTORY-2026-03-06 |
| D-IMPL-SERVICE-EXT-2026-03-06 | 5,10,16,18 | approved | orchestrator | Extend inventory/security surface with ACM/Kinesis/MSK and ACM certificate-expiry analysis while preserving CLI/MCP response compatibility and projection controls. | EV-IMPL-SERVICE-EXT-2026-03-06 |
| D-IMPL-GATEWAY-TOOLMODEL-2026-03-06 | 3,16-19 | approved | tool_surface_router | MCP exposure is refactored to fixed gateway 3-tool model (`capabilities_summary`, `capabilities_detail`, `gateway_execute`), reducing tools/list token overhead while keeping full operation coverage via operationId routing. | EV-IMPL-GATEWAY-TOOLMODEL-2026-03-06 |
| D-IMPL-GATEWAY-REFINE-2026-03-06 | 3,13,16-19 | approved | tool_surface_router | Complete gateway refactor hardening: gateway-only runtime path, operation schema/detail unification, execute-time input validation, policy/meta normalization, mutation journal reversibility metadata, retry count propagation, and contract/doc/workflow synchronization. | EV-IMPL-GATEWAY-REFINE-2026-03-06 |
| D-IMPL-GATEWAY-SINGLE-TARGET-2026-03-06 | 3,16-19 | approved | tool_surface_router | Remove split wrapper MCP binaries and multi-target setup flow; keep one MCP entrypoint (`mcp-aws-manager-mcp`) and one setup/doctor registration target (`mcp-aws-manager`) while preserving gateway 3-tool exposure contract. | EV-IMPL-GATEWAY-SINGLE-TARGET-2026-03-06 |
| D-IMPL-AUTH-SSH-2026-03-06 | 2,4,5,13,16 | approved | config_validator | Promote OIDC/WebIdentity to first-class auth path in discovery/mutation/AI-read flows and add runtime SSH Bastion/ProxyJump routing to manual snapshot mode, so non-profile environments and private-network jump-host operations are supported in one gateway flow. | EV-IMPL-AUTH-SSH-2026-03-06 |
| D-IMPL-APPLICATION-LAYER-2026-03-07 | 14,16,18 | approved | post_change_verifier | Extend application analysis to include managed-service health (RDS/ElastiCache/EKS/DynamoDB/Kinesis/MSK/Redshift/OpenSearch/CloudFront), API exposure posture, Lambda state health, and incident/report coupling while preserving gateway contract compatibility. | EV-IMPL-APPLICATION-LAYER-2026-03-07 |

## Decision Quality Checklist

- Decision is tied to a concrete step or milestone.
- Rationale is explicit and testable.
- Supporting evidence artifact is linked.
- Final state is updated (`approved` / `rejected`).
