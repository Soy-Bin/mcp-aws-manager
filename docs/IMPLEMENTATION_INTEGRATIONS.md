# Implementation Integrations

This document describes the current runtime integration architecture of `mcp-aws-manager`.

Updated: 2026-03-07

## 1) MCP Runtime Entry

- Single MCP entry binary: `mcp-aws-manager-mcp`
- Single server model: `--surface all|readonly|mutate` (default: `all`)
- `tools/list` exposure is fixed to 3 gateway tools:
- `capabilities_summary`
- `capabilities_detail`
- `gateway_execute`

Gateway flow:

1. Agent reads `capabilities_summary`
2. Agent reads `capabilities_detail` for selected `operationId`
3. Agent executes `gateway_execute` with `{ operationId, args }`

## 2) Gateway Routing and Contract

- Operation dispatch is centralized by `operationId` catalog in MCP runtime.
- `capabilities_detail` exposes operation metadata including input schema details.
- `gateway_execute` validates args before execution.
- Responses are normalized to the tool response contract:
- `ok`, `summary`, `records`, `requiredActions`, `guidance`, `meta`
- canonical schema: `schemas/mcp-tool-response.schema.json`

CLI bridge:

- Gateway inputs are translated to CLI args for discover/runtime paths.
- Mutations and system/governance operations are routed to internal handlers.

## 3) Internal AWS Execution Stack

Core execution path:

- Internal only: AWS SDK + controlled AWS CLI + optional outbound HTTP connector dispatch
- No external AWS-management MCP backend dependency

Auth/runtime access:

- Profile auth (SSO/Access Key)
- WebIdentity/OIDC auth (`--auth-mode web-identity`)
- Organizations AssumeRole fan-out (`orgRoleName`, account filter/limits)
- Runtime snapshot paths:
- SSM
- Manual server list + PEM SSH
- ProxyJump/Bastion SSH routing (`--ssh-proxy-jump`, `--ssh-bastion-*`)

## 4) AWS Service Integration Scope

Integrated inventory/control domains currently include:

- Compute: EC2, Lambda, ASG, ECS, EKS
- Network/edge: ALB/NLB + TargetGroup, VPC/Subnet/SecurityGroup, Route53, API Gateway REST/v2, CloudFront
- Data/storage: RDS, ElastiCache, DynamoDB, Redshift, OpenSearch, S3, EBS, EFS
- Security/governance signals: IAM, KMS, ACM, WAF, Shield, SecurityHub, GuardDuty, Inspector2, Config, CloudTrail
- Observability/ops: SSM, CloudWatch, CloudWatch Logs, X-Ray, Step Functions
- Messaging/stream: SNS, SQS, EventBridge, Kinesis, MSK
- FinOps/org: Budgets, Cost Anomaly, Organizations, ControlTower
- AI/ML (read-only): Bedrock provisioned throughput endpoints + CloudWatch signals, SageMaker endpoint status listing
- Analysis domains: IaC drift, CI/CD signals, Backup/DR, Security posture, FinOps, Application layer, Incident evaluation

## 5) Application Analysis Layer (Current)

Application-layer analysis is part of discover output (`domainInsights.application`) and includes:

- EC2 runtime health (disk/memory/systemd failure, open ports, inferred role)
- ECS desired/running degradation
- Lambda state health and runtime distribution
- Managed-service health classification:
- RDS, ElastiCache, EKS, DynamoDB, Kinesis, MSK, Redshift, OpenSearch, CloudFront
- API exposure posture:
- API Gateway public/private distribution
- public entry point summary (public EC2, internet-facing ALB, API Gateway, CloudFront)

## 6) Mutation and Governance Integration

- Mutable operations require explicit `userConfirmation: "yes"` (policy-controlled).
- Policy gates:
- enterprise policy (`enterprisePolicyPath`)
- policy pack (`balanced`, `strict_change`, `readonly_only`)
- optional ticket/reason metadata (`approvalTicket`, `changeReason`)
- Governance persistence:
- governance JSONL log chain
- chain verification (`governance verify`)
- mutation journal + rollback metadata (where applicable)

## 7) External No-Code Connectors

Connector families:

- ITSM: `servicenow`, `jira`, `zendesk`
- On-call: `pagerduty`, `opsgenie`
- Chat/Webhook: `teams`, `webhook`

Behavior:

- Connector state is managed via `integration` subcommands.
- Incident and action-required events can be dispatched to enabled connectors.
- Dispatch failures are normalized into `requiredActions` (`INTEGRATION_*`).

## 8) Output and Artifact Integration

Supported output formats:

- `json`, `csv`, `markdown`, `html`

Output controls:

- profiles: `operator`, `audit`, `exec`, `finops`, `incident`, `compact`, `auditable`
- section projection: includes `application`
- field projection: include/exclude field filters

Artifacts:

- HTML report
- topology JSON
- relationships JSON
- governance log JSONL
- optional incident payload artifact

## 9) Client Setup Automation

Setup/doctor automation supports:

- `codex`, `claude`, `cursor`, `windsurf`, `antigravity`
- default mode auto-detects installed client CLIs and targets only detected clients

Bootstrap/setup target:

- register one MCP server entry (`mcp-aws-manager`)
- runtime command is auto-resolved per host for reliability
- Windows priority: absolute `mcp-aws-manager-mcp.cmd`
- macOS/Linux priority: absolute resolved `mcp-aws-manager-mcp` path
- fallback: `node <installed-package>/bin/mcp-aws-manager-mcp.js`

## 10) Related Docs

- `../README.md`
- `../README_KO.md`
- `MCP_DIFFERENTIATION.md`
- `MCP_DIFFERENTIATION_KO.md`
- `RESPONSE_COMPATIBILITY_POLICY.md`
