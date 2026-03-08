# MCP Differentiation

This document explains what `mcp-aws-manager` solves and how it differs from other AWS-oriented MCP options.

## Positioning
`mcp-aws-manager` is not a generic AWS API caller. It is an operations workflow MCP.

- It provides one flow for inventory collection, runtime checks, guided actions, and operator-facing artifacts.
- In agent-assisted usage, it explicitly supports retry/approval loops through `ACTION_REQUIRED`.

## AWS Service Coverage Overview

The `service category list` below is a representative summary of the broader AWS service landscape.

### Service Category List

- Compute: `EC2`, `Lambda`, `ECS`, `EKS`, `Elastic Beanstalk`
- Storage: `S3`, `EBS`, `EFS`, `Glacier`
- Networking: `VPC`, `Route 53`, `CloudFront`, `ELB`
- Database: `RDS`, `DynamoDB`, `ElastiCache`, `Redshift`
- Security and Identity: `IAM`, `KMS`, `ACM`, `Secrets Manager`, `WAF`, `Shield`
- Developer Tools: `CodeCommit`, `CodeBuild`, `CodeDeploy`, `CodePipeline`, `CloudFormation`, `CDK`
- Monitoring and Operations: `CloudWatch`, `CloudTrail`, `Systems Manager (SSM)`, `Config`
- Messaging and Integration: `SQS`, `SNS`, `EventBridge`, `Step Functions`, `Kinesis`, `MSK`
- AI and ML: `SageMaker`, `Bedrock`, `Rekognition`, `Textract`, `Comprehend`
- Cost Management: `Cost Explorer`, `Budgets`, `Pricing API`

`mcp-aws-manager` does not fully integrate all ten categories. It integrates only the subset directly required for its operations workflow. The actual integrated scope is shown below.

### Service Integration Coverage

| Category | Current status | Currently integrated | Out of current scope / not integrated (examples) |
|---|---|---|---|
| Compute | Broadly integrated | `EC2`, `Lambda`, `ASG`, `ECS` (cluster/service inventory), `EKS` | `Elastic Beanstalk` |
| Storage | Broadly integrated | `S3` (bucket inventory), `EBS`, `EFS`, `AWS Backup` (protection/recovery posture analysis) | `Glacier` direct lifecycle/remediation automation |
| Networking | Broadly integrated | `VPC`, `Subnet`, `Security Group`, `ELB(ALB/NLB)`, `Route 53`, `CloudFront`, `API Gateway` (REST/v2) | Transit Gateway and niche network products |
| Database | Broadly integrated | `RDS`, `ElastiCache`, `DynamoDB`, `Redshift`, `OpenSearch` | Deep engine-specific tuning/remediation workflows |
| Security and Identity | Broadly integrated | `IAM` (role inventory), `KMS` (key inventory), `ACM` (certificate inventory/expiry signal), `Secrets Manager`, `WAF`, `Shield`, `SecurityHub`, `GuardDuty`, `Inspector2`, EC2 instance-profile actions | Advanced IAM policy authoring/remediation |
| Developer Tools | Partially integrated | `CloudFormation` (IaC drift), `CodePipeline` + `CodeBuild` + `CodeDeploy` (CI/CD signals) | `CodeCommit`, `CDK` |
| Monitoring and Operations | Broadly integrated | `SSM` (managed state/runtime snapshot/actions), `CloudWatch` (alarm inventory), `CloudWatch Logs`, `CloudTrail` (trail inventory), `Config` (recorder inventory), `X-Ray` (group inventory), `ControlTower`, `Organizations` | Deep trace analytics and org-level policy automation |
| Messaging and Integration | Broadly integrated | `SQS`, `SNS`, `EventBridge`, `Step Functions`, `Kinesis` (stream inventory), `MSK` (cluster inventory) + webhook/no-code connectors (incident/action_required delivery) | Complex workflow authoring/execution automation |
| AI and ML | Partially integrated (read-only) | `Bedrock` (provisioned throughput endpoint listing + CloudWatch error/latency signals), `SageMaker` (endpoint status listing) | `Rekognition`, `Textract`, `Comprehend`, AI/ML mutation workflows |
| Cost Management | Partially integrated | `Cost Explorer` (cost + anomaly), `Budgets` | `Pricing API`, deeper CUR analysis |

## Service Response Depth Matrix

Only EC2 reaches `L4` (in-host runtime). Other services are currently `L2~L3`. `L4` requires SSM Agent installation and Online status.

| Service (resource type) | Max depth | Representative returned fields (examples) | Notes |
|---|---|---|---|
| EC2 | L4 | `instanceId`, `privateIp`, `iamInstanceProfileArn`, `ssmManaged`, `runtimeSnapshotOutput` | With SSM, collection can reach in-host runtime |
| Lambda | L3 | `lambdaRuntime`, `lambdaMemoryMb`, `lambdaTimeoutSec`, `lambdaState`, `lambdaVpcConfigured` | Function config + state/error signals |
| ALB / Target Group | L3 | `albType`, `albDnsName`, `targetGroupType`, `targetGroupPort`, `targetGroupLoadBalancers` | Includes listener/target-group linkage |
| ASG | L3 | `asgDesiredCapacity`, `asgMinSize`, `asgMaxSize`, `asgInstanceCount`, `asgLaunchTemplate` | Focused on scaling capacity/count |
| RDS / ElastiCache | L3 | `rdsEngine`, `rdsEngineVersion`, `rdsStatus`, `rdsStorageGb`, `elasticacheNumNodes` | Includes engine/version/status/capacity |
| VPC / Network | L2~L3 | `vpcCidr`, `subnetAvailableIps`, `securityGroupIngressCount`, `securityGroupEgressCount`, `route53RecordSetCount` | Includes SG ingress/egress rule counts |
| ECS / EKS | L3 | `ecsServiceDesiredCount`, `ecsServiceRunningCount`, `eksVersion`, `eksStatus`, `eksEndpoint` | Task/service counts and cluster status |
| S3 / EBS / EFS / ECR | L2~L3 | `s3CreationDate`, `ebsIops`, `ebsEncrypted`, `efsLifeCycleState`, `ecrScanOnPush` | Encryption/IOPS/image-scan status |
| IAM / KMS / Secrets | L2~L3 | `iamRoleLastUsedAt`, `kmsKeyState`, `secretRotationEnabled`, `secretLastRotatedDate` | Unused-role and key/secret rotation posture |
| Messaging / Events | L2~L3 | `sqsVisibilityTimeoutSec`, `kinesisOpenShardCount`, `mskBrokerNodeCount`, `sfnType` | Queue/stream/cluster capacity fields |
| CloudWatch / CloudTrail / Config | L2~L3 | `cloudwatchAlarmState`, `cloudtrailMultiRegion`, `configRecorderStatus` | Alarm state, multi-region setting, recorder status |
| API Gateway / CloudFront / WAF | L2~L3 | `apiGatewayRestApiEndpointType`, `cloudfrontStatus`, `wafWebAclCapacity`, `shieldProtectionArn` | Protocol/deployment/WAF capacity signals |
| Organizations / ControlTower | L2~L3 | `organizationsAccountStatus`, `controlTowerLandingZoneStatus`, `controlTowerLandingZoneVersion` | Account status and landing zone version |
| Redshift / OpenSearch | L3 | `redshiftClusterStatus`, `redshiftNumberOfNodes`, `opensearchEngineVersion`, `opensearchInstanceType` | Cluster status/node/version visibility |
| Bedrock / SageMaker | L3 | `endpoints[].status`, `metrics.errorRatePct`, `metrics.invocationLatencyMs` | AI/ML read output uses a separate payload (not shared `records[]`) |

## Compared Targets

- AWS Managed MCP Server (AWS-hosted)
- `awslabs/aws-api-mcp-server` (local API/CLI style)
- `mcp-aws-manager` (this project)

### Side-by-Side Comparison

| Area | AWS Managed MCP | awslabs `aws-api-mcp-server` | `mcp-aws-manager`(this project) |
|---|---|---|---|
| Primary intent | Broad AWS capability gateway | Generic API command execution | Inventory/runtime/action-centered operations workflow |
| Tool style | Small set of umbrella tools | Small set of umbrella tools | Fixed 3-tool gateway (`capabilities_summary`, `capabilities_detail`, `gateway_execute`) + `operationId` routing |
| Runtime path | AWS remote backend | Local server + generic execution | Local internal execution (AWS SDK + controlled CLI) |
| Surface control | Single server endpoint | Single server endpoint | single-entry server (`--surface all|readonly|mutate`, default: `all`) |
| Mutation safeguards | Depends on server policy | Env/policy dependent | Built-in `userConfirmation` gate on mutable paths |
| Response contract | Tool-specific | Tool-specific | Normalized operations response + summary + `ACTION_REQUIRED` |
| Runtime visibility | API-centric | API-centric | SSM-first visibility + optional snapshots |
| External integration/escalation | Client dependent | Client dependent | No-code integration catalog + policy packs |
| Operator UX | MCP-client dependent | MCP-client dependent | CLI + HTML report + evidence artifacts |
| Onboarding | Managed onboarding | Local install/config | Built-in `bootstrap/setup/doctor` |

## Capability Rationale and Effects

| Capability | Why it is provided | Operational effect |
|---|---|---|
| Normalized response contract (`structuredContent` + text) | Reduce client-specific output handling variance | Agents parse `ok/error/summary/requiredActions/meta` reliably |
| `ACTION_REQUIRED` metadata (`severity`, `owner`, `autoFixable`) | Plain error strings are insufficient for ops triage/handoff | Faster response through clear priority/owner/auto-fix signals |
| Enterprise policy gates (`enterprisePolicyPath`, `approvalTicket`, `changeReason`) | Mutable paths require pre-checks in enterprise environments | Violations are blocked before execution with actionable `ACTION_REQUIRED` |
| `get_server_runtime` introspection | Avoid guessing server surface/policy | Consistent readonly/mutate branching and next-step selection |
| Discovery split (`summary` -> `detail`) | Prevent overloading context during planning | Lower token use; fetch detail only when needed |
| Cross-domain operational coverage (EC2/Lambda/ALB/ASG/RDS/ElastiCache/Route53/VPC/ECS/S3/IAM/KMS/ACM/CloudWatch/CloudTrail/CloudWatch Logs/Config/Secrets/ECR/DynamoDB/SNS/EventBridge/SQS/Kinesis/MSK/Budgets/CostAnomaly/EBS/EFS/EKS/API Gateway/CloudFront/WAF/Shield/Step Functions/X-Ray/Inspector2/Redshift/OpenSearch/Organizations/ControlTower + IaC/CI-CD/Backup/Security/FinOps + org fan-out/sharding controls) | Operations decisions need network/data/security/cost context, not only compute | One run provides core multi-domain signals without manual stitching, with scalable partitioned execution |
| Output profile + section/field projection | Different users need different views from the same source data | Generate operator/audit/exec/finops/incident views without re-collection |
| Renderer split + `rawNormalized` enclosure | Let collection and presentation evolve independently | HTML/Markdown/CSV/JSON customization + stable automation reprocessing |
| Snapshot quality tiers (`quick/standard/deep`) | Control visibility depth vs execution cost by situation | Fast response in incidents, deeper inspection for audit/analysis |
| Run-linked evidence (`runId`, hashes, governance log) | Traceability is required for audit/postmortem | Cross-verify report/evidence/log on a single run basis |
| Surface split + confirmation gate | Enforce mutation control in code policy, not prompt convention | Prevent accidental change; approval-based safer operation |
| Mutate extension (ECS/ASG/RDS/EKS) | Enterprise change workflows need more than EC2 lifecycle actions | Enables controlled scaling/restart operations across compute/container/database planes |
| Rollback tool (`ec2_rollback_last_change`) + mutation journal | Production operations require reversible changes and history tracking | Fast rollback of latest reversible EC2 change + auditable lineage |
| Organizations fan-out + shard controls (`orgRoleName`, `profileShard`, `regionShard`) | Large environments require multi-account reach with predictable runtime bounds | Enables parallelized, account-aware scans without changing core response contract |
| Governance chain verification (`verify_governance_chain`, `governance verify`) | Log existence alone is not enough for audit trust | Continuous hash-chain integrity checks, including strict CI checks |
| No-code integration connectors + policy packs | Run external integrations without per-org custom coding | Standardized integration lifecycle via `list/show/configure/doctor/policy` |
| Built-in operator artifacts (report/evidence) | MCP UI alone is often insufficient for operational handoff | Immediate reusable artifacts for ops and audit teams |

## Full Response Field Inventory (Fixed Contract + Full `records[]`)

This section enumerates all fixed contract fields and normalized `records[]` fields that can appear in `mcp-aws-manager` responses.

### 1) Top-level Tool Response Fields

| Field path | Type | Description |
|---|---|---|
| `ok` | `boolean` | Execution success/failure flag |
| `error` | `string \| null` | Error message (optional) |
| `summary` | `object \| null` | Summary payload (optional) |
| `records` | `array \| null` | Normalized record list (optional) |
| `requiredActions` | `array \| null` | User follow-up action list (optional) |
| `guidance` | `object \| null` | Retry/guidance object (optional) |
| `meta` | `object` | Response metadata (required) |
| `meta.schemaVersion` | `string` | Response schema version |
| `meta.compatibility` | `string` | Channel compatibility identifier |
| `meta.responseType` | `string` | Response type identifier |
| `requiredActions[].code` | `string` | Action code |
| `requiredActions[].message` | `string` | Action message |
| `requiredActions[].hint` | `string \| null` | Action hint |
| `requiredActions[].severity` | `low\|medium\|high\|critical\|null` | Severity |
| `requiredActions[].owner` | `string \| null` | Owner |
| `requiredActions[].autoFixable` | `boolean \| null` | Whether automatic fix is possible |

### 2) Complete `records[]` Normalized Fields

Total field count: 292

<details>
<summary>Expand full field table</summary>

| Field name | Domain |
|---|---|
| `resourceType` | Common |
| `service` | Common |
| `resourceId` | Common |
| `profile` | Common |
| `accountId` | Common |
| `region` | Common |
| `instanceId` | Common |
| `name` | Common |
| `state` | Common |
| `privateIp` | EC2/SSM Runtime |
| `publicIp` | EC2/SSM Runtime |
| `publicDns` | EC2/SSM Runtime |
| `platform` | Common |
| `iamInstanceProfileArn` | EC2/SSM Runtime |
| `ssmManaged` | EC2/SSM Runtime |
| `ssmOnline` | EC2/SSM Runtime |
| `ssmPingStatus` | EC2/SSM Runtime |
| `ssmLastPingDateTime` | EC2/SSM Runtime |
| `ssmAgentVersion` | EC2/SSM Runtime |
| `ssmPlatformName` | EC2/SSM Runtime |
| `ssmPlatformVersion` | EC2/SSM Runtime |
| `remediationStatus` | EC2/SSM Runtime |
| `manualInput` | Common |
| `connectionMode` | Common |
| `sshHost` | EC2/SSM Runtime |
| `sshUser` | EC2/SSM Runtime |
| `sshPort` | EC2/SSM Runtime |
| `sshPemPath` | EC2/SSM Runtime |
| `sshPemKeyName` | EC2/SSM Runtime |
| `lambdaFunctionName` | Lambda |
| `lambdaFunctionArn` | Lambda |
| `lambdaRuntime` | Lambda |
| `lambdaHandler` | Lambda |
| `lambdaRole` | Lambda |
| `lambdaLastModified` | Lambda |
| `lambdaState` | Lambda |
| `lambdaPackageType` | Lambda |
| `lambdaTimeoutSec` | Lambda |
| `lambdaMemoryMb` | Lambda |
| `lambdaVpcConfigured` | Lambda |
| `albArn` | ALB/TargetGroup |
| `albType` | ALB/TargetGroup |
| `albScheme` | ALB/TargetGroup |
| `albDnsName` | ALB/TargetGroup |
| `albVpcId` | ALB/TargetGroup |
| `albListenerPorts` | ALB/TargetGroup |
| `targetGroupArn` | ALB/TargetGroup |
| `targetGroupType` | ALB/TargetGroup |
| `targetGroupPort` | ALB/TargetGroup |
| `targetGroupProtocol` | ALB/TargetGroup |
| `targetGroupVpcId` | ALB/TargetGroup |
| `targetGroupLoadBalancers` | ALB/TargetGroup |
| `asgName` | ASG |
| `asgDesiredCapacity` | ASG |
| `asgMinSize` | ASG |
| `asgMaxSize` | ASG |
| `asgInstanceCount` | ASG |
| `asgLaunchTemplate` | ASG |
| `rdsIdentifier` | RDS |
| `rdsEngine` | RDS |
| `rdsEngineVersion` | RDS |
| `rdsStatus` | RDS |
| `rdsMultiAz` | RDS |
| `rdsEndpoint` | RDS |
| `rdsStorageGb` | RDS |
| `elasticacheClusterId` | ElastiCache |
| `elasticacheEngine` | ElastiCache |
| `elasticacheEngineVersion` | ElastiCache |
| `elasticacheNodeType` | ElastiCache |
| `elasticacheStatus` | ElastiCache |
| `elasticacheNumNodes` | ElastiCache |
| `route53ZoneId` | Route53 |
| `route53ZoneName` | Route53 |
| `route53PrivateZone` | Route53 |
| `route53RecordSetCount` | Route53 |
| `route53CallerReference` | Route53 |
| `vpcId` | VPC/Network |
| `vpcCidr` | VPC/Network |
| `vpcState` | VPC/Network |
| `vpcIsDefault` | VPC/Network |
| `subnetId` | VPC/Network |
| `subnetCidr` | VPC/Network |
| `subnetVpcId` | VPC/Network |
| `subnetAz` | VPC/Network |
| `subnetAvailableIps` | VPC/Network |
| `securityGroupId` | VPC/Network |
| `securityGroupVpcId` | VPC/Network |
| `securityGroupIngressCount` | VPC/Network |
| `securityGroupEgressCount` | VPC/Network |
| `ecsClusterArn` | ECS |
| `ecsClusterName` | ECS |
| `ecsClusterStatus` | ECS |
| `ecsClusterRunningTasks` | ECS |
| `ecsClusterPendingTasks` | ECS |
| `ecsClusterActiveServices` | ECS |
| `ecsServiceArn` | ECS |
| `ecsServiceName` | ECS |
| `ecsServiceClusterArn` | ECS |
| `ecsServiceDesiredCount` | ECS |
| `ecsServiceRunningCount` | ECS |
| `ecsServicePendingCount` | ECS |
| `ecsServiceLaunchType` | ECS |
| `s3BucketName` | S3 |
| `s3BucketRegion` | S3 |
| `s3CreationDate` | S3 |
| `iamRoleName` | IAM |
| `iamRoleArn` | IAM |
| `iamRolePath` | IAM |
| `iamRoleCreatedAt` | IAM |
| `iamRoleLastUsedAt` | IAM |
| `kmsKeyId` | KMS |
| `kmsKeyArn` | KMS |
| `kmsKeyState` | KMS |
| `kmsKeyManager` | KMS |
| `kmsKeySpec` | KMS |
| `cloudwatchAlarmName` | CloudWatch |
| `cloudwatchAlarmArn` | CloudWatch |
| `cloudwatchAlarmState` | CloudWatch |
| `cloudwatchAlarmNamespace` | CloudWatch |
| `cloudwatchAlarmMetricName` | CloudWatch |
| `cloudtrailTrailName` | CloudTrail |
| `cloudtrailTrailArn` | CloudTrail |
| `cloudtrailHomeRegion` | CloudTrail |
| `cloudtrailMultiRegion` | CloudTrail |
| `configRecorderName` | Config |
| `configRecorderStatus` | Config |
| `configDeliveryChannelName` | Config |
| `configAllSupported` | Config |
| `secretName` | Secrets Manager |
| `secretArn` | Secrets Manager |
| `secretRotationEnabled` | Secrets Manager |
| `secretLastRotatedDate` | Secrets Manager |
| `secretLastChangedDate` | Secrets Manager |
| `parameterName` | SSM Parameter Store |
| `parameterType` | SSM Parameter Store |
| `parameterTier` | SSM Parameter Store |
| `parameterVersion` | SSM Parameter Store |
| `parameterLastModifiedDate` | SSM Parameter Store |
| `ecrRepositoryName` | ECR |
| `ecrRepositoryArn` | ECR |
| `ecrImageTagMutability` | ECR |
| `ecrScanOnPush` | ECR |
| `ecrImageCount` | ECR |
| `dynamodbTableName` | DynamoDB |
| `dynamodbTableArn` | DynamoDB |
| `dynamodbTableStatus` | DynamoDB |
| `dynamodbBillingMode` | DynamoDB |
| `dynamodbItemCount` | DynamoDB |
| `dynamodbTableSizeBytes` | DynamoDB |
| `snsTopicArn` | SNS |
| `snsTopicName` | SNS |
| `eventbridgeBusName` | EventBridge |
| `eventbridgeBusArn` | EventBridge |
| `sqsQueueName` | SQS |
| `sqsQueueUrl` | SQS |
| `sqsQueueArn` | SQS |
| `sqsVisibilityTimeoutSec` | SQS |
| `acmCertificateArn` | ACM |
| `acmDomainName` | ACM |
| `acmCertificateStatus` | ACM |
| `acmCertificateType` | ACM |
| `acmNotBefore` | ACM |
| `acmNotAfter` | ACM |
| `acmIssuedAt` | ACM |
| `acmKeyAlgorithm` | ACM |
| `acmInUseByCount` | ACM |
| `kinesisStreamName` | Kinesis |
| `kinesisStreamArn` | Kinesis |
| `kinesisStreamStatus` | Kinesis |
| `kinesisOpenShardCount` | Kinesis |
| `kinesisRetentionHours` | Kinesis |
| `kinesisEncryptionType` | Kinesis |
| `kinesisStreamMode` | Kinesis |
| `mskClusterArn` | MSK |
| `mskClusterName` | MSK |
| `mskClusterState` | MSK |
| `mskKafkaVersion` | MSK |
| `mskBrokerNodeCount` | MSK |
| `mskStorageMode` | MSK |
| `budgetName` | FinOps |
| `budgetType` | FinOps |
| `budgetLimitAmount` | FinOps |
| `budgetLimitUnit` | FinOps |
| `budgetTimeUnit` | FinOps |
| `costAnomalyId` | FinOps |
| `costAnomalySeverity` | FinOps |
| `costAnomalyImpact` | FinOps |
| `costAnomalyStatus` | FinOps |
| `costAnomalyService` | FinOps |
| `ebsVolumeId` | EBS |
| `ebsVolumeType` | EBS |
| `ebsVolumeState` | EBS |
| `ebsAvailabilityZone` | EBS |
| `ebsSizeGb` | EBS |
| `ebsIops` | EBS |
| `ebsThroughputMbps` | EBS |
| `ebsEncrypted` | EBS |
| `ebsSnapshotId` | EBS |
| `ebsAttachmentCount` | EBS |
| `efsFileSystemId` | EFS |
| `efsFileSystemArn` | EFS |
| `efsLifeCycleState` | EFS |
| `efsPerformanceMode` | EFS |
| `efsThroughputMode` | EFS |
| `efsEncrypted` | EFS |
| `efsSizeBytes` | EFS |
| `efsProvisionedThroughputInMibps` | EFS |
| `eksClusterName` | EKS |
| `eksClusterArn` | EKS |
| `eksVersion` | EKS |
| `eksStatus` | EKS |
| `eksEndpoint` | EKS |
| `eksPlatformVersion` | EKS |
| `eksRoleArn` | EKS |
| `apiGatewayRestApiId` | API Gateway |
| `apiGatewayRestApiName` | API Gateway |
| `apiGatewayRestApiEndpointType` | API Gateway |
| `apiGatewayRestApiProtocol` | API Gateway |
| `apiGatewayRestApiCreatedDate` | API Gateway |
| `apiGatewayRestApiVersion` | API Gateway |
| `apiGatewayV2ApiId` | API Gateway |
| `apiGatewayV2ApiName` | API Gateway |
| `apiGatewayV2ProtocolType` | API Gateway |
| `apiGatewayV2ApiEndpoint` | API Gateway |
| `apiGatewayV2RouteSelectionExpression` | API Gateway |
| `apiGatewayV2CreatedDate` | API Gateway |
| `cloudfrontDistributionId` | CloudFront |
| `cloudfrontDistributionArn` | CloudFront |
| `cloudfrontDomainName` | CloudFront |
| `cloudfrontStatus` | CloudFront |
| `cloudfrontEnabled` | CloudFront |
| `cloudfrontPriceClass` | CloudFront |
| `cloudfrontHttpVersion` | CloudFront |
| `wafWebAclId` | WAF |
| `wafWebAclArn` | WAF |
| `wafWebAclName` | WAF |
| `wafWebAclDescription` | WAF |
| `wafWebAclScope` | WAF |
| `wafWebAclCapacity` | WAF |
| `shieldProtectionId` | Shield |
| `shieldProtectionArn` | Shield |
| `shieldProtectionName` | Shield |
| `shieldProtectedResourceArn` | Shield |
| `sfnStateMachineArn` | Step Functions |
| `sfnStateMachineName` | Step Functions |
| `sfnType` | Step Functions |
| `sfnCreationDate` | Step Functions |
| `cloudwatchLogGroupName` | CloudWatch Logs |
| `cloudwatchLogGroupArn` | CloudWatch Logs |
| `cloudwatchLogGroupStoredBytes` | CloudWatch Logs |
| `cloudwatchLogGroupRetentionDays` | CloudWatch Logs |
| `cloudwatchLogGroupMetricFilterCount` | CloudWatch Logs |
| `xrayGroupName` | X-Ray |
| `xrayGroupArn` | X-Ray |
| `xrayFilterExpression` | X-Ray |
| `xrayInsightsEnabled` | X-Ray |
| `inspector2FindingArn` | Inspector2 |
| `inspector2FindingTitle` | Inspector2 |
| `inspector2Severity` | Inspector2 |
| `inspector2Status` | Inspector2 |
| `inspector2ResourceType` | Inspector2 |
| `redshiftClusterIdentifier` | Redshift |
| `redshiftClusterNamespaceArn` | Redshift |
| `redshiftNodeType` | Redshift |
| `redshiftClusterStatus` | Redshift |
| `redshiftClusterVersion` | Redshift |
| `redshiftNumberOfNodes` | Redshift |
| `redshiftEncrypted` | Redshift |
| `redshiftEndpoint` | Redshift |
| `opensearchDomainName` | OpenSearch |
| `opensearchDomainArn` | OpenSearch |
| `opensearchEngineVersion` | OpenSearch |
| `opensearchEndpoint` | OpenSearch |
| `opensearchInstanceType` | OpenSearch |
| `opensearchInstanceCount` | OpenSearch |
| `opensearchVpcId` | OpenSearch |
| `opensearchDomainProcessing` | OpenSearch |
| `organizationsAccountId` | Organizations |
| `organizationsAccountName` | Organizations |
| `organizationsAccountEmail` | Organizations |
| `organizationsAccountStatus` | Organizations |
| `organizationsAccountJoinedMethod` | Organizations |
| `organizationsAccountJoinedTimestamp` | Organizations |
| `controlTowerLandingZoneArn` | ControlTower |
| `controlTowerLandingZoneName` | ControlTower |
| `controlTowerLandingZoneStatus` | ControlTower |
| `controlTowerLatestAvailableVersion` | ControlTower |
| `controlTowerLandingZoneVersion` | ControlTower |
| `runtimeSnapshotStatus` | EC2/SSM Runtime |
| `runtimeSnapshotCollectedAt` | EC2/SSM Runtime |
| `runtimeSnapshotOutput` | EC2/SSM Runtime |
| `runtimeSnapshotError` | EC2/SSM Runtime |

</details>

### 3) Contract Notes

- `summary` and `guidance` can add extension keys depending on operation/context.
- For contract stability checks, use `meta.schemaVersion` and `meta.compatibility` as the primary anchors.

## When This Project Is Useful

`mcp-aws-manager` has strong value when you need:

1. Repeatable, deterministic operations sequencing.
2. A single view over multi-service inventory and runtime state.
3. Standardized next actions through `ACTION_REQUIRED` on failures.
4. Human approval gates in agent-driven mutable operations.
5. Operator-facing artifacts including HTML/evidence outputs.

## Decision Guide

Choose AWS Managed MCP when:

- You need the fastest path to broad AWS capability access.
- You accept an AWS-hosted execution model.

Choose awslabs `aws-api-mcp-server` when:

- You need a lightweight local generic AWS API MCP entry point.
- You prefer minimal workflow opinion and generic execution.

Choose `mcp-aws-manager` (this project) when:

- You need operational guardrails and repeatable run patterns.
- You need SSM-centric runtime visibility in the same run.
- You need action/approval/evidence in one operations loop.

## Intentional Non-Goals

- Full replacement of all AWS APIs exposed by generic MCPs.
- Acting as a universal MCP bridge layer.
- Maximizing tool count as a product goal.

## Related Docs

- `../README.md`
- `../README_KO.md`
- `IMPLEMENTATION_INTEGRATIONS.md`
- `RESPONSE_COMPATIBILITY_POLICY.md`



