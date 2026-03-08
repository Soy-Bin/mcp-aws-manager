# MCP 차별화 포인트 (KO)

이 문서는 `mcp-aws-manager`가 어떤 문제를 해결하는지, 그리고 다른 AWS 계열 MCP 옵션과 무엇이 다른지를 설명합니다.

## 포지셔닝
`mcp-aws-manager`는 범용 AWS API 호출기가 아닌, 운영 워크플로우 중심 MCP입니다.

- 인벤토리 수집, 런타임 점검, 가이드형 조치, 운영자용 산출물을 한 흐름으로 제공합니다.
- 에이전트 사용 시 `ACTION_REQUIRED` 기반의 재시도/승인 루프를 명확히 지원합니다.

## AWS 서비스 커버리지 현황

아래 `서비스 분류 목록`은 AWS 전체 서비스 지형의 대표 예시를 요약한 것입니다.

### 서비스 분류 목록
- 컴퓨팅(Compute): `EC2`, `Lambda`, `ECS`, `EKS`, `Elastic Beanstalk`
- 스토리지(Storage): `S3`, `EBS`, `EFS`, `Glacier`
- 네트워킹(Networking): `VPC`, `Route 53`, `CloudFront`, `ELB`
- 데이터베이스(Database): `RDS`, `DynamoDB`, `ElastiCache`, `Redshift`
- 보안/인증(Security and Identity): `IAM`, `KMS`, `ACM`, `Secrets Manager`, `WAF`, `Shield`
- 개발자 도구(Developer Tools): `CodeCommit`, `CodeBuild`, `CodeDeploy`, `CodePipeline`, `CloudFormation`, `CDK`
- 모니터링/운영(Monitoring and Operations): `CloudWatch`, `CloudTrail`, `Systems Manager (SSM)`, `Config`
- 메시징/통합(Messaging and Integration): `SQS`, `SNS`, `EventBridge`, `Step Functions`, `Kinesis`, `MSK`
- AI/ML: `SageMaker`, `Bedrock`, `Rekognition`, `Textract`, `Comprehend`
- 비용 관리(Cost Management): `Cost Explorer`, `Budgets`, `Pricing API`

`mcp-aws-manager`는 위 10개 분류를 모두 "완전 통합"한 것이 아니라, 각 분류에서 운영 워크플로우에 직접 필요한 일부 서비스만 통합했습니다. 실제 통합 범위는 아래 표와 같습니다.

### 서비스 통합 범위
| 분류 | 현재 상태 | 현재 통합 | 범위 밖/미통합(예시) |
|---|---|---|---|
| 컴퓨팅 | 광범위 통합 | `EC2`, `Lambda`, `ASG`, `ECS`(cluster/service 인벤토리), `EKS` | `Elastic Beanstalk` |
| 스토리지 | 광범위 통합 | `S3`(bucket 인벤토리), `EBS`, `EFS`, `AWS Backup`(보호자원/복구준비도 분석) | `Glacier` 수명주기/조치 자동화 |
| 네트워킹 | 광범위 통합 | `VPC`, `Subnet`, `Security Group`, `ELB(ALB/NLB)`, `Route 53`, `CloudFront`, `API Gateway`(REST/v2) | Transit Gateway 및 일부 전용 네트워크 제품 |
| 데이터베이스 | 광범위 통합 | `RDS`, `ElastiCache`, `DynamoDB`, `Redshift`, `OpenSearch` | 엔진별 심층 튜닝/조치 워크플로우 |
| 보안/인증 | 광범위 통합 | `IAM`(role 인벤토리), `KMS`(key 인벤토리), `ACM`(certificate 인벤토리/만료 신호), `Secrets Manager`, `WAF`, `Shield`, `SecurityHub`, `GuardDuty`, `Inspector2`, EC2 인스턴스 프로파일 조치 | IAM 정책 작성/정교 조치 |
| 개발자 도구 | 부분 통합 | `CloudFormation`(IaC drift), `CodePipeline` + `CodeBuild` + `CodeDeploy`(CI/CD signals) | `CodeCommit`, `CDK` |
| 모니터링/운영 | 광범위 통합 | `SSM`(관리상태/런타임 스냅샷/조치), `CloudWatch`(alarm 인벤토리), `CloudWatch Logs`, `CloudTrail`(trail 인벤토리), `Config`(recorder 인벤토리), `X-Ray`(group 인벤토리), `ControlTower`, `Organizations` | 심층 트레이스 분석/조직 정책 자동화 |
| 메시징/통합 | 광범위 통합 | `SQS`, `SNS`, `EventBridge`, `Step Functions`, `Kinesis`(stream 인벤토리), `MSK`(cluster 인벤토리) + 웹훅/No-code 통합 커넥터(incident/action_required 전달) | 복잡한 워크플로우 작성/실행 자동화 |
| AI/ML | 부분 통합(읽기 전용) | `Bedrock`(프로비저닝 처리량 엔드포인트 조회 + CloudWatch 오류/지연 신호), `SageMaker`(엔드포인트 상태 조회) | `Rekognition`, `Textract`, `Comprehend`, AI/ML 변경(뮤테이션) 워크플로우 |
| 비용 관리 | 부분 통합 | `Cost Explorer`(비용 + anomaly), `Budgets` | `Pricing API`, CUR 심층 분석 |

## 서비스별 반환 깊이 매트릭스

EC2만 `L4`(호스트 내부 런타임)까지 도달하며, 나머지 서비스는 `L2~L3` 수준입니다. `L4`는 SSM Agent 설치 및 Online 상태가 전제됩니다.

| 서비스 (리소스 타입) | 최대 깊이 | 대표 반환 필드 (예시) | 비고 |
|---|---|---|---|
| EC2 | L4 | `instanceId`, `privateIp`, `iamInstanceProfileArn`, `ssmManaged`, `runtimeSnapshotOutput` | SSM 연동 시 호스트 내부 런타임까지 수집 |
| Lambda | L3 | `lambdaRuntime`, `lambdaMemoryMb`, `lambdaTimeoutSec`, `lambdaState`, `lambdaVpcConfigured` | 함수 구성 + 상태/오류율 |
| ALB / Target Group | L3 | `albType`, `albDnsName`, `targetGroupType`, `targetGroupPort`, `targetGroupLoadBalancers` | 리스너·대상그룹 연결 상태 포함 |
| ASG | L3 | `asgDesiredCapacity`, `asgMinSize`, `asgMaxSize`, `asgInstanceCount`, `asgLaunchTemplate` | Scaling capacity/count 중심 |
| RDS / ElastiCache | L3 | `rdsEngine`, `rdsEngineVersion`, `rdsStatus`, `rdsStorageGb`, `elasticacheNumNodes` | 엔진/버전/상태/용량 포함 |
| VPC / 네트워크 | L2~L3 | `vpcCidr`, `subnetAvailableIps`, `securityGroupIngressCount`, `securityGroupEgressCount`, `route53RecordSetCount` | SG 인바운드/아웃바운드 규칙 수 포함 |
| ECS / EKS | L3 | `ecsServiceDesiredCount`, `ecsServiceRunningCount`, `eksVersion`, `eksStatus`, `eksEndpoint` | 태스크·서비스 카운트, 클러스터 상태 |
| S3 / EBS / EFS / ECR | L2~L3 | `s3CreationDate`, `ebsIops`, `ebsEncrypted`, `efsLifeCycleState`, `ecrScanOnPush` | 암호화·IOPS·이미지 스캔 상태 |
| IAM / KMS / Secrets | L2~L3 | `iamRoleLastUsedAt`, `kmsKeyState`, `secretRotationEnabled`, `secretLastRotatedDate` | 미사용 역할·키/시크릿 로테이션 상태 |
| 메시징 / 이벤트 | L2~L3 | `sqsVisibilityTimeoutSec`, `kinesisOpenShardCount`, `mskBrokerNodeCount`, `sfnType` | 큐·스트림·클러스터 용량 필드 |
| CloudWatch / CloudTrail / Config | L2~L3 | `cloudwatchAlarmState`, `cloudtrailMultiRegion`, `configRecorderStatus` | 알람 상태·멀티리전 여부·레코더 활성화 |
| API Gateway / CloudFront / WAF | L2~L3 | `apiGatewayRestApiEndpointType`, `cloudfrontStatus`, `wafWebAclCapacity`, `shieldProtectionArn` | 프로토콜·배포 상태·WAF 용량 |
| Organizations / ControlTower | L2~L3 | `organizationsAccountStatus`, `controlTowerLandingZoneStatus`, `controlTowerLandingZoneVersion` | 계정 상태·랜딩 존 버전 |
| Redshift / OpenSearch | L3 | `redshiftClusterStatus`, `redshiftNumberOfNodes`, `opensearchEngineVersion`, `opensearchInstanceType` | 클러스터 상태·노드·버전 |
| Bedrock / SageMaker | L3 | `endpoints[].status`, `metrics.errorRatePct`, `metrics.invocationLatencyMs` | AI/ML read 응답은 별도 페이로드(`records[]` 공통 필드와 분리) |

## 비교 대상

- AWS Managed MCP Server (AWS 호스팅)
- `awslabs/aws-api-mcp-server` (로컬 API/CLI 스타일)
- `mcp-aws-manager` (본 프로젝트)

### 한눈에 비교

| 항목 | AWS Managed MCP | awslabs `aws-api-mcp-server` | `mcp-aws-manager`(본 프로젝트) |
|---|---|---|---|
| 1차 목적 | 광범위 AWS 기능 게이트웨이 | 범용 API 명령 실행 | 인벤토리/런타임/조치 중심 운영 워크플로우 |
| 툴 스타일 | 소수의 우산형 툴 | 소수의 우산형 툴 | 고정 3개 gateway 도구(`capabilities_summary`, `capabilities_detail`, `gateway_execute`) + `operationId` 라우팅 |
| 실행 경로 | AWS 원격 백엔드 | 로컬 서버 + 범용 실행 | 로컬 내부 실행(AWS SDK + 통제된 CLI) |
| Surface 제어 | 단일 서버 엔드포인트 | 단일 서버 엔드포인트 | 단일 엔트리 서버(`--surface all|readonly|mutate`, 기본값: `all`) |
| 변경 안전장치 | 서버 정책 의존 | 환경/정책 의존 | mutable 경로 `userConfirmation` 내장 |
| 응답 계약 | 툴별 상이 | 툴별 상이 | 정규화된 운영 응답 + 요약 + `ACTION_REQUIRED` |
| 런타임 가시성 | API 중심 | API 중심 | SSM 중심 + 선택적 스냅샷 |
| 외부 연동/에스컬레이션 | 클라이언트 의존 | 클라이언트 의존 | No-code 통합 카탈로그 + 정책 팩 |
| 운영자 UX | MCP 클라이언트 의존 | MCP 클라이언트 의존 | CLI + HTML 리포트 + 증적 산출물 |
| 온보딩 | Managed 온보딩 | 로컬 설치/설정 | `bootstrap/setup/doctor` 내장 |

## 제공 기능의 이유와 효과

| 기능 | 제공 이유 | 운영 효과 |
|---|---|---|
| 정규화 응답 계약(`structuredContent` + text) | MCP 클라이언트별 출력 처리 편차를 줄이기 위해 | 에이전트가 `ok/error/summary/requiredActions/meta`를 안정적으로 파싱 |
| `ACTION_REQUIRED` 메타(`severity`, `owner`, `autoFixable`) | 단순 에러 문자열로는 운영 triage/이관이 어려움 | 우선순위/담당/자동복구 가능성 기준으로 대응 속도 향상 |
| 엔터프라이즈 정책 게이트(`enterprisePolicyPath`, `approvalTicket`, `changeReason`) | 기업 환경에서 mutable 경로는 승인/범위 정책을 사전에 검증해야 함 | 정책 위반 시 실행 전에 차단하고 `ACTION_REQUIRED`로 수정 지점을 명확히 제시 |
| `get_server_runtime` introspection | 서버 surface/정책을 추측 없이 확인하기 위해 | readonly/mutate 분기와 다음 호출 결정을 일관되게 수행 |
| discovery 분리(`summary` -> `detail`) | 초기 계획 단계에서 과도한 상세 데이터 로딩 방지 | 토큰 절감, 필요한 상세만 후속 조회 |
| 교차 도메인 운영 커버리지(EC2/Lambda/ALB/ASG/RDS/ElastiCache/Route53/VPC/ECS/S3/IAM/KMS/ACM/CloudWatch/CloudTrail/CloudWatch Logs/Config/Secrets/ECR/DynamoDB/SNS/EventBridge/SQS/Kinesis/MSK/Budgets/CostAnomaly/EBS/EFS/EKS/API Gateway/CloudFront/WAF/Shield/Step Functions/X-Ray/Inspector2/Redshift/OpenSearch/Organizations/ControlTower + IaC/CI-CD/Backup/Security/FinOps + org fan-out/sharding 제어) | 운영 판단에는 컴퓨트 외에도 네트워크/데이터/보안/비용 신호를 함께 봐야 함 | 여러 도구를 수동 결합하지 않고 단일 실행에서 운영 핵심 신호를 함께 판단하고, 대규모 환경에서 분할 실행 가능 |
| 출력 프로필 + 섹션/필드 투영 | 같은 원본 데이터라도 사용자별 관심사가 다름 | operator/audit/exec/finops/incident 뷰를 재수집 없이 생성 |
| 렌더러 분리 + `rawNormalized` 동봉 | 수집 로직과 표시 로직을 독립적으로 진화시키기 위해 | HTML/Markdown/CSV/JSON 커스터마이즈와 자동화 재처리 안정성 동시 확보 |
| 스냅샷 품질 등급(`quick/standard/deep`) | 가시성과 실행 비용을 상황별로 조절하기 위해 | 장애 대응은 빠르게, 감사/분석은 깊게 선택 가능 |
| run 연계 증적(`runId`, 해시, 거버넌스 로그) | 감사/사후분석에서 추적성 확보 필요 | 리포트-증적-로그를 단일 실행 기준으로 교차 검증 가능 |
| Surface 분리 + 확인 게이트 | 프롬프트 관례가 아닌 코드 정책으로 변경 통제 | 실수성 변경 방지, 승인 기반 안전 운용 |
| Mutate 확장(ECS/ASG/RDS/EKS) | 기업 운영 변경은 EC2 라이프사이클만으로는 부족함 | 컴퓨트/컨테이너/데이터베이스 계층의 스케일/재기동 변경을 통제된 방식으로 수행 가능 |
| 롤백 도구(`ec2_rollback_last_change`) + 변경 저널 | 운영 환경에서는 가역 변경 복구와 변경 이력 추적이 필요함 | 최근 가역 EC2 변경을 빠르게 롤백하고 감사 가능한 변경 계보 유지 |
| Organizations fan-out + shard 제어(`orgRoleName`, `profileShard`, `regionShard`) | 대규모 조직은 멀티 계정 도달성과 실행 시간 통제가 필요함 | 응답 계약을 바꾸지 않고 계정 단위 확장성과 병렬 운영 가능 |
| 거버넌스 체인 검증(`verify_governance_chain`, `governance verify`) | 로그 저장만으로는 감사 신뢰성이 충분하지 않음 | 해시 체인 무결성을 수시 검증하고 strict 체크를 자동화에 포함 가능 |
| No-code 통합 커넥터 + 정책 팩 | 조직별 외부 시스템 연동을 코드 수정 없이 운영하기 위해 | `list/show/configure/doctor/policy`로 표준화된 연동 수명주기 제공 |
| 운영 산출물 내장(리포트/증적) | MCP UI만으로 인수인계가 부족한 경우가 많음 | 운영팀/감사팀 공유 가능한 산출물 즉시 확보 |

## 반환 필드 전수 (고정 계약 + `records[]` 전체)

이 섹션은 `mcp-aws-manager` 응답에서 기대 가능한 고정 계약 필드와 정규화 `records[]` 필드를 전수로 정리한 목록입니다.

### 1) 도구 응답 최상위 필드

| 필드 경로 | 타입 | 설명 |
|---|---|---|
| `ok` | `boolean` | 실행 성공/실패 플래그 |
| `error` | `string \| null` | 오류 메시지(선택) |
| `summary` | `object \| null` | 요약 정보(선택) |
| `records` | `array \| null` | 정규화 레코드 목록(선택) |
| `requiredActions` | `array \| null` | 사용자 후속 조치 목록(선택) |
| `guidance` | `object \| null` | 재시도/안내 가이드(선택) |
| `meta` | `object` | 응답 메타데이터(필수) |
| `meta.schemaVersion` | `string` | 응답 스키마 버전 |
| `meta.compatibility` | `string` | 채널 호환성 식별자 |
| `meta.responseType` | `string` | 응답 유형 식별자 |
| `requiredActions[].code` | `string` | 조치 코드 |
| `requiredActions[].message` | `string` | 조치 메시지 |
| `requiredActions[].hint` | `string \| null` | 조치 힌트 |
| `requiredActions[].severity` | `low\|medium\|high\|critical\|null` | 심각도 |
| `requiredActions[].owner` | `string \| null` | 담당 주체 |
| `requiredActions[].autoFixable` | `boolean \| null` | 자동 복구 가능 여부 |

### 2) `records[]` 정규화 필드 전체

총 필드 수: 292

<details>
<summary>전체 필드 표 펼치기</summary>

| 필드명 | 도메인 |
|---|---|
| `resourceType` | 공통 |
| `service` | 공통 |
| `resourceId` | 공통 |
| `profile` | 공통 |
| `accountId` | 공통 |
| `region` | 공통 |
| `instanceId` | 공통 |
| `name` | 공통 |
| `state` | 공통 |
| `privateIp` | EC2/SSM 런타임 |
| `publicIp` | EC2/SSM 런타임 |
| `publicDns` | EC2/SSM 런타임 |
| `platform` | 공통 |
| `iamInstanceProfileArn` | EC2/SSM 런타임 |
| `ssmManaged` | EC2/SSM 런타임 |
| `ssmOnline` | EC2/SSM 런타임 |
| `ssmPingStatus` | EC2/SSM 런타임 |
| `ssmLastPingDateTime` | EC2/SSM 런타임 |
| `ssmAgentVersion` | EC2/SSM 런타임 |
| `ssmPlatformName` | EC2/SSM 런타임 |
| `ssmPlatformVersion` | EC2/SSM 런타임 |
| `remediationStatus` | EC2/SSM 런타임 |
| `manualInput` | 공통 |
| `connectionMode` | 공통 |
| `sshHost` | EC2/SSM 런타임 |
| `sshUser` | EC2/SSM 런타임 |
| `sshPort` | EC2/SSM 런타임 |
| `sshPemPath` | EC2/SSM 런타임 |
| `sshPemKeyName` | EC2/SSM 런타임 |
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
| `vpcId` | VPC/네트워크 |
| `vpcCidr` | VPC/네트워크 |
| `vpcState` | VPC/네트워크 |
| `vpcIsDefault` | VPC/네트워크 |
| `subnetId` | VPC/네트워크 |
| `subnetCidr` | VPC/네트워크 |
| `subnetVpcId` | VPC/네트워크 |
| `subnetAz` | VPC/네트워크 |
| `subnetAvailableIps` | VPC/네트워크 |
| `securityGroupId` | VPC/네트워크 |
| `securityGroupVpcId` | VPC/네트워크 |
| `securityGroupIngressCount` | VPC/네트워크 |
| `securityGroupEgressCount` | VPC/네트워크 |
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
| `runtimeSnapshotStatus` | EC2/SSM 런타임 |
| `runtimeSnapshotCollectedAt` | EC2/SSM 런타임 |
| `runtimeSnapshotOutput` | EC2/SSM 런타임 |
| `runtimeSnapshotError` | EC2/SSM 런타임 |

</details>

### 3) 계약 참고 사항

- `summary`, `guidance`는 연산/컨텍스트에 따라 확장 키가 추가될 수 있습니다.
- 계약 안정성 평가는 `meta.schemaVersion`, `meta.compatibility`를 기준으로 수행하세요.
## 이 프로젝트가 필요한 경우

`mcp-aws-manager`는 아래 조건에서 가치가 큽니다.

1. 운영 순서를 반복 가능하게 고정하고 싶을 때
2. 멀티 서비스 인벤토리와 런타임 상태를 한 번에 보고 싶을 때
3. 실패 시 다음 행동을 `ACTION_REQUIRED`로 표준화하고 싶을 때
4. 에이전트 변경 작업에 사람 승인 게이트를 넣고 싶을 때
5. HTML/증적 파일까지 포함한 운영 산출물이 필요할 때

## 선택 가이드

AWS Managed MCP를 선택할 때:

- 가장 빠르게 광범위 AWS 기능 접근이 필요함
- AWS 호스팅 실행 모델을 수용 가능함

awslabs `aws-api-mcp-server`를 선택할 때:

- 로컬에서 경량 범용 API MCP 진입점이 필요함
- 워크플로우 의견(opinion)이 적은 구성이 필요함

`mcp-aws-manager`(본 프로젝트)를 선택할 때:

- 운영 가드레일과 반복 가능한 실행 패턴이 필요함
- 같은 실행에서 SSM 중심 런타임 관측까지 필요함
- 조치/승인/증적까지 포함한 운영 루프가 필요함

## 의도적인 비목표

- 모든 AWS API를 범용 MCP처럼 완전 대체
- 범용 MCP 브리지 레이어 역할
- 툴 개수 자체를 제품 목표로 확대

## 관련 문서

- `../README.md`
- `../README_KO.md`
- `IMPLEMENTATION_INTEGRATIONS.md`
- `RESPONSE_COMPATIBILITY_POLICY.md`




