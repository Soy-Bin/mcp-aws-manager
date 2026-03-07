# records[] 필드 레퍼런스 (KO)

- Source DOCX: `c:\Users\mybin\Downloads\mcp-aws-manager_records_필드레퍼런스.docx`
- Last Synced: `2026-03-08`
- Total Fields: `292`
- Total Domains: `41`
- Note: 원본 문서의 "30개 도메인"은 상위 그룹 기준이며, 본 문서의 도메인 수는 필드 표에 등장하는 구체 라벨(distinct) 기준입니다.

## 사용 규칙

- 모든 필드는 선택적(optional)입니다.
- `resourceType`에 따라 포함되는 도메인 필드가 달라집니다.
- 해당 도메인과 무관한 필드는 `null` 또는 생략될 수 있습니다.
- 에이전트는 먼저 `resourceType`를 확인한 뒤 도메인 필드를 해석해야 합니다.

## 도메인 인덱스

| 도메인 | 필드 수 |
|---|---:|
| 공통 | 13 |
| EC2/SSM | 20 |
| Lambda | 11 |
| ALB/TG | 12 |
| ASG | 6 |
| RDS | 7 |
| ElastiCache | 6 |
| Route53 | 5 |
| VPC | 13 |
| ECS | 13 |
| EKS | 7 |
| S3 | 3 |
| IAM | 5 |
| KMS | 5 |
| Secrets | 5 |
| SSM Param | 5 |
| CloudWatch | 10 |
| CloudTrail | 4 |
| Config | 4 |
| ECR | 5 |
| DynamoDB | 6 |
| SNS | 2 |
| SQS | 4 |
| EventBridge | 2 |
| ACM | 9 |
| Kinesis | 7 |
| MSK | 6 |
| Step Functions | 4 |
| X-Ray | 4 |
| FinOps | 10 |
| EBS | 10 |
| EFS | 8 |
| API GW | 12 |
| CloudFront | 7 |
| WAF | 6 |
| Shield | 4 |
| Inspector2 | 5 |
| Redshift | 8 |
| OpenSearch | 8 |
| Organizations | 6 |
| ControlTower | 5 |

## 전체 필드 목록

| 필드명 | 도메인 | 설명 |
|---|---|---|
| resourceType | 공통 | 리소스 유형 식별자 (예: ec2, lambda, rds) |
| service | 공통 | AWS 서비스명 |
| resourceId | 공통 | 리소스 고유 ID |
| profile | 공통 | AWS 프로파일명 |
| accountId | 공통 | AWS 계정 ID |
| region | 공통 | AWS 리전 |
| instanceId | 공통 | 인스턴스 ID (EC2 기준 공통 식별자) |
| name | 공통 | 리소스 이름 (태그 Name 또는 식별명) |
| state | 공통 | 리소스 상태값 |
| platform | 공통 | OS 플랫폼 (예: windows, linux) |
| manualInput | 공통 | 수동 입력 여부 플래그 |
| connectionMode | 공통 | 접속 모드 (ssm / ssh 등) |
| remediationStatus | 공통 | 조치 상태 |
| privateIp | EC2/SSM | 프라이빗 IP 주소 |
| publicIp | EC2/SSM | 퍼블릭 IP 주소 |
| publicDns | EC2/SSM | 퍼블릭 DNS 호스트명 |
| iamInstanceProfileArn | EC2/SSM | 연결된 IAM 인스턴스 프로파일 ARN |
| ssmManaged | EC2/SSM | SSM 관리 대상 여부 (boolean) |
| ssmOnline | EC2/SSM | SSM Agent 온라인 여부 (boolean) |
| ssmPingStatus | EC2/SSM | SSM 핑 상태 (Online / ConnectionLost 등) |
| ssmLastPingDateTime | EC2/SSM | 마지막 SSM 핑 수신 시각 |
| ssmAgentVersion | EC2/SSM | SSM Agent 버전 |
| ssmPlatformName | EC2/SSM | SSM 기준 OS 이름 |
| ssmPlatformVersion | EC2/SSM | SSM 기준 OS 버전 |
| sshHost | EC2/SSM | SSH 접속 호스트 |
| sshUser | EC2/SSM | SSH 접속 사용자 |
| sshPort | EC2/SSM | SSH 포트 번호 |
| sshPemPath | EC2/SSM | PEM 키 파일 경로 |
| sshPemKeyName | EC2/SSM | PEM 키 이름 |
| runtimeSnapshotStatus | EC2/SSM | 런타임 스냅샷 수집 상태 |
| runtimeSnapshotCollectedAt | EC2/SSM | 런타임 스냅샷 수집 시각 |
| runtimeSnapshotOutput | EC2/SSM | 런타임 스냅샷 원본 출력 (CPU·메모리·디스크·프로세스) |
| runtimeSnapshotError | EC2/SSM | 런타임 스냅샷 수집 오류 메시지 |
| lambdaFunctionName | Lambda | 함수 이름 |
| lambdaFunctionArn | Lambda | 함수 ARN |
| lambdaRuntime | Lambda | 런타임 (예: nodejs18.x, python3.11) |
| lambdaHandler | Lambda | 핸들러 진입점 |
| lambdaRole | Lambda | 실행 역할 ARN |
| lambdaLastModified | Lambda | 마지막 수정 시각 |
| lambdaState | Lambda | 함수 상태 (Active / Inactive / Failed 등) |
| lambdaPackageType | Lambda | 패키지 유형 (Zip / Image) |
| lambdaTimeoutSec | Lambda | 타임아웃 (초) |
| lambdaMemoryMb | Lambda | 메모리 할당 (MB) |
| lambdaVpcConfigured | Lambda | VPC 연결 여부 (boolean) |
| albArn | ALB/TG | 로드 밸런서 ARN |
| albType | ALB/TG | LB 유형 (application / network) |
| albScheme | ALB/TG | 스킴 (internet-facing / internal) |
| albDnsName | ALB/TG | DNS 이름 |
| albVpcId | ALB/TG | 연결된 VPC ID |
| albListenerPorts | ALB/TG | 리스너 포트 목록 |
| targetGroupArn | ALB/TG | 대상 그룹 ARN |
| targetGroupType | ALB/TG | 대상 유형 (instance / ip / lambda) |
| targetGroupPort | ALB/TG | 대상 포트 |
| targetGroupProtocol | ALB/TG | 프로토콜 (HTTP / HTTPS / TCP 등) |
| targetGroupVpcId | ALB/TG | 대상 그룹 VPC ID |
| targetGroupLoadBalancers | ALB/TG | 연결된 로드 밸런서 목록 |
| asgName | ASG | Auto Scaling Group 이름 |
| asgDesiredCapacity | ASG | 목표 인스턴스 수 |
| asgMinSize | ASG | 최소 인스턴스 수 |
| asgMaxSize | ASG | 최대 인스턴스 수 |
| asgInstanceCount | ASG | 현재 실행 인스턴스 수 |
| asgLaunchTemplate | ASG | 연결된 시작 템플릿 정보 |
| rdsIdentifier | RDS | DB 인스턴스 식별자 |
| rdsEngine | RDS | DB 엔진 (mysql / postgres / aurora 등) |
| rdsEngineVersion | RDS | 엔진 버전 |
| rdsStatus | RDS | 인스턴스 상태 |
| rdsMultiAz | RDS | Multi-AZ 배포 여부 |
| rdsEndpoint | RDS | 연결 엔드포인트 |
| rdsStorageGb | RDS | 스토리지 크기 (GB) |
| elasticacheClusterId | ElastiCache | 클러스터 ID |
| elasticacheEngine | ElastiCache | 엔진 (redis / memcached) |
| elasticacheEngineVersion | ElastiCache | 엔진 버전 |
| elasticacheNodeType | ElastiCache | 노드 타입 |
| elasticacheStatus | ElastiCache | 클러스터 상태 |
| elasticacheNumNodes | ElastiCache | 노드 수 |
| route53ZoneId | Route53 | 호스팅 존 ID |
| route53ZoneName | Route53 | 도메인 이름 |
| route53PrivateZone | Route53 | 프라이빗 존 여부 |
| route53RecordSetCount | Route53 | 레코드 셋 수 |
| route53CallerReference | Route53 | 존 생성 고유 참조값 |
| vpcId | VPC | VPC ID |
| vpcCidr | VPC | CIDR 블록 |
| vpcState | VPC | VPC 상태 |
| vpcIsDefault | VPC | 기본 VPC 여부 |
| subnetId | VPC | 서브넷 ID |
| subnetCidr | VPC | 서브넷 CIDR |
| subnetVpcId | VPC | 서브넷이 속한 VPC ID |
| subnetAz | VPC | 가용 영역 |
| subnetAvailableIps | VPC | 사용 가능한 IP 수 |
| securityGroupId | VPC | 보안 그룹 ID |
| securityGroupVpcId | VPC | 보안 그룹 VPC ID |
| securityGroupIngressCount | VPC | 인바운드 규칙 수 |
| securityGroupEgressCount | VPC | 아웃바운드 규칙 수 |
| ecsClusterArn | ECS | 클러스터 ARN |
| ecsClusterName | ECS | 클러스터 이름 |
| ecsClusterStatus | ECS | 클러스터 상태 |
| ecsClusterRunningTasks | ECS | 실행 중인 태스크 수 |
| ecsClusterPendingTasks | ECS | 대기 중인 태스크 수 |
| ecsClusterActiveServices | ECS | 활성 서비스 수 |
| ecsServiceArn | ECS | 서비스 ARN |
| ecsServiceName | ECS | 서비스 이름 |
| ecsServiceClusterArn | ECS | 서비스가 속한 클러스터 ARN |
| ecsServiceDesiredCount | ECS | 목표 태스크 수 |
| ecsServiceRunningCount | ECS | 실행 중 태스크 수 |
| ecsServicePendingCount | ECS | 대기 중 태스크 수 |
| ecsServiceLaunchType | ECS | 시작 유형 (FARGATE / EC2) |
| eksClusterName | EKS | 클러스터 이름 |
| eksClusterArn | EKS | 클러스터 ARN |
| eksVersion | EKS | Kubernetes 버전 |
| eksStatus | EKS | 클러스터 상태 |
| eksEndpoint | EKS | API 서버 엔드포인트 |
| eksPlatformVersion | EKS | EKS 플랫폼 버전 |
| eksRoleArn | EKS | 클러스터 역할 ARN |
| s3BucketName | S3 | 버킷 이름 |
| s3BucketRegion | S3 | 버킷 리전 |
| s3CreationDate | S3 | 버킷 생성 일시 |
| iamRoleName | IAM | 역할 이름 |
| iamRoleArn | IAM | 역할 ARN |
| iamRolePath | IAM | 역할 경로 |
| iamRoleCreatedAt | IAM | 역할 생성 일시 |
| iamRoleLastUsedAt | IAM | 역할 마지막 사용 일시 |
| kmsKeyId | KMS | 키 ID |
| kmsKeyArn | KMS | 키 ARN |
| kmsKeyState | KMS | 키 상태 (Enabled / Disabled / PendingDeletion 등) |
| kmsKeyManager | KMS | 키 관리자 (AWS / CUSTOMER) |
| kmsKeySpec | KMS | 키 스펙 (SYMMETRIC_DEFAULT 등) |
| secretName | Secrets | 시크릿 이름 |
| secretArn | Secrets | 시크릿 ARN |
| secretRotationEnabled | Secrets | 자동 로테이션 활성화 여부 |
| secretLastRotatedDate | Secrets | 마지막 로테이션 일시 |
| secretLastChangedDate | Secrets | 마지막 변경 일시 |
| parameterName | SSM Param | 파라미터 이름 |
| parameterType | SSM Param | 파라미터 유형 (String / SecureString / StringList) |
| parameterTier | SSM Param | 파라미터 티어 (Standard / Advanced) |
| parameterVersion | SSM Param | 파라미터 버전 번호 |
| parameterLastModifiedDate | SSM Param | 마지막 수정 일시 |
| cloudwatchAlarmName | CloudWatch | 알람 이름 |
| cloudwatchAlarmArn | CloudWatch | 알람 ARN |
| cloudwatchAlarmState | CloudWatch | 알람 상태 (OK / ALARM / INSUFFICIENT_DATA) |
| cloudwatchAlarmNamespace | CloudWatch | 메트릭 네임스페이스 |
| cloudwatchAlarmMetricName | CloudWatch | 모니터링 메트릭 이름 |
| cloudwatchLogGroupName | CloudWatch | 로그 그룹 이름 |
| cloudwatchLogGroupArn | CloudWatch | 로그 그룹 ARN |
| cloudwatchLogGroupStoredBytes | CloudWatch | 저장된 로그 바이트 수 |
| cloudwatchLogGroupRetentionDays | CloudWatch | 로그 보존 기간 (일) |
| cloudwatchLogGroupMetricFilterCount | CloudWatch | 메트릭 필터 수 |
| cloudtrailTrailName | CloudTrail | 트레일 이름 |
| cloudtrailTrailArn | CloudTrail | 트레일 ARN |
| cloudtrailHomeRegion | CloudTrail | 홈 리전 |
| cloudtrailMultiRegion | CloudTrail | 멀티 리전 여부 |
| configRecorderName | Config | 레코더 이름 |
| configRecorderStatus | Config | 레코더 상태 |
| configDeliveryChannelName | Config | 딜리버리 채널 이름 |
| configAllSupported | Config | 전체 리소스 유형 기록 여부 |
| ecrRepositoryName | ECR | 리포지토리 이름 |
| ecrRepositoryArn | ECR | 리포지토리 ARN |
| ecrImageTagMutability | ECR | 이미지 태그 변경 가능 여부 (MUTABLE / IMMUTABLE) |
| ecrScanOnPush | ECR | 푸시 시 자동 스캔 여부 |
| ecrImageCount | ECR | 저장된 이미지 수 |
| dynamodbTableName | DynamoDB | 테이블 이름 |
| dynamodbTableArn | DynamoDB | 테이블 ARN |
| dynamodbTableStatus | DynamoDB | 테이블 상태 |
| dynamodbBillingMode | DynamoDB | 과금 모드 (PAY_PER_REQUEST / PROVISIONED) |
| dynamodbItemCount | DynamoDB | 항목 수 (근사값) |
| dynamodbTableSizeBytes | DynamoDB | 테이블 크기 (bytes) |
| snsTopicArn | SNS | 토픽 ARN |
| snsTopicName | SNS | 토픽 이름 |
| sqsQueueName | SQS | 큐 이름 |
| sqsQueueUrl | SQS | 큐 URL |
| sqsQueueArn | SQS | 큐 ARN |
| sqsVisibilityTimeoutSec | SQS | 가시성 타임아웃 (초) |
| eventbridgeBusName | EventBridge | 이벤트 버스 이름 |
| eventbridgeBusArn | EventBridge | 이벤트 버스 ARN |
| acmCertificateArn | ACM | 인증서 ARN |
| acmDomainName | ACM | 도메인 이름 |
| acmCertificateStatus | ACM | 인증서 상태 |
| acmCertificateType | ACM | 인증서 유형 (AMAZON_ISSUED / IMPORTED) |
| acmNotBefore | ACM | 유효 시작 일시 |
| acmNotAfter | ACM | 만료 일시 |
| acmIssuedAt | ACM | 발급 일시 |
| acmKeyAlgorithm | ACM | 키 알고리즘 |
| acmInUseByCount | ACM | 연결된 리소스 수 |
| kinesisStreamName | Kinesis | 스트림 이름 |
| kinesisStreamArn | Kinesis | 스트림 ARN |
| kinesisStreamStatus | Kinesis | 스트림 상태 |
| kinesisOpenShardCount | Kinesis | 열린 샤드 수 |
| kinesisRetentionHours | Kinesis | 데이터 보존 시간 (시간) |
| kinesisEncryptionType | Kinesis | 암호화 유형 |
| kinesisStreamMode | Kinesis | 스트림 모드 (PROVISIONED / ON_DEMAND) |
| mskClusterArn | MSK | 클러스터 ARN |
| mskClusterName | MSK | 클러스터 이름 |
| mskClusterState | MSK | 클러스터 상태 |
| mskKafkaVersion | MSK | Kafka 버전 |
| mskBrokerNodeCount | MSK | 브로커 노드 수 |
| mskStorageMode | MSK | 스토리지 모드 |
| sfnStateMachineArn | Step Functions | 상태 머신 ARN |
| sfnStateMachineName | Step Functions | 상태 머신 이름 |
| sfnType | Step Functions | 유형 (STANDARD / EXPRESS) |
| sfnCreationDate | Step Functions | 생성 일시 |
| xrayGroupName | X-Ray | 그룹 이름 |
| xrayGroupArn | X-Ray | 그룹 ARN |
| xrayFilterExpression | X-Ray | 필터 표현식 |
| xrayInsightsEnabled | X-Ray | Insights 활성화 여부 |
| budgetName | FinOps | 예산 이름 |
| budgetType | FinOps | 예산 유형 (COST / USAGE 등) |
| budgetLimitAmount | FinOps | 예산 한도 금액 |
| budgetLimitUnit | FinOps | 예산 단위 (USD 등) |
| budgetTimeUnit | FinOps | 예산 기간 단위 (MONTHLY 등) |
| costAnomalyId | FinOps | 비용 이상 항목 ID |
| costAnomalySeverity | FinOps | 이상 심각도 |
| costAnomalyImpact | FinOps | 이상 비용 영향 금액 |
| costAnomalyStatus | FinOps | 이상 상태 |
| costAnomalyService | FinOps | 이상 발생 서비스 |
| ebsVolumeId | EBS | 볼륨 ID |
| ebsVolumeType | EBS | 볼륨 유형 (gp3 / io2 등) |
| ebsVolumeState | EBS | 볼륨 상태 |
| ebsAvailabilityZone | EBS | 가용 영역 |
| ebsSizeGb | EBS | 볼륨 크기 (GB) |
| ebsIops | EBS | IOPS |
| ebsThroughputMbps | EBS | 처리량 (MB/s) |
| ebsEncrypted | EBS | 암호화 여부 |
| ebsSnapshotId | EBS | 스냅샷 ID |
| ebsAttachmentCount | EBS | 연결된 인스턴스 수 |
| efsFileSystemId | EFS | 파일 시스템 ID |
| efsFileSystemArn | EFS | 파일 시스템 ARN |
| efsLifeCycleState | EFS | 라이프사이클 상태 |
| efsPerformanceMode | EFS | 성능 모드 (generalPurpose / maxIO) |
| efsThroughputMode | EFS | 처리량 모드 |
| efsEncrypted | EFS | 암호화 여부 |
| efsSizeBytes | EFS | 사용 중인 용량 (bytes) |
| efsProvisionedThroughputInMibps | EFS | 프로비저닝된 처리량 (MiB/s) |
| apiGatewayRestApiId | API GW | REST API ID |
| apiGatewayRestApiName | API GW | REST API 이름 |
| apiGatewayRestApiEndpointType | API GW | 엔드포인트 유형 (REGIONAL / EDGE / PRIVATE) |
| apiGatewayRestApiProtocol | API GW | 프로토콜 |
| apiGatewayRestApiCreatedDate | API GW | 생성 일시 |
| apiGatewayRestApiVersion | API GW | API 버전 |
| apiGatewayV2ApiId | API GW | HTTP/WebSocket API ID |
| apiGatewayV2ApiName | API GW | HTTP/WebSocket API 이름 |
| apiGatewayV2ProtocolType | API GW | 프로토콜 유형 (HTTP / WEBSOCKET) |
| apiGatewayV2ApiEndpoint | API GW | API 엔드포인트 URL |
| apiGatewayV2RouteSelectionExpression | API GW | 라우트 선택 표현식 |
| apiGatewayV2CreatedDate | API GW | 생성 일시 |
| cloudfrontDistributionId | CloudFront | 배포 ID |
| cloudfrontDistributionArn | CloudFront | 배포 ARN |
| cloudfrontDomainName | CloudFront | 배포 도메인 이름 |
| cloudfrontStatus | CloudFront | 배포 상태 |
| cloudfrontEnabled | CloudFront | 배포 활성화 여부 |
| cloudfrontPriceClass | CloudFront | 가격 등급 |
| cloudfrontHttpVersion | CloudFront | HTTP 버전 |
| wafWebAclId | WAF | WebACL ID |
| wafWebAclArn | WAF | WebACL ARN |
| wafWebAclName | WAF | WebACL 이름 |
| wafWebAclDescription | WAF | WebACL 설명 |
| wafWebAclScope | WAF | 적용 범위 (REGIONAL / CLOUDFRONT) |
| wafWebAclCapacity | WAF | WebACL 용량 단위(WCU) 사용량 |
| shieldProtectionId | Shield | 보호 항목 ID |
| shieldProtectionArn | Shield | 보호 항목 ARN |
| shieldProtectionName | Shield | 보호 항목 이름 |
| shieldProtectedResourceArn | Shield | 보호된 리소스 ARN |
| inspector2FindingArn | Inspector2 | 발견 항목 ARN |
| inspector2FindingTitle | Inspector2 | 발견 항목 제목 |
| inspector2Severity | Inspector2 | 심각도 (CRITICAL / HIGH / MEDIUM / LOW) |
| inspector2Status | Inspector2 | 상태 (ACTIVE / SUPPRESSED / CLOSED) |
| inspector2ResourceType | Inspector2 | 영향받는 리소스 유형 |
| redshiftClusterIdentifier | Redshift | 클러스터 식별자 |
| redshiftClusterNamespaceArn | Redshift | 네임스페이스 ARN |
| redshiftNodeType | Redshift | 노드 유형 |
| redshiftClusterStatus | Redshift | 클러스터 상태 |
| redshiftClusterVersion | Redshift | 클러스터 버전 |
| redshiftNumberOfNodes | Redshift | 노드 수 |
| redshiftEncrypted | Redshift | 암호화 여부 |
| redshiftEndpoint | Redshift | 연결 엔드포인트 |
| opensearchDomainName | OpenSearch | 도메인 이름 |
| opensearchDomainArn | OpenSearch | 도메인 ARN |
| opensearchEngineVersion | OpenSearch | 엔진 버전 |
| opensearchEndpoint | OpenSearch | 엔드포인트 URL |
| opensearchInstanceType | OpenSearch | 인스턴스 유형 |
| opensearchInstanceCount | OpenSearch | 인스턴스 수 |
| opensearchVpcId | OpenSearch | VPC ID |
| opensearchDomainProcessing | OpenSearch | 처리 중 여부 (변경 적용 중) |
| organizationsAccountId | Organizations | 계정 ID |
| organizationsAccountName | Organizations | 계정 이름 |
| organizationsAccountEmail | Organizations | 계정 이메일 |
| organizationsAccountStatus | Organizations | 계정 상태 (ACTIVE / SUSPENDED) |
| organizationsAccountJoinedMethod | Organizations | 가입 방식 (INVITED / CREATED) |
| organizationsAccountJoinedTimestamp | Organizations | 가입 일시 |
| controlTowerLandingZoneArn | ControlTower | 랜딩 존 ARN |
| controlTowerLandingZoneName | ControlTower | 랜딩 존 이름 |
| controlTowerLandingZoneStatus | ControlTower | 랜딩 존 상태 |
| controlTowerLatestAvailableVersion | ControlTower | 사용 가능한 최신 버전 |
| controlTowerLandingZoneVersion | ControlTower | 현재 적용된 버전 |
