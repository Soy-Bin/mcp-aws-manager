# records[] Field Reference

- Source DOCX: `c:\Users\mybin\Downloads\mcp-aws-manager_records_필드레퍼런스.docx`
- Last Synced: `2026-03-08`
- Total Fields: `292`
- Total Domains: `41`
- Note: “30 domains” in the original document is based on the parent group, and the number of domains in this document is based on the specific label (distinct) that appears in the field table.

## Usage Rules

- All fields are optional.
- The domain fields included vary depending on `resourceType`.
- Fields unrelated to the domain may be `null` or omitted.
- The agent must first check `resourceType` and then interpret the domain field.

## Domain Index

| Domain | Field Count |
|---|---:|
| Common | 13 |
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

## Full Field List

| Field | Domain | Description |
|---|---|---|
| resourceType | Common | Resource type identifier (e.g. ec2, lambda, rds) |
| service | Common | AWS service name |
| resourceId | Common | Resource unique ID |
| profile | Common | AWS profile name |
| accountId | Common | AWS account ID |
| region | Common | AWS Region |
| instanceId | Common | Instance ID (common identifier based on EC2) |
| name | Common | Resource Name (Tag Name or Distinguished Name) |
| state | Common | Resource status value |
| platform | Common | OS platform (e.g. windows, linux) |
| manualInput | Common | Manual input flag |
| connectionMode | Common | Connection mode (ssm / ssh, etc.) |
| remediationStatus | Common | action status |
| privateIp | EC2/SSM | Private IP address |
| publicIp | EC2/SSM | public IP address |
| publicDns | EC2/SSM | Public DNS hostname |
| iamInstanceProfileArn | EC2/SSM | Associated IAM instance profile ARN |
| ssmManaged | EC2/SSM | Whether to be subject to SSM management (boolean) |
| ssmOnline | EC2/SSM | Whether SSM Agent is online (boolean) |
| ssmPingStatus | EC2/SSM | SSM ping status (Online/ConnectionLost, etc.) |
| ssmLastPingDateTime | EC2/SSM | Last SSM ping reception time |
| ssmAgentVersion | EC2/SSM | SSM Agent version |
| ssmPlatformName | EC2/SSM | SSM Base OS Name |
| ssmPlatformVersion | EC2/SSM | OS version based on SSM |
| sshHost | EC2/SSM | SSH connection host |
| sshUser | EC2/SSM | SSH connection user |
| sshPort | EC2/SSM | SSH port number |
| sshPemPath | EC2/SSM | PEM key file path |
| sshPemKeyName | EC2/SSM | PEM key name |
| runtimeSnapshotStatus | EC2/SSM | Runtime snapshot collection status |
| runtimeSnapshotCollectedAt | EC2/SSM | Runtime snapshot collection time |
| runtimeSnapshotOutput | EC2/SSM | Runtime snapshot original output (CPU, memory, disk, process) |
| runtimeSnapshotError | EC2/SSM | Runtime Snapshot Collection Error Message |
| lambdaFunctionName | Lambda | function name |
| lambdaFunctionArn | Lambda | function ARN |
| lambdaRuntime | Lambda | Runtime (e.g. nodejs18.x, python3.11) |
| lambdaHandler | Lambda | handler entry point |
| lambdaRole | Lambda | Execution role ARN |
| lambdaLastModified | Lambda | Last modified time |
| lambdaState | Lambda | Function status (Active / Inactive / Failed, etc.) |
| lambdaPackageType | Lambda | Package Type (Zip/Image) |
| lambdaTimeoutSec | Lambda | Timeout (seconds) |
| lambdaMemoryMb | Lambda | Memory Allocation (MB) |
| lambdaVpcConfigured | Lambda | Whether to connect to VPC (boolean) |
| albArn | ALB/TG | Load balancer ARN |
| albType | ALB/TG | LB type (application/network) |
| albScheme | ALB/TG | Scheme (internet-facing / internal) |
| albDnsName | ALB/TG | DNS name |
| albVpcId | ALB/TG | Associated VPC ID |
| albListenerPorts | ALB/TG | Listener port list |
| targetGroupArn | ALB/TG | Target group ARN |
| targetGroupType | ALB/TG | Destination type (instance/ip/lambda) |
| targetGroupPort | ALB/TG | target port |
| targetGroupProtocol | ALB/TG | Protocol (HTTP / HTTPS / TCP, etc.) |
| targetGroupVpcId | ALB/TG | Target group VPC ID |
| targetGroupLoadBalancers | ALB/TG | List of connected load balancers |
| asgName | ASG | Auto Scaling Group Name |
| asgDesiredCapacity | ASG | Target number of instances |
| asgMinSize | ASG | Minimum number of instances |
| asgMaxSize | ASG | Maximum number of instances |
| asgInstanceCount | ASG | Current number of running instances |
| asgLaunchTemplate | ASG | About linked launch templates |
| rdsIdentifier | RDS | DB instance identifier |
| rdsEngine | RDS | DB engine (mysql / postgres / aurora, etc.) |
| rdsEngineVersion | RDS | engine version |
| rdsStatus | RDS | instance state |
| rdsMultiAz | RDS | Multi-AZ deployment? |
| rdsEndpoint | RDS | connection endpoint |
| rdsStorageGb | RDS | Storage size (GB) |
| elasticacheClusterId | ElastiCache | Cluster ID |
| elasticacheEngine | ElastiCache | Engine (redis/memcached) |
| elasticacheEngineVersion | ElastiCache | engine version |
| elasticacheNodeType | ElastiCache | Node type |
| elasticacheStatus | ElastiCache | cluster status |
| elasticacheNumNodes | ElastiCache | number of nodes |
| route53ZoneId | Route53 | Hosting Zone ID |
| route53ZoneName | Route53 | domain name |
| route53PrivateZone | Route53 | Whether it is a private zone or not |
| route53RecordSetCount | Route53 | number of recordsets |
| route53CallerReference | Route53 | Zone creation unique reference value |
| vpcId | VPC | VPC ID |
| vpcCidr | VPC | CIDR block |
| vpcState | VPC | VPC status |
| vpcIsDefault | VPC | Is it a default VPC? |
| subnetId | VPC | subnet ID |
| subnetCidr | VPC | Subnet CIDR |
| subnetVpcId | VPC | VPC ID to which the subnet belongs |
| subnetAz | VPC | Availability Zone |
| subnetAvailableIps | VPC | Number of available IPs |
| securityGroupId | VPC | Security group ID |
| securityGroupVpcId | VPC | Security group VPC ID |
| securityGroupIngressCount | VPC | Number of inbound rules |
| securityGroupEgressCount | VPC | Number of outbound rules |
| ecsClusterArn | ECS | Cluster ARN |
| ecsClusterName | ECS | cluster name |
| ecsClusterStatus | ECS | cluster status |
| ecsClusterRunningTasks | ECS | Number of running tasks |
| ecsClusterPendingTasks | ECS | Number of waiting tasks |
| ecsClusterActiveServices | ECS | Number of active services |
| ecsServiceArn | ECS | Service ARN |
| ecsServiceName | ECS | service name |
| ecsServiceClusterArn | ECS | Cluster ARN to which the service belongs |
| ecsServiceDesiredCount | ECS | Target number of tasks |
| ecsServiceRunningCount | ECS | Number of running tasks |
| ecsServicePendingCount | ECS | Number of waiting tasks |
| ecsServiceLaunchType | ECS | Startup type (FARGATE/EC2) |
| eksClusterName | EKS | cluster name |
| eksClusterArn | EKS | Cluster ARN |
| eksVersion | EKS | Kubernetes version |
| eksStatus | EKS | cluster status |
| eksEndpoint | EKS | API server endpoint |
| eksPlatformVersion | EKS | EKS platform version |
| eksRoleArn | EKS | Cluster role ARN |
| s3BucketName | S3 | bucket name |
| s3BucketRegion | S3 | bucket region |
| s3CreationDate | S3 | Bucket creation date and time |
| iamRoleName | IAM | role name |
| iamRoleArn | IAM | Role ARN |
| iamRolePath | IAM | role path |
| iamRoleCreatedAt | IAM | Role creation date and time |
| iamRoleLastUsedAt | IAM | Role last used |
| kmsKeyId | KMS | key id |
| kmsKeyArn | KMS | key ARN |
| kmsKeyState | KMS | Key status (Enabled / Disabled / PendingDeletion, etc.) |
| kmsKeyManager | KMS | Key Manager (AWS/CUSTOMER) |
| kmsKeySpec | KMS | Key specifications (SYMMETRIC_DEFAULT, etc.) |
| secretName | Secrets | secret name |
| secretArn | Secrets | Secret ARN |
| secretRotationEnabled | Secrets | Whether auto rotation is enabled |
| secretLastRotatedDate | Secrets | Last rotation date and time |
| secretLastChangedDate | Secrets | Last change date |
| parameterName | SSM Param | parameter name |
| parameterType | SSM Param | Parameter type (String / SecureString / StringList) |
| parameterTier | SSM Param | Parameter Tier (Standard / Advanced) |
| parameterVersion | SSM Param | Parameter version number |
| parameterLastModifiedDate | SSM Param | Last modified date |
| cloudwatchAlarmName | CloudWatch | alarm name |
| cloudwatchAlarmArn | CloudWatch | Alarm ARN |
| cloudwatchAlarmState | CloudWatch | Alarm status (OK / ALARM / INSUFFICIENT_DATA) |
| cloudwatchAlarmNamespace | CloudWatch | Metric Namespace |
| cloudwatchAlarmMetricName | CloudWatch | Monitoring metric name |
| cloudwatchLogGroupName | CloudWatch | log group name |
| cloudwatchLogGroupArn | CloudWatch | Log group ARN |
| cloudwatchLogGroupStoredBytes | CloudWatch | Number of log bytes stored |
| cloudwatchLogGroupRetentionDays | CloudWatch | Log retention period (days) |
| cloudwatchLogGroupMetricFilterCount | CloudWatch | Number of metric filters |
| cloudtrailTrailName | CloudTrail | trail name |
| cloudtrailTrailArn | CloudTrail | Trail ARN |
| cloudtrailHomeRegion | CloudTrail | Home Region |
| cloudtrailMultiRegion | CloudTrail | Multi-region? |
| configRecorderName | Config | recorder name |
| configRecorderStatus | Config | recorder status |
| configDeliveryChannelName | Config | Delivery channel name |
| configAllSupported | Config | Whether the entire resource type is recorded? |
| ecrRepositoryName | ECR | repository name |
| ecrRepositoryArn | ECR | Repository ARN |
| ecrImageTagMutability | ECR | Whether image tags can be changed (MUTABLE / IMMUTABLE) |
| ecrScanOnPush | ECR | Automatic scanning on push? |
| ecrImageCount | ECR | Number of stored images |
| dynamodbTableName | DynamoDB | table name |
| dynamodbTableArn | DynamoDB | table ARN |
| dynamodbTableStatus | DynamoDB | table state |
| dynamodbBillingMode | DynamoDB | Billing mode (PAY_PER_REQUEST / PROVISIONED) |
| dynamodbItemCount | DynamoDB | Number of items (approximation) |
| dynamodbTableSizeBytes | DynamoDB | Table size (bytes) |
| snsTopicArn | SNS | Topic ARN |
| snsTopicName | SNS | Topic name |
| sqsQueueName | SQS | queue name |
| sqsQueueUrl | SQS | Queue URL |
| sqsQueueArn | SQS | Q ARN |
| sqsVisibilityTimeoutSec | SQS | Visibility timeout (seconds) |
| eventbridgeBusName | EventBridge | event bus name |
| eventbridgeBusArn | EventBridge | Event Bus ARN |
| acmCertificateArn | ACM | Certificate ARN |
| acmDomainName | ACM | domain name |
| acmCertificateStatus | ACM | certificate status |
| acmCertificateType | ACM | Certificate type (AMAZON_ISSUED / IMPORTED) |
| acmNotBefore | ACM | Valid start date and time |
| acmNotAfter | ACM | expiration date |
| acmIssuedAt | ACM | Date of issue |
| acmKeyAlgorithm | ACM | key algorithm |
| acmInUseByCount | ACM | Number of connected resources |
| kinesisStreamName | Kinesis | stream name |
| kinesisStreamArn | Kinesis | Stream ARN |
| kinesisStreamStatus | Kinesis | stream state |
| kinesisOpenShardCount | Kinesis | Number of open shards |
| kinesisRetentionHours | Kinesis | Data retention time (hours) |
| kinesisEncryptionType | Kinesis | encryption type |
| kinesisStreamMode | Kinesis | Stream mode (PROVISIONED / ON_DEMAND) |
| mskClusterArn | MSK | Cluster ARN |
| mskClusterName | MSK | cluster name |
| mskClusterState | MSK | cluster status |
| mskKafkaVersion | MSK | Kafka version |
| mskBrokerNodeCount | MSK | Number of Broker Nodes |
| mskStorageMode | MSK | storage mode |
| sfnStateMachineArn | Step Functions | State machine ARN |
| sfnStateMachineName | Step Functions | state machine name |
| sfnType | Step Functions | Type (STANDARD / EXPRESS) |
| sfnCreationDate | Step Functions | Creation date and time |
| xrayGroupName | X-Ray | group name |
| xrayGroupArn | X-Ray | Group ARN |
| xrayFilterExpression | X-Ray | filter expression |
| xrayInsightsEnabled | X-Ray | Whether Insights is enabled or not |
| budgetName | FinOps | budget name |
| budgetType | FinOps | Budget type (COST/USAGE, etc.) |
| budgetLimitAmount | FinOps | Budget limit amount |
| budgetLimitUnit | FinOps | Budget units (USD, etc.) |
| budgetTimeUnit | FinOps | Budget period units (MONTHLY, etc.) |
| costAnomalyId | FinOps | Cost anomaly item ID |
| costAnomalySeverity | FinOps | Abnormality severity |
| costAnomalyImpact | FinOps | Abnormal cost impact amount |
| costAnomalyStatus | FinOps | abnormal state |
| costAnomalyService | FinOps | Error occurred service |
| ebsVolumeId | EBS | volume id |
| ebsVolumeType | EBS | Volume type (gp3/io2, etc.) |
| ebsVolumeState | EBS | volume status |
| ebsAvailabilityZone | EBS | Availability Zone |
| ebsSizeGb | EBS | Volume size (GB) |
| ebsIops | EBS | IOPS |
| ebsThroughputMbps | EBS | Throughput (MB/s) |
| ebsEncrypted | EBS | Encrypted or not? |
| ebsSnapshotId | EBS | Snapshot ID |
| ebsAttachmentCount | EBS | Number of connected instances |
| efsFileSystemId | EFS | file system ID |
| efsFileSystemArn | EFS | File system ARN |
| efsLifeCycleState | EFS | Lifecycle status |
| efsPerformanceMode | EFS | Performance mode (generalPurpose / maxIO) |
| efsThroughputMode | EFS | Throughput mode |
| efsEncrypted | EFS | Encrypted or not? |
| efsSizeBytes | EFS | Capacity in use (bytes) |
| efsProvisionedThroughputInMibps | EFS | Provisioned throughput (MiB/s) |
| apiGatewayRestApiId | API GW | REST API ID |
| apiGatewayRestApiName | API GW | REST API name |
| apiGatewayRestApiEndpointType | API GW | Endpoint type (REGIONAL / EDGE / PRIVATE) |
| apiGatewayRestApiProtocol | API GW | protocol |
| apiGatewayRestApiCreatedDate | API GW | Creation date and time |
| apiGatewayRestApiVersion | API GW | API version |
| apiGatewayV2ApiId | API GW | HTTP/WebSocket API ID |
| apiGatewayV2ApiName | API GW | HTTP/WebSocket API name |
| apiGatewayV2ProtocolType | API GW | Protocol Type (HTTP/WEBSOCKET) |
| apiGatewayV2ApiEndpoint | API GW | API endpoint URL |
| apiGatewayV2RouteSelectionExpression | API GW | Route selection expression |
| apiGatewayV2CreatedDate | API GW | Creation date and time |
| cloudfrontDistributionId | CloudFront | Deployment ID |
| cloudfrontDistributionArn | CloudFront | Deployment ARN |
| cloudfrontDomainName | CloudFront | Distribution domain name |
| cloudfrontStatus | CloudFront | deployment status |
| cloudfrontEnabled | CloudFront | Deployment enabled? |
| cloudfrontPriceClass | CloudFront | price tier |
| cloudfrontHttpVersion | CloudFront | HTTP version |
| wafWebAclId | WAF | WebACL ID |
| wafWebAclArn | WAF | WebACL ARN |
| wafWebAclName | WAF | WebACL name |
| wafWebAclDescription | WAF | WebACL Description |
| wafWebAclScope | WAF | Scope of application (REGIONAL / CLOUDFRONT) |
| wafWebAclCapacity | WAF | WebACL capacity unit (WCU) usage |
| shieldProtectionId | Shield | Protected Item ID |
| shieldProtectionArn | Shield | Protected Entry ARN |
| shieldProtectionName | Shield | Protected item name |
| shieldProtectedResourceArn | Shield | Protected resource ARN |
| inspector2FindingArn | Inspector2 | Found item ARN |
| inspector2FindingTitle | Inspector2 | Found item title |
| inspector2Severity | Inspector2 | Severity (CRITICAL / HIGH / MEDIUM / LOW) |
| inspector2Status | Inspector2 | Status (ACTIVE / SUPPRESSED / CLOSED) |
| inspector2ResourceType | Inspector2 | Affected Resource Types |
| redshiftClusterIdentifier | Redshift | cluster identifier |
| redshiftClusterNamespaceArn | Redshift | Namespace ARN |
| redshiftNodeType | Redshift | node type |
| redshiftClusterStatus | Redshift | cluster status |
| redshiftClusterVersion | Redshift | cluster version |
| redshiftNumberOfNodes | Redshift | number of nodes |
| redshiftEncrypted | Redshift | Encrypted or not? |
| redshiftEndpoint | Redshift | connection endpoint |
| opensearchDomainName | OpenSearch | domain name |
| opensearchDomainArn | OpenSearch | Domain ARN |
| opensearchEngineVersion | OpenSearch | engine version |
| opensearchEndpoint | OpenSearch | Endpoint URL |
| opensearchInstanceType | OpenSearch | instance type |
| opensearchInstanceCount | OpenSearch | number of instances |
| opensearchVpcId | OpenSearch | VPC ID |
| opensearchDomainProcessing | OpenSearch | Processing (applying changes) |
| organizationsAccountId | Organizations | account ID |
| organizationsAccountName | Organizations | account name |
| organizationsAccountEmail | Organizations | account email |
| organizationsAccountStatus | Organizations | Account status (ACTIVE / SUSPENDED) |
| organizationsAccountJoinedMethod | Organizations | How to sign up (INVITED / CREATED) |
| organizationsAccountJoinedTimestamp | Organizations | Registration date and time |
| controlTowerLandingZoneArn | ControlTower | Landing Zone ARN |
| controlTowerLandingZoneName | ControlTower | Landing zone name |
| controlTowerLandingZoneStatus | ControlTower | Landing zone status |
| controlTowerLatestAvailableVersion | ControlTower | Latest version available |
| controlTowerLandingZoneVersion | ControlTower | Currently applied version |
