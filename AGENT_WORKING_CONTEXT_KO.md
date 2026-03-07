# Agent Working Context (KO)

이 문서는 에이전트가 이 저장소를 빠르게 이해하고, 구현 방향을 흔들지 않도록 하기 위한 작업 기준 문서입니다.

## 1) 프로젝트 성격

- `mcp-aws-manager`는 범용 AWS API 래퍼가 아니라 운영 워크플로우 중심 MCP입니다.
- 도구 노출은 Gateway-First 모델을 유지합니다.
- 핵심 목표:
  - 에이전트 도구 인식률 유지 (`operationId + inputSchema` 기반)
  - 세션 컨텍스트 점유 최소화 (`tools/list` 3개)

## 2) 절대 원칙 (Invariants)

- `tools/list`는 아래 3개만 노출:
  - `capabilities_summary`
  - `capabilities_detail`
  - `gateway_execute`
- 실행 경로는 SDK/API 직접 호출을 기본으로 유지합니다.
- MUTATE는 반드시 아래 게이트를 거칩니다.
  - 스키마 검증
  - `userConfirmation` 확인
  - enterprise policy 검사
- 응답 계약은 정규화 구조를 유지합니다.
  - `ok / error / summary / records / requiredActions / guidance / meta`

## 3) 에이전트 호출 루프

1. `capabilities_summary`로 `operationId` 후보 확인
2. `capabilities_detail`로 해당 operation의 `inputSchema`/필수값 확인
3. `gateway_execute`로 실행

`gateway_execute`는 검증 실패 시 실행하지 않고 `requiredActions`를 반환해야 합니다.

## 4) 현재 operationId 카탈로그 (구현 기준)

### Discovery

- `discover.aws_inventory_basic`
- `discover.aws_inventory_advanced`
- `discover.aws_inventory_summary`
- `discover.aws_inventory_detail`
- `discover.list_bedrock_endpoints`
- `discover.list_sagemaker_endpoints`

### System / Governance

- `system.get_server_runtime`
- `governance.verify_chain`
- `system.cli_help`

### Mutation

- `mutate.ec2_start_instances`
- `mutate.ec2_stop_instances`
- `mutate.ec2_reboot_instances`
- `mutate.ec2_apply_instance_profile`
- `mutate.ec2_rollback_last_change`
- `mutate.ecs_update_service_desired_count`
- `mutate.asg_set_desired_capacity`
- `mutate.rds_start_instances`
- `mutate.rds_stop_instances`
- `mutate.rds_reboot_instances`
- `mutate.eks_update_nodegroup_scaling`

## 5) records[] 해석 규칙

- `records[]` 필드는 모두 optional입니다.
- `resourceType`를 먼저 보고 도메인 필드를 해석합니다.
- 도메인 외 필드는 `null` 또는 생략될 수 있습니다.
- 전수 필드 목록(292개)은 다음 문서를 참조합니다.
  - `RECORDS_FIELD_REFERENCE_KO.md`

## 6) 변경 시 필수 점검

- operation 추가/삭제/이름변경 시:
  - `capabilities_summary`/`capabilities_detail`/`gateway_execute` 동기화
  - 문서 카탈로그 동기화 (`README*`, 설계/차별화 문서)
- 응답 구조 변경 시:
  - `RESPONSE_COMPATIBILITY_POLICY.md`
  - `schemas/mcp-tool-response.schema.json`
  - `TEST_PLAN_KO.md` 케이스
- 배포 전:
  - `lint:encoding`, `smoke`, `e2e:aws:strict`, `npm pack` 검증
