# mcp-aws-manager 테스트 계획 (KO)

## 1) 목적

- Gateway-first 구조(`capabilities_summary`, `capabilities_detail`, `gateway_execute`)가 계약대로 동작하는지 검증합니다.
- READ/MUTATE 안전장치(입력 스키마 검증, `userConfirmation`, 정책 게이트)가 실제로 강제되는지 검증합니다.
- 인증/접속 경로(Profile/AssumeRole/OIDC, SSM/PEM SSH/Bastion/ProxyJump)가 운영 시나리오에서 재현 가능한지 검증합니다.
- npm 배포 전후(로컬/패키지/퍼블리시) 품질 기준을 명확히 합니다.

## 2) 범위

- 대상 바이너리: `mcp-aws-manager`, `mcp-aws-manager-mcp`
- 대상 계약:
  - Gateway 3-tool 노출
  - `operationId` 카탈로그 기반 라우팅
  - 정규화 응답 계약(`ok/error/summary/records/requiredActions/guidance/meta`)
- 대상 기능:
  - Discovery(기본/상세)
  - Mutation(EC2/ECS/ASG/RDS/EKS)
  - Governance/Integration/Incident
  - AI/ML read(`discover.list_bedrock_endpoints`, `discover.list_sagemaker_endpoints`)

## 3) 테스트 환경

- Node.js: `>=18`
- OS:
  - Windows (PowerShell)
  - Linux/macOS (선택, 회귀 확인용)
- AWS 계정:
  - 최소 1개 sandbox 계정
  - 가능하면 Organizations fan-out 테스트용 멀티 계정
- 인증 샘플:
  - Profile(SSO 또는 Access Key)
  - AssumeRole(`orgRoleName`)
  - OIDC/WebIdentity

## 4) 단계별 실행 계획

### Phase A. 정적/기본 검증 (로컬)

1. 인코딩/기본 스크립트
   - `npm run lint:encoding`
2. 클라이언트 연동 스모크
   - `npm run smoke:clients`
   - `npm run smoke:clients:strict`
3. 기대 결과
   - 치명 오류 없음
   - gateway 3-tool 기반 호출 루프 정상

### Phase B. Gateway 계약 검증

1. tools/list 노출 확인
   - 기대: `capabilities_summary`, `capabilities_detail`, `gateway_execute`만 노출
2. 카탈로그/상세/실행 루프
   - `capabilities_summary` -> `operationId` 목록 확인
   - `capabilities_detail` -> `inputSchemaJson`, `requiredFields` 확인
   - `gateway_execute` -> 동일 `operationId` 실행
3. 부정 케이스
   - 미등록 `operationId`
   - 필수 인자 누락/타입 오류
4. 기대 결과
   - 모두 정규화 응답 계약으로 반환
   - 검증 실패 시 실행이 차단되고 `requiredActions`가 채워짐

### Phase C. READ/MUTATE 정책 검증

1. READ surface에서 mutation 차단
2. MUTATE에서 `userConfirmation=no` 차단
3. MUTATE에서 `userConfirmation=yes` + DryRun-first 경로 확인
4. `enterprisePolicyPath` 위반 케이스 차단 확인
5. 기대 결과
   - 정책/승인 실패 시 변경 미실행
   - 성공 시 변경 저널/후속 검증 경로 정상

### Phase D. 인증/접속 경로 검증

1. Auth
   - Profile
   - AssumeRole fan-out(`orgRoleName`)
   - OIDC/WebIdentity
2. Runtime collection path
   - SSM
   - manual list + PEM SSH
   - Bastion/ProxyJump 경유 SSH
3. 기대 결과
   - 인증 실패 시 정규화 오류 + actionable guidance
   - 경유 접속 경로에서 런타임 수집 성공/실패가 명확히 구분됨

### Phase E. 서비스 커버리지/심화 검증

1. 멀티서비스 인벤토리
   - EC2/Lambda/ALB/ASG/RDS/ElastiCache/Route53/VPC/ECS/EKS/S3/IAM/KMS/CloudWatch 등
2. 애플리케이션 분석 레이어
   - API exposure, managed service health, incident linkage
3. AI/ML read
   - `discover.list_bedrock_endpoints`
   - `discover.list_sagemaker_endpoints`
4. 기대 결과
   - 서비스별 depth/필드가 문서 계약과 일치
   - AI/ML read가 별도 payload로 안정 반환

### Phase F. E2E 시나리오 검증

1. AWS 시나리오 실행
   - `npm run e2e:aws -- --profile <profile> --region <region> --out-dir ./.e2e-aws`
   - `npm run e2e:aws:strict -- --profile <profile> --region <region>`
2. 거버넌스 체인/아티팩트
   - 리포트/증적 파일 생성
   - governance verify(strict) 성공
3. 기대 결과
   - strict 기준 통과
   - 실패 시 재현 가능한 로그/아티팩트 확보

### Phase G. 패키징/배포 검증

1. 퍼블리시 전
   - `npm pack`
   - tarball을 깨끗한 폴더에 설치 후 smoke/e2e 핵심 재실행
2. 퍼블리시 전략
   - `next` 태그 카나리 퍼블리시 -> 설치 검증 -> `latest` 승격
3. 기대 결과
   - 패키지 누락/엔트리포인트 오류 없음
   - 설치 후 gateway 계약 동일 동작

## 5) 테스트 케이스 체크리스트 (핵심)

| ID | 항목 | 자연어 요청 예시 | 입력/조건 | 기대 결과 | 현재 상태 (2026-03-08) |
|---|---|---|---|---|---|
| TC-GW-001 | tools/list 노출 | `사용 가능한 도구 목록을 보여줘.` | `mcp-aws-manager-mcp --surface all` | gateway 3-tool만 노출 | 미실행 |
| TC-GW-002 | summary->detail->execute | `현재 가능한 operationId를 보고, 하나 골라 상세 후 실행해줘.` | 유효 `operationId` | detail 스키마 확인 후 실행 성공 | 미실행 |
| TC-GW-003 | invalid operationId | `operationId=mutate.unknown_action 으로 실행해줘.` | 미등록 `operationId` | 정규화 오류 + `requiredActions` | 미실행 |
| TC-GW-004 | schema validation | `EC2 시작 실행해줘. 인스턴스 ID는 비워둘게.` | 필수 인자 누락 | 실행 차단 + `VALIDATION_ERROR` 계열 응답 | 미실행 |
| TC-MUT-001 | mutate 거부 | `EC2 중지해줘. 그런데 승인(no)으로 처리해.` | `userConfirmation=no` | 변경 미실행 | 통과 (`e2e:aws:strict` change_confirmation_gate_missing) |
| TC-MUT-002 | mutate 승인 | `EC2 시작 작업을 승인(yes)하고 진행해줘.` | `userConfirmation=yes` | 정책 통과 시 실행 | 통과 (`e2e:aws:strict` change_confirmation_gate_yes) |
| TC-AUTH-001 | OIDC auth | `OIDC 자격증명으로 discovery랑 mutate 둘 다 검증해줘.` | WebIdentity 환경 | discover/mutate 경로 인증 성공 | 미실행 |
| TC-NET-001 | Bastion/ProxyJump | `프라이빗 서버를 bastion 경유로 런타임 수집해줘.` | private 대상 서버 | 경유 SSH 수집 성공 또는 명확한 실패 가이드 | 미실행 |
| TC-AIML-001 | Bedrock read | `Bedrock 엔드포인트 상태와 지표를 조회해줘.` | `discover.list_bedrock_endpoints` | endpoint + metrics 반환 | 미실행 |
| TC-AIML-002 | SageMaker read | `SageMaker 엔드포인트 상태를 조회해줘.` | `discover.list_sagemaker_endpoints` | endpoint 상태 반환 | 미실행 |
| TC-PKG-001 | npm pack 설치 | `배포 전에 pack 파일로 설치 테스트해줘.` | tarball 기반 설치 | bin/문서/스크립트 정상 포함 | 통과 (`npm pack` + `pack-test` 설치/실행 검증) |
| TC-PUB-001 | 카나리 배포 | `next 태그로 먼저 배포하고 설치 검증해줘.` | `next` 설치 검증 | `latest` 승격 가능 상태 | 미실행 |

## 6) 합격 기준 (Exit Criteria)

- `smoke:clients:strict` 통과: 부분통과 (설치 클라이언트 `codex,cursor` 기준 통과 / 전체 5클라이언트 기준은 미설치 클라이언트로 미충족)
- `e2e:aws:strict` 통과(또는 실패 원인/조치 계획 문서화): 통과 (8/8)
- Gateway 계약/정규화 응답 계약 위반 0건: 부분확인 (`e2e` 기준 핵심 계약 확인, GW-001~004 직접 케이스는 미실행)
- 정책 위반/미승인 mutate 실행 0건: 통과 (`change_confirmation_gate_*`, `enterprise_policy_*` 시나리오 통과)
- `npm pack` 설치 검증 통과: 통과 (tarball 생성/설치/실행 검증 완료)
- 카나리(`next`) 설치 검증 통과 후 `latest` 승격: 미실행

## 7) 산출물

- 테스트 실행 로그
- `.tmp-smoke-report-escalated.json`
- `.tmp-smoke-report-strict-escalated.json`
- `.tmp-smoke-codex-cursor-escalated.json`
- `.tmp-pack-smoke-strict.json`
- `.tmp-pack-doctor.txt`
- `.e2e-aws/` 아티팩트
- `.e2e-aws-strict/` 아티팩트
- `.e2e-aws-pack-strict/` 아티팩트
- 릴리스 체크리스트(카나리 결과 + 승격 판단)

## 8) 현재 판정 (2026-03-08)

- 개발 단계 자동 테스트는 핵심 항목 통과 (`lint:encoding`, `e2e:aws`, `e2e:aws:strict`, `npm pack`, 설치형 실행 검증).
- 배포 전 최종 완료를 위해 남은 항목:
  - GW-001~004 직접 실행 검증
  - OIDC/Bastion/ProxyJump/AI-ML 직접 케이스 검증
  - `next` 카나리 배포 후 설치 검증
