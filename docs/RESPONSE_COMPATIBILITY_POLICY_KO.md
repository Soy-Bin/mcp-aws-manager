# MCP 응답 호환성 정책

이 문서는 `mcp-aws-manager`의 MCP 도구 응답에 대한 호환성 계약을 정의합니다.

## 표준 계약

- 스키마 파일: `schemas/mcp-tool-response.schema.json`
- 런타임 필드:
  - `meta.schemaVersion`
  - `meta.compatibility`
  - `meta.responseType`
- 전달 채널:
  - `structuredContent` (기본 기계 판독 계약)
  - `content[].text` (폴백 클라이언트를 위한 JSON 미러)

## 버전 규칙

1. `schemaVersion`은 계약 의미가 변경될 때만 변경합니다.
2. 필드 추가는 하위 호환이며 클라이언트 변경을 요구하지 않습니다.
3. 필드 제거, 필드 타입 변경, 필수 필드 변경은 호환성 파괴 변경입니다.
4. 호환성 파괴 변경에는 다음이 필요합니다:
   - 새 `schemaVersion`
   - 릴리스 문서의 명시적 마이그레이션 노트
   - 최소 1개 릴리스 주기의 호환성 공지

## 호환성 문자열

- 현재 값: `text+structuredContent`
- 의미: 도구 응답이 텍스트 JSON 미러와 `structuredContent`를 모두 반환합니다.
- 정책:
  - 채널 중 하나라도 제거되거나 변경되면 `compatibility` 값도 변경해야 합니다.
  - 클라이언트 어댑터는 `structuredContent`를 우선 사용해야 합니다.

## Required Action 메타데이터 정책

`requiredActions[]`에는 다음 항목이 포함될 수 있습니다:

- `code`
- `message`
- `hint`
- `severity` (`low`/`medium`/`high`/`critical`)
- `owner`
- `autoFixable`

새 `code` 값 추가는 호환성 파괴 변경이 아닙니다. 기존 `code` 의미는 안정적으로 유지되어야 합니다.

## 클라이언트 가이드

- 먼저 `structuredContent`를 파싱하세요.
- 필요한 경우에만 `content[].text` JSON 파싱으로 폴백하세요.
- 알 수 없는 필드는 확장 가능 항목으로 취급하세요.
- 자동화 의사결정은 `ok`, `requiredActions`, `meta.schemaVersion`을 기준으로 게이팅하세요.
