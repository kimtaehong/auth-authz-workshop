# Auth/Authz 워크숍 — 실습 저장소

Go + Echo로 인증/인가 서버를 직접 만들어보는 실습입니다. 브랜치별로 순서대로
진행하며, 각 단계마다 핵심 개념 하나씩을 직접 채워봅니다.

## 시작하기
```bash
git checkout stage-0-echo-basics
go run main.go
```

## 브랜치 순서
| 브랜치 | 배우는 것 |
|---|---|
| `stage-0-echo-basics` | Go 기본 문법, Echo로 첫 서버 |
| `stage-1-idpw` | ID/PW 인증 (GORM + SQLite + bcrypt) |
| `stage-2-jwt` | JWT 발급/검증 |
| `stage-2b-jwt-rs256` | (보너스) HS256 vs RS256 비교 |
| `stage-3-rbac` | 역할 기반 인가 (RBAC) |
| `stage-4-abac` | 속성 기반 인가 (ABAC) |
| `stage5-opa` | (시간 여유 시) ABAC를 OPA(Rego)로 재구현 |
| `spire-vault-homework-v2` | (과제) SPIFFE/SPIRE로 워크로드 신원 다루기 |

각 브랜치의 `main.go`에는 `TODO` 주석이 있는 부분이 있습니다. 그 부분을 직접
채워야 그 단계가 온전히 동작합니다. 채우기 전에는 일부러 허점이 있는 상태로
동작하니, 먼저 그 상태로 실행/테스트해보고 왜 문제인지 확인한 다음 채워보세요.

자세한 실행 방법은 `MANUAL.md`를 참고하세요.
