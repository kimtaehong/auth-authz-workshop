# 로컬 실행 매뉴얼

## 사전 준비
- Go 1.21+ (설치: https://go.dev/dl/)
- (선택) sqlite3 CLI — DB 내용 직접 확인용. Windows는 `winget install sqlite.sqlite`
  또는 DB Browser for SQLite(GUI) 사용 추천
- (선택) jq — curl 응답에서 토큰 뽑을 때. Windows는 `winget install jqlang.jq`
- Docker — `spire-vault-homework-v2` 과제에만 필요
- **Windows 사용자**: 이 문서의 curl 예제는 bash 문법입니다. Git Bash 또는 WSL
  사용을 권장합니다 (cmd/PowerShell은 따옴표 처리가 달라서 그대로 복붙하면 깨집니다)

## 스테이지 실행하기
```bash
git checkout stage-0-echo-basics   # 원하는 브랜치로 전환
go run main.go                      # :8080 에서 서버 실행
```
종료는 `Ctrl+C`.

## TODO 찾기
```bash
grep -n "TODO" main.go
```
각 스테이지마다 정확히 한 군데씩 있습니다. 주변 주석에 힌트가 적혀있습니다.

## 채우기 전/후 동작 차이 (일부러 이렇게 만들어둠)
| 스테이지 | TODO 채우기 전 | 채운 후 |
|---|---|---|
| stage-1 | 로그인이 항상 실패 (`Verify`가 무조건 false) | 정상 로그인 |
| stage-2 | 아무 문자열이나 토큰으로 넣어도 `/protected` 통과 | 위조/만료 토큰이 401로 막힘 |
| stage-3 | 아무 유저나 `/admin` 접근 가능 | admin role만 접근 가능 |
| stage-4 | 같은 부서 동료도 문서 열람 403 | 같은 부서면 열람 가능 |
| stage5-opa | `policy.rego`에 같은 부서 규칙 없음 → 동료도 403 | 규칙 추가 후 200 (Go 코드는 안 건드림) |

먼저 "채우기 전" 상태로 curl을 날려서 문제 상황을 직접 확인한 다음, 코드를
고치고 나서 다시 curl로 확인하는 순서를 추천합니다.

## 예시: stage-3 테스트
```bash
git checkout stage-3-rbac
go run main.go

# 다른 터미널에서
curl -X POST http://localhost:8080/register -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"pw"}'

TOKEN=$(curl -s -X POST http://localhost:8080/login -H "Content-Type: application/json" \
  -d '{"username":"alice","password":"pw"}' | jq -r .token)

curl -i http://localhost:8080/admin -H "Authorization: Bearer $TOKEN"
# TODO 채우기 전: 200 (alice는 admin이 아닌데 통과됨 -> 버그)
# TODO 채운 후:   403
```

## SPIRE/Vault 과제 (Docker 필요)
```bash
git checkout spire-vault-homework-v2
cat README.md          # 과제 요구사항 전체
./scripts/setup.sh     # Vault + SPIRE Server + Agent 자동 기동
docker compose logs -f spire-agent   # "Node attestation was successful" 확인되면 준비 완료
```
정리: `docker compose down -v`

⚠️ Agent가 몇 시간 이상 떠 있으면 재-attest 실패로 크래시할 수 있습니다 (정상 동작,
`ASSIGNMENT.md`에 이유 설명 있음). 이때는:
```bash
docker compose rm -sf spire-agent
./scripts/setup.sh
```

## 자주 겪는 문제
**포트 8080이 이미 사용 중**:
```bash
lsof -ti:8080 | xargs kill -9      # Windows(Git Bash)는 동일하게 동작
```

**DB를 초기화하고 싶을 때**: `rm workshop.db` 후 재실행
