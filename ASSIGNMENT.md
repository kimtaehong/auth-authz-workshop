# 과제: SPIFFE/SPIRE로 워크로드 신원 획득 + 검증

이 브랜치는 Vault(X.509 upstream CA) + SPIRE Server + SPIRE Agent를 docker-compose로
미리 구성해서 제공합니다. 여러분이 만들 것은 **이 인프라에 연결해서 X.509-SVID를
직접 받아오고 검증하는 클라이언트**입니다.

## 왜 Vault가 필요한가
SPIRE 자체도 자체 서명(self-signed) CA로 동작할 수 있지만, 실무에서는 보통 이미
운영 중인 PKI(Vault, 사내 CA 등)를 신뢰 루트로 재사용합니다. 이 구성에서는
Vault의 PKI 시크릿 엔진이 루트 CA 역할을 하고, SPIRE Server가 여기서 중간 CA를
발급받아 SVID(워크로드 신원 인증서)를 서명합니다.

## 아키텍처
```
Vault (PKI, dev mode)
  └─ SPIRE Server (Vault에서 중간 CA 서명받음)
       └─ SPIRE Agent (join_token으로 attest, Workload API 소켓 노출)
            └─ 여러분의 클라이언트 (Workload API로 X.509-SVID 요청)
```

## 실행 방법
```bash
./scripts/setup.sh
```
Vault PKI 설정 → SPIRE Server 기동(Vault에서 중간 CA 서명) → join token 생성 →
SPIRE Agent 기동까지 자동으로 진행됩니다.

정상 기동되면:
```bash
docker compose logs -f spire-agent
```
로그에 `Node attestation was successful`가 보이면 준비 완료입니다.

## ⚠️ 알려진 제한사항
`join_token` node attestor는 **1회성 부트스트랩용**입니다 (SPIRE 공식 문서에도
"주로 테스트용" 이라고 명시되어 있음). 이 구성에서는 Agent가 몇 시간 이상
떠 있으면 재attestation에 실패하며 크래시할 수 있습니다 (`PermissionDenied:
GetAuthorizedEntries` 에러 로그로 확인 가능). **이건 여러분 코드 문제가 아닙니다.**
이 경우 아래로 재기동하세요:
```bash
docker compose rm -sf spire-agent
./scripts/setup.sh   # 새 join token으로 agent만 다시 기동됨 (vault/server는 그대로)
```
(운영 환경에서는 k8s, aws, docker 같은 재attestation 가능한 attestor를 씁니다.
이번 과제 범위에서는 다루지 않습니다.)

## 여러분이 해야 할 것

### 1. 워크로드 등록
클라이언트 프로세스가 attest될 수 있도록 SPIRE Server에 엔트리를 등록해야 합니다:
```bash
docker compose exec spire-server /opt/spire/bin/spire-server entry create \
  -spiffeID spiffe://workshop.example/<여러분이-정할-이름> \
  -parentID spiffe://workshop.example/agent \
  -selector unix:uid:<여러분의 클라이언트 프로세스 UID>
```
- 클라이언트를 컨테이너로 띄운다면 그 컨테이너의 UID 기준으로 selector를 잡으세요.
- 호스트에서 직접 돌린다면(에이전트 소켓을 마운트/공유하는 방식) `id -u`로 확인한 UID를 쓰세요.
- selector는 `unix:uid`, `unix:gid`, `unix:path` 등을 조합할 수 있습니다 (SPIRE 공식 문서 참고).

### 2. 클라이언트 작성 (언어 자유)
**Go일 필요 없습니다.** SPIFFE Workload API는 언어 중립적인 gRPC 인터페이스이고,
공식/커뮤니티 클라이언트 라이브러리가 여러 언어로 있습니다:
- Go: `github.com/spiffe/go-spiffe/v2`
- Java: `io.spiffe:java-spiffe-core`
- Python: `py-spiffe`
- 또는 직접 gRPC로 Workload API를 호출해도 됩니다.

소켓 경로: `unix:///tmp/spire-agent/public/api.sock`
(docker-compose의 `spire-agent-socket` 볼륨을 여러분의 클라이언트 컨테이너에도
마운트하면 접근할 수 있습니다.)

### 3. 요구사항 (최소)
- [ ] Workload API에 연결해서 자신의 X.509-SVID를 받아온다
- [ ] 받은 SVID의 SPIFFE ID가 예상한 값과 일치하는지 확인한다
- [ ] 받은 trust bundle로 SVID 체인이 유효한지 검증한다 (만료/서명 확인)
- [ ] SVID를 출력하거나 로그로 남겨서 확인 가능하게 한다

### 4. 도전 과제 (선택)
- [ ] 두 개의 워크로드 엔트리를 만들고, 서로의 SVID로 mTLS 핸드셰이크를 직접 구현해본다
- [ ] SVID 자동 회전(rotation)을 스트리밍 API(`WatchX509SVID` / `FetchX509SVID` 스트림)로 관찰해본다
- [ ] 오늘 만든 JWT 기반 인증 서버의 `/protected`를, JWT 대신 이 SVID 기반 mTLS로 보호하도록 바꿔본다

## 제출물
- 클라이언트 소스 코드 (언어 무관)
- 실행 방법 (README 또는 주석)
- 실제로 SVID를 받아온 화면/로그 캡처 또는 텍스트 출력
