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
       └─ SPIRE Agent (join_token으로 인증하고, Workload API 소켓 생성)
            └─ 클라이언트를 개발해서 SPIRE Agent 를 통해 생성된 Workload API 를 호출해서 X.509-SVID 요청
```

## 실행 방법
```bash
./scripts/setup.sh
```
Vault PKI 설정 → SPIRE Server 기동(Vault에서 중간 CA 서명) → join token 생성 →
SPIRE Agent 기동까지 자동으로 진행됩니다.

⚠️ **`docker compose up`을 직접 실행하지 마세요.** Vault PKI 설정이 끝나기 전에
SPIRE Server가 뜨면, Vault에 중간 CA 서명을 요청하다 실패하면서 컨테이너가 곧바로
크래시합니다. 반드시 `./scripts/setup.sh`로 순서를 맞춰서 기동하세요.

정상 기동되면:
```bash
docker compose logs -f spire-agent
```
로그에 `Node attestation was successful`가 보이면 준비 완료입니다.

## 문제 발생시 읽어보기
`join_token` node attestor는 **1회성 부트스트랩용**입니다 (SPIRE 공식 문서에도 "주로 테스트용" 이라고 명시되어 있음). 이 구성에서는 Agent가 몇 시간 이상 떠 있으면 재인증에 실패하며 에이전트가 종료 될 수 있습니다 (`PermissionDenied: GetAuthorizedEntries` 에러 로그로 확인 가능).
**이건 코드 문제가 아닙니다.**
이 경우 아래로 재기동하세요:
```bash
docker compose rm -sf spire-agent
./scripts/setup.sh   # 새 join token으로 agent만 다시 기동됨 (vault/server는 그대로)
```
(운영 환경에서는 k8s, aws, docker 같은 재인증 가능한 방식을 사용합니다. 다만 이번 과제 범위에서는 다루지 않습니다.)

## 해야 할 것

### 1. 워크로드 등록
여러분들이 만든 프로그램이 인증 될 수 있도록 SPIRE Server에 워크로드를 등록해야 합니다:
```bash
docker compose exec spire-server /opt/spire/bin/spire-server entry create \
  -spiffeID spiffe://workshop.example/<이름> \
  -parentID spiffe://workshop.example/agent \
  -selector unix:uid:<여러분의 클라이언트 프로세스 UID>
```
- 클라이언트를 도커 컨테이너로 띄운다면 그 도커 컨테이너의 UID 기준으로 selector를 잡으세요.
- 호스트에서 직접 돌린다면(에이전트 소켓을 마운트/공유하는 방식) `id -u`로 확인한 UID를 쓰세요.
- selector는 `unix:uid`, `unix:gid`, `unix:path` 등을 조합할 수 있습니다 (SPIRE 공식 문서 참고).

### 2. 클라이언트 작성 (언어 자유)
**Go일 필요 없습니다.** SPIFFE Workload API는 언어 중립적인 gRPC 인터페이스이고, 공식/커뮤니티 클라이언트 라이브러리가 여러 언어로 있습니다:
- Go: `github.com/spiffe/go-spiffe/v2`
- Java: `io.spiffe:java-spiffe-core`
- Python: `py-spiffe`
- 또는 직접 gRPC로 Workload API를 호출해도 됩니다.

소켓 경로: `unix:///tmp/spire-agent/public/api.sock`

### 3. 클라이언트를 어떻게 실행하나 (Windows/Mac 필독)

이 소켓은 `spire-agent-socket`이라는 **이름 붙은 Docker volume** 안에 있습니다.
호스트(단말) 터미널에서 `/tmp/spire-agent/public/api.sock` 같은 경로로 직접 접근하려는
시도는 **권장하지 않습니다** — macOS/Windows의 Docker Desktop은 컨테이너 안의 유닉스
소켓을 호스트로 bind mount 해도, 디렉토리/파일은 보이지만 실제 소켓 연결(connect)은
Docker Desktop VM 경계를 못 넘는 알려진 제약이 있습니다. Linux에서는 될 수도 있지만,
OS마다 동작이 달라지는 걸 피하기 위해 아래 방법을 권장합니다.

**권장 방법: 클라이언트도 컨테이너로 만들어서 같은 volume을 공유하세요.**
```yaml
# docker-compose.yml에 여러분의 클라이언트 서비스를 추가하는 예시
  my-client:
    build: ./my-client        # 여러분이 만들 클라이언트 디렉토리
    volumes:
      - spire-agent-socket:/tmp/spire-agent/public
    depends_on:
      - spire-agent
```
이렇게 하면 Mac/Windows/Linux 상관없이 동일하게 동작합니다 (전부 Docker 내부에서
일어나는 일이라 OS 경계를 넘지 않음). 클라이언트 코드에서는 그대로
`unix:///tmp/spire-agent/public/api.sock`으로 접근하면 됩니다.

(참고: 워크로드 등록 시 selector의 UID는 이 컨테이너의 UID 기준으로 잡아야 합니다.
빠르게 테스트만 해보고 싶다면 `docker compose exec spire-agent <바이너리 경로>`로
spire-agent 컨테이너 안에서 바로 실행해도 됩니다 — 이 경우 UID는 보통 0(root).)

### 4. 구현 요구사항 (최소)
- [ ] Workload API에 연결해서 자신의 X.509-SVID를 받아온다
- [ ] 받은 SVID의 SPIFFE ID가 예상한 값과 일치하는지 확인한다
- [ ] 받은 trust bundle로 SVID 체인이 유효한지 검증한다 (만료/서명 확인)
- [ ] SVID를 출력하거나 로그로 남겨서 확인 가능하게 한다

### 5. 도전 과제 (선택)
- [ ] 두 개의 워크로드 엔트리를 만들고, 서로의 SVID로 mTLS 핸드셰이크를 직접 구현해본다
- [ ] 오늘 만든 JWT 기반 인증 서버의 `/protected`를, JWT 대신 이 SVID 기반 mTLS로 보호하도록 바꿔본다

## 제출물
- 클라이언트 소스 코드 (언어 무관)
- 실행 방법 (README 또는 주석)
- 실제로 SVID를 받아온 화면/로그 캡처 또는 텍스트 출력
