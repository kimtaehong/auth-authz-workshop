package main

import (
	"context"
	"crypto/x509"
	"fmt"
	"log"
	"time"

	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

// docker-compose의 spire-agent-socket 볼륨을 이 클라이언트 컨테이너/호스트에도
// 마운트해서 접근합니다. (호스트에서 직접 돌릴 땐 docker-compose.yml에 포트
// 포워딩 대신 소켓 경로를 bind mount로 노출해야 합니다 — 데모 목적상
// docker compose exec으로 spire-agent 컨테이너 내부에서 이 바이너리를 실행합니다.)
const socketPath = "unix:///tmp/spire-agent/public/api.sock"

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. Workload API에 연결해서 X.509-SVID를 받아옵니다.
	source, err := workloadapi.NewX509Source(ctx,
		workloadapi.WithClientOptions(workloadapi.WithAddr(socketPath)),
	)
	if err != nil {
		log.Fatalf("워크로드 API 연결 실패: %v", err)
	}
	defer source.Close()

	svid, err := source.GetX509SVID()
	if err != nil {
		log.Fatalf("SVID 조회 실패: %v", err)
	}

	// 2. SPIFFE ID가 예상한 값인지 확인합니다.
	fmt.Printf("받은 SPIFFE ID: %s\n", svid.ID.String())
	fmt.Printf("트러스트 도메인: %s\n", svid.ID.TrustDomain().String())

	// 3. trust bundle로 SVID 체인이 유효한지 직접 검증합니다.
	//    (workloadapi.NewX509Source가 내부적으로도 지속 검증/자동 갱신하지만,
	//    "검증이 실제로 뭘 하는지" 보여주기 위해 x509.Verify를 직접 호출합니다.)
	bundle, err := source.GetX509BundleForTrustDomain(svid.ID.TrustDomain())
	if err != nil {
		log.Fatalf("trust bundle 조회 실패: %v", err)
	}

	roots := x509.NewCertPool()
	for _, c := range bundle.X509Authorities() {
		roots.AddCert(c)
	}
	intermediates := x509.NewCertPool()
	for _, c := range svid.Certificates[1:] {
		intermediates.AddCert(c)
	}

	leaf := svid.Certificates[0]
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		log.Fatalf("인증서 체인 검증 실패: %v", err)
	}

	// 4. 확인 가능하게 출력합니다.
	fmt.Printf("체인 검증 성공 (%d개 검증 경로)\n", len(chains))
	fmt.Printf("유효기간: %s ~ %s\n",
		leaf.NotBefore.Format(time.RFC3339),
		leaf.NotAfter.Format(time.RFC3339),
	)
}
