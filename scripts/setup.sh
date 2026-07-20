#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

echo "[1/5] Vault 기동..."
docker compose up -d vault

VAULT_EXEC=(docker compose exec -T -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN=root vault vault)

echo "[2/5] Vault 준비 대기..."
until "${VAULT_EXEC[@]}" status > /dev/null 2>&1; do
  sleep 1
done

echo "[3/5] Vault PKI 엔진 설정 (SPIRE의 upstream CA로 사용)..."
# SPIRE Server가 부팅 즉시 이 PKI에 중간 CA 서명을 요청하므로,
# 반드시 SPIRE Server를 띄우기 전에 root CA/role을 먼저 만들어야 합니다.
"${VAULT_EXEC[@]}" secrets enable pki 2>/dev/null || true
"${VAULT_EXEC[@]}" secrets tune -max-lease-ttl=87600h pki
"${VAULT_EXEC[@]}" write -field=certificate pki/root/generate/internal \
  common_name="workshop.example" ttl=87600h > /dev/null
"${VAULT_EXEC[@]}" write pki/roles/spire-server \
  allow_any_name=true max_ttl=72h > /dev/null

echo "[4/5] SPIRE Server 기동..."
docker compose up -d spire-server
sleep 5

echo "[5/5] SPIRE Server가 발급한 agent join token으로 SPIRE Agent 기동..."
export SPIRE_JOIN_TOKEN=$(docker compose exec -T spire-server \
  /opt/spire/bin/spire-server token generate \
  -spiffeID spiffe://workshop.example/agent | awk '{print $2}')

docker compose up -d spire-agent

echo
echo "완료. 다음 명령으로 상태를 확인하세요:"
echo "  docker compose logs -f spire-agent"
echo
echo "SPIRE Agent가 정상 attest되면, ASSIGNMENT.md를 참고해 워크로드 entry를 등록하고"
echo "여러분의 클라이언트에서 Workload API로 X.509-SVID를 받아오세요."
