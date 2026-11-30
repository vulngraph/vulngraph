#!/usr/bin/env bash
# Seed LocalStack and produce the GitHub SBOM snapshot consumed by TestLocalStackPackageSync.
set -euo pipefail
out="${1:?supply a fresh fixture directory}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"
cd "$(dirname "$0")/.."
container="${2:?supply the runner-owned LocalStack container}"
endpoint="http://$(docker port "$container" 4566/tcp)"
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
unset AWS_SESSION_TOKEN AWS_PROFILE
call() { aws --endpoint-url "$endpoint" --cli-connect-timeout 3 --cli-read-timeout 30 "$@"; }
for ((i=0;i<45;i++)); do
 if curl -fsS --max-time 2 "$endpoint/_localstack/health" >/dev/null 2>&1; then break; fi
 sleep 1
done
zone=$(call route53 create-hosted-zone --name sync.example.test --caller-reference sync --query HostedZone.Id --output text)
for start in 0 500 1000 1500 2000 2500 3000 3500 4000 4500; do
 python3 - "$start" > "$out/dns-batch.json" <<'PY'
import json, sys
first = int(sys.argv[1])
print(json.dumps({"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
    "Name": f"app-{i:04}.sync.example.test.", "Type": "A", "TTL": 300,
    "ResourceRecords": [{"Value": "192.0.2.10"}]}} for i in range(first, first+500)]}))
PY
 call route53 change-resource-record-sets --hosted-zone-id "$zone" --change-batch "file://$out/dns-batch.json" >/dev/null
done
rm "$out/dns-batch.json"
for name in public private; do
 id=$(call ec2 create-security-group --group-name "sync-$name" --description "Sync fixture" --query GroupId --output text)
 cidr=10.0.0.0/8
 if [[ "$name" == public ]]; then cidr=0.0.0.0/0; fi
 call ec2 authorize-security-group-ingress --group-id "$id" --protocol tcp --port 22 --cidr "$cidr" >/dev/null
 printf '%s\n' "$id" > "$out/$name-sg.txt"
done
printf '%s\n' "$zone" > "$out/zone.txt"
export PERF_SYNC_FIXTURE_DIR="$out"
go test -tags=integration -count=1 -run '^TestGitHubPackageSyncInput$' ./internal/collect/github
docker inspect "$container" --format '{{.Image}}' > "$out/localstack-image.txt"
