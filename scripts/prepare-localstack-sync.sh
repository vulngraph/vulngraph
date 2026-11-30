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
for start in 0 500 1000 1500 2000 2500; do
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
vpc=$(call ec2 create-vpc --cidr-block 10.42.0.0/16 --query Vpc.VpcId --output text)
printf '%s\n' "$vpc" > "$out/vpc.txt"
for name in public private; do
 id=$(call ec2 create-security-group --vpc-id "$vpc" --group-name "sync-$name" --description "Sync fixture" --query GroupId --output text)
 cidr=10.0.0.0/8
 if [[ "$name" == public ]]; then cidr=0.0.0.0/0; fi
 call ec2 authorize-security-group-ingress --group-id "$id" --protocol tcp --port 22 --cidr "$cidr" >/dev/null
 printf '%s\n' "$id" > "$out/$name-sg.txt"
 cidr=10.42.0.0/20; flavor=t3.small
 if [[ "$name" == private ]]; then cidr=10.42.16.0/20; flavor=m5.large; fi
 subnet=$(call ec2 create-subnet --vpc-id "$vpc" --cidr-block "$cidr" --query Subnet.SubnetId --output text)
 printf '%s\n' "$subnet" > "$out/$name-subnet.txt"
 for ((batch=0;batch<5;batch++)); do
  call ec2 run-instances --count 100 --image-id ami-12345678 --instance-type "$flavor" --subnet-id "$subnet" --security-group-ids "$id" \
   --query 'Instances[].InstanceId' --output text >> "$out/$name-instances.txt"
 done
done
call ec2 describe-volumes --query 'Volumes[].VolumeId' --output text > "$out/volumes.txt"
# The free LocalStack image has no ECS provider. Use an isolated Moto ECS API.
ecs_endpoint="http://$(docker port "${3:?supply ECS emulator container}" 5000/tcp)"
ecs() { aws --endpoint-url "$ecs_endpoint" ecs "$@"; }
ecs register-task-definition --family sync-api --container-definitions '[{"name":"app","image":"fixture/api:1","memory":128}]' >/dev/null
for cluster in payments platform; do
 ecs create-cluster --cluster-name "$cluster" --query cluster.clusterArn --output text >> "$out/clusters.txt"
 for service in api worker scheduler web; do
  ecs create-service --cluster "$cluster" --service-name "$service" --task-definition sync-api --desired-count 0 \
   --query service.serviceArn --output text >> "$out/services.txt"
 done
done
printf '%s\n' "$zone" > "$out/zone.txt"
export PERF_SYNC_FIXTURE_DIR="$out"
go test -tags=integration -count=1 -run '^TestGitHubPackageSyncInput$' ./internal/collect/github
docker inspect "$container" --format '{{.Image}}' > "$out/localstack-image.txt"
