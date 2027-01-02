# Check a Terraform plan in CI

A CI job can send a Terraform plan to Vulngraph before it is applied and fail the build on what it
finds. The plan's resources are judged by the same posture checks, with the same check IDs, as the
cloud resources the plan would create, so a finding in CI names the rule that would fire on the
deployed resource. Repository scans already read the `.tf` files on the default branch; a plan
adds what only Terraform can resolve: variables passed on the command line, module inputs, data
sources and values from remote state.

Nothing is stored. The plan, its values and the findings exist only for the request, and the audit
log records counts only (resources judged, findings, checks settled and unknown).

## Create the key

An admin creates an API key with the `iac` scope (**Settings → Access → API Keys**, or `POST /api/keys` with
`{"name": "ci-terraform", "scopes": "iac"}`). The key can submit plans and read nothing: it is
refused on every other route. It stops working when its owner is no longer an admin. Use one key per
pipeline and a short expiry ([API keys](security-hardening.md#api-keys)).

## Submit a plan

```sh
terraform plan -out=tfplan
terraform show -json tfplan > plan.json
curl -sS --fail-with-body -X PUT "https://vulngraph.example.com/api/iac/plan?fail_on=high" \
  -H "Authorization: Bearer $VULNGRAPH_IAC_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @plan.json > result.json
jq -e '.failed | not' result.json
```

The response lists each finding (`check_id`, `title`, `severity`, `resource` as the plan address,
`asset_type`, `remediation`) and two counts: `checks_evaluated`, the resource and check pairs a
check settled, and `checks_unknown`, the pairs it could not settle because they need a value the
plan only knows after apply (an ARN, a generated name) or a runtime fact. Unknown is not clean.
With `fail_on` set to a severity, `failed` is true when any finding is at or above it; without it,
`failed` is false and the caller decides from the findings.

Values the plan marks sensitive, and attributes whose name says they hold a credential, are
dropped without being read. Resources the plan deletes are not judged. The body limit is 32 MiB
and a key may submit 30 plans a minute (bursting 5), and four plan bodies are held and three plans judged at once across all keys (a busy server answers 429 with a short `Retry-After`); split a very large plan per root module.

## GitHub Actions

```yaml
name: terraform
on: pull_request
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init -input=false
      - run: terraform plan -input=false -out=tfplan
      - run: terraform show -json tfplan > plan.json
      - name: Vulngraph posture checks
        env:
          VULNGRAPH_URL: ${{ vars.VULNGRAPH_URL }}
          VULNGRAPH_IAC_KEY: ${{ secrets.VULNGRAPH_IAC_KEY }}
        run: |
          curl -sS --fail-with-body -X PUT "$VULNGRAPH_URL/api/iac/plan?fail_on=high" \
            -H "Authorization: Bearer $VULNGRAPH_IAC_KEY" \
            -H "Content-Type: application/json" \
            --data-binary @plan.json > result.json
          jq -r '.findings[] | "\(.severity)\t\(.check_id)\t\(.resource)\t\(.title)"' result.json
          jq -e '.failed | not' result.json
```

`plan.json` holds every planned value, sensitive ones included; keep it out of build artifacts.

## What is checked

The resource types and checks are those the repository scan translates; see
[capabilities](capabilities.md#iac). A resource type with no translation is not judged, and a check
on a translated type that needs evidence the plan does not carry is counted unknown.
