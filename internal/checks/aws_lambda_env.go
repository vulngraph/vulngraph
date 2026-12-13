package checks

// aws_lambda_env.go — a credential held in a Lambda function's environment.

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// awsLambdaEnvPlaintextSecret is the Lambda counterpart of the ECS container
// check: the same names-only evidence (the collector drops the values) and the
// same grade. Silent when the collector could not read the environment.
var awsLambdaEnvPlaintextSecret = Check{
	ID:          "aws-lambda-env-plaintext-secret",
	Title:       "Lambda function holds a credential in a plaintext environment variable",
	Description: "An environment variable of this function carries a credential in clear — an AWS access key, or a password or token-named variable with a literal value. Function configuration is readable by anyone with lambda:GetFunctionConfiguration, appears in deployment tooling output, and is copied into every published version, so the secret is effectively shared with everyone who can read Lambda.",
	Remediation: "Move the value to Secrets Manager or SSM Parameter Store and read it at runtime with the function's role, or encrypt the variable with a customer-managed key and restrict who can decrypt it. Rotate the exposed credential, since every published version still contains it. Replace static AWS keys with the execution role.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "lambda_function",
	Violates:    func(a asset.Asset) bool { return a.Metadata["plaintext_secret_env"] != "" },
	SeverityFor: awsECSContainerPlaintextSecretEnv.SeverityFor,
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"variables": a.Metadata["plaintext_secret_env"]}
	},
}
