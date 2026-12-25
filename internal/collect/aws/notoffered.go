package aws

import (
	"errors"
	"net/http"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
)

// errServiceNotSetUp marks a listing the service answered with its own
// "not set up or offered here" refusal. regionalServiceTasks withdraws it
// like a regional endpoint that does not resolve, so the region ledger
// (regional_offered.go) alone decides whether it counts as absent.
var errServiceNotSetUp = errors.New("service not set up or offered in this region")

// apiRefusalIs reports whether err is an AWS API error with exactly this
// code, HTTP status and message. Matching all three keeps a denied call
// (AccessDenied carries another code and status), throttling and any other
// 400 out.
func apiRefusalIs(err error, code string, status int, message string) bool {
	var apiErr smithy.APIError
	var re *awshttp.ResponseError
	return errors.As(err, &apiErr) && errors.As(err, &re) &&
		apiErr.ErrorCode() == code && re.HTTPStatusCode() == status && apiErr.ErrorMessage() == message
}

// unsupportedOperation reports whether err is the service's own answer that
// the endpoint does not implement the operation: UnknownOperationException
// (JSON protocols: SageMaker's answer to a listing a region does not run) or
// InvalidAction (query protocols: RDS's answer to DescribeDBProxies where RDS
// Proxy is not offered), with a 4xx status. A denied call, throttling and a
// failure to reach the endpoint carry other codes or no response at all, so
// they stay real failures. Only an endpoint the SDK resolved itself answers
// for AWS (skipNotOffered): an emulator or proxy behind a custom endpoint may
// not implement what AWS does. It is judged per listing, never for a whole
// service task (regionalServiceTasks).
func unsupportedOperation(err error) bool {
	var apiErr smithy.APIError
	var re *awshttp.ResponseError
	if !errors.As(err, &apiErr) || !errors.As(err, &re) {
		return false
	}
	switch apiErr.ErrorCode() {
	case "UnknownOperationException", "InvalidAction":
		code := re.HTTPStatusCode()
		return code >= http.StatusBadRequest && code < http.StatusInternalServerError
	}
	return false
}

// classicRetired reports a WAF Classic listing the service itself refused:
// AWS ended WAF Classic on 2025-09-30, and the exact error a retired API
// returns is not documented, so any deterministic client-side (4xx) rejection
// that is neither a permission problem nor throttling counts as "WAF Classic
// is not offered to this account". Reading it as a failed collection instead
// would flag every region partial on every sweep for a service that can no
// longer hold resources. A denied call (AccessDenied, a bad credential),
// throttling, 5xx and every DNS failure stay real failures; an endpoint that
// does not resolve is judged by the region ledger (regional_offered.go).
func classicRetired(err error) bool {
	if isPermanentAWSErr(err) || isThrottle(err) {
		return false
	}
	var re *awshttp.ResponseError
	if !errors.As(err, &re) {
		return false
	}
	code := re.HTTPStatusCode()
	return code >= http.StatusBadRequest && code < http.StatusInternalServerError && code != http.StatusTooManyRequests
}

// cloudFrontPartition reports whether CloudFront — and with it the global
// (CLOUDFRONT-scope) WAFs — exists in the partition of region: the commercial
// and China partitions only. The global collectors are not run elsewhere, so
// a GovCloud or ISO account is not read as a failed sweep, and no DNS answer
// is ever taken as proof the service is absent.
func cloudFrontPartition(region string) bool {
	switch partitionFor(region) {
	case "aws", "aws-cn":
		return true
	}
	return false
}
