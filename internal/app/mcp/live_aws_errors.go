package mcp

import (
	"context"
	"errors"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws/retry"
	"github.com/aws/smithy-go"

	"github.com/vulngraph/vulngraph/internal/app/connector"
)

// LiveErrorClass is what went wrong with a live AWS read, in terms the caller
// can act on. The worker sends only the class across the RPC, never the SDK
// error text: that text carries account ids, role ARNs and request ids.
type LiveErrorClass string

const (
	// LiveErrCredential: the connector's credentials could not be obtained —
	// a bad or missing config, or an AssumeRole the role's trust policy denied.
	LiveErrCredential LiveErrorClass = "credential_error"
	// LiveErrPermission: the credentials were obtained but do not allow the read.
	LiveErrPermission LiveErrorClass = "permission_denied"
	// LiveErrNotFound: AWS answered that the resource does not exist in the
	// account and region read. Serve adds which ones (liveTargetError).
	LiveErrNotFound LiveErrorClass = "not_found"
	// LiveErrConnectorNotFound: no connector has the id. It is apart from
	// LiveErrNotFound so a typo in connector_id never reads as a missing resource.
	LiveErrConnectorNotFound LiveErrorClass = "connector_not_found"
	// LiveErrAccountMismatch: the resource is in another account than the one
	// the connector's role is in, so serve made no read (liveTargetError). It
	// never crosses the RPC, so it has no entry in liveClassMessages.
	LiveErrAccountMismatch LiveErrorClass = "account_mismatch"
	// LiveErrThrottled: AWS rate-limited the read.
	LiveErrThrottled LiveErrorClass = "throttled"
	// LiveErrInvalidArgument: the request itself is wrong (action, resource, connector type).
	LiveErrInvalidArgument LiveErrorClass = "invalid_argument"
	// LiveErrResultTooLarge: the answer exceeds the RPC result cap.
	LiveErrResultTooLarge LiveErrorClass = "result_too_large"
	// LiveErrUpstream: anything else — an AWS fault, a timeout, an unreachable endpoint.
	LiveErrUpstream LiveErrorClass = "upstream_error"
)

// liveClassMessages is the fixed text each class reads as.
var liveClassMessages = map[LiveErrorClass]string{
	LiveErrCredential:        "the connector's AWS credentials could not be obtained (check its role trust and config)",
	LiveErrPermission:        "the connector's AWS role does not allow this read",
	LiveErrNotFound:          "the resource was not found in the account and region read",
	LiveErrConnectorNotFound: "the connector was not found",
	LiveErrThrottled:         "AWS throttled the read; retry later",
	LiveErrInvalidArgument:   "the request was invalid",
	LiveErrResultTooLarge:    "the result is larger than a live read may return",
	LiveErrUpstream:          "the AWS read failed or timed out",
}

// LiveAWSError is a classified live-read failure. Its text is fixed per class,
// so it is safe to show an agent or a person.
type LiveAWSError struct {
	Op    string
	Class LiveErrorClass
}

func (e *LiveAWSError) Error() string {
	return e.Op + ": " + string(e.Class) + ": " + liveClassMessages[e.Class]
}

// LiveSafeText is the text to show an agent or a person: fixed per class.
func (e *LiveAWSError) LiveSafeText() string { return e.Error() }

// liveSafeError is a live-read failure whose text may be shown as is.
// chat.Service matches the same method.
type liveSafeError interface {
	error
	LiveSafeText() string
}

// liveRPCError is a fixed-text failure of the RPC itself, not of the AWS
// read. Its detail (a worker URL, a pod address) goes to the log only.
type liveRPCError string

func (e liveRPCError) Error() string { return string(e) }

// LiveSafeText is the text to show an agent or a person.
func (e liveRPCError) LiveSafeText() string { return string(e) }

const (
	// errLiveRPCUnclassified: the worker was unreachable, refused the RPC
	// secret, or answered without a class.
	errLiveRPCUnclassified liveRPCError = "live aws: the worker did not answer the live read"
	// errLiveRPCNotServed: the worker answered, but has no live read route:
	// it is waiting for migrations or is older than serve.
	errLiveRPCNotServed liveRPCError = "live aws: the worker does not serve live reads " +
		"(it is waiting for migrations or is older than serve)"
)

// liveErrorClassFor parses a class received over the RPC; ok is false for a
// value this build does not know.
func liveErrorClassFor(s string) (LiveErrorClass, bool) {
	c := LiveErrorClass(s)
	_, ok := liveClassMessages[c]
	return c, ok
}

var (
	// errLiveCredentials marks a connector config that cannot yield credentials.
	errLiveCredentials = errors.New("live aws: connector credentials unusable")
	// errLiveResourceNotFound marks an AWS answer that named no such resource.
	errLiveResourceNotFound = errors.New("live aws: resource not found")
	// errLiveInvalidArgument marks a request refused before any AWS call.
	errLiveInvalidArgument = errors.New("live aws: invalid argument")
)

var (
	liveCredentialCodes = map[string]bool{
		"AuthFailure": true, "InvalidClientTokenId": true, "SignatureDoesNotMatch": true,
		"ExpiredToken": true, "ExpiredTokenException": true, "InvalidAccessKeyId": true,
		"UnrecognizedClientException": true, "InvalidToken": true,
	}
	livePermissionCodes = map[string]bool{
		"AccessDenied": true, "AccessDeniedException": true, "UnauthorizedOperation": true,
		"AuthorizationError": true, "UnauthorizedException": true, "AllAccessDisabled": true,
	}
	// liveNotFoundCodes name a well-formed id AWS has no resource for in the
	// account and region read. A malformed id (InvalidGroupId.Malformed,
	// InvalidInstanceID.Malformed) is the request's fault, invalid_argument,
	// through the .Malformed rule below.
	liveNotFoundCodes = map[string]bool{
		"NoSuchEntity": true, "NoSuchBucket": true, "NotFound": true, "ResourceNotFoundException": true,
		"InvalidGroup.NotFound": true, "InvalidInstanceID.NotFound": true,
		"LoadBalancerNotFound": true, "ListenerNotFound": true,
	}
	liveInvalidCodes = map[string]bool{
		"ValidationError": true, "ValidationException": true, "InvalidParameterValue": true,
		"InvalidParameter": true, "InvalidParameterCombination": true, "InvalidParameterValueException": true,
		"InvalidInput": true, "MissingParameter": true, "InvalidBucketName": true,
		"InvalidLookupAttributesException": true, "InvalidTimeRangeException": true,
		"InvalidMaxResultsException": true, "InvalidNextTokenException": true,
	}
)

// classifyLiveAWSError maps a live read failure to its class. A credential
// failure is tested first: an AssumeRole the trust policy denies surfaces as
// an STS AccessDenied inside the service call's error, and reading that as
// permission_denied would send the operator to the wrong policy.
func classifyLiveAWSError(op string, err error) *LiveAWSError {
	var le *LiveAWSError
	if errors.As(err, &le) {
		return le
	}
	return &LiveAWSError{Op: op, Class: liveClassOf(err)}
}

func liveClassOf(err error) LiveErrorClass {
	switch {
	case errors.Is(err, errLiveInvalidArgument):
		return LiveErrInvalidArgument
	case errors.Is(err, errLiveCredentials), credentialsFailed(err):
		return LiveErrCredential
	case errors.Is(err, connector.ErrNotFound):
		return LiveErrConnectorNotFound
	case errors.Is(err, errLiveResourceNotFound):
		return LiveErrNotFound
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return LiveErrUpstream
	}
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return LiveErrUpstream
	}
	code := apiErr.ErrorCode()
	_, throttle := retry.DefaultThrottleErrorCodes[code]
	switch {
	case liveCredentialCodes[code]:
		return LiveErrCredential
	case livePermissionCodes[code]:
		return LiveErrPermission
	case throttle:
		return LiveErrThrottled
	case liveNotFoundCodes[code], strings.HasSuffix(code, ".NotFound"):
		return LiveErrNotFound
	case liveInvalidCodes[code], strings.HasSuffix(code, ".Malformed"):
		return LiveErrInvalidArgument
	}
	return LiveErrUpstream
}

// credentialsFailed reports whether err passed through an STS operation. The
// live reads never call STS themselves, so an STS operation error in the
// chain is the credential provider's AssumeRole failing.
func credentialsFailed(err error) bool {
	for e := err; e != nil; e = errors.Unwrap(e) {
		if oe, ok := e.(*smithy.OperationError); ok && oe.ServiceID == "STS" {
			return true
		}
	}
	return false
}
