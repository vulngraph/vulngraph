package aws

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/lambda"
	lambdatypes "github.com/aws/aws-sdk-go-v2/service/lambda/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type lambdaAPI interface {
	ListFunctions(context.Context, *lambda.ListFunctionsInput, ...func(*lambda.Options)) (*lambda.ListFunctionsOutput, error)
	ListFunctionUrlConfigs(context.Context, *lambda.ListFunctionUrlConfigsInput, ...func(*lambda.Options)) (*lambda.ListFunctionUrlConfigsOutput, error)
	GetPolicy(context.Context, *lambda.GetPolicyInput, ...func(*lambda.Options)) (*lambda.GetPolicyOutput, error)
	// Every alias has its own resource policy, URL or not (lambda:ListAliases).
	ListAliases(context.Context, *lambda.ListAliasesInput, ...func(*lambda.Options)) (*lambda.ListAliasesOutput, error)
}

// collectLambda lists the region's Lambda functions and enriches each with its
// function URL when one exists. A function URL with AuthType=NONE is a direct
// public HTTPS endpoint, flagged exposed_internet=true. Regional
// service, called once per region.
func collectLambda(ctx context.Context, cfg map[string]string, region, accountID string, now time.Time) ([]asset.Asset, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("collectLambda: %w", err)
	}
	return collectLambdaFunctions(ctx, lambda.NewFromConfig(awsCfg), region, accountID, now)
}

func collectLambdaFunctions(ctx context.Context, client lambdaAPI, region, accountID string, now time.Time) ([]asset.Asset, error) {
	var (
		assets []asset.Asset
		marker *string
	)
	unreadable := 0
	for {
		out, err := client.ListFunctions(ctx, &lambda.ListFunctionsInput{Marker: marker})
		if err != nil {
			return nil, fmt.Errorf("collectLambdaFunctions: %w", err)
		}
		for _, fn := range out.Functions {
			name := awssdk.ToString(fn.FunctionName)

			// security_groups is the function's ENI membership: SharedSecurityGroup
			// joins it to the groups (connected_via_sg), the same key EC2 and RDS
			// write. ListFunctions returns VpcConfig whole, so empty is observed.
			vpcID, subnetIDs, sgIDs := "", "", ""
			if fn.VpcConfig != nil {
				vpcID = awssdk.ToString(fn.VpcConfig.VpcId)
				subnetIDs = strings.Join(fn.VpcConfig.SubnetIds, ",")
				sgIDs = strings.Join(fn.VpcConfig.SecurityGroupIds, ",")
			}

			a := asset.Asset{
				ID:        awssdk.ToString(fn.FunctionArn),
				Name:      name,
				Type:      "lambda_function",
				Provider:  asset.ProviderAWS,
				Region:    region,
				AccountID: accountID,
				Metadata: map[string]string{
					"runtime": string(fn.Runtime),
					"handler": awssdk.ToString(fn.Handler),
					"public":  "false",
					// Execution role ARN — the IAM role the function runs as. Present
					// in the ListFunctions response (no extra call). Drives the
					// executes_as edge (workload → role) in correlation.
					"exec_role": awssdk.ToString(fn.Role),
					"timeout":   strconv.Itoa(int(awssdk.ToInt32(fn.Timeout))),
					"vpc_id":    vpcID,
					// Joined to the subnets' zones after collection (stampLambdaAZCount).
					"subnet_ids":      subnetIDs,
					"security_groups": sgIDs,
				},
				DiscoveredAt: now,
				LastSeen:     now,
			}

			// package_type (Zip or Image) tells whether the function runs a container
			// image no collector links to it. Written only when observed: an absent
			// key is unknown, which workload-inventory coverage treats as an image.
			if fn.PackageType != "" {
				a.Metadata["package_type"] = string(fn.PackageType)
			}

			// plaintext_secret_env names the variables that hold a credential in
			// clear. An environment AWS could not decrypt for us (a customer key
			// the collector cannot use) is unknown, so the key stays absent; a
			// function with no variables is an observation, an empty list.
			if names, ok := lambdaSecretEnv(fn); ok {
				a.Metadata["plaintext_secret_env"] = strings.Join(names, ",")
			}

			qualifiers, urlsRead := applyLambdaURLs(ctx, client, name, &a)
			aliases, aliasesRead := listLambdaAliases(ctx, client, name)
			for _, al := range aliases {
				if !slices.Contains(qualifiers, al) {
					qualifiers = append(qualifiers, al)
				}
			}

			// Check the resource-based policies for an open-ended principal set. An
			// Allow with Principal "*" or a NotPrincipal, under no condition that
			// pins the caller, means any unauthenticated caller can invoke — the
			// confirmed tier of the shared public_access vocabulary. An alias is
			// authorised by its own policy, which an unqualified GetPolicy never
			// returns, so every alias and every URL qualifier is read as well:
			// an alias with a public InvokeFunction grant is public with or
			// without a URL.
			//
			// The NEGATIVE result is recorded too. Writing the key only on a hit
			// would make "we read the policy and it grants nothing" identical to "we
			// never got an answer", and aws-lambda-public-access reads exactly this
			// key: its silence would score as a pass in both cases, and a role
			// without lambda:GetPolicy would look exactly like a clean account.
			switch lambdaPublicAccessAll(ctx, client, name, qualifiers, urlsRead && aliasesRead) {
			case lambdaPolicyPublic:
				a.Metadata["public_access"] = asset.PublicAccessConfirmed
			case lambdaPolicyNotPublic:
				a.Metadata["public_access"] = asset.PublicAccessNone
			case lambdaPolicyUnreadable:
				unreadable++
				// An unauthenticated URL whose policy could not be read is a
				// candidate, not a proven exposure.
				if a.Metadata["public"] == "true" {
					a.Metadata["public_access"] = asset.PublicAccessPossible
				}
			}

			assets = append(assets, a)
		}
		if lastPage(out.NextMarker) {
			if unreadable > 0 {
				log.FromContext(ctx).Warn().Int("unreadable", unreadable).Int("functions", len(assets)).
					Str("region", region).
					Msg("lambda: resource policy unreadable for some functions; public_access omitted (check the collector role's lambda:GetPolicy)")
			}
			return assets, nil
		}
		if err := checkTokenAdvanced(marker, out.NextMarker); err != nil {
			return nil, fmt.Errorf("collectLambdaFunctions: %w", err)
		}
		marker = out.NextMarker
	}
}

// applyLambdaURLs records the function's URLs on a. A URL can be configured on
// $LATEST or on any alias, and an unqualified read sees only $LATEST, so every
// URL is listed. Any AuthType NONE URL makes the function public. url_auth_type
// is NONE, else AWS_IAM, else empty (no URL: a read answer, so a finding for a
// since-removed URL can close). url_qualifiers names where the URLs live. A list
// error leaves both keys absent (unknown) unless a NONE URL was already seen:
// that much is a confirmed exposure. It returns the qualifiers of the URLs it
// saw and whether the listing was read whole: an unread listing leaves the
// policy of every alias it would have named unread too.
func applyLambdaURLs(ctx context.Context, client lambdaAPI, name string, a *asset.Asset) (qualifiers []string, read bool) {
	urls, err := listLambdaURLs(ctx, client, name)
	var noFn *lambdatypes.ResourceNotFoundException
	if errors.As(err, &noFn) {
		err = nil
	}
	var open *lambdatypes.FunctionUrlConfig
	for i := range urls {
		if urls[i].AuthType == lambdatypes.FunctionUrlAuthTypeNone {
			open = &urls[i]
			break
		}
	}
	qualifiers = make([]string, 0, len(urls))
	for _, u := range urls {
		qualifiers = append(qualifiers, lambdaURLQualifier(awssdk.ToString(u.FunctionArn)))
	}
	if err != nil && open == nil {
		log.FromContext(ctx).Warn().Err(err).Msg("lambda: function URLs unreadable; url_auth_type omitted")
		return qualifiers, false
	}
	authType := ""
	switch {
	case open != nil:
		authType = string(lambdatypes.FunctionUrlAuthTypeNone)
	case len(urls) > 0:
		authType = string(lambdatypes.FunctionUrlAuthTypeAwsIam)
	}
	a.Metadata["url_auth_type"] = authType
	a.Metadata["url_qualifiers"] = strings.Join(qualifiers, ",")
	a.Metadata["public"] = fmt.Sprintf("%t", open != nil)
	shown := open
	if shown == nil && len(urls) > 0 {
		shown = &urls[0]
	}
	if shown != nil {
		if fnURL := awssdk.ToString(shown.FunctionUrl); fnURL != "" {
			a.Endpoint = fnURL
			a.Domain = urlDomain(fnURL)
		}
	}
	return qualifiers, err == nil
}

func listLambdaURLs(ctx context.Context, client lambdaAPI, name string) ([]lambdatypes.FunctionUrlConfig, error) {
	var (
		urls   []lambdatypes.FunctionUrlConfig
		marker *string
	)
	for {
		out, err := client.ListFunctionUrlConfigs(ctx, &lambda.ListFunctionUrlConfigsInput{FunctionName: &name, Marker: marker})
		if err != nil {
			return urls, fmt.Errorf("ListFunctionUrlConfigs: %w", err)
		}
		urls = append(urls, out.FunctionUrlConfigs...)
		if lastPage(out.NextMarker) {
			return urls, nil
		}
		if err := checkTokenAdvanced(marker, out.NextMarker); err != nil {
			return urls, fmt.Errorf("ListFunctionUrlConfigs: %w", err)
		}
		marker = out.NextMarker
	}
}

// listLambdaAliases names the function's aliases. read is false when the
// listing failed, which leaves their policies unread.
func listLambdaAliases(ctx context.Context, client lambdaAPI, name string) (aliases []string, read bool) {
	var marker *string
	for {
		out, err := client.ListAliases(ctx, &lambda.ListAliasesInput{FunctionName: &name, Marker: marker})
		if err != nil {
			log.FromContext(ctx).Warn().Err(err).Msg("lambda: aliases unreadable (check lambda:ListAliases); their policies are unread")
			return aliases, false
		}
		for _, al := range out.Aliases {
			if n := awssdk.ToString(al.Name); n != "" {
				aliases = append(aliases, n)
			}
		}
		if lastPage(out.NextMarker) {
			return aliases, true
		}
		if err := checkTokenAdvanced(marker, out.NextMarker); err != nil {
			return aliases, false
		}
		marker = out.NextMarker
	}
}

// lambdaURLQualifier returns the alias a function ARN names, or $LATEST for an
// unqualified ARN.
func lambdaURLQualifier(arn string) string {
	parts := strings.Split(arn, ":")
	if len(parts) > 7 && parts[7] != "" {
		return parts[7]
	}
	return "$LATEST"
}

// lambdaPolicyVerdict is the outcome of reading one function's resource policy.
// Three values, not two, because "no policy exists" and "the call was refused"
// are opposite facts that the AWS SDK reports through the same error return.
type lambdaPolicyVerdict int

const (
	// lambdaPolicyUnreadable — the call failed for a reason other than "absent".
	// An AccessDenied from a collector role without lambda:GetPolicy lands here,
	// and must never be graded as "not public".
	lambdaPolicyUnreadable lambdaPolicyVerdict = iota
	// lambdaPolicyNotPublic — the policy was read (or definitively does not
	// exist) and grants nothing to the public. An OBSERVATION.
	lambdaPolicyNotPublic
	// lambdaPolicyPublic — an open-ended principal set holds an invoke action
	// (publicResourceAccess).
	lambdaPolicyPublic
)

// lambdaPublicAccessAll grades a function on its unqualified policy together
// with the policy of every alias a function URL lives on. Any public policy is
// public. Otherwise any unread policy, or a URL listing that was not read whole
// (so an alias policy was never asked for), is unreadable: the function grades
// not public only when every policy that could open it was read.
func lambdaPublicAccessAll(ctx context.Context, client lambdaAPI, name string, qualifiers []string, urlsRead bool) lambdaPolicyVerdict {
	verdict := lambdaPublicAccess(ctx, client, name, "")
	if verdict == lambdaPolicyPublic {
		return verdict
	}
	if !urlsRead {
		verdict = lambdaPolicyUnreadable
	}
	for _, q := range qualifiers {
		if q == "$LATEST" {
			continue // the unqualified read above
		}
		switch lambdaPublicAccess(ctx, client, name, q) {
		case lambdaPolicyPublic:
			return lambdaPolicyPublic
		case lambdaPolicyUnreadable:
			verdict = lambdaPolicyUnreadable
		}
	}
	return verdict
}

// lambdaPublicAccess reads one resource-based policy — the function's own when
// qualifier is empty, else the alias's — and grades it.
//
// A missing policy is ResourceNotFoundException and is a real observation: the
// function has no resource policy, so nothing is granted to anyone. Any OTHER
// error is a failed read. Collapsing the two — returning "" for every error —
// would make a collector role missing lambda:GetPolicy report the entire
// estate as not-public, in exactly the shape a healthy estate has.
func lambdaPublicAccess(ctx context.Context, client lambdaAPI, functionName, qualifier string) lambdaPolicyVerdict {
	in := &lambda.GetPolicyInput{FunctionName: &functionName}
	if qualifier != "" {
		in.Qualifier = &qualifier
	}
	out, err := client.GetPolicy(ctx, in)
	if err != nil {
		var notFound *lambdatypes.ResourceNotFoundException
		if errors.As(err, &notFound) {
			return lambdaPolicyNotPublic // no policy at all: nothing is granted
		}
		return lambdaPolicyUnreadable
	}

	// Only an invoke-capable grant makes the function callable by anyone: a
	// public grant of e.g. lambda:GetFunctionConfiguration is metadata
	// disclosure, not unauthenticated execution. A Function URL with auth type
	// NONE carries exactly the condition lambda:FunctionUrlAuthType = NONE,
	// which pins no caller, so it grades public.
	switch publicResourceAccess(awssdk.ToString(out.Policy), lambdaInvokeActions) {
	case asset.PublicAccessConfirmed:
		return lambdaPolicyPublic
	case asset.PublicAccessNone:
		return lambdaPolicyNotPublic
	default:
		return lambdaPolicyUnreadable
	}
}

// lambdaInvokeActions are the actions that make a function callable. Enumerated
// rather than prefix-matched so a Deny can be checked against each one
// individually — a Deny covering only lambda:InvokeFunction leaves a function URL
// grant (lambda:InvokeFunctionUrl) fully open.
var lambdaInvokeActions = []string{
	"lambda:invokefunction",
	"lambda:invokefunctionurl",
	"lambda:invokeasync",
}

// urlDomain extracts the hostname from an HTTPS URL (strips scheme and path).
func urlDomain(url string) string {
	s := strings.TrimPrefix(url, "https://")
	s = strings.TrimPrefix(s, "http://")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

// lambdaSecretEnv returns the names of a function's environment variables that
// hold a credential in plaintext. Only names leave this function: the values
// are read from the response and dropped. ok is false when the environment
// could not be read, which must never be graded as "no secrets".
func lambdaSecretEnv(fn lambdatypes.FunctionConfiguration) (names []string, ok bool) {
	if fn.Environment == nil {
		return nil, true
	}
	if fn.Environment.Error != nil {
		return nil, false
	}
	for name, value := range fn.Environment.Variables {
		if isPlaintextSecretVar(name, value) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, true
}
