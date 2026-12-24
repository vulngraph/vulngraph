package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// SecurityGroupChange identifies the resource to read. Event rule contents are
// deliberately ignored: duplicate and out-of-order notifications read current state.
type SecurityGroupChange struct {
	Account string
	Region  string
	GroupID string
}

var accountIdentifier = regexp.MustCompile("^[0-9]{12}$")

var groupIdentifier = regexp.MustCompile("^sg-([0-9a-f]{8}|[0-9a-f]{17})$")

// Valid reports whether the hint identifies one EC2 group in an account and region.
func (c SecurityGroupChange) Valid() bool {
	return groupIdentifier.MatchString(c.GroupID) && accountIdentifier.MatchString(c.Account) && c.Region != ""
}

// ParseSecurityGroupChange accepts the direct EventBridge envelope or the
// envelope in an SNS notification delivered via a configured SQS queue.
func ParseSecurityGroupChange(body []byte) (SecurityGroupChange, bool, error) {
	var wrapper struct{ Type, Message string }
	if err := json.Unmarshal(body, &wrapper); err != nil {
		return SecurityGroupChange{}, false, fmt.Errorf("read EventBridge envelope: %w", err)
	}
	if wrapper.Type == "Notification" {
		body = []byte(wrapper.Message)
	}
	var msg struct {
		Source     string
		DetailType string `json:"detail-type"`
		Account    string
		Region     string
		Detail     struct {
			EventSource       string
			EventName         string
			ErrorCode         string
			RequestParameters struct{ GroupID string }
		}
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return SecurityGroupChange{}, false, fmt.Errorf("read EC2 event: %w", err)
	}
	if msg.Source != "aws.ec2" || msg.DetailType != "AWS API Call via CloudTrail" || msg.Detail.EventSource != "ec2.amazonaws.com" || msg.Detail.ErrorCode != "" {
		return SecurityGroupChange{}, false, nil
	}
	switch msg.Detail.EventName {
	case "AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupEgress", "ModifySecurityGroupRules":
	default:
		return SecurityGroupChange{}, false, nil
	}
	id := msg.Detail.RequestParameters.GroupID
	change := SecurityGroupChange{Account: msg.Account, Region: msg.Region, GroupID: id}
	if !change.Valid() {
		return SecurityGroupChange{}, false, errors.New("EC2 rule change lacks a valid account, region or group ID")
	}
	return change, true, nil
}

// ReadSecurityGroupChange verifies the connector identity before issuing a
// filtered EC2 read. The queue is regional; opt-in connectors use their base
// region, which must also be present in any explicit region allowlist.
func (c *Collector) ReadSecurityGroupChange(ctx context.Context, cfg map[string]string, change SecurityGroupChange) (collect.Result, error) {
	region := cfg["region"]
	if region == "" || region != change.Region {
		return collect.Result{}, errors.New("EC2 event is outside configured region")
	}
	if allowed := strings.FieldsFunc(cfg["regions"], func(r rune) bool { return r == ',' || r == ' ' }); len(allowed) > 0 && !slices.Contains(allowed, region) {
		return collect.Result{}, errors.New("EC2 event region excluded from inventory")
	}
	ctx = withConfigCache(ctx)
	account, err := c.resolveAccount(ctx, cfg)
	if err != nil {
		return collect.Result{}, fmt.Errorf("security group event identity: %w", err)
	}
	client, _, err := c.newClient(ctx, cfg)
	if err != nil {
		return collect.Result{}, fmt.Errorf("security group event client: %w", err)
	}
	return readSecurityGroupChange(ctx, client, account, region, change, time.Now())
}

func readSecurityGroupChange(ctx context.Context, client ec2API, account, region string, change SecurityGroupChange, now time.Time) (collect.Result, error) {
	if account == "" || region == "" || change.Account != account || change.Region != region || !groupIdentifier.MatchString(change.GroupID) {
		return collect.Result{}, errors.New("security group change outside client scope")
	}
	out, err := client.DescribeSecurityGroups(ctx, &ec2.DescribeSecurityGroupsInput{GroupIds: []string{change.GroupID}})
	if err != nil {
		return collect.Result{}, fmt.Errorf("describe changed security group: %w", err)
	}
	if out == nil || !lastPage(out.NextToken) || len(out.SecurityGroups) != 1 {
		return collect.Result{}, errors.New("incomplete targeted security group response")
	}
	group := out.SecurityGroups[0]
	if sdk.ToString(group.GroupId) != change.GroupID || sdk.ToString(group.OwnerId) != account {
		return collect.Result{}, errors.New("security group identity differs from requested scope")
	}
	a, edge := securityGroupObservation(group, region, account, now)
	var result collect.Result
	result.Partial = true
	result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
		"a targeted read of security group %s in %s after its rules changed; nothing else in the account was read", change.GroupID, region))
	result.Assets = append(result.Assets, a)
	if edge != nil {
		result.Edges = append(result.Edges, *edge)
	}
	return result, nil
}
