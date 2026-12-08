package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/oracle/oci-go-sdk/v65/events"
	"github.com/oracle/oci-go-sdk/v65/logging"
	"github.com/oracle/oci-go-sdk/v65/ons"
)

// maxEventPattern bounds the event type patterns a rule may carry; a longer
// value is ignored rather than stored.
const maxEventPattern = 256

// emptyJSON reports a condition value that constrains nothing.
func emptyJSON(raw json.RawMessage) bool {
	switch strings.TrimSpace(string(raw)) {
	case "", "null", "{}", "[]", `""`:
		return true
	}
	return false
}

// conditionEventTypes returns the event types an Events rule condition selects.
// Every field of a condition narrows which events match, so a rule counts only
// when its sole constraint is the event type: any other field with a value
// (data, eventID, source, eventTypeVersion, ...) means the rule does not watch
// the tenancy and it returns false, as it does for a condition that cannot be
// read. A condition without an eventType matches every event and is reported as
// the single pattern "*".
func conditionEventTypes(condition string) ([]string, bool) {
	var c map[string]json.RawMessage
	if err := json.Unmarshal([]byte(condition), &c); err != nil || c == nil {
		return nil, false
	}
	var raw json.RawMessage
	for k, v := range c {
		if strings.EqualFold(k, "eventType") {
			raw = v
			continue
		}
		if !emptyJSON(v) {
			return nil, false
		}
	}
	if raw == nil {
		return []string{"*"}, true
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		var one string
		if err := json.Unmarshal(raw, &one); err != nil {
			return nil, false
		}
		many = []string{one}
	}
	if len(many) == 0 {
		return nil, false
	}
	for i, t := range many {
		many[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(t, ".begin"), ".end"))
		if len(many[i]) > maxEventPattern {
			return nil, false
		}
	}
	return many, true
}

// eventRule is an enabled, tenancy-wide rule that notifies at least one topic.
type eventRule struct {
	types  []string
	topics []string
}

// ruleTopics returns the topics an enabled rule delivers to through its active
// Notifications actions.
func ruleTopics(ctx context.Context, c events.EventsClient, id string) ([]string, error) {
	r, err := c.GetRule(ctx, events.GetRuleRequest{RuleId: &id})
	if err != nil {
		return nil, err
	}
	if r.Actions == nil {
		return nil, fmt.Errorf("rule without actions")
	}
	var topics []string
	for _, a := range r.Actions.Actions {
		n, ok := a.(events.NotificationServiceAction)
		if ok && a.GetIsEnabled() != nil && *a.GetIsEnabled() && a.GetLifecycleState() == events.ActionLifecycleStateActive && n.TopicId != nil && *n.TopicId != "" {
			topics = append(topics, *n.TopicId)
		}
	}
	return topics, nil
}

// readEventRules collects the enabled, tenancy-wide rules of one compartment
// that notify a topic.
func readEventRules(ctx context.Context, c events.EventsClient, compartment string) ([]eventRule, error) {
	var rules []eventRule
	req := events.ListRulesRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListRules(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing rule list")
		}
		for _, rule := range r.Items {
			if rule.Id == nil || rule.Condition == nil || rule.IsEnabled == nil || !*rule.IsEnabled || rule.LifecycleState != events.RuleLifecycleStateActive {
				continue
			}
			t, ok := conditionEventTypes(*rule.Condition)
			if !ok {
				continue
			}
			topics, err := ruleTopics(ctx, c, *rule.Id)
			if err != nil {
				return nil, err
			}
			if len(topics) > 0 {
				rules = append(rules, eventRule{types: t, topics: topics})
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list event rules: %w", err)
	}
	return rules, nil
}

// subscriptions is what one compartment's subscription list yields: the
// number of active subscriptions and the topics they belong to.
type subscriptions struct {
	count  int
	topics []string
}

func readSubscriptions(ctx context.Context, c ons.NotificationDataPlaneClient, compartment string) (subscriptions, error) {
	var out subscriptions
	req := ons.ListSubscriptionsRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListSubscriptions(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing subscription list")
		}
		for _, s := range r.Items {
			if s.LifecycleState != ons.SubscriptionSummaryLifecycleStateActive {
				continue
			}
			out.count++
			if s.TopicId != nil && *s.TopicId != "" {
				out.topics = append(out.topics, *s.TopicId)
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return subscriptions{}, fmt.Errorf("list subscriptions: %w", err)
	}
	return out, nil
}

// readLogs lists the enabled service logs of one compartment as sink keys.
func readLogs(ctx context.Context, c logging.LoggingManagementClient, region, compartment string) ([]string, error) {
	var groups []string
	greq := logging.ListLogGroupsRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		greq.Page = page
		r, err := c.ListLogGroups(ctx, greq)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing log group list")
		}
		for _, g := range r.Items {
			if g.Id != nil {
				groups = append(groups, *g.Id)
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list log groups: %w", err)
	}
	var keys []string
	for _, id := range groups {
		lreq := logging.ListLogsRequest{LogGroupId: &id, LogType: logging.ListLogsLogTypeService, LifecycleState: logging.ListLogsLifecycleStateActive}
		err := networkPages(func(page *string) (*string, error) {
			lreq.Page = page
			r, err := c.ListLogs(ctx, lreq)
			if err != nil {
				return nil, err
			}
			if r.Items == nil {
				return nil, fmt.Errorf("missing log list")
			}
			for _, l := range r.Items {
				if l.IsEnabled == nil || !*l.IsEnabled || l.Configuration == nil {
					continue
				}
				src, ok := l.Configuration.Source.(logging.OciService)
				if !ok || src.Service == nil || src.Resource == nil {
					continue
				}
				category := ""
				if src.Category != nil {
					category = *src.Category
				}
				keys = append(keys, logKey(region, *src.Service, category, *src.Resource))
			}
			return r.OpcNextPage, nil
		})
		if err != nil {
			return nil, fmt.Errorf("list logs: %w", err)
		}
	}
	return keys, nil
}
