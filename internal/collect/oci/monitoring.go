package oci

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/oracle/oci-go-sdk/v65/events"
	"github.com/oracle/oci-go-sdk/v65/logging"
	"github.com/oracle/oci-go-sdk/v65/ons"
)

// maxEventPattern bounds the event type patterns a rule may carry; a longer
// value is ignored rather than stored.
const maxEventPattern = 256

// conditionEventTypes returns the event types an Events rule condition selects.
// A condition without an eventType matches every event, which is reported as
// the single pattern "*". It returns false when the condition narrows events by
// their data (a rule for one resource does not watch the tenancy) or cannot be
// read.
func conditionEventTypes(condition string) ([]string, bool) {
	var c map[string]json.RawMessage
	if err := json.Unmarshal([]byte(condition), &c); err != nil || c == nil {
		return nil, false
	}
	if d := strings.TrimSpace(string(c["data"])); d != "" && d != "null" && d != "{}" {
		return nil, false
	}
	raw, present := c["eventType"]
	if !present {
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

// notifiesTopic reports whether an enabled rule delivers to Notifications.
func notifiesTopic(ctx context.Context, c events.EventsClient, id string) (bool, error) {
	r, err := c.GetRule(ctx, events.GetRuleRequest{RuleId: &id})
	if err != nil {
		return false, err
	}
	if r.Actions == nil {
		return false, fmt.Errorf("rule without actions")
	}
	for _, a := range r.Actions.Actions {
		if _, ok := a.(events.NotificationServiceAction); ok && a.GetIsEnabled() != nil && *a.GetIsEnabled() && a.GetLifecycleState() == events.ActionLifecycleStateActive {
			return true, nil
		}
	}
	return false, nil
}

// readEventRules collects the event types watched by enabled, tenancy-wide
// rules of one compartment that notify a topic.
func readEventRules(ctx context.Context, c events.EventsClient, compartment string) ([]string, error) {
	var types []string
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
			notifies, err := notifiesTopic(ctx, c, *rule.Id)
			if err != nil {
				return nil, err
			}
			if notifies {
				types = append(types, t...)
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list event rules: %w", err)
	}
	slices.Sort(types)
	return slices.Compact(types), nil
}

func countSubscriptions(ctx context.Context, c ons.NotificationDataPlaneClient, compartment string) (int, error) {
	n := 0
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
			if s.LifecycleState == ons.SubscriptionSummaryLifecycleStateActive {
				n++
			}
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return 0, fmt.Errorf("list subscriptions: %w", err)
	}
	return n, nil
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
