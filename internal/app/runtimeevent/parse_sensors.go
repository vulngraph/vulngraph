package runtimeevent

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Two more sensor shapes, each recognised by keys the others never carry:
//
//   - Sysdig Secure runtime policy events, as its Event Forwarder sends them:
//     a "content" object with "ruleName" (Falco-compatible output fields under
//     content.fields) and Sysdig's "labels".
//   - AWS GuardDuty Runtime Monitoring findings as EventBridge delivers them:
//     "source": "aws.guardduty" with the finding under "detail".

// errShape is the one refusal for an object no decoder recognises.
var errShape = errors.New("matches no supported sensor event shape (Falco, Tetragon, Sysdig Secure, GuardDuty via EventBridge)")

// sysdigShape reports whether top is a Sysdig Secure event: a content object
// naming its rule.
func sysdigShape(top map[string]json.RawMessage) bool {
	var c struct {
		RuleName *string `json:"ruleName"`
	}
	raw, ok := top["content"]
	return ok && json.Unmarshal(raw, &c) == nil && c.RuleName != nil
}

// guardDutyShape reports whether top is an EventBridge GuardDuty event.
func guardDutyShape(top map[string]json.RawMessage) bool {
	var src string
	_, hasDetail := top["detail"]
	return hasDetail && json.Unmarshal(top["source"], &src) == nil && src == "aws.guardduty"
}

type sysdigEvent struct {
	Timestamp *json.Number `json:"timestamp"`
	Name      string       `json:"name"`
	Severity  *int         `json:"severity"`
	Content   struct {
		RuleName string         `json:"ruleName"`
		Output   string         `json:"output"`
		Fields   map[string]any `json:"fields"`
	} `json:"content"`
	Labels map[string]any `json:"labels"`
}

// sysdigEvent maps a Sysdig Secure event. Sysdig's severity is a number its
// Event Forwarding documentation groups as High (0 to 3), Medium (4 and 5),
// Low (6) and Info (7); any other number is unknown. It is not Falco's scale:
// Sysdig's top level is High, which is stored as error, never critical, so a
// Sysdig event never raises an alert (Promotable). The timestamp is
// Unix time in nanoseconds (microseconds and milliseconds are accepted by
// magnitude). Kubernetes names come from Falco's output fields first, then
// from Sysdig's labels.
func sysdigEventFrom(raw json.RawMessage) (Event, error) {
	var s sysdigEvent
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&s); err != nil || s.Timestamp == nil || s.Content.RuleName == "" {
		return Event{}, errShape
	}
	at, err := unixAny(*s.Timestamp)
	if err != nil {
		return Event{}, err
	}
	f, l := s.Content.Fields, s.Labels
	ev := Event{
		Source: SourceSysdig, ObservedAt: at, Rule: s.Content.RuleName,
		Namespace: first(field(f, "k8s.ns.name"), field(l, "kubernetes.namespace.name")),
		Pod:       first(field(f, "k8s.pod.name"), field(l, "kubernetes.pod.name")),
		PodUID:    field(f, "k8s.pod.uid"),
		Container: first(field(f, "container.name"), field(l, "container.name")),
		Image:     first(field(f, "container.image.repository"), field(l, "container.image.repo")),
		Node:      first(field(l, "host.hostName"), field(f, "evt.hostname")),
		Binary:    first(field(f, "proc.exepath"), field(f, "proc.name")),
		Args:      field(f, "proc.cmdline"),
		Message:   first(s.Content.Output, s.Name),
	}
	if tag := first(field(f, "container.image.tag"), field(l, "container.image.tag")); ev.Image != "" && tag != "" {
		ev.Image += ":" + tag
	}
	ev.Exec = execField(f)
	if s.Severity != nil {
		ev.Severity = sysdigLevel(*s.Severity)
	}
	return ev, nil
}

// sysdigLevel maps Sysdig's severity onto the stored levels: High as error,
// Medium as warning, Low as notice, Info as informational.
func sysdigLevel(n int) string {
	switch {
	case n >= 0 && n <= 3:
		return "error"
	case n == 4 || n == 5:
		return "warning"
	case n == 6:
		return "notice"
	case n == 7:
		return "informational"
	}
	return ""
}

// unixAny reads a Unix timestamp in ns, µs or ms, told apart by magnitude.
func unixAny(n json.Number) (time.Time, error) {
	v, err := n.Int64()
	if err != nil || v <= 0 {
		return time.Time{}, errors.New("timestamp: not a positive Unix time")
	}
	switch {
	case v > 1e17:
		return time.Unix(0, v), nil
	case v > 1e14:
		return time.UnixMicro(v), nil
	default:
		return time.UnixMilli(v), nil
	}
}

type guardDutyEvent struct {
	Time   *string `json:"time"`
	Detail struct {
		Type     string   `json:"type"`
		Title    string   `json:"title"`
		Severity *float64 `json:"severity"`
		Resource struct {
			ResourceType      string `json:"resourceType"`
			EksClusterDetails *struct {
				Name string `json:"name"`
			} `json:"eksClusterDetails"`
			KubernetesDetails *struct {
				KubernetesWorkloadDetails *struct {
					Name       string `json:"name"`
					Type       string `json:"type"`
					UID        string `json:"uid"`
					Namespace  string `json:"namespace"`
					Containers []struct {
						Name  string `json:"name"`
						Image string `json:"image"`
					} `json:"containers"`
				} `json:"kubernetesWorkloadDetails"`
			} `json:"kubernetesDetails"`
		} `json:"resource"`
		Service struct {
			EventLastSeen  string `json:"eventLastSeen"`
			RuntimeDetails *struct {
				Process *struct {
					Name           string `json:"name"`
					ExecutablePath string `json:"executablePath"`
				} `json:"process"`
			} `json:"runtimeDetails"`
		} `json:"service"`
	} `json:"detail"`
}

// guardDutyWorkloadKinds maps GuardDuty's plural workload types to the
// Kubernetes kinds the connector collects as assets.
var guardDutyWorkloadKinds = map[string]string{
	"deployments": "Deployment", "statefulsets": "StatefulSet", "daemonsets": "DaemonSet", "jobs": "Job",
}

// guardDutyEventFrom maps a GuardDuty finding delivered by EventBridge. Only
// EKS findings with Kubernetes workload details describe something in a
// cluster; any other GuardDuty finding (EC2, ECS, S3, IAM) is accepted and
// ignored, because the AWS connector already imports it as a finding and it
// names no pod. GuardDuty's 1-10 severity maps onto Falco's levels: 9 and
// above critical, 7 and above error, 4 and above warning, below 4 notice.
func guardDutyEventFrom(raw json.RawMessage) (Event, bool, error) {
	var g guardDutyEvent
	if err := json.Unmarshal(raw, &g); err != nil {
		return Event{}, false, errShape
	}
	d := g.Detail
	if d.Type == "" || g.Time == nil {
		return Event{}, false, errShape
	}
	k := d.Resource.KubernetesDetails
	if !strings.EqualFold(d.Resource.ResourceType, "EKSCluster") || k == nil || k.KubernetesWorkloadDetails == nil {
		return Event{}, true, nil
	}
	at, err := time.Parse(time.RFC3339Nano, first(d.Service.EventLastSeen, *g.Time))
	if err != nil {
		return Event{}, false, errors.New("time: not an RFC 3339 timestamp")
	}
	w := k.KubernetesWorkloadDetails
	ev := Event{
		Source: SourceGuardDuty, ObservedAt: at, Rule: d.Type,
		Severity: guardDutyLevel(d.Severity), Namespace: w.Namespace,
		Message: d.Title,
	}
	switch kind, ok := guardDutyWorkloadKinds[strings.ToLower(w.Type)]; {
	case strings.EqualFold(w.Type, "pods") || strings.EqualFold(w.Type, "pod"):
		ev.Pod, ev.PodUID = w.Name, w.UID
	case ok:
		ev.Workload, ev.WorkloadKind = w.Name, kind
	}
	if len(w.Containers) > 0 {
		ev.Container, ev.Image = w.Containers[0].Name, w.Containers[0].Image
	}
	if rt := d.Service.RuntimeDetails; rt != nil && rt.Process != nil {
		ev.Binary = first(rt.Process.ExecutablePath, rt.Process.Name)
	}
	if c := d.Resource.EksClusterDetails; c != nil && c.Name != "" {
		ev.Message = fmt.Sprintf("%s (EKS cluster %s)", ev.Message, c.Name)
	}
	return ev, false, nil
}

func guardDutyLevel(sev *float64) string {
	if sev == nil || math.IsNaN(*sev) {
		return ""
	}
	switch s := *sev; {
	case s >= 9:
		return "critical"
	case s >= 7:
		return "error"
	case s >= 4:
		return "warning"
	case s > 0:
		return "notice"
	}
	return ""
}
