package runtimeevent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Decode reads a delivery in any of the three framings (one JSON object, a
// JSON array of objects, newline-delimited objects) and normalises each object
// from the sensor's native shape (Falco, Tetragon, Sysdig Secure, GuardDuty
// via EventBridge). A body over MaxBodyBytes, or over the
// reader's own size limit, returns ErrTooLarge, so the transport can answer
// 413. Anything else wrong is ErrInvalid naming the index of the offending
// event.
func Decode(r io.Reader, cluster string, now time.Time) (Batch, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxBodyBytes+1))
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) || len(body) > MaxBodyBytes {
		return Batch{}, fmt.Errorf("Decode: %w", ErrTooLarge)
	}
	if err != nil {
		return Batch{}, fmt.Errorf("Decode: %w", err)
	}
	raws, err := frame(body)
	if err != nil {
		return Batch{}, err
	}
	if len(raws) == 0 {
		return Batch{}, invalid("body: no events")
	}
	if len(raws) > MaxEvents {
		return Batch{}, invalid("body: more than %d objects in one request", MaxEvents)
	}
	var batch Batch
	for i, raw := range raws {
		if !utf8.Valid(raw) {
			return Batch{}, invalid("event %d: invalid UTF-8", i)
		}
		ev, ignored, err := normalise(raw, cluster, now)
		if err != nil {
			return Batch{}, invalid("event %d: %v", i, err)
		}
		if ignored {
			batch.Ignored++
			continue
		}
		batch.Events = append(batch.Events, ev)
	}
	return batch, nil
}

func invalid(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, a...))
}

// frame splits the body into its JSON values: an array's elements, or the
// stream of objects of a single object or NDJSON body. Both read through a
// token decoder and stop at MaxEvents+1 values, so the count check never needs
// the whole of a huge array.
func frame(body []byte) ([]json.RawMessage, error) {
	body = bytes.TrimSpace(body)
	dec := json.NewDecoder(bytes.NewReader(body))
	var raws []json.RawMessage
	if len(body) > 0 && body[0] == '[' {
		if _, err := dec.Token(); err != nil {
			return nil, invalid("body: not a valid JSON array (%v)", err)
		}
		for dec.More() && len(raws) <= MaxEvents {
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, invalid("event %d: not valid JSON (%v)", len(raws), err)
			}
			raws = append(raws, raw)
		}
		if len(raws) > MaxEvents {
			return raws, nil
		}
		if _, err := dec.Token(); err != nil {
			return nil, invalid("body: not a valid JSON array (%v)", err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			return nil, invalid("body: data after the JSON array")
		}
		return raws, nil
	}
	for len(raws) <= MaxEvents {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			return raws, nil
		}
		if err != nil {
			return nil, invalid("event %d: not valid JSON (%v)", len(raws), err)
		}
		raws = append(raws, raw)
	}
	return raws, nil
}

// tetragonKinds are the event keys of Tetragon's GetEventsResponse that carry a
// process or are the sensor's own notices.
var tetragonKinds = []string{
	"process_exec", "process_exit", "process_kprobe", "process_tracepoint",
	"process_uprobe", "process_loader", "process_lsm", "process_usdt",
	"process_throttle", "rate_limit_info", "test",
}

// ignoredKinds are accepted and not stored: process_exit adds volume and no
// signal, and the other three are the sensor's own notices (throttling, rate
// limiting, a test message) that say nothing about a workload.
var ignoredKinds = map[string]bool{
	"process_exit": true, "process_throttle": true, "rate_limit_info": true, "test": true,
}

func normalise(raw json.RawMessage, cluster string, now time.Time) (Event, bool, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return Event{}, false, errors.New("not a JSON object")
	}
	var kinds []string
	for _, k := range tetragonKinds {
		if _, ok := top[k]; ok {
			kinds = append(kinds, k)
		}
	}
	var ev Event
	var ignored bool
	var err error
	switch {
	case len(kinds) > 1:
		return Event{}, false, errShape
	case len(kinds) == 1:
		ev, ignored, err = tetragonEvent(raw, kinds[0])
	case guardDutyShape(top):
		ev, ignored, err = guardDutyEventFrom(raw)
	case sysdigShape(top):
		ev, err = sysdigEventFrom(raw)
	default:
		ev, err = falcoEvent(raw)
	}
	if err != nil || ignored {
		return Event{}, ignored, err
	}
	ev.Cluster = cluster
	if err := finish(&ev, now); err != nil {
		return Event{}, false, err
	}
	return ev, false, nil
}

type falcoAlert struct {
	Rule         *string        `json:"rule"`
	Output       *string        `json:"output"`
	Priority     *string        `json:"priority"`
	Time         *string        `json:"time"`
	Hostname     string         `json:"hostname"`
	OutputFields map[string]any `json:"output_fields"`
}

func falcoEvent(raw json.RawMessage) (Event, error) {
	var a falcoAlert
	if err := json.Unmarshal(raw, &a); err != nil ||
		a.Rule == nil || a.Output == nil || a.Priority == nil || a.Time == nil || *a.Rule == "" {
		return Event{}, errShape
	}
	at, err := time.Parse(time.RFC3339Nano, *a.Time)
	if err != nil {
		return Event{}, errors.New("time: not an RFC 3339 timestamp")
	}
	f := a.OutputFields
	ev := Event{
		Source: SourceFalco, ObservedAt: at, Rule: *a.Rule,
		Severity:  falcoSeverity(*a.Priority),
		Namespace: field(f, "k8s.ns.name"), Pod: field(f, "k8s.pod.name"),
		PodUID: field(f, "k8s.pod.uid"), Container: field(f, "container.name"),
		Image:   field(f, "container.image.repository"),
		Node:    first(a.Hostname, field(f, "evt.hostname")),
		Binary:  first(field(f, "proc.exepath"), field(f, "proc.name")),
		Args:    field(f, "proc.cmdline"),
		Message: *a.Output,
	}
	if tag := field(f, "container.image.tag"); ev.Image != "" && tag != "" {
		ev.Image += ":" + tag
	}
	ev.Exec = execField(f)
	return ev, nil
}

// execField reports whether Falco output fields describe a process start with
// its executable path: evt.type execve or execveat and proc.exepath set.
func execField(f map[string]any) bool {
	t := field(f, "evt.type")
	return (t == "execve" || t == "execveat") && field(f, "proc.exepath") != ""
}

// falcoSeverities are Falco's eight priorities, lower-cased.
var falcoSeverities = map[string]bool{
	"emergency": true, "alert": true, "critical": true, "error": true,
	"warning": true, "notice": true, "informational": true, "debug": true,
}

// falcoSeverity is the priority Falco states, case-insensitively, or empty
// (unknown) for anything that is not one of its eight levels.
func falcoSeverity(priority string) string {
	p := strings.ToLower(priority)
	if falcoSeverities[p] {
		return p
	}
	return ""
}

// field reads a string output field. Falco prints "<NA>" for a field the event
// does not have; that is absence, not a value.
func field(f map[string]any, key string) string {
	s, _ := f[key].(string)
	if s == "<NA>" {
		return ""
	}
	return s
}

func first(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

type tetragonProcess struct {
	Process *struct {
		Binary    string `json:"binary"`
		Arguments string `json:"arguments"`
		Pod       *struct {
			Namespace    string `json:"namespace"`
			Name         string `json:"name"`
			UID          string `json:"uid"`
			Workload     string `json:"workload"`
			WorkloadKind string `json:"workload_kind"`
			Container    *struct {
				Name  string `json:"name"`
				Image *struct {
					Name string `json:"name"`
				} `json:"image"`
			} `json:"container"`
		} `json:"pod"`
	} `json:"process"`
	PolicyName string   `json:"policy_name"`
	Message    string   `json:"message"`
	Tags       []string `json:"tags"`
	probeFields
}

// tetragonSeverity is the severity a Tetragon policy states through its tags:
// "critical", "severity:critical" or "severity=critical" (any case) is
// critical. Tetragon has no severity field, so with no such tag it is unknown.
func tetragonSeverity(tags []string) string {
	for _, t := range tags {
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "critical", "severity:critical", "severity=critical":
			return "critical"
		}
	}
	return ""
}

func tetragonEvent(raw json.RawMessage, kind string) (Event, bool, error) {
	var top map[string]json.RawMessage
	_ = json.Unmarshal(raw, &top)
	var envelope struct {
		Time     *string `json:"time"`
		NodeName string  `json:"node_name"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Event{}, false, errShape
	}
	var inner tetragonProcess
	if err := json.Unmarshal(top[kind], &inner); err != nil || bytes.TrimSpace(top[kind])[0] != '{' {
		return Event{}, false, errShape
	}
	if ignoredKinds[kind] {
		return Event{}, true, nil
	}
	if inner.Process == nil || envelope.Time == nil {
		return Event{}, false, errShape
	}
	at, err := time.Parse(time.RFC3339Nano, *envelope.Time)
	if err != nil {
		return Event{}, false, errors.New("time: not an RFC 3339 timestamp")
	}
	p := inner.Process
	ev := Event{
		Source: SourceTetragon, ObservedAt: at, Node: envelope.NodeName,
		Rule:   first(inner.PolicyName, kind),
		Binary: p.Binary, Args: p.Arguments,
		Message: probeMessage(kind, inner.probeFields, inner.Message),
		Exec:    kind == "process_exec", Severity: tetragonSeverity(inner.Tags),
	}
	facts := probeStructured(kind, inner.probeFields)
	ev.Probe, ev.DestAddr, ev.DestPort, ev.Protocol, ev.Path = facts.Probe, facts.DestAddr, facts.DestPort, facts.Protocol, facts.Path
	if pod := p.Pod; pod != nil {
		ev.Namespace, ev.Pod, ev.PodUID = pod.Namespace, pod.Name, pod.UID
		ev.Workload, ev.WorkloadKind = pod.Workload, pod.WorkloadKind
		if c := pod.Container; c != nil {
			ev.Container = c.Name
			if c.Image != nil {
				ev.Image = c.Image.Name
			}
		}
	}
	return ev, false, nil
}

// kubeName is an RFC 1123 subdomain: the shape of a namespace, pod or workload
// name. These build asset ids, so they are checked, never clipped.
var kubeName = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

// finish checks every string, clips the free text and applies the time rules.
func finish(ev *Event, now time.Time) error {
	for _, f := range []struct{ name, value string }{
		{"rule", ev.Rule}, {"severity", ev.Severity}, {"namespace", ev.Namespace}, {"pod", ev.Pod}, {"pod_uid", ev.PodUID},
		{"container", ev.Container}, {"image", ev.Image}, {"node", ev.Node}, {"binary", ev.Binary},
		{"args", ev.Args}, {"message", ev.Message}, {"workload", ev.Workload}, {"workload_kind", ev.WorkloadKind},
	} {
		if !utf8.ValidString(f.value) || strings.ContainsRune(f.value, 0) {
			return fmt.Errorf("%s: invalid UTF-8 or NUL byte", f.name)
		}
	}
	for _, n := range []struct {
		name, value string
		limit       int
	}{{"namespace", ev.Namespace, maxNamespace}, {"pod", ev.Pod, maxName}, {"workload", ev.Workload, maxName}} {
		if n.value != "" && (len(n.value) > n.limit || !kubeName.MatchString(n.value)) {
			return fmt.Errorf("%s: not a valid Kubernetes name", n.name)
		}
	}
	if len(ev.Rule) > maxRule {
		return ErrInvalidRule
	}
	ev.Binary = clip(ev.Binary, maxBinary)
	ev.Args = clip(ev.Args, maxArgs)
	ev.Message = clip(ev.Message, maxMessage)
	for _, p := range []*string{&ev.Severity, &ev.Container, &ev.Image, &ev.Node, &ev.WorkloadKind} {
		*p = clip(*p, maxName)
	}
	ev.ObservedAt = ev.ObservedAt.UTC()
	if ev.ObservedAt.After(now.Add(MaxFutureSkew)) {
		return errors.New("time: too far in the future")
	}
	if ev.ObservedAt.Before(now.Add(-MaxAge)) {
		return errors.New("time: older than 7 days")
	}
	return nil
}

// clip shortens s to at most limit bytes without splitting a multi-byte rune.
func clip(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
