package runtimeevent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

// Decode reads a delivery in any of the three framings (one JSON object, a
// JSON array of objects, newline-delimited objects) and normalises each object
// from the sensor's native shape. A body over the reader's size limit returns
// ErrTooLarge, so the transport can answer 413. Anything else wrong is
// ErrInvalid naming the index of the offending event.
func Decode(r io.Reader, cluster string, now time.Time) (Batch, error) {
	body, err := io.ReadAll(r)
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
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
		return Batch{}, invalid("body: more than %d events in one request", MaxEvents)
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
// stream of objects of a single object or NDJSON body. At most MaxEvents+1
// values are read, so the count check never needs the whole of a huge array.
func frame(body []byte) ([]json.RawMessage, error) {
	body = bytes.TrimSpace(body)
	if len(body) > 0 && body[0] == '[' {
		var raws []json.RawMessage
		if err := json.Unmarshal(body, &raws); err != nil {
			return nil, invalid("body: not a valid JSON array (%v)", err)
		}
		return raws, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	var raws []json.RawMessage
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

// tetragonKinds are the event keys that carry a process. process_exit is
// accepted and dropped: it adds volume and no signal. process_throttle (a
// sensor's own notice that it dropped events) is dropped for the same reason.
var tetragonKinds = []string{
	"process_exec", "process_exit", "process_kprobe", "process_tracepoint",
	"process_uprobe", "process_loader", "process_lsm", "process_usdt", "process_throttle",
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
	switch {
	case len(kinds) > 1:
		return Event{}, false, errors.New("matches neither the Falco nor the Tetragon event shape")
	case len(kinds) == 1:
		var ignored bool
		var err error
		if ev, ignored, err = tetragonEvent(raw, kinds[0]); err != nil || ignored {
			return Event{}, ignored, err
		}
	default:
		var err error
		if ev, err = falcoEvent(raw); err != nil {
			return Event{}, false, err
		}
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
		return Event{}, errors.New("matches neither the Falco nor the Tetragon event shape")
	}
	at, err := time.Parse(time.RFC3339Nano, *a.Time)
	if err != nil {
		return Event{}, errors.New("time: not an RFC 3339 timestamp")
	}
	f := a.OutputFields
	ev := Event{
		Source: SourceFalco, ObservedAt: at, Rule: *a.Rule,
		Severity:  strings.ToLower(*a.Priority),
		Namespace: field(f, "k8s.ns.name"), Pod: field(f, "k8s.pod.name"),
		Container: field(f, "container.name"),
		Image:     field(f, "container.image.repository"),
		Node:      first(a.Hostname, field(f, "evt.hostname")),
		Binary:    first(field(f, "proc.exepath"), field(f, "proc.name")),
		Args:      field(f, "proc.cmdline"),
		Message:   *a.Output,
	}
	if tag := field(f, "container.image.tag"); ev.Image != "" && tag != "" {
		ev.Image += ":" + tag
	}
	return ev, nil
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
	PolicyName string `json:"policy_name"`
	Message    string `json:"message"`
}

func tetragonEvent(raw json.RawMessage, kind string) (Event, bool, error) {
	var top map[string]json.RawMessage
	_ = json.Unmarshal(raw, &top)
	var envelope struct {
		Time     *string `json:"time"`
		NodeName string  `json:"node_name"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return Event{}, false, errors.New("matches neither the Falco nor the Tetragon event shape")
	}
	var inner tetragonProcess
	if err := json.Unmarshal(top[kind], &inner); err != nil || bytes.TrimSpace(top[kind])[0] != '{' {
		return Event{}, false, errors.New("matches neither the Falco nor the Tetragon event shape")
	}
	if kind == "process_exit" || kind == "process_throttle" {
		return Event{}, true, nil
	}
	if inner.Process == nil || envelope.Time == nil {
		return Event{}, false, errors.New("matches neither the Falco nor the Tetragon event shape")
	}
	at, err := time.Parse(time.RFC3339Nano, *envelope.Time)
	if err != nil {
		return Event{}, false, errors.New("time: not an RFC 3339 timestamp")
	}
	p := inner.Process
	ev := Event{
		Source: SourceTetragon, ObservedAt: at, Node: envelope.NodeName,
		Rule:   first(inner.PolicyName, kind),
		Binary: p.Binary, Args: p.Arguments, Message: inner.Message,
	}
	if pod := p.Pod; pod != nil {
		ev.Namespace, ev.Pod = pod.Namespace, pod.Name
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

// finish checks every string, clips the free text and applies the time rules.
func finish(ev *Event, now time.Time) error {
	for _, f := range []struct{ name, value string }{
		{"rule", ev.Rule}, {"severity", ev.Severity}, {"namespace", ev.Namespace}, {"pod", ev.Pod},
		{"container", ev.Container}, {"image", ev.Image}, {"node", ev.Node}, {"binary", ev.Binary},
		{"args", ev.Args}, {"message", ev.Message}, {"workload", ev.Workload}, {"workload_kind", ev.WorkloadKind},
	} {
		if !utf8.ValidString(f.value) || strings.ContainsRune(f.value, 0) {
			return fmt.Errorf("%s: invalid UTF-8 or NUL byte", f.name)
		}
	}
	ev.Rule = clip(ev.Rule, maxRule)
	ev.Binary = clip(ev.Binary, maxBinary)
	ev.Args = clip(ev.Args, maxArgs)
	ev.Message = clip(ev.Message, maxMessage)
	for _, p := range []*string{&ev.Severity, &ev.Namespace, &ev.Pod, &ev.Container, &ev.Image, &ev.Node, &ev.Workload, &ev.WorkloadKind} {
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
