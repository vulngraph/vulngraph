package runtimeevent

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzDecode feeds arbitrary bodies to the decoder, seeded with every sensor
// shape it reads (Falco, Tetragon, Sysdig Secure, GuardDuty via EventBridge).
// Whatever comes in, a decoded event names a known sensor, a rule within its
// bound, valid UTF-8 text and a time inside the accepted window, and a
// Sysdig event is never critical enough to page (sysdigLevel).
func FuzzDecode(f *testing.F) {
	entries, err := fixtures.ReadDir("testdata")
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		b, err := fixtures.ReadFile("testdata/" + e.Name())
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b))
	}
	f.Add(`{"timestamp":1796725200000,"severity":0,"content":{"ruleName":"r","fields":{"evt.type":"execve","proc.exepath":"/tmp/x"}}}`)
	f.Add(`{"source":"aws.guardduty","time":"2026-12-08T10:00:00Z","detail":{"type":"Execution:Runtime/NewBinaryExecuted","severity":8.5}}`)
	f.Add(`[` + critical("Shell", "Critical", "2026-12-08T10:25:00Z") + `]`)
	known := map[string]bool{SourceFalco: true, SourceTetragon: true, SourceSysdig: true, SourceGuardDuty: true}
	f.Fuzz(func(t *testing.T, body string) {
		b, err := Decode(strings.NewReader(body), "prod", now)
		if err != nil {
			return
		}
		for _, ev := range b.Events {
			if !known[ev.Source] {
				t.Fatalf("event from unknown source %q", ev.Source)
			}
			if ev.Rule == "" || len(ev.Rule) > maxRule {
				t.Fatalf("rule out of bounds: %d bytes", len(ev.Rule))
			}
			for _, s := range []string{ev.Rule, ev.Message, ev.Namespace, ev.Pod, ev.Container, ev.Image, ev.Binary, ev.Args} {
				if !utf8.ValidString(s) {
					t.Fatalf("invalid UTF-8 in a decoded field: %q", s)
				}
			}
			if ev.ObservedAt.After(now.Add(MaxFutureSkew)) || ev.ObservedAt.Before(now.Add(-MaxAge)) {
				t.Fatalf("observed_at %s outside the accepted window", ev.ObservedAt)
			}
			if ev.Source == SourceSysdig && Promotable(ev) {
				t.Fatalf("a Sysdig event is promotable: severity %q", ev.Severity)
			}
		}
	})
}
