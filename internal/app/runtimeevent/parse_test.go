package runtimeevent

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

var now = time.Date(2026, 12, 8, 10, 30, 0, 0, time.UTC)

//go:embed testdata/*.json
var fixtures embed.FS

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := fixtures.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return string(b)
}

func decode(t *testing.T, body string) (Batch, error) {
	t.Helper()
	return Decode(strings.NewReader(body), "prod", now)
}

func mustDecodeOne(t *testing.T, name string) Event {
	t.Helper()
	b, err := decode(t, fixture(t, name))
	require.NoError(t, err)
	require.Len(t, b.Events, 1)
	return b.Events[0]
}

func TestDecode_FalcoWithKubernetesFields(t *testing.T) {
	ev := mustDecodeOne(t, "falco_k8s.json")
	require.Equal(t, Event{
		Source: SourceFalco, Cluster: "prod",
		ObservedAt: time.Date(2026, 12, 8, 10, 15, 0, 123456789, time.UTC),
		Rule:       "Terminal shell in container", Severity: "warning",
		Namespace: "shop", Pod: "web-5d8f7c9b6-x2k4q", Container: "web",
		Image: "registry.example.test/shop/web:1.4.2", Node: "worker-1",
		Binary: "/usr/bin/bash", Args: "bash -i", Message: ev.Message, Exec: true,
	}, ev)
	require.Contains(t, ev.Message, "Shell spawned in a container")
}

func TestDecode_FalcoHostLevelHasNoPod(t *testing.T) {
	ev := mustDecodeOne(t, "falco_host.json")
	require.Equal(t, "critical", ev.Severity)
	require.Empty(t, ev.Namespace, "null is absence")
	require.Empty(t, ev.Pod, "<NA> is absence")
	require.Empty(t, ev.Image)
	require.Equal(t, "cat", ev.Binary, "proc.name when there is no exepath")
	require.Equal(t, "worker-2", ev.Node)
}

func TestDecode_FalcoPriorityIsLowerCased(t *testing.T) {
	for _, p := range []string{"Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Informational", "Debug"} {
		body := fmt.Sprintf(`{"rule":"r","output":"o","priority":%q,"time":"2026-12-08T10:00:00Z"}`, p)
		b, err := decode(t, body)
		require.NoError(t, err)
		require.Equal(t, strings.ToLower(p), b.Events[0].Severity)
	}
}

func TestDecode_FalcoSeverityIsOneOfEightLevelsOrUnknown(t *testing.T) {
	for in, want := range map[string]string{
		"EMERGENCY": "emergency", "alert": "alert", "Critical": "critical", "eRRor": "error",
		"Warning": "warning", "NOTICE": "notice", "Informational": "informational", "debug": "debug",
		"Info": "", "": "", "bogus": "", "warning ": "", "<script>": "", "Warn": "",
	} {
		body := fmt.Sprintf(`{"rule":"r","output":"o","priority":%q,"time":"2026-12-08T10:00:00Z"}`, in)
		b, err := decode(t, body)
		require.NoError(t, err, in)
		require.Equal(t, want, b.Events[0].Severity, in)
	}
}

func TestDecode_Tetragon(t *testing.T) {
	exec := mustDecodeOne(t, "tetragon_exec.json")
	require.Equal(t, Event{
		Source: SourceTetragon, Cluster: "prod",
		ObservedAt: time.Date(2026, 12, 8, 10, 17, 0, 500123456, time.UTC),
		Rule:       "process_exec", Severity: "",
		Namespace: "shop", Pod: "web-5d8f7c9b6-x2k4q", Container: "web",
		Image: "registry.example.test/shop/web:1.4.2", Node: "worker-1",
		Binary: "/usr/bin/curl", Args: "-s http://example.test/payload.sh",
		Workload: "web", WorkloadKind: "Deployment", Exec: true,
	}, exec, "no policy: the event type is the rule; severity stays unknown")

	kp := mustDecodeOne(t, "tetragon_kprobe.json")
	require.Equal(t, "sensitive-file-read", kp.Rule, "policy name wins over the event type")
	require.Equal(t, "Sensitive file read; security_file_permission path=/etc/shadow", kp.Message)
	require.Empty(t, kp.Severity)
	require.Equal(t, "StatefulSet", kp.WorkloadKind)

	host := mustDecodeOne(t, "tetragon_host.json")
	require.Equal(t, "process_tracepoint", host.Rule)
	require.Empty(t, host.Pod)
}

func TestDecode_TetragonEveryEventType(t *testing.T) {
	for _, kind := range []string{"process_exec", "process_kprobe", "process_tracepoint", "process_uprobe", "process_loader", "process_lsm", "process_usdt"} {
		body := fmt.Sprintf(`{%q:{"process":{"binary":"/bin/x"}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`, kind)
		b, err := decode(t, body)
		require.NoError(t, err, kind)
		require.Len(t, b.Events, 1, kind)
		require.Equal(t, kind, b.Events[0].Rule)
	}
}

func TestDecode_TetragonExitAndThrottleAreAcceptedAndNotStored(t *testing.T) {
	b, err := decode(t, fixture(t, "tetragon_exit.json"))
	require.NoError(t, err)
	require.Empty(t, b.Events)
	require.Equal(t, 1, b.Ignored)

	for name, body := range map[string]string{
		"throttle":        `{"process_throttle":{"type":"THROTTLE_START"},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
		"rate limit info": `{"rate_limit_info":{"number_of_dropped_process_events":3},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
		"test":            `{"test":{"arr":[1],"int32":2},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
		"no time":         `{"rate_limit_info":{},"node_name":"n"}`,
	} {
		b, err = decode(t, body)
		require.NoError(t, err, name)
		require.Empty(t, b.Events, name)
		require.Equal(t, 1, b.Ignored, name)
	}
}

func TestDecode_Framings(t *testing.T) {
	one := strings.Join(strings.Fields(fixture(t, "falco_host.json")), " ")
	two := strings.Join(strings.Fields(fixture(t, "tetragon_kprobe.json")), " ")
	exit := strings.Join(strings.Fields(fixture(t, "tetragon_exit.json")), " ")
	for name, body := range map[string]string{
		"single":  one,
		"array":   "[" + one + "," + two + "," + exit + "]",
		"ndjson":  one + "\n" + two + "\n" + exit + "\n",
		"spacing": "  \n" + one + "\n\n" + two + "\n" + exit,
	} {
		b, err := decode(t, body)
		require.NoError(t, err, name)
		want := 2
		if name == "single" {
			want = 1
		}
		require.Len(t, b.Events, want, name)
		if name != "single" {
			require.Equal(t, 1, b.Ignored, name)
		}
	}
}

func TestDecode_EventCountLimit(t *testing.T) {
	ev := `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"}`
	for _, tc := range []struct {
		n    int
		sep  string
		wrap [2]string
	}{{MaxEvents, ",", [2]string{"[", "]"}}, {MaxEvents, "\n", [2]string{"", ""}}} {
		b, err := decode(t, tc.wrap[0]+strings.Repeat(ev+tc.sep, tc.n-1)+ev+tc.wrap[1])
		require.NoError(t, err)
		require.Len(t, b.Events, MaxEvents)
	}
	_, err := decode(t, "["+strings.Repeat(ev+",", MaxEvents)+ev+"]")
	require.ErrorIs(t, err, ErrInvalid)
	require.Contains(t, err.Error(), "more than 1000 objects")
	_, err = decode(t, strings.Repeat(ev+"\n", MaxEvents+1))
	require.ErrorIs(t, err, ErrInvalid)
	require.Contains(t, err.Error(), "more than 1000 objects")
}

// A 1 MiB array of one-byte values must not allocate an element per value: the
// frame stops at the limit.
func TestFrame_ArrayStopsAtTheLimit(t *testing.T) {
	body := []byte("[" + strings.Repeat("0,", MaxBodyBytes/2-2) + "0]")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	raws, err := frame(body)
	runtime.ReadMemStats(&after)
	require.NoError(t, err)
	require.Len(t, raws, MaxEvents+1, "one past the limit is enough to refuse")
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(256<<10))

	_, err = decode(t, string(body))
	require.ErrorIs(t, err, ErrInvalid)
	require.Contains(t, err.Error(), "more than 1000 objects")
}

func TestFrame_MalformedArrays(t *testing.T) {
	for name, body := range map[string]string{
		"unterminated":  `[{"a":1},`,
		"no close":      `[{"a":1}`,
		"trailing data": `[{"a":1}] {"b":2}`,
		"bad element":   `[{"a":1}, nope]`,
	} {
		_, err := frame([]byte(body))
		require.ErrorIs(t, err, ErrInvalid, name)
	}
}

func TestDecode_OversizedBodyIsTooLarge(t *testing.T) {
	rec := http.MaxBytesReader(nil, readCloser{strings.NewReader(strings.Repeat("x", 100))}, 10)
	_, err := Decode(rec, "prod", now)
	require.ErrorIs(t, err, ErrTooLarge)
	require.NotErrorIs(t, err, ErrInvalid)

	_, err = Decode(strings.NewReader(strings.Repeat("x", MaxBodyBytes+1)), "prod", now)
	require.ErrorIs(t, err, ErrTooLarge, "a reader with no limit of its own is capped too")
}

type readCloser struct{ *strings.Reader }

func (readCloser) Close() error { return nil }

func TestDecode_UnrecognisedObjectNamesItsIndex(t *testing.T) {
	good := `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"}`
	for name, bad := range map[string]string{
		"neither":          `{"hello":"world"}`,
		"falco no rule":    `{"output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"}`,
		"falco wrong type": `{"rule":1,"output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"}`,
		"tetragon no proc": `{"process_exec":{},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
		"tetragon two":     `{"process_exec":{"process":{}},"process_kprobe":{"process":{}},"time":"2026-12-08T10:00:00Z"}`,
		"tetragon no time": `{"process_exec":{"process":{}},"node_name":"n"}`,
		"bad time":         `{"rule":"r","output":"o","priority":"Notice","time":"yesterday"}`,
		"not an object":    `"text"`,
		"null":             `null`,
	} {
		_, err := decode(t, "["+good+","+good+","+bad+"]")
		require.ErrorIs(t, err, ErrInvalid, name)
		require.Contains(t, err.Error(), "event 2:", name)
		_, err = decode(t, good+"\n"+bad)
		require.ErrorIs(t, err, ErrInvalid, name)
		require.Contains(t, err.Error(), "event 1:", name)
	}
	_, err := decode(t, `{"rule":`)
	require.ErrorIs(t, err, ErrInvalid)
	for _, empty := range []string{"", "  ", "[]"} {
		_, err = decode(t, empty)
		require.ErrorIs(t, err, ErrInvalid, empty)
	}
}

func TestDecode_UnknownFieldsAreIgnored(t *testing.T) {
	b, err := decode(t, `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z","future":{"x":1},"tags":["a"]}`)
	require.NoError(t, err)
	require.Len(t, b.Events, 1)
}

func TestDecode_TimeBounds(t *testing.T) {
	at := func(d time.Duration) string {
		return fmt.Sprintf(`{"rule":"r","output":"o","priority":"Notice","time":%q}`, now.Add(d).Format(time.RFC3339Nano))
	}
	for name, tc := range map[string]struct {
		d  time.Duration
		ok bool
	}{
		"now":                {0, true},
		"edge of skew":       {MaxFutureSkew, true},
		"past skew":          {MaxFutureSkew + time.Second, false},
		"edge of age":        {-MaxAge, true},
		"older than 7 days":  {-MaxAge - time.Second, false},
		"a week and a month": {-37 * 24 * time.Hour, false},
	} {
		_, err := decode(t, at(tc.d))
		if tc.ok {
			require.NoError(t, err, name)
		} else {
			require.ErrorIs(t, err, ErrInvalid, name)
			require.Contains(t, err.Error(), "time:", name)
		}
	}
}

func TestDecode_RejectsNULAndInvalidUTF8(t *testing.T) {
	for name, body := range map[string]string{
		"nul in rule":     `{"rule":"a\u0000b","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z"}`,
		"nul in output":   `{"rule":"r","output":"o\u0000","priority":"Notice","time":"2026-12-08T10:00:00Z"}`,
		"nul in pod":      `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z","output_fields":{"k8s.pod.name":"p\u0000"}}`,
		"invalid utf8":    "{\"rule\":\"r\xff\",\"output\":\"o\",\"priority\":\"Notice\",\"time\":\"2026-12-08T10:00:00Z\"}",
		"tetragon binary": `{"process_exec":{"process":{"binary":"/bin/\u0000"}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`,
	} {
		_, err := decode(t, body)
		require.ErrorIs(t, err, ErrInvalid, name)
		require.Contains(t, err.Error(), "event 0:", name)
	}
}

func TestDecode_ClipsMultiByteTextRuneSafely(t *testing.T) {
	long := strings.Repeat("é", 2000) // 2 bytes each
	body := fmt.Sprintf(`{"rule":%q,"output":%q,"priority":"Notice","time":"2026-12-08T10:00:00Z","hostname":%q,
	  "output_fields":{"proc.exepath":%q,"proc.cmdline":%q,"container.name":%q}}`, strings.Repeat("x", maxRule), long, long, long, long, long)
	b, err := decode(t, body)
	require.NoError(t, err)
	ev := b.Events[0]
	for name, tc := range map[string]struct {
		got   string
		limit int
	}{
		"rule": {ev.Rule, 200}, "message": {ev.Message, 1024}, "binary": {ev.Binary, 256},
		"args": {ev.Args, 512}, "node": {ev.Node, 253}, "container": {ev.Container, 253},
	} {
		require.LessOrEqual(t, len(tc.got), tc.limit, name)
		require.Greater(t, len(tc.got), tc.limit-2, name, "clipped at the limit, not shorter")
		require.True(t, bytes.Equal([]byte(tc.got), []byte(strings.ToValidUTF8(tc.got, ""))), "%s is still valid UTF-8", name)
	}
	require.Equal(t, "abc", clip("abc", 5))
	require.Equal(t, "é", clip("éé", 3), "cut at a rune boundary")
}

// Names build asset ids, so a name that is not a Kubernetes name is refused,
// never clipped into a different one.
func TestDecode_NamesThatBuildAssetIdsMustBeKubernetesNames(t *testing.T) {
	falco := func(ns, pod string) string {
		return fmt.Sprintf(`{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z","output_fields":{"k8s.ns.name":%q,"k8s.pod.name":%q}}`, ns, pod)
	}
	tetragon := func(ns, pod, workload string) string {
		return fmt.Sprintf(`{"process_exec":{"process":{"pod":{"namespace":%q,"name":%q,"workload":%q,"workload_kind":"Deployment"}}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`, ns, pod, workload)
	}
	good := falco("shop", "web-1")
	for name, body := range map[string]string{
		"namespace with slashes":  falco("team/pod/shop", "victim"),
		"namespace upper case":    falco("Shop", "web"),
		"namespace over 63":       falco(strings.Repeat("a", 64), "web"),
		"pod with a slash":        falco("shop", "a/b"),
		"pod leading dash":        falco("shop", "-web"),
		"pod trailing dot":        falco("shop", "web."),
		"pod over 253":            falco("shop", strings.Repeat("a", 254)),
		"pod with a space":        falco("shop", "web 1"),
		"tetragon workload slash": tetragon("shop", "web-1", "a/b"),
		"tetragon namespace":      tetragon("a/b", "web-1", "web"),
		"tetragon pod":            tetragon("shop", "Web", "web"),
	} {
		_, err := decode(t, "["+good+","+body+"]")
		require.ErrorIs(t, err, ErrInvalid, name)
		require.Contains(t, err.Error(), "event 1:", name)
		require.Contains(t, err.Error(), "not a valid Kubernetes name", name)
		require.NotContains(t, err.Error(), "victim", "the message never carries the submitted value")
	}
	for name, body := range map[string]string{
		"dotted pod name": falco("shop", "web.v1.example"),
		"253-byte pod":    falco("shop", strings.Repeat("a", 253)),
		"63-byte ns":      falco(strings.Repeat("a", 63), "web"),
		"digits":          falco("1", "2"),
		"no pod":          falco("", ""),
		"tetragon":        tetragon("shop", "web-1", "web"),
		"tetragon bare":   tetragon("", "", ""),
	} {
		_, err := decode(t, body)
		require.NoError(t, err, name)
	}
}

func TestEvent_SlotIsStableAndBounded(t *testing.T) {
	ev := mustDecodeOne(t, "falco_k8s.json")
	again := mustDecodeOne(t, "falco_k8s.json")
	require.Equal(t, ev.Slot(), again.Slot())
	seen := map[uint8]bool{}
	for i := range 500 {
		e := ev
		e.Message = fmt.Sprintf("m%d", i)
		require.Less(t, e.Slot(), uint8(SlotsPerHour))
		seen[e.Slot()] = true
	}
	require.Len(t, seen, SlotsPerHour, "the hash spreads over every slot")
	require.Equal(t, time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC), ev.BucketHour())
}

func TestPrincipal_MaySubmit(t *testing.T) {
	require.True(t, Principal{KeyID: "k", Scope: "runtime_events", OwnerRole: "admin"}.MaySubmit())
	for _, p := range []Principal{
		{}, {KeyID: "k", Scope: "inventory", OwnerRole: "admin"}, {KeyID: "k", Scope: "admin", OwnerRole: "admin"},
		{KeyID: "k", Scope: "runtime_events", OwnerRole: "analyst"}, {Scope: "runtime_events", OwnerRole: "admin"},
	} {
		require.False(t, p.MaySubmit(), p)
	}
}

func TestDecode_ProbeMessage(t *testing.T) {
	t.Run("a socket argument names the destination", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_kprobe_connect.json")
		require.Equal(t, "tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP family=AF_INET", ev.Message)
		require.Equal(t, "network-egress", ev.Rule)
	})
	t.Run("a file argument shows the path and an own message stays first", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_kprobe.json")
		require.Equal(t, "Sensitive file read; security_file_permission path=/etc/shadow", ev.Message)
	})
	t.Run("mixed arguments render in order and unknown or malformed ones are skipped", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_kprobe_mixed.json")
		require.Equal(t, "sys_example arg0=\"first value\" arg1=-3 len=4096 path=/var/run/app.sock target=/etc/passwd addr=198.51.100.7 port=443 family=AF_INET", ev.Message)
	})
	t.Run("an event with arguments of no known kind keeps its function name", func(t *testing.T) {
		b, err := decode(t, `{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"f","args":[{"cred_arg":{"uid":1}},{"net_dev_arg":{"name":"eth0"}}]},"node_name":"n","time":"2026-12-08T10:00:00Z"}`)
		require.NoError(t, err)
		require.Equal(t, "f", b.Events[0].Message)
	})
	t.Run("no function name and no arguments leaves the message empty", func(t *testing.T) {
		b, err := decode(t, `{"process_kprobe":{"process":{"binary":"/bin/x"}},"node_name":"n","time":"2026-12-08T10:00:00Z"}`)
		require.NoError(t, err)
		require.Empty(t, b.Events[0].Message)
	})
	t.Run("an over-long rendering is bounded and keeps whole characters", func(t *testing.T) {
		var args []string
		for range 40 {
			args = append(args, fmt.Sprintf(`{"string_arg":%q}`, strings.Repeat("日", 200)))
		}
		body := `{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"f","args":[` + strings.Join(args, ",") + `]},"node_name":"n","time":"2026-12-08T10:00:00Z"}`
		b, err := decode(t, body)
		require.NoError(t, err)
		msg := b.Events[0].Message
		require.LessOrEqual(t, len(msg), maxMessage)
		require.True(t, utf8.ValidString(msg))
		require.Greater(t, len(msg), maxMessage-4, "filled to the limit")
		require.Contains(t, msg, "arg0="+strings.Repeat("日", maxProbeValueLen/3))
		require.NotContains(t, msg, "arg16=", "at most %d arguments are read", maxProbeArgs)
	})
	t.Run("control characters in a value are escaped inside a quoted value", func(t *testing.T) {
		b, err := decode(t, `{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"f","args":[{"string_arg":"a\nb\u0000c"}]},"node_name":"n","time":"2026-12-08T10:00:00Z"}`)
		require.NoError(t, err)
		require.Equal(t, `f arg0="a\nb\x00c"`, b.Events[0].Message)
	})
	t.Run("at most 16 arguments are read whatever the total length", func(t *testing.T) {
		var args []string
		for range 20 {
			args = append(args, `{"string_arg":"v"}`)
		}
		b, err := decode(t, `{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"f","args":[`+strings.Join(args, ",")+`]},"node_name":"n","time":"2026-12-08T10:00:00Z"}`)
		require.NoError(t, err)
		msg := b.Events[0].Message
		require.Less(t, len(msg), maxMessage/4, "the total clip is nowhere near")
		require.Equal(t, maxProbeArgs, strings.Count(msg, "=v"))
		require.Contains(t, msg, "arg15=v")
		require.NotContains(t, msg, "arg16=")
	})
	t.Run("each probe kind names its probe", func(t *testing.T) {
		for kind, want := range map[string]string{
			"process_kprobe":     `{"function_name":"fk","subsys":"s","event":"e","symbol":"sym"}`,
			"process_lsm":        `{"function_name":"fl"}`,
			"process_tracepoint": `{"subsys":"sched","event":"sched_process_exec"}`,
			"process_uprobe":     `{"symbol":"SSL_write","path":"/lib/libssl.so"}`,
			"process_usdt":       `{"provider":"libc","name":"setjmp"}`,
		} {
			var inner map[string]any
			require.NoError(t, json.Unmarshal([]byte(want), &inner))
			inner["process"] = map[string]any{"binary": "/bin/x"}
			inner["args"] = []any{map[string]any{"string_arg": "v"}}
			raw, err := json.Marshal(map[string]any{kind: inner, "node_name": "n", "time": "2026-12-08T10:00:00Z"})
			require.NoError(t, err)
			b, err := decode(t, string(raw))
			require.NoError(t, err, kind)
			name := map[string]string{
				"process_kprobe": "fk", "process_lsm": "fl", "process_tracepoint": "sched:sched_process_exec",
				"process_uprobe": "SSL_write", "process_usdt": "libc:setjmp",
			}[kind]
			require.Equal(t, name+" arg0=v", b.Events[0].Message, kind)
		}
	})
	t.Run("exec events carry no probe message", func(t *testing.T) {
		require.Empty(t, mustDecodeOne(t, "tetragon_exec.json").Message)
	})
}

func probeEvent(t *testing.T, args string) Event {
	t.Helper()
	b, err := decode(t, `{"process_kprobe":{"process":{"binary":"/bin/x"},"function_name":"security_file_open","args":[`+args+`]},"node_name":"n","time":"2026-12-08T10:00:00Z"}`)
	require.NoError(t, err)
	require.Len(t, b.Events, 1)
	return b.Events[0]
}

func TestDecode_ProbeValuesCannotStartAPair(t *testing.T) {
	for name, value := range map[string]string{
		"space":            "/tmp/a daddr=203.0.113.9 dport=443",
		"equals":           "x=y",
		"quote":            `say "hi"`,
		"leading quote":    `"daddr=1.1.1.1`,
		"tab":              "a\tb",
		"no-break space":   "a\u00a0daddr=1.1.1.1",
		"line separator":   "a\u2028daddr=1.1.1.1",
		"ideographic":      "a\u3000b",
		"unprintable mark": "a\u200bb",
	} {
		t.Run(name, func(t *testing.T) {
			raw, err := json.Marshal(value)
			require.NoError(t, err)
			msg := probeEvent(t, `{"string_arg":`+string(raw)+`}`).Message
			rest, ok := strings.CutPrefix(msg, "security_file_open arg0=")
			require.True(t, ok, msg)
			unquoted, err := strconv.Unquote(rest)
			require.NoError(t, err, "the whole value is one quoted string: %s", msg)
			require.Equal(t, value, unquoted)
		})
	}
	t.Run("a plain value stays bare", func(t *testing.T) {
		require.Equal(t, "security_file_open arg0=/etc/passwd", probeEvent(t, `{"string_arg":"/etc/passwd"}`).Message)
	})
	t.Run("a label that is not a plain word is not a key", func(t *testing.T) {
		msg := probeEvent(t, `{"label":"evil daddr=1.1.1.1","string_arg":"v"}`).Message
		require.Equal(t, "security_file_open arg0=v", msg)
	})
}

func TestDecode_ProbeStructuredFields(t *testing.T) {
	t.Run("a connect names the destination from its socket argument", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_kprobe_connect.json")
		require.Equal(t, "tcp_connect", ev.Probe)
		require.Equal(t, "203.0.113.9", ev.DestAddr)
		require.EqualValues(t, 80, ev.DestPort)
		require.Equal(t, "IPPROTO_TCP", ev.Protocol)
		require.Empty(t, ev.Path)
	})
	t.Run("a file argument gives the path and no destination", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_kprobe.json")
		require.Equal(t, "/etc/shadow", ev.Path)
		require.Empty(t, ev.DestAddr)
		require.Zero(t, ev.DestPort)
	})
	t.Run("a path that spells out a destination is only a path", func(t *testing.T) {
		ev := probeEvent(t, `{"file_arg":{"path":"/tmp/a daddr=203.0.113.9 dport=443"}}`)
		require.Equal(t, "/tmp/a daddr=203.0.113.9 dport=443", ev.Path)
		require.Empty(t, ev.DestAddr)
		require.Zero(t, ev.DestPort)
	})
	t.Run("a string argument cannot override the real destination", func(t *testing.T) {
		ev := probeEvent(t, `{"sock_arg":{"daddr":"198.51.100.7","dport":22,"protocol":"IPPROTO_TCP"}},{"string_arg":"x daddr=203.0.113.9 dport=443"}`)
		require.Equal(t, "198.51.100.7", ev.DestAddr)
		require.EqualValues(t, 22, ev.DestPort)
	})
	t.Run("the first typed socket argument wins, sockaddr included", func(t *testing.T) {
		ev := probeEvent(t, `{"sockaddr_arg":{"addr":"192.0.2.1","port":53}},{"sock_arg":{"daddr":"198.51.100.7","dport":22}}`)
		require.Equal(t, "192.0.2.1", ev.DestAddr)
		require.EqualValues(t, 53, ev.DestPort)
		require.Empty(t, ev.Protocol)
	})
	t.Run("only the first 16 arguments are read", func(t *testing.T) {
		var args []string
		for range maxProbeArgs {
			args = append(args, `{"string_arg":"v"}`)
		}
		ev := probeEvent(t, strings.Join(args, ",")+`,{"sock_arg":{"daddr":"198.51.100.7","dport":22}}`)
		require.Empty(t, ev.DestAddr)
	})
	t.Run("a port out of range is no port", func(t *testing.T) {
		ev := probeEvent(t, `{"sock_arg":{"daddr":"198.51.100.7","dport":70000}}`)
		require.Equal(t, "198.51.100.7", ev.DestAddr)
		require.Zero(t, ev.DestPort)
	})
	t.Run("control characters in a typed fact become spaces", func(t *testing.T) {
		ev := probeEvent(t, `{"path_arg":{"path":"/a\nb"}}`)
		require.Equal(t, "/a b", ev.Path)
	})
	t.Run("an exec event has no probe facts", func(t *testing.T) {
		ev := mustDecodeOne(t, "tetragon_exec.json")
		require.Empty(t, ev.Probe)
		require.Empty(t, ev.DestAddr)
		require.Empty(t, ev.Path)
	})
}
