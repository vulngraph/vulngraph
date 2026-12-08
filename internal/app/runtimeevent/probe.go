package runtimeevent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// Bounds on the message built from a probe event, before the message clip.
const (
	maxProbeArgs     = 16
	maxProbeValueLen = 128
	// maxProbePath bounds the typed path a card shows.
	maxProbePath = 512
)

// probeFields are the parts of Tetragon's process_kprobe, process_lsm,
// process_tracepoint, process_uprobe and process_usdt events that say what
// happened. Each kind names the probe in its own fields.
type probeFields struct {
	FunctionName string            `json:"function_name"`
	Subsys       string            `json:"subsys"`
	Event        string            `json:"event"`
	Symbol       string            `json:"symbol"`
	Provider     string            `json:"provider"`
	Name         string            `json:"name"`
	Args         []json.RawMessage `json:"args"`
}

// probeName is the probe the event fired, or empty for a kind that is not a probe.
func probeName(kind string, p probeFields) string {
	switch kind {
	case "process_kprobe", "process_lsm":
		return p.FunctionName
	case "process_tracepoint":
		return joinNonEmpty(":", p.Subsys, p.Event)
	case "process_uprobe":
		return p.Symbol
	case "process_usdt":
		return joinNonEmpty(":", p.Provider, p.Name)
	}
	return ""
}

func joinNonEmpty(sep string, parts ...string) string {
	var kept []string
	for _, s := range parts {
		if s != "" {
			kept = append(kept, s)
		}
	}
	return strings.Join(kept, sep)
}

// probeMessage is the display text of a probe event: the probe's name, then the
// arguments that matter in the order the event lists them, such as
// "tcp_connect daddr=203.0.113.9 dport=80". The event's own message, when it
// has one, comes first. A value that holds whitespace, "=" or a quote is
// written as a quoted string, so a value can never start a new pair. An
// argument of a kind this does not know, or one whose fields have the wrong
// shape, is left out. Nothing reads this text back: what the card states as fact
// comes from probeFacts.
func probeMessage(kind string, p probeFields, own string) string {
	name := probeName(kind, p)
	if name == "" {
		return own
	}
	parts := []string{encodeProbeValue(name, maxProbeValueLen)}
	for i, raw := range p.Args {
		if i == maxProbeArgs {
			break
		}
		var a probeArg
		if json.Unmarshal(raw, &a) != nil {
			continue
		}
		if r := a.render(i); r != "" {
			parts = append(parts, r)
		}
	}
	return joinNonEmpty("; ", own, strings.Join(parts, " "))
}

// probeFacts are the typed facts a card states: only what a socket, sockaddr,
// file or path argument carries, never anything parsed out of text. The first
// socket-like argument of the first maxProbeArgs gives the destination, the
// first file or path argument the path.
type probeFacts struct {
	Probe    string
	DestAddr string
	DestPort uint16
	Protocol string
	Path     string
}

func probeStructured(kind string, p probeFields) probeFacts {
	f := probeFacts{Probe: stripControl(probeName(kind, p), maxName)}
	for i, raw := range p.Args {
		if i == maxProbeArgs {
			break
		}
		var a probeArg
		if json.Unmarshal(raw, &a) != nil {
			continue
		}
		if f.DestAddr == "" {
			switch {
			case a.Sock != nil && a.Sock.Daddr != "":
				f.DestAddr, f.DestPort, f.Protocol = stripControl(a.Sock.Daddr, maxName), a.Sock.Dport.port(), stripControl(a.Sock.Protocol, maxName)
			case a.Sockaddr != nil && a.Sockaddr.Addr != "":
				f.DestAddr, f.DestPort = stripControl(a.Sockaddr.Addr, maxName), a.Sockaddr.Port.port()
			}
		}
		if f.Path == "" {
			switch {
			case a.File != nil:
				f.Path = stripControl(a.File.Path, maxProbePath)
			case a.Path != nil:
				f.Path = stripControl(a.Path.Path, maxProbePath)
			}
		}
	}
	return f
}

// number is a JSON number, or the decimal string protobuf JSON uses for 64-bit
// integers.
type number string

var integer = regexp.MustCompile(`^-?[0-9]{1,20}$`)

// port is the number as a TCP or UDP port, or 0 when it is absent or out of range.
func (n *number) port() uint16 {
	if n == nil {
		return 0
	}
	v, err := strconv.ParseUint(string(*n), 10, 16)
	if err != nil {
		return 0
	}
	return uint16(v)
}

func (n *number) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if !integer.MatchString(s) {
		return fmt.Errorf("not an integer")
	}
	*n = number(s)
	return nil
}

// probeArg is one KprobeArgument of Tetragon's tetragon.proto: a oneof of
// which these are the members that name a value an investigator reads.
type probeArg struct {
	Label  *string `json:"label"`
	String *string `json:"string_arg"`
	Int    *number `json:"int_arg"`
	Long   *number `json:"long_arg"`
	Uint   *number `json:"uint_arg"`
	Size   *number `json:"size_arg"`
	File   *struct {
		Path string `json:"path"`
	} `json:"file_arg"`
	Path *struct {
		Path string `json:"path"`
	} `json:"path_arg"`
	Sock *struct {
		Family   string  `json:"family"`
		Protocol string  `json:"protocol"`
		Daddr    string  `json:"daddr"`
		Dport    *number `json:"dport"`
	} `json:"sock_arg"`
	Sockaddr *struct {
		Family string  `json:"family"`
		Addr   string  `json:"addr"`
		Port   *number `json:"port"`
	} `json:"sockaddr_arg"`
}

// probeKey is a label usable as a key as it stands.
var probeKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.:-]{0,63}$`)

// render is the argument as "key=value" words, or empty when it holds nothing
// this knows how to show. i is the argument's position, the key of an
// unlabelled value; a label that is not a plain word is not used as a key.
func (a probeArg) render(i int) string {
	key := func(def string) string {
		if a.Label != nil && probeKey.MatchString(*a.Label) {
			return *a.Label
		}
		return def
	}
	kv := func(k string, v string) string {
		if v == "" {
			return ""
		}
		return k + "=" + encodeProbeValue(v, maxProbeValueLen)
	}
	num := func(n *number) string {
		if n == nil {
			return ""
		}
		return string(*n)
	}
	switch {
	case a.Sock != nil:
		s := a.Sock
		return joinNonEmpty(" ", kv("daddr", s.Daddr), kv("dport", num(s.Dport)), kv("protocol", s.Protocol), kv("family", s.Family))
	case a.Sockaddr != nil:
		s := a.Sockaddr
		return joinNonEmpty(" ", kv("addr", s.Addr), kv("port", num(s.Port)), kv("family", s.Family))
	case a.File != nil:
		return kv(key("path"), a.File.Path)
	case a.Path != nil:
		return kv(key("path"), a.Path.Path)
	case a.String != nil:
		return kv(key(fmt.Sprintf("arg%d", i)), *a.String)
	}
	for _, n := range []*number{a.Int, a.Long, a.Uint, a.Size} {
		if n != nil {
			return kv(key(fmt.Sprintf("arg%d", i)), string(*n))
		}
	}
	return ""
}

// encodeProbeValue clips a value to limit bytes and writes it so it stays one
// word: as it is when it is plain, else as a Go-quoted string. A value that
// holds whitespace (any Unicode kind), "=", a quote or a character that does not
// print is quoted, so it can never start another pair.
func encodeProbeValue(s string, limit int) string {
	s = clip(s, limit)
	if strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == '=' || r == '"' || !strconv.IsPrint(r)
	}) {
		return strconv.Quote(s)
	}
	return s
}

// stripControl turns control characters into spaces, trims, and clips to limit
// bytes: for typed facts, which are shown as they are.
func stripControl(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return clip(strings.TrimSpace(s), limit)
}
