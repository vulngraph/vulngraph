package keyscan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const baseSrc = `package checks

import "time"

const threshold = 90

type Check struct {
	ID       string
	Violates func(a Asset) bool
}

type Asset struct{ Metadata map[string]string }

var old = Check{ID: "old", Violates: tooOld}

var clock = Check{ID: "clock", Violates: func(a Asset) bool { return time.Now().Year() > 2000 && a.Metadata["k"] == "x" }}

func tooOld(a Asset) bool { return len(a.Metadata["age"]) > threshold }
`

func scanSrc(t *testing.T, src string) map[string]Result {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "c.go"), []byte(src), 0o600))
	out, err := Scan(dir)
	require.NoError(t, err)
	return out
}

func edit(t *testing.T, old, repl string) string {
	t.Helper()
	require.Contains(t, baseSrc, old)
	return strings.Replace(baseSrc, old, repl, 1)
}

// The logic digest moves when a check's reachable source changes — including a
// helper and a const it reads — and does not move for comments or blank lines,
// so documenting a check never forces a fleet-wide re-check.
func TestScan_LogicDigest(t *testing.T) {
	base := scanSrc(t, baseSrc)
	require.NotEmpty(t, base["old"].Logic)

	commented := scanSrc(t, edit(t, "func tooOld(a Asset) bool {",
		"// tooOld is documented now.\n\nfunc tooOld(a Asset) bool {\n\t// inline note\n\n"))
	require.Equal(t, base["old"].Logic, commented["old"].Logic, "comments and blank lines are not logic")

	helper := scanSrc(t, edit(t, "> threshold }", ">= threshold }"))
	require.NotEqual(t, base["old"].Logic, helper["old"].Logic, "a helper edit is a logic edit")
	require.Equal(t, base["clock"].Logic, helper["clock"].Logic, "an unrelated check keeps its digest")

	constant := scanSrc(t, edit(t, "const threshold = 90", "const threshold = 30"))
	require.NotEqual(t, base["old"].Logic, constant["old"].Logic, "a referenced const is part of the logic")
}

// A check calling into a logicPackages package carries that package's source
// in its digest: a behaviour change there moves it, a comment does not, and a
// check that never calls the package keeps its digest.
func TestScan_LogicPackageDigest(t *testing.T) {
	const checksSrc = `package checks

import "github.com/vulngraph/vulngraph/internal/cidrset"

type Check struct {
	ID       string
	Violates func(a Asset) bool
}

type Asset struct{ Metadata map[string]string }

var world = Check{ID: "world", Violates: func(a Asset) bool { return cidrset.CoversWorld([]string{a.Metadata["cidr"]}) }}

var plain = Check{ID: "plain", Violates: func(a Asset) bool { return a.Metadata["k"] == "x" }}
`
	const cidrsetSrc = `package cidrset

func CoversWorld(cidrs []string) bool { return len(cidrs) > 0 && cidrs[0] == "0.0.0.0/0" }
`
	scan := func(t *testing.T, pkgSrc string) map[string]Result {
		t.Helper()
		root := t.TempDir()
		for dir, src := range map[string]string{"checks": checksSrc, "cidrset": pkgSrc} {
			require.NoError(t, os.Mkdir(filepath.Join(root, dir), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(root, dir, dir+".go"), []byte(src), 0o600))
		}
		out, err := Scan(filepath.Join(root, "checks"))
		require.NoError(t, err)
		return out
	}

	base := scan(t, cidrsetSrc)
	changed := scan(t, strings.Replace(cidrsetSrc, `"0.0.0.0/0"`, `"::/0"`, 1))
	require.NotEqual(t, base["world"].Logic, changed["world"].Logic, "a behaviour change in a logic package is a logic edit")
	require.Equal(t, base["plain"].Logic, changed["plain"].Logic, "a check that never calls the package keeps its digest")

	commented := scan(t, strings.Replace(cidrsetSrc, "func CoversWorld", "// CoversWorld is documented.\n\nfunc CoversWorld", 1))
	require.Equal(t, base["world"].Logic, commented["world"].Logic, "comments in a logic package are not logic")

	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "checks"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(root, "checks", "c.go"), []byte(checksSrc), 0o600))
	_, err := Scan(filepath.Join(root, "checks"))
	require.Error(t, err, "an unreadable logic package fails the scan rather than digesting nothing")
}

func TestScan_TimeDependent(t *testing.T) {
	got := scanSrc(t, baseSrc)
	require.True(t, got["clock"].TimeDependent)
	require.False(t, got["old"].TimeDependent)
}

// An imported value used as a comparand is reported, because the literal
// harvest cannot turn it into a probe; a comparison on a structural field is not.
func TestScan_UnresolvedComparands(t *testing.T) {
	src := `package checks

import "example.com/asset"

type Check struct {
	ID       string
	Violates func(a Asset) bool
}

type Asset struct {
	Provider string
	Metadata map[string]string
}

var pub = Check{ID: "pub", Violates: func(a Asset) bool { return a.Metadata["public_access"] == asset.Confirmed }}

var sw = Check{ID: "sw", Violates: isTier}

var structural = Check{ID: "structural", Violates: func(a Asset) bool { return a.Provider == asset.AWS && a.Metadata["k"] == "x" }}

func isTier(a Asset) bool {
	switch a.Metadata["tier"] {
	case asset.High:
		return true
	}
	return false
}
`
	got := scanSrc(t, src)
	require.Equal(t, []string{"asset.Confirmed"}, got["pub"].Unresolved)
	require.Equal(t, []string{"asset.High"}, got["sw"].Unresolved)
	require.Empty(t, got["structural"].Unresolved)
}

// A check declared as an element of a []Check literal is found whether or
// not the element repeats the type, which gofmt -s removes.
func TestScan_FindsChecksInsideSliceLiterals(t *testing.T) {
	src := baseSrc + `
func more() []Check {
	return []Check{
		{ID: "elided", Violates: func(a Asset) bool { return a.Metadata["e"] == "" }},
		Check{ID: "typed", Violates: func(a Asset) bool { return a.Metadata["t"] == "" }},
	}
}
`
	out := scanSrc(t, src)
	require.Equal(t, []string{"e"}, out["elided"].Keys)
	require.Equal(t, []string{"t"}, out["typed"].Keys)
}

// An evaluability hook's keys are derived from a func literal, a named func,
// and a call to a func that returns the hook, with its literal arguments bound
// only where they index Metadata. Settles hooks count as hooks too.
func TestScan_HookKeys(t *testing.T) {
	out := scanSrc(t, `package checks

type Check struct {
	ID         string
	Violates   func(a Asset) bool
	Conclusive func(a Asset) bool
	Settles    func(a Asset) (bool, bool)
}

type Asset struct{ Metadata map[string]string }

var lit = Check{ID: "lit", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" },
	Conclusive: func(a Asset) bool { return a.Metadata["tier"] != "unknown" }}

var named = Check{ID: "named", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" }, Conclusive: observed}

var built = Check{ID: "built", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" }, Conclusive: settledOn("state", "not-a-key")}

var settles = Check{ID: "settles", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" },
	Settles: func(a Asset) (bool, bool) { return a.Metadata["s"] == "y", a.Type != "" }}

var none = Check{ID: "none", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" }}

func observed(a Asset) bool { return a.Metadata["tier"] != "unknown" }

func settledOn(key, label string) func(Asset) bool {
	return func(a Asset) bool { return a.Metadata[key] != label }
}
`)
	require.Equal(t, []string{"tier"}, out["lit"].HookKeys)
	require.Equal(t, []string{"tier"}, out["named"].HookKeys)
	require.Equal(t, []string{"state"}, out["built"].HookKeys, "a builder literal is a key only where it indexes Metadata")
	require.Equal(t, []string{"s"}, out["settles"].HookKeys)
	require.Nil(t, out["none"].HookKeys)
	for id, r := range out {
		require.Falsef(t, r.HookDynamic, "%s", id)
		require.Equalf(t, []string{"v"}, r.Keys, "%s: Violates keys are unchanged", id)
	}
}

// A hook whose reads the scanner cannot follow is dynamic, never a short key
// set: TestEvaluabilityHooksAreAnalysable then fails for it.
func TestScan_HookShapesTheScanCannotFollowAreDynamic(t *testing.T) {
	const head = `package checks

import "fmt"

type Check struct {
	ID         string
	Violates   func(a Asset) bool
	Conclusive func(a Asset) bool
}

type Asset struct {
	Type, Provider, Name, Region string
	Tags, Metadata               map[string]string
}

type alias = Asset

func (a Asset) tier() string { return a.Metadata["tier"] }

type view struct{ a Asset }

func (v view) tier() string { return v.a.Metadata["tier"] }

func asView(a Asset) view { return view{a} }

func get(m map[string]string, k string) string { return m[k] }

func pick(a Asset) string { return a.Metadata["picked"] }

func anyOf(v any) string { return fmt.Sprint(v) }

func viaAlias(a alias) string { return a.Metadata["aliased"] }

func reassigned(k string) func(Asset) bool {
	return func(a Asset) bool { k = k + "_x"; return a.Metadata[k] != "" }
}

func appended(k string) func(Asset) bool {
	return func(a Asset) bool { k += "_x"; return a.Metadata[k] != "" }
}

func rng(a Asset, k string) bool {
	for k = range map[string]bool{"real": true} {
	}
	return a.Metadata[k] != ""
}

func via(a Asset, pick func(Asset) string) bool { return pick(a) != "" }

func other(a Asset) string { return "" }

func addressed(k string) func(Asset) bool {
	return func(a Asset) bool { p := &k; *p = "other"; return a.Metadata[k] != "" }
}

var _ = fmt.Sprint
`
	for name, hook := range map[string]string{
		"alias":            `func(a Asset) bool { m := a.Metadata; return m["t"] != "" }`,
		"map to a helper":  `func(a Asset) bool { return get(a.Metadata, "t") != "" }`,
		"method on asset":  `func(a Asset) bool { return a.tier() != "" }`,
		"method on a view": `func(a Asset) bool { return asView(a).tier() != "" }`,
		"range":            `func(a Asset) bool { for k := range a.Metadata { _ = k }; return true }`,
		"imported call":    `func(a Asset) bool { return fmt.Sprint(a) != "" }`,
		"local closure":    `func(a Asset) bool { pick := func(b Asset) string { return b.Metadata["other"] }; return pick(a) != "" }`,
		"asset escapes":    `func(a Asset) bool { b := a; return b.Metadata["t"] != "" }`,
		"reassigned param": `reassigned("t")`,
		"param += literal": `appended("t")`,
		"param address":    `addressed("t")`,
		"name field":       `func(a Asset) bool { return a.Name != "" }`,
		"tags field":       `func(a Asset) bool { return a.Tags["env"] != "" }`,
		"region field":     `func(a Asset) bool { return a.Region != "" }`,
		"method value":     `func(a Asset) bool { f := a.tier; return f() != "" }`,
		"passed as any":    `func(a Asset) bool { return anyOf(a) != "" }`,
		"passed as alias":  `func(a Asset) bool { return viaAlias(a) != "" }`,
		"range assigns":    `func(a Asset) bool { return rng(a, "given") }`,
		"param like func":  `func(a Asset) bool { return via(a, other) }`,
	} {
		t.Run(name, func(t *testing.T) {
			src := head + "\nvar c = Check{ID: \"c\", Violates: func(a Asset) bool { return a.Metadata[\"v\"] == \"x\" }, Conclusive: " + hook + "}\n"
			r := scanSrc(t, src)["c"]
			require.True(t, r.HookDynamic, "%s: got keys %v", name, r.HookKeys)
			require.False(t, r.Dynamic, "Violates is not judged by the hook rules")
		})
	}
}

// A sampled field read is followed, and a recursive helper re-entered with a
// different literal yields the key each call reads.
func TestScan_HookShapesTheScanFollows(t *testing.T) {
	out := scanSrc(t, `package checks

type Check struct {
	ID         string
	Violates   func(a Asset) bool
	Conclusive func(a Asset) bool
}

type Asset struct {
	Type, Provider string
	Metadata       map[string]string
}

func chain(a Asset, k string) bool {
	if k == "shallow" {
		return chain(a, "deep") && a.Metadata[k] != ""
	}
	return a.Metadata[k] != ""
}

var fields = Check{ID: "fields", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" },
	Conclusive: func(a Asset) bool { return a.Type != "" && a.Provider != "" && a.Metadata["k"] != "" }}

var recursive = Check{ID: "recursive", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" },
	Conclusive: func(a Asset) bool { return chain(a, "shallow") }}
`)
	require.False(t, out["fields"].HookDynamic)
	require.Equal(t, []string{"k"}, out["fields"].HookKeys)
	require.False(t, out["recursive"].HookDynamic)
	require.Equal(t, []string{"deep", "shallow"}, out["recursive"].HookKeys)
}

// A self-recursive helper called with many distinct literals is walked once
// per (helper, literals): without the memo every ordering of the literal call
// sites was walked, factorial in their number.
func TestScan_RecursiveHelperIsLinear(t *testing.T) {
	const n = 12
	var calls strings.Builder
	for i := range n {
		fmt.Fprintf(&calls, "\t_ = walk(a, %q)\n", fmt.Sprintf("k%d", i))
	}
	src := `package checks

type Check struct {
	ID         string
	Violates   func(a Asset) bool
	Conclusive func(a Asset) bool
}

type Asset struct{ Metadata map[string]string }

func walk(a Asset, k string) bool {
` + calls.String() + `	return a.Metadata[k] != ""
}

var c = Check{ID: "c", Violates: func(a Asset) bool { return a.Metadata["v"] == "x" },
	Conclusive: func(a Asset) bool { return walk(a, "k0") }}
`
	// A generous bound: the linear walk takes about a millisecond, and the
	// factorial one walks 12! orderings and was still running after 30 s.
	start := time.Now()
	r := scanSrc(t, src)["c"]
	require.Less(t, time.Since(start), 5*time.Second)
	want := make([]string, n)
	for i := range n {
		want[i] = fmt.Sprintf("k%d", i)
	}
	require.ElementsMatch(t, want, r.HookKeys)
	require.False(t, r.HookDynamic)
}
