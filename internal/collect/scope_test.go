package collect

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// fill sets every field reachable from v to a value other than its zero, and
// fails on a field encoding/json cannot carry (unexported, a func, a
// channel, an interface): a spooled Part would lose it between jobs.
func fill(t *testing.T, v reflect.Value, path string) {
	t.Helper()
	if v.Type() == reflect.TypeFor[time.Time]() {
		v.Set(reflect.ValueOf(time.Date(2026, 12, 27, 10, 11, 12, 13, time.UTC)))
		return
	}
	if v.Type() == reflect.TypeFor[json.RawMessage]() {
		v.Set(reflect.ValueOf(json.RawMessage(`{"k":1}`)))
		return
	}
	switch v.Kind() {
	case reflect.Struct:
		for i := range v.NumField() {
			f := v.Type().Field(i)
			if !f.IsExported() {
				t.Errorf("%s.%s is unexported: encoding/json drops it from a spooled Part", path, f.Name)
				continue
			}
			fill(t, v.Field(i), path+"."+f.Name)
		}
	case reflect.Slice:
		s := reflect.MakeSlice(v.Type(), 1, 1)
		fill(t, s.Index(0), path+"[]")
		v.Set(s)
	case reflect.Map:
		m := reflect.MakeMap(v.Type())
		k := reflect.New(v.Type().Key()).Elem()
		fill(t, k, path+"{key}")
		e := reflect.New(v.Type().Elem()).Elem()
		fill(t, e, path+"{}")
		m.SetMapIndex(k, e)
		v.Set(m)
	case reflect.Pointer:
		p := reflect.New(v.Type().Elem())
		fill(t, p.Elem(), path)
		v.Set(p)
	case reflect.String:
		v.SetString("x-" + path)
	case reflect.Bool:
		v.SetBool(true)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(0.5)
	default:
		t.Errorf("%s is a %s: encoding/json cannot carry it in a spooled Part", path, v.Kind())
	}
}

// Every field a scope job's Result holds reaches the job that joins the
// run: a field the spool dropped would be a fact, or a completeness claim,
// silently lost between the read and the write.
func TestPartRoundTripsEveryField(t *testing.T) {
	var p Part
	fill(t, reflect.ValueOf(&p).Elem(), "Part")
	b, err := EncodePart(p)
	require.NoError(t, err)
	got, err := DecodePart(b)
	require.NoError(t, err)
	assert.Equal(t, p, got)
}

// An empty map and a nil one stay apart: code that stamps metadata relies
// on a collector's non-nil map.
func TestPartKeepsEmptyMapsApartFromNil(t *testing.T) {
	p := Part{Result: Result{Assets: []asset.Asset{{ID: "a", Metadata: map[string]string{}}, {ID: "b"}}}}
	b, err := EncodePart(p)
	require.NoError(t, err)
	got, err := DecodePart(b)
	require.NoError(t, err)
	assert.NotNil(t, got.Result.Assets[0].Metadata)
	assert.Nil(t, got.Result.Assets[1].Metadata)
}

func TestMergeParts(t *testing.T) {
	a := Part{Scopes: []string{"eu-west-1"}, Result: Result{
		Assets: []asset.Asset{{ID: "i-1"}}, ReadScopes: []string{"eu-west-1"},
		ScopeDurations:     map[string]time.Duration{"eu-west-1": time.Second},
		ProvenCapabilities: []string{"sso_admin"},
	}}
	a.Result.MarkCompleteFor("111", "eu-west-1/ec2:instances", []string{"ec2_instance"}, 1)
	a.Result.MarkEdgeSetComplete("svc", "runs_image")
	b := Part{Scopes: []string{"us-east-1"}, Result: Result{
		Assets: []asset.Asset{{ID: "i-2"}}, Partial: true, BudgetOnly: true,
		PartialReasons: []string{"timed out"}, UnreadScopes: []string{"us-east-1"},
		ProvenCapabilities: []string{"sso_admin"},
	}}
	c := Part{Scopes: []string{"ap-south-1"}, Result: Result{Partial: true, PartialReasons: []string{"timed out", "denied"}}}

	got := MergeParts([]Part{a, b})
	assert.Equal(t, []string{"i-1", "i-2"}, []string{got.Assets[0].ID, got.Assets[1].ID})
	assert.True(t, got.Partial)
	assert.True(t, got.BudgetOnly, "every partial part is budget-only")
	assert.Equal(t, []string{"eu-west-1"}, got.ReadScopes)
	assert.Equal(t, []string{"us-east-1"}, got.UnreadScopes)
	assert.Equal(t, []string{"sso_admin"}, got.ProvenCapabilities)
	require.Len(t, got.CompletedEnumerations, 1)
	assert.Equal(t, "111", got.CompletedEnumerations[0].Account)
	assert.Len(t, got.CompleteEdgeSets, 1)

	got = MergeParts([]Part{a, b, c})
	assert.False(t, got.BudgetOnly, "a part partial for something other than a budget makes the run so")
	assert.Equal(t, []string{"timed out", "denied"}, got.PartialReasons, "a reason two parts share is named once")

	got = MergeParts([]Part{a})
	assert.False(t, got.Partial)
	assert.False(t, got.BudgetOnly, "BudgetOnly is only ever set with Partial")
}
