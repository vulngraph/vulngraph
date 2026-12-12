package estatescope

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewNormalisesAndRefusesEmpty(t *testing.T) {
	_, ok := New(nil)
	assert.False(t, ok)
	_, ok = New([]string{" ", ""})
	assert.False(t, ok, "only blanks is no scope")

	s, ok := New([]string{"222", " 111 ", "222"})
	require.True(t, ok)
	assert.Equal(t, []string{"111", "222"}, s.Accounts())
	assert.True(t, s.Has("111"))
	assert.False(t, s.Has("333"))
	assert.False(t, s.Has(""))
	b, _ := New([]string{"111", "222"})
	assert.Equal(t, s.Key(), b.Key())
}

func TestContextRoundTrip(t *testing.T) {
	_, ok := From(context.Background())
	assert.False(t, ok)
	zero, ok := From(With(context.Background(), Scope{}))
	assert.True(t, ok, "a zero Scope limits the request to nothing, not to the whole estate")
	assert.False(t, zero.Has("111"))
	s, _ := New([]string{"111"})
	got, ok := From(With(context.Background(), s))
	require.True(t, ok)
	assert.Equal(t, []string{"111"}, got.Accounts())
}
