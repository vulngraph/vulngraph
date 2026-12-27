package auth

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSessionActor(t *testing.T) {
	require.Empty(t, SessionActor(context.Background()))
	require.Equal(t, "a@acme.test", SessionActor(ContextWithUser(context.Background(), User{ID: "u1", Email: "a@acme.test"})))
	require.Equal(t, "u1", SessionActor(ContextWithUser(context.Background(), User{ID: "u1"})))
}
