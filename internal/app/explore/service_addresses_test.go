package explore

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type fakeAddresses struct {
	byID  map[string]Address
	err   error
	asked []string
}

func (f *fakeAddresses) Addresses(_ context.Context, ids []string) (map[string]Address, error) {
	f.asked = ids
	return f.byID, f.err
}

func exposedResult() Result {
	return Result{Nodes: []Node{
		{ID: "i-1", Type: "ec2_instance"},
		{ID: "i-2", Type: "ec2_instance"},
		{ID: "pkg:openssl", Type: "package"},
	}}
}

func TestWithAddresses_FillsAssetNodesAndLeavesOthers(t *testing.T) {
	reader := &fakeAddresses{byID: map[string]Address{
		"i-1": {PublicIP: "203.0.113.7"},
		"i-2": {Domain: "api.example.com"},
	}}
	svc := NewService(graph(), WithAddressReader(reader))

	res, known := svc.WithAddresses(context.Background(), exposedResult())

	require.True(t, known)
	require.Equal(t, []string{"i-1", "i-2", "pkg:openssl"}, reader.asked)
	require.Equal(t, "203.0.113.7", res.Nodes[0].PublicIP)
	require.Equal(t, "api.example.com", res.Nodes[1].Domain)
	require.Empty(t, res.Nodes[2].PublicIP)
	require.Empty(t, res.Nodes[2].Domain)
}

func TestWithAddresses_LookupFailureIsUnknownNotEmpty(t *testing.T) {
	reader := &fakeAddresses{err: errors.New("clickhouse down")}
	svc := NewService(graph(), WithAddressReader(reader))
	in := exposedResult()

	res, known := svc.WithAddresses(context.Background(), in)

	require.False(t, known)
	require.Equal(t, in.Nodes, res.Nodes)
}

func TestWithAddresses_NoReaderIsUnknown(t *testing.T) {
	_, known := NewService(graph()).WithAddresses(context.Background(), exposedResult())
	require.False(t, known)
}

func TestWithAddresses_NoNodesSkipsLookup(t *testing.T) {
	reader := &fakeAddresses{err: errors.New("must not be called")}
	svc := NewService(graph(), WithAddressReader(reader))

	_, known := svc.WithAddresses(context.Background(), Result{Columns: []string{"n"}})

	require.True(t, known)
	require.Nil(t, reader.asked)
}

type resultCypher struct{ res Result }

func (c *resultCypher) RunCypher(_ context.Context, _ string, _, _ int) (Result, error) {
	return c.res, nil
}

func TestCypherHandler_ReturnsHydratedAddresses(t *testing.T) {
	reader := &fakeAddresses{byID: map[string]Address{"i-1": {PublicIP: "203.0.113.7"}}}
	h := NewHandler(NewService(graph(), WithAddressReader(reader)), &resultCypher{res: exposedResult()})

	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n:Asset) RETURN n LIMIT 3"}`))
	rec := httptest.NewRecorder()
	h.Cypher(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var got struct {
		Nodes []struct {
			ID       string `json:"id"`
			PublicIP string `json:"public_ip"`
		} `json:"nodes"`
		AddressesKnown bool `json:"addresses_known"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.True(t, got.AddressesKnown)
	require.Equal(t, "203.0.113.7", got.Nodes[0].PublicIP)
}

func TestExpandHandler_ReturnsHydratedAddresses(t *testing.T) {
	reader := &fakeAddresses{byID: map[string]Address{"c": {PublicIP: "203.0.113.9"}}}
	h := NewHandler(NewService(graph(), WithAddressReader(reader)), nil)

	rec := httptest.NewRecorder()
	h.Expand(rec, httptest.NewRequest(http.MethodGet, "/api/graph/expand?id=a", nil))

	require.Equal(t, http.StatusOK, rec.Code)
	var got struct {
		Nodes []struct {
			ID       string `json:"id"`
			PublicIP string `json:"public_ip"`
		} `json:"nodes"`
		AddressesKnown bool `json:"addresses_known"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.True(t, got.AddressesKnown)
	found := false
	for _, n := range got.Nodes {
		if n.ID == "c" {
			found = true
			require.Equal(t, "203.0.113.9", n.PublicIP)
		}
	}
	require.True(t, found)
}

func TestCypherHandler_LookupFailureStillReturnsNodes(t *testing.T) {
	reader := &fakeAddresses{err: errors.New("clickhouse down")}
	h := NewHandler(NewService(graph(), WithAddressReader(reader)), &resultCypher{res: exposedResult()})

	req := httptest.NewRequest(http.MethodPost, "/api/graph/cypher", strings.NewReader(`{"query":"MATCH (n:Asset) RETURN n LIMIT 3"}`))
	rec := httptest.NewRecorder()
	h.Cypher(rec, req)

	require.Equal(t, http.StatusOK, rec.Code)
	var got struct {
		Nodes          []Node `json:"nodes"`
		AddressesKnown bool   `json:"addresses_known"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.AddressesKnown)
	require.Len(t, got.Nodes, 3)
}
