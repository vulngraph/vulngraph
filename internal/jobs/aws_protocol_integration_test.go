//go:build integration

package jobs

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
)

const mockAccounts = 100
const mockInstances = 50
const mockThreats = 20

type awsEstate struct {
	calls atomic.Int64
}

func (s *awsEstate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	account, path, _ := strings.Cut(strings.Trim(r.URL.Path, "/"), "/")
	scope, err := strconv.Atoi(account)
	if err != nil || scope < 1 || scope > mockAccounts || r.Header.Get("Authorization") == "" {
		http.Error(w, "unknown scope or unsigned request", 400)
		return
	}
	s.calls.Add(1)
	if path == "" {
		if r.Method != "POST" || r.FormValue("Action") != "DescribeInstances" {
			http.Error(w, "expected DescribeInstances", 400)
			return
		}
		from := 0
		switch r.FormValue("NextToken") {
		case "":
		case "second":
			from = 25
		default:
			http.Error(w, "invalid EC2 cursor", 400)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		fmt.Fprint(w, "<DescribeInstancesResponse><reservationSet><item><instancesSet>")
		for i := from; i < from+25; i++ {
			fmt.Fprintf(w, "<item><instanceId>i-%017x</instanceId><instanceState><name>running</name><code>16</code></instanceState></item>", scope*mockInstances+i)
		}
		fmt.Fprint(w, "</instancesSet></item></reservationSet>")
		if from == 0 {
			fmt.Fprint(w, "<nextToken>second</nextToken>")
		}
		fmt.Fprint(w, "</DescribeInstancesResponse>")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	writeJSON := func(body any) {
		data, err := json.Marshal(body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	}
	if path == "detector" && r.Method == "GET" {
		writeJSON(map[string]any{"detectorIds": []string{"fixture"}})
		return
	}
	var body struct {
		MaxResults int
		NextToken  string
		FindingIds []string
	}
	if r.Method != "POST" || json.NewDecoder(r.Body).Decode(&body) != nil {
		http.Error(w, "invalid request", 400)
		return
	}
	switch path {
	case "detector/fixture/findings":
		from := 0
		if body.NextToken != "" {
			from, err = strconv.Atoi(body.NextToken)
		}
		if err != nil || from < 0 || from >= mockInstances*mockThreats || from%50 != 0 || body.MaxResults != 50 {
			http.Error(w, "invalid page", 400)
			return
		}
		var ids []string
		for i := from; i < from+50; i++ {
			ids = append(ids, fmt.Sprintf("%032x", i))
		}
		page := map[string]any{"findingIds": ids}
		if from+50 < mockInstances*mockThreats {
			page["nextToken"] = strconv.Itoa(from + 50)
		}
		writeJSON(page)
	case "detector/fixture/findings/get":
		rows := make([]map[string]any, 0, len(body.FindingIds))
		if len(body.FindingIds) != 50 {
			http.Error(w, "invalid batch", 400)
			return
		}
		for _, id := range body.FindingIds {
			i, e := strconv.ParseInt(id, 16, 64)
			if e != nil || i < 0 || i >= mockInstances*mockThreats {
				http.Error(w, "invalid finding id", 400)
				return
			}
			rows = append(rows, map[string]any{"id": id, "accountId": account, "type": fmt.Sprintf("Fixture:EC2/Threat%02d", i%mockThreats), "severity": 8,
				"resource": map[string]any{"instanceDetails": map[string]string{"instanceId": fmt.Sprintf("i-%017x", scope*mockInstances+int(i)/mockThreats)}}})
		}
		writeJSON(map[string]any{"findings": rows})
	default:
		http.NotFound(w, r)
	}
}

func TestAWSProtocolEstateCollection(t *testing.T) {
	if testing.Short() {
		t.Skip("100-account local HTTP replay")
	}
	mock := new(awsEstate)
	server := httptest.NewServer(mock)
	defer server.Close()
	collector := aws.FixtureEC2GuardDuty{Server: server}
	unique := map[string]bool{}
	for scope := 1; scope <= mockAccounts; scope++ {
		account := fmt.Sprintf("%012d", scope)
		rows, err := collector.Collect(t.Context(), map[string]string{"account_id": account})
		require.NoError(t, err)
		require.False(t, rows.Partial)
		require.Len(t, rows.Assets, 50)
		require.Len(t, rows.Edges, 50)
		require.Len(t, rows.Findings, 1000)
		want := map[string]bool{}
		for i := 0; i < 50; i++ {
			id := fmt.Sprintf("i-%017x", scope*50+i)
			require.Equal(t, id, rows.Assets[i].ID)
			require.Equal(t, account, rows.Assets[i].AccountID)
			require.Equal(t, id, rows.Edges[i].DstID)
			for k := 0; k < 20; k++ {
				want[fmt.Sprintf("%s/Fixture:EC2/Threat%02d", id, k)] = true
			}
		}
		for _, f := range rows.Findings {
			key := f.ResourceID + "/" + f.CheckID
			require.True(t, want[key], key)
			delete(want, key)
			require.False(t, unique[f.ID])
			unique[f.ID] = true
		}
		require.Empty(t, want)
	}
	require.Len(t, unique, 100000)
	require.EqualValues(t, 4300, mock.calls.Load())
}
