package intel

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

type scanPG struct {
	fakePG
	state CTScanState
	err   error
}

func (f *scanPG) GetCTScanState(context.Context) (CTScanState, error) { return f.state, f.err }
func (f *scanPG) PutCTScanState(_ context.Context, state CTScanState) error {
	f.state = state
	return f.err
}

func TestScanStatus_FailedAndChangedDomainsAreUnknown(t *testing.T) {
	pg := &scanPG{fakePG: fakePG{domains: []MonitoredDomain{{Domain: "example.com"}}}}
	svc := (&Service{pg: pg, ch: newFakeCH(), ct: crtShStub(t, `[]`)}).WithScanEnabled(true)
	_, err := svc.RunScan(context.Background())
	require.NoError(t, err)
	known, reason := svc.ScanStatus(context.Background(), pg.domains)
	require.True(t, known)
	require.Empty(t, reason)
	known, reason = svc.ScanStatus(context.Background(), []MonitoredDomain{{Domain: "other.example"}})
	require.False(t, known)
	require.Equal(t, "scan_domains_changed", reason)

	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("q") == "other" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`[]`))
	}))
	defer partial.Close()
	pg.domains = append(pg.domains, MonitoredDomain{Domain: "other.example"})
	svc.ct = &ctClient{http: partial.Client(), urlFmt: partial.URL + "/?q=%s"}
	_, err = svc.RunScan(context.Background())
	require.NoError(t, err)
	known, reason = svc.ScanStatus(context.Background(), pg.domains)
	require.False(t, known)
	require.Equal(t, "scan_incomplete", reason)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer server.Close()
	svc.ct = &ctClient{http: server.Client(), urlFmt: server.URL + "/?q=%s"}
	_, err = svc.RunScan(context.Background())
	require.Error(t, err)
	known, reason = svc.ScanStatus(context.Background(), pg.domains)
	require.False(t, known)
	require.Equal(t, "scan_failed", reason)
	pg.err = errors.New("database unavailable")
	known, reason = svc.ScanStatus(context.Background(), pg.domains)
	require.False(t, known)
	require.Equal(t, "scan_state_unread", reason)
}

func TestPhishingHandler_ExposesScanFailure(t *testing.T) {
	pg := &scanPG{fakePG: fakePG{domains: []MonitoredDomain{{Domain: "example.com"}}}, state: CTScanState{Reason: "scan_failed"}}
	svc := (&Service{pg: pg, ch: newFakeCH()}).WithScanEnabled(true)
	rec := httptest.NewRecorder()
	NewHandler(svc).ListCandidates(rec, httptest.NewRequest(http.MethodGet, "/api/intel/phishing", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	var got CandidatesResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.True(t, got.Monitoring)
	require.False(t, got.ScanKnown)
	require.Equal(t, "scan_failed", got.ScanUnknownReason)
}
