package osv

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestQueryIDsRejectsConstraintsAndDecodesExactVersions(t *testing.T) {
	var sent []batchQuery
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []batchQuery `json:"queries"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
		sent = append(sent, body.Queries...)
		fmt.Fprint(w, `{"results":[`)
		for i := range body.Queries {
			if i > 0 {
				fmt.Fprint(w, `,`)
			}
			fmt.Fprint(w, `{}`)
		}
		fmt.Fprint(w, `]}`)
	}))
	t.Cleanup(srv.Close)
	var pkgs []Package
	for _, v := range []string{"%5E8.3.8", "^25.18.1", "~1.2.3", ">=14.2", "13", "14.2", "14.x", "workspace:*", "%ZZ"} {
		pkgs = append(pkgs, Package{Ecosystem: "npm", Name: "example", Version: v})
	}
	pkgs = append(pkgs, Package{Ecosystem: "npm", Name: "example", Version: "1.2.3%2Bbuild"},
		Package{Ecosystem: "Debian:12", Name: "example", Version: "1.0.9-2+b6~deb12u1"},
		Package{Ecosystem: "Ubuntu:24.04", Name: "example", Version: "6.17.0-1019.19~24.04.1"},
		Package{Ecosystem: "Go", Name: "example", Version: "v0.0.0-20220906165146-f3363e06e74c"},
		Package{Ecosystem: "PyPI", Name: "example", Version: "2024.1"},
		Package{Ecosystem: "npm", Name: "example", Version: "15.5.9"})
	_, partial, err := newTestClient(srv).queryIDs(context.Background(), pkgs)
	require.NoError(t, err)
	require.Empty(t, partial)
	require.Len(t, sent, 6)
	require.Equal(t, "1.2.3+build", sent[0].Version)
	for _, p := range pkgs[:9] {
		_, state := QueryFor(map[string]string{"ecosystem": p.Ecosystem, "package": p.Name, "version": p.Version})
		require.Equal(t, asset.AdvisoryNotCheckable, state, p.Version)
	}
}

func TestQueryNPMSecurityHolderOnlyFiltersMalicious(t *testing.T) {
	fake := &fakeOSV{
		vulnsByPkg: map[string][]string{
			"npm/fs@0.0.1-security": {"MAL-2025-21003", "GHSA-x"},
			"npm/fs@0.0.2":          {"MAL-2025-21003"},
		},
		records: map[string]string{"MAL-2025-21003": `{"id":"MAL-2025-21003"}`, "GHSA-x": `{"id":"GHSA-x"}`},
	}
	holder := Package{Ecosystem: "npm", Name: "fs", Version: "0.0.1-security"}
	other := Package{Ecosystem: "npm", Name: "fs", Version: "0.0.2"}
	got, incomplete, err := newTestClient(fake.server(t)).Query(context.Background(), []Package{holder, other})
	require.NoError(t, err)
	require.Empty(t, incomplete)
	require.Len(t, got[holder], 1)
	require.Equal(t, "GHSA-x", got[holder][0].ID)
	require.Len(t, got[other], 1)
	require.Equal(t, "MAL-2025-21003", got[other][0].ID)
}

func TestQueryRechecksDecodedDistroVersion(t *testing.T) {
	pkg := Package{Ecosystem: "Red Hat:9", Name: "example", Version: "1.2%2Bbuild1"}
	fake := &fakeOSV{
		vulnsByPkg: map[string][]string{"Red Hat/example@1.2+build1": {"RHSA-example"}},
		records:    map[string]string{"RHSA-example": `{"id":"RHSA-example","affected":[{"package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"example"},"versions":["1.2+build1"]}]}`},
	}
	got, incomplete, err := newTestClient(fake.server(t)).Query(context.Background(), []Package{pkg})
	require.NoError(t, err)
	require.Empty(t, incomplete)
	require.Len(t, got[pkg], 1)
}
