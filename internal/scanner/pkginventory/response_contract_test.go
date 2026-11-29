package pkginventory

import (
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestResponseContractMalformedLanguageManifestReportsGap(t *testing.T) {
	for _, body := range []string{`{`, `null`, `{}`} {
		t.Run(body, func(t *testing.T) {
			inventory := InventoryPackages(t.Context(), fstest.MapFS{nodeLockPath: {Data: []byte(body)}})
			require.NotEmpty(t, inventory.LanguageGap)
		})
	}
}

func TestResponseContractChiselRejectsCorruptTail(t *testing.T) {
	for _, tail := range []string{"not JSON", `{"kind":"package","version":"1"}`} {
		t.Run(tail, func(t *testing.T) {
			root := fstest.MapFS{
				usrOSReleasePath: {Data: []byte("ID=ubuntu\nVERSION_ID=24.04\n")},
				chiselManifestPath: {Data: chiselManifest(t,
					"{\"kind\":\"package\",\"name\":\"observed\",\"version\":\"1\"}\n"+tail+"\n")},
			}
			inventory := InventoryPackages(t.Context(), root)
			require.Len(t, inventory.Packages, 1, "the known prefix remains useful")
			require.NotEmpty(t, inventory.OSGap, "a useful prefix does not prove a complete inventory")
		})
	}
}

func TestResponseContractRPMErrorSurvivesOtherPackageSources(t *testing.T) {
	root := fstest.MapFS{
		osReleasePath:          {Data: []byte("ID=rhel\nVERSION_ID=9\n")},
		"var/lib/rpm/Packages": {Data: []byte("corrupt database")},
		dpkgStatusPath:         {Data: []byte("Package: observed\nVersion: 1.0\nStatus: install ok installed\n\n")},
	}
	inventory := InventoryPackages(t.Context(), root)
	require.Len(t, inventory.Packages, 1)
	require.Contains(t, inventory.OSGap, "unsupported database format")
}
