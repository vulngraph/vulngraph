package asset

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

const gap = "1 container runtime has no workload inventory (1 ecs_cluster)"

// The running verdict, case by case: running only through a running image,
// not running only when every location is an image none runs and the
// inventory would have seen a workload, otherwise unknown with the reason.
func TestPackageFootprint(t *testing.T) {
	img := func(n int) RunnerCount {
		return RunnerCount{Type: "container_image", Count: n, Sample: []string{"image/a"}}
	}
	host := RunnerCount{Type: "ec2_instance", Count: 2, Sample: []string{"i-1"}}
	repo := RunnerCount{Type: "github_repo", Count: 1, Sample: []string{"org/r"}}
	for _, tc := range []struct {
		name    string
		counts  []RunnerCount
		running int
		gap     string
		want    RunningState
		why     string
	}{
		{"a running image", []RunnerCount{img(3)}, 1, gap, RunningYes, ""},
		{"running beats a host", []RunnerCount{img(3), host}, 2, "", RunningYes, ""},
		{"images, none running, inventory complete", []RunnerCount{img(3)}, 0, "", RunningNo, ""},
		{"images, none running, inventory gap", []RunnerCount{img(3)}, 0, gap, RunningUnknown, gap},
		{"a host makes it unknown", []RunnerCount{img(3), host}, 0, "", RunningUnknown, "installed on 2 hosts; whether a process loads it is not collected"},
		{"a repository dependency only", []RunnerCount{repo}, 0, "", RunningUnknown, runningWhyRepoOnly},
		{"nowhere recorded", nil, 0, "", RunningUnknown, runningWhyNowhere},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fp := PackageFootprint(tc.counts, tc.running, tc.gap)
			require.Equal(t, tc.want, fp.Running)
			require.Equal(t, tc.why, fp.RunningWhy)
			if tc.want == RunningUnknown {
				require.NotEmpty(t, fp.RunningWhy, "unknown always says why")
			}
		})
	}
	fp := PackageFootprint([]RunnerCount{repo, host, img(4)}, 0, "")
	require.Equal(t, 4, fp.Images)
	require.Equal(t, 2, fp.Hosts)
	require.Equal(t, 1, fp.Repos)
	require.Equal(t, []Location{{ID: "image/a", Type: "container_image"}, {ID: "i-1", Type: "host"}, {ID: "org/r", Type: "github_repo"}}, fp.Top,
		"images first, then hosts, then repositories")
}

func TestImageFootprint(t *testing.T) {
	require.Equal(t, RunningYes, ImageFootprint(RunnerCount{Count: 2, Sample: []string{"w"}}, gap).Running)
	require.Equal(t, RunningNo, ImageFootprint(RunnerCount{}, "").Running)
	fp := ImageFootprint(RunnerCount{}, gap)
	require.Equal(t, RunningUnknown, fp.Running)
	require.Equal(t, gap, fp.RunningWhy)
}

// runningCond and the verdict agree on "no": without a complete inventory
// it selects nothing.
func TestRunningCond(t *testing.T) {
	require.Equal(t, "0", runningCond(RunningFilter{State: RunningNo}))
	require.Contains(t, runningCond(RunningFilter{State: RunningNo, NoMeasurable: true}), "id NOT IN ("+hostedPackageIDs+")")
	require.Contains(t, runningCond(RunningFilter{State: RunningUnknown}), "AND NOT 0")
	require.Contains(t, runningCond(RunningFilter{State: RunningYes}), runningPackageIDs)
}

func TestSourceGroupKey(t *testing.T) {
	deb := func(name, source, version, sourceVersion string) Asset {
		m := map[string]string{"ecosystem": "Debian:13", "package": name, "version": version}
		if source != "" {
			m["source_package"] = source
		}
		if sourceVersion != "" {
			m["source_version"] = sourceVersion
		}
		return Asset{ID: "pkg:deb/debian/" + name, Name: name, Type: "package", Metadata: m}
	}
	k1, label, ok := SourceGroupKey(deb("libssl3t64", "openssl", "3.5.6-1~deb13u1", ""))
	require.True(t, ok)
	require.Equal(t, "openssl 3.5.6-1~deb13u1", label)
	k2, _, ok := SourceGroupKey(deb("openssl", "openssl", "3.5.6-1~deb13u1", ""))
	require.True(t, ok, "the binary named like its source is in the group")
	require.Equal(t, k1, k2)
	k3, label, ok := SourceGroupKey(deb("libc6", "glibc", "2.41-12+b1", "2.41-12"))
	require.True(t, ok)
	require.Equal(t, "glibc 2.41-12", label, "a binNMU groups at its source version")
	k4, _, _ := SourceGroupKey(deb("libc-bin", "glibc", "2.41-12", ""))
	require.Equal(t, k3, k4)
	other, _, _ := SourceGroupKey(deb("libssl3t64", "openssl", "3.5.5-1", ""))
	require.NotEqual(t, k1, other, "another version is another group")

	for name, a := range map[string]Asset{
		"no source name":      deb("curl", "", "8.0", ""),
		"not a package":       {Type: "ec2_instance", Metadata: map[string]string{"source_package": "x"}},
		"binary-keyed family": {Type: "package", Name: "openssl-libs", Metadata: map[string]string{"ecosystem": "Red Hat:9", "version": "3.0", "source_package": "openssl"}},
		"language ecosystem":  {Type: "package", Name: "requests", Metadata: map[string]string{"ecosystem": "PyPI", "version": "2.0", "source_package": "requests"}},
	} {
		_, _, ok := SourceGroupKey(a)
		require.False(t, ok, name)
	}
}

// SourceGroupsByID answers other domains with SourceGroupKey's groups, and a
// failed read is an error, never "no package groups with another".
func TestSourceGroupsByID(t *testing.T) {
	repo := newFakeRepo()
	for _, name := range []string{"openssl", "libssl3t64"} {
		repo.assets["pkg:deb/debian/"+name] = Asset{ID: "pkg:deb/debian/" + name, Name: name, Type: "package",
			Metadata: map[string]string{"ecosystem": "Debian:13", "package": name, "version": "3.5.6-1", "source_package": "openssl"}}
	}
	repo.assets["pkg:pypi/requests"] = Asset{ID: "pkg:pypi/requests", Name: "requests", Type: "package",
		Metadata: map[string]string{"ecosystem": "PyPI", "version": "2.0"}}
	svc := NewService(repo)

	got, err := svc.SourceGroupsByID(context.Background(), []string{"pkg:deb/debian/openssl", "pkg:deb/debian/libssl3t64", "pkg:pypi/requests"})
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, got["pkg:deb/debian/openssl"], got["pkg:deb/debian/libssl3t64"])
	require.Equal(t, "openssl 3.5.6-1", got["pkg:deb/debian/openssl"].Label)

	repo.byIDsErr = errors.New("timeout")
	_, err = svc.SourceGroupsByID(context.Background(), []string{"pkg:deb/debian/openssl"})
	require.Error(t, err)
}

func TestKindOf(t *testing.T) {
	for typ, want := range map[string]Kind{
		"ec2_instance": KindResource, "s3_bucket": KindResource, "k8s_pod": KindResource, "some_new_type": KindResource,
		"github_repo": KindCode, "github_workflow": KindCode,
		"package": KindSoftware, "container_image": KindSoftware,
		"iam_role": KindIdentity, "gcp_service_account": KindIdentity, "k8s_service_account": KindIdentity,
	} {
		require.Equal(t, want, KindOf(typ), typ)
	}
	require.Contains(t, kindCond(KindResource), "type NOT IN (")
	require.Contains(t, kindCond(KindSoftware), "'package'")
	require.Len(t, KindInfos, len(Kinds))
	for i, k := range Kinds {
		require.Equal(t, k, KindInfos[i].Kind)
	}
}
