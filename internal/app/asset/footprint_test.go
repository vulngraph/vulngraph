package asset

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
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
		running ImageRuns
		gap     string
		want    RunningState
		why     string
	}{
		{"a running image", []RunnerCount{img(3)}, ImageRuns{Running: 1}, gap, RunningYes, ""},
		{"running beats a host", []RunnerCount{img(3), host}, ImageRuns{Running: 2}, "", RunningYes, ""},
		{"images, none running, inventory complete", []RunnerCount{img(3)}, ImageRuns{Running: 0}, "", RunningNo, ""},
		{"images, none running, inventory gap", []RunnerCount{img(3)}, ImageRuns{Running: 0}, gap, RunningUnknown, gap},
		{"a host makes it unknown", []RunnerCount{img(3), host}, ImageRuns{Running: 0}, "", RunningUnknown, "installed on 2 hosts; whether a process loads it is not collected"},
		{"a repository dependency only", []RunnerCount{repo}, ImageRuns{Running: 0}, "", RunningUnknown, runningWhyRepoOnly},
		{"nowhere recorded", nil, ImageRuns{Running: 0}, "", RunningUnknown, runningWhyNowhere},
		// An image only an earlier deployment's edge links: not running, not
		// stopped, whatever the inventory says.
		{"an image only unconfirmed edges link", []RunnerCount{img(3)}, ImageRuns{Unconfirmed: 1}, "", RunningUnknown, runningWhyUnconfirmed},
		{"a running image beats an unconfirmed one", []RunnerCount{img(3)}, ImageRuns{Running: 1, Unconfirmed: 2}, "", RunningYes, ""},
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
	fp := PackageFootprint([]RunnerCount{repo, host, img(4)}, ImageRuns{}, "")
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

	// An image from an earlier deployment, linked only by a workload that did
	// not re-read it: unknown, as its locations read says, never yes.
	fp = ImageFootprint(RunnerCount{Unconfirmed: 2}, "")
	require.Equal(t, RunningUnknown, fp.Running)
	require.Equal(t, unconfirmedRunnerGap, fp.RunningWhy)
	require.Zero(t, fp.Workloads)
}

// runningCond and the verdict agree on "no": without a complete inventory
// it selects nothing. Running is over confirmed edges only, and not running
// over every linked image, so an image only unconfirmed edges link is
// neither.
func TestRunningCond(t *testing.T) {
	require.Equal(t, "0", runningCond(RunningFilter{State: RunningNo}))
	no := runningCond(RunningFilter{State: RunningNo, NoMeasurable: true})
	require.Contains(t, no, "id NOT IN ("+hostedPackageIDs+")")
	require.Contains(t, no, "id NOT IN ("+linkedImageIDs+")")
	require.Contains(t, no, "id NOT IN ("+linkedPackageIDs+")")
	require.NotContains(t, no, unconfirmedRunsImage)
	require.Contains(t, runningCond(RunningFilter{State: RunningUnknown}), "AND NOT 0")
	yes := runningCond(RunningFilter{State: RunningYes})
	require.Contains(t, yes, runningPackageIDs)
	require.Contains(t, runningImageIDs, "(src_id, dst_id) NOT IN ("+unconfirmedRunsImage+")")
	require.Contains(t, imageWorkloads, unconfirmedRunsImage)
	require.Contains(t, packageRunningImages, unconfirmedRunsImage)
}

// Only an ECS service writes MetaRunningImageIDs, which is why
// incompleteImageRunners reads only that type's rows: a collector that starts
// writing it for another workload type must widen that read.
func TestRunningImageIDsWriters(t *testing.T) {
	var writers []string
	err := filepath.WalkDir("../../collect", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), "asset.MetaRunningImageIDs") {
			writers = append(writers, filepath.ToSlash(path))
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{"../../collect/aws/ecs.go"}, writers)
	require.Contains(t, incompleteImageRunners, "type = 'ecs_service'")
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
