package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/execpath"
)

type fakeImages struct {
	sets  map[string][]string // image id -> executable paths
	whole map[string]bool
	err   error
	calls int
}

func (f *fakeImages) Present(_ context.Context, ids []string, hashes []uint64) (map[string]ImageExecSet, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]ImageExecSet{}
	for _, id := range ids {
		paths, ok := f.sets[id]
		if !ok {
			continue
		}
		have := map[uint64]bool{}
		for _, p := range paths {
			have[execpath.Hash(p)] = true
		}
		set := ImageExecSet{Complete: f.whole[id], Present: map[uint64]bool{}}
		for _, h := range hashes {
			if have[h] {
				set.Present[h] = true
			}
		}
		out[id] = set
	}
	return out, nil
}

const driftDigest = "sha256:" + "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"

func driftRig(images *fakeImages) *rig {
	r := newRig()
	c := asset.Asset{
		ID: "prod/pod/shop/web-5d8f7c9b6-x2k4q/container/web", Type: "container", Region: "prod",
		Metadata: map[string]string{"image_digest": driftDigest},
	}
	r.assets.assets[c.ID], r.assets.live[c.ID] = c, true
	r.svc.WithDrift(images)
	return r
}

func execBody(binary string) string {
	return fmt.Sprintf(`{"process_exec":{"process":{"binary":%q,"arguments":"-x","pod":{"namespace":"shop","name":"web-5d8f7c9b6-x2k4q","container":{"name":"web"}}}},"time":"2026-12-08T10:00:00Z","node_name":"worker-1"}`, binary)
}

func driftRowsOf(r *rig) []Row {
	var out []Row
	for _, row := range r.store.rows {
		if row.Source == SourceDrift {
			out = append(out, row)
		}
	}
	return out
}

// An exec of a path the container's image does not hold derives one drift
// sample on the same workload; a path the image holds, under either merged-/usr
// name, derives none.
func TestDrift_ExecNotInImage(t *testing.T) {
	images := &fakeImages{
		sets:  map[string][]string{"image/" + driftDigest: {"/usr/bin/bash", "/usr/bin/curl"}},
		whole: map[string]bool{"image/" + driftDigest: true},
	}
	r := driftRig(images)
	for _, bin := range []string{"/usr/bin/curl", "/bin/bash", "/tmp/.x/miner"} {
		_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody(bin)))
		require.NoError(t, err)
	}
	drift := driftRowsOf(r)
	require.Len(t, drift, 1)
	d := drift[0]
	require.Equal(t, "prod/deployment/shop/web", d.AssetID, "attached where the exec event is")
	require.Equal(t, DriftRule, d.Rule)
	require.Empty(t, d.Severity, "drift states no severity of its own")
	require.Equal(t, "/tmp/.x/miner", d.Binary)
	require.Contains(t, d.Message, "/tmp/.x/miner is not an executable in image "+driftDigest)
	require.Contains(t, d.Message, "reported by tetragon")
	require.Len(t, r.store.rows, 4, "the sensor's own samples are all kept")
}

// Every unknown is no verdict: an incomplete set, an image never scanned, a
// container the inventory does not hold, a read error.
func TestDrift_UnknownIsNeverDriftOrClean(t *testing.T) {
	for name, tc := range map[string]struct {
		images *fakeImages
		mutate func(*rig)
	}{
		"incomplete set": {images: &fakeImages{sets: map[string][]string{"image/" + driftDigest: {"/usr/bin/bash"}}}},
		"never scanned":  {images: &fakeImages{}},
		"read error":     {images: &fakeImages{err: errors.New("ch down")}},
		"container not in inventory": {images: &fakeImages{sets: map[string][]string{"image/" + driftDigest: {}}, whole: map[string]bool{"image/" + driftDigest: true}},
			mutate: func(r *rig) { delete(r.assets.assets, "prod/pod/shop/web-5d8f7c9b6-x2k4q/container/web") }},
		"no digest on container": {images: &fakeImages{sets: map[string][]string{"image/" + driftDigest: {}}, whole: map[string]bool{"image/" + driftDigest: true}},
			mutate: func(r *rig) {
				c := r.assets.assets["prod/pod/shop/web-5d8f7c9b6-x2k4q/container/web"]
				c.Metadata = map[string]string{"image": "web:latest"}
				r.assets.assets[c.ID] = c
			}},
	} {
		t.Run(name, func(t *testing.T) {
			r := driftRig(tc.images)
			if tc.mutate != nil {
				tc.mutate(r)
			}
			c, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody("/tmp/miner")))
			require.NoError(t, err, "drift never fails a delivery")
			require.Equal(t, 1, c.Matched)
			require.Empty(t, driftRowsOf(r))
		})
	}
}

// An exec from memory is drift whatever the stored set says.
func TestDrift_FilelessExec(t *testing.T) {
	r := driftRig(&fakeImages{})
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody("/memfd:payload (deleted)")))
	require.NoError(t, err)
	drift := driftRowsOf(r)
	require.Len(t, drift, 1)
	require.Contains(t, drift[0].Message, "ran from memory or a file descriptor")
}

// A path the image set cannot answer for is no verdict: a /proc exe link
// names some process's own binary, and a path through one of the image's
// directory symlinks names a file the set holds under the link target. A path
// whose directories are no symlink is still checked.
func TestDrift_UnresolvablePathsAreUnknown(t *testing.T) {
	img := "image/" + driftDigest
	for binary, wantDrift := range map[string]bool{
		"/proc/self/exe":                     false,
		"/proc/4242/exe":                     false,
		"/proc/self/fd/3":                    true,
		"/usr/lib/jvm/default-java/bin/java": false,
		"/opt/app/bin/server":                false,
		"/opt/other/bin/server":              true,
	} {
		t.Run(binary, func(t *testing.T) {
			r := driftRig(&fakeImages{
				sets:  map[string][]string{img: {"/usr/lib/jvm/default-java", "/opt/app", "/usr/lib/jvm/java-17/bin/java"}},
				whole: map[string]bool{img: true},
			})
			_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody(binary)))
			require.NoError(t, err)
			require.Equal(t, wantDrift, len(driftRowsOf(r)) == 1)
		})
	}
}

// On a merged-/usr image /bin and /lib are symlinks into /usr and sit in the
// set; they must not make every exec under the system directories unknown. A
// binary dropped there is drift; one the image ships, under either name, is
// not.
func TestDrift_MergedUsrRootsAreNotDirectorySymlinks(t *testing.T) {
	img := "image/" + driftDigest
	for binary, wantDrift := range map[string]bool{
		"/usr/bin/xmrig":  true,
		"/bin/xmrig":      true,
		"/usr/lib/x/evil": true,
		"/bin/sh":         false,
		"/usr/bin/sh":     false,
	} {
		t.Run(binary, func(t *testing.T) {
			r := driftRig(&fakeImages{sets: map[string][]string{img: {"/bin", "/lib", "/usr/bin/sh"}}, whole: map[string]bool{img: true}})
			_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody(binary)))
			require.NoError(t, err)
			require.Equal(t, wantDrift, len(driftRowsOf(r)) == 1)
		})
	}
}

// Only exec events are checked: a kprobe naming a binary, or a Falco rule that
// is not an execve, derives nothing and reads no image.
func TestDrift_OnlyExecEvents(t *testing.T) {
	images := &fakeImages{sets: map[string][]string{"image/" + driftDigest: {}}, whole: map[string]bool{"image/" + driftDigest: true}}
	r := driftRig(images)
	falco := `{"rule":"r","output":"o","priority":"Notice","time":"2026-12-08T10:00:00Z","output_fields":{"k8s.ns.name":"shop","k8s.pod.name":"web-5d8f7c9b6-x2k4q","container.name":"web","proc.exepath":"/tmp/x","evt.type":"open"}}`
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(falco))
	require.NoError(t, err)
	require.Empty(t, driftRowsOf(r))
	require.Zero(t, images.calls)

	falco = strings.Replace(falco, `"evt.type":"open"`, `"evt.type":"execve"`, 1)
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(falco))
	require.NoError(t, err)
	require.Len(t, driftRowsOf(r), 1, "a Falco execve with proc.exepath is checked")
}

// No sensor shape can claim the drift source.
func TestDrift_SourceCannotBeSent(t *testing.T) {
	b, err := decode(t, `{"rule":"Executable not in image","output":"o","priority":"Critical","time":"2026-12-08T10:00:00Z","source":"vulngraph_drift"}`)
	require.NoError(t, err)
	require.Equal(t, SourceFalco, b.Events[0].Source)
	require.True(t, ValidSource(SourceDrift), "a person can mark a drift rule expected")
}

// Drift samples are stored rows, so they spend the key's stored-events budget
// like the events they come from; over budget they are dropped, the events kept.
func TestDrift_ChargedToTheEventBudget(t *testing.T) {
	img := "image/" + driftDigest
	r := driftRig(&fakeImages{sets: map[string][]string{img: {"/usr/bin/bash"}}, whole: map[string]bool{img: true}})
	r.svc.events = auth.NewKeyedLimiter(1, 2)
	_, err := r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody("/tmp/miner")))
	require.NoError(t, err)
	require.Len(t, driftRowsOf(r), 1, "one event and one drift sample: two of two")
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody("/tmp/miner")))
	require.Error(t, err, "the budget is spent: the delivery itself is refused")

	r = driftRig(&fakeImages{sets: map[string][]string{img: {"/usr/bin/bash"}}, whole: map[string]bool{img: true}})
	r.svc.events = auth.NewKeyedLimiter(1, 1)
	_, err = r.svc.Deliver(context.Background(), admin, "prod", strings.NewReader(execBody("/tmp/miner")))
	require.NoError(t, err)
	require.Empty(t, driftRowsOf(r), "no budget left for the derived sample")
	require.Len(t, r.store.rows, 1, "the event itself is stored")
}
