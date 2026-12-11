package runtimeevent

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/execpath"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Container drift: an exec a sensor reports in a container, of a path the
// container's image does not hold, is stored as a second, derived sample with
// source SourceDrift beside the sensor's own. Context only, like every event.
//
// Never a guess:
//   - only exec events with an absolute path are checked (Tetragon
//     process_exec; Falco and Sysdig events whose evt.type is execve or
//     execveat and that carry proc.exepath);
//   - the image is the one the Kubernetes inventory says the container runs
//     (container.metadata["image_digest"], read off the pod's status), never a
//     name the sensor sent;
//   - the image's executable set must be stored and complete: an image over
//     the cap or whose walk stopped early is unknown, so nothing is derived;
//   - a path is in the image if it or its merged-/usr twin is.
//
// An exec from memory (memfd) or through /proc or /dev/fd is drift whatever the
// image holds. Known false negatives: a script run by an interpreter the image
// ships (sh -c, python x.py) execs the interpreter, which is in the image, and
// so does a binary started through the image's own dynamic loader. Known false
// positives: an executable on a mounted volume (ConfigMap, emptyDir, hostPath)
// is not in the image and reads as drift; mark the rule expected on that
// workload.

// SourceDrift is the source of a derived drift sample. No sensor format can
// produce it: Decode sets Source from the shape it recognised.
const SourceDrift = "vulngraph_drift"

// DriftRule is the derived sample's rule.
const DriftRule = "Executable not in image"

// ImageExecSet is what the store holds for one image: whether its set is
// complete, and which of the asked path hashes it contains.
type ImageExecSet struct {
	Complete bool
	Present  map[uint64]bool
}

// ImageExecutables reads stored executable sets. *CHRepo implements it.
type ImageExecutables interface {
	Present(ctx context.Context, imageIDs []string, hashes []uint64) (map[string]ImageExecSet, error)
}

// WithDrift enables drift detection. Without it no drift sample is derived.
func (s *Service) WithDrift(images ImageExecutables) *Service {
	s.images = images
	return s
}

// driftRows returns the derived drift samples for the delivery's exec events,
// each attached to the same asset as the event it came from. A read error
// derives nothing and is logged: drift is then unknown for the delivery, which
// is never reported as no drift.
func (s *Service) driftRows(ctx context.Context, cluster string, events []Event, targets []string, base Row) []Row {
	if s.images == nil {
		return nil
	}
	type check struct {
		i           int
		path        string
		containerID string
	}
	var checks []check
	want := map[string]string{}
	for i, ev := range events {
		p := execpath.Normalize(ev.Binary)
		if !ev.Exec || targets[i] == "" || ev.Container == "" || (p == "" && !execpath.Fileless(ev.Binary)) {
			continue
		}
		pid, ok := podID(cluster, ev)
		if !ok {
			continue
		}
		cid := pid + "/container/" + ev.Container
		checks = append(checks, check{i: i, path: ev.Binary, containerID: cid})
		want[cid] = "container"
	}
	if len(checks) == 0 {
		return nil
	}
	logger := log.FromContext(ctx)
	containers, err := s.read(ctx, cluster, want)
	if err != nil {
		logger.Warn().Err(err).Msg("runtimeevent: drift container read failed; drift unknown for this delivery")
		return nil
	}
	live, err := s.live(ctx, containers)
	if err != nil {
		logger.Warn().Err(err).Msg("runtimeevent: drift container liveness read failed; drift unknown for this delivery")
		return nil
	}
	imageOf := map[string]string{}
	hashes := map[uint64]bool{}
	for _, c := range checks {
		digest := containers[c.containerID].Metadata["image_digest"]
		if !live[c.containerID] || !strings.HasPrefix(digest, "sha256:") {
			continue
		}
		imageOf[c.containerID] = "image/" + digest
		for _, v := range append(execpath.Variants(c.path), execpath.Ancestors(c.path)...) {
			hashes[execpath.Hash(v)] = true
		}
	}
	if len(imageOf) == 0 {
		return nil
	}
	ids := slices.Sorted(maps.Values(imageOf))
	sets, err := s.images.Present(ctx, slices.Compact(ids), slices.Sorted(maps.Keys(hashes)))
	if err != nil {
		logger.Warn().Err(err).Msg("runtimeevent: image executable read failed; drift unknown for this delivery")
		return nil
	}
	var out []Row
	for _, c := range checks {
		img, ok := imageOf[c.containerID]
		if !ok {
			continue
		}
		msg, drift := driftVerdict(c.path, sets[img], img)
		if !drift {
			continue
		}
		ev := events[c.i]
		d := Event{
			Source: SourceDrift, Cluster: ev.Cluster, ObservedAt: ev.ObservedAt, Rule: DriftRule,
			Namespace: ev.Namespace, Pod: ev.Pod, PodUID: ev.PodUID, Container: ev.Container,
			Image: ev.Image, Node: ev.Node, Binary: ev.Binary, Args: ev.Args,
			Message: clip(fmt.Sprintf("%s (reported by %s)", msg, ev.Source), maxMessage),
		}
		row := base
		row.AssetID, row.Event = targets[c.i], d
		out = append(out, row)
	}
	return out
}

// chargedDrift charges the derived drift samples to the key's stored-events
// budget like the events they came from. Over budget, they are dropped and
// logged: the delivery's own events are already charged and stored, and a
// drift sample is derived, so dropping it loses no sensor data.
func (s *Service) chargedDrift(ctx context.Context, p Principal, rows []Row) []Row {
	if len(rows) == 0 {
		return nil
	}
	if ok, _ := s.events.AllowN(p.KeyID, len(rows)); !ok {
		log.FromContext(ctx).Warn().Str("runtime_events_key_id", p.KeyID).Int("drift_samples", len(rows)).
			Msg("runtimeevent: stored-events budget spent; drift samples for this delivery not stored")
		return nil
	}
	return rows
}

// driftVerdict decides one exec against its image's stored set. A missing or
// incomplete set is no verdict, and so is a path the set cannot answer for: a
// /proc exe link, or a path through a directory symlink of the image.
func driftVerdict(binary string, set ImageExecSet, image string) (string, bool) {
	if execpath.Fileless(binary) {
		return fmt.Sprintf("%s ran from memory or a file descriptor, not from a file in image %s", binary, strings.TrimPrefix(image, "image/")), true
	}
	if execpath.Unresolved(binary) || !set.Complete || set.Present == nil {
		return "", false
	}
	for _, v := range append(execpath.Variants(binary), execpath.Ancestors(binary)...) {
		if set.Present[execpath.Hash(v)] {
			return "", false
		}
	}
	return fmt.Sprintf("%s is not an executable in image %s", execpath.Normalize(binary), strings.TrimPrefix(image, "image/")), true
}
