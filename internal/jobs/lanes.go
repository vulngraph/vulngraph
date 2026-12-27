package jobs

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/riverqueue/river"
)

// ErrInvalidLanes is returned for a GRAPH_LANES value that names no lane or an
// unknown one.
var ErrInvalidLanes = errors.New("jobs: invalid GRAPH_LANES")

// laneAll is the preset that consumes every lane: the default, and today's
// single-worker topology.
const laneAll = "all"

// lanePresetControl is resolved by controlLanes rather than listed: it is
// every lane no other preset names, so the presets together cover every queue.
const lanePresetControl = "control"

// lanePresets are the GRAPH_LANES role presets besides all and control. A queue
// name is also accepted on its own (sync, enrich and respond are both).
//
// The sync preset also takes the advisories lane: the sync pool has the
// memory headroom for a bulk pass, runs no other heavy phase (control runs
// correlate, which would wait behind a 45-minute OSV pass), and a sync that
// writes new packages is what asks for the prompt OSV match.
//
// reenrich_bulk is a preset of its own, so the re-score wave runs on a pool
// chosen for it (its own, or beside sync with GRAPH_LANES=sync,reenrich_bulk),
// never on the enrich pool that serves change-driven work.
var lanePresets = map[string][]string{
	"engine":          {queueGraph},
	"sync":            {queueSync, queueAdvisories},
	"enrich":          {queueEnrich},
	"respond":         {queueRespond},
	queueReenrichBulk: {queueReenrichBulk},
}

// Lanes is the set of queues one worker process consumes (GRAPH_LANES). The
// zero value is every lane, which is today's behaviour.
type Lanes struct {
	setting string          // GRAPH_LANES as configured, "" when unset
	queues  map[string]bool // nil: every lane
}

// ParseLanes resolves GRAPH_LANES: a comma-separated list of presets (all,
// control, engine, sync, enrich, respond, reenrich_bulk) and queue names. Unset or blank is
// all. An unknown name, or a list that names no lane, is refused.
func ParseLanes(setting string) (Lanes, error) {
	setting = strings.TrimSpace(setting)
	if setting == "" {
		return Lanes{}, nil
	}
	queues := map[string]bool{}
	for _, name := range strings.Split(setting, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		switch {
		case name == "":
			continue
		case name == laneAll:
			return Lanes{setting: setting}, nil
		case name == lanePresetControl:
			maps.Copy(queues, controlLanes())
		case lanePresets[name] != nil:
			for _, q := range lanePresets[name] {
				queues[q] = true
			}
		case queueWorkerCounts[name] > 0:
			queues[name] = true
		default:
			return Lanes{}, fmt.Errorf("%w: unknown lane %q in %q; use the presets all, control, engine, sync, "+
				"enrich, respond and reenrich_bulk, or queue names (%s)", ErrInvalidLanes, name, setting,
				strings.Join(slices.Sorted(maps.Keys(queueWorkerCounts)), ", "))
		}
	}
	if len(queues) == 0 {
		return Lanes{}, fmt.Errorf("%w: %q names no lane; leave GRAPH_LANES unset for all lanes", ErrInvalidLanes, setting)
	}
	return Lanes{setting: setting, queues: queues}, nil
}

// controlLanes is every queue no role preset names: the singleton lanes
// (correlate, reenrich, dangling, adjudicate, drift, feeds), maintenance,
// alerts and the rest. A process holding all of them is a leader candidate.
func controlLanes() map[string]bool {
	claimed := map[string]bool{}
	for _, queues := range lanePresets {
		for _, q := range queues {
			claimed[q] = true
		}
	}
	out := map[string]bool{}
	for q := range queueWorkerCounts {
		if !claimed[q] {
			out[q] = true
		}
	}
	return out
}

// Setting is GRAPH_LANES as configured, or "all" when unset.
func (l Lanes) Setting() string {
	if l.setting == "" {
		return laneAll
	}
	return l.setting
}

// Queues lists the lanes this process may consume, sorted. A lane is consumed
// only where a real worker for one of its kinds is also registered.
func (l Lanes) Queues() []string {
	if l.queues == nil {
		return slices.Sorted(maps.Keys(queueWorkerCounts))
	}
	return slices.Sorted(maps.Keys(l.queues))
}

// Electable reports whether this process may be River leader, and so runs
// the periodic enqueuer, the rescuer and the cleaner. Only a process holding
// every control lane is: on-demand, singleton capacity keeps the leader stable.
func (l Lanes) Electable() bool {
	if l.queues == nil {
		return true
	}
	for q := range controlLanes() {
		if !l.queues[q] {
			return false
		}
	}
	return true
}

// AdmitsWork reports whether this process consumes a worker lane: any lane but
// the graph engine's, which holds only graph rebuilds and saved graph queries.
// An engine-only process's capacity says nothing about sync, enrich or control
// work.
func (l Lanes) AdmitsWork() bool {
	if l.queues == nil {
		return true
	}
	for q := range l.queues {
		if q != queueGraph {
			return true
		}
	}
	return false
}

// laneFilter turns every registered kind whose queue is outside the lanes into
// rescue-only, so consumedQueues derives the consumed set exactly as it does
// for the dependency gates. With every lane it returns rescueOnly itself.
func (l Lanes) laneFilter(rescueOnly map[string]bool) map[string]bool {
	if l.queues == nil {
		return rescueOnly
	}
	out := maps.Clone(rescueOnly)
	if out == nil {
		out = map[string]bool{}
	}
	for kind, queue := range queueOfKind() {
		if !l.queues[queue] {
			out[kind] = true
		}
	}
	return out
}

// laneClientConfig is the part of the worker client's river.Config that the
// lanes decide.
type laneClientConfig struct {
	queues                 map[string]river.QueueConfig
	periodic               []*river.PeriodicJob
	leaderElectionDisabled bool
}

// clientConfig derives the consumed queues and the leader setting. A process
// that is not electable passes no periodic jobs (River requires it) and leaves
// them to the leader, which carries the identical buildPeriodicJobs set.
func (l Lanes) clientConfig(rescueOnly map[string]bool, cfg PeriodicConfig) (laneClientConfig, error) {
	queues := consumedQueues(l.laneFilter(rescueOnly))
	if l.queues != nil && len(queues) == 0 {
		return laneClientConfig{}, fmt.Errorf("%w: %q leaves this process no lane it has a worker for", ErrInvalidLanes, l.setting)
	}
	if !l.Electable() {
		return laneClientConfig{queues: queues, leaderElectionDisabled: true}, nil
	}
	return laneClientConfig{queues: queues, periodic: buildPeriodicJobs(cfg)}, nil
}
