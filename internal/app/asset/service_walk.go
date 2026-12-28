package asset

import (
	"context"
	"fmt"
	"slices"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// hopEdges fetches one frontier hop's edges in the requested direction(s).
func (s *Service) hopEdges(ctx context.Context, frontier []string, dir Direction) ([]Edge, error) {
	if dir == DirAttack {
		return s.repo.EdgesForAttack(ctx, frontier)
	}
	if dir == DirReachedBy {
		edges, err := s.repo.EdgesForReachedBy(ctx, frontier)
		if err != nil {
			return nil, err
		}
		// An exposure edge the collector observed closed is not the internet
		// reaching the asset, and a file that merely names it does not reach it.
		return slices.DeleteFunc(edges, func(e Edge) bool {
			return e.EdgeType == "exposed_to_internet" && ExposureEdgeTier(e.Properties) == PublicAccessNone || IsIdentifierMention(e)
		}), nil
	}
	var edges []Edge
	if dir == DirOut || dir == DirBoth {
		out, err := s.repo.EdgesFrom(ctx, frontier)
		if err != nil {
			return nil, err
		}
		edges = append(edges, out...)
	}
	if dir == DirIn || dir == DirBoth {
		in, err := s.repo.EdgesTo(ctx, frontier)
		if err != nil {
			return nil, err
		}
		edges = append(edges, in...)
	}
	// A claim the cloud refuses is stored, not a relationship anything reaches
	// along, and a file that merely names the resource is not one either: no
	// direction of the walk follows them.
	return slices.DeleteFunc(edges, func(e Edge) bool { return graphschema.IsClaimEdge(e.EdgeType) || IsIdentifierMention(e) }), nil
}

// attackFollowsOut / attackFollowsIn report whether an attacker-direction walk
// follows an edge type src→dst / dst→src. Only graphschema.BlastWalked types
// are followed, the set the graph engine walks, so both walks count alike.
func attackFollowsOut(edgeType string) bool {
	d := graphschema.AttackDirection(edgeType)
	return graphschema.BlastWalked(edgeType) && d != graphschema.DirReverse && d != graphschema.DirNone
}

func attackFollowsIn(edgeType string) bool {
	d := graphschema.AttackDirection(edgeType)
	return graphschema.BlastWalked(edgeType) && (d == graphschema.DirReverse || d == graphschema.DirBoth)
}

// AttackFollows reports which ways the attacker walk (DirAttack) steps along
// an edge type: out, source to destination; in, destination to source. A
// reader that retraces the walk's paths steps only these ways.
func AttackFollows(edgeType string) (out, in bool) {
	return attackFollowsOut(edgeType), attackFollowsIn(edgeType)
}

type endpoint struct{ id, typ string }

// farEndpoints returns the not-yet-seen endpoints of e that lie on the far side
// of the current frontier, given the traversal direction. For DirOut the far
// side is the destination; for DirIn it's the source; for DirBoth it's whichever
// endpoint isn't in the frontier.
func farEndpoints(e Edge, frontier []string, dir Direction, seen map[string]bool) []endpoint {
	inFrontier := func(id string) bool {
		for _, f := range frontier {
			if f == id {
				return true
			}
		}
		return false
	}
	var out []endpoint
	consider := func(id, typ string) {
		if id != "" && !seen[id] {
			out = append(out, endpoint{id, typ})
		}
	}
	switch dir {
	case DirAttack:
		// An edge may have been fetched from either side; advance along every
		// side the attacker direction allows.
		if inFrontier(e.SrcID) && attackFollowsOut(e.EdgeType) {
			consider(e.DstID, e.DstType)
		}
		if inFrontier(e.DstID) && attackFollowsIn(e.EdgeType) {
			consider(e.SrcID, e.SrcType)
		}
	case DirReachedBy:
		// The attack walk backwards: to whoever an attacker moves from onto
		// the frontier.
		if inFrontier(e.DstID) && attackFollowsOut(e.EdgeType) {
			consider(e.SrcID, e.SrcType)
		}
		if inFrontier(e.SrcID) && attackFollowsIn(e.EdgeType) {
			consider(e.DstID, e.DstType)
		}
	case DirIn:
		consider(e.SrcID, e.SrcType)
	case DirBoth:
		// Walk to whichever endpoint advances away from the frontier.
		if inFrontier(e.SrcID) {
			consider(e.DstID, e.DstType)
		} else {
			consider(e.SrcID, e.SrcType)
		}
	default: // DirOut
		consider(e.DstID, e.DstType)
	}
	return out
}

// withoutUnconfirmed drops the hop's edges their source's latest sweep did not
// re-read (graphschema.UnconfirmedEdge: an ECS service's runs_image edge to an
// image only an earlier deployment linked), as the graph engine's walk does:
// whether the workload still runs that image is unknown, so it is not counted
// as reach, and the two walks give one answer. skipped reports an edge left
// out, or a source whose set was not all re-read, so the walk's count is a
// floor. A source's metadata comes from the row the caller holds
// (WithCurrentRow), else one read for the hop's sources of such edges.
func (s *Service) withoutUnconfirmed(ctx context.Context, edges []Edge) ([]Edge, bool, error) {
	meta := map[string]map[string]string{}
	var unread []string
	for _, e := range edges {
		if !graphschema.DeclaresConfirmedBy(e.EdgeType) {
			continue
		}
		if _, ok := meta[e.SrcID]; ok || slices.Contains(unread, e.SrcID) {
			continue
		}
		if row, held := CurrentRow(ctx, e.SrcID); held {
			meta[e.SrcID] = row.Metadata
			continue
		}
		unread = append(unread, e.SrcID)
	}
	if len(meta) == 0 && len(unread) == 0 {
		return edges, false, nil
	}
	if len(unread) > 0 {
		rows, err := s.repo.ByIDs(ctx, unread)
		if err != nil {
			// Unread is not confirmed: the walk would count what may be an
			// earlier deployment's image as reach.
			return nil, false, fmt.Errorf("withoutUnconfirmed: %d sources: %w", len(unread), err)
		}
		for _, r := range rows {
			meta[r.ID] = r.Metadata
		}
	}
	skipped := false
	for _, m := range meta {
		skipped = skipped || graphschema.UnconfirmedSource(m)
	}
	kept := slices.DeleteFunc(edges, func(e Edge) bool {
		return graphschema.UnconfirmedEdge(e.EdgeType, meta[e.SrcID], e.DstID)
	})
	return kept, skipped, nil
}
