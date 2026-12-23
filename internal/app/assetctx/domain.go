// Package assetctx assembles read-only context about one asset for the
// assistants (the MCP endpoint and the built-in chat): its findings with their
// suppression standing, and its blast radius. It composes other domains'
// services and owns no storage of its own.
package assetctx

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// FindingView is a finding together with its suppression standing. On the
// wire it is the snake_case shape in wire.go, never the domain struct.
//
// SuppressionKnown false means the suppression read failed or no source is
// wired: IsSuppressed and ExceptionExpired are then nil (absent from the JSON),
// never false. A reader must not take an unmeasured standing for "not
// suppressed".
type FindingView struct {
	finding.Finding
	SuppressionKnown bool `json:"suppression_known"`
	// IsSuppressed: an unexpired suppression silences the finding.
	IsSuppressed *bool `json:"is_suppressed,omitempty"`
	// ExceptionExpired: the finding was suppressed, the suppression lapsed, and
	// it is back in the pipeline.
	ExceptionExpired *bool `json:"exception_expired,omitempty"`
	// Suppression is the row behind either flag; absent when neither is set.
	Suppression *SuppressionDetail `json:"suppression,omitempty"`
}

// SuppressionDetail says why a finding was silenced, by whom, and until when.
type SuppressionDetail struct {
	Reason       string    `json:"reason"`
	SuppressedBy string    `json:"suppressed_by"`
	ExpiresAt    time.Time `json:"expires_at"`
}
