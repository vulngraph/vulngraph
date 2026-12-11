package runtimeevent

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Impact is what the graph holds about what a page's events hit: the images
// the sampled containers run, with the open findings on their packages, and
// how the asset is exposed to the internet. A read-side view beside the
// events, for people and assistants. It is built outside this package
// (internal/app/assetctx) and is never an input to a score or decision.
type Impact struct {
	// ImagesKnown is false when the sampled containers or their images could
	// not be read: Images is then empty, which does not mean they run none.
	ImagesKnown bool
	Images      []ImageImpact
	// UnresolvedContainers are the sampled containers that resolved to no
	// image: not in the inventory, or stating no image digest. Images says
	// nothing about what they run.
	UnresolvedContainers int
	// OmittedImages are images past the read's cap, left out of Images.
	OmittedImages int
	// InternetExposure is confirmed, possible or none; "" when it was not
	// measured. ExposureKnown is false when a read failed or was cut short,
	// and then InternetExposure is never none.
	InternetExposure string
	ExposureKnown    bool
}

// ImageImpact is one image a sampled container runs.
type ImageImpact struct {
	ImageID string
	Name    string
	// Containers are the sampled containers that run it.
	Containers []string
	// FindingsKnown is false when the image's packages or their findings
	// could not be read (or it has more packages than are read).
	FindingsKnown  bool
	Open           int
	Critical       int
	High           int
	KnownExploited int
}

// ImpactReader builds the Impact of a page's samples. *assetctx.Service
// implements it.
type ImpactReader interface {
	RuntimeImpact(ctx context.Context, a asset.Asset, rules []RuleSummary) Impact
}

// WithImpact wires the impact join. Without it pages carry no impact.
func (r *Reader) WithImpact(i ImpactReader) *Reader {
	r.impact = i
	return r
}

// ImpactView is the JSON shape of Impact.
type ImpactView struct {
	ImagesKnown bool              `json:"images_known"`
	Images      []ImageImpactView `json:"images"`
	// UnresolvedContainers and OmittedImages say what Images leaves out.
	UnresolvedContainers int    `json:"unresolved_containers"`
	OmittedImages        int    `json:"omitted_images"`
	InternetExposure     string `json:"internet_exposure,omitempty"`
	ExposureKnown        bool   `json:"exposure_known"`
}

// ImageImpactView is the JSON shape of ImageImpact.
type ImageImpactView struct {
	ImageID        string   `json:"image_id"`
	Name           string   `json:"name,omitempty"`
	Containers     []string `json:"containers"`
	FindingsKnown  bool     `json:"findings_known"`
	Open           int      `json:"open_findings"`
	Critical       int      `json:"critical"`
	High           int      `json:"high"`
	KnownExploited int      `json:"known_exploited"`
}

// View converts an Impact to its JSON shape; nil stays nil.
func (i *Impact) View() *ImpactView {
	if i == nil {
		return nil
	}
	out := &ImpactView{
		ImagesKnown: i.ImagesKnown, UnresolvedContainers: i.UnresolvedContainers, OmittedImages: i.OmittedImages,
		InternetExposure: i.InternetExposure, ExposureKnown: i.ExposureKnown, Images: []ImageImpactView{},
	}
	for _, m := range i.Images {
		out.Images = append(out.Images, ImageImpactView{
			ImageID: m.ImageID, Name: m.Name, Containers: append([]string{}, m.Containers...), FindingsKnown: m.FindingsKnown,
			Open: m.Open, Critical: m.Critical, High: m.High, KnownExploited: m.KnownExploited,
		})
	}
	return out
}
