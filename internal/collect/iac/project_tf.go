package iac

import (
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ProjectDeclaredTF turns Terraform-state resources that were address-confirmed
// against a repo's .tf (the caller already filtered resources down to those
// whose Address is declared in the repo — see tfstate_ingest.go) into
// declared_tf_resource assets. Emits NO edges: the join to a live asset
// (iam_role by ARN, others by id) happens in the tf_ownership correlate rule,
// mirroring the DeploysTo / CI-access collector-supplies, correlate-joins split.
//
// The ID is unique per instance: "<repo>:<bucket>/<key>:<state address>".
// envs/dev and envs/prod both declaring aws_iam_role.app are two instances in
// two state objects with two ARNs, as are the instances of one count/for_each
// block or of one module called twice; keyed on "<type>.<name>" alone they are
// one row, and whichever is written last owns the role.
//
// Only addresses, ARNs and the ids of TFIdentifierTypes flow through here:
// ParseTFState drops every other attribute, and drops `id` for any other type
// because Terraform puts generated values (random_string, random_id) in it. A resource of another type with no ARN has nothing to
// join on and is dropped below.
func ProjectDeclaredTF(resources []StateResource, repo string, now time.Time) []asset.Asset {
	assets := make([]asset.Asset, 0, len(resources))
	for _, r := range resources {
		target := r.ARN
		if target == "" {
			target = r.ID
		}
		if target == "" {
			// Neither arn nor id present in state — nothing to join a live asset
			// on, so the resource carries no correlation value.
			continue
		}
		meta := map[string]string{
			"repo":          repo,
			"address":       r.Address,
			"state":         r.State,
			"state_address": r.StateAddress(),
		}
		if r.Module != "" {
			meta["module_path"] = r.Module
		}
		if r.ModuleSource != "" {
			meta["module_source"] = r.ModuleSource
			if r.ModuleRef != "" {
				meta["module_ref"] = r.ModuleRef
			}
		}
		if r.ARN != "" {
			meta["target_arn"] = r.ARN
			meta["account_id"] = accountFromARN(r.ARN)
		} else {
			meta["target_id"] = r.ID
		}
		assets = append(assets, asset.Asset{
			ID:           "declared_tf_resource:" + repo + ":" + r.State + ":" + r.StateAddress(),
			Name:         r.StateAddress(),
			Type:         "declared_tf_resource",
			Region:       repo,
			DiscoveredAt: now,
			LastSeen:     now,
			Metadata:     meta,
		})
	}
	return assets
}
