package iac

import "github.com/vulngraph/vulngraph/internal/app/asset"

// Object is a declared object that is not a Terraform resource — a
// Kubernetes manifest object — already mapped onto its live asset type.
type Object struct {
	Asset asset.Asset
	Key   string // identifies the object within its repository
	File  string
	Line  int
}

// EvaluateObjects runs the live checks over declared objects the way
// EvaluatePosture runs them over Terraform resources.
func EvaluateObjects(objs []Object) Posture {
	var p Posture
	for _, o := range objs {
		evaluate(o.Asset, translator{}, nil, issueAt{o.Key, o.File, o.Line}, &p)
	}
	return p
}
