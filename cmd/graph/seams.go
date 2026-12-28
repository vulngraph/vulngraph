package main

import (
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// The external boundaries the invariant suite swaps (ADR 118). The suite runs
// the production worker() and serve() in one process and replaces only what
// reaches outside it: the cloud and SCM APIs, the AWS Organizations API, the
// OSV advisory API and container registries. Every default is the production
// wiring, and TestSeamsDefaultToProduction pins it. Nothing outside
// cmd/graph/invariants_*_integration_test.go may assign these.
var (
	// overrideCollectors, when set, replaces collectors in the registry after
	// the worker has wired the production ones.
	overrideCollectors func(*collect.Registry)
	// newOSVClient builds the OSV client the advisory refresh and the image
	// scanner query.
	newOSVClient = osv.NewClient
	// newOrgDiscoverer lists an aws_org connector's member accounts.
	newOrgDiscoverer = defaultOrgDiscoverer
	// imageSourceOverride, when set, is where the image scanner reads images
	// from instead of their registries.
	imageSourceOverride imagevuln.ImageSource
	// newWorkerCapacity builds the worker's cgroup/resource admission controller.
	newWorkerCapacity = worklimit.NewContainer
)

func defaultOrgDiscoverer() connector.OrgDiscoverer { return newAWSOrgDiscoverer() }
