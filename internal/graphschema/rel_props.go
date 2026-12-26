package graphschema

// Rel property columns, shared by the rel tables that carry the same shape.
// Every rel property is a STRING. graphstore's TestNodeAndRelPropsMatchDDL pins
// each Rel's Props to its CREATE REL TABLE statement and to the COPY specs.
var (
	propVia = Prop{Name: "via", Type: PropString,
		Doc: "how the edge was produced: the producer's via or origin label (collector or correlate rule); may be empty"}
	propConfidence = Prop{Name: "confidence", Type: PropString,
		Doc: "how sure the producer is of the edge, e.g. high, medium, low"}
	propProvenance = Prop{Name: "provenance", Type: PropString,
		Doc: "what the edge was derived from, e.g. trust_policy, gh_workflow, identity_center, iac_terraform, iac_manifest"}
	propEvidence = Prop{Name: "evidence", Type: PropString,
		Doc: "kind of evidence, e.g. declaration (configuration read) or potential_path (inferred)"}
	propCoverage = Prop{Name: "coverage", Type: PropString,
		Doc: "how completely the collector could read the source, e.g. complete or observed"}
	propExecution = Prop{Name: "execution", Type: PropString,
		Doc: "whether the path was seen running; unverified means declared, not observed"}
	propCondition = Prop{Name: "condition", Type: PropString,
		Doc: "whether the path applies always (unconditional) or only under a workflow condition (conditional)"}

	relPropsVia = []Prop{propVia}

	relPropsGitHubVisibility = []Prop{
		propEvidence, propCoverage, propExecution,
		{Name: "permissions", Type: PropString, Doc: "GitHub permissions granted, as JSON, e.g. {\"contents\":\"write\"}"},
		propCondition,
		{Name: "scope", Type: PropString, Doc: "scope of a workflow token or installation grant, as the collector reports it"},
	}

	relPropsFederated = []Prop{
		{Name: "trust_type", Type: PropString, Doc: "federation mechanism, e.g. github_oidc, eks_irsa, gke_wif, oidc_email"},
		{Name: "subject", Type: PropString, Doc: "the subject the trust policy admits, e.g. repo:org/name:ref:refs/heads/main"},
		propProvenance, propConfidence,
		{Name: "workflow_path", Type: PropString, Doc: "the GitHub workflow file that uses the federation; empty when not from a workflow"},
		propEvidence, propExecution, propCoverage, propCondition,
	}

	relPropsConfidence = []Prop{propConfidence}

	relPropsOwnership = []Prop{propConfidence, propProvenance}

	relPropsManifestOwnership = []Prop{propConfidence, propProvenance,
		{Name: "path", Type: PropString, Doc: "file in the repo that declares the resource"}}

	propImageRef     = Prop{Name: "image_ref", Type: PropString, Doc: "the image reference the workload runs, as resolved by the collector"}
	relPropsImageRef = []Prop{propImageRef}

	// relPropsRunsImage carries the edge's confirmation (EdgeType.ConfirmedBy).
	relPropsRunsImage = []Prop{propImageRef, {Name: PropConfirmed, Type: PropString, Values: []string{"true", "false"},
		Doc: "false when the workload's latest sweep did not re-read this image (an earlier deployment's, or its unresolved container's): " +
			"whether it runs is unknown, so a walk counts it as neither running nor stopped"}}

	relPropsDNSMatched = []Prop{{Name: "matched", Type: PropString, Doc: "the DNS record value that resolved to the destination"}}

	relPropsAllowsAction = []Prop{
		{Name: "category", Type: PropString, Doc: "dangerous-permission category the policy grants"},
		{Name: "policy_name", Type: PropString, Doc: "name of the granting policy"},
	}

	relPropsContainsData = []Prop{
		{Name: "classification", Type: PropString, Values: []string{"pii", "financial", "credentials", "health", "pci", "internal"},
			Doc: "the data class the store holds, the DataClass id without its dataclass: prefix"},
		{Name: "confidence", Type: PropString, Values: []string{"high", "medium", "low"},
			Doc: "high = asserted by an operator tag or the resource type, medium = resource-name match, low = the internal floor"},
	}
)
