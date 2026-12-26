// Package ciem provides CIEM (Cloud Infrastructure Entitlement Management)
// types and privilege escalation detection across AWS, GCP, and Azure.
// Detection does no storage or network I/O; AnalyzeIAMAssets logs via pkg/log.
// Callers own writes: AnalyzeIAMAssets returns scored assets, privesc paths,
// findings and privilege tiers, and the sync job persists them.
package ciem

import "time"

// LogicVersion identifies the CIEM detection semantics: which principals raise
// paths, at what severity, and with what score. The sync worker folds it into
// the per-connector backfill fingerprint, because CIEM findings are only
// re-evaluated for changed assets and the check registry's fingerprint sees
// none of this logic. Bump it whenever a change here would add, remove or
// re-grade a finding on an asset that itself has not changed.
// v2: service-linked roles that only their service can assume raise no paths.
// v3: re-offers every principal so the v2 skip resolves the findings partial
// sweeps withheld (the lifecycle now resolves a skipped principal's findings),
// so every finding carries its escalation proof (assumeChainRules), and so a
// principal with read policies but unread SCP coverage is stamped
// organization_policy_unread instead of no_permission_data.
// v4: an assume-chain path every target of which is read, in the holder's
// account, without a path of its own and granting nothing the holder lacks
// (or refusing it), and, for a pattern grant, in an account whose roles were
// listed in full, is refuted and raises no finding; an unknown one names what
// was not measured; and a principal whose identity policies already grant
// everything raises no finding inside its account, only its assume chains out
// of it.
// v5: an IAM user's group policies join its own in every evaluation; an AWS
// principal holding an Allow of * on * beside only narrow Denies, unconditional
// or Condition-gated (a region lock), is admin (admin tier, identity admin,
// admin target), so it raises no self-escalation and an escalation into it
// grades can_escalate_to_admin; and a principal whose own policies were not
// read (absent or empty) is never admin and is not graded.
// v6: an AWS principal whose admin verdict only its unread SCPs keep unknown
// is stamped admin_unless_scp; no finding changes, but the stamp reaches an
// unchanged principal only through the backfill this version forces.
// v7: every finding names the policy statements that grant it (granted_by),
// so a check clusters by the shared policy, and a principal whose only path
// on a rule is an unknown escalation scores at most unprovenScoreCap, below
// any proven path; one whose targets in other accounts could not be read
// says so (escalation_target_unread) and is not capped.
// v8: a path whose grant holds only under an Allow Condition (an iam:PolicyARN
// pin, aws:CalledVia, a request tag) is an unknown escalation at most medium,
// never proven; a PassRole grant pinned by iam:PassedToService to other
// services raises no path for a technique that passes the role elsewhere;
// a role only control-plane services can assume (an EKS cluster role)
// raises none, though a CloudFormation, EventBridge or Scheduler role, which
// those services reuse without a PassRole, keeps its paths, and updating an
// existing stack (UpdateStack, or a change set) is an unknown escalation into
// its service role (aws-privesc-29/-30); an unknown admin verdict whose own policies hold an admin-wide
// grant is stamped admin_grant, the census counts unconfirmed admins by
// admin_grant and admin_unless_scp alone, and a Deny that takes admin away
// is not admin even while the SCPs are unread.
// v9: a grant held only under a service-prefixed resource tag Condition
// (ec2:ResourceTag/*, s3:ExistingObjectTag/*) is an unknown escalation at
// most medium, as one under aws:ResourceTag already was, never proven; a
// resource-tag condition does not restrict a holder with a free Allow of
// the service's tag action (or tag:TagResources) over the gated resources.
// v10: tag:TagResources alone no longer counts as setting the resource tag:
// AWS authorizes it only alongside the service's own tag action, so a grant
// gated on a resource tag whose holder has only tag:TagResources is an
// unknown escalation at most medium, never proven.
// v11: an sts:AssumeRole target whose read trust policy refuses the holder is
// refuted whatever else of it was read and in any account, so it is never an
// unmeasured gap, and no can_escalate_to edge is written to it.
// v12: so is one in another connector's account, when that connector read its
// trust policy; one it read whose trust does not refuse says so rather than
// "was not read".
const LogicVersion = "v12"

// An IAM user's group policies, kept apart from its own "policies" (posture
// checks read those as direct grants). MetaGroupPolicies is the merged
// policy list of every group the user is in; MetaGroupPoliciesComplete is
// "true" only when the memberships and every group policy were read, and
// MetaGroupPolicies is set only then.
const (
	MetaGroupPolicies         = "group_policies"
	MetaGroupPoliciesComplete = "group_policies_complete"
)

// Principal types.
const (
	PrincipalUser           = "user"
	PrincipalRole           = "role"
	PrincipalGroup          = "group"
	PrincipalServiceAccount = "service_account"
)

// AWS privilege escalation techniques, keyed by the IAM action they abuse.
const (
	TechniqueCreatePolicyVersion    = "iam:CreatePolicyVersion"
	TechniqueSetDefaultPolicyVer    = "iam:SetDefaultPolicyVersion"
	TechniqueAttachUserPolicy       = "iam:AttachUserPolicy"
	TechniqueAttachGroupPolicy      = "iam:AttachGroupPolicy"
	TechniqueAttachRolePolicy       = "iam:AttachRolePolicy"
	TechniquePutUserPolicy          = "iam:PutUserPolicy"
	TechniquePutGroupPolicy         = "iam:PutGroupPolicy"
	TechniquePutRolePolicy          = "iam:PutRolePolicy"
	TechniquePassRoleLambda         = "iam:PassRole+lambda:CreateFunction"
	TechniquePassRoleEC2            = "iam:PassRole+ec2:RunInstances"
	TechniquePassRoleCloudFormation = "iam:PassRole+cloudformation:CreateStack"
	TechniquePassRoleGlue           = "iam:PassRole+glue:CreateDevEndpoint"
	TechniqueCreateAccessKey        = "iam:CreateAccessKey"
	TechniqueCreateLoginProfile     = "iam:CreateLoginProfile"
	TechniqueUpdateLoginProfile     = "iam:UpdateLoginProfile"
	TechniqueUpdateAssumeRolePolicy = "iam:UpdateAssumeRolePolicy"
	TechniqueSTSAssumeRole          = "sts:AssumeRole"
	TechniqueAddUserToGroup         = "iam:AddUserToGroup"
	TechniqueLambdaUpdateCode       = "lambda:UpdateFunctionCode"
)

// GCP privilege escalation techniques.
const (
	TechniqueGCPSetIAMPolicy        = "resourcemanager.projects.setIamPolicy"
	TechniqueGCPActAsCreateInstance = "iam.serviceAccounts.actAs+compute.instances.create"
	TechniqueGCPGetAccessToken      = "iam.serviceAccounts.getAccessToken"
	TechniqueGCPImplicitDelegation  = "iam.serviceAccounts.implicitDelegation"
	TechniqueGCPCreateSAKey         = "iam.serviceAccountKeys.create"
	TechniqueGCPActAsCloudFunction  = "iam.serviceAccounts.actAs+cloudfunctions.functions.create"
	TechniqueGCPActAsCloudRun       = "iam.serviceAccounts.actAs+run.services.create"
	TechniqueGCPSetMetadata         = "compute.instances.setMetadata"
	TechniqueGCPSetCommonMetadata   = "compute.projects.setCommonInstanceMetadata"
	TechniqueGCPUpdateRole          = "iam.roles.update"
	TechniqueGCPSetOrgPolicy        = "orgpolicy.policy.set"
	TechniqueGCPDeploymentManager   = "deploymentmanager.deployments.create"
	TechniqueGCPBucketSetIAMPolicy  = "storage.buckets.setIamPolicy"
	TechniqueGCPSignBlob            = "iam.serviceAccounts.signBlob"
	TechniqueGCPSetServiceAccount   = "compute.instances.setServiceAccount+iam.serviceAccounts.actAs"
	TechniqueGCPUpdateCloudFunction = "iam.serviceAccounts.actAs+cloudfunctions.functions.update"
	TechniqueGCPGKETakeover         = "container.clusters.update+container.clusters.getCredentials"
	TechniqueGCPHMACKeyCreate       = "storage.hmacKeys.create"
)

// Azure / Entra ID privilege escalation techniques.
const (
	TechniqueAzureRoleAssignmentWrite    = "Microsoft.Authorization/roleAssignments/write"
	TechniqueAzureRoleDefinitionWrite    = "Microsoft.Authorization/roleDefinitions/write"
	TechniqueAzureVMRunCommand           = "Microsoft.Compute/virtualMachines/runCommand/action"
	TechniqueAzureVMExtensionWrite       = "Microsoft.Compute/virtualMachines/extensions/write"
	TechniqueAzureKeyVaultAccessPolicy   = "Microsoft.KeyVault/vaults/accessPolicies/write"
	TechniqueAzureUserAssignedIdentity   = "Microsoft.ManagedIdentity/userAssignedIdentities/assign/action+Microsoft.Compute/virtualMachines/write"
	TechniqueAzureARMDeployment          = "Microsoft.Resources/deployments/write"
	TechniqueAzureAppReadWriteAll        = "Application.ReadWrite.All"
	TechniqueAzureAppRoleAssignment      = "AppRoleAssignment.ReadWrite.All"
	TechniqueAzureDirectoryRoleWrite     = "RoleManagement.ReadWrite.Directory"
	TechniqueAzureGroupMemberWrite       = "GroupMember.ReadWrite.All"
	TechniqueAzureServicePrincipalSecret = "Application.ReadWrite.All+ServicePrincipalEndpoint.ReadWrite.All"
	TechniqueAzureOAuthGrant             = "DelegatedPermissionGrant.ReadWrite.All"
	TechniqueAzureUserWriteRoleAssign    = "User.ReadWrite.All+RoleManagement.ReadWrite.Directory"
	TechniqueAzureOwnerSubscription      = "Owner@subscription"
	TechniqueAzureAKSAdminCreds          = "Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action"
	TechniqueAzureStorageListKeys        = "Microsoft.Storage/storageAccounts/listKeys/action"
	TechniqueAzureSQLAdminWrite          = "Microsoft.Sql/servers/administrators/write"
	TechniqueAzureLockDelete             = "Microsoft.Authorization/locks/delete"
	TechniqueAzureAppServicePublish      = "Microsoft.Web/sites/publishxml/action"
)

// Privesc severity levels.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
)

// Policy types.
const (
	PolicyIdentity = "identity"
	PolicyResource = "resource"
	PolicyBoundary = "boundary"
	PolicySCP      = "scp"
	// PolicyTrust carries an IAM role's trust policy (AssumeRolePolicyDocument) —
	// who may assume THIS role, not what THIS role may do. Its Allow statements
	// describe the assuming principal's grant, never the role's own effective
	// permissions, so EvaluateEffectivePermissions excludes it from
	// identityAllows: every role has a mandatory trust statement granting
	// *someone* sts:AssumeRole, and folding it in would make that read as a
	// self-granted permission on every role.
	PolicyTrust = "trust"
	// PolicyAzureNotActions carries an Azure role's NotActions (a comma-separated
	// action-pattern list) so buildAzurePermissions can emit them as Deny-effect
	// permissions. Azure RBAC is "Actions minus NotActions"; a permission is only
	// effective if some Action matches AND no NotAction matches — set subtraction
	// over wildcards (the AWS model) cannot express this, so Azure is evaluated
	// per-required-action with a deny-aware matcher instead.
	//
	// Fallback form: it flattens every role assignment of a principal into one
	// pair, which lets one role's NotActions mask another role's grant.
	// PolicyAzureRoleGrants is preferred; this is read only when a principal has
	// no parseable role_grants.
	PolicyAzureNotActions = "azure_not_actions"
	// PolicyAzureRoleGrants carries a principal's role assignments individually, as
	// a JSON array of AzureRoleGrant (asset Metadata["role_grants"]). Each becomes
	// its own EffectivePermission.Grant so Azure's per-assignment evaluation is
	// modelled faithfully.
	PolicyAzureRoleGrants = "azure_role_grants"
)

// Effect values on an EffectivePermission.
const (
	EffectAllow = "Allow"
	EffectDeny  = "Deny"
)

// PrivescRule defines one privilege escalation detection rule: the set of IAM
// actions that, if all present, constitute an exploitable path.
type PrivescRule struct {
	ID              string
	Technique       string
	Description     string
	Severity        string
	RequiredActions []string // ALL must be present
}

// PrivescTitle is the title a privilege-escalation finding carries.
func PrivescTitle(technique string) string { return "Privilege escalation: " + technique }

// PrivescRemediation is the fix a privilege-escalation finding carries.
func PrivescRemediation(technique string) string {
	return "Remove or scope the permissions enabling " + technique + "; apply least privilege and a permissions boundary."
}

// PrivescResult captures a detected privilege escalation path for a principal.
type PrivescResult struct {
	Rule            PrivescRule
	SourcePrincipal string
	TargetPrincipal string // empty = self-escalation, AnyPrincipal = unbounded
	// TargetPrincipals are the concrete identities this path escalates into,
	// resolved from the resource scopes of the rule's principal-targeting actions
	// (see resolveTargetPrincipals). These are real asset IDs, so they are what
	// the can_escalate_to graph edge is built from; TargetPrincipal's AnyPrincipal
	// sentinel is not a node and is only set when no concrete target could be
	// resolved. AWS-only today — GCP/Azure effective permissions carry no
	// resource scope to resolve a target from.
	TargetPrincipals []string
	Steps            []string // human-readable attack chain
	// Resources lists the distinct resource scopes the rule's required actions
	// were actually granted on. Detection is action-only (a permission scoped to
	// a single benign resource still fires), so this lets the reasoner/operator
	// weigh scope — e.g. iam:PassRole on one benign role vs "*". Resource-aware
	// *detection* (suppressing benign scopes without risking false negatives on a
	// scoped-but-admin target) is deferred to a dedicated design decision.
	Resources []string
	// GrantedBy names the policy statements that grant the rule's required
	// actions (grantingSources): one shared managed policy attached to many
	// roles is one grant to fix, not one per role.
	GrantedBy []string
	// ConditionGated names the required actions only a Condition-gated Allow
	// grants, with the gating keys (conditionGate). Non-empty: the path is not
	// proven, whatever the technique.
	ConditionGated []string
}

// Principal represents an IAM identity (user, role, or service account).
type Principal struct {
	ID        string
	Type      string
	Name      string
	ARN       string
	Provider  string
	AccountID string
	CreatedAt time.Time
	Policies  []Policy
	// Tags are the principal's own tags, which aws:PrincipalTag conditions
	// read. A collector writes a principal's tags as one set, so any tag
	// present means the set was read; none means unknown, never "untagged".
	Tags map[string]string
}

// Policy is an IAM policy document attached to a principal.
type Policy struct {
	ID        string
	Name      string
	Type      string // identity, resource, boundary, scp
	Document  string // raw JSON
	IsManaged bool
	// Incomplete records an observed unreadable policy or restriction. An
	// empty Document with this flag is missing evidence, not an empty policy.
	Incomplete bool
	// SCPLevel is a positively identified organization attachment level. Its
	// policies are unioned within the level, then intersected with other levels.
	SCPLevel *SCPLevel
}

// SCPPolicyDocument is an observed policy attached at one organization level.
type SCPPolicyDocument struct {
	Name       string `json:"name"`
	Document   string `json:"document"`
	Incomplete bool   `json:"incomplete,omitempty"`
}

// SCPLevel preserves even a completely read level with zero attached policies.
type SCPLevel struct {
	TargetID string              `json:"target_id"`
	ParentID string              `json:"parent_id,omitempty"`
	Policies []SCPPolicyDocument `json:"policies"`
	Complete bool                `json:"complete"`
}

// AWSOrganizationEvidence carries provider observations establishing whether
// SCPs apply and the attachment chain that was actually read.
type AWSOrganizationEvidence struct {
	ObservedAt          time.Time  `json:"observed_at"`
	AccountID           string     `json:"account_id"`
	ManagementAccountID string     `json:"management_account_id,omitempty"`
	RootID              string     `json:"root_id,omitempty"`
	RootSCPStatus       string     `json:"root_scp_status,omitempty"`
	Applicability       string     `json:"applicability"`    // member | exempt | unknown
	Reason              string     `json:"reason,omitempty"` // management | standalone | disabled
	Complete            bool       `json:"complete"`
	Levels              []SCPLevel `json:"levels,omitempty"`
}

// PermissionStatement is one statement in a parsed IAM policy document.
type PermissionStatement struct {
	Effect       string
	Actions      []string
	NotActions   []string
	Resources    []string
	NotResources []string
	Conditions   map[string]map[string][]string
}
