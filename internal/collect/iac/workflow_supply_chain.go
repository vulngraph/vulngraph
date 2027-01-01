package iac

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// WorkflowSupplyChain contains declarations, never credential values or proof
// that a job ran. References are local to this workflow, not credential IDs.
type WorkflowSupplyChain struct {
	Path     string   `json:"path"`
	Triggers []string `json:"triggers"`
	// PublicInputTriggers are the declared triggers that run with secrets and a
	// write-capable token for someone without write access.
	PublicInputTriggers []string        `json:"public_input_triggers,omitempty"`
	Tokens              []WorkflowToken `json:"tokens"`
	Calls               []WorkflowCall  `json:"calls"`
	Cloud               []WorkflowCloud `json:"cloud"`
	CredentialRefs      []string        `json:"credential_refs"`
	// Lint is computed beside the declarations above and is left out of the
	// workflow ID digest (see Declarations). Nil means the workflow was
	// parsed before lint existed, which is unknown, never clean.
	Lint *WorkflowLint `json:"lint,omitempty"`
}

type WorkflowToken struct {
	CredentialProvided bool              `json:"credential_provided"`
	Job                string            `json:"job"`
	Step               int               `json:"step"`
	AppID              string            `json:"app_id,omitempty"`
	ClientID           string            `json:"client_id,omitempty"`
	Owner              string            `json:"owner,omitempty"`
	Repositories       []string          `json:"repositories,omitempty"`
	Scope              string            `json:"scope"` // current, selected, installation, unknown
	Permissions        map[string]string `json:"permissions,omitempty"`
	PermissionScope    string            `json:"permission_scope"` // installation, selected, unknown
	CredentialRefs     []string          `json:"credential_refs,omitempty"`
	// Condition is the condition of the step that declares the credential.
	Condition          string             `json:"condition"` // unconditional, conditional, same_repository, disabled
	PublicInput        bool               `json:"public_input"`
	UntrustedExecution bool               `json:"untrusted_execution"`
	Untrusted          *WorkflowUntrusted `json:"untrusted,omitempty"`
	// Federated is true when the step exchanges the run's OIDC token for an
	// installation token: a client ID, no private key, and a job granted
	// id-token: write. Left out of the workflow ID digest.
	Federated bool `json:"federated,omitempty"`
}

type WorkflowCall struct {
	Job       string `json:"job"`
	Target    string `json:"target"`
	Secrets   string `json:"secrets"` // inherit, explicit, none
	Condition string `json:"condition"`
}

type WorkflowCloud struct {
	Step               int    `json:"step,omitempty"`
	Job                string `json:"job"`
	Provider           string `json:"provider"`
	Target             string `json:"target,omitempty"`
	Tenant             string `json:"tenant,omitempty"`
	Resolved           bool   `json:"resolved"`
	CredentialProvided bool   `json:"credential_provided,omitempty"`
	UnresolvedTarget   bool   `json:"unresolved_target,omitempty"`
	Condition          string `json:"condition"`
	PublicInput        bool   `json:"public_input"`
	UntrustedExecution bool   `json:"untrusted_execution"`
	// OIDC is whether the job's effective permissions grant id-token: write.
	OIDC string `json:"oidc"` // requested, not_granted, unknown
	// Federated is true when the step assumes its identity through GitHub OIDC,
	// which only a job granted id-token: write can do.
	Federated bool               `json:"federated,omitempty"`
	Untrusted *WorkflowUntrusted `json:"untrusted,omitempty"`
}

type supplyStep struct {
	Uses string         `yaml:"uses"`
	If   string         `yaml:"if"`
	Run  string         `yaml:"run"`
	With map[string]any `yaml:"with"`
	Env  map[string]any `yaml:"env"`
}

type supplyJob struct {
	Environment any          `yaml:"environment"`
	If          string       `yaml:"if"`
	Uses        string       `yaml:"uses"`
	Secrets     any          `yaml:"secrets"`
	Permissions any          `yaml:"permissions"`
	RunsOn      any          `yaml:"runs-on"`
	Steps       []supplyStep `yaml:"steps"`
}

var credentialRefRE = regexp.MustCompile(`(?i)\bsecrets(?:\.([a-z_][a-z0-9_]*)|\[['"]([a-z_][a-z0-9_]*)['"]\])`)
var cloudReferenceRE = regexp.MustCompile(`(?i)\$\{\{\s*(?:secrets|vars)(?:\.|\[)`)
var numericAppRE = regexp.MustCompile(`^[0-9]+$`)
var clientAppRE = regexp.MustCompile(`^Iv[A-Za-z0-9.]+$`)
var repoNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var azureIDRE = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ParseWorkflowSupplyChain deliberately has no general expression evaluator.
// Unknown expressions, environment protection and conditional execution stay
// explicit; the one condition it reads is the same-repository guard. It
// recognizes exact action names, not prefix lookalikes.
func ParseWorkflowSupplyChain(path string, content []byte, repository string) (WorkflowSupplyChain, error) {
	var doc struct {
		On          yaml.Node            `yaml:"on"`
		Permissions any                  `yaml:"permissions"`
		Jobs        map[string]supplyJob `yaml:"jobs"`
	}
	out := WorkflowSupplyChain{Path: path}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return out, fmt.Errorf("workflow parse: %w", err)
	}
	if doc.Jobs == nil {
		return out, fmt.Errorf("workflow parse: missing jobs")
	}
	out.Triggers = workflowTriggers(doc.On)
	out.CredentialRefs = credentialRefs(string(content))
	owner, _, _ := strings.Cut(repository, "/")
	out.PublicInputTriggers = publicInputTriggers(out.Triggers)
	publicInput := len(out.PublicInputTriggers) > 0
	forkFlag := forkFlagGuards(out.PublicInputTriggers)
	jobs := make([]string, 0, len(doc.Jobs))
	for id := range doc.Jobs {
		jobs = append(jobs, id)
	}
	sort.Strings(jobs)
	for _, id := range jobs {
		job := doc.Jobs[id]
		if job.Uses != "" {
			secretMode := "none"
			if job.Secrets != nil {
				secretMode = "explicit"
			}
			if job.Secrets == "inherit" {
				secretMode = "inherit"
			}
			target := job.Uses
			if strings.Contains(target, "${{") {
				target = "unresolved"
			}
			out.Calls = append(out.Calls, WorkflowCall{Job: id, Target: target, Secrets: secretMode, Condition: executionCondition(job.If)})
		}
		untrusted := untrustedJob(job, forkFlag)
		for i, step := range job.Steps {
			action, _, pinned := strings.Cut(strings.ToLower(step.Uses), "@")
			if !pinned {
				continue
			}
			condition := stepCondition(forkFlag, job.If, step.If)
			if job.Environment != nil && condition == "unconditional" {
				condition = "conditional"
			}
			switch action {
			case "actions/create-github-app-token", "tibdex/github-app-token", "peter-murray/workflow-application-token-action", "getsentry/action-github-app-token":
				t := WorkflowToken{Job: id, Step: i, Scope: "current", Owner: owner, PermissionScope: "installation", Condition: condition, PublicInput: publicInput, UntrustedExecution: untrusted != nil, Untrusted: untrusted, Permissions: map[string]string{}}
				if action != "actions/create-github-app-token" {
					t.Scope = "installation"
				}
				if action == "getsentry/action-github-app-token" {
					t.Owner = ""
				}
				var app, client string
				switch action {
				case "actions/create-github-app-token":
					app, client = scalarArg(step.With, "app-id"), scalarArg(step.With, "client-id")
				case "peter-murray/workflow-application-token-action":
					app = scalarArg(step.With, "application_id")
				default:
					app = scalarArg(step.With, "app_id")
				}
				if numericAppRE.MatchString(app) {
					t.AppID = app
				}
				if action == "actions/create-github-app-token" && client == "" && clientAppRE.MatchString(app) {
					client = app
				}
				if clientAppRE.MatchString(client) {
					t.ClientID = client
				}
				var requestedOwner string
				switch action {
				case "actions/create-github-app-token":
					requestedOwner = scalarArg(step.With, "owner")
				case "peter-murray/workflow-application-token-action":
					requestedOwner = scalarArg(step.With, "organization")
				case "getsentry/action-github-app-token":
					requestedOwner = scalarArg(step.With, "scope")
				}
				if requestedOwner == "${{ github.repository_owner }}" {
					requestedOwner = owner
				}
				if requestedOwner != "" {
					t.Owner = requestedOwner
					t.Scope = "installation"
				}
				if t.Owner != "" && !repoNameRE.MatchString(t.Owner) {
					t.Owner = ""
					t.Scope = "unknown"
				}
				repositories := ""
				if action == "actions/create-github-app-token" || action == "tibdex/github-app-token" {
					repositories = scalarArg(step.With, "repositories")
				}
				if repositories != "" {
					t.Scope = "selected"
					names := []string{}
					if action == "tibdex/github-app-token" && strings.HasPrefix(strings.TrimSpace(repositories), "[") {
						if json.Unmarshal([]byte(repositories), &names) != nil {
							t.Scope = "unknown"
						}
					} else {
						names = strings.FieldsFunc(repositories, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' })
					}
					for _, name := range names {
						name = strings.TrimSpace(name)
						if action == "tibdex/github-app-token" && strings.Contains(name, "/") {
							org, repo, _ := strings.Cut(name, "/")
							if !strings.EqualFold(org, t.Owner) {
								t.Scope = "unknown"
								break
							}
							name = repo
						}
						if !repoNameRE.MatchString(name) {
							t.Scope = "unknown"
							break
						}
						t.Repositories = append(t.Repositories, name)
					}
					if t.Owner == "" || len(t.Repositories) == 0 || t.Scope == "unknown" {
						t.Scope = "unknown"
						t.Repositories = nil
					}
				}
				if scalarArg(step.With, "enterprise") != "" || scalarArg(step.With, "github-api-url") != "" {
					t.Scope = "unknown"
				}
				if action == "tibdex/github-app-token" {
					mode, payload := scalarArg(step.With, "installation_retrieval_mode"), scalarArg(step.With, "installation_retrieval_payload")
					if (mode != "" && mode != "repository") || (payload != "" && payload != "${{ github.repository }}") {
						t.Scope = "unknown"
					}
				}
				for key, value := range step.With {
					if action != "actions/create-github-app-token" || !strings.HasPrefix(key, "permission-") {
						continue
					}
					if t.PermissionScope != "unknown" {
						t.PermissionScope = "selected"
					}
					level, ok := value.(string)
					if !ok || (level != "read" && level != "write" && level != "admin" && level != "none") {
						t.PermissionScope = "unknown"
						continue
					}
					t.Permissions[strings.ReplaceAll(strings.TrimPrefix(key, "permission-"), "-", "_")] = level
				}
				if action == "tibdex/github-app-token" || action == "peter-murray/workflow-application-token-action" {
					parseThirdPartyPermissions(&t, action, scalarArg(step.With, "permissions"))
				}
				var key string
				switch action {
				case "actions/create-github-app-token":
					key = scalarArg(step.With, "private-key")
				case "peter-murray/workflow-application-token-action":
					key = scalarArg(step.With, "application_private_key")
					if key == "" {
						key = scalarArg(step.With, "private_key")
					}
				default:
					key = scalarArg(step.With, "private_key")
				}
				t.CredentialRefs = credentialRefs(key)
				t.CredentialProvided = key != ""
				permissions := doc.Permissions
				if job.Permissions != nil {
					permissions = job.Permissions
				}
				t.Federated = action == "actions/create-github-app-token" && client != "" && !t.CredentialProvided && idTokenGrant(permissions) == "requested"
				out.Tokens = append(out.Tokens, t)
			case "aws-actions/configure-aws-credentials", "google-github-actions/auth", "azure/login":
				d := WorkflowCloud{Job: id, Step: i, Condition: condition, PublicInput: publicInput, UntrustedExecution: untrusted != nil, Untrusted: untrusted}
				switch action {
				case "aws-actions/configure-aws-credentials":
					d.Provider = "aws"
					d.CredentialProvided = scalarArg(step.With, "role-to-assume") != "" || scalarArg(step.With, "aws-access-key-id") != ""
					d.UnresolvedTarget = cloudReferenceRE.MatchString(scalarArg(step.With, "role-to-assume"))
					d.Target = resolvedOrEmpty(scalarArg(step.With, "role-to-assume"))
					d.Resolved = strings.HasPrefix(d.Target, "arn:") && strings.Contains(d.Target, ":role/")
					d.Federated = scalarArg(step.With, "role-to-assume") != "" && scalarArg(step.With, "aws-access-key-id") == "" && scalarArg(step.With, "aws-secret-access-key") == ""
				case "google-github-actions/auth":
					d.Provider = "gcp"
					d.CredentialProvided = scalarArg(step.With, "service_account") != "" || scalarArg(step.With, "workload_identity_provider") != "" || scalarArg(step.With, "credentials_json") != ""
					d.UnresolvedTarget = cloudReferenceRE.MatchString(scalarArg(step.With, "service_account")) || cloudReferenceRE.MatchString(scalarArg(step.With, "workload_identity_provider"))
					d.Target = resolvedOrEmpty(scalarArg(step.With, "service_account"))
					d.Resolved = strings.Contains(d.Target, "@") && strings.HasSuffix(d.Target, ".gserviceaccount.com")
					d.Federated = scalarArg(step.With, "workload_identity_provider") != "" && scalarArg(step.With, "credentials_json") == ""
				case "azure/login":
					d.Provider = "azure"
					d.CredentialProvided = scalarArg(step.With, "client-id") != "" || scalarArg(step.With, "creds") != ""
					d.UnresolvedTarget = cloudReferenceRE.MatchString(scalarArg(step.With, "client-id")) || cloudReferenceRE.MatchString(scalarArg(step.With, "tenant-id"))
					d.Target = resolvedOrEmpty(scalarArg(step.With, "client-id"))
					d.Tenant = resolvedOrEmpty(scalarArg(step.With, "tenant-id"))
					d.Resolved = azureIDRE.MatchString(d.Target) && azureIDRE.MatchString(d.Tenant)
					d.Federated = scalarArg(step.With, "client-id") != "" && scalarArg(step.With, "tenant-id") != "" && scalarArg(step.With, "creds") == ""
				}
				if !d.Resolved {
					d.Target = ""
					d.Tenant = ""
				}
				permissions := doc.Permissions
				if job.Permissions != nil {
					permissions = job.Permissions
				}
				d.OIDC = idTokenGrant(permissions)
				out.Cloud = append(out.Cloud, d)
			}
		}
	}
	out.Lint = lintWorkflow(doc.Permissions, doc.Jobs, jobs, out.Triggers, forkFlag, owner)
	return out, nil
}

func parseThirdPartyPermissions(t *WorkflowToken, action, input string) {
	if input == "" {
		return
	}
	permissions := map[string]string{}
	if action == "tibdex/github-app-token" {
		if json.Unmarshal([]byte(input), &permissions) != nil {
			t.PermissionScope = "unknown"
			return
		}
	} else {
		for _, entry := range strings.FieldsFunc(input, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			name, level, ok := strings.Cut(entry, ":")
			if !ok {
				t.PermissionScope = "unknown"
				return
			}
			permissions[strings.TrimSpace(name)] = strings.TrimSpace(level)
		}
	}
	for name, level := range permissions {
		if name == "" || (level != "read" && level != "write" && level != "admin" && level != "none") {
			t.PermissionScope = "unknown"
			return
		}
		t.Permissions[strings.ReplaceAll(name, "-", "_")] = level
	}
	if len(permissions) > 0 {
		t.PermissionScope = "selected"
	}
}

// idTokenGrant reads a job's effective permissions. The id-token permission is
// never part of the default token permissions, so an absent block grants none.
func idTokenGrant(permissions any) string {
	switch p := permissions.(type) {
	case nil:
		return "not_granted"
	case string:
		switch p {
		case "write-all":
			return "requested"
		case "read-all":
			return "not_granted"
		}
	case map[string]any:
		switch p["id-token"] {
		case "write":
			return "requested"
		case nil, "read", "none":
			return "not_granted"
		}
	}
	return "unknown"
}

func scalarArg(values map[string]any, key string) string {
	switch v := values[key].(type) {
	case string:
		return strings.TrimSpace(v)
	case int:
		return strconv.Itoa(v)
	case uint64:
		return strconv.FormatUint(v, 10)
	}
	return ""
}

func executionCondition(conditions ...string) string {
	result := "unconditional"
	for _, condition := range conditions {
		condition = strings.TrimSpace(condition)
		if condition == "false" || condition == "${{ false }}" {
			return "disabled"
		}
		if condition != "" && condition != "true" && condition != "${{ true }}" {
			result = "conditional"
		}
	}
	return result
}

func credentialRefs(content string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range credentialRefRE.FindAllStringSubmatch(content, -1) {
		name := m[1] + m[2]
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

func workflowTriggers(n yaml.Node) []string {
	var out []string
	switch n.Kind {
	case yaml.ScalarNode:
		out = append(out, n.Value)
	case yaml.SequenceNode:
		for _, v := range n.Content {
			out = append(out, v.Value)
		}
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			out = append(out, n.Content[i].Value)
		}
	}
	sort.Strings(out)
	return out
}
