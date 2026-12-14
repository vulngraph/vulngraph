package iac

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
)

// ErrInvalidPlan reports a body that is not `terraform show -json` plan
// output.
var ErrInvalidPlan = errors.New("iac: not a Terraform JSON plan")

// planDoc is the part of `terraform show -json <planfile>` this package reads.
// Like the Terraform state reader (internal/collect/iac/tfstate.go) it is
// decoded narrowly: a planned resource's values are decoded only for a type a
// translator reads (planReadType), and an attribute the plan marks sensitive
// anywhere within it, or whose name says it is a credential, is dropped
// unread.
type planDoc struct {
	FormatVersion   string           `json:"format_version"`
	ResourceChanges []planChange     `json:"resource_changes"`
	Configuration   *planConfigModel `json:"configuration"`
}

type planChange struct {
	ModuleAddress string          `json:"module_address"`
	Mode          string          `json:"mode"`
	Type          string          `json:"type"`
	Name          string          `json:"name"`
	Index         json.RawMessage `json:"index"`
	Change        struct {
		Actions        []string        `json:"actions"`
		After          json.RawMessage `json:"after"`
		AfterUnknown   json.RawMessage `json:"after_unknown"`
		AfterSensitive json.RawMessage `json:"after_sensitive"`
	} `json:"change"`
}

type planConfigModel struct {
	RootModule planConfigModule `json:"root_module"`
}

type planConfigModule struct {
	Resources []struct {
		Address     string                     `json:"address"`
		Expressions map[string]json.RawMessage `json:"expressions"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module planConfigModule `json:"module"`
	} `json:"module_calls"`
}

// maxPlanModuleDepth bounds the configuration's module_calls recursion.
const maxPlanModuleDepth = 16

// ParsePlan reads `terraform show -json` plan output into the resource model
// the translators read. Every value is the planned one, fully resolved: what
// HCL evaluation leaves unknown (variables, module inputs, data sources) the
// plan has settled, and what it marks known only after apply is Unknown.
// Resources the plan deletes are left out; replaced and unchanged ones stay.
func ParsePlan(r io.Reader) ([]Resource, error) {
	var doc planDoc
	dec := json.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPlan, err)
	}
	if doc.FormatVersion == "" {
		return nil, fmt.Errorf("%w: no format_version", ErrInvalidPlan)
	}
	refs := map[string]map[string]string{}
	if doc.Configuration != nil {
		collectPlanRefs(doc.Configuration.RootModule, "", 0, refs)
	}
	var out []Resource
	for _, rc := range doc.ResourceChanges {
		if rc.Mode != "managed" || !planKeeps(rc.Change.Actions) {
			continue
		}
		if !planReadType(rc.Type) {
			continue
		}
		body, err := planBody(rc.Change.After, rc.Change.AfterUnknown, rc.Change.AfterSensitive, 0)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.%s: %v", ErrInvalidPlan, rc.Type, rc.Name, err)
		}
		module := planModuleDir(rc.ModuleAddress)
		addr := rc.Type + "." + rc.Name
		body.Refs = refs[rc.ModuleAddress+"|"+addr]
		if body.Refs == nil {
			body.Refs = map[string]string{}
		}
		out = append(out, Resource{
			Mode: "resource", Type: rc.Type, Name: rc.Name, Address: addr,
			Module: module, Instance: planIndex(rc.Index), File: "plan", Body: body,
		})
	}
	return out, nil
}

// planSplitTypes are the resource types a translator merges into another's
// declared asset (Index.Attached and the by-type lookups in translate_*.go):
// their values are read, not translated on their own.
var planSplitTypes = map[string]bool{
	"aws_alb_listener": true, "aws_alb_listener_rule": true, "aws_lb_listener": true, "aws_lb_listener_rule": true,
	"aws_ecr_lifecycle_policy": true, "aws_ecr_repository_policy": true, "aws_lambda_function_url": true,
	"aws_network_interface_attachment": true, "aws_rds_cluster_instance": true,
	"aws_s3_bucket_acl": true, "aws_s3_bucket_lifecycle_configuration": true, "aws_s3_bucket_logging": true,
	"aws_s3_bucket_public_access_block": true, "aws_s3_bucket_server_side_encryption_configuration": true,
	"aws_s3_bucket_versioning": true, "aws_s3_bucket_website_configuration": true,
	"aws_secretsmanager_secret_rotation": true, "aws_security_group_rule": true, "aws_sqs_queue_policy": true,
	"aws_vpc_security_group_egress_rule": true, "aws_vpc_security_group_ingress_rule": true,
	"azurerm_kubernetes_cluster_node_pool": true, "azurerm_monitor_diagnostic_setting": true,
	"azurerm_network_security_rule": true, "azurerm_storage_account_network_rules": true,
	"google_bigquery_dataset_access": true, "google_bigquery_dataset_iam_binding": true,
	"google_bigquery_dataset_iam_member": true, "google_bigquery_dataset_iam_policy": true,
	"google_container_node_pool": true,
}

// planReadType reports whether a planned resource's values are read: a
// translated type or one merged into it. Every other type (random_password,
// tls_private_key, aws_secretsmanager_secret_version, …) is never decoded.
func planReadType(t string) bool {
	_, translated := translators[t]
	return translated || planSplitTypes[t]
}

// planKeeps reports whether a change leaves the resource existing.
func planKeeps(actions []string) bool {
	return len(actions) > 0 && (len(actions) != 1 || actions[0] != "delete")
}

// planModuleDir names a module instance the way Resource.Module names a
// directory: "." for the root.
func planModuleDir(moduleAddress string) string {
	if moduleAddress == "" {
		return "."
	}
	return moduleAddress
}

func planIndex(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	return "[" + string(raw) + "]"
}

// collectPlanRefs records, per resource and attribute, the block a plain
// reference expression names — the configuration's references list leads
// with the most specific traversal ("aws_s3_bucket.b.id"), then the block.
func collectPlanRefs(m planConfigModule, prefix string, depth int, out map[string]map[string]string) {
	if depth > maxPlanModuleDepth {
		return
	}
	for _, r := range m.Resources {
		for attr, raw := range r.Expressions {
			var e struct {
				References []string `json:"references"`
			}
			if json.Unmarshal(raw, &e) != nil {
				continue
			}
			for _, ref := range e.References {
				parts := strings.Split(ref, ".")
				if len(parts) == 2 && !slices.Contains([]string{"var", "local", "module", "data", "count", "each", "path", "self"}, parts[0]) {
					key := prefix + "|" + r.Address
					if out[key] == nil {
						out[key] = map[string]string{}
					}
					out[key][attr] = ref
					break
				}
			}
		}
	}
	for name, call := range m.ModuleCalls {
		child := "module." + name
		if prefix != "" {
			child = prefix + "." + child
		}
		collectPlanRefs(call.Module, child, depth+1, out)
	}
}

// planSecretAttr matches attribute names that hold credentials. The plan
// marks a provider's sensitive attributes itself; this also drops the ones a
// provider forgot to mark.
var planSecretAttr = regexp.MustCompile(`(?i)(password|secret|token|private_key|key_material|credentials)`)

// maxPlanDepth bounds nested block decoding.
const maxPlanDepth = 8

// planBody converts one planned object. An attribute the plan marks unknown
// is Unknown; one it marks sensitive at any depth (a single sensitive
// environment variable, one item of a block list), or whose name says it is a
// credential, is Unknown too and its value is never decoded. A list of objects is a list
// of nested blocks.
func planBody(after, unknown, sensitive json.RawMessage, depth int) (Body, error) {
	out := Body{Attrs: map[string]Value{}, Unknown: map[string]bool{}}
	if depth > maxPlanDepth {
		return out, errors.New("nested too deeply")
	}
	var vals map[string]json.RawMessage
	if len(after) == 0 || string(after) == "null" {
		return out, nil
	}
	if err := json.Unmarshal(after, &vals); err != nil {
		return out, err
	}
	if planFlag(sensitive) {
		// The whole object is sensitive: every attribute is unknown, none read.
		for name := range vals {
			out.Unknown[name] = true
		}
		return out, nil
	}
	unk := planObject(unknown)
	sens := planObject(sensitive)
	for name := range unk {
		if planFlag(unk[name]) {
			out.Unknown[name] = true
		}
	}
	for name, raw := range vals {
		if out.Unknown[name] {
			continue
		}
		if planPartlyFlagged(sens[name]) || planSecretAttr.MatchString(name) {
			out.Unknown[name] = true
			continue
		}
		if string(raw) == "null" {
			continue
		}
		if blocks, ok, err := planBlocks(name, raw, unk[name], sens[name], depth); err != nil {
			return out, err
		} else if ok {
			out.Blocks = append(out.Blocks, blocks...)
			continue
		}
		if planPartlyFlagged(unk[name]) {
			out.Unknown[name] = true
			continue
		}
		v, err := planValue(raw, 0)
		if err != nil {
			return out, err
		}
		out.Attrs[name] = v
	}
	return out, nil
}

// planBlocks converts a list of objects into nested blocks.
func planBlocks(name string, raw, unknown, sensitive json.RawMessage, depth int) ([]Block, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) < 2 || trimmed[0] != '[' {
		return nil, false, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, false, err
	}
	if len(items) == 0 {
		return nil, false, nil
	}
	for _, it := range items {
		if t := bytes.TrimSpace(it); len(t) == 0 || t[0] != '{' {
			return nil, false, nil
		}
	}
	var unk, sens []json.RawMessage
	_ = json.Unmarshal(unknown, &unk)
	_ = json.Unmarshal(sensitive, &sens)
	at := func(list []json.RawMessage, i int) json.RawMessage {
		if i < len(list) {
			return list[i]
		}
		return nil
	}
	out := make([]Block, 0, len(items))
	for i, it := range items {
		b, err := planBody(it, at(unk, i), at(sens, i), depth+1)
		if err != nil {
			return nil, false, err
		}
		out = append(out, Block{Type: name, Body: b})
	}
	return out, true, nil
}

func planObject(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// planFlag reports whether a marker is the literal true.
func planFlag(raw json.RawMessage) bool {
	return string(bytes.TrimSpace(raw)) == "true"
}

// planPartlyFlagged reports whether a marker tree holds true anywhere.
func planPartlyFlagged(raw json.RawMessage) bool {
	return bytes.Contains(raw, []byte("true"))
}

// planValue converts a JSON value. Its nesting is bounded by maxPlanDepth.
func planValue(raw json.RawMessage, depth int) (Value, error) {
	if depth > maxPlanDepth {
		return Value{}, errors.New("nested too deeply")
	}
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return Value{}, errors.New("empty value")
	}
	switch t[0] {
	case '"':
		var s string
		err := json.Unmarshal(t, &s)
		return Value{Kind: "string", Str: s}, err
	case 't', 'f':
		var b bool
		err := json.Unmarshal(t, &b)
		return Value{Kind: "bool", Bool: b}, err
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(t, &items); err != nil {
			return Value{}, err
		}
		out := Value{Kind: "list"}
		for _, it := range items {
			v, err := planValue(it, depth+1)
			if err != nil {
				return Value{}, err
			}
			out.Items = append(out.Items, v)
			if v.Kind == "string" {
				out.List = append(out.List, v.Str)
			}
		}
		return out, nil
	case '{':
		var m map[string]json.RawMessage
		if err := json.Unmarshal(t, &m); err != nil {
			return Value{}, err
		}
		out := Value{Kind: "map", Map: map[string]Value{}}
		for k, it := range m {
			v, err := planValue(it, depth+1)
			if err != nil {
				return Value{}, err
			}
			out.Map[k] = v
		}
		return out, nil
	case 'n':
		return Value{}, nil
	default:
		var n json.Number
		if err := json.Unmarshal(t, &n); err != nil {
			return Value{}, err
		}
		i, err := n.Int64()
		if err != nil {
			f, ferr := n.Float64()
			if ferr != nil {
				return Value{}, ferr
			}
			i = int64(f)
		}
		return Value{Kind: "number", Num: i}, nil
	}
}
