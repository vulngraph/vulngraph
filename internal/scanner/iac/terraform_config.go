package iac

import (
	"path"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/convert"
	ctyjson "github.com/zclconf/go-cty/cty/json"
)

// The files of a module directory Terraform reads on its own, and how each is
// read here:
//   - *.tf: configuration, parsed and evaluated;
//   - override.tf and *_override.tf: merged into the configuration they
//     override (mergeOverrides);
//   - terraform.tfvars, terraform.tfvars.json, *.auto.tfvars and
//     *.auto.tfvars.json: variable values (autoVarValues);
//   - *.tf.json: configuration in JSON, which is not evaluated: such a file is
//     reported unread, so its module's scan is never complete.
//
// Other .tfvars files are chosen per run with -var-file, so their values are a
// guess about which environment is meant and are not read.

// IsTerraformFile reports whether name is a file Terraform reads from a module
// directory on its own.
func IsTerraformFile(name string) bool {
	return strings.HasSuffix(name, ".tf") || strings.HasSuffix(name, ".tf.json") || isAutoVarFile(name)
}

func isAutoVarFile(name string) bool {
	base := path.Base(name)
	return base == "terraform.tfvars" || base == "terraform.tfvars.json" ||
		strings.HasSuffix(base, ".auto.tfvars") || strings.HasSuffix(base, ".auto.tfvars.json")
}

func isJSONVarFile(name string) bool { return strings.HasSuffix(name, ".tfvars.json") }

func isJSONConfig(name string) bool { return strings.HasSuffix(name, ".tf.json") }

func isOverrideFile(name string) bool {
	base := path.Base(name)
	return base == "override.tf" || strings.HasSuffix(base, "_override.tf")
}

// varFileOrder sorts variable files the way Terraform loads them:
// terraform.tfvars, terraform.tfvars.json, then the *.auto.tfvars(.json) files
// by name, each overriding the last.
func varFileOrder(files []moduleFile) []moduleFile {
	rank := func(name string) int {
		switch path.Base(name) {
		case "terraform.tfvars":
			return 0
		case "terraform.tfvars.json":
			return 1
		}
		return 2
	}
	var out []moduleFile
	for _, mf := range files {
		if isAutoVarFile(mf.name) {
			out = append(out, mf)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if ri, rj := rank(out[i].name), rank(out[j].name); ri != rj {
			return ri < rj
		}
		return path.Base(out[i].name) < path.Base(out[j].name)
	})
	return out
}

// parseJSONVars reads a JSON variable file. A value past the value bounds,
// or holding a template sequence (holdsTemplate), is unknown; ok is false when the file is not a JSON object.
func parseJSONVars(content []byte) (map[string]cty.Value, bool) {
	ty, err := ctyjson.ImpliedType(content)
	if err != nil || !ty.IsObjectType() {
		return nil, false
	}
	v, err := ctyjson.Unmarshal(content, ty)
	if err != nil {
		return nil, false
	}
	out := map[string]cty.Value{}
	for name, val := range v.AsValueMap() {
		if valueSize(val) > maxValueBytes || elementCount(val) > maxElements || numberOutOfRange(val) || holdsTemplate(val) {
			val = cty.DynamicVal
		}
		out[name] = val
	}
	return out, true
}

// holdsTemplate reports whether a JSON value holds a string with a template
// sequence. Terraform evaluates those strings as templates, which a literal
// reading would not, so the value is unknown.
func holdsTemplate(v cty.Value) bool {
	found := false
	_ = cty.Walk(v, func(_ cty.Path, e cty.Value) (bool, error) {
		if e.IsKnown() && !e.IsNull() && e.Type() == cty.String {
			s := e.AsString()
			found = found || strings.Contains(s, "${") || strings.Contains(s, "%{")
		}
		return !found, nil
	})
	return found
}

// varDecl is one `variable` block.
type varDecl struct {
	def      hclsyntax.Expression // nil without a default
	ty       cty.Type
	defaults *typeexpr.Defaults
	typed    bool // false when a type constraint could not be read
	nullable bool
}

// constrain applies the declared type to a value the way Terraform does:
// optional() defaults first, then conversion to the type. A value that does
// not convert, an unreadable constraint, and null for a non-nullable variable
// are unknown — never the unconverted value.
func (d varDecl) constrain(v cty.Value) cty.Value {
	if !d.typed {
		return cty.DynamicVal
	}
	if !v.IsWhollyKnown() {
		return v
	}
	if v.IsNull() {
		if !d.nullable {
			return cty.DynamicVal
		}
		return cty.NullVal(d.ty)
	}
	if d.defaults != nil {
		v = d.defaults.Apply(v)
	}
	c, err := convert.Convert(v, d.ty)
	if err != nil {
		return cty.DynamicVal
	}
	return c
}

// readVarDecl reads a variable block's default, type and nullability.
func readVarDecl(body *hclsyntax.Body, empty *scope) varDecl {
	d := varDecl{ty: cty.DynamicPseudoType, typed: true, nullable: true}
	if attr, ok := body.Attributes["default"]; ok {
		d.def = attr.Expr
	}
	if attr, ok := body.Attributes["type"]; ok {
		ty, defaults, diags := typeexpr.TypeConstraintWithDefaults(attr.Expr)
		if diags.HasErrors() {
			d.typed = false
		} else {
			d.ty, d.defaults = ty, defaults
		}
	}
	if attr, ok := body.Attributes["nullable"]; ok {
		v, ok := empty.evalCty(attr.Expr)
		switch {
		case !ok || v.Type() != cty.Bool || v.IsNull():
			d.typed = false
		default:
			d.nullable = v.True()
		}
	}
	return d
}

// mergeOverrides merges each directory's override files into its other
// configuration files the way Terraform does, in name order: an override
// block's arguments replace the original's, and its nested blocks of a type
// replace every original nested block of that type (mergeBody). resource,
// data, variable and module blocks merge by labels — a module's arguments are
// its inputs, so an override of one changes what the called module sees — and
// a locals entry replaces the local of the same name. Other blocks in an
// override file are not read. The override files are dropped from the set
// afterwards.
func mergeOverrides(dirs map[string][]moduleFile) {
	for dir, files := range dirs {
		var base, overrides []moduleFile
		for _, mf := range files {
			if isOverrideFile(mf.name) {
				overrides = append(overrides, mf)
			} else {
				base = append(base, mf)
			}
		}
		if len(overrides) == 0 {
			continue
		}
		sort.Slice(overrides, func(i, j int) bool { return overrides[i].name < overrides[j].name })
		for _, ov := range overrides {
			for _, blk := range ov.body.Blocks {
				switch blk.Type {
				case "resource", "data", "variable", "module":
					if target := findBlock(base, blk.Type, blk.Labels); target != nil {
						target.Body = mergeBody(target.Body, blk.Body)
					}
				case "locals":
					for name, attr := range blk.Body.Attributes {
						overrideLocal(base, name, attr)
					}
				}
			}
		}
		dirs[dir] = base
	}
}

func findBlock(files []moduleFile, typ string, labels []string) *hclsyntax.Block {
	for _, mf := range files {
		if !strings.HasSuffix(mf.name, ".tf") {
			continue
		}
		for _, b := range mf.body.Blocks {
			if b.Type == typ && sameLabels(b.Labels, labels) {
				return b
			}
		}
	}
	return nil
}

func sameLabels(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// mergeBody merges an override body into the original. A nested block's type
// is what replaces: a `dynamic "X"` block counts as an X block, so an
// override's X blocks, static or dynamic, replace every original X block,
// static and dynamic alike, and leave other types alone.
func mergeBody(orig, ov *hclsyntax.Body) *hclsyntax.Body {
	merged := *orig
	merged.Attributes = make(hclsyntax.Attributes, len(orig.Attributes)+len(ov.Attributes))
	for k, v := range orig.Attributes {
		merged.Attributes[k] = v
	}
	for k, v := range ov.Attributes {
		merged.Attributes[k] = v
	}
	replaced := map[string]bool{}
	for _, b := range ov.Blocks {
		replaced[nestedBlockType(b)] = true
	}
	merged.Blocks = nil
	for _, b := range orig.Blocks {
		if !replaced[nestedBlockType(b)] {
			merged.Blocks = append(merged.Blocks, b)
		}
	}
	merged.Blocks = append(merged.Blocks, ov.Blocks...)
	return &merged
}

// nestedBlockType is the block type a nested block produces: its label for a
// dynamic block, its type otherwise.
func nestedBlockType(b *hclsyntax.Block) string {
	if b.Type == "dynamic" && len(b.Labels) == 1 {
		return b.Labels[0]
	}
	return b.Type
}

func overrideLocal(files []moduleFile, name string, attr *hclsyntax.Attribute) {
	for _, mf := range files {
		for _, b := range mf.body.Blocks {
			if b.Type != "locals" {
				continue
			}
			if _, ok := b.Body.Attributes[name]; ok {
				b.Body.Attributes[name] = attr
				return
			}
		}
	}
}
