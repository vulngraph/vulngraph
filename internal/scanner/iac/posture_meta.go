package iac

import (
	"strconv"
)

// Presence is the state of one attribute in a body.
type Presence int

const (
	// Unset: the attribute is not written, so the provider default applies.
	Unset Presence = iota
	// Unresolved: the attribute is written but its value is not known before apply.
	Unresolved
	// Known: the attribute's value is known.
	Known
)

// Get returns attr's value and presence.
func (b Body) Get(attr string) (Value, Presence) {
	if v, ok := b.Attrs[attr]; ok {
		return v, Known
	}
	if b.Unknown[attr] {
		return Value{}, Unresolved
	}
	return Value{}, Unset
}

// Bool returns attr as a bool, falling back to def when it is unset. ok is
// false when the value is unresolved or not a bool.
func (b Body) Bool(attr string, def bool) (v, ok bool) {
	val, p := b.Get(attr)
	switch p {
	case Unset:
		return def, true
	case Known:
		if val.Kind == "bool" {
			return val.Bool, true
		}
		// Terraform converts only these two strings to a bool ("1", "T" and
		// "True" are errors, not values).
		if val.Kind == "string" && (val.Str == "true" || val.Str == "false") {
			return val.Str == "true", true
		}
	}
	return false, false
}

// BoolNoDefault is Bool for an attribute whose default this package does not
// claim to know: unset is not ok either.
func (b Body) BoolNoDefault(attr string) (v, ok bool) {
	if _, p := b.Get(attr); p == Unset {
		return false, false
	}
	return b.Bool(attr, false)
}

// Str returns attr as a string, falling back to def when it is unset; hasDef
// false makes an unset attribute not ok.
func (b Body) Str(attr, def string, hasDef bool) (string, bool) {
	val, p := b.Get(attr)
	switch p {
	case Unset:
		return def, hasDef
	case Known:
		switch val.Kind {
		case "string":
			return val.Str, true
		case "number":
			return strconv.FormatInt(val.Num, 10), true
		case "bool":
			return strconv.FormatBool(val.Bool), true
		}
	}
	return "", false
}

// Num returns attr as an integer, falling back to def when it is unset;
// hasDef false makes an unset attribute not ok.
func (b Body) Num(attr string, def int64, hasDef bool) (int64, bool) {
	val, p := b.Get(attr)
	switch p {
	case Unset:
		return def, hasDef
	case Known:
		switch val.Kind {
		case "number":
			return val.Num, true
		case "string":
			if n, err := strconv.ParseInt(val.Str, 10, 64); err == nil {
				return n, true
			}
		}
	}
	return 0, false
}

// BlocksOf returns the nested blocks of typ. ok is false when a dynamic block
// generates blocks of typ, whose content is unknown.
func (b Body) BlocksOf(typ string) ([]Block, bool) {
	if b.Dynamic[typ] {
		return nil, false
	}
	var out []Block
	for _, blk := range b.Blocks {
		if blk.Type == typ {
			out = append(out, blk)
		}
	}
	return out, true
}

// meta accumulates a declared asset's metadata. A setter given ok=false
// writes nothing: the key stays absent, which the checks read as unknown.
type meta map[string]string

func (m meta) str(key, v string, ok bool) {
	if ok {
		m[key] = v
	}
}

func (m meta) boolean(key string, v, ok bool) {
	if ok {
		m[key] = strconv.FormatBool(v)
	}
}

func (m meta) num(key string, v int64, ok bool) {
	if ok {
		m[key] = strconv.FormatInt(v, 10)
	}
}

// name returns the resource's known value of attr, for the declared asset's
// Name.
func name(r Resource, attr string) string {
	if v, ok := r.Attrs[attr]; ok && v.Kind == "string" {
		return v.Str
	}
	return ""
}

// knownTags returns the resource's tags when they are wholly known.
func knownTags(r Resource) map[string]string {
	v, ok := r.Attrs["tags"]
	if !ok || v.Kind != "map" {
		return nil
	}
	out := make(map[string]string, len(v.Map))
	for k, tv := range v.Map {
		if tv.Kind != "string" {
			return nil
		}
		out[k] = tv.Str
	}
	return out
}
