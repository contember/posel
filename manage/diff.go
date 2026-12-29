package manage

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/contember/posel/core"
)

// Diff describes what an apply would change, one resource after another, and marks what a reviewer must not miss.
func Diff(old, next *core.Spec) []string {
	before, after := resources(old), resources(next)
	var out []string
	for _, name := range union(before, after) {
		a, wasThere := before[name]
		b, isThere := after[name]
		kind, id, _ := strings.Cut(name, " ")
		switch {
		case !wasThere:
			out = append(out, mark("+ "+name, map[string]string{"grant": widens, "principal": "new caller", "upstream": "new target", "trust": "new trust"}[kind]))
			for _, k := range core.SortedKeys(b) {
				out = append(out, fmt.Sprintf("    %s: %s", k, b[k]))
			}
		case !isThere:
			out = append(out, "- "+name)
		default:
			note := func(key string) string { return effect(kind, key) }
			if kind == "grant" {
				note = func(key string) string { return grantEffect(old.Grants[id], next.Grants[id], key) }
			}
			if lines := changed(a, b, note); lines != nil {
				out = append(append(out, "~ "+name), lines...)
			}
		}
	}
	return out
}

func union[V any](a, b map[string]V) []string {
	keys := core.SortedKeys(a)
	for k := range b {
		if _, ok := a[k]; !ok {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	return keys
}

func changed(a, b map[string]string, note func(key string) string) (lines []string) {
	for _, k := range union(a, b) {
		from, had := a[k]
		to, has := b[k]
		if from == to && had == has {
			continue
		}
		if !had {
			from = "(none)"
		}
		if !has {
			to = "(none)"
		}
		lines = append(lines, mark(fmt.Sprintf("    %s: %s → %s", k, from, to), note(k)))
	}
	return lines
}

func mark(line, note string) string {
	if note == "" {
		return line
	}
	return line + "   [" + note + "]"
}

const (
	widens  = "widens access"
	narrows = "narrows access"
	unsure  = "check: may widen access"
)

func effect(kind, key string) string {
	switch {
	case kind == "trust":
		return "trust changes"
	case kind == "principal":
		return "callers change"
	case key == "origin":
		return "target changes"
	case strings.HasPrefix(key, "auth"):
		return "credentials change"
	case strings.HasPrefix(key, "calls"):
		return "the limit of calls changes"
	case strings.HasPrefix(key, "refusals"):
		return "what gives an amount back to a daily limit changes"
	}
	return ""
}

// grantEffect judges a changed line of a grant by the whole rule it belongs to: a limit alone does not say what the
// rule allows. Whatever is not plainly narrower is not called so.
func grantEffect(a, b *core.Grant, key string) string {
	if key == "daily.max" && a.Daily != nil && b.Daily != nil {
		if b.Daily.Max > a.Daily.Max {
			return widens
		}
		return narrows
	}
	if strings.HasPrefix(key, "daily.") {
		if b.Daily == nil {
			return widens
		}
		if a.Daily == nil {
			return narrows
		}
		if key == "daily.total" {
			return "counts in another total from now on"
		}
		return "the total and the memory of sent operations may start anew"
	}
	if strings.HasPrefix(key, "auth") {
		return effect("upstream", key)
	}
	for _, part := range []struct {
		label    string
		from, to core.Rules
	}{{"query.", a.Query, b.Query}, {"fields.", a.Fields, b.Fields}, {"params.", a.Params, b.Params}} {
		rest, ok := strings.CutPrefix(key, part.label)
		if !ok {
			continue
		}
		// The longest name that fits: names may hold dots and brackets.
		name := ""
		for _, n := range union(part.from, part.to) {
			if len(n) > len(name) && strings.HasPrefix(rest, n) {
				name = n
			}
		}
		from, to := part.from[name], part.to[name]
		if part.label == "params." && (from == nil || to == nil) {
			return unsure // without a rule a parameter has a default one
		}
		if from == nil {
			return widens
		}
		if to == nil {
			return unsure
		}
		return ruleEffect(from, to, strings.TrimPrefix(rest, name))
	}
	return unsure
}

func ruleEffect(a, b *core.Rule, attribute string) string {
	switch {
	case strings.HasPrefix(attribute, ".in["):
		switch {
		case a.In == nil:
			return narrows
		case b.In == nil:
			return widens
		}
		have := func(r *core.Rule) bool {
			return slices.ContainsFunc(r.In, func(raw json.RawMessage) bool { return attribute == ".in["+string(raw)+"]" })
		}
		if have(b) {
			return widens
		}
		return narrows
	case attribute == ".max":
		return bound(a.Max, b.Max, +1)
	case attribute == ".min":
		return bound(lowest(a), lowest(b), -1)
	case attribute == ".maxLength":
		return bound(whole(a.MaxLength), whole(b.MaxLength), +1)
	case attribute == ".maxItems":
		return bound(whole(a.MaxItems), whole(b.MaxItems), +1)
	}
	return unsure
}

// lowest is the limit from below that holds: `max` alone does not allow a negative number.
func lowest(r *core.Rule) *json.Number {
	if r.Min == nil && r.Max != nil {
		return new(json.Number("0"))
	}
	return r.Min
}

func whole(limit *int) *json.Number {
	if limit == nil {
		return nil
	}
	return new(json.Number(strconv.Itoa(*limit)))
}

// bound compares two limits; outward is the direction in which a limit lets more through.
func bound(from, to *json.Number, outward int) string {
	switch {
	case to == nil:
		return widens
	case from == nil:
		return narrows
	}
	x, okX := new(big.Rat).SetString(from.String())
	y, okY := new(big.Rat).SetString(to.String())
	if !okX || !okY || x.Cmp(y) == 0 {
		return unsure
	}
	if y.Cmp(x) == outward {
		return widens
	}
	return narrows
}

// resources flattens every resource of a spec into `path: value`.
func resources(s *core.Spec) map[string]map[string]string {
	var tree map[string]map[string]any
	doc := struct {
		Trust      any `json:"trust"`
		Principals any `json:"principal"`
		Upstreams  any `json:"upstream"`
		Grants     any `json:"grant"`
	}{s.Trust, s.Principals, s.Upstreams, s.Grants}
	raw, err := json.Marshal(doc)
	if err == nil {
		// Two limits that differ in the last digit must not look the same.
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		err = dec.Decode(&tree)
	}
	if err != nil {
		panic(err) // the spec was itself decoded from JSON
	}
	out := map[string]map[string]string{}
	for kind, items := range tree {
		for name, value := range items {
			flat := map[string]string{}
			flattenTree("", value, flat)
			out[kind+" "+name] = flat
		}
	}
	return out
}

func flattenTree(path string, v any, out map[string]string) {
	switch v := v.(type) {
	case map[string]any:
		if len(v) == 0 {
			out[path] = "{}"
		}
		for k, child := range v {
			if path != "" {
				k = path + "." + k
			}
			flattenTree(k, child, out)
		}
	case []any:
		if path == "daily.once" || path == "daily.by" {
			// The order of both is a part of an operation's identity, that of `by` of the total too.
			raw, _ := json.Marshal(v)
			out[path] = string(raw)
			return
		}
		for i, child := range v {
			// A list of plain values is a set to the reader: name the member, not its position.
			if _, nested := child.(map[string]any); nested {
				flattenTree(fmt.Sprintf("%s[%d]", path, i), child, out)
				continue
			}
			raw, _ := json.Marshal(child)
			out[fmt.Sprintf("%s[%s]", path, raw)] = string(raw)
		}
	default:
		raw, _ := json.Marshal(v)
		out[path] = string(raw)
	}
}
