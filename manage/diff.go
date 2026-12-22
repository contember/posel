package manage

import (
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/contember/posel/core"
)

// Diff describes what an apply would change, one resource after another, and marks what a reviewer must not miss.
func Diff(old, next *core.Spec) []string {
	before, after := resources(old), resources(next)
	names := core.SortedKeys(before)
	for _, n := range core.SortedKeys(after) {
		if _, ok := before[n]; !ok {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	var out []string
	for _, name := range names {
		a, wasThere := before[name]
		b, isThere := after[name]
		kind, _, _ := strings.Cut(name, " ")
		switch {
		case !wasThere:
			out = append(out, mark("+ "+name, map[string]string{"grant": "widens access", "principal": "new caller", "upstream": "new target", "trust": "new trust"}[kind]))
			for _, k := range core.SortedKeys(b) {
				out = append(out, fmt.Sprintf("    %s: %s", k, b[k]))
			}
		case !isThere:
			out = append(out, "- "+name)
		default:
			var lines []string
			keys := core.SortedKeys(a)
			for _, k := range core.SortedKeys(b) {
				if _, ok := a[k]; !ok {
					keys = append(keys, k)
				}
			}
			slices.Sort(keys)
			for _, k := range keys {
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
				lines = append(lines, mark(fmt.Sprintf("    %s: %s → %s", k, from, to), effect(kind, k, from, to, had, has)))
			}
			if lines != nil {
				out = append(append(out, "~ "+name), lines...)
			}
		}
	}
	return out
}

func mark(line, note string) string {
	if note == "" {
		return line
	}
	return line + "   [" + note + "]"
}

func effect(kind, key, from, to string, had, has bool) string {
	last := key[strings.LastIndexByte(key, '.')+1:]
	switch kind {
	case "trust":
		return "trust changes"
	case "principal":
		return "callers change"
	case "upstream":
		switch {
		case key == "origin" || strings.HasPrefix(key, "hosts"):
			return "target changes"
		case strings.HasPrefix(key, "auth") || strings.HasPrefix(key, "tls"):
			return "credentials change"
		}
		return ""
	}
	x, okX := new(big.Rat).SetString(from)
	y, okY := new(big.Rat).SetString(to)
	switch {
	case last == "max" || last == "maxLength":
		if !has || okX && okY && y.Cmp(x) > 0 {
			return "widens access"
		}
		return "narrows access"
	case last == "min":
		if !has || okX && okY && y.Cmp(x) < 0 {
			return "widens access"
		}
		return "narrows access"
	case strings.Contains(key, "in[") || strings.HasPrefix(key, "subjects"):
		if had && !has {
			return "narrows access"
		}
		return "widens access"
	case !had && (strings.HasPrefix(key, "fields.") || strings.HasPrefix(key, "query.")) && strings.HasSuffix(to, "{}"):
		return "widens access"
	}
	return "check: may widen access"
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
		err = json.Unmarshal(raw, &tree)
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
