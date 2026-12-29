package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type Kind int

const (
	// Text comes from a source without types: a path, a query, a form or XML.
	Text Kind = iota
	String
	Number
	Bool
	Null
	EmptyObject
	EmptyArray
)

// Field is one leaf of a request body under its full path, e.g. `totalPrice.amount` or `to[]`.
type Field struct {
	Path string
	// At is the path with the positions in arrays, e.g. `lines[2].sku`. Empty where there are no arrays.
	At    string
	Value string
	Kind  Kind
}

// Rule limits one value. A limit that is there but empty is an error, never "no limit". An empty rule accepts any value and only says that the field may be present.
type Rule struct {
	In        []json.RawMessage `json:"in,omitempty"`
	Pattern   *string           `json:"pattern,omitempty"`
	Min       *json.Number      `json:"min,omitempty"`
	Max       *json.Number      `json:"max,omitempty"`
	MaxLength *int              `json:"maxLength,omitempty"`
	// MaxItems limits the array that the last `[]` of the rule's name stands for, whichever fields its items have. Only
	// JSON says where an item ends.
	MaxItems *int `json:"maxItems,omitempty"`
	Optional bool `json:"optional,omitempty"`
	Repeat   bool `json:"repeat,omitempty"`
	// EmptyArray allows `[]` and nothing else, for a field that the vendor requires and the application never fills.
	EmptyArray bool `json:"emptyArray,omitempty"`

	in       []Field
	pattern  *regexp.Regexp
	min, max *big.Rat
}

var plainNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]{0,17})(\.[0-9]{1,9})?$`)

func (r *Rule) prepare() error {
	r.in = nil
	if r.In != nil && len(r.In) == 0 {
		return errors.New("`in` is empty: name the values, or leave it out to allow any")
	}
	if r.MaxLength != nil && *r.MaxLength < 1 {
		return errors.New("maxLength must be at least 1")
	}
	if r.MaxItems != nil && *r.MaxItems < 1 {
		return errors.New("maxItems must be at least 1")
	}
	if r.EmptyArray && (r.In != nil || r.Pattern != nil || r.Min != nil || r.Max != nil || r.MaxLength != nil) {
		return errors.New("emptyArray leaves no value that another limit could judge")
	}
	for _, raw := range r.In {
		f, err := scalar(raw)
		if err != nil {
			return err
		}
		r.in = append(r.in, f)
	}
	if r.Pattern != nil {
		p, err := regexp.Compile(`\A(?:` + *r.Pattern + `)\z`)
		if err != nil {
			return fmt.Errorf("pattern: %w", err)
		}
		r.pattern = p
	}
	var err error
	if r.min, err = bound(r.Min); err != nil {
		return err
	}
	if r.max, err = bound(r.Max); err != nil {
		return err
	}
	// A limit from above alone would let a negative amount through.
	if r.max != nil && r.min == nil {
		r.min = new(big.Rat)
	}
	return nil
}

func bound(n *json.Number) (*big.Rat, error) {
	if n == nil {
		return nil, nil
	}
	if !plainNumber.MatchString(n.String()) {
		return nil, fmt.Errorf("limit %q is not a plain decimal number", n.String())
	}
	v, _ := new(big.Rat).SetString(n.String())
	return v, nil
}

func scalar(raw json.RawMessage) (Field, error) {
	fields, err := FlattenJSON(raw)
	if err != nil {
		return Field{}, err
	}
	if len(fields) != 1 || fields[0].Path != "" || fields[0].empty() {
		return Field{}, fmt.Errorf("`in` takes only strings, numbers and booleans")
	}
	return fields[0], nil
}

func (f Field) empty() bool { return f.Kind == EmptyObject || f.Kind == EmptyArray }

func (r *Rule) allows(f Field) bool {
	if r.EmptyArray {
		return f.Kind == EmptyArray
	}
	if r.in != nil {
		found := false
		for _, want := range r.in {
			if want.Value == f.Value && (f.Kind == Text || f.Kind == want.Kind) {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	if r.pattern != nil && (f.empty() || !r.pattern.MatchString(f.Value)) {
		return false
	}
	if r.MaxLength != nil && utf8.RuneCountInString(f.Value) > *r.MaxLength {
		return false
	}
	if r.min == nil && r.max == nil {
		return true
	}
	// A number sent as a JSON string is refused: whether the vendor converts it is not ours to guess.
	if f.Kind != Number && f.Kind != Text || !plainNumber.MatchString(f.Value) {
		return false
	}
	v, _ := new(big.Rat).SetString(f.Value)
	return (r.min == nil || v.Cmp(r.min) >= 0) && (r.max == nil || v.Cmp(r.max) <= 0)
}

// Rules names every field a request may carry. A field without a rule is refused, so a new parameter of the vendor's
// API is closed until somebody opens it. A name ending in `.**` covers a whole subtree.
type Rules map[string]*Rule

func (rs Rules) prepare() error {
	for name, r := range rs {
		if r == nil {
			return fmt.Errorf("%s: write {} to allow any value", name)
		}
		if err := r.prepare(); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		if r.MaxItems != nil && !strings.Contains(name, "[]") {
			return fmt.Errorf("%s: maxItems needs `[]` in the name, which says what array it limits", name)
		}
	}
	return nil
}

// limitsItems returns the name of a rule with maxItems, or "".
func (rs Rules) limitsItems() string {
	for _, name := range SortedKeys(rs) {
		if rs[name].MaxItems != nil {
			return name
		}
	}
	return ""
}

func (rs Rules) find(path string) *Rule {
	if r, ok := rs[path]; ok {
		return r
	}
	// The most specific subtree decides.
	var found *Rule
	longest := -1
	for name, r := range rs {
		prefix, tree := strings.CutSuffix(name, ".**")
		if !within(path, prefix) {
			continue
		}
		switch {
		case r.EmptyArray && !tree && len(prefix) >= longest:
			// What lies in the array has a path of its own, which a wider rule must not let through.
			found, longest = nil, len(prefix)
		case tree && len(prefix) > longest:
			found, longest = r, len(prefix)
		}
	}
	// Some vendors read names without regard to case. `Total` must not pass by a wide rule beside one for `total`.
	folded := foldCase(path)
	for name, r := range rs {
		prefix, tree := strings.CutSuffix(name, ".**")
		tree = tree || r.EmptyArray
		if len(prefix) > longest && (folded == foldCase(prefix) || tree && within(folded, foldCase(prefix))) {
			return nil
		}
	}
	return found
}

func within(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+".") || strings.HasPrefix(path, prefix+"[]")
}

// foldCase goes both ways, since a few letters have two lower-case forms.
func foldCase(s string) string { return strings.ToLower(strings.ToUpper(s)) }

// check returns the name of the first field that breaks the rules, or "".
func (rs Rules) check(fields []Field) string {
	seen := map[string]int{}
	for _, f := range fields {
		r := rs.find(f.Path)
		if r == nil || !r.allows(f) {
			return orRoot(f.Path)
		}
		seen[f.Path]++
		// Two values under one name leave it to the vendor which one counts.
		if seen[f.Path] > 1 && f.Kind == Text && !r.Repeat {
			return f.Path
		}
	}
	for name, r := range rs {
		if r.MaxItems != nil && holdsMore(arrayOf(name), *r.MaxItems, fields) {
			return arrayOf(name)
		}
		if !r.Optional && !strings.HasSuffix(name, ".**") && (seen[name] == 0 || missingInElement(name, fields)) {
			return name
		}
	}
	return ""
}

func arrayOf(name string) string { return name[:strings.LastIndex(name, "[]")+2] }

// holdsMore says whether an array of this name has more than limit items. Every item has a field of its own, if only an
// empty one, so the highest position tells. A name in other letters counts as this one: a wider rule may let it through.
func holdsMore(array string, limit int, fields []Field) bool {
	folded, level := foldCase(array), strings.Count(array, "[]")
	for _, f := range fields {
		item, ok := elementAt(f.At, folded, foldCase(f.Path), level)
		if !ok {
			continue
		}
		position, err := strconv.Atoi(item[strings.LastIndex(item, "[")+1 : len(item)-1])
		if err != nil || position >= limit {
			return true
		}
	}
	return false
}

// missingInElement finds an array element without a field that every element must have.
func missingInElement(name string, fields []Field) bool {
	for level := 1; level <= strings.Count(name, "[]"); level++ {
		has := map[string]bool{}
		for _, f := range fields {
			if element, ok := elementAt(f.At, name, f.Path, level); ok {
				has[element] = has[element] || f.Path == name
			}
		}
		for _, ok := range has {
			if !ok {
				return true
			}
		}
	}
	return false
}

// elementAt is the array element a field lies in, counted level brackets deep, if it is on the way to name.
func elementAt(at, name, path string, level int) (string, bool) {
	prefix, concrete := 0, 0
	for range level {
		i, j := strings.Index(name[prefix:], "[]"), strings.Index(at[concrete:], "]")
		if i < 0 || j < 0 {
			return "", false
		}
		prefix, concrete = prefix+i+2, concrete+j+1
	}
	if !strings.HasPrefix(path, name[:prefix]) {
		return "", false
	}
	return at[:concrete], true
}

func orRoot(path string) string {
	if path == "" {
		return "(body)"
	}
	return path
}

func paramFields(params []Param) []Field {
	out := make([]Field, len(params))
	for i, p := range params {
		out[i] = Field{Path: p.Name, Value: p.Value}
	}
	return out
}
