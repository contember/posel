package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"go.yaml.in/yaml/v3"
)

// DecodeYAML goes through JSON, so module configuration keeps its raw form and each module decodes its part
// strictly. The JSON has one form whatever the layout of the YAML, and every number stays as it was written.
func DecodeYAML(doc []byte, target any) error {
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	var tree yaml.Node
	if err := dec.Decode(&tree); err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return errors.New("yaml: only one document is allowed")
	}
	value, err := plainJSON(&tree)
	if err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("yaml: %w", err)
	}
	return DecodeJSON(raw, target)
}

var jsonNumber = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)

// plainJSON takes only what means the same to every reader. A key without a value is an error: left in, it would lift
// the rule it was meant to set.
func plainJSON(n *yaml.Node) (any, error) {
	fail := func(what string) (any, error) { return nil, fmt.Errorf("line %d: %s", n.Line, what) }
	switch n.Kind {
	case yaml.DocumentNode:
		return plainJSON(n.Content[0])
	case yaml.MappingNode:
		out := map[string]any{}
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.ShortTag() != "!!str" {
				return nil, fmt.Errorf("line %d: a key must be text; quote it", key.Line)
			}
			if _, taken := out[key.Value]; taken {
				return nil, fmt.Errorf("line %d: %q is already defined", key.Line, key.Value)
			}
			value, err := plainJSON(n.Content[i+1])
			if err != nil {
				return nil, err
			}
			out[key.Value] = value
		}
		return out, nil
	case yaml.SequenceNode:
		out := []any{}
		for _, item := range n.Content {
			value, err := plainJSON(item)
			if err != nil {
				return nil, err
			}
			out = append(out, value)
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.ShortTag() {
		case "!!str", "!!timestamp":
			return n.Value, nil
		case "!!int", "!!float":
			if !jsonNumber.MatchString(n.Value) {
				return fail("write a number in plain decimal form, or quote it")
			}
			return json.Number(n.Value), nil
		case "!!bool":
			var value bool
			err := n.Decode(&value)
			return value, err
		case "!!null":
			return fail("a key has no value")
		}
		return fail("unsupported tag " + n.ShortTag())
	}
	return fail("anchors and aliases are not supported")
}
