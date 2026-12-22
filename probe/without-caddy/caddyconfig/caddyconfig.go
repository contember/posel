// Package caddyconfig stands in for Caddy's registry of configuration adapters.
package caddyconfig

import "encoding/json"

type Warning struct{ Message string }

type Adapter interface {
	Adapt(body []byte, options map[string]any) ([]byte, []Warning, error)
}

var Adapters = map[string]Adapter{}

func RegisterAdapter(name string, a Adapter) { Adapters[name] = a }

func JSONModuleObject(v any, key, name string, _ *[]Warning) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		panic(err)
	}
	doc[key] = name
	if raw, err = json.Marshal(doc); err != nil {
		panic(err)
	}
	return raw
}
