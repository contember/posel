// Package caddy stands in for the part of Caddy's API that Posel uses.
package caddy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
)

type (
	Module     interface{ CaddyModule() ModuleInfo }
	ModuleID   string
	ModuleInfo struct {
		ID  ModuleID
		New func() Module
	}
	Provisioner  interface{ Provision(Context) error }
	CleanerUpper interface{ Cleanup() error }
	App          interface {
		Start() error
		Stop() error
	}
	Destructor interface{ Destruct() error }
)

var modules = map[string]ModuleInfo{}

func RegisterModule(m Module) {
	info := m.CaddyModule()
	if _, twice := modules[string(info.ID)]; twice {
		panic("module registered twice: " + string(info.ID))
	}
	modules[string(info.ID)] = info
}

// GetModules lists the direct members of a namespace.
func GetModules(scope string) []ModuleInfo {
	var out []ModuleInfo
	for id, info := range modules {
		if name, ok := strings.CutPrefix(id, scope+"."); ok && !strings.Contains(name, ".") {
			out = append(out, info)
		}
	}
	slices.SortFunc(out, func(a, b ModuleInfo) int { return strings.Compare(string(a.ID), string(b.ID)) })
	return out
}

// Duration reads "10s" or nanoseconds.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if json.Unmarshal(b, &text) == nil {
		v, err := time.ParseDuration(text)
		*d = Duration(v)
		return err
	}
	return json.Unmarshal(b, (*int64)(d))
}

func StrictUnmarshalJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	return nil
}

var logger = zap.NewNop()

func Log() *zap.Logger { return logger }

func SetLog(l *zap.Logger) { logger = l }

// Context owns the modules loaded in it and cleans them up when it is cancelled.
type Context struct {
	context.Context
	apps   map[string]any
	mu     *sync.Mutex
	loaded *[]CleanerUpper
	id     string
}

func NewContext(parent Context) (Context, context.CancelFunc) {
	if parent.Context == nil {
		parent.Context = context.Background()
	}
	if parent.apps == nil {
		parent.apps = map[string]any{}
	}
	ctx, cancel := context.WithCancel(parent.Context)
	c := Context{ctx, parent.apps, &sync.Mutex{}, &[]CleanerUpper{}, ""}
	return c, func() {
		cancel()
		c.mu.Lock()
		defer c.mu.Unlock()
		for _, m := range *c.loaded {
			if err := m.Cleanup(); err != nil {
				logger.Error("cleanup", zap.Error(err))
			}
		}
		*c.loaded = nil
	}
}

func (c Context) Logger(_ ...Module) *zap.Logger { return logger.Named(c.id) }

func (c Context) App(name string) (any, error) {
	if a := c.apps[name]; a != nil {
		return a, nil
	}
	return nil, fmt.Errorf("app %s is not configured", name)
}

// LoadApp makes the app known before it is ready, because its own modules ask for it.
func (c Context) LoadApp(name string, raw json.RawMessage) (App, error) {
	m, err := c.load(name, raw, func(m Module) { c.apps[name] = m })
	if err != nil {
		return nil, err
	}
	return m.(App), nil
}

func (c Context) LoadModuleByID(id string, raw json.RawMessage) (any, error) {
	return c.load(id, raw, func(Module) {})
}

func (c Context) load(id string, raw json.RawMessage, ready func(Module)) (any, error) {
	info, ok := modules[id]
	if !ok {
		return nil, fmt.Errorf("unknown module: %s", id)
	}
	m := info.New()
	if len(raw) > 0 {
		if err := StrictUnmarshalJSON(raw, m); err != nil {
			return nil, fmt.Errorf("decoding module config: %s: %w", id, err)
		}
	}
	if u, ok := m.(CleanerUpper); ok {
		c.mu.Lock()
		*c.loaded = append(*c.loaded, u)
		c.mu.Unlock()
	}
	ready(m)
	c.id = id
	if p, ok := m.(Provisioner); ok {
		if err := p.Provision(c); err != nil {
			return nil, fmt.Errorf("provision %s: %w", id, err)
		}
	}
	return m, nil
}

// LoadModule loads the module or the list of modules in a field tagged `caddy:"namespace=… inline_key=…"`.
func (c Context) LoadModule(holder any, field string) (any, error) {
	v := reflect.ValueOf(holder).Elem()
	f, ok := v.Type().FieldByName(field)
	if !ok {
		return nil, fmt.Errorf("no field %s", field)
	}
	tag := map[string]string{}
	for _, part := range strings.Fields(f.Tag.Get("caddy")) {
		key, value, _ := strings.Cut(part, "=")
		tag[key] = value
	}
	one := func(raw json.RawMessage) (any, error) {
		var config map[string]json.RawMessage
		var name string
		if err := json.Unmarshal(raw, &config); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(config[tag["inline_key"]], &name); err != nil {
			return nil, fmt.Errorf("%s is required", tag["inline_key"])
		}
		delete(config, tag["inline_key"])
		rest, err := json.Marshal(config)
		if err != nil {
			return nil, err
		}
		return c.LoadModuleByID(tag["namespace"]+"."+name, rest)
	}
	switch raw := v.FieldByName(field).Interface().(type) {
	case json.RawMessage:
		return one(raw)
	case []json.RawMessage:
		var out []any
		for _, r := range raw {
			m, err := one(r)
			if err != nil {
				return nil, err
			}
			out = append(out, m)
		}
		return out, nil
	}
	return nil, fmt.Errorf("field %s holds no module", field)
}

// UsagePool counts the users of shared values.
type UsagePool struct {
	mu   sync.Mutex
	pool map[any]*pooled
}

type pooled struct {
	value Destructor
	users int
}

func NewUsagePool() *UsagePool { return &UsagePool{pool: map[any]*pooled{}} }

func (u *UsagePool) LoadOrNew(key any, make func() (Destructor, error)) (any, bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p := u.pool[key]; p != nil {
		p.users++
		return p.value, true, nil
	}
	v, err := make()
	if err != nil {
		return nil, false, err
	}
	u.pool[key] = &pooled{v, 1}
	return v, false, nil
}

func (u *UsagePool) Delete(key any) (bool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	p := u.pool[key]
	if p == nil {
		return false, nil
	}
	if p.users--; p.users > 0 {
		return false, nil
	}
	delete(u.pool, key)
	return true, p.value.Destruct()
}
