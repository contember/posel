package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
)

// Modules add ways to authenticate, body formats, identities and secret stores. A build has those it imports.
var modules = map[string]func() any{}

// Register makes a module known as `kind.name`, such as `auth.bearer`. A configuration names it by the name alone.
func Register(id string, make func() any) {
	if modules[id] != nil {
		panic("module registered twice: " + id)
	}
	modules[id] = make
}

// Modules lists what this binary can do.
func Modules() []string { return SortedKeys(modules) }

// Provisioner is a module that prepares itself after its configuration is read. It must not call the network.
type Provisioner interface{ Provision(*Context) error }

// Cleaner is a module that holds something to release. It is called also after its own failed Provision.
type Cleaner interface{ Cleanup() }

// Context owns the modules loaded in it and the secrets they use.
type Context struct {
	App *App
	Log *slog.Logger
	// checking is for a spec that will not run: its references are checked and no secret is read.
	checking bool
	loaded   []Cleaner
	secrets  []*Secret
}

// Secret takes a module's hold on a secret. The context releases it.
func (c *Context) Secret(reference string) (*Secret, error) {
	var s *Secret
	ref, _, err := c.App.Secrets.resolve(reference)
	if err == nil && c.checking {
		s = &Secret{Ref: ref}
	} else if err == nil {
		s, err = c.App.Secrets.Open(reference)
	}
	if err != nil {
		return nil, err
	}
	c.secrets = append(c.secrets, s)
	return s, nil
}

func (c *Context) close() {
	for _, m := range c.loaded {
		m.Cleanup()
	}
	for _, s := range c.secrets {
		s.Close()
	}
	c.loaded, c.secrets = nil, nil
}

// load makes a module of a kind from `{module: name, …}`. Unknown modules and fields are errors.
func load[T any](c *Context, kind string, raw json.RawMessage) (T, error) {
	var none T
	var config map[string]json.RawMessage
	if err := json.Unmarshal(raw, &config); err != nil {
		return none, err
	}
	var name string
	if err := json.Unmarshal(config["module"], &name); err != nil || name == "" {
		return none, errors.New("`module` must name the module")
	}
	delete(config, "module")
	rest, err := json.Marshal(config)
	if err != nil {
		return none, err
	}
	id := kind + "." + name
	create := modules[id]
	if create == nil {
		return none, fmt.Errorf("unknown module %s", id)
	}
	m := create()
	typed, ok := m.(T)
	if !ok {
		return none, fmt.Errorf("module %s has the wrong type", id)
	}
	if err := DecodeJSON(rest, m); err != nil {
		return none, fmt.Errorf("module %s: %w", id, err)
	}
	if cleaner, ok := m.(Cleaner); ok {
		c.loaded = append(c.loaded, cleaner)
	}
	if p, ok := m.(Provisioner); ok {
		if err := p.Provision(c); err != nil {
			return none, fmt.Errorf("module %s: %w", id, err)
		}
	}
	return typed, nil
}

// Identity makes an identity module of the operator's own settings. The app releases it at its end.
func (a *App) Identity(raw json.RawMessage) (IdentitySource, error) {
	return load[IdentitySource](a.context, "identity", raw)
}

// DecodeJSON refuses unknown fields and data after the document.
func DecodeJSON(data []byte, target any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(target); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	return nil
}

// Duration is written as "10s" in YAML.
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var text string
	if err := json.Unmarshal(b, &text); err != nil {
		return errors.New(`a duration is text such as "10s"`)
	}
	v, err := time.ParseDuration(text)
	*d = Duration(v)
	return err
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// SecretProvider reads secrets from the system that owns them. Its modules are of the kind `secrets`.
type SecretProvider interface {
	// Fetch returns the raw secret. ErrSecretGone means the owner removed it or withdrew access, so the last known
	// value must not be used any more; any other error is taken as an outage.
	Fetch(ctx context.Context, name string) ([]byte, error)
}

// withheld takes what libraries print through Go's own logger. net/http prints there the bytes a server sends on an
// idle connection, and those may repeat a credential.
type withheld struct{ log *slog.Logger }

func (w withheld) Write(p []byte) (int, error) {
	w.log.Warn("a library's message was withheld, it may quote a vendor", "length", len(strings.TrimSpace(string(p))))
	return len(p), nil
}
