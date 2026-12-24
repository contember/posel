// Package server is the process around the core: its settings, its listeners and its end.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"github.com/contember/posel/core"
	"github.com/contember/posel/manage"
	"github.com/contember/posel/state"
)

// Bootstrap is the operator's file, read once at the start. What changes at run time is in the spec.
type Bootstrap struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	// Listen is the address for applications.
	Listen string  `json:"listen"`
	TLS    KeyPair `json:"tls"`
	// Health is an address where a platform asks over plain HTTP whether the instance is ready.
	Health   string     `json:"health,omitempty"`
	LogLevel slog.Level `json:"logLevel,omitempty"`
	// GracePeriod is how long running calls may take to finish once the process is told to end.
	GracePeriod core.Duration `json:"gracePeriod,omitempty"`
	// CallerTimeout is how long a caller may take to send a whole request, or to accept a part of an answer.
	CallerTimeout core.Duration              `json:"callerTimeout,omitempty"`
	Providers     map[string]json.RawMessage `json:"providers"`
	Secrets       struct {
		Refresh      core.Duration `json:"refresh,omitempty"`
		MaxStaleness core.Duration `json:"maxStaleness,omitempty"`
	} `json:"secrets,omitempty"`
	Network *core.Network `json:"network,omitempty"`
	// Spec is a file with the only spec of an instance without management.
	Spec       string      `json:"spec,omitempty"`
	Management *Management `json:"management,omitempty"`
}

// KeyPair is the server's own certificate and key, as references to secrets.
type KeyPair struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// Management is the second listener, for people and their tools.
type Management struct {
	Listen string        `json:"listen"`
	TLS    ManagementTLS `json:"tls"`
	State  State         `json:"state"`
	// Spec is a file with the spec, applied at the start. The management API then does not change it.
	Spec string `json:"spec,omitempty"`
	// Roles maps the URI SAN of a client certificate to what its holder may do.
	Roles map[string][]string `json:"roles"`
	// Identity lets applications in by a token, such as {module: token, …}. Its audience must not be that of the calls:
	// otherwise whoever may call a vendor holds a proof for this port too.
	Identity json.RawMessage `json:"identity,omitempty"`
	// Callers maps a token's subject to its roles. An application can only be a viewer and a suspender.
	Callers map[string][]string `json:"callers,omitempty"`
}

// State says where revisions, suspensions, the audit and the day's totals are.
type State struct {
	// File is for a single instance.
	File string `json:"file,omitempty"`
	// DynamoDB is shared by several. Each reads the others' changes every Refresh, 5 seconds when absent.
	DynamoDB *state.DynamoDB `json:"dynamodb,omitempty"`
	Refresh  core.Duration   `json:"refresh,omitempty"`
}

func (s *State) check() error {
	d := s.DynamoDB
	switch {
	case (s.File == "") == (d == nil):
		return errors.New("name either file or dynamodb")
	case d != nil && (d.Table == "" || d.Region == ""):
		return errors.New("dynamodb: table and region are required")
	case s.Refresh < 0 || d == nil && s.Refresh != 0:
		return errors.New("refresh is for dynamodb and is not negative")
	}
	return nil
}

type ManagementTLS struct {
	KeyPair
	// ClientCA refers to the CA whose certificates are let in.
	ClientCA string `json:"clientCa"`
}

// ReadBootstrap refuses unknown fields and incomplete settings.
func ReadBootstrap(path string) (*Bootstrap, error) {
	doc, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Bootstrap
	if err := core.DecodeYAML(doc, &b); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &b, b.check()
}

func (b *Bootstrap) check() error {
	if b.APIVersion != core.APIVersion || b.Kind != "Bootstrap" {
		return fmt.Errorf("apiVersion must be %q and kind Bootstrap", core.APIVersion)
	}
	if b.Listen == "" || b.TLS.Certificate == "" || b.TLS.Key == "" {
		return errors.New("listen, tls.certificate and tls.key are required")
	}
	if b.GracePeriod < 0 || b.CallerTimeout < 0 || b.Secrets.Refresh < 0 || b.Secrets.MaxStaleness < 0 {
		return errors.New("a duration is negative")
	}
	m := b.Management
	if (b.Spec == "") == (m == nil) {
		return errors.New("name either spec or management; the spec of a managed instance belongs under management")
	}
	if m != nil && (m.Listen == "" || m.TLS.Certificate == "" || m.TLS.Key == "" || m.TLS.ClientCA == "") {
		return errors.New("management: listen, tls.certificate, tls.key and tls.clientCa are required")
	}
	if m != nil && (m.Identity == nil) != (len(m.Callers) == 0) {
		return errors.New("management: identity and callers belong together")
	}
	if m != nil && b.LogLevel > slog.LevelWarn {
		for _, who := range core.SortedKeys(m.Callers) {
			if slices.Contains(m.Callers[who], manage.Suspender) {
				return fmt.Errorf("management: %s is a suspender, so logLevel must let warnings through: they tell of its changes", who)
			}
		}
	}
	if m != nil {
		if err := m.State.check(); err != nil {
			return fmt.Errorf("management: state: %w", err)
		}
	}
	return nil
}
