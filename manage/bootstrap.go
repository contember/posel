// Package manage holds the configuration adapter, the management API with its store, the replica's side of it and the
// command line client.
package manage

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"

	"github.com/contember/posel/core"
)

// Bootstrap is the operator's file: listeners, certificates, secret providers and the bounds no spec can cross. It
// changes with a deployment.
type Bootstrap struct {
	APIVersion string       `json:"apiVersion"`
	Kind       string       `json:"kind"`
	Listen     string       `json:"listen,omitempty"`
	TLS        *ListenerTLS `json:"tls,omitempty"`
	// AdminSocket opens Caddy's own admin API on a Unix socket. Whoever can open the socket controls everything, so
	// it is off unless named.
	AdminSocket string                     `json:"adminSocket,omitempty"`
	LogLevel    string                     `json:"logLevel,omitempty"`
	GracePeriod caddy.Duration             `json:"gracePeriod,omitempty"`
	Providers   map[string]json.RawMessage `json:"providers,omitempty"`
	Secrets     struct {
		Refresh      caddy.Duration `json:"refresh,omitempty"`
		MaxStaleness caddy.Duration `json:"maxStaleness,omitempty"`
	} `json:"secrets,omitzero"`
	Network *core.Network `json:"network,omitempty"`
	// Spec is the path of the spec in standalone mode, relative to this file.
	Spec       string           `json:"spec,omitempty"`
	Management *ManagementSetup `json:"management,omitempty"`
}

// ListenerTLS names files. With ClientCA the listener verifies a client certificate when one is given.
type ListenerTLS struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
	ClientCA    string `json:"clientCa,omitempty"`
}

// ManagementSetup makes the instance a controller, which keeps the state and serves the management API, or a replica
// of one.
type ManagementSetup struct {
	Listen     string       `json:"listen,omitempty"`
	TLS        *ListenerTLS `json:"tls,omitempty"`
	Controller *Controller  `json:"controller,omitempty"`
	Replica    *Replica     `json:"replica,omitempty"`
}

func init() { caddyconfig.RegisterAdapter("posel", Adapter{}) }

// Adapter turns the bootstrap into Caddy's JSON.
type Adapter struct{}

func (Adapter) Adapt(body []byte, options map[string]any) ([]byte, []caddyconfig.Warning, error) {
	var b Bootstrap
	if err := core.DecodeYAML(body, &b); err != nil {
		return nil, nil, err
	}
	if b.APIVersion != core.APIVersion || b.Kind != "Bootstrap" {
		return nil, nil, fmt.Errorf("the configuration must be apiVersion %s, kind Bootstrap", core.APIVersion)
	}
	var spec *core.Spec
	if b.Spec != "" {
		if b.Management != nil {
			return nil, nil, errors.New("a managed instance gets its spec by apply, not from the bootstrap")
		}
		path := b.Spec
		if name, _ := options["filename"].(string); name != "" && !filepath.IsAbs(path) {
			path = filepath.Join(filepath.Dir(name), path)
		}
		doc, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, err
		}
		if spec, err = core.ParseSpec(doc); err != nil {
			return nil, nil, err
		}
	}
	config, err := b.compile(spec)
	if err != nil {
		return nil, nil, err
	}
	out, err := json.Marshal(config)
	return out, nil, err
}

type object = map[string]any

func (b *Bootstrap) compile(spec *core.Spec) (object, error) {
	servers, certificates := object{}, []any{}
	add := func(name, listen string, t *ListenerTLS, mode string, handler object) error {
		if listen == "" || t == nil {
			return fmt.Errorf("%s: listen and tls are required", name)
		}
		policy := object{"certificate_selection": object{"any_tag": []string{name}}}
		if t.ClientCA != "" {
			policy["client_authentication"] = object{"mode": mode, "ca": object{"provider": "file", "pem_files": []string{t.ClientCA}}}
		}
		certificates = append(certificates, object{"certificate": t.Certificate, "key": t.Key, "tags": []string{name}})
		servers[name] = object{
			"listen": []string{listen}, "protocols": []string{"h1", "h2"},
			"automatic_https": object{"disable": true},
			// Callers connect to our name and keep the vendor's in Host. The check guards servers whose policies differ
			// by name; here every name has the same one.
			"strict_sni_host":         false,
			"read_header_timeout":     "10s",
			"idle_timeout":            "2m",
			"max_header_bytes":        32 << 10,
			"tls_connection_policies": []any{policy},
			"routes":                  []any{object{"handle": []any{handler}}},
		}
		return nil
	}
	if b.Listen != "" {
		if err := add("proxy", b.Listen, b.TLS, "verify_if_given", object{"handler": "posel"}); err != nil {
			return nil, err
		}
	}
	app := object{"providers": b.Providers, "refresh": b.Secrets.Refresh, "maxStaleness": b.Secrets.MaxStaleness, "network": b.Network}
	if spec != nil {
		app["spec"] = spec
	}
	if m := b.Management; m != nil {
		var side any = m.Replica
		mode := "replica"
		if (m.Controller == nil) == (m.Replica == nil) {
			return nil, errors.New("management: name one of controller and replica")
		}
		if m.Controller != nil {
			side, mode = m.Controller, "controller"
			if m.TLS == nil || m.TLS.ClientCA == "" {
				return nil, errors.New("management: tls.clientCa is required")
			}
			if err := add("management", m.Listen, m.TLS, "require_and_verify", object{"handler": "posel_management"}); err != nil {
				return nil, err
			}
		}
		app["management"] = caddyconfig.JSONModuleObject(side, "mode", mode, nil)
	}
	admin := object{"disabled": true, "config": object{"persist": false}}
	if b.AdminSocket != "" {
		admin = object{"listen": "unix/" + b.AdminSocket + "|0600", "config": object{"persist": false}}
	}
	level := b.LogLevel
	if level == "" {
		level = "INFO"
	}
	grace := b.GracePeriod
	if grace == 0 {
		// Bounds how long an exit waits for open streams. A reload never cuts them: Caddy only stops accepting.
		grace = caddy.Duration(30e9)
	}
	return object{
		"admin":   admin,
		"logging": object{"logs": object{"default": object{"level": level, "encoder": object{"format": "json"}}}},
		"apps": object{
			"http":  object{"servers": servers, "grace_period": grace},
			"tls":   object{"certificates": object{"load_files": certificates}},
			"posel": app,
		},
	}, nil
}

var _ caddyconfig.Adapter = Adapter{}
