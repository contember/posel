package manage

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"github.com/caddyserver/caddy/v2"
	"go.uber.org/zap"

	"github.com/contember/posel/core"
)

func init() { caddy.RegisterModule(Replica{}) }

// Replica serves traffic by the state of a controller. No call waits for the controller; the replica asks on its own
// and stops when it has had no answer for too long.
type Replica struct {
	Instance    string         `json:"instance"`
	Controller  string         `json:"controller"`
	Certificate string         `json:"certificate"`
	Key         string         `json:"key"`
	CA          string         `json:"ca"`
	Poll        caddy.Duration `json:"poll,omitempty"`
	// MaxStaleness is how long operators' decisions known here may be trusted without news.
	MaxStaleness caddy.Duration `json:"maxStaleness,omitempty"`

	app    *core.App
	client *http.Client
	log    *zap.Logger
	cancel context.CancelFunc
	report Report
	// refreshes are the operators' requests already carried out here; nil before the first news.
	refreshes map[string]int
}

func (Replica) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.management.replica", New: func() caddy.Module { return new(Replica) }}
}

func (r *Replica) Provision(ctx caddy.Context) error {
	r.log = ctx.Logger()
	if r.Instance == "" || r.Controller == "" {
		return errors.New("instance and controller are required")
	}
	if r.Poll == 0 {
		r.Poll = caddy.Duration(2 * time.Second)
	}
	if r.MaxStaleness == 0 {
		r.MaxStaleness = caddy.Duration(5 * time.Minute)
	}
	var err error
	r.client, err = mtlsClient(r.Certificate, r.Key, r.CA)
	return err
}

func mtlsClient(certificate, key, ca string) (*http.Client, error) {
	pair, err := tls.LoadX509KeyPair(certificate, key)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificate", ca)
	}
	return &http.Client{
		Timeout:   10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, RootCAs: roots}},
	}, nil
}

func (r *Replica) Run(app *core.App) error {
	r.app = app
	r.report = Report{Instance: r.Instance, Binary: core.Binary(), Modules: core.Modules()}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	// The first news has a deadline too: after a reload, calls from before it may still be running.
	until := time.Now().Add(time.Duration(r.MaxStaleness))
	app.SetSuspensions(nil, &until)
	go func() {
		for {
			if err := r.sync(ctx); err != nil && ctx.Err() == nil {
				r.log.Warn("no news from the controller", zap.Error(err))
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(r.Poll)):
			}
		}
	}()
	return nil
}

func (r *Replica) Stop() {
	if r.cancel != nil {
		r.cancel()
	}
}

func (r *Replica) sync(ctx context.Context) error {
	r.report.Active, _ = r.app.Active()
	asked := time.Now()
	var d Desired
	if err := call(ctx, r.client, http.MethodPost, r.Controller+"/v1/sync", r.report, &d); err != nil {
		return err
	}
	// Suspensions take effect before the spec is even read, so a spec this binary cannot run does not hold them up.
	until := asked.Add(time.Duration(r.MaxStaleness))
	r.app.SetSuspensions(d.Suspensions, &until)
	r.report.Suspensions = d.SuspensionsRevision
	for upstream, n := range d.Refreshes {
		if r.refreshes != nil && r.refreshes[upstream] != n {
			// Beside the loop: a slow secret store must not hold up the next suspension.
			go func() {
				if _, err := r.app.RefreshUpstream(ctx, upstream); err != nil {
					r.log.Warn("refresh", zap.Error(err))
				}
			}()
		}
	}
	r.refreshes = d.Refreshes
	if d.Spec == nil || d.Revision == r.report.Rejected {
		return nil
	}
	spec, err := core.ParseSpec(d.Spec)
	if err == nil {
		err = r.app.Activate(spec, d.Revision)
	}
	if err != nil {
		r.report.Rejected, r.report.RejectedFor = d.Revision, err.Error()
		r.log.Error("revision refused; the previous one stays", zap.Int("revision", d.Revision), zap.Error(err))
		return nil
	}
	r.report.Rejected, r.report.RejectedFor = 0, ""
	return nil
}

func call(ctx context.Context, client *http.Client, method, url string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16<<20))
	if err != nil {
		return err
	}
	if res.StatusCode != http.StatusOK {
		var p struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &p)
		return fmt.Errorf("%d: %s", res.StatusCode, p.Error)
	}
	return json.Unmarshal(raw, out)
}

var _ core.Management = (*Replica)(nil)
